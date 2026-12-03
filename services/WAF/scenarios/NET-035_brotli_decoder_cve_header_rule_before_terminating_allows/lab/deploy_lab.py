#!/usr/bin/env python3
"""NET-035 lab — Brotli request body through CloudFront + AWS WAF + VPC Origin + internal NLB.

Faithful reproduction of the AWS side of the case:
  client ─► CloudFront (alias, ACM cert, CachingDisabled + AllViewer, compress=false)
         ─► web ACL CLOUDFRONT (lab IP gate, 6 terminating Allow rules, 5 managed rule groups)
         ─► VPC Origin (https-only, TLSv1.2)
         ─► internal NLB, TCP 443, security group (CloudFront origin-facing prefix list)
         ─► EC2 Node.js 24 in a private subnet: terminates TLS and runs zlib.brotliDecompress

The Brotli payload is ordinary JSON (no exploit). The test shows whether the body reaches the
decoder or is blocked at the edge.

Commands:
  deploy                       build everything (~25 min, CloudFront and the VPC Origin are slow)
  status                       show resources and health
  rule none|1|30 count|block   place the header rule before (1) or after (30) the Allow rules
  test [T0..T7|G|all]          run the tests (each one sets the rule state it needs)
  teardown                     delete everything, reverse order, asks for confirmation

Usage:
  python3 deploy_lab.py --profile lab --domain example.com deploy
State is kept outside the repository, in ~/.net035-state.json.
"""
import argparse, base64, json, os, sys, time, urllib.request, urllib.error, ssl
import boto3
from botocore.exceptions import ClientError

PROJECT = "net035"
REGION = "us-east-1"
STATE_FILE = os.path.expanduser("~/.net035-state.json")
TAGS = [{"Key": "Project", "Value": PROJECT}]
CACHING_DISABLED = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
ALL_VIEWER = "216adef6-5c7f-47e4-b989-5492eafa07d3"
CF_ZONE = "Z2FDTNDATAQYW2"
RULE_NAME = "block-brotli-request-body"
# 1,812 bytes of JSON compressed to 150 bytes of Brotli. No readable text in the compressed stream.
PAYLOAD_BR = base64.b64decode(
    "GxMH4JwHdmNLXpVrOE62fQTRzmn9bldKxoEYBP+JQdxgbF7SaB2Wrr4lskVUO4FX/Vk85LiJKIwtDTjYARudi+P41tfY"
    "F35aAbvTHEDEA7STwB1GyjyjopKyiqoaterQpwhFJWUVVTVq1aFPCYpKyiqqatSqQ58yFJWUVVTVqFXX/zFq6b7q8SHK"
    "j/iPvPWMJpbeAk8O")
PAYLOAD_JSON = b'{"asset":"pump-01","status":"ok"}'


# ───────────────────────── helpers ─────────────────────────
def cli(cmd):
    print(f"  $ {cmd}")

def step(msg):
    print(f"\n▶ {msg}")

def load():
    return json.load(open(STATE_FILE)) if os.path.exists(STATE_FILE) else {}

def save(s):
    json.dump(s, open(STATE_FILE, "w"), indent=1)

def wait(fn, desc, timeout=1800, every=15):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            if fn():
                print(f"  ✓ {desc} ({int(time.time()-t0)} s)")
                return
        except ClientError as e:
            print(f"  … {e.response['Error']['Code']}")
        time.sleep(every)
    sys.exit(f"  ✗ timeout waiting for {desc}")

def retry(fn, desc, tries=20, every=15):
    for i in range(tries):
        try:
            return fn()
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in ("NoSuchEntity", "NotFound", "ResourceNotFoundException", "InvalidGroup.NotFound",
                        "WAFNonexistentItemException", "NoSuchDistribution", "EntityNotFound",
                        "InvalidVpcID.NotFound", "InvalidSubnetID.NotFound", "InvalidRouteTableID.NotFound",
                        "InvalidInternetGatewayID.NotFound", "LoadBalancerNotFound", "TargetGroupNotFound",
                        "InvalidAllocationID.NotFound", "NoSuchHostedZone", "InvalidChangeBatch"):
                print(f"  · {desc}: already gone ({code})")
                return None
            print(f"  … {desc}: {code}, retry {i+1}/{tries}")
            time.sleep(every)
    print(f"  ✗ {desc}: gave up, delete it by hand")


class Lab:
    def __init__(self, profile, domain=None):
        self.sess = boto3.Session(profile_name=profile, region_name=REGION)
        c = self.sess.client
        self.ec2, self.elb, self.iam, self.acm = c("ec2"), c("elbv2"), c("iam"), c("acm")
        self.cf, self.waf, self.r53, self.logs = c("cloudfront"), c("wafv2"), c("route53"), c("logs")
        self.ssm, self.sts = c("ssm"), c("sts")
        self.profile = profile
        self.s = load()
        if domain:
            self.s["domain"] = domain.rstrip(".")
            self.s["fqdn"] = f"{PROJECT}.{self.s['domain']}"
            save(self.s)

    def tag(self, rtype, name):
        return [{"ResourceType": rtype, "Tags": TAGS + [{"Key": "Name", "Value": name}]}]

    # ───────────────────────── deploy ─────────────────────────
    def deploy(self):
        s = self.s
        acct = self.sts.get_caller_identity()["Account"]
        print(f"Account {acct} · Region {REGION} · host {s['fqdn']}")
        zones = self.r53.list_hosted_zones_by_name(DNSName=s["domain"])["HostedZones"]
        zone = next((z for z in zones if z["Name"].rstrip(".") == s["domain"] and not z["Config"]["PrivateZone"]), None)
        if not zone:
            sys.exit(f"No public hosted zone for {s['domain']}")
        s["zone_id"] = zone["Id"].split("/")[-1]
        s["my_ip"] = urllib.request.urlopen("https://checkip.amazonaws.com").read().decode().strip()
        save(s)

        self._vpc()
        self._iam()
        self._ec2()
        self._nlb()
        self._acm()
        self._bpa()
        self._vpc_origin()
        self._waf()
        self._distribution()
        self._dns()
        self._wait_app()
        print(f"\nDeployed. Try: python3 {sys.argv[0]} --profile {self.profile} test all")

    def _vpc(self):
        s = self.s
        if s.get("vpc"):
            return
        step("VPC 10.35.0.0/16 with IGW, NAT gateway, 1 public + 2 private subnets")
        cli("aws ec2 create-vpc --cidr-block 10.35.0.0/16")
        s["vpc"] = self.ec2.create_vpc(CidrBlock="10.35.0.0/16", TagSpecifications=self.tag("vpc", "net035-vpc"))["Vpc"]["VpcId"]
        save(s)
        self.ec2.get_waiter("vpc_available").wait(VpcIds=[s["vpc"]])
        for attr in ("EnableDnsSupport", "EnableDnsHostnames"):
            self.ec2.modify_vpc_attribute(VpcId=s["vpc"], **{attr: {"Value": True}})
        cli("aws ec2 create-internet-gateway && aws ec2 attach-internet-gateway  # required by VPC origins")
        s["igw"] = self.ec2.create_internet_gateway(TagSpecifications=self.tag("internet-gateway", "net035-igw"))["InternetGateway"]["InternetGatewayId"]
        self.ec2.attach_internet_gateway(InternetGatewayId=s["igw"], VpcId=s["vpc"])
        save(s)
        # VPC origins don't support use1-az3
        azs = [a for a in self.ec2.describe_availability_zones(Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
               if a["ZoneId"] != "use1-az3"][:2]
        mk = lambda cidr, az, name: self.ec2.create_subnet(VpcId=s["vpc"], CidrBlock=cidr, AvailabilityZone=az["ZoneName"],
                                                          TagSpecifications=self.tag("subnet", name))["Subnet"]["SubnetId"]
        cli("aws ec2 create-subnet --cidr-block 10.35.0.0/24   # public, NAT only")
        s["sub_pub"] = mk("10.35.0.0/24", azs[0], "net035-public")
        cli("aws ec2 create-subnet --cidr-block 10.35.10.0/24 / 10.35.11.0/24   # private: NLB, EC2, CloudFront ENIs")
        s["sub_priv"] = [mk("10.35.10.0/24", azs[0], "net035-private-a"), mk("10.35.11.0/24", azs[1], "net035-private-b")]
        save(s)
        rt_pub = self.ec2.create_route_table(VpcId=s["vpc"], TagSpecifications=self.tag("route-table", "net035-public"))["RouteTable"]["RouteTableId"]
        self.ec2.create_route(RouteTableId=rt_pub, DestinationCidrBlock="0.0.0.0/0", GatewayId=s["igw"])
        self.ec2.associate_route_table(RouteTableId=rt_pub, SubnetId=s["sub_pub"])
        s["rt"] = [rt_pub]
        cli("aws ec2 allocate-address && aws ec2 create-nat-gateway --subnet-id <public>")
        s["eip"] = self.ec2.allocate_address(Domain="vpc", TagSpecifications=self.tag("elastic-ip", "net035-nat"))["AllocationId"]
        s["nat"] = self.ec2.create_nat_gateway(SubnetId=s["sub_pub"], AllocationId=s["eip"],
                                               TagSpecifications=self.tag("natgateway", "net035-nat"))["NatGateway"]["NatGatewayId"]
        save(s)
        self.ec2.get_waiter("nat_gateway_available").wait(NatGatewayIds=[s["nat"]])
        rt_priv = self.ec2.create_route_table(VpcId=s["vpc"], TagSpecifications=self.tag("route-table", "net035-private"))["RouteTable"]["RouteTableId"]
        self.ec2.create_route(RouteTableId=rt_priv, DestinationCidrBlock="0.0.0.0/0", NatGatewayId=s["nat"])
        for sub in s["sub_priv"]:
            self.ec2.associate_route_table(RouteTableId=rt_priv, SubnetId=sub)
        s["rt"].append(rt_priv)
        save(s)

        step("Security groups: NLB ← CloudFront origin-facing prefix list :443; EC2 ← NLB SG :443")
        pl = self.ec2.describe_managed_prefix_lists(Filters=[{"Name": "prefix-list-name",
              "Values": ["com.amazonaws.global.cloudfront.origin-facing"]}])["PrefixLists"][0]["PrefixListId"]
        cli(f"aws ec2 authorize-security-group-ingress --group-id <sg-nlb> --ip-permissions 'IpProtocol=tcp,FromPort=443,ToPort=443,PrefixListIds=[{{PrefixListId={pl}}}]'")
        s["sg_nlb"] = self.ec2.create_security_group(GroupName="net035-nlb", Description="net035 NLB - CloudFront origin-facing only",
                                                     VpcId=s["vpc"], TagSpecifications=self.tag("security-group", "net035-nlb"))["GroupId"]
        self.ec2.authorize_security_group_ingress(GroupId=s["sg_nlb"], IpPermissions=[{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                                                  "PrefixListIds": [{"PrefixListId": pl, "Description": "CloudFront origin-facing"}]}])
        s["sg_app"] = self.ec2.create_security_group(GroupName="net035-app", Description="net035 app - from NLB only",
                                                     VpcId=s["vpc"], TagSpecifications=self.tag("security-group", "net035-app"))["GroupId"]
        cli("aws ec2 authorize-security-group-ingress --group-id <sg-app> --protocol tcp --port 443 --source-group <sg-nlb>")
        self.ec2.authorize_security_group_ingress(GroupId=s["sg_app"], IpPermissions=[{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                                                  "UserIdGroupPairs": [{"GroupId": s["sg_nlb"]}]}])
        save(s)

    def _iam(self):
        s = self.s
        if s.get("role"):
            return
        step("IAM role for the instance: SSM + Route 53 DNS-01 on the lab hosted zone only")
        cli("aws iam create-role --role-name net035-app && aws iam put-role-policy ... route53:ChangeResourceRecordSets on hostedzone/<id>")
        trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
        self.iam.create_role(RoleName="net035-app", AssumeRolePolicyDocument=json.dumps(trust), Tags=TAGS)
        s["role"] = "net035-app"
        save(s)
        self.iam.attach_role_policy(RoleName="net035-app", PolicyArn="arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore")
        pol = {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["route53:ListHostedZones", "route53:GetChange"], "Resource": "*"},
            {"Effect": "Allow", "Action": ["route53:ChangeResourceRecordSets"], "Resource": f"arn:aws:route53:::hostedzone/{s['zone_id']}"}]}
        self.iam.put_role_policy(RoleName="net035-app", PolicyName="certbot-dns01", PolicyDocument=json.dumps(pol))
        self.iam.create_instance_profile(InstanceProfileName="net035-app", Tags=TAGS)
        self.iam.add_role_to_instance_profile(InstanceProfileName="net035-app", RoleName="net035-app")
        time.sleep(15)

    def _user_data(self):
        server = r"""
const https=require('https'),fs=require('fs'),zlib=require('zlib');
const d='/etc/letsencrypt/live/'+process.env.FQDN+'/';
const stats={requests:0,brotli_decoded:0,brotli_errors:0};
https.createServer({key:fs.readFileSync(d+'privkey.pem'),cert:fs.readFileSync(d+'fullchain.pem')},(req,res)=>{
  const chunks=[];req.on('data',c=>chunks.push(c));req.on('end',()=>{
    const raw=Buffer.concat(chunks);
    if(req.url.endsWith('/__stats')){res.writeHead(200,{'content-type':'application/json'});return res.end(JSON.stringify(stats));}
    stats.requests++;
    const ce=req.headers['content-encoding']||'';
    const out={method:req.method,path:req.url,content_encoding:ce||null,accept_encoding:req.headers['accept-encoding']||null,
      x_forwarded_for:req.headers['x-forwarded-for']||null,raw_bytes:raw.length,decoded:false,node:process.version,brotli:process.versions.brotli};
    if(ce.toLowerCase().includes('br')&&raw.length){
      try{const dec=zlib.brotliDecompressSync(raw);out.decoded=true;out.decoded_bytes=dec.length;stats.brotli_decoded++;}
      catch(e){out.decode_error=e.code||String(e);stats.brotli_errors++;}
    }
    console.log('REQ '+JSON.stringify(out));
    res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify(out));
  });
}).listen(443);
"""
        return f"""#!/bin/bash
set -euxo pipefail
FQDN={self.s['fqdn']}
dnf install -y python3 tar xz
python3 -m venv /opt/certbot && /opt/certbot/bin/pip install -q certbot certbot-dns-route53
for i in 1 2 3 4 5 6; do /opt/certbot/bin/certbot certonly --dns-route53 -d $FQDN --non-interactive --agree-tos \\
  --register-unsafely-without-email && break; sleep 30; done
V=$(curl -fsS https://nodejs.org/dist/latest-v24.x/SHASUMS256.txt | grep -oE 'node-v24[0-9.]+-linux-arm64.tar.xz' | head -1)
curl -fsSO https://nodejs.org/dist/latest-v24.x/$V
mkdir -p /opt/node /opt/net035 && tar -xJf $V -C /opt/node --strip-components=1
cat > /opt/net035/server.js <<'EOF'
{server}
EOF
cat > /etc/systemd/system/net035.service <<EOF
[Unit]
Description=net035 Brotli echo server
After=network-online.target
[Service]
Environment=FQDN=$FQDN
ExecStart=/opt/node/bin/node /opt/net035/server.js
Restart=always
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload && systemctl enable --now net035
"""

    def _ec2(self):
        s = self.s
        if s.get("instance"):
            return
        step("EC2 t4g.small, AL2023 arm64, private subnet, IMDSv2 — Node.js 24 + Let's Encrypt (DNS-01)")
        ami = self.ssm.get_parameter(Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64")["Parameter"]["Value"]
        cli(f"aws ec2 run-instances --image-id {ami} --instance-type t4g.small --subnet-id <private-a> --security-group-ids <sg-app> "
            "--iam-instance-profile Name=net035-app --metadata-options HttpTokens=required --user-data file://user-data.sh")
        for i in range(6):
            try:
                r = self.ec2.run_instances(ImageId=ami, InstanceType="t4g.small", MinCount=1, MaxCount=1,
                    SubnetId=s["sub_priv"][0], SecurityGroupIds=[s["sg_app"]], IamInstanceProfile={"Name": "net035-app"},
                    MetadataOptions={"HttpTokens": "required"}, UserData=self._user_data(),
                    TagSpecifications=self.tag("instance", "net035-app"))
                break
            except ClientError as e:
                if "Invalid IAM Instance Profile" in str(e):
                    time.sleep(10); continue
                raise
        s["instance"] = r["Instances"][0]["InstanceId"]
        save(s)
        self.ec2.get_waiter("instance_running").wait(InstanceIds=[s["instance"]])

    def _nlb(self):
        s = self.s
        if s.get("nlb"):
            return
        step("Internal NLB, TCP 443 (VPC origins don't accept TLS listeners), security group attached")
        cli("aws elbv2 create-load-balancer --name net035-outer --type network --scheme internal --subnets <private-a> <private-b> --security-groups <sg-nlb>")
        lb = self.elb.create_load_balancer(Name="net035-outer", Type="network", Scheme="internal",
                                           Subnets=s["sub_priv"], SecurityGroups=[s["sg_nlb"]], Tags=TAGS)["LoadBalancers"][0]
        s["nlb"], s["nlb_dns"] = lb["LoadBalancerArn"], lb["DNSName"]
        save(s)
        cli("aws elbv2 create-target-group --name net035-tg --protocol TCP --port 443 --target-type instance")
        s["tg"] = self.elb.create_target_group(Name="net035-tg", Protocol="TCP", Port=443, VpcId=s["vpc"], TargetType="instance",
                                               HealthCheckProtocol="TCP", Tags=TAGS)["TargetGroups"][0]["TargetGroupArn"]
        save(s)
        self.elb.register_targets(TargetGroupArn=s["tg"], Targets=[{"Id": s["instance"], "Port": 443}])
        cli("aws elbv2 create-listener --protocol TCP --port 443 --default-actions Type=forward,TargetGroupArn=<tg>")
        self.elb.create_listener(LoadBalancerArn=s["nlb"], Protocol="TCP", Port=443,
                                 DefaultActions=[{"Type": "forward", "TargetGroupArn": s["tg"]}])
        self.elb.get_waiter("load_balancer_available").wait(LoadBalancerArns=[s["nlb"]])

    def _acm(self):
        s = self.s
        if s.get("cert_issued"):
            return
        step(f"ACM certificate for the CloudFront alias {s['fqdn']} (DNS validation)")
        if not s.get("cert"):
            cli(f"aws acm request-certificate --domain-name {s['fqdn']} --validation-method DNS --region us-east-1")
            s["cert"] = self.acm.request_certificate(DomainName=s["fqdn"], ValidationMethod="DNS", Tags=TAGS)["CertificateArn"]
            save(s)
        rr = None
        for _ in range(60):
            opts = self.acm.describe_certificate(CertificateArn=s["cert"])["Certificate"].get("DomainValidationOptions") or [{}]
            rr = opts[0].get("ResourceRecord")
            if rr:
                break
            time.sleep(5)
        if not rr:
            sys.exit("  ✗ ACM did not publish the validation record; re-run deploy")
        s["cert_rr"] = rr
        save(s)
        cli("aws route53 change-resource-record-sets ... UPSERT <acm validation CNAME>")
        self.r53.change_resource_record_sets(HostedZoneId=s["zone_id"], ChangeBatch={"Changes": [{"Action": "UPSERT",
            "ResourceRecordSet": {"Name": rr["Name"], "Type": rr["Type"], "TTL": 300, "ResourceRecords": [{"Value": rr["Value"]}]}}]})
        self.acm.get_waiter("certificate_validated").wait(CertificateArn=s["cert"])
        s["cert_issued"] = True
        save(s)
        print("  ✓ certificate issued")

    def _bpa(self):
        """VPC Block Public Access (account setting) blocks the CloudFront VPC origin ENIs.
        Exclude only the two private subnets: they have no route to the IGW, so no internet ingress opens."""
        s = self.s
        mode = self.ec2.describe_vpc_block_public_access_options()["VpcBlockPublicAccessOptions"]["InternetGatewayBlockMode"]
        if mode == "off" or s.get("bpa_excl"):
            return
        step(f"VPC Block Public Access is '{mode}': subnet exclusions for the 2 private subnets only")
        s["bpa_excl"] = []
        for sub in s["sub_priv"]:
            cli(f"aws ec2 create-vpc-block-public-access-exclusion --subnet-id <private> --internet-gateway-exclusion-mode allow-bidirectional")
            e = self.ec2.create_vpc_block_public_access_exclusion(SubnetId=sub, InternetGatewayExclusionMode="allow-bidirectional",
                    TagSpecifications=self.tag("vpc-block-public-access-exclusion", "net035-vpc-origin"))["VpcBlockPublicAccessExclusion"]
            s["bpa_excl"].append(e["ExclusionId"])
            save(s)
        wait(lambda: all(x["State"] == "create-complete" for x in self.ec2.describe_vpc_block_public_access_exclusions(
             ExclusionIds=s["bpa_excl"])["VpcBlockPublicAccessExclusions"]), "BPA exclusions active", timeout=600, every=10)

    def _vpc_origin(self):
        s = self.s
        if s.get("vpc_origin"):
            vo = self.cf.get_vpc_origin(Id=s["vpc_origin"])
            if vo["VpcOrigin"]["Status"] == "Deployed":
                return
            if vo["VpcOrigin"]["Status"].startswith("Failed"):
                step("Previous VPC origin Failed: deleting and recreating")
                self.cf.delete_vpc_origin(Id=s["vpc_origin"], IfMatch=vo["ETag"])
                wait(lambda: not self._exists(lambda: self.cf.get_vpc_origin(Id=s["vpc_origin"])), "failed VPC origin deleted", every=20)
                s.pop("vpc_origin"); save(s)
            else:
                wait(lambda: self.cf.get_vpc_origin(Id=s["vpc_origin"])["VpcOrigin"]["Status"] == "Deployed", "VPC origin Deployed")
                return
        step("CloudFront VPC Origin → NLB, https-only, TLSv1.2 (same as the customer)")
        cli("aws cloudfront create-vpc-origin --vpc-origin-endpoint-config Name=net035,Arn=<nlb-arn>,HTTPPort=80,HTTPSPort=443,"
            "OriginProtocolPolicy=https-only,OriginSslProtocols={Quantity=1,Items=[TLSv1.2]}")
        vo = self.cf.create_vpc_origin(VpcOriginEndpointConfig={"Name": "net035-vpc-origin", "Arn": s["nlb"], "HTTPPort": 80,
              "HTTPSPort": 443, "OriginProtocolPolicy": "https-only", "OriginSslProtocols": {"Quantity": 1, "Items": ["TLSv1.2"]}},
              Tags={"Items": TAGS})["VpcOrigin"]
        s["vpc_origin"] = vo["Id"]
        save(s)
        def deployed():
            st = self.cf.get_vpc_origin(Id=s["vpc_origin"])["VpcOrigin"]["Status"]
            if st.startswith("Failed"):
                sys.exit(f"  ✗ VPC origin {st}")
            return st == "Deployed"
        wait(deployed, "VPC origin Deployed")

    def _rules(self, new=None):
        """Customer rule order, shifted: P0 lab IP gate · P1 new rule (before) · P10-15 Allow · P20-24 managed · P30 new rule (after)."""
        s = self.s
        vis = lambda n: {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": n}
        prefix = lambda p: {"ByteMatchStatement": {"FieldToMatch": {"UriPath": {}}, "PositionalConstraint": "STARTS_WITH",
                            "SearchString": p, "TextTransformations": [{"Priority": 0, "Type": "NONE"}]}}
        allow = lambda prio, name, st: {"Name": name, "Priority": prio, "Action": {"Allow": {}}, "Statement": st, "VisibilityConfig": vis(name)}
        managed = lambda prio, g: {"Name": g, "Priority": prio, "OverrideAction": {"None": {}}, "VisibilityConfig": vis(g),
                                   "Statement": {"ManagedRuleGroupStatement": {"VendorName": "AWS", "Name": g}}}
        rules = [
            {"Name": "lab-source-ip-gate", "Priority": 0, "VisibilityConfig": vis("lab-source-ip-gate"),
             "Action": {"Block": {"CustomResponse": {"ResponseCode": 403, "CustomResponseBodyKey": "gate"}}},
             "Statement": {"NotStatement": {"Statement": {"IPSetReferenceStatement": {"ARN": s["ipset_me"]}}}}},
            allow(10, "allow-api-prefix", prefix("/app/api/")),
            allow(11, "allow-config-host", {"AndStatement": {"Statements": [
                {"ByteMatchStatement": {"FieldToMatch": {"SingleHeader": {"Name": "host"}}, "PositionalConstraint": "EXACTLY",
                 "SearchString": "config.lab.invalid", "TextTransformations": [{"Priority": 0, "Type": "LOWERCASE"}]}},
                prefix("/config/")]}}),
            allow(12, "allow-pentest-ips", {"IPSetReferenceStatement": {"ARN": s["ipset_pentest"]}}),
            allow(13, "allow-attachments-upload", prefix("/app/attachments/")),
            allow(14, "allow-integration", prefix("/app/integration/")),
            allow(15, "allow-legacy-ws", prefix("/legacy-ws/")),
            managed(20, "AWSManagedRulesCommonRuleSet"),
            managed(21, "AWSManagedRulesKnownBadInputsRuleSet"),
            managed(22, "AWSManagedRulesSQLiRuleSet"),
            managed(23, "AWSManagedRulesLinuxRuleSet"),
            managed(24, "AWSManagedRulesAmazonIpReputationList"),
        ]
        if new:
            prio, action = new
            act = {"Count": {}} if action == "count" else {"Block": {"CustomResponse": {"ResponseCode": 403, "CustomResponseBodyKey": "brotli"}}}
            rules.append({"Name": RULE_NAME, "Priority": prio, "Action": act, "VisibilityConfig": vis(RULE_NAME),
                          "Statement": {"ByteMatchStatement": {"FieldToMatch": {"SingleHeader": {"Name": "content-encoding"}},
                           "PositionalConstraint": "CONTAINS", "SearchString": "br",
                           "TextTransformations": [{"Priority": 0, "Type": "LOWERCASE"}]}}})
        return sorted(rules, key=lambda r: r["Priority"])

    BODIES = {"gate": {"ContentType": "TEXT_PLAIN", "Content": "net035: blocked by lab IP gate"},
              "brotli": {"ContentType": "TEXT_PLAIN", "Content": "net035: blocked by block-brotli-request-body"}}

    def _waf(self):
        s = self.s
        if s.get("acl"):
            return
        step(f"AWS WAF (CLOUDFRONT): IP gate for {s['my_ip']}/32, customer rule order, logging")
        if not s.get("ipset_me"):
            cli(f"aws wafv2 create-ip-set --scope CLOUDFRONT --name net035-me --ip-address-version IPV4 --addresses {s['my_ip']}/32")
            ip = self.waf.create_ip_set(Name="net035-me", Scope="CLOUDFRONT", IPAddressVersion="IPV4", Addresses=[f"{s['my_ip']}/32"], Tags=TAGS)["Summary"]
            s["ipset_me"], s["ipset_me_id"] = ip["ARN"], ip["Id"]
            save(s)
        if not s.get("ipset_pentest"):
            ip = self.waf.create_ip_set(Name="net035-pentest", Scope="CLOUDFRONT", IPAddressVersion="IPV4", Addresses=["192.0.2.0/24"], Tags=TAGS)["Summary"]
            s["ipset_pentest"], s["ipset_pentest_id"] = ip["ARN"], ip["Id"]
            save(s)
        cli("aws wafv2 create-web-acl --scope CLOUDFRONT --name net035-acl --default-action Allow={} --rules file://rules.json")
        for i in range(10):
            try:
                acl = self.waf.create_web_acl(Name="net035-acl", Scope="CLOUDFRONT", DefaultAction={"Allow": {}}, Rules=self._rules(),
                                      CustomResponseBodies=self.BODIES, Tags=TAGS,
                                      VisibilityConfig={"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": "net035-acl"})["Summary"]
                break
            except ClientError as e:
                if e.response["Error"]["Code"] != "WAFUnavailableEntityException":
                    raise
                print(f"  … IP sets not available yet, retry {i+1}/10"); time.sleep(15)
        s["acl"], s["acl_id"] = acl["ARN"], acl["Id"]
        save(s)
        try:
            self.logs.create_log_group(logGroupName="aws-waf-logs-net035", tags={"Project": PROJECT})
        except ClientError as e:
            if e.response["Error"]["Code"] != "ResourceAlreadyExistsException":
                raise
        self.logs.put_retention_policy(logGroupName="aws-waf-logs-net035", retentionInDays=1)
        lg = f"arn:aws:logs:{REGION}:{self.sts.get_caller_identity()['Account']}:log-group:aws-waf-logs-net035"
        cli("aws wafv2 put-logging-configuration --logging-configuration ResourceArn=<acl>,LogDestinationConfigs=<log-group-arn>")
        retry(lambda: self.waf.put_logging_configuration(LoggingConfiguration={"ResourceArn": s["acl"], "LogDestinationConfigs": [lg]}), "WAF logging", tries=6)

    def _distribution(self):
        s = self.s
        if s.get("dist"):
            return
        step("CloudFront distribution: CachingDisabled + AllViewer, compress=false, all methods, web ACL attached")
        cli("aws cloudfront create-distribution-with-tags --distribution-config-with-tags file://dist.json")
        cfg = {"CallerReference": f"net035-{int(time.time())}", "Comment": "net035 lab", "Enabled": True,
               "Aliases": {"Quantity": 1, "Items": [s["fqdn"]]},
               "Origins": {"Quantity": 1, "Items": [{"Id": "NLBOrigin", "DomainName": s["nlb_dns"], "OriginPath": "",
                   "CustomHeaders": {"Quantity": 0}, "ConnectionAttempts": 3, "ConnectionTimeout": 10,
                   "OriginShield": {"Enabled": False},
                   "VpcOriginConfig": {"VpcOriginId": s["vpc_origin"], "OriginReadTimeout": 30, "OriginKeepaliveTimeout": 5}}]},
               "DefaultCacheBehavior": {"TargetOriginId": "NLBOrigin", "ViewerProtocolPolicy": "redirect-to-https",
                   "AllowedMethods": {"Quantity": 7, "Items": ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"],
                                      "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]}},
                   "Compress": False, "CachePolicyId": CACHING_DISABLED, "OriginRequestPolicyId": ALL_VIEWER},
               "ViewerCertificate": {"ACMCertificateArn": s["cert"], "SSLSupportMethod": "sni-only", "MinimumProtocolVersion": "TLSv1.2_2021"},
               "WebACLId": s["acl"], "PriceClass": "PriceClass_100", "HttpVersion": "http2"}
        d = self.cf.create_distribution_with_tags(DistributionConfigWithTags={"DistributionConfig": cfg, "Tags": {"Items": TAGS}})["Distribution"]
        s["dist"], s["dist_domain"] = d["Id"], d["DomainName"]
        save(s)
        print("  … waiting for Deployed (5-15 min)")
        self.cf.get_waiter("distribution_deployed").wait(Id=s["dist"], WaiterConfig={"Delay": 30, "MaxAttempts": 60})
        print("  ✓ distribution Deployed")

    def _dns(self):
        s = self.s
        step(f"Route 53 alias {s['fqdn']} → CloudFront")
        cli(f"aws route53 change-resource-record-sets --hosted-zone-id <zone> ... A ALIAS {s['dist_domain']}")
        self.r53.change_resource_record_sets(HostedZoneId=s["zone_id"], ChangeBatch={"Changes": [{"Action": "UPSERT",
            "ResourceRecordSet": {"Name": s["fqdn"], "Type": "A", "AliasTarget": {"HostedZoneId": CF_ZONE,
             "DNSName": s["dist_domain"], "EvaluateTargetHealth": False}}}]})

    def _wait_app(self):
        step("Waiting for the NLB target to be healthy (Node.js + certificate on the instance)")
        wait(lambda: self.elb.describe_target_health(TargetGroupArn=self.s["tg"])["TargetHealthDescriptions"][0]["TargetHealth"]["State"] == "healthy",
             "target healthy", timeout=1200)

    # ───────────────────────── status / rule ─────────────────────────
    def status(self):
        s = self.s
        if not s.get("vpc"):
            return print("Nothing deployed.")
        print(f"host            https://{s['fqdn']}  (gate: {s.get('my_ip')}/32)")
        if s.get("dist"):
            print("distribution   ", self.cf.get_distribution(Id=s["dist"])["Distribution"]["Status"])
        if s.get("vpc_origin"):
            print("vpc origin     ", self.cf.get_vpc_origin(Id=s["vpc_origin"])["VpcOrigin"]["Status"])
        if s.get("tg"):
            print("nlb target     ", self.elb.describe_target_health(TargetGroupArn=s["tg"])["TargetHealthDescriptions"][0]["TargetHealth"]["State"])
        if s.get("acl"):
            acl = self.waf.get_web_acl(Name="net035-acl", Scope="CLOUDFRONT", Id=s["acl_id"])["WebACL"]
            for r in acl["Rules"]:
                a = list((r.get("Action") or {"Managed": 0}).keys())[0] if r.get("Action") else "Managed"
                print(f"  P{r['Priority']:<3} {r['Name']:<40} {a}")
        cli("aws wafv2 get-web-acl --scope CLOUDFRONT --name net035-acl --id <id> --query 'WebACL.Rules[].{p:Priority,n:Name}' --output table")

    def rule(self, pos, action):
        s = self.s
        new = None if pos == "none" else (int(pos), action)
        acl = self.waf.get_web_acl(Name="net035-acl", Scope="CLOUDFRONT", Id=s["acl_id"])
        cur = next((r for r in acl["WebACL"]["Rules"] if r["Name"] == RULE_NAME), None)
        cur_state = None if not cur else (cur["Priority"], "count" if "Count" in cur["Action"] else "block")
        if cur_state == new:
            return
        print(f"  rule → {'removed' if not new else f'P{new[0]} {new[1]}'}")
        cli(f"aws wafv2 update-web-acl --scope CLOUDFRONT --name net035-acl --id <id> --lock-token <token> --rules file://rules-{pos}-{action}.json")
        self.waf.update_web_acl(Name="net035-acl", Scope="CLOUDFRONT", Id=s["acl_id"], LockToken=acl["LockToken"],
                                DefaultAction={"Allow": {}}, Rules=self._rules(new), CustomResponseBodies=self.BODIES,
                                VisibilityConfig={"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": "net035-acl"})
        self._pending_propagation = True

    # ───────────────────────── tests ─────────────────────────
    def req(self, path, body=None, headers=None, method=None):
        url = f"https://{self.s['fqdn']}{path}"
        h = {"User-Agent": "net035-lab-test/1.0", **(headers or {})}
        r = urllib.request.Request(url, data=body, headers=h, method=method or ("POST" if body is not None else "GET"))
        try:
            with urllib.request.urlopen(r, timeout=20, context=ssl.create_default_context()) as resp:
                txt = resp.read().decode()
                return resp.status, (json.loads(txt) if txt.startswith("{") else txt)
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()[:120]

    def stats(self):
        return self.req("/app/ui/__stats")[1]

    def until(self, fn, ok, desc, timeout=240):
        """WAF changes on a CLOUDFRONT web ACL take a short time to reach every edge: poll until the expected result."""
        t0 = time.time()
        while True:
            res = fn()
            if ok(res) or time.time() - t0 > timeout:
                return res
            time.sleep(10)

    def check(self, tid, title, res, cond, expect):
        status = "PASS" if cond else "FAIL"
        print(f"\n[{tid}] {title}\n  expected: {expect}\n  got:      {res[0]} {json.dumps(res[1]) if isinstance(res[1], dict) else res[1]}\n  → {status}")
        return cond

    def test(self, which):
        br = {"Content-Type": "application/json", "Content-Encoding": "br"}
        cli(f"curl -s -X POST https://{self.s['fqdn']}/app/api/assets -H 'Content-Encoding: br' --data-binary @payload.br")
        T = {}

        def t0():
            self.rule("none", None)
            r = self.until(lambda: self.req("/app/api/assets", PAYLOAD_JSON, {"Content-Type": "application/json"}), lambda r: r[0] == 200, "T0")
            return self.check("T0", "Uncompressed JSON to the Allow path", r, r[0] == 200 and isinstance(r[1], dict) and not r[1]["decoded"], "200, decoded=false")

        def t1():
            self.rule("none", None)
            r = self.until(lambda: self.req("/app/api/assets", PAYLOAD_BR, br), lambda r: r[0] == 200, "T1")
            ok = r[0] == 200 and isinstance(r[1], dict) and r[1]["decoded"] and r[1]["raw_bytes"] == len(PAYLOAD_BR)
            self.check("T1", "Brotli body to the Allow path (P10 allow-api-prefix terminates; managed rules never evaluate)", r, ok,
                       f"200, decoded=true, raw_bytes={len(PAYLOAD_BR)} (body unchanged through CloudFront and the NLB)")
            r = self.req("/app/ui/assets", PAYLOAD_BR, br)
            return ok and self.check("T1b", "Same body to a path with no Allow rule (5 managed rule groups evaluate it)", r,
                                     r[0] == 200 and isinstance(r[1], dict) and r[1]["decoded"], "200, decoded=true: no managed rule matches a Brotli body")

        def t2():
            self.rule("30", "block")
            r2 = self.until(lambda: self.req("/app/ui/assets", PAYLOAD_BR, br), lambda r: r[0] == 403, "T2 propagation")
            r = self.req("/app/api/assets", PAYLOAD_BR, br)
            a = self.check("T2", "Header rule at P30 (after the Allows), Block — Allow path", r,
                           r[0] == 200 and isinstance(r[1], dict) and r[1]["decoded"], "200, decoded=true: the Allow rule ends evaluation first")
            b = self.check("T2b", "Header rule at P30, Block — path with no Allow rule", r2, r2[0] == 403 and "brotli" in str(r2[1]), "403 from the brotli rule")
            return a and b

        def t3():
            self.rule("1", "count")
            r = self.until(lambda: self.req("/app/api/assets", PAYLOAD_BR, br), lambda r: r[0] == 200, "T3")
            time.sleep(5)
            end = int(time.time())
            sr = self.waf.get_sampled_requests(WebAclArn=self.s["acl"], RuleMetricName=RULE_NAME, Scope="CLOUDFRONT",
                                               TimeWindow={"StartTime": end - 900, "EndTime": end}, MaxItems=20).get("SampledRequests", [])
            cli("aws wafv2 get-sampled-requests --scope CLOUDFRONT --rule-metric-name block-brotli-request-body ...")
            print(f"  sampled requests for {RULE_NAME}: {[x['Action'] for x in sr][:5]} (sampling can lag a few minutes)")
            return self.check("T3", "Header rule at P1, Count", r, r[0] == 200 and isinstance(r[1], dict) and r[1]["decoded"],
                              "200, decoded=true: Count only adds a label and a metric")

        def t4():
            self.rule("1", "block")
            self.until(lambda: self.req("/app/api/assets", PAYLOAD_BR, br), lambda r: r[0] == 403, "T4 propagation")
            time.sleep(30)  # let every edge pick up the Block before measuring
            before = self.stats()
            r = None
            for _ in range(5):
                r = self.req("/app/api/assets", PAYLOAD_BR, br)
            after = self.stats()
            print(f"  origin decoder counter: before={before.get('brotli_decoded')} after={after.get('brotli_decoded')}")
            return self.check("T4", "Header rule at P1, Block — Allow path", r,
                              r[0] == 403 and "brotli" in str(r[1]) and before.get("brotli_decoded") == after.get("brotli_decoded"),
                              "403 from the brotli rule, origin decoder counter unchanged")

        def t5():
            self.rule("1", "block")
            ok = True
            for ce in ("BR", "gzip, br"):
                r = self.until(lambda: self.req("/app/api/assets", PAYLOAD_BR, {"Content-Encoding": ce}), lambda r: r[0] == 403, "T5")
                ok &= self.check("T5", f"Content-Encoding: {ce}", r, r[0] == 403, "403 (LOWERCASE + CONTAINS)")
            return ok

        def t6():
            self.rule("1", "block")
            r = self.req("/app/api/assets", headers={"Accept-Encoding": "br"})
            a = self.check("T6", "GET with Accept-Encoding: br", r, r[0] == 200, "200: the rule doesn't touch response compression")
            r = self.req("/app/api/assets", PAYLOAD_JSON, {"Content-Type": "application/json"})
            b = self.check("T6b", "Uncompressed JSON POST", r, r[0] == 200, "200: legitimate API traffic unaffected")
            return a and b

        def t7():
            r = self.req("/app/ui/info")
            if isinstance(r[1], dict):
                print(f"\n[T7] Origin runtime: Node.js {r[1]['node']} · Brotli {r[1]['brotli']} (fixed releases: 1.0.10, 1.1.1, 1.2.1)")
            return True

        def tg():
            s = self.s
            cmd = f"curl -s -o /dev/null -w '%{{http_code}} ' https://{s['fqdn']}/app/ui/x; curl -s https://{s['fqdn']}/app/ui/x"
            cli(f"aws ssm send-command --instance-ids <instance> --document-name AWS-RunShellScript --parameters commands=[\"{cmd}\"]")
            cid = self.ssm.send_command(InstanceIds=[s["instance"]], DocumentName="AWS-RunShellScript",
                                        Parameters={"commands": [cmd]})["Command"]["CommandId"]
            out = ""
            for _ in range(20):
                time.sleep(5)
                try:
                    inv = self.ssm.get_command_invocation(CommandId=cid, InstanceId=s["instance"])
                except ClientError:
                    continue
                if inv["Status"] in ("Success", "Failed"):
                    out = inv["StandardOutputContent"].strip(); break
            return self.check("G", "Anonymous client from another IP (the NAT gateway) hits the edge", (out[:3], out[4:]),
                              out.startswith("403") and "IP gate" in out, "403 from the lab IP gate")

        T = {"T0": t0, "T1": t1, "T2": t2, "T3": t3, "T4": t4, "T5": t5, "T6": t6, "T7": t7, "G": tg}
        sel = list(T) if which == "all" else [which.upper()]
        results = {k: T[k]() for k in sel}
        self.rule("1", "block")
        print("\nSummary:", " ".join(f"{k}={'PASS' if v else 'FAIL'}" for k, v in results.items()))
        print("Final rule state: P1 block (customer recommendation).")

    # ───────────────────────── teardown ─────────────────────────
    def teardown(self):
        s = self.s
        if not s:
            return print("Nothing to delete.")
        acct = self.sts.get_caller_identity()["Account"]
        if input(f"⚠️  Delete the net035 lab in account {acct}? Type 'net035' to confirm: ") != "net035":
            return print("Aborted.")
        if s.get("fqdn") and s.get("dist_domain"):
            step("Route 53 alias")
            retry(lambda: self.r53.change_resource_record_sets(HostedZoneId=s["zone_id"], ChangeBatch={"Changes": [{"Action": "DELETE",
                  "ResourceRecordSet": {"Name": s["fqdn"], "Type": "A", "AliasTarget": {"HostedZoneId": CF_ZONE,
                  "DNSName": s["dist_domain"], "EvaluateTargetHealth": False}}}]}), "alias", tries=1)
        if s.get("dist"):
            step("CloudFront distribution: disable, wait, delete")
            cli("aws cloudfront get-distribution-config / update-distribution Enabled=false / delete-distribution --if-match <etag>")
            try:
                d = self.cf.get_distribution_config(Id=s["dist"])
                cfg = d["DistributionConfig"]
                if cfg["Enabled"]:
                    cfg["Enabled"] = False
                    self.cf.update_distribution(Id=s["dist"], IfMatch=d["ETag"], DistributionConfig=cfg)
                self.cf.get_waiter("distribution_deployed").wait(Id=s["dist"], WaiterConfig={"Delay": 30, "MaxAttempts": 60})
                self.cf.delete_distribution(Id=s["dist"], IfMatch=self.cf.get_distribution(Id=s["dist"])["ETag"])
            except ClientError as e:
                if e.response["Error"]["Code"] != "NoSuchDistribution":
                    raise
            s.pop("dist"); save(s)
        if s.get("acl"):
            step("Web ACL, IP sets, log group")
            retry(lambda: self.waf.delete_logging_configuration(ResourceArn=s["acl"]), "logging", tries=2)
            retry(lambda: self.waf.delete_web_acl(Name="net035-acl", Scope="CLOUDFRONT", Id=s["acl_id"],
                  LockToken=self.waf.get_web_acl(Name="net035-acl", Scope="CLOUDFRONT", Id=s["acl_id"])["LockToken"]), "web ACL")
            for n, k in (("net035-me", "ipset_me_id"), ("net035-pentest", "ipset_pentest_id")):
                retry(lambda: self.waf.delete_ip_set(Name=n, Scope="CLOUDFRONT", Id=s[k],
                      LockToken=self.waf.get_ip_set(Name=n, Scope="CLOUDFRONT", Id=s[k])["LockToken"]), n)
            retry(lambda: self.logs.delete_log_group(logGroupName="aws-waf-logs-net035"), "log group", tries=1)
            s.pop("acl"); save(s)
        if s.get("vpc_origin"):
            step("VPC origin")
            def del_vo():
                self.cf.delete_vpc_origin(Id=s["vpc_origin"], IfMatch=self.cf.get_vpc_origin(Id=s["vpc_origin"])["ETag"])
            retry(del_vo, "VPC origin", tries=40, every=20)
            wait(lambda: not self._exists(lambda: self.cf.get_vpc_origin(Id=s["vpc_origin"])), "VPC origin deleted", timeout=1800, every=30)
            s.pop("vpc_origin"); save(s)
        if s.get("cert"):
            step("ACM certificate + validation record")
            retry(lambda: self.acm.delete_certificate(CertificateArn=s["cert"]), "certificate")
            rr = s.get("cert_rr")
            if rr:
                retry(lambda: self.r53.change_resource_record_sets(HostedZoneId=s["zone_id"], ChangeBatch={"Changes": [{"Action": "DELETE",
                      "ResourceRecordSet": {"Name": rr["Name"], "Type": rr["Type"], "TTL": 300, "ResourceRecords": [{"Value": rr["Value"]}]}}]}), "validation record", tries=1)
            s.pop("cert"); save(s)
        if s.get("nlb"):
            step("NLB + target group")
            retry(lambda: self.elb.delete_load_balancer(LoadBalancerArn=s["nlb"]), "NLB")
            self.elb.get_waiter("load_balancers_deleted").wait(LoadBalancerArns=[s["nlb"]])
            retry(lambda: self.elb.delete_target_group(TargetGroupArn=s["tg"]), "target group")
            s.pop("nlb"); save(s)
        if s.get("instance"):
            step("EC2 instance")
            retry(lambda: self.ec2.terminate_instances(InstanceIds=[s["instance"]]), "instance")
            self.ec2.get_waiter("instance_terminated").wait(InstanceIds=[s["instance"]])
            s.pop("instance"); save(s)
        if s.get("role"):
            step("IAM role and instance profile")
            retry(lambda: self.iam.remove_role_from_instance_profile(InstanceProfileName="net035-app", RoleName="net035-app"), "profile role", tries=1)
            retry(lambda: self.iam.delete_instance_profile(InstanceProfileName="net035-app"), "instance profile", tries=1)
            retry(lambda: self.iam.delete_role_policy(RoleName="net035-app", PolicyName="certbot-dns01"), "inline policy", tries=1)
            retry(lambda: self.iam.detach_role_policy(RoleName="net035-app", PolicyArn="arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"), "ssm policy", tries=1)
            retry(lambda: self.iam.delete_role(RoleName="net035-app"), "role", tries=1)
            s.pop("role"); save(s)
        if s.get("vpc"):
            step("NAT gateway, EIP, security groups, subnets, route tables, IGW, VPC")
            if s.get("nat"):
                retry(lambda: self.ec2.delete_nat_gateway(NatGatewayId=s["nat"]), "NAT")
                self.ec2.get_waiter("nat_gateway_deleted").wait(NatGatewayIds=[s["nat"]])
                retry(lambda: self.ec2.release_address(AllocationId=s["eip"]), "EIP")
            for g in self.ec2.describe_security_groups(Filters=[{"Name": "vpc-id", "Values": [s["vpc"]]}])["SecurityGroups"]:
                # CloudFront-VPCOrigins-Service-SG is service-managed: CloudFront removes it after the VPC origin is deleted
                if g["GroupName"] != "default" and not g["GroupName"].startswith("CloudFront-VPCOrigins-Service-SG"):
                    retry(lambda: self.ec2.delete_security_group(GroupId=g["GroupId"]), g["GroupName"], tries=40, every=20)
            for ex in s.get("bpa_excl", []):
                cli("aws ec2 delete-vpc-block-public-access-exclusion --exclusion-id <id>")
                retry(lambda: self.ec2.delete_vpc_block_public_access_exclusion(ExclusionId=ex), "BPA exclusion", tries=3)
            for sub in [s["sub_pub"]] + s["sub_priv"]:
                retry(lambda: self.ec2.delete_subnet(SubnetId=sub), sub, tries=20)
            for rt in s.get("rt", []):
                retry(lambda: self.ec2.delete_route_table(RouteTableId=rt), rt)
            retry(lambda: self.ec2.detach_internet_gateway(InternetGatewayId=s["igw"], VpcId=s["vpc"]), "IGW detach")
            retry(lambda: self.ec2.delete_internet_gateway(InternetGatewayId=s["igw"]), "IGW")
            retry(lambda: self.ec2.delete_vpc(VpcId=s["vpc"]), "VPC (waits for the CloudFront service SG to go)", tries=60, every=30)
        os.remove(STATE_FILE)
        print("\nTeardown complete.")

    @staticmethod
    def _exists(fn):
        try:
            fn(); return True
        except ClientError:
            return False


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--profile", required=True)
    p.add_argument("--domain", help="public Route 53 hosted zone in the lab account (deploy only)")
    p.add_argument("cmd", choices=["deploy", "status", "rule", "test", "teardown"])
    p.add_argument("args", nargs="*")
    a = p.parse_args()
    lab = Lab(a.profile, a.domain)
    if a.cmd == "deploy":
        if not lab.s.get("fqdn"):
            sys.exit("--domain is required for deploy")
        lab.deploy()
    elif a.cmd == "status":
        lab.status()
    elif a.cmd == "rule":
        lab.rule(a.args[0], a.args[1] if len(a.args) > 1 else "block")
    elif a.cmd == "test":
        lab.test(a.args[0] if a.args else "all")
    else:
        lab.teardown()


if __name__ == "__main__":
    main()
