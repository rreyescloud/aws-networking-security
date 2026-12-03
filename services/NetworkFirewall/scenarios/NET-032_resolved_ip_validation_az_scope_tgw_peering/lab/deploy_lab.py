#!/usr/bin/env python3
"""
NET-032 lab — resolved IP validation on a transit gateway-attached firewall, client behind a TGW peering.

    cli  10.41.0.0/16 (az2 + az3) ── tgw-cli ══ peering ══ tgw-fw ── srv 10.43.0.0/16 (az1/az2/az3, internal ALB)
    cli2 10.42.0.0/16 (az2) ───────────────────────────── tgw-fw            │
                                                           └── Network Firewall, TGW-attached, endpoints in az2 + az3

    tgw-fw route tables: rt-ingress (peering, cli2, srv): 0.0.0.0/0 -> firewall
                         rt-fw (firewall): 10.41/16 -> peering, 10.42/16 -> cli2, 10.43/16 -> srv
    PHZ example.com: app.example.com -> the three ALB IPs (one per AZ)
    Probes (Lambda): net032-cli-az2 (through the peering), net032-cli-az3 (resolver only),
                     net032-cli2-az2 (direct VPC attachment on the firewall's TGW, the control)

Usage (needs a boto3 that knows Route53ResolvedIPValidation, >= 1.44):
    python3 deploy_lab.py deploy   --profile <lab-profile> [--region us-west-2]
    python3 deploy_lab.py status   --profile <lab-profile>
    python3 deploy_lab.py test     --profile <lab-profile> [--probe net032-cli-az2]
    python3 deploy_lab.py teardown --profile <lab-profile>

Each step prints the equivalent AWS CLI command. Cost: about USD 1.1/hour
(2 firewall endpoints, 4 TGW attachments incl. peering, 1 ALB). Run teardown when you finish.
"""
import argparse
import io
import json
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

PREFIX = "net032"
TAGS = [{"Key": "Project", "Value": "NET-032"}]
HERE = Path(__file__).parent
STATE = HERE / "resources.json"
NAME = "app.example.com"
CIDR = {"cli": "10.41.0.0/16", "cli2": "10.42.0.0/16", "srv": "10.43.0.0/16"}
# subnet per logical zone (az1..az3 = the region's first three AZ IDs)
SUBNETS = {
    "cli": {"az2": "10.41.2.0/24", "az3": "10.41.3.0/24"},
    "cli2": {"az2": "10.42.2.0/24"},
    "srv": {"az1": "10.43.1.0/24", "az2": "10.43.2.0/24", "az3": "10.43.3.0/24"},
}
FW_AZ_IDS = ["az2", "az3"]
PROBES = {"net032-cli-az2": ("cli", "az2"), "net032-cli-az3": ("cli", "az3"), "net032-cli2-az2": ("cli2", "az2")}

RULES = f"""\
pass tls $HOME_NET any -> $SRV_NET 443 (tls.sni; content:"{NAME}"; nocase; startswith; endswith; aws_route_53_resolved_domain:"{NAME}"; msg:"sni + resolved {NAME}"; flow:to_server, established; sid:5010; rev:1;)
"""


def say(cmd):
    print(f"  $ {cmd}", flush=True)


def load():
    return json.loads(STATE.read_text()) if STATE.exists() else {}


def save(st):
    STATE.write_text(json.dumps(st, indent=2))


def tag_spec(rtype, name):
    return [{"ResourceType": rtype, "Tags": TAGS + [{"Key": "Name", "Value": f"{PREFIX}-{name}"}]}]


def wait(fn, ok, what, timeout=1800, every=15):
    t0 = time.time()
    while True:
        v = fn()
        if ok(v):
            return v
        if time.time() - t0 > timeout:
            raise TimeoutError(what)
        print(f"    waiting for {what} ({int(time.time() - t0)} s, now {v})", flush=True)
        time.sleep(every)


class Lab:
    def __init__(self, profile, region):
        self.s = boto3.Session(profile_name=profile, region_name=region)
        self.region = region
        self.ec2 = self.s.client("ec2")
        self.nfw = self.s.client("network-firewall")
        self.r53 = self.s.client("route53")
        self.r53r = self.s.client("route53resolver")
        self.elb = self.s.client("elbv2")
        self.acm = self.s.client("acm")
        self.iam = self.s.client("iam")
        self.lam = self.s.client("lambda")
        self.logs = self.s.client("logs")
        self.account = self.s.client("sts").get_caller_identity()["Account"]
        zones = sorted(self.ec2.describe_availability_zones(Filters=[{"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"], key=lambda z: z["ZoneId"])
        self.zid = {f"az{i + 1}": z["ZoneId"] for i, z in enumerate(zones[:3])}
        self.az = {z["ZoneId"]: z["ZoneName"] for z in zones}

    # ---------- deploy ----------
    def deploy(self):
        st = load()
        st.setdefault("vpc", {}), st.setdefault("subnet", {}), st.setdefault("attach", {})

        print("[1] VPCs and subnets")
        for k, cidr in CIDR.items():
            if k not in st["vpc"]:
                say(f"aws ec2 create-vpc --cidr-block {cidr}")
                v = self.ec2.create_vpc(CidrBlock=cidr, TagSpecifications=tag_spec("vpc", k))["Vpc"]["VpcId"]
                self.ec2.get_waiter("vpc_available").wait(VpcIds=[v])
                self.ec2.modify_vpc_attribute(VpcId=v, EnableDnsHostnames={"Value": True})
                st["vpc"][k] = v
                save(st)
            for azid, sc in SUBNETS[k].items():
                key = f"{k}:{azid}"
                if key not in st["subnet"]:
                    say(f"aws ec2 create-subnet --vpc-id {st['vpc'][k]} --cidr-block {sc} --availability-zone-id {self.zid[azid]}")
                    st["subnet"][key] = self.ec2.create_subnet(VpcId=st["vpc"][k], CidrBlock=sc, AvailabilityZoneId=self.zid[azid],
                                                               TagSpecifications=tag_spec("subnet", f"{k}-{azid}"))["Subnet"]["SubnetId"]
                    save(st)

        print("[2] Transit gateways (no default route table association/propagation)")
        for k in ("tgw-cli", "tgw-fw"):
            if k not in st:
                say(f"aws ec2 create-transit-gateway --options DefaultRouteTableAssociation=disable,DefaultRouteTablePropagation=disable")
                st[k] = self.ec2.create_transit_gateway(
                    Description=f"{PREFIX}-{k}",
                    Options={"DefaultRouteTableAssociation": "disable", "DefaultRouteTablePropagation": "disable", "DnsSupport": "enable"},
                    TagSpecifications=tag_spec("transit-gateway", k))["TransitGateway"]["TransitGatewayId"]
                save(st)
        for k in ("tgw-cli", "tgw-fw"):
            wait(lambda: self.ec2.describe_transit_gateways(TransitGatewayIds=[st[k]])["TransitGateways"][0]["State"],
                 lambda s: s == "available", k)

        print("[3] VPC attachments")
        spec = {"cli": ("tgw-cli", ["az2", "az3"]), "cli2": ("tgw-fw", ["az2"]),
                "srv": ("tgw-fw", ["az1", "az2", "az3"])}
        for k, (tgw, azs) in spec.items():
            if k not in st["attach"]:
                subs = [st["subnet"][f"{k}:{a}"] for a in azs]
                say(f"aws ec2 create-transit-gateway-vpc-attachment --transit-gateway-id {st[tgw]} --vpc-id {st['vpc'][k]} --subnet-ids {' '.join(subs)}")
                st["attach"][k] = self.ec2.create_transit_gateway_vpc_attachment(
                    TransitGatewayId=st[tgw], VpcId=st["vpc"][k], SubnetIds=subs,
                    TagSpecifications=tag_spec("transit-gateway-attachment", k))["TransitGatewayVpcAttachment"]["TransitGatewayAttachmentId"]
                save(st)

        print("[4] TGW peering tgw-cli <-> tgw-fw")
        if "peering" not in st["attach"]:
            say(f"aws ec2 create-transit-gateway-peering-attachment --transit-gateway-id {st['tgw-cli']} --peer-transit-gateway-id {st['tgw-fw']} --peer-account-id {self.account} --peer-region {self.region}")
            st["attach"]["peering"] = self.ec2.create_transit_gateway_peering_attachment(
                TransitGatewayId=st["tgw-cli"], PeerTransitGatewayId=st["tgw-fw"], PeerAccountId=self.account, PeerRegion=self.region,
                TagSpecifications=tag_spec("transit-gateway-attachment", "peering"))["TransitGatewayPeeringAttachment"]["TransitGatewayAttachmentId"]
            save(st)
        pid = st["attach"]["peering"]
        state = wait(lambda: self.ec2.describe_transit_gateway_peering_attachments(TransitGatewayAttachmentIds=[pid])["TransitGatewayPeeringAttachments"][0]["State"],
                     lambda s: s in ("pendingAcceptance", "available"), "peering pendingAcceptance")
        if "peering-fw" not in st["attach"]:
            # same-account peering: the accepter side (tgw-fw) has its own attachment ID
            acc = wait(lambda: [a for a in self.ec2.describe_transit_gateway_attachments(Filters=[
                {"Name": "transit-gateway-id", "Values": [st["tgw-fw"]]}, {"Name": "resource-type", "Values": ["peering"]}])["TransitGatewayAttachments"]
                if a["State"] not in ("deleted", "deleting", "failed", "rejected")], lambda x: x, "accepter-side peering attachment")
            st["attach"]["peering-fw"] = acc[0]["TransitGatewayAttachmentId"]
            save(st)
        acc_id = st["attach"]["peering-fw"]
        acc_state = self.ec2.describe_transit_gateway_attachments(TransitGatewayAttachmentIds=[acc_id])["TransitGatewayAttachments"][0]["State"]
        if acc_state == "pendingAcceptance":
            say(f"aws ec2 accept-transit-gateway-peering-attachment --transit-gateway-attachment-id {acc_id}")
            self.ec2.accept_transit_gateway_peering_attachment(TransitGatewayAttachmentId=acc_id)
        for k, aid in st["attach"].items():
            wait(lambda: self.ec2.describe_transit_gateway_attachments(TransitGatewayAttachmentIds=[aid])["TransitGatewayAttachments"][0]["State"],
                 lambda s: s == "available", f"attachment {k}")

        print("[5] DNS Firewall anchor rule group, associated with all three VPCs")
        if "frg" not in st:
            say("aws route53resolver create-firewall-rule-group --name net032-anchor")
            st["frg"] = self.r53r.create_firewall_rule_group(Name=f"{PREFIX}-anchor", CreatorRequestId=f"{PREFIX}-{time.time()}")["FirewallRuleGroup"]["Id"]
            save(st)
        st.setdefault("frg_assoc", {})
        for k in CIDR:
            if k not in st["frg_assoc"]:
                say(f"aws route53resolver associate-firewall-rule-group --firewall-rule-group-id {st['frg']} --vpc-id {st['vpc'][k]} --priority 101 --name {PREFIX}-{k}")
                st["frg_assoc"][k] = self.r53r.associate_firewall_rule_group(
                    CreatorRequestId=f"{PREFIX}-{k}-{time.time()}", FirewallRuleGroupId=st["frg"], VpcId=st["vpc"][k],
                    Priority=101, Name=f"{PREFIX}-{k}")["FirewallRuleGroupAssociation"]["Id"]
                save(st)

        print("[6] Network Firewall rule group + policy (resolved IP validation in ALERT)")
        if "rg_arn" not in st:
            say("aws network-firewall create-rule-group --rule-group-name net032-rg --type STATEFUL --capacity 100 --rule-group file://rg.json")
            st["rg_arn"] = self.nfw.create_rule_group(
                RuleGroupName=f"{PREFIX}-rg", Type="STATEFUL", Capacity=100, Tags=TAGS,
                RuleGroup={"RulesSource": {"RulesString": RULES},
                           "RuleVariables": {"IPSets": {"HOME_NET": {"Definition": [CIDR["cli"], CIDR["cli2"]]},
                                                        "SRV_NET": {"Definition": [CIDR["srv"]]}}},
                           "StatefulRuleOptions": {"RuleOrder": "STRICT_ORDER"}})["RuleGroupResponse"]["RuleGroupArn"]
            save(st)
        if "pol_arn" not in st:
            say("aws network-firewall create-firewall-policy --firewall-policy-name net032-pol --firewall-policy file://pol.json")
            st["pol_arn"] = self.nfw.create_firewall_policy(
                FirewallPolicyName=f"{PREFIX}-pol", Tags=TAGS,
                FirewallPolicy={
                    "StatelessDefaultActions": ["aws:forward_to_sfe"], "StatelessFragmentDefaultActions": ["aws:forward_to_sfe"],
                    "StatefulEngineOptions": {"RuleOrder": "STRICT_ORDER"},
                    "StatefulDefaultActions": ["aws:drop_established_app_layer_to_server", "aws:alert_established_app_layer_to_server"],
                    "StatefulRuleGroupReferences": [{"ResourceArn": st["rg_arn"], "Priority": 100}],
                    "Route53ResolvedIPValidation": {"Action": "ALERT", "DNSFirewallRuleGroupId": st["frg"],
                                                    "DNSExpiryExceptionPolicy": "CONTINUE",
                                                    "SourceIPRanges": [{"AddressDefinition": CIDR["cli"]}, {"AddressDefinition": CIDR["cli2"]}]}})["FirewallPolicyResponse"]["FirewallPolicyArn"]
            save(st)

        print("[7] Transit gateway-attached firewall in az2 + az3")
        if "fw_arn" not in st:
            maps = " ".join(f"AvailabilityZone={self.zid[a]}" for a in FW_AZ_IDS)
            say(f"aws network-firewall create-firewall --firewall-name net032-fw --firewall-policy-arn <pol-arn> --transit-gateway-id {st['tgw-fw']} --availability-zone-mappings {maps}")
            st["fw_arn"] = self.nfw.create_firewall(
                FirewallName=f"{PREFIX}-fw", FirewallPolicyArn=st["pol_arn"], TransitGatewayId=st["tgw-fw"],
                AvailabilityZoneMappings=[{"AvailabilityZone": self.zid[a]} for a in FW_AZ_IDS], Tags=TAGS)["Firewall"]["FirewallArn"]
            save(st)

        print("[8] Logging: FLOW + ALERT to CloudWatch Logs")
        for t in ("flow", "alert"):
            try:
                self.logs.create_log_group(logGroupName=f"/{PREFIX}/{t}", tags={"Project": "NET-032"})
                self.logs.put_retention_policy(logGroupName=f"/{PREFIX}/{t}", retentionInDays=3)
            except self.logs.exceptions.ResourceAlreadyExistsException:
                pass

        print("[9] Self-signed certificate in ACM, internal ALB in az1/az2/az3")
        if "cert_arn" not in st:
            with tempfile.TemporaryDirectory() as d:
                say(f"openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN={NAME} -addext subjectAltName=DNS:{NAME}")
                subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-subj", f"/CN={NAME}",
                                "-addext", f"subjectAltName=DNS:{NAME}", "-keyout", f"{d}/k", "-out", f"{d}/c"], check=True, capture_output=True)
                say("aws acm import-certificate --certificate fileb://c --private-key fileb://k")
                st["cert_arn"] = self.acm.import_certificate(Certificate=Path(f"{d}/c").read_bytes(), PrivateKey=Path(f"{d}/k").read_bytes(),
                                                             Tags=TAGS)["CertificateArn"]
            save(st)
        if "alb_sg" not in st:
            st["alb_sg"] = self.ec2.create_security_group(GroupName=f"{PREFIX}-alb", Description="NET-032 ALB", VpcId=st["vpc"]["srv"],
                                                          TagSpecifications=tag_spec("security-group", "alb"))["GroupId"]
            self.ec2.authorize_security_group_ingress(GroupId=st["alb_sg"], IpPermissions=[{
                "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                "IpRanges": [{"CidrIp": CIDR["cli"]}, {"CidrIp": CIDR["cli2"]}]}])
            save(st)
        if "alb_arn" not in st:
            subs = [st["subnet"][f"srv:{a}"] for a in SUBNETS["srv"]]
            say(f"aws elbv2 create-load-balancer --name net032-alb --scheme internal --subnets {' '.join(subs)}")
            st["alb_arn"] = self.elb.create_load_balancer(Name=f"{PREFIX}-alb", Scheme="internal", Subnets=subs,
                                                          SecurityGroups=[st["alb_sg"]], Tags=TAGS)["LoadBalancers"][0]["LoadBalancerArn"]
            save(st)
        if "listener" not in st:
            st["listener"] = self.elb.create_listener(
                LoadBalancerArn=st["alb_arn"], Protocol="HTTPS", Port=443, Certificates=[{"CertificateArn": st["cert_arn"]}],
                DefaultActions=[{"Type": "fixed-response", "FixedResponseConfig": {"StatusCode": "200", "ContentType": "text/plain", "MessageBody": "ok"}}])["Listeners"][0]["ListenerArn"]
            save(st)
        self.elb.get_waiter("load_balancer_available").wait(LoadBalancerArns=[st["alb_arn"]])

        print("[10] VPC routes and TGW route tables")
        self._routes(st)

        print("[11] Private hosted zone example.com: app.example.com -> the ALB IP in each AZ")
        ips = self._alb_ips(st)
        st["alb_ips"] = ips
        save(st)
        if "phz" not in st:
            say(f"aws route53 create-hosted-zone --name example.com --vpc VPCRegion={self.region},VPCId={st['vpc']['cli']} --hosted-zone-config PrivateZone=true")
            st["phz"] = self.r53.create_hosted_zone(Name="example.com", CallerReference=f"{PREFIX}-{time.time()}",
                                                    VPC={"VPCRegion": self.region, "VPCId": st["vpc"]["cli"]},
                                                    HostedZoneConfig={"PrivateZone": True, "Comment": "NET-032"})["HostedZone"]["Id"]
            for k in ("cli2", "srv"):
                self.r53.associate_vpc_with_hosted_zone(HostedZoneId=st["phz"], VPC={"VPCRegion": self.region, "VPCId": st["vpc"][k]})
            save(st)
        say(f"aws route53 change-resource-record-sets ... {NAME} A {' '.join(ips.values())} TTL 60")
        self.r53.change_resource_record_sets(HostedZoneId=st["phz"], ChangeBatch={"Changes": [{"Action": "UPSERT", "ResourceRecordSet": {
            "Name": NAME, "Type": "A", "TTL": 60, "ResourceRecords": [{"Value": ip} for ip in ips.values()]}}]})

        print("[12] Lambda probes")
        self._probes(st)

        print("[13] Wait for the firewall, then associate its TGW attachment and route through it")
        fw = wait(lambda: self.nfw.describe_firewall(FirewallArn=st["fw_arn"]),
                  lambda r: r["FirewallStatus"]["Status"] == "READY" and r["FirewallStatus"].get("TransitGatewayAttachmentSyncState", {}).get("AttachmentId"),
                  "firewall READY", every=30)
        st["attach"]["fw"] = fw["FirewallStatus"]["TransitGatewayAttachmentSyncState"]["AttachmentId"]
        save(st)
        self._fw_routes(st)
        say("aws network-firewall update-logging-configuration --firewall-arn <fw-arn> (FLOW + ALERT -> CloudWatch Logs)")
        for t, lt in (("flow", "FLOW"), ("alert", "ALERT")):
            cur = self.nfw.describe_logging_configuration(FirewallArn=st["fw_arn"]).get("LoggingConfiguration", {"LogDestinationConfigs": []})
            if any(c["LogType"] == lt for c in cur["LogDestinationConfigs"]):
                continue
            cur["LogDestinationConfigs"].append({"LogType": lt, "LogDestinationType": "CloudWatchLogs", "LogDestination": {"logGroup": f"/{PREFIX}/{t}"}})
            self.nfw.update_logging_configuration(FirewallArn=st["fw_arn"], LoggingConfiguration=cur)
        print("deploy done")
        self.status()

    def _routes(self, st):
        rt = {}
        for k in CIDR:
            rt[k] = self.ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [st["vpc"][k]]}, {"Name": "association.main", "Values": ["true"]}])["RouteTables"][0]["RouteTableId"]
        vpc_routes = {"cli": [(CIDR["srv"], "tgw-cli")], "cli2": [(CIDR["srv"], "tgw-fw")], "srv": [(CIDR["cli"], "tgw-fw"), (CIDR["cli2"], "tgw-fw")]}
        for k, routes in vpc_routes.items():
            for dst, tgw in routes:
                say(f"aws ec2 create-route --route-table-id {rt[k]} --destination-cidr-block {dst} --transit-gateway-id {st[tgw]}")
                try:
                    self.ec2.create_route(RouteTableId=rt[k], DestinationCidrBlock=dst, TransitGatewayId=st[tgw])
                except ClientError as e:
                    if "RouteAlreadyExists" not in str(e):
                        raise
        st.setdefault("tgw_rt", {})
        for name, tgw in (("cli", "tgw-cli"), ("ingress", "tgw-fw"), ("fw", "tgw-fw")):
            if name not in st["tgw_rt"]:
                st["tgw_rt"][name] = self.ec2.create_transit_gateway_route_table(
                    TransitGatewayId=st[tgw], TagSpecifications=tag_spec("transit-gateway-route-table", f"rt-{name}"))["TransitGatewayRouteTable"]["TransitGatewayRouteTableId"]
                save(st)
        for name in st["tgw_rt"]:
            wait(lambda: self.ec2.describe_transit_gateway_route_tables(TransitGatewayRouteTableIds=[st["tgw_rt"][name]])["TransitGatewayRouteTables"][0]["State"],
                 lambda s: s == "available", f"tgw rt {name}")
        # tgw-cli: client VPC + peering share one table
        self._assoc("cli", "cli", st)
        self._assoc("cli", "peering", st, tgw="tgw-cli")
        self._route("cli", CIDR["srv"], st["attach"]["peering"], st)
        self._route("cli", CIDR["cli"], st["attach"]["cli"], st)
        # tgw-fw ingress table: peering, cli2, srv (0.0.0.0/0 -> firewall is added after the firewall is READY)
        self._assoc("ingress", "peering-fw", st)
        self._assoc("ingress", "cli2", st)
        self._assoc("ingress", "srv", st)

    def _fw_routes(self, st):
        aid = st["attach"]["fw"]
        wait(lambda: self.ec2.describe_transit_gateway_attachments(TransitGatewayAttachmentIds=[aid])["TransitGatewayAttachments"][0]["State"],
             lambda s: s == "available", "firewall attachment available")
        a = self.ec2.describe_transit_gateway_attachments(TransitGatewayAttachmentIds=[aid])["TransitGatewayAttachments"][0]
        if a.get("Association", {}).get("TransitGatewayRouteTableId") not in (None, st["tgw_rt"]["fw"]):
            self.ec2.disassociate_transit_gateway_route_table(TransitGatewayRouteTableId=a["Association"]["TransitGatewayRouteTableId"], TransitGatewayAttachmentId=aid)
            time.sleep(20)
        self._assoc("fw", "fw", st)
        self._route("fw", CIDR["cli"], st["attach"]["peering-fw"], st)
        self._route("fw", CIDR["cli2"], st["attach"]["cli2"], st)
        self._route("fw", CIDR["srv"], st["attach"]["srv"], st)
        self._route("ingress", "0.0.0.0/0", st["attach"]["fw"], st)

    def _assoc(self, rtname, att, st, tgw=None):
        rtid, aid = st["tgw_rt"][rtname], st["attach"][att]
        cur = self.ec2.get_transit_gateway_route_table_associations(TransitGatewayRouteTableId=rtid)["Associations"]
        if any(a["TransitGatewayAttachmentId"] == aid for a in cur):
            return
        say(f"aws ec2 associate-transit-gateway-route-table --transit-gateway-route-table-id {rtid} --transit-gateway-attachment-id {aid}")
        self.ec2.associate_transit_gateway_route_table(TransitGatewayRouteTableId=rtid, TransitGatewayAttachmentId=aid)
        time.sleep(3)

    def _route(self, rtname, dst, aid, st):
        rtid = st["tgw_rt"][rtname]
        say(f"aws ec2 create-transit-gateway-route --transit-gateway-route-table-id {rtid} --destination-cidr-block {dst} --transit-gateway-attachment-id {aid}")
        try:
            self.ec2.create_transit_gateway_route(TransitGatewayRouteTableId=rtid, DestinationCidrBlock=dst, TransitGatewayAttachmentId=aid)
        except ClientError as e:
            if "RouteAlreadyExists" not in str(e) and "already exists" not in str(e):
                raise

    def _alb_ips(self, st):
        lb = self.elb.describe_load_balancers(LoadBalancerArns=[st["alb_arn"]])["LoadBalancers"][0]
        desc = "ELB " + lb["LoadBalancerArn"].split(":loadbalancer/")[1]
        enis = self.ec2.describe_network_interfaces(Filters=[{"Name": "description", "Values": [desc]}])["NetworkInterfaces"]
        sub2az = {v: k.split(":")[1] for k, v in st["subnet"].items()}
        return {sub2az[e["SubnetId"]]: e["PrivateIpAddress"] for e in enis}

    def _probes(self, st):
        if "role_arn" not in st:
            say("aws iam create-role --role-name net032-probe ... ; attach AWSLambdaVPCAccessExecutionRole")
            st["role_arn"] = self.iam.create_role(RoleName=f"{PREFIX}-probe", AssumeRolePolicyDocument=json.dumps({
                "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}),
                Tags=TAGS)["Role"]["Arn"]
            self.iam.attach_role_policy(RoleName=f"{PREFIX}-probe", PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole")
            save(st)
            time.sleep(15)
        st.setdefault("probe_sg", {})
        for k in ("cli", "cli2"):
            if k not in st["probe_sg"]:
                st["probe_sg"][k] = self.ec2.create_security_group(GroupName=f"{PREFIX}-probe-{k}", Description="NET-032 probe", VpcId=st["vpc"][k],
                                                                   TagSpecifications=tag_spec("security-group", f"probe-{k}"))["GroupId"]
                save(st)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.write(HERE / "lambda" / "probe.py", "probe.py")
        st.setdefault("probes", [])
        for fn, (vpc, azid) in PROBES.items():
            if fn in st["probes"]:
                continue
            say(f"aws lambda create-function --function-name {fn} --runtime python3.12 --handler probe.handler --vpc-config SubnetIds={st['subnet'][f'{vpc}:{azid}']},SecurityGroupIds={st['probe_sg'][vpc]}")
            for i in range(6):
                try:
                    self.lam.create_function(FunctionName=fn, Runtime="python3.12", Handler="probe.handler", Role=st["role_arn"], Timeout=180,
                                             Code={"ZipFile": buf.getvalue()}, Tags={"Project": "NET-032"},
                                             VpcConfig={"SubnetIds": [st["subnet"][f"{vpc}:{azid}"]], "SecurityGroupIds": [st["probe_sg"][vpc]]})
                    break
                except ClientError as e:
                    if "role" in str(e).lower() and i < 5:
                        time.sleep(10)
                        continue
                    raise
            st["probes"].append(fn)
            save(st)
        for fn in st["probes"]:
            self.lam.get_waiter("function_active_v2").wait(FunctionName=fn)

    # ---------- status / test ----------
    def status(self):
        st = load()
        if not st:
            print("no state")
            return
        if "fw_arn" in st:
            fs = self.nfw.describe_firewall(FirewallArn=st["fw_arn"])["FirewallStatus"]
            print("firewall:", fs["Status"], fs.get("ConfigurationSyncStateSummary"), fs.get("TransitGatewayAttachmentSyncState"))
        print("alb ips:", st.get("alb_ips"))
        print("probes:", st.get("probes"))

    def invoke(self, fn, payload):
        r = self.lam.invoke(FunctionName=fn, Payload=json.dumps(payload).encode())
        return json.loads(r["Payload"].read())

    def test(self, probe, n):
        st = load()
        ips = st["alb_ips"]
        say(f"aws lambda invoke --function-name {probe} --payload '{{\"action\":\"tls\",\"n\":{n}}}' out.json")
        out = self.invoke(probe, {"action": "tls", "name": NAME, "ips": [ips[a] for a in sorted(ips)], "n": n})
        az_of = {v: k for k, v in ips.items()}
        print(f"{probe} resolved={out.get('resolved')} at {out.get('ts')}")
        for ip, r in out.get("tls", {}).items():
            print(f"  dest {az_of.get(ip)} {ip}: {r['ok']}/{r['n']} {r['errors']}")
        return out

    # ---------- teardown ----------
    def teardown(self):
        st = load()

        def q(fn, *a, **k):
            try:
                fn(*a, **k)
            except ClientError as e:
                print("   ignore:", e.response["Error"]["Code"])

        for fn in st.get("probes", []):
            say(f"aws lambda delete-function --function-name {fn}")
            q(self.lam.delete_function, FunctionName=fn)
        if "fw_arn" in st and self._fw_exists(st["fw_arn"]):
            # a firewall with a logging configuration can't be deleted: remove destinations one at a time
            for _ in range(3):
                cur = self.nfw.describe_logging_configuration(FirewallArn=st["fw_arn"]).get("LoggingConfiguration") or {"LogDestinationConfigs": []}
                if not cur["LogDestinationConfigs"]:
                    break
                cur["LogDestinationConfigs"] = cur["LogDestinationConfigs"][1:]
                say("aws network-firewall update-logging-configuration --firewall-arn <fw-arn> (remove one destination)")
                self.nfw.update_logging_configuration(FirewallArn=st["fw_arn"], LoggingConfiguration=cur)
                time.sleep(5)
            say("aws network-firewall delete-firewall --firewall-arn <fw-arn>")
            q(self.nfw.delete_firewall, FirewallArn=st["fw_arn"])
        if "phz" in st:
            for k in ("cli2", "srv"):
                q(self.r53.disassociate_vpc_from_hosted_zone, HostedZoneId=st["phz"], VPC={"VPCRegion": self.region, "VPCId": st["vpc"][k]})
            try:
                recs = self.r53.list_resource_record_sets(HostedZoneId=st["phz"])["ResourceRecordSets"]
                dels = [{"Action": "DELETE", "ResourceRecordSet": r} for r in recs if r["Type"] not in ("NS", "SOA")]
                if dels:
                    self.r53.change_resource_record_sets(HostedZoneId=st["phz"], ChangeBatch={"Changes": dels})
            except ClientError as e:
                print("   ignore:", e.response["Error"]["Code"])
            q(self.r53.delete_hosted_zone, Id=st["phz"])
        if "alb_arn" in st:
            say("aws elbv2 delete-load-balancer --load-balancer-arn <alb-arn>")
            q(self.elb.delete_load_balancer, LoadBalancerArn=st["alb_arn"])
            try:
                self.elb.get_waiter("load_balancers_deleted").wait(LoadBalancerArns=[st["alb_arn"]])
            except Exception:  # noqa: BLE001
                pass
        if "qlog_config" in st:  # Resolver query logging, added for the test runs
            say("aws route53resolver disassociate-resolver-query-log-config ... ; delete-resolver-query-log-config")
            for v in st["vpc"].values():
                q(self.r53r.disassociate_resolver_query_log_config, ResolverQueryLogConfigId=st["qlog_config"], ResourceId=v)
            for _ in range(30):
                left = self.r53r.list_resolver_query_log_config_associations(
                    Filters=[{"Name": "ResolverQueryLogConfigId", "Values": [st["qlog_config"]]}])["ResolverQueryLogConfigAssociations"]
                if not left:
                    break
                time.sleep(10)
            q(self.r53r.delete_resolver_query_log_config, ResolverQueryLogConfigId=st["qlog_config"])
        for k, a in st.get("frg_assoc", {}).items():
            say(f"aws route53resolver disassociate-firewall-rule-group --firewall-rule-group-association-id {a}")
            q(self.r53r.disassociate_firewall_rule_group, FirewallRuleGroupAssociationId=a)
        if "fw_arn" in st:
            wait(lambda: self._fw_exists(st["fw_arn"]), lambda x: not x, "firewall deleted", every=30)
        if "pol_arn" in st:
            say("aws network-firewall delete-firewall-policy --firewall-policy-name net032-pol")
            q(self.nfw.delete_firewall_policy, FirewallPolicyArn=st["pol_arn"])
        if "rg_arn" in st:
            time.sleep(10)
            say("aws network-firewall delete-rule-group --rule-group-name net032-rg --type STATEFUL")
            q(self.nfw.delete_rule_group, RuleGroupArn=st["rg_arn"])
        if "cert_arn" in st:
            for i in range(10):
                try:
                    self.acm.delete_certificate(CertificateArn=st["cert_arn"])
                    break
                except ClientError as e:
                    if "ResourceInUse" in str(e):
                        time.sleep(15)
                        continue
                    print("   ignore:", e.response["Error"]["Code"])
                    break
        if "frg" in st:
            for i in range(20):
                try:
                    self.r53r.delete_firewall_rule_group(FirewallRuleGroupId=st["frg"])
                    break
                except ClientError as e:
                    if i < 19 and ("association" in str(e).lower() or "Conflict" in str(e)):
                        time.sleep(15)
                        continue
                    print("   ignore:", e.response["Error"]["Code"])
                    break
        for k, aid in st.get("attach", {}).items():
            if k in ("fw", "peering-fw"):
                continue
            say(f"aws ec2 delete-transit-gateway-{'peering' if k == 'peering' else 'vpc'}-attachment --transit-gateway-attachment-id {aid}")
            q(self.ec2.delete_transit_gateway_peering_attachment if k == "peering" else self.ec2.delete_transit_gateway_vpc_attachment,
              TransitGatewayAttachmentId=aid)
        for k, aid in st.get("attach", {}).items():
            if k in ("fw", "peering-fw"):
                continue
            try:
                wait(lambda: self.ec2.describe_transit_gateway_attachments(TransitGatewayAttachmentIds=[aid])["TransitGatewayAttachments"][0]["State"],
                     lambda s: s in ("deleted",), f"attachment {k} deleted")
            except (ClientError, IndexError):
                pass
        for name, rtid in st.get("tgw_rt", {}).items():
            q(self.ec2.delete_transit_gateway_route_table, TransitGatewayRouteTableId=rtid)
        for k in ("tgw-cli", "tgw-fw"):
            if k in st:
                say(f"aws ec2 delete-transit-gateway --transit-gateway-id {st[k]}")
                for i in range(20):
                    try:
                        self.ec2.delete_transit_gateway(TransitGatewayId=st[k])
                        break
                    except ClientError as e:
                        if i < 19 and "IncorrectState" in str(e):
                            time.sleep(20)
                            continue
                        print("   ignore:", e.response["Error"]["Code"])
                        break
        # Lambda ENIs take a while to go away; retry SG/subnet/VPC deletion
        for i in range(40):
            left = 0
            for sg in list(st.get("probe_sg", {}).values()) + ([st["alb_sg"]] if "alb_sg" in st else []):
                try:
                    self.ec2.delete_security_group(GroupId=sg)
                except ClientError as e:
                    if "NotFound" not in str(e):
                        left += 1
            for sid in st.get("subnet", {}).values():
                try:
                    self.ec2.delete_subnet(SubnetId=sid)
                except ClientError as e:
                    if "NotFound" not in str(e):
                        left += 1
            for v in st.get("vpc", {}).values():
                try:
                    self.ec2.delete_vpc(VpcId=v)
                except ClientError as e:
                    if "NotFound" not in str(e):
                        left += 1
            if not left:
                break
            print(f"    waiting for ENIs to release ({left} left)")
            time.sleep(30)
        if "role_arn" in st:
            q(self.iam.detach_role_policy, RoleName=f"{PREFIX}-probe", PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole")
            q(self.iam.delete_role, RoleName=f"{PREFIX}-probe")
        for t in ("flow", "alert", "dns"):
            q(self.logs.delete_log_group, logGroupName=f"/{PREFIX}/{t}")
        STATE.rename(STATE.with_name(STATE.stem + ".torn-down.json"))
        print("teardown done")

    def _fw_exists(self, arn):
        try:
            self.nfw.describe_firewall(FirewallArn=arn)
            return True
        except ClientError:
            return False


def main():
    p = argparse.ArgumentParser()
    p.add_argument("cmd", choices=["deploy", "status", "test", "teardown"])
    p.add_argument("--profile", required=True)
    p.add_argument("--region", default="us-west-2")
    p.add_argument("--probe", default=None, help="probe Lambda name (default: <prefix>-cli-az2)")
    p.add_argument("--prefix", default="net032", help="name prefix for every resource (use a new one to start a fresh lab)")
    p.add_argument("-n", type=int, default=10)
    a = p.parse_args()
    global PREFIX, STATE, PROBES
    if a.prefix != PREFIX:
        PROBES = {k.replace(PREFIX, a.prefix, 1): v for k, v in PROBES.items()}
        PREFIX = a.prefix
        STATE = HERE / f"resources.{PREFIX}.{a.region}.json"
    a.probe = a.probe or f"{PREFIX}-cli-az2"
    lab = Lab(a.profile, a.region)
    if a.cmd == "deploy":
        lab.deploy()
    elif a.cmd == "status":
        lab.status()
    elif a.cmd == "test":
        lab.test(a.probe, a.n)
    else:
        if input("Type 'teardown' to delete every NET-032 lab resource: ") != "teardown":
            sys.exit("aborted")
        lab.teardown()


if __name__ == "__main__":
    main()
