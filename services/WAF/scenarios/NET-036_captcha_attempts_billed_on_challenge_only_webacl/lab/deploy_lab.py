#!/usr/bin/env python3
"""NET-036 lab — CAPTCHA attempts metered on a web ACL that only uses the Challenge action.

Reproduces the AWS side of the scenario:
  client ─► CloudFront (alias, ACM cert, redirect-to-https, SNI-only)
         ─► web ACL CLOUDFRONT
              P0   lab IP gate (Block everything that is not your /32, custom header x-lab-gate)
              P30  fix rule: Block a "bot profile" (User-Agent + path) before the Challenge  [only in T4]
              P45  CHAL_HTML: Challenge on /app/ HTML pages, immunity 28800 s
              P50  CAPT_ACTION: CAPTCHA on /captcha-action/ (comparison, only in T5)
              P90  Bot Control TARGETED, Count, scope-down that never matches (only to get the
                   application integration URL that the JavaScript SDKs need)
              default Allow
         ─► S3 origin (private bucket, Origin Access Control, Block Public Access on)

No third-party solver is used or emulated. CAPTCHA attempts in T2 come from the official
AWS WAF CAPTCHA JavaScript API on a page of the lab domain.

Commands:
  deploy                 build everything (~15 min, CloudFront is slow)
  status                 resources, rules, integration URLs
  test T0|T1|T3|T4|T5|all   automated tests (T2 and the browser part of T5 are manual)
  metrics [hours]        CaptchaRequests / CaptchasAttempted / ChallengeRequests / ChallengesAttempted
  teardown               delete everything in reverse order (asks to type net036)

Usage:
  python3 deploy_lab.py --profile lab --domain example.com deploy
State is kept outside the repository, in ~/.net036-state.json.
"""
import argparse, io, json, os, re, shutil, subprocess, sys, tempfile, time, urllib.request, urllib.error, ssl, zipfile
import boto3
from botocore.exceptions import ClientError

PROJECT = "net036"
REGION = "us-east-1"
STATE_FILE = os.path.expanduser("~/.net036-state.json")
TAGS = [{"Key": "Project", "Value": PROJECT}]
CACHING_DISABLED = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
CF_ZONE = "Z2FDTNDATAQYW2"
ACL = "net036-acl"
BOT_UA = "net036-bot/1.0"
CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
VIS = lambda m: {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": m}
TX = [{"Priority": 0, "Type": "NONE"}]


# ───────────────────────── helpers ─────────────────────────
def cli(cmd):
    print(f"  $ {cmd}")

def step(msg):
    print(f"\n▶ {msg}")

def load():
    return json.load(open(STATE_FILE)) if os.path.exists(STATE_FILE) else {}

def save(s):
    json.dump(s, open(STATE_FILE, "w"), indent=1)

def retry(fn, desc, tries=20, every=15, gone=("NoSuchEntity", "NotFound", "ResourceNotFoundException", "WAFNonexistentItemException",
          "NoSuchDistribution", "NoSuchOriginAccessControl", "NoSuchBucket", "NoSuchHostedZone", "InvalidChangeBatch")):
    for i in range(tries):
        try:
            return fn()
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in gone:
                print(f"  · {desc}: already gone ({code})")
                return None
            print(f"  … {desc}: {code}, retry {i+1}/{tries}")
            time.sleep(every)
    print(f"  ✗ {desc}: gave up, delete it by hand")

def bs(x):
    return {"ByteMatchStatement": x}


class Lab:
    def __init__(self, profile, domain=None):
        self.sess = boto3.Session(profile_name=profile, region_name=REGION)
        c = self.sess.client
        self.cf, self.waf, self.r53, self.logs, self.acm = c("cloudfront"), c("wafv2"), c("route53"), c("logs"), c("acm")
        self.s3, self.iam, self.lam, self.sts, self.cw = c("s3"), c("iam"), c("lambda"), c("sts"), c("cloudwatch")
        self.profile = profile
        self.s = load()
        if domain:
            self.s["domain"] = domain.rstrip(".")
            self.s["fqdn"] = f"{PROJECT}.{self.s['domain']}"
            save(self.s)

    # ───────────────────────── web ACL rules ─────────────────────────
    BODIES = {"gate": {"ContentType": "TEXT_PLAIN", "Content": "net036 lab gate: your IP is not allowed"},
              "fix": {"ContentType": "TEXT_PLAIN", "Content": "net036 fix rule: blocked before the Challenge"}}

    def _rules(self, fix=False, captcha=False, ja4=None, rate=False):
        s = self.s
        r = [{"Name": "lab-gate", "Priority": 0,
              "Statement": {"NotStatement": {"Statement": {"IPSetReferenceStatement": {"ARN": s["ipset"]}}}},
              "Action": {"Block": {"CustomResponse": {"ResponseCode": 403, "CustomResponseBodyKey": "gate",
                         "ResponseHeaders": [{"Name": "x-lab-gate", "Value": PROJECT}]}}},
              "VisibilityConfig": VIS("lab-gate")}]
        if fix:
            r.append({"Name": "BLOCK_BOT_PROFILE_BEFORE_CHALLENGE", "Priority": 30,
                      "Statement": {"AndStatement": {"Statements": [
                          bs({"SearchString": BOT_UA, "FieldToMatch": {"SingleHeader": {"Name": "user-agent"}}, "TextTransformations": TX, "PositionalConstraint": "EXACTLY"}),
                          bs({"SearchString": "/app/", "FieldToMatch": {"UriPath": {}}, "TextTransformations": TX, "PositionalConstraint": "STARTS_WITH"})]}},
                      "Action": {"Block": {"CustomResponse": {"ResponseCode": 403, "CustomResponseBodyKey": "fix",
                                 "ResponseHeaders": [{"Name": "x-lab-fix", "Value": PROJECT}]}}},
                      "VisibilityConfig": VIS("BLOCK_BOT_PROFILE_BEFORE_CHALLENGE")})
        if ja4:
            r.append({"Name": "BLOCK_JA4_PATH_BEFORE_CHALLENGE", "Priority": 31,
                      "Statement": {"AndStatement": {"Statements": [
                          bs({"SearchString": ja4, "FieldToMatch": {"JA4Fingerprint": {"FallbackBehavior": "NO_MATCH"}}, "TextTransformations": TX, "PositionalConstraint": "EXACTLY"}),
                          bs({"SearchString": "/app/", "FieldToMatch": {"UriPath": {}}, "TextTransformations": TX, "PositionalConstraint": "STARTS_WITH"})]}},
                      "Action": {"Block": {"CustomResponse": {"ResponseCode": 403, "CustomResponseBodyKey": "fix",
                                 "ResponseHeaders": [{"Name": "x-lab-fix", "Value": "ja4"}]}}},
                      "VisibilityConfig": VIS("BLOCK_JA4_PATH_BEFORE_CHALLENGE")})
        if rate:
            r.append({"Name": "RATE_JA4_APP", "Priority": 35,
                      "Statement": {"RateBasedStatement": {"Limit": 10, "EvaluationWindowSec": 60, "AggregateKeyType": "CUSTOM_KEYS",
                          "CustomKeys": [{"JA4Fingerprint": {"FallbackBehavior": "MATCH"}}],
                          "ScopeDownStatement": bs({"SearchString": "/app/", "FieldToMatch": {"UriPath": {}}, "TextTransformations": TX, "PositionalConstraint": "STARTS_WITH"})}},
                      "Action": {"Block": {"CustomResponse": {"ResponseCode": 403, "CustomResponseBodyKey": "fix",
                                 "ResponseHeaders": [{"Name": "x-lab-fix", "Value": "rate-ja4"}]}}},
                      "VisibilityConfig": VIS("RATE_JA4_APP")})
        r.append({"Name": "CHAL_HTML", "Priority": 45,
                  "Statement": {"AndStatement": {"Statements": [
                      bs({"SearchString": "/app/", "FieldToMatch": {"UriPath": {}}, "TextTransformations": TX, "PositionalConstraint": "STARTS_WITH"}),
                      bs({"SearchString": "text/html", "FieldToMatch": {"SingleHeader": {"Name": "accept"}}, "TextTransformations": [{"Priority": 0, "Type": "LOWERCASE"}], "PositionalConstraint": "CONTAINS"})]}},
                  "Action": {"Challenge": {}}, "ChallengeConfig": {"ImmunityTimeProperty": {"ImmunityTime": 28800}},
                  "VisibilityConfig": VIS("CHAL_HTML")})
        if captcha:
            r.append({"Name": "CAPT_ACTION", "Priority": 50,
                      "Statement": bs({"SearchString": "/captcha-action/", "FieldToMatch": {"UriPath": {}}, "TextTransformations": TX, "PositionalConstraint": "STARTS_WITH"}),
                      "Action": {"Captcha": {}}, "VisibilityConfig": VIS("CAPT_ACTION")})
        r.append({"Name": "BotControl-integration-url-only", "Priority": 90, "OverrideAction": {"Count": {}},
                  "Statement": {"ManagedRuleGroupStatement": {"VendorName": "AWS", "Name": "AWSManagedRulesBotControlRuleSet",
                      "ManagedRuleGroupConfigs": [{"AWSManagedRulesBotControlRuleSet": {"InspectionLevel": "TARGETED", "EnableMachineLearning": False}}],
                      "ScopeDownStatement": bs({"SearchString": "/__never__/", "FieldToMatch": {"UriPath": {}}, "TextTransformations": TX, "PositionalConstraint": "STARTS_WITH"})}},
                  "VisibilityConfig": VIS("BotControl-integration-url-only")})
        return r

    def set_rules(self, fix=False, captcha=False, ja4=None, rate=False):
        s = self.s
        acl = self.waf.get_web_acl(Name=ACL, Scope="CLOUDFRONT", Id=s["acl_id"])
        names = {r["Name"] for r in acl["WebACL"]["Rules"]}
        if (("BLOCK_BOT_PROFILE_BEFORE_CHALLENGE" in names) == fix and ("CAPT_ACTION" in names) == captcha
                and ("BLOCK_JA4_PATH_BEFORE_CHALLENGE" in names) == bool(ja4) and ("RATE_JA4_APP" in names) == rate):
            return False
        print(f"  rules → fix={'on' if fix else 'off'} captcha-action={'on' if captcha else 'off'} ja4={'on' if ja4 else 'off'} rate-ja4={'on' if rate else 'off'}")
        cli(f"aws wafv2 update-web-acl --scope CLOUDFRONT --name {ACL} --id <id> --lock-token <token> --rules file://rules.json "
            "--default-action Allow={} --challenge-config ImmunityTimeProperty={ImmunityTime=28800} ...")
        self.waf.update_web_acl(Name=ACL, Scope="CLOUDFRONT", Id=s["acl_id"], LockToken=acl["LockToken"], DefaultAction={"Allow": {}},
                                Rules=self._rules(fix, captcha, ja4, rate), CustomResponseBodies=self.BODIES, VisibilityConfig=VIS(ACL),
                                ChallengeConfig={"ImmunityTimeProperty": {"ImmunityTime": 28800}})
        return True

    # ───────────────────────── deploy ─────────────────────────
    def deploy(self):
        s = self.s
        s["account"] = self.sts.get_caller_identity()["Account"]
        print(f"Account {s['account']} · Region {REGION} · host {s['fqdn']}")
        zones = self.r53.list_hosted_zones_by_name(DNSName=s["domain"])["HostedZones"]
        zone = next((z for z in zones if z["Name"].rstrip(".") == s["domain"] and not z["Config"]["PrivateZone"]), None)
        if not zone:
            sys.exit(f"No public hosted zone for {s['domain']}")
        s["zone_id"] = zone["Id"].split("/")[-1]
        s["my_ip"] = urllib.request.urlopen("https://checkip.amazonaws.com").read().decode().strip()
        s["bucket"] = f"{PROJECT}-origin-{s['account']}"
        save(s)
        self._bucket()          # empty, private
        self._acm()
        self._waf()             # the gate exists before the distribution
        self._distribution()
        self._bucket_policy()
        self._dns()
        self._probe()
        self._verify_gate()     # anonymous denial observed before any content is uploaded
        self._api_key()
        self._content()
        print(f"\nDeployed. Next: python3 {sys.argv[0]} --profile {self.profile} test all")

    def _bucket(self):
        s = self.s
        if s.get("bucket_ok"):
            return
        step(f"S3 origin bucket {s['bucket']} (private, Block Public Access on, empty)")
        cli(f"aws s3api create-bucket --bucket {s['bucket']}")
        try:
            self.s3.create_bucket(Bucket=s["bucket"])
        except ClientError as e:
            if e.response["Error"]["Code"] != "BucketAlreadyOwnedByYou":
                raise
        cli(f"aws s3api put-public-access-block --bucket {s['bucket']} --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true")
        self.s3.put_public_access_block(Bucket=s["bucket"], PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
        self.s3.put_bucket_tagging(Bucket=s["bucket"], Tagging={"TagSet": TAGS})
        s["bucket_ok"] = True
        save(s)

    def _acm(self):
        s = self.s
        if s.get("cert_issued"):
            return
        step(f"ACM certificate for {s['fqdn']} (DNS validation)")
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

    def _waf(self):
        s = self.s
        if s.get("acl"):
            return
        step(f"AWS WAF (CLOUDFRONT): IP gate {s['my_ip']}/32 + Challenge-only rule set")
        if not s.get("ipset"):
            cli(f"aws wafv2 create-ip-set --scope CLOUDFRONT --name {PROJECT}-me --ip-address-version IPV4 --addresses {s['my_ip']}/32")
            ip = self.waf.create_ip_set(Name=f"{PROJECT}-me", Scope="CLOUDFRONT", IPAddressVersion="IPV4", Addresses=[f"{s['my_ip']}/32"], Tags=TAGS)["Summary"]
            s["ipset"], s["ipset_id"] = ip["ARN"], ip["Id"]
            save(s)
        cli(f"aws wafv2 create-web-acl --scope CLOUDFRONT --name {ACL} --default-action Allow={{}} --rules file://rules.json "
            "--challenge-config ImmunityTimeProperty={ImmunityTime=28800}")
        for i in range(10):
            try:
                acl = self.waf.create_web_acl(Name=ACL, Scope="CLOUDFRONT", DefaultAction={"Allow": {}}, Rules=self._rules(),
                                              CustomResponseBodies=self.BODIES, Tags=TAGS, VisibilityConfig=VIS(ACL),
                                              ChallengeConfig={"ImmunityTimeProperty": {"ImmunityTime": 28800}})["Summary"]
                break
            except ClientError as e:
                if e.response["Error"]["Code"] != "WAFUnavailableEntityException":
                    raise
                print(f"  … IP set not available yet, retry {i+1}/10"); time.sleep(15)
        s["acl"], s["acl_id"] = acl["ARN"], acl["Id"]
        save(s)
        try:
            self.logs.create_log_group(logGroupName=f"aws-waf-logs-{PROJECT}", tags={"Project": PROJECT})
        except ClientError as e:
            if e.response["Error"]["Code"] != "ResourceAlreadyExistsException":
                raise
        self.logs.put_retention_policy(logGroupName=f"aws-waf-logs-{PROJECT}", retentionInDays=1)
        lg = f"arn:aws:logs:{REGION}:{s['account']}:log-group:aws-waf-logs-{PROJECT}"
        cli("aws wafv2 put-logging-configuration --logging-configuration ResourceArn=<acl>,LogDestinationConfigs=<log-group-arn>")
        retry(lambda: self.waf.put_logging_configuration(LoggingConfiguration={"ResourceArn": s["acl"], "LogDestinationConfigs": [lg]}), "WAF logging", tries=6)

    def _distribution(self):
        s = self.s
        if s.get("dist"):
            return
        step("CloudFront: Origin Access Control + distribution (S3 origin, redirect-to-https, web ACL attached)")
        if not s.get("oac"):
            cli(f"aws cloudfront create-origin-access-control --origin-access-control-config Name={PROJECT}-oac,SigningProtocol=sigv4,SigningBehavior=always,OriginAccessControlOriginType=s3")
            s["oac"] = self.cf.create_origin_access_control(OriginAccessControlConfig={"Name": f"{PROJECT}-oac", "SigningProtocol": "sigv4",
                "SigningBehavior": "always", "OriginAccessControlOriginType": "s3", "Description": "net036 lab"})["OriginAccessControl"]["Id"]
            save(s)
        cli("aws cloudfront create-distribution-with-tags --distribution-config-with-tags file://dist.json")
        cfg = {"CallerReference": f"{PROJECT}-{int(time.time())}", "Comment": "net036 lab", "Enabled": True, "DefaultRootObject": "index.html",
               "Aliases": {"Quantity": 1, "Items": [s["fqdn"]]},
               "Origins": {"Quantity": 1, "Items": [{"Id": "S3Origin", "DomainName": f"{s['bucket']}.s3.{REGION}.amazonaws.com", "OriginPath": "",
                   "CustomHeaders": {"Quantity": 0}, "S3OriginConfig": {"OriginAccessIdentity": ""}, "OriginAccessControlId": s["oac"],
                   "ConnectionAttempts": 3, "ConnectionTimeout": 10, "OriginShield": {"Enabled": False}}]},
               "DefaultCacheBehavior": {"TargetOriginId": "S3Origin", "ViewerProtocolPolicy": "redirect-to-https",
                   "AllowedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"], "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]}},
                   "Compress": True, "CachePolicyId": CACHING_DISABLED},
               "ViewerCertificate": {"ACMCertificateArn": s["cert"], "SSLSupportMethod": "sni-only", "MinimumProtocolVersion": "TLSv1.2_2021"},
               "WebACLId": s["acl"], "PriceClass": "PriceClass_100", "HttpVersion": "http2"}
        d = self.cf.create_distribution_with_tags(DistributionConfigWithTags={"DistributionConfig": cfg, "Tags": {"Items": TAGS}})["Distribution"]
        s["dist"], s["dist_domain"], s["dist_arn"] = d["Id"], d["DomainName"], d["ARN"]
        save(s)
        print("  … waiting for Deployed (5-15 min)")
        self.cf.get_waiter("distribution_deployed").wait(Id=s["dist"], WaiterConfig={"Delay": 30, "MaxAttempts": 60})
        print("  ✓ distribution Deployed")

    def _bucket_policy(self):
        s = self.s
        step("Bucket policy: only this distribution (service principal + AWS:SourceArn condition)")
        pol = {"Version": "2012-10-17", "Statement": [{"Sid": "CloudFrontOAC", "Effect": "Allow",
               "Principal": {"Service": "cloudfront.amazonaws.com"}, "Action": "s3:GetObject",
               "Resource": f"arn:aws:s3:::{s['bucket']}/*", "Condition": {"StringEquals": {"AWS:SourceArn": s["dist_arn"]}}}]}
        cli(f"aws s3api put-bucket-policy --bucket {s['bucket']} --policy file://oac-policy.json")
        self.s3.put_bucket_policy(Bucket=s["bucket"], Policy=json.dumps(pol))

    def _dns(self):
        s = self.s
        step(f"Route 53 alias {s['fqdn']} → CloudFront")
        cli(f"aws route53 change-resource-record-sets --hosted-zone-id <zone> ... A ALIAS {s['dist_domain']}")
        self.r53.change_resource_record_sets(HostedZoneId=s["zone_id"], ChangeBatch={"Changes": [{"Action": "UPSERT",
            "ResourceRecordSet": {"Name": s["fqdn"], "Type": "A", "AliasTarget": {"HostedZoneId": CF_ZONE,
             "DNSName": s["dist_domain"], "EvaluateTargetHealth": False}}}]})

    PROBE = '''import json, urllib.request, urllib.error
def handler(event, _):
    req = urllib.request.Request(event["url"], headers={"User-Agent": "net036-probe/1.0", "Accept": "text/html"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return {"status": r.status, "headers": dict(r.headers), "body": r.read(200).decode(errors="replace")}
    except urllib.error.HTTPError as e:
        return {"status": e.code, "headers": dict(e.headers), "body": e.read(200).decode(errors="replace")}
'''

    def _probe(self):
        """A Lambda outside the allowed /32: the anonymous client that proves the gate denies."""
        s = self.s
        if s.get("probe"):
            return
        step("Probe Lambda (another source IP) to verify that the gate denies anonymous clients")
        trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
        try:
            role = self.iam.create_role(RoleName=f"{PROJECT}-probe", AssumeRolePolicyDocument=json.dumps(trust), Tags=TAGS)["Role"]["Arn"]
        except ClientError as e:
            if e.response["Error"]["Code"] != "EntityAlreadyExists":
                raise
            role = self.iam.get_role(RoleName=f"{PROJECT}-probe")["Role"]["Arn"]
        self.iam.attach_role_policy(RoleName=f"{PROJECT}-probe", PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("probe.py", self.PROBE)
        cli(f"aws lambda create-function --function-name {PROJECT}-probe --runtime python3.12 --handler probe.handler --zip-file fileb://probe.zip --role <role>")
        for i in range(12):
            try:
                self.lam.create_function(FunctionName=f"{PROJECT}-probe", Runtime="python3.12", Handler="probe.handler", Role=role,
                                         Code={"ZipFile": buf.getvalue()}, Timeout=15, Tags={"Project": PROJECT})
                break
            except ClientError as e:
                if e.response["Error"]["Code"] == "ResourceConflictException":
                    break
                if e.response["Error"]["Code"] != "InvalidParameterValueException":
                    raise
                print(f"  … IAM role not assumable yet, retry {i+1}/12"); time.sleep(10)
        self.lam.get_waiter("function_active_v2").wait(FunctionName=f"{PROJECT}-probe")
        s["probe"] = True
        save(s)

    def probe(self, path="/app/"):
        cli(f"aws lambda invoke --function-name {PROJECT}-probe --payload '{{\"url\":\"https://{self.s['fqdn']}{path}\"}}' out.json")
        r = self.lam.invoke(FunctionName=f"{PROJECT}-probe", Payload=json.dumps({"url": f"https://{self.s['fqdn']}{path}"}).encode())
        return json.loads(r["Payload"].read())

    def _verify_gate(self):
        step("Gate check: anonymous request from the probe must get the gate's 403 (x-lab-gate) BEFORE content is uploaded")
        for _ in range(18):
            r = self.probe("/app/")
            hdr = {k.lower(): v for k, v in (r.get("headers") or {}).items()}
            if r.get("status") == 403 and hdr.get("x-lab-gate") == PROJECT:
                print(f"  ✓ gate denies: 403 x-lab-gate={PROJECT}")
                self.s["gate_verified"] = True
                save(self.s)
                return
            print(f"  … probe got {r.get('status')} {hdr.get('x-lab-gate')}, waiting for DNS/edge"); time.sleep(20)
        sys.exit("  ✗ the gate did not deny the probe: content NOT uploaded. Fix the web ACL before continuing.")

    def _api_key(self):
        s = self.s
        if s.get("api_key"):
            return
        step(f"CAPTCHA JavaScript API key for token domain {s['fqdn']} (needed only for T2)")
        cli(f"aws wafv2 create-api-key --scope CLOUDFRONT --token-domains {s['fqdn']}")
        s["api_key"] = self.waf.create_api_key(Scope="CLOUDFRONT", TokenDomains=[s["fqdn"]])["APIKey"]
        save(s)

    def urls(self):
        u = self.waf.get_web_acl(Name=ACL, Scope="CLOUDFRONT", Id=self.s["acl_id"]).get("ApplicationIntegrationURL")
        if not u:
            return None, None
        m = re.match(r"https://([^.]+)\.edge\.sdk\.awswaf\.com/", u)
        cap = f"https://{m.group(1)}.edge.captcha-sdk.awswaf.com/{m.group(1)}/jsapi.js" if m else None
        return u, cap

    def _content(self):
        s = self.s
        if not s.get("gate_verified"):
            sys.exit("  ✗ gate not verified: refusing to upload content")
        step("Upload test pages (only after the gate denial was observed)")
        integ, cap = self.urls()
        s["integration_url"], s["captcha_sdk"] = integ, cap
        save(s)
        pages = {
            "index.html": "<!doctype html><title>net036</title><p>net036 lab root. Pages: <a href='/app/'>/app/</a> · <a href='/captcha-test.html'>/captcha-test.html</a></p>",
            "app/index.html": "<!doctype html><title>net036 portal</title><h1>portal page OK</h1><p>You passed the Challenge (valid aws-waf-token).</p>",
            "captcha-action/index.html": "<!doctype html><title>net036 captcha action</title><h1>CAPTCHA action passed</h1>",
            "captcha-test.html": ("<!doctype html><meta charset='utf-8'><title>net036 CAPTCHA JS API</title>"
                f"<script type='text/javascript' src='{cap}' defer></script>"
                "<h1>CAPTCHA JS API on a Challenge-only web ACL</h1><p>Submit wrong answers a few times, then solve it once.</p>"
                "<div id='c'></div><pre id='log'></pre><script>"
                "const log=t=>document.getElementById('log').textContent+=new Date().toISOString()+' '+t+'\\n';"
                "window.addEventListener('load',()=>{AwsWafCaptcha.renderCaptcha(document.getElementById('c'),{"
                f"apiKey:'{s['api_key']}',onSuccess:t=>log('solved, token length '+t.length),onError:e=>log('error '+e),"
                "onPuzzleIncorrect:()=>log('incorrect attempt'),onPuzzleCorrect:()=>log('correct attempt'),onLoad:()=>log('puzzle loaded')})});"
                "</script>"),
        }
        for k, body in pages.items():
            if cap is None and k == "captcha-test.html":
                print("  · no application integration URL yet: captcha-test.html skipped (re-run deploy later)")
                continue
            cli(f"aws s3 cp {k} s3://{s['bucket']}/{k} --content-type text/html")
            self.s3.put_object(Bucket=s["bucket"], Key=k, Body=body.encode(), ContentType="text/html; charset=utf-8")

    # ───────────────────────── logging (every layer of the path) ─────────────────────────
    def logging(self):
        """No VPC in this lab, so no VPC Flow Logs. The per-layer equivalents:
        WAF logs (already on) · CloudFront standard logs v2 → CloudWatch Logs · S3 server access logs."""
        s = self.s
        lc = self.logs
        cf_lg = f"/net036/cloudfront-access"
        step("CloudFront standard logs (v2) → CloudWatch Logs (vended logs, us-east-1)")
        try:
            lc.create_log_group(logGroupName=cf_lg, tags={"Project": PROJECT})
        except ClientError as e:
            if e.response["Error"]["Code"] != "ResourceAlreadyExistsException":
                raise
        lc.put_retention_policy(logGroupName=cf_lg, retentionInDays=1)
        cli(f"aws logs put-delivery-source --name {PROJECT}-cf --resource-arn <dist-arn> --log-type ACCESS_LOGS")
        lc.put_delivery_source(name=f"{PROJECT}-cf", resourceArn=s["dist_arn"], logType="ACCESS_LOGS", tags={"Project": PROJECT})
        cli(f"aws logs put-delivery-destination --name {PROJECT}-cf-cwl --output-format json --delivery-destination-configuration destinationResourceArn=<log-group-arn>")
        dd = lc.put_delivery_destination(name=f"{PROJECT}-cf-cwl", outputFormat="json", tags={"Project": PROJECT},
                 deliveryDestinationConfiguration={"destinationResourceArn": f"arn:aws:logs:{REGION}:{s['account']}:log-group:{cf_lg}"})["deliveryDestination"]
        if not s.get("cf_delivery"):
            cli(f"aws logs create-delivery --delivery-source-name {PROJECT}-cf --delivery-destination-arn <dest-arn>")
            try:
                s["cf_delivery"] = lc.create_delivery(deliverySourceName=f"{PROJECT}-cf", deliveryDestinationArn=dd["arn"], tags={"Project": PROJECT})["delivery"]["id"]
            except ClientError as e:
                if e.response["Error"]["Code"] != "ConflictException":
                    raise
                s["cf_delivery"] = next(d["id"] for d in lc.describe_deliveries()["deliveries"] if d["deliverySourceName"] == f"{PROJECT}-cf")
            save(s)
        step("S3 server access logs on the origin bucket → private logs bucket")
        lb = f"{PROJECT}-logs-{s['account']}"
        if not s.get("logs_bucket"):
            cli(f"aws s3api create-bucket --bucket {lb} && aws s3api put-public-access-block --bucket {lb} ...all true")
            try:
                self.s3.create_bucket(Bucket=lb)
            except ClientError as e:
                if e.response["Error"]["Code"] != "BucketAlreadyOwnedByYou":
                    raise
            self.s3.put_public_access_block(Bucket=lb, PublicAccessBlockConfiguration={
                "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
            self.s3.put_bucket_tagging(Bucket=lb, Tagging={"TagSet": TAGS})
            pol = {"Version": "2012-10-17", "Statement": [{"Sid": "S3ServerAccessLogs", "Effect": "Allow",
                   "Principal": {"Service": "logging.s3.amazonaws.com"}, "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{lb}/s3/*",
                   "Condition": {"StringEquals": {"aws:SourceAccount": s["account"]}, "ArnLike": {"aws:SourceArn": f"arn:aws:s3:::{s['bucket']}"}}}]}
            self.s3.put_bucket_policy(Bucket=lb, Policy=json.dumps(pol))
            s["logs_bucket"] = lb
            save(s)
        cli(f"aws s3api put-bucket-logging --bucket {s['bucket']} --bucket-logging-status file://logging.json")
        self.s3.put_bucket_logging(Bucket=s["bucket"], BucketLoggingStatus={"LoggingEnabled": {"TargetBucket": lb, "TargetPrefix": "s3/"}})
        step("AWS WAF logs: full logging (no filter) to aws-waf-logs-net036")
        lcfg = self.waf.get_logging_configuration(ResourceArn=s["acl"])["LoggingConfiguration"]
        print(f"  ✓ WAF → {lcfg['LogDestinationConfigs'][0].split(':')[-1]}, filter={'yes' if lcfg.get('LoggingFilter') else 'none'}")
        print(f"  ✓ CloudFront → {cf_lg} · S3 → s3://{lb}/s3/")

    def query(self, log_group, q, minutes=60):
        cli(f"aws logs start-query --log-group-name {log_group} --start-time <-{minutes}m> --end-time <now> --query-string '{q}'")
        qid = self.logs.start_query(logGroupName=log_group, startTime=int(time.time()) - minutes * 60, endTime=int(time.time()), queryString=q)["queryId"]
        while True:
            r = self.logs.get_query_results(queryId=qid)
            if r["status"] in ("Complete", "Failed", "Cancelled"):
                return [{f["field"]: f["value"] for f in row} for row in r["results"]]
            time.sleep(2)

    # ───────────────────────── status / metrics ─────────────────────────
    def status(self):
        s = self.s
        if not s.get("acl"):
            return print("Nothing deployed.")
        print(f"host            https://{s['fqdn']}  (gate: {s.get('my_ip')}/32, verified={s.get('gate_verified')})")
        if s.get("dist"):
            print("distribution   ", self.cf.get_distribution(Id=s["dist"])["Distribution"]["Status"])
        integ, cap = self.urls()
        print("integration url", integ)
        print("captcha sdk    ", cap)
        acl = self.waf.get_web_acl(Name=ACL, Scope="CLOUDFRONT", Id=s["acl_id"])["WebACL"]
        print("captchaConfig  ", acl.get("CaptchaConfig"))
        for r in acl["Rules"]:
            a = list(r["Action"].keys())[0] if r.get("Action") else "Managed(" + list(r["OverrideAction"].keys())[0] + ")"
            print(f"  P{r['Priority']:<3} {r['Name']:<38} {a}")
        cli(f"aws wafv2 get-web-acl --scope CLOUDFRONT --name {ACL} --id <id> --query '{{rules:WebACL.Rules[].[Priority,Name],captcha:WebACL.Rules[?Action.Captcha].Name}}'")

    METRICS = ["CaptchaRequests", "CaptchasAttempted", "RequestsWithValidCaptchaToken", "ChallengeRequests", "ChallengesAttempted", "RequestsWithValidChallengeToken"]

    def metrics(self, hours=3, rule="ALL", quiet=False):
        end = int(time.time()); start = end - int(hours * 3600)
        q = [{"Id": f"m{i}", "Label": m, "MetricStat": {"Metric": {"Namespace": "AWS/WAFV2", "MetricName": m,
              "Dimensions": [{"Name": "WebACL", "Value": ACL}, {"Name": "Rule", "Value": rule}]}, "Period": 60, "Stat": "Sum"}}
             for i, m in enumerate(self.METRICS)]
        if not quiet:
            cli(f"aws cloudwatch get-metric-statistics --namespace AWS/WAFV2 --metric-name CaptchasAttempted --dimensions Name=WebACL,Value={ACL} Name=Rule,Value={rule} "
                f"--start-time <-{hours}h> --end-time <now> --period 60 --statistics Sum")
        r = self.cw.get_metric_data(MetricDataQueries=q, StartTime=start, EndTime=end)["MetricDataResults"]
        tot = {x["Label"]: int(sum(x["Values"])) for x in r}
        if not quiet:
            print(f"\n  web ACL {ACL}, Rule={rule}, last {hours} h (sum)")
            for m in self.METRICS:
                print(f"    {m:<34} {tot.get(m, 0)}")
        return tot

    # ───────────────────────── tests ─────────────────────────
    def req(self, path, ua="Mozilla/5.0 net036-lab", accept="text/html", cookie=None):
        h = {"User-Agent": ua, "Accept": accept}
        if cookie:
            h["Cookie"] = cookie
        r = urllib.request.Request(f"https://{self.s['fqdn']}{path}", headers=h)
        try:
            with urllib.request.urlopen(r, timeout=20, context=ssl.create_default_context()) as resp:
                return resp.status, dict(resp.headers), resp.read().decode(errors="replace")
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read().decode(errors="replace")

    def until(self, fn, ok, timeout=240):
        t0 = time.time()
        while True:
            res = fn()
            if ok(res) or time.time() - t0 > timeout:
                return res
            time.sleep(10)

    def check(self, tid, title, got, cond, expect):
        print(f"\n[{tid}] {title}\n  expected: {expect}\n  got:      {got}\n  → {'PASS' if cond else 'FAIL'}")
        return cond

    def chrome(self, url):
        """Headless Chrome with a fresh profile: runs challenge.js, gets a token, reloads the page."""
        d = tempfile.mkdtemp(prefix="net036-chrome-")
        try:
            out = subprocess.run([CHROME, "--headless=new", f"--user-data-dir={d}", "--virtual-time-budget=20000", "--dump-dom", url],
                                 capture_output=True, text=True, timeout=90).stdout
        finally:
            shutil.rmtree(d, ignore_errors=True)
        return out

    def test(self, which):
        s = self.s
        T = {}

        def t0():
            r = self.probe("/app/")
            hdr = {k.lower(): v for k, v in (r.get("headers") or {}).items()}
            a = self.check("T0a", "Gate: anonymous client from another IP", f"{r.get('status')} x-lab-gate={hdr.get('x-lab-gate')}",
                           r.get("status") == 403 and hdr.get("x-lab-gate") == PROJECT, f"403 x-lab-gate={PROJECT}")
            cli(f"curl -s -o chal.html -w '%{{http_code}}' -H 'Accept: text/html' https://{s['fqdn']}/app/")
            st, h, body = self.until(lambda: self.req("/app/"), lambda r: r[0] == 202)
            ctx = "gokuProps" in body
            b = self.check("T0b", "Challenge interstitial on /app/ without a token", f"{st} gokuProps={ctx} x-amzn-waf-action={h.get('x-amzn-waf-action')}",
                           st == 202 and ctx, "202 + gokuProps (web ACL context in the HTML)")
            return a and b

        def t1():
            before = self.metrics(1, quiet=True)
            n = 8
            print(f"\n[T1] Baseline: {n} headless Chrome sessions solve the Challenge on /app/ (fresh profile each)")
            ok = sum("portal page OK" in self.chrome(f"https://{s['fqdn']}/app/") for _ in range(n))
            print(f"  sessions whose dumped DOM already shows the reloaded page: {ok}/{n} (informational: --dump-dom can fire before the reload)")
            print("  metrics arrive with ~3-5 min delay; waiting 5 min")
            time.sleep(300)
            after = self.metrics(1, quiet=True)
            d = {m: after.get(m, 0) - before.get(m, 0) for m in self.METRICS}
            print("  delta:", d)
            return self.check("T1", "Browser Challenge solves do not create CAPTCHA attempts",
                              f"ChallengesAttempted +{d['ChallengesAttempted']}, CaptchasAttempted +{d['CaptchasAttempted']}, CaptchaRequests +{d['CaptchaRequests']}",
                              d["ChallengesAttempted"] > 0 and d["RequestsWithValidChallengeToken"] > 0 and d["CaptchasAttempted"] == 0,
                              "ChallengesAttempted > 0, valid challenge tokens > 0, CaptchasAttempted = 0 (rules out metering defect)")

        def t3():
            print(f"\n[T3] MANUAL (T2 in the README): open https://{s['fqdn']}/captcha-test.html in a browser,")
            print("     submit 3 wrong answers, then solve it once. Wait 5 min and run:")
            print(f"     python3 {sys.argv[0]} --profile {self.profile} metrics 1")
            print("     Read CaptchasAttempted vs CaptchaRequests on a web ACL with no CAPTCHA action.")
            return True

        def t4():
            changed = self.set_rules(fix=True, captcha=False)
            if changed:
                print("  … waiting for the rule to reach the edge")
            cli(f"curl -s -o blk.html -w '%{{http_code}}' -A '{BOT_UA}' -H 'Accept: text/html' https://{s['fqdn']}/app/")
            st, h, body = self.until(lambda: self.req("/app/", ua=BOT_UA), lambda r: r[0] == 403 and r[1].get("x-lab-fix") == PROJECT)
            a = self.check("T4a", "Bot profile blocked BEFORE the Challenge: no interstitial, no context",
                           f"{st} x-lab-fix={h.get('x-lab-fix')} gokuProps={'gokuProps' in body}",
                           st == 403 and h.get("x-lab-fix") == PROJECT and "gokuProps" not in body, f"403 x-lab-fix={PROJECT}, gokuProps=False")
            st, h, body = self.req("/app/")
            b = self.check("T4b", "Normal browser profile still gets the Challenge", f"{st} gokuProps={'gokuProps' in body}", st == 202, "202 + gokuProps")
            self.set_rules(fix=False, captcha=False)
            return a and b

        def t5():
            self.set_rules(fix=False, captcha=True)
            cli(f"curl -s -o capt.html -w '%{{http_code}}' -H 'Accept: text/html' https://{s['fqdn']}/captcha-action/")
            st, h, body = self.until(lambda: self.req("/captcha-action/"), lambda r: r[0] == 405)
            ok = self.check("T5", "Real CAPTCHA action (the other web ACL before the change): HTTP 405 + puzzle page",
                            f"{st} x-amzn-waf-action={h.get('x-amzn-waf-action')}", st == 405, "405, CaptchaRequests counts it")
            print(f"  MANUAL: open https://{s['fqdn']}/captcha-action/ and solve once; compare CaptchaRequests vs CaptchasAttempted with 'metrics 1'.")
            print(f"  When done: python3 {sys.argv[0]} --profile {self.profile} test reset")
            return ok

        def reset():
            self.set_rules(fix=False, captcha=False)
            return True

        T = {"T0": t0, "T1": t1, "T2": t3, "T4": t4, "T5": t5, "reset": reset}
        order = ["T0", "T1", "T2", "T4"] if which == "all" else [which]
        res = {k: T[k]() for k in order}
        print("\nSummary:", " ".join(f"{k}={'PASS' if v else 'FAIL'}" for k, v in res.items()))

    # ───────────────────────── teardown ─────────────────────────
    def teardown(self):
        s = self.s
        if input(f"Delete every {PROJECT} resource in {self.sts.get_caller_identity()['Account']}? Type {PROJECT}: ") != PROJECT:
            return print("Cancelled.")
        if s.get("cf_delivery"):
            step("CloudFront standard logs v2: delivery, destination, source, log group")
            retry(lambda: self.logs.delete_delivery(id=s["cf_delivery"]), "delivery", tries=2)
            retry(lambda: self.logs.delete_delivery_destination(name=f"{PROJECT}-cf-cwl"), "delivery destination", tries=2)
            retry(lambda: self.logs.delete_delivery_source(name=f"{PROJECT}-cf"), "delivery source", tries=2)
            retry(lambda: self.logs.delete_log_group(logGroupName="/net036/cloudfront-access"), "CF log group", tries=1)
        if s.get("logs_bucket"):
            step(f"S3 access logs bucket {s['logs_bucket']}")
            retry(lambda: self.s3.put_bucket_logging(Bucket=s["bucket"], BucketLoggingStatus={}), "disable access logs", tries=1)
            lb = self.sess.resource("s3").Bucket(s["logs_bucket"])
            retry(lambda: (lb.objects.all().delete(), lb.delete()), "logs bucket", tries=3)
        if s.get("dist"):
            step("Route 53 alias record")
            cli("aws route53 change-resource-record-sets ... DELETE A ALIAS")
            retry(lambda: self.r53.change_resource_record_sets(HostedZoneId=s["zone_id"], ChangeBatch={"Changes": [{"Action": "DELETE",
                "ResourceRecordSet": {"Name": s["fqdn"], "Type": "A", "AliasTarget": {"HostedZoneId": CF_ZONE, "DNSName": s["dist_domain"],
                "EvaluateTargetHealth": False}}}]}), "alias", tries=1)
            step("CloudFront distribution: disable, wait, delete")
            d = self.cf.get_distribution_config(Id=s["dist"])
            if d["DistributionConfig"]["Enabled"]:
                d["DistributionConfig"]["Enabled"] = False
                cli(f"aws cloudfront update-distribution --id {s['dist']} --if-match <etag> --distribution-config file://disabled.json")
                self.cf.update_distribution(Id=s["dist"], IfMatch=d["ETag"], DistributionConfig=d["DistributionConfig"])
            self.cf.get_waiter("distribution_deployed").wait(Id=s["dist"], WaiterConfig={"Delay": 30, "MaxAttempts": 60})
            cli(f"aws cloudfront delete-distribution --id {s['dist']} --if-match <etag>")
            retry(lambda: self.cf.delete_distribution(Id=s["dist"], IfMatch=self.cf.get_distribution(Id=s["dist"])["ETag"]), "distribution")
        if s.get("oac"):
            step("Origin Access Control")
            retry(lambda: self.cf.delete_origin_access_control(Id=s["oac"], IfMatch=self.cf.get_origin_access_control(Id=s["oac"])["ETag"]), "OAC", tries=4)
        if s.get("acl"):
            step("AWS WAF: logging, web ACL, IP set, API key, log group")
            retry(lambda: self.waf.delete_logging_configuration(ResourceArn=s["acl"]), "logging", tries=2)
            retry(lambda: self.waf.delete_web_acl(Name=ACL, Scope="CLOUDFRONT", Id=s["acl_id"],
                  LockToken=self.waf.get_web_acl(Name=ACL, Scope="CLOUDFRONT", Id=s["acl_id"])["LockToken"]), "web ACL", tries=8)
        if s.get("ipset"):
            retry(lambda: self.waf.delete_ip_set(Name=f"{PROJECT}-me", Scope="CLOUDFRONT", Id=s["ipset_id"],
                  LockToken=self.waf.get_ip_set(Name=f"{PROJECT}-me", Scope="CLOUDFRONT", Id=s["ipset_id"])["LockToken"]), "IP set", tries=6)
        if s.get("api_key"):
            retry(lambda: self.waf.delete_api_key(Scope="CLOUDFRONT", APIKey=s["api_key"]), "API key", tries=3)
        retry(lambda: self.logs.delete_log_group(logGroupName=f"aws-waf-logs-{PROJECT}"), "WAF log group", tries=1)
        if s.get("probe"):
            step("Probe Lambda and role")
            retry(lambda: self.lam.delete_function(FunctionName=f"{PROJECT}-probe"), "lambda", tries=2)
            retry(lambda: self.logs.delete_log_group(logGroupName=f"/aws/lambda/{PROJECT}-probe"), "lambda log group", tries=1)
            retry(lambda: self.iam.detach_role_policy(RoleName=f"{PROJECT}-probe", PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"), "policy", tries=1)
            retry(lambda: self.iam.delete_role(RoleName=f"{PROJECT}-probe"), "role", tries=2)
        if s.get("bucket_ok"):
            step(f"S3 bucket {s['bucket']}")
            b = self.sess.resource("s3").Bucket(s["bucket"])
            retry(lambda: (b.objects.all().delete(), b.delete()), "bucket", tries=3)
        if s.get("cert"):
            step("ACM certificate and validation record")
            rr = s.get("cert_rr")
            if rr:
                retry(lambda: self.r53.change_resource_record_sets(HostedZoneId=s["zone_id"], ChangeBatch={"Changes": [{"Action": "DELETE",
                    "ResourceRecordSet": {"Name": rr["Name"], "Type": rr["Type"], "TTL": 300, "ResourceRecords": [{"Value": rr["Value"]}]}}]}), "validation record", tries=1)
            retry(lambda: self.acm.delete_certificate(CertificateArn=s["cert"]), "certificate", tries=8)
        os.remove(STATE_FILE)
        print("\n✓ teardown complete")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--profile", required=True)
    p.add_argument("--domain", help="public Route 53 zone in the lab account (needed for deploy)")
    p.add_argument("cmd", choices=["deploy", "status", "logging", "test", "metrics", "teardown"])
    p.add_argument("arg", nargs="?", default=None)
    a = p.parse_args()
    lab = Lab(a.profile, a.domain)
    if a.cmd == "deploy":
        if not lab.s.get("domain"):
            sys.exit("--domain is required for the first deploy")
        lab.deploy()
    elif a.cmd == "status":
        lab.status()
    elif a.cmd == "logging":
        lab.logging()
    elif a.cmd == "test":
        lab.test(a.arg or "all")
    elif a.cmd == "metrics":
        lab.metrics(float(a.arg or 3))
    else:
        lab.teardown()


if __name__ == "__main__":
    main()
