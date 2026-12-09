#!/usr/bin/env python3
"""NET-038 lab — Firewall Manager "block all" kill switch on an API Gateway REST stage.

Reproduces the scenario in a two-account lab Organization:

  admin account (FMS administrator)            member account
  ─────────────────────────────────            ─────────────────────────────────────────
  rule group net038-test-rule                  REST API net038-api (REGIONAL)
  rule group net038-block-all                    GET /        MOCK 200, auth AWS_IAM
  rule group net038-block-all-notexact           GET /health  MOCK 200, auth AWS_IAM
  FMS policy net038-kill-switch                  stage "test"  tags fms-scope=net038
    type WAFV2, AWS::ApiGateway::Stage         web ACL net038-team-webacl (account-owned,
    scope: member account + tag                  associated to the stage before FMS acts)

Access gate: every method uses AWS_IAM authorization. An unsigned request gets
403 {"message":"Missing Authentication Token"}; only SigV4-signed requests with the
member account credentials reach the mock. A WAF block returns 403 {"message":"Forbidden"},
so the two 403s are distinguishable (WAF is evaluated before IAM authorization).

Tests:
  T0  customer state: Test-Rule only, remediation off, replace off  → 200, stage keeps team web ACL
  T1  remediation on, replace off                                   → FMS does not replace, 200
  T2  arm: block-all first in COUNT, remediation on, replace on     → FMManagedWebACLV2, still 200
  T3  flip COUNT → NONE (timed)                                      → 403 Forbidden
  T4  rollback NONE → COUNT (timed)                                  → 200
  T5  customer rule shape NOT(UriPath EXACTLY /health) → Block       → / 403, /health 200
  T6  retrofit: team web ACL back on the stage, RETROFIT_EXISTING     → FMS rule groups inside it; flip/rollback timed
  T7  switch inside the rule group (rule action Block ⇄ Count)         → timed, no FMS policy change
  T8  second FMS WAF policy over the same stage                        → observe conflict, then delete it

Commands:
  deploy                 build everything (~3 min) and verify the IAM gate
  status                 resources, policy settings, stage association, compliance
  logging                WAF logs: FMS web ACL → S3 (admin), team web ACL → CloudWatch Logs (member)
  logs [n]               last n log records from both destinations
  test T0..T5|all        run a test (FMS steps can take several minutes each)
  teardown               delete everything in reverse order (asks to type net038)

Usage:
  python3 deploy_lab.py --admin-profile lab-admin --member-profile lab-member deploy
State is kept outside the repository, in ~/.net038-state.json.
"""
import argparse, json, os, sys, time, urllib.request, urllib.error
import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

PROJECT = "net038"
REGION = "us-east-1"
STATE_FILE = os.path.expanduser("~/.net038-state.json")
SCOPE_TAG = {"Key": "fms-scope", "Value": PROJECT}
TAGS = [{"Key": "Project", "Value": PROJECT}]
STAGE = "test"
POLICY = "net038-kill-switch"
TEAM_ACL = "net038-team-webacl"
VIS = lambda m: {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": m}
TX = [{"Priority": 0, "Type": "NONE"}]
TEAM_LOG_GROUP = "aws-waf-logs-net038-team"


def cli(cmd):
    print(f"  $ {cmd}")

def step(msg):
    print(f"\n▶ {msg}")

def load():
    return json.load(open(STATE_FILE)) if os.path.exists(STATE_FILE) else {}

def save(s):
    json.dump(s, open(STATE_FILE, "w"), indent=1)

def wait_for(pred, desc, timeout=1500, every=10):
    t0 = time.time()
    while time.time() - t0 < timeout:
        ok, info = pred()
        el = int(time.time() - t0)
        if ok:
            print(f"  ✓ {desc} after {el} s ({info})")
            return el
        print(f"  … {el:4d} s  {info}")
        time.sleep(every)
    print(f"  ✗ {desc}: timeout {timeout} s")
    return None


class Lab:
    def __init__(self, admin_profile, member_profile):
        self.a = boto3.Session(profile_name=admin_profile, region_name=REGION)
        self.m = boto3.Session(profile_name=member_profile, region_name=REGION)
        self.admin_id = self.a.client("sts").get_caller_identity()["Account"]
        self.member_id = self.m.client("sts").get_caller_identity()["Account"]
        self.fms = self.a.client("fms")
        self.waf_a = self.a.client("wafv2")
        self.waf_m = self.m.client("wafv2")
        self.apigw = self.m.client("apigateway")
        self.s3 = self.a.client("s3")
        self.logs_m = self.m.client("logs")
        self.s = load()

    # ───────── helpers ─────────
    def url(self, path="/"):
        return f"https://{self.s['api_id']}.execute-api.{REGION}.amazonaws.com/{STAGE}{path}"

    def stage_arn(self):
        return f"arn:aws:apigateway:{REGION}::/restapis/{self.s['api_id']}/stages/{STAGE}"

    def get(self, path="/", signed=True):
        url = self.url(path)
        headers = {}
        if signed:
            creds = self.m.get_credentials().get_frozen_credentials()
            req = AWSRequest(method="GET", url=url)
            SigV4Auth(creds, "execute-api", REGION).add_auth(req)
            headers = dict(req.headers)
        try:
            r = urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=15)
            return r.status, r.read().decode()[:120]
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()[:120]

    def assoc(self):
        try:
            w = self.waf_m.get_web_acl_for_resource(ResourceArn=self.stage_arn()).get("WebACL")
            return w["Name"] if w else None
        except ClientError as e:
            return f"error {e.response['Error']['Code']}"

    def rg(self, name, rule):
        step(f"Rule group {name} (admin account)")
        cli(f"aws wafv2 create-rule-group --scope REGIONAL --name {name} --capacity 10 --rules file://{name}.json ...")
        try:
            r = self.waf_a.create_rule_group(Name=name, Scope="REGIONAL", Capacity=10, Rules=[rule],
                                             VisibilityConfig=VIS(name), Tags=TAGS)["Summary"]
        except ClientError as e:
            if e.response["Error"]["Code"] != "WAFDuplicateItemException":
                raise
            r = next(x for x in self.waf_a.list_rule_groups(Scope="REGIONAL")["RuleGroups"] if x["Name"] == name)
        self.s.setdefault("rg", {})[name] = {"arn": r["ARN"], "id": r["Id"]}
        save(self.s)

    def msd(self, groups, replace, source="DEFAULT"):
        pre = [{"ruleGroupArn": self.s["rg"][n]["arn"], "overrideAction": {"type": o}, "ruleGroupType": "RuleGroup",
                "excludeRules": [], "sampledRequestsEnabled": True} for n, o in groups]
        return json.dumps({"type": "WAFV2", "preProcessRuleGroups": pre, "postProcessRuleGroups": [],
                           "defaultAction": {"type": "ALLOW"}, "overrideCustomerWebACLAssociation": replace,
                           "sampledRequestsEnabledForDefaultActions": True, "optimizeUnassociatedWebACL": True,
                           "webACLSource": source,
                           "loggingConfiguration": ({"logDestinationConfigs": [f"arn:aws:s3:::{self.s['log_bucket']}"],
                                                     "redactedFields": []} if self.s.get("log_bucket") else None)})

    def put_policy(self, groups, remediation, replace, source="DEFAULT", name=POLICY, key="policy_id"):
        pol = {"PolicyName": name, "ResourceType": "AWS::ApiGateway::Stage",
               "SecurityServicePolicyData": {"Type": "WAFV2", "ManagedServiceData": self.msd(groups, replace, source)},
               "ResourceTags": [SCOPE_TAG], "ExcludeResourceTags": False, "RemediationEnabled": remediation,
               "DeleteUnusedFMManagedResources": True, "IncludeMap": {"ACCOUNT": [self.member_id]}}
        if self.s.get(key):
            cur = self.fms.get_policy(PolicyId=self.s[key])["Policy"]
            pol.update(PolicyId=cur["PolicyId"], PolicyUpdateToken=cur["PolicyUpdateToken"])
        desc = ", ".join(f"{n}:{o}" for n, o in groups)
        cli(f"aws fms put-policy --policy file://policy.json   # {name}: pre=[{desc}] remediation={remediation} replace={replace} source={source}")
        out = self.fms.put_policy(Policy=pol, **({} if "PolicyId" in pol else {"TagList": TAGS}))["Policy"]
        self.s.setdefault("put_times", []).append([time.strftime("%H:%M:%S", time.gmtime()), name, desc, source])
        self.s[key] = out["PolicyId"]
        save(self.s)

    def compliance(self):
        cli(f"aws fms get-compliance-detail --policy-id <policy-id> --member-account <ACCOUNT_MEMBER>")
        try:
            d = self.fms.get_compliance_detail(PolicyId=self.s["policy_id"], MemberAccount=self.member_id)["PolicyComplianceDetail"]
            return [(v.get("ResourceId"), v.get("ViolationReason")) for v in d.get("Violators", [])]
        except ClientError as e:
            return f"error {e.response['Error']['Code']}"

    # ───────── deploy ─────────
    def deploy(self):
        step(f"REST API {PROJECT}-api (member account, REGIONAL)")
        cli(f"aws apigateway create-rest-api --name {PROJECT}-api --endpoint-configuration types=REGIONAL")
        if not self.s.get("api_id"):
            api = self.apigw.create_rest_api(name=f"{PROJECT}-api", endpointConfiguration={"types": ["REGIONAL"]},
                                             tags={"Project": PROJECT})
            self.s["api_id"] = api["id"]
            save(self.s)
        api_id = self.s["api_id"]
        root = next(r for r in self.apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")["id"]
        health = next((r["id"] for r in self.apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/health"), None)
        if not health:
            health = self.apigw.create_resource(restApiId=api_id, parentId=root, pathPart="health")["id"]
        for rid, body in ((root, '{"ok":true,"path":"/"}'), (health, '{"ok":true,"path":"/health"}')):
            cli(f"aws apigateway put-method --rest-api-id <api-id> --resource-id <res> --http-method GET --authorization-type AWS_IAM")
            try:
                self.apigw.put_method(restApiId=api_id, resourceId=rid, httpMethod="GET", authorizationType="AWS_IAM")
            except ClientError as e:
                if e.response["Error"]["Code"] != "ConflictException":
                    raise
            self.apigw.put_integration(restApiId=api_id, resourceId=rid, httpMethod="GET", type="MOCK",
                                       requestTemplates={"application/json": '{"statusCode": 200}'})
            try:
                self.apigw.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200")
            except ClientError as e:
                if e.response["Error"]["Code"] != "ConflictException":
                    raise
            self.apigw.put_integration_response(restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200",
                                                responseTemplates={"application/json": body})

        step(f"Deployment + stage {STAGE} with tag fms-scope={PROJECT}")
        cli(f"aws apigateway create-deployment --rest-api-id <api-id> && aws apigateway create-stage --stage-name {STAGE} --tags fms-scope={PROJECT}")
        dep = self.apigw.create_deployment(restApiId=api_id)["id"]
        try:
            self.apigw.create_stage(restApiId=api_id, stageName=STAGE, deploymentId=dep,
                                    tags={"Project": PROJECT, SCOPE_TAG["Key"]: SCOPE_TAG["Value"]})
        except ClientError as e:
            if e.response["Error"]["Code"] != "ConflictException":
                raise
            self.apigw.update_stage(restApiId=api_id, stageName=STAGE,
                                    patchOperations=[{"op": "replace", "path": "/deploymentId", "value": dep}])

        step("Verify the gate: unsigned request must be denied by IAM auth")
        cli(f"curl -s -i {self.url()}   # expect 403 Missing Authentication Token")
        el = wait_for(lambda: (lambda c, b: (c == 403 and "Missing Authentication Token" in b, f"{c} {b}"))(*self.get(signed=False)),
                      "unsigned → 403 Missing Authentication Token", timeout=120, every=5)
        if el is None:
            sys.exit("gate not verified — stop")
        wait_for(lambda: (lambda c, b: (c == 200, f"{c} {b}"))(*self.get()), "signed → 200", timeout=120, every=5)

        step(f"Account-owned web ACL {TEAM_ACL} associated to the stage (customer's existing ACL)")
        cli(f"aws wafv2 create-web-acl --scope REGIONAL --name {TEAM_ACL} --default-action Allow={{}} ...")
        cli(f"aws wafv2 associate-web-acl --web-acl-arn <team-acl-arn> --resource-arn {self.stage_arn().replace(self.s['api_id'], '<api-id>')}")
        if not self.s.get("team_acl"):
            w = self.waf_m.create_web_acl(Name=TEAM_ACL, Scope="REGIONAL", DefaultAction={"Allow": {}}, Rules=[],
                                          VisibilityConfig=VIS(TEAM_ACL), Tags=TAGS)["Summary"]
            self.s["team_acl"] = {"arn": w["ARN"], "id": w["Id"]}
            save(self.s)
        try:
            self.waf_m.disassociate_web_acl(ResourceArn=self.stage_arn())
        except ClientError as e:
            print(f"  … disassociate: {e.response['Error']['Code']}")
        time.sleep(5)
        for i in range(12):
            try:
                self.waf_m.associate_web_acl(WebACLArn=self.s["team_acl"]["arn"], ResourceArn=self.stage_arn())
                break
            except ClientError as e:
                print(f"  … associate: {e.response['Error']['Code']}, retry")
                time.sleep(10)
        print(f"  stage web ACL: {self.assoc()}")

        self.rg("net038-test-rule", {"Name": "test-header", "Priority": 0, "Action": {"Block": {}}, "VisibilityConfig": VIS("test-header"),
                "Statement": {"ByteMatchStatement": {"SearchString": b"1", "FieldToMatch": {"SingleHeader": {"Name": "x-net038-test"}},
                              "TextTransformations": TX, "PositionalConstraint": "EXACTLY"}}})
        self.rg("net038-block-all", {"Name": "block-all", "Priority": 0, "Action": {"Block": {}}, "VisibilityConfig": VIS("block-all"),
                "Statement": {"SizeConstraintStatement": {"FieldToMatch": {"UriPath": {}}, "ComparisonOperator": "GE", "Size": 0,
                              "TextTransformations": TX}}})
        self.rg("net038-block-all-notexact", {"Name": "block-all-notexact", "Priority": 0, "Action": {"Block": {}},
                "VisibilityConfig": VIS("block-all-notexact"),
                "Statement": {"NotStatement": {"Statement": {"ByteMatchStatement": {"SearchString": b"/test/health",
                              "FieldToMatch": {"UriPath": {}}, "TextTransformations": TX, "PositionalConstraint": "EXACTLY"}}}}})
        self.logging()
        print("\nDeploy done. Next: test T0")

    # ───────── logging ─────────
    def logging(self):
        """FMS web ACL → S3 bucket in the admin account (FMS centralized logging).
        Account-owned web ACL → CloudWatch Logs in the member account."""
        bucket = f"aws-waf-logs-{PROJECT}-{self.admin_id}"
        step(f"S3 bucket {bucket} (admin account) for FMS centralized WAF logs")
        cli(f"aws s3api create-bucket --bucket {bucket} --object-ownership BucketOwnerPreferred")
        try:
            self.s3.create_bucket(Bucket=bucket, ObjectOwnership="BucketOwnerPreferred")
        except ClientError as e:
            if e.response["Error"]["Code"] not in ("BucketAlreadyOwnedByYou",):
                raise
        cli(f"aws s3api put-public-access-block --bucket {bucket} --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true")
        self.s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
        self.s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": TAGS})
        cond = {"StringEquals": {"aws:SourceAccount": [self.member_id]},
                "ArnLike": {"aws:SourceArn": [f"arn:aws:logs:*:{self.member_id}:*"]}}
        put_cond = json.loads(json.dumps(cond))
        put_cond["StringEquals"]["s3:x-amz-acl"] = "bucket-owner-full-control"
        pol = {"Version": "2012-10-17", "Statement": [
            {"Sid": "AWSLogDeliveryWrite", "Effect": "Allow", "Principal": {"Service": "delivery.logs.amazonaws.com"},
             "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/*", "Condition": put_cond},
            {"Sid": "AWSLogDeliveryAclCheck", "Effect": "Allow", "Principal": {"Service": "delivery.logs.amazonaws.com"},
             "Action": "s3:GetBucketAcl", "Resource": f"arn:aws:s3:::{bucket}", "Condition": cond}]}
        cli(f"aws s3api put-bucket-policy --bucket {bucket} --policy file://bucket-policy.json   # delivery.logs, SourceAccount = member")
        self.s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(pol))
        self.s["log_bucket"] = bucket
        save(self.s)

        step(f"CloudWatch Logs {TEAM_LOG_GROUP} (member account) for the account-owned web ACL")
        cli(f"aws logs create-log-group --log-group-name {TEAM_LOG_GROUP} && aws logs put-retention-policy --retention-in-days 1")
        try:
            self.logs_m.create_log_group(logGroupName=TEAM_LOG_GROUP, tags={"Project": PROJECT})
        except ClientError as e:
            if e.response["Error"]["Code"] != "ResourceAlreadyExistsException":
                raise
        self.logs_m.put_retention_policy(logGroupName=TEAM_LOG_GROUP, retentionInDays=1)
        lg = f"arn:aws:logs:{REGION}:{self.member_id}:log-group:{TEAM_LOG_GROUP}"
        cli(f"aws wafv2 put-logging-configuration --logging-configuration ResourceArn=<team-acl-arn>,LogDestinationConfigs={lg.replace(self.member_id, '<ACCOUNT_MEMBER>')}")
        self.waf_m.put_logging_configuration(LoggingConfiguration={"ResourceArn": self.s["team_acl"]["arn"], "LogDestinationConfigs": [lg]})
        if self.s.get("policy_id"):
            print("  policy exists: re-applying current policy with loggingConfiguration")
            cur = self.fms.get_policy(PolicyId=self.s["policy_id"])["Policy"]
            m = json.loads(cur["SecurityServicePolicyData"]["ManagedServiceData"])
            groups = [(g["ruleGroupArn"].split("/")[-2], g["overrideAction"]["type"]) for g in m["preProcessRuleGroups"]]
            self.put_policy(groups, cur["RemediationEnabled"], m.get("overrideCustomerWebACLAssociation", False))

    def logs(self, n=15):
        n = int(n or 15)
        step(f"Last {n} WAF log records")
        rows = []
        if self.s.get("log_bucket"):
            cli(f"aws s3 ls s3://{self.s["log_bucket"]}/ --recursive | tail")
            objs = []
            for page in self.s3.get_paginator("list_objects_v2").paginate(Bucket=self.s["log_bucket"]):
                objs += page.get("Contents", [])
            for o in sorted(objs, key=lambda x: x["LastModified"])[-5:]:
                import gzip
                body = self.s3.get_object(Bucket=self.s["log_bucket"], Key=o["Key"])["Body"].read()
                for line in gzip.decompress(body).decode().splitlines():
                    rows.append(("FMS", json.loads(line)))
        try:
            cli(f"aws logs filter-log-events --log-group-name {TEAM_LOG_GROUP} --start-time <ms>")
            ev = self.logs_m.filter_log_events(logGroupName=TEAM_LOG_GROUP, startTime=int((time.time() - 3600) * 1000)).get("events", [])
            rows += [("TEAM", json.loads(e["message"])) for e in ev]
        except ClientError:
            pass
        rows.sort(key=lambda r: r[1]["timestamp"])
        for src, r in rows[-n:]:
            rg = [(g["ruleGroupId"].split("/")[-2] if "/" in g["ruleGroupId"] else g["ruleGroupId"],
                   (g.get("terminatingRule") or {}).get("action"),
                   [x["ruleId"] for x in g.get("nonTerminatingMatchingRules", [])]) for g in r.get("ruleGroupList", [])]
            print(f"  {time.strftime('%H:%M:%S', time.gmtime(r['timestamp']/1000))}Z {src:4} {r['webaclId'].split('/')[-2][:34]:34} "
                  f"{r['action']:5} term={r['terminatingRuleId']:28} {r['httpRequest']['uri']:14} rg={rg}")
        if not rows:
            print("  no records yet (WAF delivers logs every ~5 min to S3, ~1 min to CloudWatch Logs)")

    # ───────── tests ─────────
    def t0(self):
        step("T0 — customer state: Test-Rule only, remediation off, replace off")
        self.put_policy([("net038-test-rule", "NONE")], remediation=False, replace=False)
        wait_for(lambda: (lambda v: (isinstance(v, list) and len(v) > 0, f"violators={v}"))(self.compliance()),
                 "FMS reports the stage as non-compliant", timeout=1200, every=30)
        print(f"  stage web ACL: {self.assoc()}   GET / → {self.get()}")

    def t1(self):
        step("T1 — remediation on, replace off: FMS must NOT replace the account web ACL")
        self.put_policy([("net038-test-rule", "NONE")], remediation=True, replace=False)
        print("  waiting 5 min to give FMS time to act …")
        for _ in range(10):
            time.sleep(30)
            print(f"  · stage web ACL: {self.assoc()}  violators={self.compliance()}")
        print(f"  GET / → {self.get()}")

    def t2(self):
        step("T2 — arm: block-all first in COUNT, remediation on, replace on")
        self.put_policy([("net038-block-all", "COUNT"), ("net038-test-rule", "NONE")], remediation=True, replace=True)
        wait_for(lambda: (lambda n: (bool(n) and n.startswith("FMManagedWebACLV2"), f"assoc={n}"))(self.assoc()),
                 "FMS web ACL associated to the stage", timeout=1800, every=20)
        c, b = self.get()
        print(f"  GET / → {c} {b}   (expected 200: block-all only counts)")
        c, b = self.get()
        print(f"  GET / → {c} {b}")

    def flip(self, to, expect, label, source="DEFAULT", replace=True):
        step(label)
        self.put_policy([("net038-block-all", to), ("net038-test-rule", "NONE")], remediation=True, replace=replace, source=source)
        el = wait_for(lambda: (lambda c, b: (c == expect and (expect != 403 or "Forbidden" in b), f"{c} {b}"))(*self.get()),
                      f"GET / → {expect}", timeout=1800, every=5)
        self.s.setdefault("timings", {})[label.split(" ")[0]] = el
        save(self.s)

    def t3(self):
        self.flip("NONE", 403, "T3 — flip COUNT → NONE (timed)")

    def t4(self):
        self.flip("COUNT", 200, "T4 — rollback NONE → COUNT (timed)")

    def t5(self):
        step("T5 — customer rule shape: NOT(UriPath EXACTLY /test/health) → Block")
        self.put_policy([("net038-block-all-notexact", "NONE"), ("net038-test-rule", "NONE")], remediation=True, replace=True)
        wait_for(lambda: (lambda c, b: (c == 403, f"/ → {c}"))(*self.get("/")), "GET / → 403", timeout=1800, every=5)
        print(f"  GET /health → {self.get('/health')}   (expected 200: the exact URI escapes the NOT)")
        print("  restoring armed state (block-all COUNT)")
        self.put_policy([("net038-block-all", "COUNT"), ("net038-test-rule", "NONE")], remediation=True, replace=True)

    # ───────── extra tests (2026-12-09) ─────────
    def team_fms_groups(self):
        try:
            w = self.waf_m.get_web_acl(Name=TEAM_ACL, Scope="REGIONAL", Id=self.s["team_acl"]["id"])["WebACL"]
            pre = [g["Name"] for g in w.get("PreProcessFirewallManagerRuleGroups", [])]
            return pre, w.get("ManagedByFirewallManager"), w.get("RetrofittedByFirewallManager")
        except ClientError as e:
            return f"error {e.response['Error']['Code']}", None, None

    def t6(self):
        step("T6 — retrofit: FMS adds its rule groups INSIDE the account-owned web ACL")
        print("  6a. remediation off, then put the team web ACL back on the stage")
        self.put_policy([("net038-block-all", "COUNT"), ("net038-test-rule", "NONE")], remediation=False, replace=False)
        time.sleep(60)
        cli("aws wafv2 disassociate-web-acl --resource-arn <stage-arn> && aws wafv2 associate-web-acl --web-acl-arn <team-acl-arn> --resource-arn <stage-arn>")
        for i in range(12):
            try:
                self.waf_m.associate_web_acl(WebACLArn=self.s["team_acl"]["arn"], ResourceArn=self.stage_arn())
                break
            except ClientError as e:
                print(f"  … associate: {e.response['Error']['Code']}, retry")
                time.sleep(10)
        wait_for(lambda: (lambda n: (n == TEAM_ACL, f"assoc={n}"))(self.assoc()), "team web ACL on the stage", timeout=300, every=10)
        print(f"  GET / → {self.get()}")
        print("  6b. retrofit, Block-All COUNT, remediation on, replace off")
        self.put_policy([("net038-block-all", "COUNT"), ("net038-test-rule", "NONE")], remediation=True, replace=False, source="RETROFIT_EXISTING")
        el = wait_for(lambda: (lambda g: (isinstance(g[0], list) and len(g[0]) > 0, f"team pre={g[0]} managed={g[1]} retrofitted={g[2]} assoc={self.assoc()}"))(self.team_fms_groups()),
                      "FMS rule groups inside the team web ACL", timeout=1800, every=15)
        self.s.setdefault("timings", {})["T6b_retrofit_apply"] = el
        save(self.s)
        print(f"  stage web ACL: {self.assoc()}   GET / → {self.get()}")
        self.flip("NONE", 403, "T6c — retrofit: flip COUNT → NONE (timed)", source="RETROFIT_EXISTING", replace=False)
        self.flip("COUNT", 200, "T6d — retrofit: rollback NONE → COUNT (timed)", source="RETROFIT_EXISTING", replace=False)

    def set_rule_action(self, rg, action):
        r = self.s["rg"][rg]
        g = self.waf_a.get_rule_group(Name=rg, Scope="REGIONAL", Id=r["id"])
        rules = g["RuleGroup"]["Rules"]
        for x in rules:
            x["Action"] = {action: {}}
        cli(f"aws wafv2 update-rule-group --scope REGIONAL --name {rg} --id <id> --lock-token <token> --rules file://rules-{action.lower()}.json")
        self.waf_a.update_rule_group(Name=rg, Scope="REGIONAL", Id=r["id"], Rules=rules,
                                     VisibilityConfig=g["RuleGroup"]["VisibilityConfig"], LockToken=g["LockToken"])

    def t7(self):
        step("T7 — switch inside the rule group (admin account), no FMS policy change")
        self.flip("NONE", 403, "T7a — baseline: override NONE (blocking)", source="RETROFIT_EXISTING", replace=False)
        step("T7b — rule action Block → Count inside net038-block-all (timed)")
        self.set_rule_action("net038-block-all", "Count")
        el = wait_for(lambda: (lambda c, b: (c == 200, f"{c} {b}"))(*self.get()), "GET / → 200", timeout=1200, every=3)
        self.s.setdefault("timings", {})["T7b_rg_count"] = el
        step("T7c — rule action Count → Block (timed)")
        self.set_rule_action("net038-block-all", "Block")
        el = wait_for(lambda: (lambda c, b: (c == 403 and "Forbidden" in b, f"{c} {b}"))(*self.get()), "GET / → 403", timeout=1200, every=3)
        self.s["timings"]["T7c_rg_block"] = el
        save(self.s)
        self.flip("COUNT", 200, "T7d — back to armed state (override COUNT)", source="RETROFIT_EXISTING", replace=False)

    def t8(self):
        step("T8 — a second FMS WAF policy over the same stage")
        self.put_policy([("net038-test-rule", "NONE")], remediation=True, replace=False, name="net038-baseline", key="policy2_id")
        for _ in range(20):
            time.sleep(30)
            g = self.team_fms_groups()
            v2 = self.fms.get_compliance_detail(PolicyId=self.s["policy2_id"], MemberAccount=self.member_id)["PolicyComplianceDetail"]
            v2 = [(x.get("ResourceId", "")[-20:], x.get("ViolationReason")) for x in v2.get("Violators", [])]
            print(f"  · assoc={self.assoc()} team_pre={g[0]} p1_violators={self.compliance()} p2_violators={v2}")
        print(f"  GET / → {self.get()}")
        step("T8 cleanup — delete the second policy")
        self.fms.delete_policy(PolicyId=self.s["policy2_id"], DeleteAllPolicyResources=True)
        self.s.pop("policy2_id")
        save(self.s)

    # ───────── status / teardown ─────────
    def status(self):
        step("Status")
        print(json.dumps({k: v for k, v in self.s.items()}, indent=1))
        if self.s.get("policy_id"):
            p = self.fms.get_policy(PolicyId=self.s["policy_id"])["Policy"]
            m = json.loads(p["SecurityServicePolicyData"]["ManagedServiceData"])
            print(f"  policy remediation={p['RemediationEnabled']} replace={m.get('overrideCustomerWebACLAssociation')} "
                  f"pre={[(g['ruleGroupArn'].split('/')[-2], g['overrideAction']['type']) for g in m['preProcessRuleGroups']]}")
            print(f"  violators={self.compliance()}")
        if self.s.get("api_id"):
            print(f"  stage web ACL: {self.assoc()}")
            print(f"  unsigned GET / → {self.get(signed=False)}")
            print(f"  signed   GET / → {self.get()}")

    def teardown(self):
        if input("⚠️  Lab accounts only. Type net038 to delete everything: ").strip() != "net038":
            sys.exit("aborted")
        if self.s.get("policy2_id"):
            try:
                self.fms.delete_policy(PolicyId=self.s["policy2_id"], DeleteAllPolicyResources=True)
            except ClientError as e:
                print(f"  · {e.response['Error']['Code']}")
            self.s.pop("policy2_id")
        if self.s.get("policy_id"):
            step("Delete FMS policy and its managed web ACLs")
            cli("aws fms delete-policy --policy-id <policy-id> --delete-all-policy-resources")
            try:
                self.fms.delete_policy(PolicyId=self.s["policy_id"], DeleteAllPolicyResources=True)
            except ClientError as e:
                print(f"  · {e.response['Error']['Code']}")
            wait_for(lambda: (lambda n: (not n or not n.startswith("FMManagedWebACLV2"), f"assoc={n}"))(self.assoc() if self.s.get("api_id") else None),
                     "FMS web ACL removed from the stage", timeout=900, every=20)
            self.s.pop("policy_id")
            save(self.s)
        for name, r in list(self.s.get("rg", {}).items()):
            step(f"Delete rule group {name}")
            cli(f"aws wafv2 delete-rule-group --scope REGIONAL --name {name} --id <id> --lock-token <token>")
            for i in range(20):
                try:
                    lt = self.waf_a.get_rule_group(Name=name, Scope="REGIONAL", Id=r["id"])["LockToken"]
                    self.waf_a.delete_rule_group(Name=name, Scope="REGIONAL", Id=r["id"], LockToken=lt)
                    break
                except ClientError as e:
                    code = e.response["Error"]["Code"]
                    if code == "WAFNonexistentItemException":
                        break
                    print(f"  … {code}, retry {i+1}/20")
                    time.sleep(30)
            self.s["rg"].pop(name)
            save(self.s)
        if self.s.get("api_id"):
            step("Disassociate and delete team web ACL, delete REST API")
            cli("aws wafv2 disassociate-web-acl --resource-arn <stage-arn>; aws wafv2 delete-web-acl ...; aws apigateway delete-rest-api ...")
            try:
                self.waf_m.disassociate_web_acl(ResourceArn=self.stage_arn())
            except ClientError as e:
                print(f"  · {e.response['Error']['Code']}")
        if self.s.get("team_acl"):
            for i in range(10):
                try:
                    lt = self.waf_m.get_web_acl(Name=TEAM_ACL, Scope="REGIONAL", Id=self.s["team_acl"]["id"])["LockToken"]
                    self.waf_m.delete_web_acl(Name=TEAM_ACL, Scope="REGIONAL", Id=self.s["team_acl"]["id"], LockToken=lt)
                    break
                except ClientError as e:
                    code = e.response["Error"]["Code"]
                    if code == "WAFNonexistentItemException":
                        break
                    print(f"  … {code}, retry")
                    time.sleep(15)
            self.s.pop("team_acl")
            save(self.s)
        if self.s.get("log_bucket"):
            b = self.s["log_bucket"]
            step(f"Empty and delete log bucket {b}, delete log group {TEAM_LOG_GROUP}")
            cli(f"aws s3 rm s3://{b} --recursive && aws s3api delete-bucket --bucket {b}")
            for page in self.s3.get_paginator("list_objects_v2").paginate(Bucket=b):
                keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if keys:
                    self.s3.delete_objects(Bucket=b, Delete={"Objects": keys})
            try:
                self.s3.delete_bucket(Bucket=b)
            except ClientError as e:
                print(f"  · {e.response['Error']['Code']}")
            self.s.pop("log_bucket")
            save(self.s)
        try:
            self.logs_m.delete_log_group(logGroupName=TEAM_LOG_GROUP)
        except ClientError as e:
            print(f"  · {e.response['Error']['Code']}")
        if self.s.get("api_id"):
            try:
                self.apigw.delete_rest_api(restApiId=self.s["api_id"])
            except ClientError as e:
                print(f"  · {e.response['Error']['Code']}")
            self.s.pop("api_id")
            save(self.s)
        print("\nTeardown done.")
        if os.path.exists(STATE_FILE) and not {k for k in self.s if k != "timings"}:
            print(f"  timings kept in {STATE_FILE}: {self.s.get('timings')}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--admin-profile", required=True, help="FMS administrator account profile")
    p.add_argument("--member-profile", required=True, help="member account profile")
    p.add_argument("cmd", choices=["deploy", "status", "logging", "logs", "test", "teardown"])
    p.add_argument("arg", nargs="?", default=None)
    a = p.parse_args()
    lab = Lab(a.admin_profile, a.member_profile)
    if a.cmd == "test":
        tests = {"T0": lab.t0, "T1": lab.t1, "T2": lab.t2, "T3": lab.t3, "T4": lab.t4, "T5": lab.t5,
                 "T6": lab.t6, "T7": lab.t7, "T8": lab.t8}
        for t in (tests if a.arg in (None, "all") else a.arg.split(",")):
            tests[t]()
    elif a.cmd == "logs":
        lab.logs(a.arg)
    else:
        getattr(lab, a.cmd)()


if __name__ == "__main__":
    main()
