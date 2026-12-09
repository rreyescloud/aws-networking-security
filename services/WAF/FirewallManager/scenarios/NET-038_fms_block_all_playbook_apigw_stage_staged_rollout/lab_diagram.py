"""NET-038 lab topology diagram -> lab-topology.svg / lab-topology.png (what lab/deploy_lab.py builds)."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(next(p for p in HERE.parents if (p / "tools/diagrams").is_dir()) / "tools/diagrams"))
from awsdiag import Diagram, ORANGE, BLUE, GREEN, RED, PURPLE, TEAL, MUTED  # noqa: E402

# Test status shown in the "Test map" note (update after each run)
TESTS = [
    "T0  customer state (remediation off, replace off): 0 violators for 693 s — PASS",
    "T1  remediation on, replace off: team web ACL kept, 200 — PASS",
    "T2  armed COUNT + replace: FMManagedWebACLV2 associated in 152 s, 200 — PASS",
    "T3  flip COUNT → NONE: first 403 Forbidden after 95 s — PASS",
    "T4  rollback NONE → COUNT: first 200 after 107 s — PASS",
    "T5  NOT(UriPath EXACTLY /test/health): / 403, /health 200 — PASS",
    "T6  retrofit: FMS rule groups inside team web ACL in 127 s; rollback 175 s — PASS",
    "T7  rule action Block ⇄ Count in the rule group: 15 s / 11 s — PASS",
    "T8  second WAF policy on the same stage: no effect in 10 min — INCONCLUSIVE",
    "CloudTrail: PutPolicy → UpdateWebACL 75–95 s; WAF +~10 s",
]

d = Diagram(2000, 1350)

# --- Groups
d.group(20, 250, 260, 330, "internet", "Lab operator")
d.group(310, 20, 1670, 900, "cloud", "AWS Cloud · lab Organization")
d.group(340, 80, 1610, 820, "region", "Region us-east-1")
d.group(370, 140, 1030, 740, "account", "Member account · <ACCOUNT_MEMBER> (lab-member)")
d.group(1430, 140, 490, 740, "account", "FMS admin · <ACCOUNT_ADMIN> (lab-admin)")

# --- Operator
d.node("Client", 150, 400, ["deploy_lab.py", "SigV4-signed GET", "(urllib + botocore)"])
d.text(150, 540, ["unsigned GET →", "403 Missing Authentication Token"], 12, 600, MUTED, bg=True)

# --- Member account
d.node("Amazon-API-Gateway", 500, 400, ["net038-api (REGIONAL)", "stage test", "tag fms-scope=net038"])
d.box(420, 540, 170, 80, "auth AWS_IAM", ["GET /", "GET /health"], color=ORANGE, fill="#FFF4E5", title_color="#ED7100")

d.band(660, 200, 420, 420, "Stage web ACL (one at a time)", color=PURPLE, label_color="#6A35D9")
d.box(680, 240, 380, 120, "FMManagedWebACLV2-net038-kill-switch-…", [
    "pre 1: net038-block-all  COUNT ⇄ NONE",
    "pre 2: net038-test-rule  NONE",
    "default Allow",
], color=RED, fill="#FDF0EE", title_color=RED)
d.box(680, 380, 380, 105, "net038-team-webacl (account-owned)", [
    "associated at deploy · empty · default Allow",
    "replaced only when replace = on",
    "T6 retrofit: FMS inserts PREFMManaged-* inside",
], color="#8C4FFF", fill="#F7F3FF")
d.text(870, 520, ["T5 swaps pre 1 for net038-block-all-notexact", "NOT(UriPath EXACTLY /test/health) → Block"], 12, 600, RED, bg=True)

d.box(1150, 360, 210, 90, "MOCK integration", ['200 {"ok":true}'], color=GREEN, fill="#F1F8F1")

d.box(680, 690, 300, 100, "AWS Config recorder", ["all types except IAM", "records AWS::ApiGateway::Stage"],
      color=TEAL, fill="#E6F6F7")
d.box(1020, 690, 340, 100, "CloudWatch AWS/WAFV2", ["CountedRequests / BlockedRequests", "per rule group rule"])

# --- Admin account
d.node("AWS-Firewall-Manager", 1675, 300, ["FMS policy net038-kill-switch", "WAFV2 · AWS::ApiGateway::Stage",
                                           "scope: member account + tag"], pos="above", weight=600)
d.node("AWS-WAF_Rule", 1550, 560, ["net038-block-all", "UriPath size ≥ 0 → Block"], size=48)
d.node("AWS-WAF_Rule", 1800, 560, ["net038-test-rule", "header x-net038-test"], size=48)
d.node("AWS-WAF_Rule", 1675, 760, ["net038-block-all-notexact", "customer rule shape (T5)"], size=48)

# --- Flows
d.arrow([(185, 400), (468, 400)], ORANGE)
d.badge(330, 400, 1, ORANGE)
d.text(330, 375, "HTTPS GET (signed)", 13, 600, ORANGE, bg=True)
d.arrow([(532, 400), (656, 400)], BLUE)
d.badge(600, 400, 2, BLUE)
d.arrow([(1080, 405), (1146, 405)], GREEN)
d.badge(1113, 405, 3, GREEN)
d.arrow([(680, 270), (640, 270), (640, 230), (150, 230), (150, 366)], RED, dash=True)
d.badge(400, 230, 4, RED)
d.text(400, 205, '403 {"message":"Forbidden"} (WAF Block)', 13, 600, RED, bg=True)
d.arrow([(1640, 290), (1500, 290), (1500, 300), (1064, 300)], PURPLE)
d.badge(1280, 300, 5, PURPLE)
d.text(1280, 275, "put-policy → create / associate / update", 13, 600, PURPLE, bg=True)
d.arrow([(830, 790), (830, 850), (1415, 850), (1415, 330), (1640, 330)], TEAL, dash=True)
d.badge(1415, 640, 6, TEAL)
d.text(1150, 840, "in-scope stage → compliance", 13, 600, TEAL, bg=True)
# rule group references
d.arrow([(1550, 532), (1550, 450), (1660, 450), (1660, 340)], MUTED, dash=True)
d.arrow([(1800, 532), (1800, 450), (1690, 450), (1690, 340)], MUTED, dash=True)
d.arrow([(1675, 732), (1675, 456)], MUTED, dash=True)
# metrics
d.arrow([(1060, 620), (1060, 655), (1190, 655), (1190, 686)], MUTED, dash=True)

# --- Notes
d.note(20, 945, 620, 165, "Access gate", [
    "Every method uses AWS_IAM: unsigned → 403 Missing Authentication Token",
    "WAF runs before IAM auth: a WAF block is 403 Forbidden",
    "Only lab-member credentials can call the stage",
], color="#ED7100", fill="#FFF4E5", title_color="#ED7100")
d.note(670, 945, 600, 165, "Kill switch design under test", [
    "Block-all is first in preProcess, override COUNT (armed)",
    "Event = one put-policy: COUNT → NONE; rollback = NONE → COUNT",
    "Measured: time from put-policy to the first 403 / 200",
])
d.note(1300, 945, 680, 245, "Test map", TESTS, color=RED, fill="#FDF0EE", title_color=RED)

d.legend([
    (ORANGE, None, "signed request from the operator"),
    (BLUE, None, "web ACL evaluation"),
    (GREEN, None, "allowed → MOCK 200"),
    (RED, None, "WAF Block → 403 Forbidden"),
    (PURPLE, None, "FMS remediation (create / replace / update)"),
    (TEAL, None, "Config discovery → FMS compliance"),
], cols=3)

d.save(HERE / "lab-topology")
