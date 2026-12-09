"""NET-038 architecture diagram -> architecture.svg / architecture.png."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(next(p for p in HERE.parents if (p / "tools/diagrams").is_dir()) / "tools/diagrams"))
from awsdiag import Diagram, ORANGE, BLUE, GREEN, RED, PURPLE, TEAL, MUTED  # noqa: E402

d = Diagram(2000, 1300)

# --- Groups
d.group(20, 230, 230, 330, "internet", "Internet")
d.group(280, 20, 1700, 900, "cloud", "AWS Cloud · AWS Organization")
d.group(310, 80, 1640, 820, "region", "Region us-east-2")
d.group(340, 140, 1050, 740, "account", "Sandbox member account · <ACCOUNT_SANDBOX>")
d.group(1420, 140, 500, 740, "account", "FMS administrator account · <ACCOUNT_ADMIN>")

# --- Internet
d.node("Client", 135, 390, ["Client", "curl / app"])

# --- Member account
d.node("Amazon-API-Gateway", 470, 390, ["API Gateway", "REST API stage", "TLS ends here"])

d.band(640, 200, 440, 420, "FMS web ACL · FMManagedWebACLV2-…", color=PURPLE, label_color="#6A35D9")
d.box(660, 240, 400, 95, "1 · preProcess: Block-All-Traffic",
      ["armed: rule group override COUNT", "event: override NONE → rule action Block"],
      color=RED, fill="#FDF0EE", title_color=RED)
d.box(660, 350, 400, 60, "2 · preProcess: Test-Rule", ["override NONE"], color="#8C4FFF", fill="#F7F3FF")
d.box(660, 425, 400, 60, "3 · postProcess: empty", ["(account rules may sit between pre and post)"])
d.box(660, 500, 400, 60, "4 · default action: Allow", [], color=GREEN, fill="#F1F8F1")
d.text(860, 600, "today: no FMS web ACL exists (remediation off)", 13, 600, RED, italic=True)

d.node("AWS-Lambda", 1250, 390, ["Integration backend", "Lambda / HTTP"])

d.node("AWS-WAF", 470, 710, ["Account-owned web ACL?", "(unconfirmed)", "one web ACL per resource:",
                             "kept unless replace = on"], pos="right", size=48)
d.box(870, 680, 240, 100, "AWS Config recorder", ["must record", "AWS::ApiGateway::Stage"],
      color=TEAL, fill="#E6F6F7")
d.box(1140, 680, 220, 100, "CloudWatch AWS/WAFV2", ["CountedRequests", "BlockedRequests"])

# --- Admin account
d.node("AWS-Firewall-Manager", 1670, 300, ["Firewall Manager policy", "WAFV2 · AWS::ApiGateway::Stage"],
       pos="above", weight=600)
d.node("AWS-WAF_Rule", 1580, 520, ["Block-All-Traffic", "100 WCU · not in policy today"], size=52)
d.node("AWS-WAF_Rule", 1800, 520, ["Test-Rule", "in preProcess today"], size=52)
d.node("AWS-Organizations", 1670, 720, ["AWS Organizations", "scope: sandbox account only"], size=48)

# --- Flow 1: HTTPS request
d.arrow([(165, 390), (440, 390)], ORANGE)
d.badge(300, 390, 1, ORANGE)
d.text(135, 505, ["TCP + TLS", "always complete"], 13, 600, ORANGE, bg=True)
# --- Flow 2: web ACL evaluation
d.arrow([(500, 390), (636, 390)], BLUE)
d.badge(568, 390, 2, BLUE)
# --- Flow 3: allowed -> backend
d.arrow([(1080, 390), (1220, 390)], GREEN)
d.badge(1150, 390, 3, GREEN)
d.text(1150, 365, "Allow → 200", 13, 600, GREEN, bg=True)
# --- Flow 4: block -> 403 from API Gateway
d.arrow([(660, 265), (600, 265), (600, 250), (135, 250), (135, 358)], RED, dash=True)
d.badge(600, 250, 4, RED)
d.text(490, 280, '403 Forbidden · ForbiddenException', 13, 600, RED, bg=True)
# --- Flow 5: FMS remediation creates + associates its web ACL
d.arrow([(1640, 290), (1480, 290), (1480, 215), (1084, 215)], PURPLE)
d.badge(1300, 215, 5, PURPLE)
d.text(1255, 190, "remediation: create + associate (replace on)", 13, 600, PURPLE, bg=True)
# --- Flow 6: Config -> FMS compliance
d.arrow([(990, 780), (990, 845), (1445, 845), (1445, 318), (1640, 318)], TEAL, dash=True)
d.badge(1445, 620, 6, TEAL)
d.text(1210, 835, "in-scope stage → compliance (today: 0 violators)", 13, 600, TEAL, bg=True)

# --- Supporting
d.arrow([(1580, 492), (1580, 420), (1660, 420), (1660, 332)], MUTED, dash=True)
d.arrow([(1800, 492), (1800, 420), (1680, 420), (1680, 332)], MUTED, dash=True)
d.text(1690, 448, "rule group references", 13, 600, MUTED, bg=True)
d.arrow([(1060, 620), (1060, 650), (1250, 650), (1250, 676)], MUTED, dash=True)
d.arrow([(470, 684), (470, 488)], MUTED, dash=True)

# --- Notes
d.note(20, 945, 640, 165, "Why the block would not land today", [
    "Block-All-Traffic is not in the policy (only Test-Rule)",
    "replace existing web ACLs = off: an account web ACL stays",
    "remediation = off: FMS only reports, never associates",
    "0 violators: FMS may not see the stage (Config, REST, Region)",
    "NOT(UriPath EXACTLY <value>) lets one exact path through",
], color=RED, fill="#FDF0EE", title_color=RED)
d.note(680, 945, 640, 165, "Pre-staged kill switch (steady state)", [
    "Block-All-Traffic = first preProcess group, override COUNT",
    "statement that always matches (URI size ≥ 0)",
    "remediation on · replace on (after saving associations)",
    "scope by tag / OU · sandbox first, then production",
    "watch CountedRequests rise: the switch is wired",
])
d.note(1340, 945, 640, 165, "During the event · rollback", [
    "put-policy: override COUNT → NONE (one change)",
    "no association change · propagation in minutes",
    "verify: curl 200 → 403 · BlockedRequests rise",
    "rollback: put-policy override NONE → COUNT",
    "WAF never drops TCP/TLS, only HTTP requests",
], color=PURPLE, fill="#F7F3FF", title_color="#6A35D9")

d.legend([
    (ORANGE, 1, "Client HTTPS request to the stage"),
    (BLUE, 2, "API Gateway sends it to the web ACL"),
    (GREEN, 3, "Allow → integration backend"),
    (RED, 4, "Block → API Gateway returns 403"),
    (PURPLE, 5, "FMS creates + associates its web ACL"),
    (TEAL, 6, "Config feeds FMS compliance"),
], cols=3)

d.save(HERE / "architecture")
