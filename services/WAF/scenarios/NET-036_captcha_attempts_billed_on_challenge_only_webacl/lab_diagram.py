"""NET-036 lab topology diagram -> lab-topology.svg / lab-topology.png (what lab/deploy_lab.py builds)."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(next(p for p in HERE.parents if (p / "tools/diagrams").is_dir()) / "tools/diagrams"))
from awsdiag import Diagram, ORANGE, GREEN, RED, TEAL, MUTED  # noqa: E402

d = Diagram(2000, 1330)

# --- Groups
d.group(20, 40, 420, 860, "internet", "Operator laptop · allowlisted /32")
d.group(480, 40, 1500, 860, "cloud", "AWS Cloud · lab account")
d.group(520, 490, 760, 390, "generic", "AWS WAF endpoints (awswaf.com)")
d.group(1140, 100, 820, 350, "region", "us-east-1")

# --- Operator side
d.node("Client", 220, 370, ["Browser / headless Chrome", "T0b · T1 · T4 · T5"], pos="below")
d.node("Client", 220, 710, ["Automated test page", "official captcha.js", "T2 · T6"], pos="below")

# --- Edge
d.node("Amazon-Route-53-Hosted-Zone", 600, 140, ["alias", "lab.example.com"], size=44, pos="right")
d.node("AWS-Certificate-Manager", 860, 140, ["ACM cert", "SNI-only"], size=44, pos="right")
d.node("Amazon-CloudFront", 700, 370, ["CloudFront", "redirect-to-https"])
d.node("AWS-WAF", 950, 370, ["net036-acl", "CLOUDFRONT scope"], weight=600, pos="below")

# --- Region
d.node("AWS-Lambda_Lambda-Function", 1300, 200, ["probe Lambda", "another source IP (T0a)"], size=48, pos="right")
d.node("Amazon-Simple-Storage-Service_Bucket", 1300, 370, ["private origin", "OAC · Block Public Access"], size=48, pos="below")
d.node("Amazon-Simple-Storage-Service_Bucket", 1640, 370, ["S3 access logs"], size=44, pos="below")
d.node("Amazon-CloudWatch_Logs", 1700, 260, ["AWS WAF logs", "CloudFront logs v2"], size=44, pos="right")

# --- AWS WAF endpoints
d.node("AWS-WAF", 700, 600, ["<id>.token.awswaf.com", "ChallengesAttempted"], size=48, pos="above")
d.node("AWS-WAF", 1000, 800, ["<id>.captcha.awswaf.com", "CaptchasAttempted"], size=48, pos="above", color=RED)
d.box(1320, 640, 220, 200, "AWS/WAFV2 metrics",
      ["web ACL net036-acl", "Rule = ALL / CHAL_HTML", "CaptchaRequests", "CaptchasAttempted", "ChallengesAttempted"],
      color="#8C4FFF", fill="#F7F3FF", size=13)

# --- Flow 1: gate + Challenge interstitial
d.arrow([(255, 370), (672, 370)], ORANGE)
d.arrow([(728, 370), (922, 370)], ORANGE)
d.badge(460, 370, 1, ORANGE)
d.text(460, 340, "GET /app/ → 202 + gokuProps", 14, 600, ORANGE, bg=True)
d.arrow([(1272, 200), (700, 200), (700, 342)], ORANGE, dash=True)
d.text(1000, 222, "T0a: other IP → 403 x-lab-gate", 13, 600, ORANGE, bg=True)
# --- Flow 2: browser solves the Challenge
d.arrow([(255, 395), (400, 395), (400, 600), (672, 600)], GREEN, both=True)
d.badge(400, 500, 2, GREEN)
d.text(540, 625, "challenge.js → token", 14, 600, GREEN, bg=True)
# --- Flow 3: T6 captcha.js with the Challenge-page identifiers
d.arrow([(255, 735), (360, 735), (360, 800), (972, 800)], RED)
d.badge(600, 800, 3, RED)
d.text(640, 832, "T6: 3 wrong answers · Challenge-page ids", 14, 600, RED, bg=True)
# --- Flow 4: allowed request to the private origin
d.arrow([(978, 370), (1272, 370)], TEAL)
d.badge(1120, 370, 4, TEAL)
d.text(1120, 345, "Allow · OAC sigv4", 13, 600, TEAL, bg=True)

# --- Supporting: logs and metrics
d.arrow([(1328, 370), (1612, 370)], MUTED, dash=True)
d.arrow([(950, 342), (950, 270), (1674, 270)], MUTED, dash=True)
d.arrow([(728, 600), (1430, 600), (1430, 634)], MUTED, dash=True)
d.arrow([(1028, 800), (1314, 800)], MUTED, dash=True)

# --- Notes
d.note(20, 930, 980, 250, "Test map (all PASS)", [
    "T0a probe Lambda from another IP → 403 x-lab-gate (gate works)",
    "T0b /app/ without token → 202 + gokuProps (web ACL context in the HTML)",
    "T1 8 browser Challenge solves → ChallengesAttempted +8, CaptchasAttempted 0",
    "T2 CAPTCHA JS API (API key), 3 wrong answers → no CaptchasAttempted on the web ACL",
    "T4 Block bot profile before the Challenge → 403, no gokuProps",
    "T5 CAPT_ACTION (comparison) → 405, CaptchaRequests counts it",
    "T6 captcha.js + Challenge-page ids, 3 wrong → CaptchasAttempted +3 on CHAL_HTML, CaptchaRequests 0",
], color="#8C4FFF", fill="#F7F3FF", title_color="#6A35D9")
d.note(1030, 930, 460, 250, "Web ACL rules", [
    "P0  lab-gate: Block all but your /32",
    "P30/31  fix rules (T4 only)",
    "P45  CHAL_HTML: Challenge, immunity 28800 s",
    "P50  CAPT_ACTION (T5 only)",
    "P90  Bot Control Count (integration URL only)",
    "default Allow · no CaptchaConfig",
])
d.note(1520, 930, 460, 250, "Lab only", [
    "single /32 gate + probe from another IP",
    "no third-party solver used or emulated",
    "logs: WAF, CloudFront v2, S3 access",
    "teardown asks to type net036",
], color=RED, fill="#FDF0EE", title_color=RED)

d.legend([
    (ORANGE, 1, "Gate and Challenge interstitial (T0)"),
    (GREEN, 2, "Browser solves the Challenge (T1)"),
    (RED, 3, "captcha.js with Challenge ids (T6)"),
    (TEAL, 4, "Allowed request to the S3 origin"),
], cols=4)

d.save(HERE / "lab-topology")
