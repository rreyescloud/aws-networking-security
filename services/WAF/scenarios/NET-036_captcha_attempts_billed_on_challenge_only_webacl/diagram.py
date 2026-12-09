"""NET-036 architecture diagram -> architecture.svg / architecture.png."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(next(p for p in HERE.parents if (p / "tools/diagrams").is_dir()) / "tools/diagrams"))
from awsdiag import Diagram, ORANGE, BLUE, GREEN, RED, PURPLE, TEAL, MUTED  # noqa: E402

d = Diagram(2000, 1260)

# --- Groups
d.group(20, 40, 520, 860, "internet", "Internet")
d.group(580, 140, 1040, 760, "cloud", "AWS Cloud")
d.group(640, 290, 960, 300, "generic", "Edge · CLOUDFRONT scope")
d.group(640, 610, 960, 270, "generic", "AWS WAF endpoints (awswaf.com)")
d.group(1660, 290, 320, 300, "internet", "Origin")

# --- Nodes
d.node("Users", 290, 200, ["Real users", "browsers run challenge.js"])
d.node("AWS-WAF_Bot", 290, 400, ["Automated client", "1 JA4 · 1 User-Agent", "~3,600 residential IPs/h"], pos="left")
d.node("Server", 290, 760, ["Third-party solver", "service"], pos="below")
d.node("Amazon-CloudFront", 760, 400, ["CloudFront", "computes JA4"])
d.node("AWS-WAF", 1020, 400, ["Web ACL", "CHAL_HTML: Challenge", "no CAPTCHA action"], weight=600)
d.node("Server", 1820, 400, ["Portal origin", "origin.example.com"])
d.node("Amazon-CloudWatch_Logs", 1320, 520, ["AWS WAF + CloudFront logs", "202 and GET with token only"], size=48, pos="right")
d.node("AWS-WAF", 900, 700, ["<id>.token.awswaf.com", "ChallengesAttempted +1"], size=48, pos="right")
d.node("AWS-WAF", 1260, 775, ["<id>.captcha.awswaf.com", "CaptchasAttempted +1 (billed)"], size=48,
       pos="above", color=RED)
d.box(1400, 665, 190, 140, "AWS/WAFV2 metrics",
      ["per web ACL", "CaptchaRequests = 0", "CaptchasAttempted ≈", "ChallengesAttempted"],
      color="#8C4FFF", fill="#F7F3FF", size=13)

# --- Flow 1: GET without token
d.arrow([(325, 400), (732, 400)], ORANGE)
d.arrow([(788, 400), (992, 400)], ORANGE)
d.badge(500, 400, 1, ORANGE)
d.text(500, 430, "GET /app · no aws-waf-token", 14, 600, ORANGE, bg=True)
# --- Flow 2: 202 interstitial back to the client
d.arrow([(1020, 368), (1020, 330), (290, 330), (290, 366)], BLUE, dash="4,5")
d.badge(960, 330, 2, BLUE)
d.text(440, 312, "202 interstitial · web ACL identifiers", 14, 600, BLUE, bg=True)
# --- Flow 3: context to the solver
d.arrow([(290, 470), (290, 724)], PURPLE)
d.badge(290, 600, 3, PURPLE)
d.text(400, 600, ["context", "(inferred)"], 13, 600, PURPLE, bg=True)
# --- Flow 4: CAPTCHA puzzle / verify
d.arrow([(325, 775), (1228, 775)], RED)
d.badge(450, 775, 4, RED)
d.text(760, 800, "puzzle / POST verify · not seen by CloudFront", 14, 600, RED, bg=True)
d.mark(1100, 775, False)
# --- Flow 5: Challenge solved on the token host, token back to the bot
d.arrow([(325, 745), (600, 745), (600, 700), (872, 700)], GREEN, both=True)
d.badge(600, 722, 5, GREEN)
d.text(750, 725, "Challenge proof → token", 14, 600, GREEN, bg=True)
# --- Flow 6: GET with cookie reaches the origin
d.arrow([(1048, 400), (1782, 400)], TEAL)
d.badge(1250, 400, 6, TEAL)
d.text(1450, 380, "valid token · default Allow", 14, 600, TEAL, bg=True)

# --- Supporting: real browsers, metrics, logs
d.arrow([(325, 200), (620, 200), (620, 380), (732, 380)], MUTED, dash=True)
d.text(450, 175, "browsers: 0 CAPTCHA attempts", 13, 600, MUTED, bg=True)
d.arrow([(900, 672), (900, 650), (1495, 650), (1495, 659)], MUTED, dash=True)
d.arrow([(1288, 775), (1394, 775)], MUTED, dash=True)
d.arrow([(1180, 404), (1180, 520), (1290, 520)], MUTED, dash=True)

# --- Notes
d.note(20, 930, 630, 140, "Metric signature", [
    "CaptchaRequests = 0 (no rule applied CAPTCHA)",
    "CaptchasAttempted ≈ ChallengesAttempted (1:1 at peak)",
    "tokens: challenge solved, captcha.solveTimestamp = 0",
], color="#8C4FFF", fill="#F7F3FF", title_color="#6A35D9")
d.note(680, 930, 640, 140, "Lab · Challenge-only web ACL", [
    "browser solves: ChallengesAttempted +8, CaptchasAttempted 0",
    "202 and 405 pages share identifiers; only host differs",
    "token / captcha calls go client → awswaf.com, not in logs",
    "Block before Challenge → 403, no context delivered",
    "captcha.js + Challenge ids, 3 wrong → CaptchasAttempted +3",
])
d.note(1350, 930, 630, 140, "Open with the service team", [
    "which call is metered: puzzle, verify or both",
    "no documented setting to disable CAPTCHA per web ACL",
    "TokenDomains does not restrict endpoint callers",
], color=RED, fill="#FDF0EE", title_color=RED)

d.legend([
    (ORANGE, 1, "GET without token → Challenge rule"),
    (BLUE, 2, "202 interstitial with web ACL identifiers"),
    (PURPLE, 3, "Client hands context to the solver"),
    (RED, 4, "Solver calls captcha host → attempt billed"),
    (GREEN, 5, "Solver solves Challenge → token to the bot"),
    (TEAL, 6, "GET with cookie → Allow to origin"),
], cols=3)

d.save(HERE / "architecture")
