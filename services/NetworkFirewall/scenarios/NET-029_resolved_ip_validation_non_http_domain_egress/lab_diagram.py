"""NET-029 lab topology diagram -> lab-topology.svg / lab-topology.png (what deploy_lab.py builds)."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(next(p for p in HERE.parents if (p / "tools/diagrams").is_dir()) / "tools/diagrams"))
from awsdiag import Diagram, ORANGE, BLUE, GREEN, RED, PURPLE, TEAL, MUTED  # noqa: E402

d = Diagram(2000, 1300)

# --- Groups
d.group(20, 20, 1640, 930, "cloud", "AWS Cloud")
d.group(50, 80, 1580, 850, "region", "Region (single lab account)")
# spokes
d.group(80, 140, 470, 200, "vpc", "spoke-a · 10.91.0.0/16")
d.group(110, 195, 410, 125, "private_subnet", "wl 10.91.1.0/24")
d.group(80, 360, 470, 200, "vpc", "spoke-b · 10.92.0.0/16")
d.group(110, 415, 410, 125, "private_subnet", "wl 10.92.1.0/24")
d.group(80, 580, 470, 200, "vpc", "onprem (simulated) · 192.168.0.0/16")
d.group(110, 635, 410, 125, "private_subnet", "wl 192.168.1.0/24")
# inspection
d.group(760, 140, 850, 640, "vpc", "inspection · 10.90.0.0/16")
d.group(780, 200, 170, 230, "private_subnet", "tgw 10.90.1/24")
d.group(965, 200, 250, 230, "private_subnet", "fw 10.90.2.0/24")
d.group(1230, 200, 360, 230, "public_subnet", "pub 10.90.3.0/24")
d.group(780, 455, 430, 150, "private_subnet", "dns 10.90.4.0/24")
d.group(1690, 200, 290, 580, "internet", "Internet (public hosts)")

# --- Spoke nodes
d.node("AWS-Lambda_Lambda-Function", 170, 262, ["probe-a", "DNS via 10.91.0.2"], size=48, pos="right")
d.text(470, 225, "DNS FW ✓", 13, 700, GREEN)
d.node("AWS-Lambda_Lambda-Function", 170, 482, ["probe-b", "DNS via 10.92.0.2"], size=48, pos="right")
d.text(470, 445, "DNS FW ✗", 13, 700, RED)
d.node("AWS-Lambda_Lambda-Function", 170, 702, ["probe-onprem", "DNS → inbound EP"], size=48, pos="right")
d.text(450, 665, "no VPC Resolver", 12, 700, MUTED)

# --- Inspection nodes
d.node("AWS-Transit-Gateway", 655, 470, ["TGW", "rt-spoke: 0/0 → insp", "rt-insp: spokes propagated"], pos="below", label_size=13)
d.node("AWS-Network-Firewall_Endpoints", 1090, 315, ["Network Firewall", "net029-policy"], weight=600, pos="above")
d.node("Amazon-VPC_NAT-Gateway", 1330, 315, "NAT gateway")
d.node("Amazon-VPC_Internet-Gateway", 1500, 315, "IGW", size=48)
d.node("Amazon-Route-53_Resolver", 900, 530, ["Resolver inbound EP", "10.90.4.10 / .11"], size=48, pos="right")
d.text(865, 410, ["0/0 →", "FW endpoint"], 13, 600, "#00838F")

# --- Bottom: DNS + logs
d.node("Amazon-Route-53-Hosted-Zone", 880, 690, ["PHZ \"lab\" (a, b, insp)", "sftp/api/short.partner.lab · files.partner.lab CNAME", "edge.cdn.lab · shared.lab · evil.lab"], size=44, pos="right", label_size=13)
d.node("Amazon-Route-53_Resolver-DNS-Firewall", 300, 860, ["DNS Firewall anchor rule group", "associated: spoke-a + inspection"], size=44, pos="right", label_size=13)
d.node("Amazon-CloudWatch_Logs", 1290, 860, ["/nfw/net029/flow  (route53_resolved_ip)", "/nfw/net029/alert (rule matches)"], size=44, pos="right", label_size=13)

# --- Internet hosts
d.node("Server", 1835, 330, ["\"partner\" host", "198.51.100.20", "22 · 80 · 443"])
d.node("Server", 1835, 600, ["\"evil\" host", "203.0.113.99", "never resolved by spokes"], color="#A3260F")

# --- Flows
d.arrow([(340, 262), (560, 262), (560, 470), (623, 470)], GREEN)
d.arrow([(340, 482), (623, 482)], ORANGE)
d.arrow([(340, 702), (560, 702), (560, 495), (623, 495)], PURPLE)
d.arrow([(687, 470), (720, 470), (720, 315), (1056, 315)], GREEN)
d.arrow([(1124, 315), (1298, 315)], TEAL)
d.arrow([(1362, 315), (1472, 315)], TEAL)
d.arrow([(1526, 315), (1650, 315), (1650, 330), (1798, 330)], TEAL)
d.arrow([(1110, 349), (1110, 385), (1650, 385), (1650, 600), (1797, 600)], RED, dash="2,6", width=2.5)
d.text(1420, 408, "unresolved / spoofed → policy Action (ALERT / DROP / REJECT)", 13, 600, RED, bg=True)
# onprem DNS to inbound endpoint (through TGW, not inspected: VPC-local)
d.arrow([(170, 728), (170, 765), (600, 765), (600, 615), (745, 615), (745, 545), (874, 545)], PURPLE, dash="4,5")
d.text(420, 780, "UDP 53 → 10.90.4.10 (via TGW)", 12, 600, PURPLE, bg=True)
# logs + anchor
d.arrow([(1075, 349), (1075, 442), (1222, 442), (1222, 860), (1266, 860)], MUTED, dash=True)
d.arrow([(278, 860), (65, 860), (65, 240), (78, 240)], MUTED, dash=True)

# --- T16 planned load generator
d.raw('<rect x="345" y="280" width="170" height="32" rx="6" fill="#FFF4E5" stroke="#ED7100" stroke-width="2" stroke-dasharray="6,4"/>')
d.text(430, 301, "T16 load generator (planned)", 11, 700, "#ED7100")

# --- Notes
d.note(20, 980, 630, 140, "Probes (Lambda, no EC2)", [
    "probe-a: associated VPC → answers count as resolved",
    "probe-b: not associated → its answers never count",
    "probe-onprem: resolves via inbound endpoint in an associated VPC",
], color="#8C4FFF", fill="#F7F3FF", title_color="#6A35D9")
d.note(680, 980, 640, 140, "Firewall baseline after deploy", [
    "classic SNI-only allowlist (rule group baseline-classic-sni)",
    "resolved IP validation OFF until a test enables it",
    "HOME_NET = 10.90/16, 10.91/16, 10.92/16, 192.168/16",
])
d.note(1350, 980, 630, 140, "Test map", [
    "T0–T12: done 2026-11-12 (results in README)",
    "T13/T14: IP-based pass vs SNI rule · policy vs pass (field case A)",
    "T16: resolved-domain-only domain list at scale (field case B)",
], color=RED, fill="#FDF0EE", title_color=RED)

d.legend([
    (GREEN, None, "spoke-a egress via TGW → NFW → NAT"),
    (ORANGE, None, "spoke-b egress (same path, not validated as resolved)"),
    (PURPLE, None, "on-prem egress + DNS to the inbound endpoint"),
    (TEAL, None, "allowed traffic out to the internet"),
    (RED, None, "unresolved / spoofed destination"),
    (MUTED, None, "logging and DNS Firewall association"),
], cols=3)

d.save(HERE / "lab-topology")
