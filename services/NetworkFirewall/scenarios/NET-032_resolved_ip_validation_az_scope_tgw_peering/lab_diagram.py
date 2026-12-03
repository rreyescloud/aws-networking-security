"""NET-032 lab topology diagram -> lab-topology.svg / lab-topology.png (what lab/deploy_lab.py builds)."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(next(p for p in HERE.parents if (p / "tools/diagrams").is_dir()) / "tools/diagrams"))
from awsdiag import Diagram, ORANGE, BLUE, GREEN, RED, PURPLE, TEAL, MUTED  # noqa: E402

d = Diagram(2000, 1300)

# --- Groups
d.group(20, 20, 1960, 930, "cloud", "AWS Cloud")
d.group(50, 80, 1900, 850, "region", "Region (single lab account) · runs: us-west-2 and the field Region")
d.group(80, 140, 430, 430, "vpc", "cli · 10.41.0.0/16 (behind the peering)")
d.group(105, 195, 380, 145, "private_subnet", "10.41.2.0/24 · az2")
d.group(105, 395, 380, 145, "private_subnet", "10.41.3.0/24 · az3")
d.group(80, 600, 430, 200, "vpc", "cli2 · 10.42.0.0/16 (direct attachment)")
d.group(105, 655, 380, 125, "private_subnet", "10.42.2.0/24 · az2")
d.group(800, 140, 560, 660, "generic", "tgw-fw + TGW-attached firewall")
d.group(1440, 140, 470, 660, "vpc", "srv · 10.43.0.0/16 · internal ALB")
d.group(1465, 195, 420, 150, "private_subnet", "10.43.1.0/24 · az1")
d.group(1465, 365, 420, 150, "private_subnet", "10.43.2.0/24 · az2")
d.group(1465, 535, 420, 150, "private_subnet", "10.43.3.0/24 · az3")

# --- Probes
d.node("AWS-Lambda_Lambda-Function", 270, 260, ["cli-az2 · client through the peering"], size=48, pos="below", label_size=13)
d.node("AWS-Lambda_Lambda-Function", 270, 460, ["cli-az3 · resolves in az3 only"], size=48, pos="below", label_size=13)
d.node("AWS-Lambda_Lambda-Function", 270, 705, ["cli2-az2 · control, no peering"], size=48, pos="below", label_size=13)

# --- Transit gateways
d.node("AWS-Transit-Gateway", 650, 267, ["tgw-cli", "0/0 → peering"], size=48, pos="below", label_size=13)
d.node("AWS-Transit-Gateway", 900, 267, ["tgw-fw"], size=48, pos="above", label_size=13)
d.text(775, 247, "peering", 13, 700, ORANGE)
d.box(830, 440, 500, 100, "tgw-fw route tables", [
    "rt-ingress (peering, cli2, srv): 0.0.0.0/0 → firewall attachment",
    "rt-fw (firewall): 10.41/16 → peering · 10.42/16 → cli2 · 10.43/16 → srv",
    "no context sharing on either TGW",
], color="#7D8998", fill="#FFFFFF", size=12)
d.node("AWS-Network-Firewall_Endpoints", 1080, 370, ["Endpoint az2"], size=48, pos="above", label_size=13)
d.node("AWS-Network-Firewall_Endpoints", 1250, 370, ["Endpoint az3"], size=48, pos="above", label_size=13)
d.box(830, 580, 500, 110, "Firewall policy", [
    "pass tls … 443 (tls.sni app.example.com + aws_route_53_resolved_domain)",
    "default: drop_established_app_layer_to_server + alert",
    "Route53ResolvedIPValidation: ALERT · no context store",
], color="#8C4FFF", fill="#F7F3FF", size=12)

# --- Servers
d.node("Elastic-Load-Balancing_Application-Load-Balancer", 1560, 270, ["ALB node az1"], size=44, pos="right")
d.node("Elastic-Load-Balancing_Application-Load-Balancer", 1560, 440, ["ALB node az2"], size=44, pos="right")
d.node("Elastic-Load-Balancing_Application-Load-Balancer", 1560, 610, ["ALB node az3"], size=44, pos="right")
d.text(1675, 740, "listener 443 · fixed response 200", 13, 600, MUTED)

# --- DNS and logs
d.node("Amazon-Route-53-Hosted-Zone", 640, 870, ["PHZ example.com: app.example.com → 3 ALB IPs", "new names per test (app3, app4 …)"], size=44, pos="right", label_size=13)
d.node("Amazon-Route-53_Resolver-DNS-Firewall", 120, 870, ["DNS Firewall anchor", "associated: cli, cli2, srv"], size=44, pos="right", label_size=13)
d.node("Amazon-CloudWatch_Logs", 1440, 870, ["/<prefix>/flow · /<prefix>/alert", "endpoint AZ per flow"], size=44, pos="right", label_size=13)

# --- Flows
d.arrow([(296, 260), (560, 260), (560, 267), (624, 267)], GREEN)
d.arrow([(676, 267), (874, 267)], GREEN)
d.arrow([(926, 267), (1000, 267), (1000, 370), (1054, 370)], GREEN)
d.arrow([(1106, 370), (1224, 370)], GREEN, dash="4,5")
d.arrow([(1276, 370), (1420, 370), (1420, 440), (1536, 440)], TEAL)
d.text(1340, 350, "per flow: either endpoint", 12, 600, TEAL, bg=True)
d.arrow([(296, 705), (720, 705), (720, 300), (876, 300)], PURPLE)
d.text(600, 690, "cli2 attachment (same TGW as the firewall)", 12, 600, PURPLE, bg=True)
d.arrow([(244, 460), (95, 460), (95, 585), (560, 585), (560, 845), (614, 845)], ORANGE, dash="4,5")
d.text(380, 590, "DNS: resolved in az3 only", 12, 600, ORANGE, bg=True)
d.arrow([(1250, 396), (1250, 420), (1390, 420), (1390, 845), (1416, 845)], MUTED, dash=True)

# --- Notes
d.note(20, 980, 630, 150, "Probe sequence (one name per run)", [
    "1. cli-az3 resolves a new name (e.g. app3)",
    "2. cli-az2 connects without resolving it → expected 0/N",
    "3. cli-az3 connects → expected N/N",
    "Compare endpoint AZ per flow in the FLOW log",
])
d.note(680, 980, 640, 150, "How to read the result", [
    "Client AZ used: az2 fails on BOTH endpoints, az3 passes on both",
    "Endpoint AZ used: az2 passes on the az3 endpoint",
    "Control cli2-az2 (no peering) must behave like the documentation",
], color="#8C4FFF", fill="#F7F3FF", title_color="#6A35D9")
d.note(1350, 980, 630, 150, "Runs", [
    "us-west-2: client AZ used through the peering",
    "field Region: same topology, no context store / sharing",
    "Service-side AZ counters read during the run window",
], color=RED, fill="#FDF0EE", title_color=RED)

d.legend([
    (GREEN, None, "Client through the TGW peering"),
    (PURPLE, None, "Control: client attached to the firewall's TGW"),
    (TEAL, None, "Firewall → ALB (endpoint chosen per flow)"),
    (ORANGE, None, "DNS resolution (az3 client only)", "dash"),
    (MUTED, None, "Logs", "dash"),
], cols=3)

d.save(HERE / "lab-topology")
