"""NET-037 architecture diagram -> architecture.svg / architecture.png."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(next(p for p in HERE.parents if (p / "tools/diagrams").is_dir()) / "tools/diagrams"))
from awsdiag import Diagram, ORANGE, BLUE, GREEN, RED, PURPLE, TEAL, MUTED  # noqa: E402

d = Diagram(2000, 1220)

# --- Groups
d.group(20, 20, 1960, 840, "cloud", "AWS Cloud")
d.group(50, 80, 1600, 760, "region", "Region")
d.group(80, 140, 1540, 670, "vpc", "QA egress VPC · 10.0.0.0/16")
d.group(110, 200, 260, 230, "private_subnet", "Workload subnet")
d.group(420, 200, 900, 560, "generic", "Network Firewall (endpoint in each of 2 AZs)")
d.group(1360, 200, 230, 230, "public_subnet", "Public subnet")
d.group(1690, 140, 270, 670, "internet", "Internet")

# --- Nodes
d.node("Amazon-EC2_Instance", 240, 310, ["QA workloads", "10.0.1.0/24"], pos="below")
d.node("AWS-Network-Firewall_Endpoints", 520, 310, ["Endpoint", "stateless engine"], pos="below", label_size=13)
d.box(640, 265, 170, 90, "Queue", ["fills, then overflows", "~200k packets / AZ"], color="#7D8998", fill="#FFFFFF", size=12)
d.node("AWS-Network-Firewall", 950, 310, ["Stateful engine", "shared by every rule group"], pos="above", weight=600, label_size=13)
d.box(1060, 245, 240, 130, "Generated rules", ["223 IP-layer rules", "one per domain", "every protocol, every packet"], color=RED, fill="#FDF0EE", size=12)
d.node("Amazon-Route-53_Resolver-DNS-Firewall", 950, 560, ["Route 53 resolution data", "1 lookup per rule, waits for each"], size=48, pos="right", label_size=13)
d.node("Amazon-VPC_NAT-Gateway", 1475, 310, "NAT gateway")
d.node("Server", 1825, 260, ["Web", "TCP 443"])
d.node("Server", 1825, 470, ["NTP", "UDP 123"])
d.node("Server", 1825, 680, ["Kafka brokers", "TCP 9092"])
d.box(450, 600, 380, 130, "What the client sees", ["SYN, SYN, SYN … no SYN-ACK, no RST", "flows/min: ~5k → ~77k (retry storm)", "99 % SYN-only, route53_resolved_ip = true"],
      color=RED, fill="#FDF0EE", size=13)

# --- Flows
d.arrow([(270, 310), (492, 310)], GREEN)
d.badge(380, 310, 1, GREEN)
d.arrow([(548, 310), (636, 310)], ORANGE)
d.arrow([(814, 310), (922, 310)], ORANGE, dash=True)
d.badge(870, 310, 2, ORANGE)
d.arrow([(950, 340), (950, 530)], PURPLE, both=True)
d.badge(950, 450, 3, PURPLE)
d.text(1010, 455, ["× 223 per packet", "no negative cache"], 13, 700, PURPLE, bg=True, anchor="start")
d.arrow([(978, 300), (1040, 300)], RED, dash="2,6", width=2.5)
d.arrow([(1300, 310), (1447, 310)], RED, dash=True)
d.mark(1380, 310, False)
d.badge(1340, 290, 4, RED)
d.text(1180, 405, "stateful: 0 received · 0 dropped", 13, 700, RED, bg=True)
d.arrow([(1503, 310), (1650, 310), (1650, 260), (1788, 260)], MUTED, dash=True)
d.arrow([(1650, 310), (1650, 470), (1788, 470)], MUTED, dash=True)
d.arrow([(1650, 470), (1650, 680), (1788, 680)], MUTED, dash=True)
d.arrow([(520, 385), (520, 596)], RED, dash="2,6", width=2.5)
d.badge(520, 490, 5, RED)

# --- Notes
d.note(20, 890, 630, 140, "Why it stalls", [
    "Resolved-only list = IP-layer rules on every protocol",
    "Non-matching destination: up to 223 lookups per packet",
    "Alert-only default: no verdict ends the evaluation",
], color=RED, fill="#FDF0EE", title_color=RED)
d.note(680, 890, 640, 140, "Why the combined list is safe", [
    "[RESOLVED, HTTP_HOST, TLS_SNI] inherits the TLS/HTTP scope",
    "One evaluation per connection (ClientHello / Host)",
    "Same 223 domains: no impact",
], color="#8C4FFF", fill="#F7F3FF", title_color="#6A35D9")
d.note(1350, 890, 630, 140, "Service-side fix (in deployment)", [
    "One lookup per destination IP returns all its resolved domains",
    "Cached for a short window; rules answered locally",
    "Cost no longer grows with domains × packets",
])

d.legend([
    (GREEN, 1, "Egress from QA workloads"),
    (ORANGE, 2, "Stateless engine queues packets for the stateful engine"),
    (PURPLE, 3, "One lookup per resolved-domain rule"),
    (RED, 4, "Stateful engine stops reading: nothing leaves"),
    (RED, 5, "Clients retransmit SYNs into a silent firewall"),
    (MUTED, None, "Egress destinations (all fail)", "dash"),
], cols=3)

d.save(HERE / "architecture")
