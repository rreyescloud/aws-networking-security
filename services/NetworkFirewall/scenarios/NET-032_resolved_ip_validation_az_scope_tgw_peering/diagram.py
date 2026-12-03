"""NET-032 architecture diagram (field case) -> architecture.svg / architecture.png."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(next(p for p in HERE.parents if (p / "tools/diagrams").is_dir()) / "tools/diagrams"))
from awsdiag import Diagram, ORANGE, BLUE, GREEN, RED, PURPLE, TEAL, MUTED  # noqa: E402

d = Diagram(2000, 1260)

# --- Groups
d.group(20, 20, 1960, 870, "cloud", "AWS Cloud")
d.group(50, 80, 1900, 790, "region", "Region")
d.group(80, 140, 440, 700, "account", "Non-production network")
d.group(105, 195, 390, 445, "vpc", "Client VPC")
d.group(125, 245, 350, 115, "private_subnet", "Subnet · AZ 2")
d.group(125, 485, 350, 130, "private_subnet", "Subnet · AZ 3")
d.group(620, 140, 780, 700, "account", "Production network (firewall)")
d.group(800, 230, 330, 210, "az", "AZ 2")
d.group(800, 460, 330, 210, "az", "AZ 3")
d.group(1430, 140, 500, 700, "account", "Production workloads")
d.group(1455, 195, 450, 620, "vpc", "Server VPC · load balancer in 3 AZs")

# --- Client side
d.node("Amazon-EC2_Instance", 220, 300, ["Client", "AZ 2"], size=48, pos="right")
d.node("Amazon-EC2_Instance", 220, 550, ["Other clients", "AZ 3"], size=48, pos="right")
d.node("Amazon-Route-53_Resolver", 380, 420, ["Route 53 Resolver"], size=48, pos="below", label_size=13)
d.node("Amazon-Route-53_Resolver-DNS-Firewall", 220, 740, ["DNS Firewall rule group", "associated with client + server VPCs"], size=44, pos="right", label_size=13)

# --- Transit gateways and firewall
d.node("AWS-Transit-Gateway", 570, 300, ["TGW", "non-prod"], size=48, pos="below", label_size=13)
d.node("AWS-Transit-Gateway", 720, 300, ["TGW prod"], size=48, pos="above", label_size=13)
d.text(645, 280, "peering", 13, 700, ORANGE)
d.node("AWS-Network-Firewall_Endpoints", 880, 300, None, size=48)
d.node("AWS-Network-Firewall_Endpoints", 880, 530, None, size=48)
d.box(820, 350, 290, 75, "Resolutions recorded in AZ 2", ["app.example.com ✓ (client resolved it)"],
      color="#8C4FFF", fill="#F7F3FF", size=13)
d.box(820, 580, 290, 75, "Resolutions recorded in AZ 3", ["empty until an AZ 3 client resolves"],
      color="#8C4FFF", fill="#F7F3FF", size=13)

# --- Servers
d.node("Elastic-Load-Balancing_Application-Load-Balancer", 1680, 300, ["LB IP · AZ 2"], size=48, pos="right")
d.node("Elastic-Load-Balancing_Application-Load-Balancer", 1680, 530, ["LB IP · AZ 3"], size=48, pos="right")
d.node("Elastic-Load-Balancing_Application-Load-Balancer", 1680, 730, ["LB IP · AZ 1", "(no firewall endpoint)"], size=48, pos="right")

# --- Flow 1: DNS
d.arrow([(220, 326), (220, 420), (352, 420)], ORANGE)
d.badge(220, 380, 1, ORANGE)
# --- Flow 2: answer recorded in the client's AZ
d.arrow([(408, 420), (600, 420), (600, 392), (816, 392)], BLUE, dash="4,5")
d.badge(500, 420, 2, BLUE)
# --- Flow 3: TLS through the peering
d.arrow([(246, 300), (544, 300)], GREEN)
d.arrow([(596, 300), (694, 300)], GREEN)
d.badge(400, 300, 3, GREEN)
d.text(400, 275, "TLS 443 · SNI app.example.com", 13, 600, GREEN, bg=True)
# --- Flow 4: the flow uses the endpoint in the destination's AZ
d.arrow([(746, 300), (854, 300)], GREEN)
d.arrow([(720, 326), (720, 530), (854, 530)], GREEN, dash=True)
d.badge(720, 460, 4, GREEN)
# --- Flow 5: validation in the endpoint's AZ
d.arrow([(906, 300), (1654, 300)], TEAL)
d.badge(1200, 300, 5, TEAL)
d.text(1330, 278, "AZ 2 has the resolution → PASS (10/10)", 13, 700, TEAL, bg=True)
d.arrow([(906, 530), (1250, 530)], RED, dash=True)
d.mark(1272, 530, False)
d.text(1330, 505, "AZ 3 has no resolution → default drop (0/10)", 13, 700, RED, bg=True)
d.arrow([(1410, 530), (1410, 730), (1654, 730)], PURPLE, dash="2,6", width=2.5)
d.text(1660, 790, "AZ 1: flows split between the endpoints → ~50 %", 13, 600, PURPLE, bg=True)

# --- Metadata explanation
d.box(650, 690, 740, 130, "Why: the client's AZ never reaches the firewall", [
    "TGW adds Geneve metadata: subnet-ID TLV, or source-context TLV (context-enabled TGW + context store)",
    "For traffic that enters through the peering, no usable client AZ arrives (100 % of lookups)",
    "The engine silently falls back to the endpoint's AZ: no error, no metric",
], color=RED, fill="#FDF0EE", size=13)

# --- Notes
d.note(20, 920, 630, 140, "What the customer sees", [
    "Client in AZ 2 → destination in AZ 2: passes",
    "→ AZ 3: fails until an AZ 3 client resolves the name",
    "→ AZ 1 (no endpoint): about half the time",
])
d.note(680, 920, 640, 140, "Expected (documentation)", [
    "A TGW-attached firewall carries the client's AZ",
    "Validation should use the client's AZ (AZ 2) for every destination",
    "Adding endpoints in every AZ does not change this",
], color="#8C4FFF", fill="#F7F3FF", title_color="#6A35D9")
d.note(1350, 920, 630, 140, "Mitigation until a fix", [
    "Keep SNI-only rules on the affected paths",
    "or attach client VPCs directly to the firewall's TGW",
    "Validate per AZ before enforcing",
], color=RED, fill="#FDF0EE", title_color=RED)

d.legend([
    (ORANGE, 1, "DNS query from the client (AZ 2)"),
    (BLUE, 2, "Resolution recorded in the client's AZ"),
    (GREEN, 3, "TLS through the TGW peering"),
    (GREEN, 4, "Flow handled by the endpoint in the destination's AZ"),
    (TEAL, 5, "Validated against the endpoint's AZ"),
    (RED, None, "No resolution in that AZ → fail", "dash"),
], cols=3)

d.save(HERE / "architecture")
