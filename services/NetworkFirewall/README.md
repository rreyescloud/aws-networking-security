# Network Firewall — Managed Stateful/Stateless Inspection

## Enterprise Experience

Implemented AWS Network Firewall solutions for enterprise customers across financial services, healthcare, energy, technology, and telecommunications sectors. Specialized in centralized inspection architectures, TLS inspection, Suricata rule development, and multi-region deployments at scale.

Key highlights:
- Designed **centralized TGW inspection** architectures for 90+ spoke VPCs across 6 regions
- Planned **VPC-type to TGW-type (Network Function) migration** with session continuity strategy
- Resolved **TLS Inspection certificate requirements** — documented ACM public vs imported vs Private CA compatibility matrix
- Identified **firewall endpoint scaling time (10-15 min)** causing packet drops during traffic spikes — pre-warming strategy
- Built **Suricata IDS/IPS rules** for SQL injection, data exfiltration, and ransomware IoC blocking
- Discovered **domain list limitation** — only inspects HTTP/HTTPS, not SMTP or custom TLS ports (resolved IP validation now closes this gap — see NET-029)
- Documented **Stream Exception Policy** behavior — packets not logged in alerts, only in CloudWatch metric

40+ cases across 7+ industries | Top category: Deployment / Architecture (30%)

---

## Documentation

- **[NF Overview](docs/NF.md)** — architecture, packet flow, stateless vs stateful, TCP/TLS diagram
- **[Rules](docs/Rules.md)** — stateless, stateful, Suricata syntax, domain lists, evaluation order
- **[Deployment Models](docs/Deployment-Models.md)** — single-AZ, multi-AZ, TGW centralized, asymmetric routing
- **[Deployment Models Blog](docs/Deployment-Models-Blog.md)** — breakdown of the published deployment-model guidance
- **[Centralized Egress with NAT + NFW](docs/Centralized-Egress-NAT-NFW-Whitepaper.md)** — whitepaper notes on the centralized egress pattern
- **[Best Practices](docs/Best-Practices.md)** — operational and rule-design guidance
- **[TLS Inspection](docs/TLS-Inspection.md)** — inbound/outbound, certificate matrix, cross-account, NF Proxy
- **[Logging](docs/Logging.md)** — FLOW/ALERT types, destinations, CloudWatch resource policy, checklist
- **[Troubleshooting](docs/Troubleshooting.md)** — layer 3-7 checklist, TCP idle timeout, stream exceptions
- **[Labs](docs/Labs.md)** — domain list, performance comparison, IDS/IPS, multi-AZ TGW
- **[Business Cases](docs/Business-Cases.md)** — financial sector: PCI-DSS, segmentation, trading, CI/CD
- **[Cases Worked](docs/Cases-Worked.md)** — enterprise patterns by industry

## Scenarios

NET-004 to NET-017 are Lab tier — each ships a deploy script with a `teardown` path. NET-029 is Case analysis (CLI-first replication method defined, not yet run). NET-032 is Lab tier (run in us-west-2 and in the field Region; the field symptom did not reproduce in either). NET-037 is Case analysis.

- **[NET-004](scenarios/NET-004_tls_inspection_cross_signed_cert/)** — TLS inspection rejects a cross-signed certificate · Capital Markets
- **[NET-005](scenarios/NET-005_asymmetric_routing_regional_natgw/)** — asymmetric routing with regional NAT Gateway and multi-AZ firewall · Airlines
- **[NET-010](scenarios/NET-010_container_attributes_referencing/)** — container attributes referencing on EKS · Technology
- **[NET-011](scenarios/NET-011_suricata_domain_allowlist_syn_drop/)** — Suricata domain allowlist never matches, catch-all drop kills the SYN · Regulated Financial Services
- **[NET-017](scenarios/NET-017_fms_egress_regional_natgw_symmetry/)** — Firewall Manager centralized egress can't stay symmetric with a regional NAT Gateway and appliance mode · IT Consulting
- **[NET-029](scenarios/NET-029_resolved_ip_validation_non_http_domain_egress/)** — resolved IP validation: domain-based egress for SSH/SFTP and SNI anti-spoofing with Route 53 Resolver provenance · Regulated Financial Services *(Case analysis)*
- **[NET-032](scenarios/NET-032_resolved_ip_validation_az_scope_tgw_peering/)** — resolved IP validation on a transit gateway-attached firewall with clients behind a TGW peering: field sees the endpoint's AZ (confirmed service-side defect); labs in two Regions show the client's AZ · Consumer Internet *(Lab)*
- **[NET-037](scenarios/NET-037_resolved_domain_only_domain_list_stateful_engine_stall/)** — a domain list with only `AWS_ROUTE_53_RESOLVED_DOMAIN` stalls the stateful engine: per-packet, per-domain lookups take down all egress · Media / Education *(Case analysis)*

## Industries Served

- **Financial Services / Banking** — PCI-DSS CDE isolation, multi-tenant segmentation (Chinese Wall), trading systems allowlists, CI/CD egress filtering
- **Healthcare** — TLS Inspection for Epic Systems vendor services; HTTP header parsing limitation across TCP boundaries
- **Energy** — VMware Cloud to AWS production traffic inspection
- **Enterprise (Multi-Account)** — Firewall Manager adoption at scale; VPC-type to TGW-type migration with session continuity
- **Technology / SaaS** — SSE streaming compatibility; Suricata optimization for 400+ domain allowlists
- **Telecommunications** — Oracle TNS timeouts through NF; Kerberos/LDAP port requirements (389 vs 636)
- **Capital Markets / Fintech** — TLS Inspection certificate requirements for inbound inspection of trading APIs
