# AWS Networking & Network Security — Solutions and Knowledge Base

Portfolio of real-world AWS networking and network-security work covering VPC connectivity, Route 53, Network Firewall, and WAF/Shield. Each service carries a documentation set, enterprise case patterns drawn from production support work, and scenarios written up in enough detail to be reproduced.

## Services

- **[VPC](services/VPC/)** — PrivateLink, cross-region private access, Transit Gateway inspection, hybrid connectivity. Docs on endpoints, connectivity, components and troubleshooting.
- **[Route 53](services/R53/)** — ARC failover and Region Switch, multi-region DR, Resolver and Global Resolver, query logging, DNSSEC. Docs on records, resolver, health checks and domains.
- **[Network Firewall](services/NetworkFirewall/)** — Suricata rule development, TLS inspection, centralized egress and TGW inspection models. Docs on rules, deployment models, logging and troubleshooting.
- **[Transit Gateway](services/TransitGateway/)** — hub-and-spoke at organization scale, segmentation through association and propagation, tag-driven attachment lifecycle, AWS Solutions orchestration on top of TGW.
- **[WAF, Shield & Firewall Manager](services/WAF/)** — managed rule tuning, Bot Control, rate-based protection, DDoS response, centralized policy. Docs on rules, logging, integrations and onboarding.

## Scenario Tiers

Scenarios come in two tiers, declared at the top of every scenario README so you know what you are getting before you read it.

- **Lab** — reproducible end to end. Ships a deploy script with a `teardown` path, an architecture diagram, and the results actually observed when it ran.
- **Case analysis** — no deploy script by design. The value is the investigation: problem statement, evidence, root cause and the reasoning that resolved it. Some of these are cases where building a lab would add nothing (a DDoS mitigation comparison, for instance).

## Scenarios

**Lab**

- **[NET-001](services/VPC/scenarios/NET-001_s3_crossaccount/)** — S3 private cross-account cross-region connectivity · Fintech
- **[NET-003](services/R53/ApplicationRecoveryController/scenarios/NET-003_arc_region_switch_off_fails/)** — Multi-region failover with ARC Region Switch + Aurora Global Database · Financial Services
- **[NET-004](services/NetworkFirewall/scenarios/NET-004_tls_inspection_cross_signed_cert/)** — TLS inspection rejects a cross-signed certificate · Capital Markets
- **[NET-005](services/NetworkFirewall/scenarios/NET-005_asymmetric_routing_regional_natgw/)** — Asymmetric routing with regional NAT Gateway and multi-AZ firewall · Airlines
- **[NET-006](services/WAF/scenarios/NET-006_waf_bot_control_api_chatbot/)** — WAF Bot Control for a public API chatbot · Public Sector
- **[NET-010](services/NetworkFirewall/scenarios/NET-010_container_attributes_referencing/)** — Network Firewall container attributes referencing on EKS · Technology
- **[NET-011](services/NetworkFirewall/scenarios/NET-011_suricata_domain_allowlist_syn_drop/)** — Suricata domain allowlist never matches, catch-all drop kills the SYN · Regulated Financial Services
- **[NET-014](services/WAF/scenarios/NET-014_waf_ai_traffic_monetization_x402/)** — WAF AI traffic monetization over x402 · Content and API providers
- **[NET-020](services/TransitGateway/scenarios/NET-020_stno_console_scan_pagination/)** — STNO console hides pending TGW requests past one DynamoDB Scan page · Public Sector / Research Computing
- **[NET-023](services/WAF/scenarios/NET-023_per_account_login_failure_limiting/)** — Per-account login failure limiting on a custom OAuth token endpoint · SaaS
- **[NET-024](services/WAF/scenarios/NET-024_custom_block_response_managed_rule_groups/)** — One custom block response for every WAF block, including AWS managed rule groups · Banking
- **[NET-035](services/WAF/scenarios/NET-035_brotli_decoder_cve_header_rule_before_terminating_allows/)** — Brotli decoder CVE behind CloudFront: block the `Content-Encoding` header before terminating Allow rules · Transportation
- **[NET-036](services/WAF/scenarios/NET-036_captcha_attempts_billed_on_challenge_only_webacl/)** — CAPTCHA attempts billed on a Challenge-only web ACL: block the solver before the interstitial · Public Sector
- **[NET-038](services/WAF/FirewallManager/scenarios/NET-038_fms_block_all_playbook_apigw_stage_staged_rollout/)** — Firewall Manager "block all traffic" incident playbook: a pre-staged kill switch for API Gateway stages · Insurance

**Case analysis**

- **[NET-002](services/R53/scenarios/NET-002_r53_query_logging/)** — Resolver query logging, four recurring problem categories · General
- **[NET-007](services/VPC/scenarios/NET-007_dms_aurora_kafka_latency/)** — DMS CDC latency from Aurora MySQL to Kafka · Accounting SaaS
- **[NET-008](services/R53/scenarios/NET-008_global_resolver_troubleshooting/)** — Global Resolver failure modes · General
- **[NET-009](services/R53/scenarios/NET-009_eks_zonal_shift_recovery_delay/)** — EKS zonal shift recovery delay after expiry · Financial Services
- **[NET-012](services/WAF/scenarios/NET-012_shield_l7am_to_antiddos_amr_migration/)** — Shield Advanced L7AM vs the AntiDDoS managed rule set · Financial Services
- **[NET-025](services/WAF/scenarios/NET-025_webacl_architecture_review_eks_alb/)** — AWS WAF web ACL architecture review for EKS ingress load balancers · Banking Software
- **[NET-026](services/WAF/scenarios/NET-026_automated_vulnerability_scan_cloudfront_waf_layers/)** — Automated vulnerability scanning through CloudFront: layered WAF blocking and log analysis · Agriculture Technology
- **[NET-027](services/WAF/scenarios/NET-027_sqli_managed_rule_blocks_jql_query_args/)** — SQLi managed rule blocks issue-tracker JQL/ZQL query arguments after a web ACL override change · Pension Administration Software
- **[NET-028](services/WAF/scenarios/NET-028_waf_log_filter_keep_block_count/)** — AWS WAF logging filter that keeps BLOCK and Count matches while dropping benign ALLOW traffic · Media / Video Streaming
- **[NET-029](services/NetworkFirewall/scenarios/NET-029_resolved_ip_validation_non_http_domain_egress/)** — Network Firewall resolved IP validation: domain egress control beyond HTTP/HTTPS and SNI spoofing · Regulated Financial Services
- **[NET-030](services/R53/scenarios/NET-030_intermittent_dns_failures_fail_closed_firewall_linklocal_limit/)** — Intermittent per-host DNS outages: link-local 1,024 pps limit vs fail-closed DNS Firewall · Technology / Internal Platform
- **[NET-031](services/WAF/scenarios/NET-031_residential_proxy_pool_bot_control_label_scoping/)** — Residential proxy pool with real browsers evades Bot Control ML: scope label rules to the abused endpoints · Retail / E-commerce
- **[NET-032](services/NetworkFirewall/scenarios/NET-032_resolved_ip_validation_az_scope_tgw_peering/)** — Network Firewall resolved IP validation fails across AZs for clients behind a TGW peering · Consumer Internet / On-demand Services
- **[NET-037](services/NetworkFirewall/scenarios/NET-037_resolved_domain_only_domain_list_stateful_engine_stall/)** — Network Firewall stateful engine stall with a resolved-domain-only domain list · Media / Education
- **[NET-034](services/WAF/scenarios/NET-034_recon_tool_preventive_baseline_blue_green_fms/)** — Automated reconnaissance tool with a known User-Agent: a preventive WAF baseline for blue/green web ACLs · Public Sector
- **[NET-033](services/WAF/scenarios/NET-033_agentic_attack_tool_static_fingerprints_count_mode_controls/)** — Agentic attack tool evades static fingerprint rules: the controls that would stop it are in Count · HR Tech

## Structure

```
services/
└── <Service>/
    ├── README.md              ← service index, experience summary, scenario list
    ├── docs/                  ← knowledge base
    │   ├── Cases-Worked.md    ← enterprise case patterns by industry
    │   └── <Topic>.md         ← deep dive per topic
    └── scenarios/
        └── NET-XXX_name/
            ├── README.md      ← tier, problem, architecture, findings
            ├── architecture.png   ← diagram (+ .svg)
            ├── diagram.py         ← regenerates the diagrams
            └── lab/           ← Lab tier only
                └── deploy_lab.py   ← deploy | status | test | teardown
```

## Diagrams

Every diagram is generated from code with [`tools/diagrams/awsdiag.py`](tools/diagrams/) and the official AWS Architecture Icons. Regenerate one scenario with `python3 diagram.py` inside its folder, or all of them with `python3 tools/diagrams/build_all.py`.

## Running a Lab scenario

Lab scenarios take a profile and create real, billable resources. Every one of them has a teardown path — use it.

```bash
cd services/<Service>/scenarios/<scenario>/lab
python deploy_lab.py deploy      # create everything
python deploy_lab.py status      # show current state
python deploy_lab.py teardown    # destroy everything
```

The two oldest scenarios (NET-001, NET-003) predate that convention and use separate scripts:

```bash
python deploy.py --profile <your-aws-profile> --account-id <your-account-id>
python cleanup.py --profile <your-aws-profile>
```

Account IDs, resource IDs and public IPs are placeholders throughout. Deployed-state files and run logs are deliberately excluded from this repository.

## About

**Rreyes Cloud** — Networking & Security Solutions on AWS
