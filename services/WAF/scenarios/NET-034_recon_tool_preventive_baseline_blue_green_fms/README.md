# NET-034 — Automated Reconnaissance Tool with a Known User-Agent: A Preventive WAF Baseline for Blue/Green Web ACLs

**Tier:** Case analysis
**Status:** Written on 2026-11-30 from a sanitized field case (the WAF logs were analyzed by the customer, and the web ACL configuration by AWS). Notes and findings only: the preventive baseline below is a design recommendation and has not been replicated.
**Services:** AWS WAF (custom byte-match rules, labels, rate-based rules with scope-down, Anonymous IP list, Bot Control COMMON) · AWS Firewall Manager · Elastic Load Balancing (ALB) · CloudWatch Metrics / Alarms · Amazon SNS · CloudWatch Logs

Related:
- [NET-033](../NET-033_agentic_attack_tool_static_fingerprints_count_mode_controls/): an agentic attack tool evades static fingerprint rules while the controls that would stop it stay in Count. This is the reactive side; NET-034 is the preventive side.
- [NET-026](../NET-026_automated_vulnerability_scan_cloudfront_waf_layers/): automated vulnerability scanning, layered managed rules and log-based impact analysis.

## Business Context — Public sector — state election information portal

- A public-sector organization runs a public election information portal: calendars, statistics, voter registration information.
- The site is read-mostly and public. Election periods make it a likely target for reconnaissance and for availability attacks.
- Two production environments, **blue** and **green**, run in two Regions. Each has its own ALB and its own regional web ACL.
- AWS Firewall Manager retrofits both web ACLs, with **separate rule groups** for blue and green. The organization's security office must approve WAF changes.

## Problem Statement

- The customer read public research on an automated reconnaissance tool. The research says that the tool sends **hardcoded User-Agent strings** (`scanner-ua/0.4` and `authorized-pentest` in this write-up).
- A search over 3 months of green WAF logs found **4 requests** with `scanner-ua/0.4`, from two IP addresses at **web hosting providers**, as GET requests to public pages over two weeks.
- All 4 requests reached the **default action (Allow)**.
- The customer asked whether to block those IP addresses or ranges.
- Already in place: an hourly script that searches the WAF logs for the two User-Agent strings and alerts.

## Architecture

```
Clients / scanner ──HTTPS──▶ ALB blue  (Region A) ──▶ web ACL blue  ──▶ app
                  ──HTTPS──▶ ALB green (Region B) ──▶ web ACL green ──▶ app
                                     ▲                     ▲
                        Firewall Manager policy (retrofit): separate rule groups per environment

web ACL (both, before the change)
  ├─ Amazon IP reputation list
  ├─ Core rule set · Known bad inputs · PHP · WordPress · Anti-DDoS
  ├─ customer rule groups: admin access, supplemental block, path access, rate limit
  ├─ blue only: IP set block rule (manual blocklist)
  └─ default action: Allow
```

## Root Cause / Recommendation

This is a design case, not a defect.

Why the requests passed:
- No rule inspects the `User-Agent` header.
- The managed rule groups look for attack payloads, bad reputation and volume. Four simple GET requests to public pages match none of them.
- The web ACL has no Anonymous IP list and no Bot Control.
- The manual IP blocklist exists only in blue, so it would not have applied to green even if the IPs had been on it.

Why blocking the IP addresses alone is weak:
- Both addresses belong to hosting providers. A scanner moves to a new address cheaply.
- An IP blocklist acts after the fact. It grows without limit and needs someone to maintain it.

### The preventive baseline (fingerprint-dependent → fingerprint-independent)

Apply every layer to **both** web ACLs through the Firewall Manager policy. Put the shared layers in one rule group that both environments reference, so blue and green can't drift apart.

| # | Layer | What it stops | Start | Then |
|---|---|---|---|---|
| 1 | **Known-fingerprint rule:** `User-Agent` contains any published string of the tool (lowercase). Add a custom label, for example `custom:recon:known-ua` | The tool as published | Count, 24–48 h | Block |
| 2 | **Anonymous IP list:** `HostingProviderIPList` | Traffic from hosting and cloud networks, the usual source for scanners | Count, with a label | Label-scoped controls (layer 3), or Block on sensitive paths only |
| 3 | **Rate-based rule scoped down on the hosting label**: a much lower limit for requests that carry `awswaf:managed:aws:anonymous-ip-list:HostingProviderIPList` | Slow, distributed reconnaissance from hosting networks, even with a new User-Agent | Count | Block |
| 4 | **Bot Control, COMMON level**: `SignalNonBrowserUserAgent`, `CategoryHttpLibrary` | Non-browser clients that don't claim to be a known good bot | Count, review the labels | Block or Challenge on HTML paths |
| 5 | **IP set blocklist (shared)** | Repeat offenders confirmed by the team | Empty | Add confirmed IPs, with an expiry review |
| 6 | **Real-time detection**: CloudWatch alarm on the **label** metrics (`LabelName` dimension) of layers 1–3, sent to SNS | Alerts within minutes instead of the hourly log script | — | — |

Notes:
- The User-Agent is set by the client, so layer 1 is one signal and not the only control. Layers 2–4 don't depend on the published fingerprint and still work when the tool changes its User-Agent (see NET-033).
- Legitimate services (uptime monitors, partners, feed readers) also run on hosting providers. Keep layer 2 in Count, and use labels and scoped rate limits rather than a blanket Block. Add an allow rule for known monitors before layers 2–4.
- Bot Control has additional charges. Evaluate the cost before you enable it.
- Order matters: Count rules add labels and metrics and continue; the first Block ends the evaluation.
- **Metrics with Firewall Manager:** when Firewall Manager deploys the web ACL, rules with a Count action don't show their metrics in the member account, and Count rules inside rule groups don't emit web ACL-level metrics. So alarm on **label** metrics: a label added by a Count rule is rolled up into the terminating action of the request (`AllowedRequests` with `LabelName = known-ua`, for example). Label metrics are visible in the web ACL owner account.

## Resolution

Recommended to the customer, in this order:
1. Add the known-fingerprint rule to **both** web ACLs in Count, review the logs, then switch to Block.
2. Add the Anonymous IP list in Count. Review what `HostingProviderIPList` matches over a week.
3. Optionally evaluate Bot Control COMMON in Count.
4. Keep the hourly script as a backstop, but alert on the WAF rule metrics instead: the rule acts in real time and adds metrics without log processing.

The customer passed the recommendation to the organization's security office for approval before deploying it on both production web ACLs.

## Troubleshooting Path

1. Find the request in the WAF logs: `action`, `terminatingRuleId` and `labels`. If `terminatingRuleId` is `Default_Action`, no rule matched.
2. List the rules of **each** web ACL (`get-web-acl`) and compare blue with green. Look for rules that exist in only one of them.
3. Check whether any rule inspects `User-Agent` (byte match / regex on `SingleHeader: user-agent`).
4. Check the source IPs against the Anonymous IP list: enable the group in Count and look for the `HostingProviderIPList` label.
5. Check the per-rule CloudWatch metrics for `CountedRequests` before you switch a rule to Block.

## References

- String match rule statement — https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-string-match.html
- IP reputation rule groups (Anonymous IP list) — https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-ip-rep.html
- Rate-based rule statement (scope-down) — https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-rate-based.html
- Label match rule statement — https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-label-match.html
- AWS WAF Bot Control rule group — https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-bot.html
- AWS WAF metrics — https://docs.aws.amazon.com/waf/latest/developerguide/waf-metrics.html
- AWS Firewall Manager AWS WAF policies — https://docs.aws.amazon.com/waf/latest/developerguide/waf-policies.html
