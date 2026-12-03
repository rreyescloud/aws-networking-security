# NET-037 — Network Firewall: a Resolved-Domain-Only Domain List Stalls the Stateful Engine

**Tier:** Case analysis
**Status:** Written on 2026-12-03 from a sanitized field case. AWS confirmed a service-side issue and a service-side fix, which is in deployment. Not reproduced in a lab yet: it needs sustained multi-client load (see [Lab Reproduction Notes](#lab-reproduction-notes)).
**Services:** AWS Network Firewall (stateful domain list, Suricata, Route 53 resolved IP validation) · Route 53 Resolver · Route 53 Resolver DNS Firewall · NAT gateway · CloudWatch

[Architecture](architecture.png) · [Interactive explainer](explainers/explainer.html)

Related: [NET-029](../NET-029_resolved_ip_validation_non_http_domain_egress/) (resolved IP validation design, field case B summary) · [NET-011](../NET-011_suricata_domain_allowlist_syn_drop/) (domain allowlists and the TCP handshake).

## Business Context — Media / Education Platform, QA Egress Inspection

- A media and education company inspects all QA egress through a centralized Network Firewall in two Availability Zones.
- Egress is allowed per domain: a 223-entry wildcard domain list, plus separate `pass` rule groups for NTP (UDP 123) and Kafka (TCP 9092).
- The team wants to extend domain control to traffic without SNI or Host headers, and to long-lived connections, with Route 53 resolved IP validation.

## Problem Statement

- Through infrastructure as code, the team changed the domain list's target types from `[HTTP_HOST, TLS_SNI]` to `[AWS_ROUTE_53_RESOLVED_DOMAIN]` only.
- About 35 seconds after the change, **all egress through the firewall stopped in both AZs**: HTTP, HTTPS, NTP and Kafka.
- The policy has **no default drop**: the only default action is `aws:alert_established_app_layer_to_server`. The documentation says a resolved-domain-only allow list is additive and adds no default drop, so nothing should block.
- Traffic recovered only after a rollback, about 4 minutes later.
- The team saw a gradation in test: 1 domain gave about 5% slow probes, 50 domains about 30 timeouts, 223 domains a full outage. The combined target types `[AWS_ROUTE_53_RESOLVED_DOMAIN, HTTP_HOST, TLS_SNI]` on the same 223 domains had no impact.

## Architecture

![Architecture](architecture.png)

```
QA workloads (10.0.1.0/24)
  -> Network Firewall endpoint (one per AZ) -> stateless engine -> stateful engine
  -> NAT gateway -> internet: web (TCP 443), NTP (UDP 123), Kafka brokers (TCP 9092)
```

- **Policy:** `STRICT_ORDER`, stream exception policy `CONTINUE`, stateful default action `aws:alert_established_app_layer_to_server` only.
- **Rule groups:** the 223-domain `ALLOWLIST` domain list, plus `pass` rule groups for NTP and Kafka.
- **Resolved IP validation:** a DNS Firewall rule group associated with the client VPCs, as the feature requires.

## What the Data Showed

```
CloudWatch AWS/NetworkFirewall, 60 s Sum, both AZs
UTC    Stateless received   Stateful received   Dropped
13:10  ~0.7–1.0 M           ~0.7–1.0 M          0
13:12  ~150–170 k           0                   0
13:13  ~125–130 k           0                   0
13:14  ~120 k               0                   0
13:16  ~1.0–1.4 M           ~1.4–1.6 M          0      (after rollback)
```

- **Engine stall, not a rule drop.** The stateless engine kept receiving packets, so traffic reached the endpoints. The stateful engine processed **0** packets and dropped **0**.
- **On recovery,** `StreamExceptionPolicyPackets` spiked to about 3,000–3,700 per AZ: flows came back without state.
- **Flow logs:** egress flows went from about 5,000 to 77,000 per minute, a client retry storm. 99% were SYN-only (`tcp_flags=02`, `state=new`) with no reply. `route53_resolved_ip=true` on more than 99%: the destinations **were** resolved.
- **Change history:** combined target types ×223 (capacity 447): no impact. Resolved-only ×223 (capacity 223) for 65 s: traffic dip. Resolved-only ×223 for 4 minutes: full stall. Resolved-only ×1, in a separate rule group: no stall.

## Root Cause

AWS confirmed a **service-side issue** in how the stateful engine evaluates resolved-domain rules at scale.

1. **The rules move to the IP layer.** With only `AWS_ROUTE_53_RESOLVED_DOMAIN`, the domain list generates one IP-layer rule per domain, for every protocol. Combined with `TLS_SNI`/`HTTP_HOST`, the condition inherits the TLS/HTTP rule's scope and is checked once per connection.
2. **Each rule is a separate lookup.** A destination that matches none of the 223 domains costs up to 223 lookups against the Route 53 resolution data, **on every packet** of the flow.
3. **The negative result isn't reused.** The next packet repeats every lookup.
4. **Nothing gives those flows a final verdict.** The only default action is an alert, so the engine keeps evaluating each packet of every non-matching flow.
5. **The engine is shared.** When the lookups saturate it, every flow stops, including NTP and Kafka with their own `pass` rule groups.

On the wire, clients only see **SYNs that nobody answers**: no RST, no ICMP, no TLS alert.

## Resolution

- **Immediate:** roll back to `[HTTP_HOST, TLS_SNI]`, or use the combined target types `[AWS_ROUTE_53_RESOLVED_DOMAIN, HTTP_HOST, TLS_SNI]`. Both evaluate once per TLS/HTTP connection.
- **Service-side fix (in deployment):** the engine looks up the full set of resolved domains for a destination IP **once** and caches it for a short window, so resolved-domain rules no longer cost one lookup per rule per packet. Until it reaches your Region, don't use resolved-domain-only domain lists at this scale.
- **For protocols without SNI or Host:** write a small number of Suricata rules with `aws_route_53_resolved_domain`, scoped by protocol, port and `flow:to_server, established` (see NET-029).

## Troubleshooting Path

1. **Egress stops right after a rule group change** → roll back first, then investigate.
2. **Check whether the engine processes at all.** Stateful `ReceivedPackets` at 0 while Stateless `ReceivedPackets` stays high, with `DroppedPackets` at 0, is an engine stall, not a rule drop.
3. **Check the flow logs.** A burst of SYN-only flows with no reply confirms that clients retransmit into a silent firewall.
4. **Correlate with CloudTrail.** Find the `UpdateRuleGroup` event and compare `TargetTypes` and consumed capacity before and after.
5. **Check recovery.** A spike in `StreamExceptionPolicyPackets` after the rollback shows lost flow state.
6. **Escalate** with the metrics, the flow logs and the CloudTrail events. The cause is inside the engine and isn't visible in the rule logs.

## Lab Reproduction Notes

Not run yet. A stall needs sustained traffic from several clients toward destinations that don't match the list. A single Lambda probe isn't enough.

### Replication Method — CLI-first

⚠️ Lab account only, with a scripted rollback ready.

1. **Deploy** a firewall in two AZs with `STRICT_ORDER`, stream exception `CONTINUE`, and only `aws:alert_established_app_layer_to_server` as default action. Enable FLOW and ALERT logging.
2. **Create the domain list** with 223 wildcard domains and `[HTTP_HOST, TLS_SNI]`, plus `pass` rule groups for UDP 123 and TCP 9092.
   ```bash
   aws network-firewall create-rule-group --rule-group-name rg-domains --type STATEFUL --capacity 500 \
     --rule-group '{"RulesSource":{"RulesSourceList":{"Targets":[".example.com", "..."],"TargetTypes":["HTTP_HOST","TLS_SNI"],"GeneratedRulesType":"ALLOWLIST"}}}'
   ```
   Expected: capacity about 2 × domains.
3. **Generate load** from several clients: TLS to allowed domains, NTP, a persistent TCP stream, and connections to destinations outside the list. Run a probe loop that records the result every second.
4. **Break it:** switch the target types to `[AWS_ROUTE_53_RESOLVED_DOMAIN]` with 1, 50 and 223 domains, one run each.
   ```bash
   aws network-firewall update-rule-group --rule-group-name rg-domains --type STATEFUL \
     --update-token "$(aws network-firewall describe-rule-group --rule-group-name rg-domains --type STATEFUL --query UpdateToken --output text)" \
     --rule-group '{"RulesSource":{"RulesSourceList":{"Targets":[...],"TargetTypes":["AWS_ROUTE_53_RESOLVED_DOMAIN"],"GeneratedRulesType":"ALLOWLIST"}}}'
   ```
5. **Verify:** compare Stateful and Stateless `ReceivedPackets`, `DroppedPackets` and `StreamExceptionPolicyPackets` per AZ at 60 s. 📸 Checkpoint: the metric graph during the run.
6. **Fix:** switch to `[AWS_ROUTE_53_RESOLVED_DOMAIN, HTTP_HOST, TLS_SNI]` and repeat. Expected: no stall. 📸 Checkpoint.
7. **Teardown** in reverse order (logging, firewall, policy, rule groups), only in the lab account.

## Learning Exercises

1. Explain why the combined target types cost one evaluation per connection, and the resolved-only list one evaluation per packet.
2. Why did NTP and Kafka fail, even though they had their own `pass` rule groups?
3. Which three metrics, read together, tell an engine stall apart from a rule drop?
4. Write a scoped Suricata rule that allows SSH only to IPs resolved for one partner domain, without an IP-layer rule for every protocol.
5. What would change if the policy had a default `aws:drop_established` action?

## References

- [How resolved IP validation works](https://docs.aws.amazon.com/network-firewall/latest/developerguide/route53-resolved-ip-validation-how-it-works.html)
- [Recommendations for configuring resolved IP validation](https://docs.aws.amazon.com/network-firewall/latest/developerguide/route53-resolved-ip-validation-recommendations.html)
- [Stateful domain list rule groups](https://docs.aws.amazon.com/network-firewall/latest/developerguide/stateful-rule-groups-domain-names.html)
- [Network Firewall metrics in CloudWatch](https://docs.aws.amazon.com/network-firewall/latest/developerguide/monitoring-cloudwatch.html)
