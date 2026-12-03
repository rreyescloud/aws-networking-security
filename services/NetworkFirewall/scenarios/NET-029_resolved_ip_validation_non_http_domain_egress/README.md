# NET-029 — Network Firewall Resolved IP Validation: Domain Egress Control Beyond HTTP/HTTPS and SNI Spoofing

**Tier:** Case analysis — design scenario, no lab yet
**Status:** Design written on 2026-11-10 from the Route 53 resolved IP validation launch (2026-10-21). The CLI-first replication method is defined below. Extended on 2026-11-24 with two sanitized field cases (bypass through IP-based pass rules, and an engine stall with a standalone resolved-domain domain list). Lab redeployed on 2026-11-30. All tests and results are in the [Test plan](#test-plan).
**Services:** AWS Network Firewall (firewall policy, stateful rule groups, Suricata) · Route 53 Resolver · Route 53 Resolver DNS Firewall · CloudWatch Logs · EC2 · Systems Manager

![Architecture: resolved IP validation — DNS answer recorded, SFTP to the resolved IP passes, unresolved IP is dropped](architecture.png)

[Interactive explainer](explainers/explainer.html) · `diagram.py` regenerates the diagrams: `python3 diagram.py`

Related: [NET-011](../NET-011_suricata_domain_allowlist_syn_drop/) (a Suricata domain allowlist where the catch-all drop kills the SYN). Resolved-domain rules match on the destination IP, not on the SNI, so they avoid that whole class of problem.

## Business Context — Regulated Financial Services / Partner File Exchange

A regulated financial services company exchanges batch files with external partners over SFTP. It also calls partner APIs over HTTPS. All egress leaves through a centralized inspection VPC with Network Firewall.

Requirements:
- **Domain-based egress for every protocol.** SSH/SFTP may only reach the partners' published hostnames, never an arbitrary IP.
- **No IP allowlists.** Partners move hosts behind DNS without notice.
- **SNI/Host spoofing resistance.** The security team flagged that a process can set an allowed SNI and connect to any IP.
- **Gradual rollout.** Observe first, then enforce, with no surprise outages.

## Problem Statement

- The existing domain allowlist (`TLS_SNI`, `HTTP_HOST`) only inspects HTTP and HTTPS. SFTP on port 22 carries no domain, so the team could only filter it by CIDR, and the CIDRs keep changing.
- A red-team test opened a TLS connection with an allowed SNI to an unrelated IP address. The SNI rule passed it.
- **Considered and rejected:** TLS inspection for the spoofing gap. It doesn't help SSH, and it adds certificate operations for every partner.

## Architecture

- **Accounts:** `<ACCOUNT_NETWORK>` (inspection VPC, Network Firewall, DNS Firewall rule group) and `<ACCOUNT_APP>` (workload spokes).
- **Network:** spoke VPCs `10.10.0.0/16` and `10.20.0.0/16` → Transit Gateway → inspection VPC `10.0.0.0/16` (firewall endpoints + NAT) → internet.
- **DNS:** workloads resolve through the Route 53 Resolver of their own VPC (`.2`). A Route 53 Resolver DNS Firewall rule group `<rslvr-frg-anchor>` is associated with **every spoke VPC**.
- **Firewall policy:** `Route53ResolvedIPValidation` with `DNSFirewallRuleGroupId = <rslvr-frg-anchor>`, plus a stateful rule group with resolved-domain rules.

### Flow — allowed SFTP

1. The workload queries `sftp.partner.example.com` through its VPC Resolver.
2. The Resolver answers `198.51.100.20`. Network Firewall records `198.51.100.20 ↔ sftp.partner.example.com` in its resolved IP cache.
3. The workload opens TCP 22 to `198.51.100.20`, and the traffic reaches the firewall through the TGW.
4. **Policy level:** the source is in `SourceIPRanges` and the destination IP is in the cache, so the check passes.
5. **Rule level:** `pass tcp … 22 (aws_route_53_resolved_domain:".partner.example.com")` matches → PASS.

### Flow — blocked (no DNS, external DNS or spoofed SNI)

1. A process connects to `203.0.113.99`. It skipped DNS, or it used a public resolver or DoH.
2. The IP isn't in the cache, so the policy-level check fails and `Action` applies (`ALERT` / `DROP` / `REJECT`).
3. A spoofed TLS connection (`SNI = api.partner.example.com` toward `203.0.113.99`) also fails the rule that requires SNI **and** resolution to match.

## Root Cause / Design Recommendation

The gap is structural. SNI and Host are values the client controls, and non-HTTP protocols carry no domain at all. Resolved IP validation checks where the destination IP came from: did the VPC's Route 53 Resolver return it in a DNS answer? That closes both gaps without TLS inspection.

**How the feature works (from the documentation):**

| Level | Question | Where |
|---|---|---|
| Policy (required) | Was this IP resolved for *any* domain? | `Route53ResolvedIPValidation` on the firewall policy |
| Rule (optional) | Was this IP resolved for *this* domain? | Domain list target type `AWS_ROUTE_53_RESOLVED_DOMAIN`, or Suricata keyword `aws_route_53_resolved_domain` |

Policy fields:
- `Action` (required): `ALERT` \| `DROP` \| `REJECT`. `ALERT` only tags the connection in flow logs. `REJECT` acts as a drop on non-TCP traffic.
- `DNSFirewallRuleGroupId` (required, `^rslvr-frg-[0-9a-f]+$`): only resolutions in VPCs associated with this rule group count. There is one managed association per policy, and changing it is asynchronous.
- `DNSExpiryExceptionPolicy` (required): `CONTINUE` \| `DROP` \| `REJECT` for traffic to an IP whose cache entry has expired. Entries are kept longer than the record TTL.
- `SourceIPRanges` (optional, up to 100): sources to validate. If you omit the field, it covers the firewall VPC CIDR and any additional VPCs attached to the firewall. An **empty list validates nothing**.
- `BypassDestinationValidationIPRanges` (optional, up to 100): destinations exempt from the policy-level check.
- Both range fields apply to the policy level only. Resolved-domain rules always evaluate.

**Restart warning:** enabling or disabling the feature, or changing `DNSFirewallRuleGroupId`, may restart the stateful engine. Existing flows then follow the stream exception policy. Changing `Action`, the expiry policy or the IP ranges doesn't restart the engine.

## Resolution

Recommended rollout:

1. Enable FLOW and ALERT logging on the firewall.
2. Create (or reuse) a DNS Firewall rule group and associate it with every spoke VPC. It can be empty, because it only serves as the anchor.
3. Add the policy block with `Action = ALERT` and `DNSExpiryExceptionPolicy = CONTINUE` in a maintenance window. In the centralized TGW model, set `SourceIPRanges` explicitly to the spoke CIDRs (see the open questions).
4. Observe for one to two weeks. Exempt legitimate fixed-IP destinations with `BypassDestinationValidationIPRanges`.
5. Switch `Action` to `REJECT`. TCP clients then get a fast, clear failure.
6. Add the resolved-domain rules:

```
pass tcp $HOME_NET any -> $EXTERNAL_NET 22 (aws_route_53_resolved_domain:".partner.example.com"; flow:to_server, established; sid:100;)
drop tcp $HOME_NET any -> $EXTERNAL_NET 22 (flow:to_server, established; sid:101;)
pass tls $HOME_NET any -> $EXTERNAL_NET 443 (tls.sni; content:"api.partner.example.com"; nocase; startswith; endswith; aws_route_53_resolved_domain:"api.partner.example.com"; flow:to_server, established; sid:110;)
```

Syntax rules: wrap the domain in double quotes. Use one keyword per rule, with commas for several domains. A leading dot is the wildcard (`.example.com`, not `*.example.com`). `reject` requires `tcp`, not `ip`.

## Troubleshooting Path

1. **Resolved-domain rules have no effect** → `describe-firewall-policy`: the policy-level block is missing.
2. **All traffic from one spoke fails validation** → `route53resolver list-firewall-rule-group-associations --firewall-rule-group-id <rslvr-frg-anchor>`: the VPC isn't associated.
3. **`ALERT` produces nothing** → `describe-logging-configuration`: FLOW logs are off.
4. **Nothing is validated** → `SourceIPRanges: []` was set instead of omitting the field.
5. **Long sessions or JVM clients fail after hours** → `DNSExpiryExceptionPolicy` is `DROP`/`REJECT`. Use `CONTINUE`.
6. **Sessions dropped when the feature was enabled** → engine restart plus a stream exception policy of `DROP`/`REJECT`.
7. **"Change rejected" on the policy** → a DNS Firewall association swap is still running. Wait for `FirewallPolicyStatus = ACTIVE`.
8. **Clients on premises fail** → they resolve with on-premises DNS, so the AWS Resolver never saw the answer. Forward their DNS to an inbound endpoint in an associated VPC (unverified), or exclude them from `SourceIPRanges`.
9. **A spoofed SNI still completes TLS to an allowed IP range** → look for `pass tcp`/`pass ip` rules to that destination without `flow:` (field case A): `grep -nE '^pass (tcp|ip) ' rules.txt | grep -v 'flow:'`.
10. **The allowing rule doesn't appear in the alert log** → the matching `pass` has no companion `alert` rule.
11. **All egress stalls right after switching a domain list to `AWS_ROUTE_53_RESOLVED_DOMAIN`** (field case B) → roll back first. Then check the Stateful engine metrics: `ReceivedPackets`/`PassedPackets` at 0 with `DroppedPackets` at 0 means an engine stall, not a rule drop. Escalate with the metrics, the flow logs and the CloudTrail `UpdateRuleGroup` events.

## Field Cases (sanitized)

Two real support cases showed how the feature behaves in production rule sets. Each case covers a dimension that the design and the first lab round didn't cover: **security** (can it be bypassed?) and **availability** (does it scale?).

### Field case A — IP-based `pass tcp` rules bypass SNI + resolved-domain checks

**Context.** Fintech, centralized dev egress firewall in STRICT_ORDER, about 1,100 rules. TLS allow rules use the alert + pass pair pattern with `tls.sni` + `aws_route_53_resolved_domain`. The policy has `Action = ALERT`, `DNSExpiryExceptionPolicy = CONTINUE` and `SourceIPRanges = 0.0.0.0/0`. The default actions are `aws:alert_established_app_layer_to_server` + `aws:drop_established_app_layer_to_server`.

**Symptom.** A spoofed SNI to an unrelated host was reset during TLS, as expected. But a spoofed SNI (`allowed.example.com`) to an IP of an observability SaaS completed TLS, and the SaaS answered `HTTP 403`. The alert log had no entry for that flow.

**Root cause.** A legacy exception for the SaaS ranges:

```
pass tcp $HOME_NET any -> @SAAS_RANGES 443 (msg:"IP-based SaaS"; sid:9000; rev:1;)
```

- It has no `flow:` keyword, so it matches the **SYN**. The documentation states that "a TCP rule might match on the first packet of a TCP handshake before the stateful engine can identify the application protocol". It also states that once a packet matches a `pass` rule, the engine stops inspecting that flow. The TLS rules never see the ClientHello, wherever they are in the order.
- It was the only IP-based pass without a companion `alert` rule, so the allowed flow left no trace in the alert log.
- The policy-level check can't close this gap, even in `DROP`/`REJECT`. It checks that the IP was resolved **for some domain** (per-IP cache, recorded per AZ), not that it matches the SNI.

**Reach of the bypass.** Every IP-based pass limits the bypass to its own destinations. On a shared SaaS or CDN range, the SNI/Host selects any tenant or service behind those IPs (cross-tenant exfiltration). On SSH or all-port rules, any TCP protocol reaches that IP, and an SSH/proxy service on it can tunnel elsewhere. SNI, Host, DNS changes or `curl --connect-to` can't make the connection terminate at a different IP, because the firewall matches the IP header destination.

**Fix pattern.**

```
## 443 to an IP list: SNI + resolved domain, with a log pair (no pass tcp needed for the handshake)
alert tls $HOME_NET any -> @SAAS_RANGES 443 (tls.sni; dotprefix; content:".saas.example"; nocase; endswith; aws_route_53_resolved_domain:".saas.example"; msg:"LOG SaaS"; ssl_state:client_hello; flow:to_server, established; sid:1009000; rev:1;)
pass  tls $HOME_NET any -> @SAAS_RANGES 443 (tls.sni; dotprefix; content:".saas.example"; nocase; endswith; aws_route_53_resolved_domain:".saas.example"; msg:"SaaS"; ssl_state:client_hello; flow:to_server, established; sid:9000; rev:2;)

## Fixed-IP SSH: require the protocol and an established flow
pass ssh $APP_DEV any -> 198.51.100.10 22 (msg:"SSH fixed IP"; flow:to_server, established; sid:9001; rev:2;)
```

Before you delete a legacy IP pass, change it to `alert ... flow:to_server, established` for a few days and check what still depends on it.

### Field case B — Domain list with only `AWS_ROUTE_53_RESOLVED_DOMAIN` stalls the stateful engine

**Context.** Media/education company, QA egress firewall (2 AZs, STRICT_ORDER). The only default action is `aws:alert_established_app_layer_to_server`, with **no default drop**. A domain list allowlist with 223 wildcard domains uses `[HTTP_HOST, TLS_SNI]`.

**Change.** Through IaC, the target types of that domain list were changed to `[AWS_ROUTE_53_RESOLVED_DOMAIN]` only. Consumed capacity went from 447 to 223, one generated rule per domain. The change was rolled back about 4 minutes later.

**What the data showed.**

```
t+0:00  rule group updated
t+0:30  probes still OK (sync time)
t+0:35  100% timeouts on every probe target, HTTP and HTTPS
t+4:20  rollback
t+5:05  recovered
```

- **CloudWatch, Stateful engine, both AZs:** `ReceivedPackets` and `PassedPackets` = **0** for 3–4 minutes. **`DroppedPackets` = 0** for the whole window. On recovery, `StreamExceptionPolicyPackets` spiked (about 3,000–3,700 per AZ) and `DnsResolvedFlows` jumped to about 90,000 per AZ, consistent with lost flow state.
- **Flow logs:** egress flows went from about 5,000 to 77,000 per minute (client retry storm). 99% were SYN-only (`tcp_flags=02`, `state=new`, ≤ 3 packets) with no server-side record. `route53_resolved_ip=true` on over 99% of them, so the destinations **were** resolved.
- **Protocols outside the domain list failed too.** NTP (UDP 123, separate `pass` rule group after the list) and Kafka (TCP 9092, separate `pass` before the list) both failed.
- **The customer saw a gradation.** 1 domain: about 5% slow or failed probes. 50 domains: about 30 timeouts. 223 domains: total outage. `[HTTP_HOST, TLS_SNI, AWS_ROUTE_53_RESOLVED_DOMAIN]` on the same 223 domains: no impact.

**Why it isn't a rule-logic problem.** The documentation says that an allow list whose only target type is `AWS_ROUTE_53_RESOLVED_DOMAIN` is **additive**. It doesn't add a default drop, and with no default drop in the policy, nothing should block. It also says that resolved-domain rules match **at the IP layer, across all protocols**, unless they are combined with `TLS_SNI`/`HTTP_HOST`. In that case the condition inherits the protocol rule's scope. So the standalone list evaluates N IP-layer rules on **every packet of every protocol**. The combined list evaluates the condition only inside the TLS/HTTP rules. Zero drops together with zero received packets points to an engine-level stall, which needs service-team analysis.

Full analysis, root cause and the service-side fix: [NET-037](../NET-037_resolved_domain_only_domain_list_stateful_engine_stall/).

**Takeaways.** Treat a standalone `AWS_ROUTE_53_RESOLVED_DOMAIN` domain list as an unvalidated pattern at scale. Prefer the combined target types, or hand-written rules scoped by protocol, ports and `flow:`. Roll out with a rollback plan, and monitor `ReceivedPackets`, `DroppedPackets` and `StreamExceptionPolicyPackets`.

### Operational limits and pitfalls (from the lab and both field cases)

| Pitfall | Effect | Mitigation |
|---|---|---|
| IP-based `pass tcp`/`pass ip` without `flow:` | Bypasses every app-layer check for that IP/port from the SYN | `pass tls`/`pass ssh` with `flow:to_server, established`. The `*_established_app_layer` default actions already allow the handshake |
| `pass` without a companion `alert` | The allowing rule is invisible in the alert log | Lint every pass for a preceding alert with the same match |
| Policy-level check seen as an SNI check | False sense of safety: it only checks "resolved for some domain" | SNI + `aws_route_53_resolved_domain` in **every** TLS pass |
| Domain list with **only** `AWS_ROUTE_53_RESOLVED_DOMAIN` | IP-layer rules on all protocols. In the field case the engine stalled at 223 domains | Combine with `TLS_SNI`/`HTTP_HOST`, or write scoped Suricata rules |
| Shared SaaS/CDN destination ranges | SNI/Host reaches other tenants behind an allowed IP | Narrow ranges. Resolved-domain + SNI rules |
| Reading the policy with an old SDK/CLI | The `Route53ResolvedIPValidation` block isn't shown | botocore ≥ 1.44. Don't assume the block is missing |

## Lab Reproduction Notes

![Lab topology: spoke-a (associated), spoke-b (not associated) and a simulated on-prem VPC with Lambda probes, TGW to the inspection VPC with Network Firewall, NAT and a Resolver inbound endpoint](lab-topology.png)

`lab_diagram.py` regenerates this view: `python3 lab_diagram.py`. The lab uses Lambda probes, not EC2 (`lab/lambda/probe.py`). `architecture.png` shows the design. This view shows what `lab/deploy_lab.py` builds.

Minimum lab: one account and one VPC with Network Firewall already in the egress path (distributed model). Add one EC2 test instance managed by SSM and a lab firewall policy with default action order. Cost drivers: firewall endpoint hours, NAT Gateway and CloudWatch Logs ingestion. Tear down the same day.

### Replication Method — CLI-first

Placeholders: `AWS_PROFILE=lab`, `VPC_ID=<vpc-app>`, `FW_NAME=riv-lab-fw`, `POLICY=riv-lab-policy`, `INSTANCE=<i-test>`.

**Step 0 — Check that the CLI supports the field and find its parent key.**
```bash
aws --version
aws network-firewall update-firewall-policy help | grep -n -i -B2 -A14 'Route53ResolvedIPValidation'
```
Expected: the structure appears. ⚠️ If the parent key isn't `Route53ResolvedIPValidation`, adjust the `jq` filters in steps 4, 7 and 9.

**Step 1 — Logging (one change per call).**
```bash
aws logs create-log-group --log-group-name /nfw/riv-lab/flow
aws logs create-log-group --log-group-name /nfw/riv-lab/alert
aws network-firewall update-logging-configuration --firewall-name $FW_NAME --logging-configuration \
  '{"LogDestinationConfigs":[{"LogType":"FLOW","LogDestinationType":"CloudWatchLogs","LogDestination":{"logGroup":"/nfw/riv-lab/flow"}}]}'
aws network-firewall update-logging-configuration --firewall-name $FW_NAME --logging-configuration \
  '{"LogDestinationConfigs":[{"LogType":"FLOW","LogDestinationType":"CloudWatchLogs","LogDestination":{"logGroup":"/nfw/riv-lab/flow"}},{"LogType":"ALERT","LogDestinationType":"CloudWatchLogs","LogDestination":{"logGroup":"/nfw/riv-lab/alert"}}]}'
aws network-firewall describe-logging-configuration --firewall-name $FW_NAME \
  --query 'LoggingConfiguration.LogDestinationConfigs[].LogType' --output table
```
Expected: `FLOW` and `ALERT`.

**Step 2 — DNS Firewall anchor rule group and VPC association.**
```bash
RG_ID=$(aws route53resolver create-firewall-rule-group --name riv-lab-anchor \
  --creator-request-id riv-$(date +%s) --query FirewallRuleGroup.Id --output text)
aws route53resolver associate-firewall-rule-group --firewall-rule-group-id $RG_ID --vpc-id $VPC_ID \
  --priority 101 --name riv-lab-assoc --creator-request-id riva-$(date +%s)
aws route53resolver list-firewall-rule-group-associations --firewall-rule-group-id $RG_ID \
  --query 'FirewallRuleGroupAssociations[].{vpc:VpcId,status:Status,managedBy:ManagedOwnerName}' --output table
```
Expected: `rslvr-frg-…` and the association in `COMPLETE`.

**Step 3 — Stateful rule group with SNI anti-spoofing.**
```bash
cat > /tmp/riv-rules.suricata <<'EOF'
pass tls $HOME_NET any -> $EXTERNAL_NET 443 (tls.sni; content:"example.com"; nocase; startswith; endswith; aws_route_53_resolved_domain:"example.com"; flow:to_server, established; sid:1;)
drop tls $HOME_NET any -> $EXTERNAL_NET 443 (tls.sni; content:"example.com"; nocase; startswith; endswith; flow:to_server, established; sid:2;)
EOF
RULES_ARN=$(aws network-firewall create-rule-group --rule-group-name riv-lab-rules --type STATEFUL \
  --capacity 50 --rules file:///tmp/riv-rules.suricata --query RuleGroupResponse.RuleGroupArn --output text)
```

**Step 4 — Enable validation in `ALERT`.** ⚠️ This step may restart the stateful engine.
```bash
aws network-firewall describe-firewall-policy --firewall-policy-name $POLICY \
  --query '{t:UpdateToken,p:FirewallPolicy}' > /tmp/pol.json
jq --arg rg "$RG_ID" --arg arn "$RULES_ARN" '.p
  | .Route53ResolvedIPValidation = {"Action":"ALERT","DNSFirewallRuleGroupId":$rg,"DNSExpiryExceptionPolicy":"CONTINUE"}
  | .StatefulRuleGroupReferences = ((.StatefulRuleGroupReferences // []) + [{"ResourceArn":$arn}])' \
  /tmp/pol.json > /tmp/newpol.json
aws network-firewall update-firewall-policy --firewall-policy-name $POLICY \
  --update-token $(jq -r .t /tmp/pol.json) --firewall-policy file:///tmp/newpol.json
```
Expected: `FirewallPolicyStatus` reaches `ACTIVE`.

**Step 5 — Break: trigger the symptom from the instance.**
```bash
export SPOOF_IP=$(dig +short example.org | head -1)   # an IP the VPC Resolver didn't return for example.com
cat > /tmp/riv-test.json <<EOF
{"commands":[
 "dig +short example.com",
 "curl -s -o /dev/null -w 'legit=%{http_code}' --max-time 5 https://example.com; echo",
 "curl -s -o /dev/null -w 'spoof=%{http_code}' --max-time 5 --resolve example.com:443:$SPOOF_IP https://example.com; echo",
 "timeout 5 bash -c '</dev/tcp/$SPOOF_IP/443' && echo raw=OPEN || echo raw=BLOCKED"
]}
EOF
CMD=$(aws ssm send-command --instance-ids $INSTANCE --document-name AWS-RunShellScript \
  --parameters file:///tmp/riv-test.json --query Command.CommandId --output text)
sleep 15; aws ssm get-command-invocation --command-id $CMD --instance-id $INSTANCE \
  --query StandardOutputContent --output text
```
Expected with `ALERT`: `legit=200`. `spoof=000`, because rule sid:2 blocks the spoofed SNI. `raw=OPEN`, because the policy only alerts.

**Step 6 — Verify in the logs.** 📸 Checkpoint 1: the flow log entry tagged by validation.
```bash
aws logs filter-log-events --log-group-name /nfw/riv-lab/flow --filter-pattern "\"$SPOOF_IP\"" \
  --start-time $(( ($(date +%s)-900)*1000 )) --max-items 5 --query 'events[].message' --output text
screencapture -iW lab/evidence/01-alert-flow-log.png
```
Record the exact field name that marks the validation failure. The documentation doesn't give it.

**Step 7 — Fix: enforce with `DROP`** (no engine restart).
```bash
aws network-firewall describe-firewall-policy --firewall-policy-name $POLICY \
  --query '{t:UpdateToken,p:FirewallPolicy}' > /tmp/pol.json
jq '.p | .Route53ResolvedIPValidation.Action = "DROP"' /tmp/pol.json > /tmp/newpol.json
aws network-firewall update-firewall-policy --firewall-policy-name $POLICY \
  --update-token $(jq -r .t /tmp/pol.json) --firewall-policy file:///tmp/newpol.json
```

**Step 8 — Verify again.** 📸 Checkpoint 2: `raw=BLOCKED` together with the policy in `DROP`.
Re-run the step 5 `send-command`. Expected: `legit=200`, `spoof=000`, `raw=BLOCKED`.
```bash
screencapture -iW lab/evidence/02-enforced-drop.png
```

**Step 9 — Teardown (reverse order).** ⚠️ Run this in the lab account only. Confirm the account with `aws sts get-caller-identity` first.
```bash
aws network-firewall describe-firewall-policy --firewall-policy-name $POLICY \
  --query '{t:UpdateToken,p:FirewallPolicy}' > /tmp/pol.json
jq --arg arn "$RULES_ARN" '.p | del(.Route53ResolvedIPValidation)
  | .StatefulRuleGroupReferences |= map(select(.ResourceArn != $arn))' /tmp/pol.json > /tmp/newpol.json
aws network-firewall update-firewall-policy --firewall-policy-name $POLICY \
  --update-token $(jq -r .t /tmp/pol.json) --firewall-policy file:///tmp/newpol.json
aws network-firewall delete-rule-group --rule-group-arn $RULES_ARN
ASSOC=$(aws route53resolver list-firewall-rule-group-associations --firewall-rule-group-id $RG_ID \
  --query "FirewallRuleGroupAssociations[?VpcId=='$VPC_ID'].Id" --output text)
aws route53resolver disassociate-firewall-rule-group --firewall-rule-group-association-id $ASSOC
aws route53resolver delete-firewall-rule-group --firewall-rule-group-id $RG_ID
aws network-firewall update-logging-configuration --firewall-name $FW_NAME --logging-configuration \
  '{"LogDestinationConfigs":[{"LogType":"FLOW","LogDestinationType":"CloudWatchLogs","LogDestination":{"logGroup":"/nfw/riv-lab/flow"}}]}'
aws network-firewall update-logging-configuration --firewall-name $FW_NAME --logging-configuration '{"LogDestinationConfigs":[]}'
aws logs delete-log-group --log-group-name /nfw/riv-lab/flow
aws logs delete-log-group --log-group-name /nfw/riv-lab/alert
```
If `delete-firewall-rule-group` fails, list the associations again. The association that Network Firewall manages can take time to go away.

### Test plan

All lab tests in one place. T0–T12 ran on 2026-11-10/12 (single AZ, `us-east-2a`). T13–T20 come from field cases and support escalations, and are pending. Each probe step is a Lambda invocation (`lab/lambda/probe.py`): `dns`, `tcp`, `tls` (custom SNI), `http` (custom Host), `ssh`/`banner`, `doh`, `hold` (keep-alive gap meter), `watch`.

| # | What it validates | Status | Result |
|---|---|---|---|
| T0 | Baseline: classic SNI-only allowlist (feature OFF) | ✅ Done | SNI spoofing, SSH to any host and Host spoofing all pass |
| T1 | Turning the feature on in `ALERT`: does it cut open sessions, and new ones? | ✅ Done (re-run 2026-11-30) | Yes, both. The stateful engine restarts during the sync (update → `IN_SYNC` in ~43 s). With `StreamExceptionPolicy=DROP`, an open HTTPS keep-alive broke ~15 s after the update (an SSH session at ~25 s in the first run), and **new** TCP connections timed out for ~8 s. `StreamExceptionPolicyPackets` and `DroppedPackets` both counted 13. boto3/botocore 1.44.0 supports the field; AWS CLI v2 2.34.49 doesn't |
| T2 / T2b / T2c | What `ALERT` writes, and the default `SourceIPRanges` scope | ✅ Done (re-run 2026-12-02) | The tag is `event.netflow.route53_resolved_ip` in the FLOW log (shown as 1/0 in Logs Insights) and the `DnsResolvedFlows` / `DnsUnresolvedFlows` metrics; the ALERT log gets nothing from the policy level. With the field omitted, a client **in the firewall VPC** is validated, but TGW spoke CIDRs are **not** (the field doesn't appear). Listing the spoke CIDRs explicitly fixes it. Policy syncs took 58–371 s |
| T3 / T3b | SSH allowlist by resolved domain | ✅ Done (re-run 2026-12-03) | Works. A blocked SSH connects at TCP and receives the server banner, then hangs (no RST); the ALERT log has one `blocked` line per retransmission. **T3-4:** an IP that belongs to the allowed provider but was resolved for another name is blocked too — the rule checks the queried name, not who owns the IP. A domain list with only `AWS_ROUTE_53_RESOLVED_DOMAIN` is created without error |
| T4 | SNI + resolved domain against a spoofed SNI | ✅ Done | Spoofed SNI is blocked, even with the policy in `ALERT` (the rule doesn't match, the default action drops) |
| T5 | `DROP` vs `REJECT`, and whether changing `Action` cuts sessions | ✅ Done | `DROP` = timeout, `REJECT` = immediate RST (UDP: drop). Changing `Action` doesn't restart the engine (keep-alive survived). Syncs took 27–241 s |
| T6 (b–e) | CNAME chains | ✅ Done | The rule matches the **queried name**, not the CNAME target. Right after a rule sync, a first attempt can fail for a few seconds (not reliably reproducible) |
| T7 / T7b | Cache entry lifetime vs TTL | ✅ Done | A 30 s TTL entry stayed valid ≥ 46 min with traffic and ≥ 97 min idle. No expiry observed, so `DNSExpiryExceptionPolicy` wasn't exercised |
| T8 | Unassociated VPC (spoke-b) and cache scope | ✅ Done | Resolutions from an unassociated VPC don't count. The cache is shared per AZ across associated VPCs: an IP resolved by any associated VPC passes for every validated source in that AZ |
| T9 / T9b | On-premises clients through a Resolver inbound endpoint | ✅ Done | Answers through an inbound endpoint in an associated VPC count; on-prem's own DNS doesn't. DNS Firewall also filters queries that arrive through the inbound endpoint |
| T10 / T10d | Public DNS, DoT and DoH; negative verdict | ✅ Done | They don't bypass validation (unless another client resolved the same shared IP). A rejected IP stays rejected for ~10 s even if it is resolved right after |
| T11 | Shared IP behind several names | ✅ Done | Validation checks the IP, so any name that points to an allowed IP passes |
| T12 | `SourceIPRanges: []` and `BypassDestinationValidationIPRanges` | ✅ Done | `[]` validates nothing. The bypass skips only the policy level; resolved-domain rules still evaluate |
| T13 | IP-based `pass tcp` vs SNI + resolved-domain rule (field case A) | ⏳ Pending | — |
| T14 | Policy-level `REJECT` vs a matching `pass` rule for an unresolved IP | ⏳ Pending | — |
| T15 | Resolved-domain rule attached while the policy has no setting: firewall status, policy `Errors`, which rules still enforce | ⏳ Pending | — |
| T16 | Standalone resolved-domain domain list at scale (field case B) | ⏸ Deferred | Needs a load generator. Mechanism explained by the service team (per-packet evaluation cost) |
| T17 | Turning the feature **off** also restarts the engine; gap for **new** connections during the restart | ⏳ Pending | — |
| T18 | Combined vs resolved-only target types: removing `TLS_SNI` opens non-443 ports and other protocols | ⏳ Pending | — |
| T19 | `BypassDestinationValidationIPRanges` with 101 entries: API error | ⏳ Pending | — |
| T20 | IAM/SCP denying `route53resolver:AssociateFirewallRuleGroupWithService`: error returned by `UpdateFirewallPolicy` | ⏳ Pending | — |
| — | First AWS CLI version that supports `Route53ResolvedIPValidation` | ⏳ Pending | 2.34.49 doesn't |

Still open after T0–T12: the real cache lifetime (needs a multi-hour test) and console screenshots.

## Learning Exercises

1. **Empty list vs omitted field:** set `SourceIPRanges: []` and show that a hardcoded-IP connection passes even with `Action = DROP`.
2. **Bypass scope:** add the spoof IP to `BypassDestinationValidationIPRanges`. Show that the policy check skips it, but rule sid:2 still blocks the spoofed SNI.
3. **SSH by domain:** replace the TLS rules with the SFTP allowlist pattern. Test `nc -vz <partner-host> 22` against an IP-only connection.
4. **DoH bypass attempt:** resolve through a public DNS-over-HTTPS service from the instance and connect to the answer. Explain why validation fails, and what blocks the DoH request itself.
5. **Centralized model:** move the test instance into a TGW spoke and repeat with and without explicit `SourceIPRanges` to settle the open question.
6. **T13 — IP pass vs SNI rule (field case A):** add `pass tcp $HOME_NET any -> <ip-set> 443` without `flow:` after the SNI + resolved-domain TLS rules. Send a spoofed SNI to an IP in the set (`openssl s_client -connect <ip>:443 -servername allowed.example.com`). Expected: TLS completes and there is no alert. Repeat with `flow:to_server, established` on the pass and compare.
7. **T14 — Policy level vs pass rule:** set `Action = REJECT` and add a `pass tcp` to an IP that nobody resolves. Check whether the SYN gets an RST (the policy wins) or the connection opens (the pass wins).
8. **T16 — Standalone resolved-domain domain list at scale (field case B):** switch a domain list to `[AWS_ROUTE_53_RESOLVED_DOMAIN]` with 1, 50 and 200+ targets under sustained load from several clients. Watch `ReceivedPackets`, `DroppedPackets` and `StreamExceptionPolicyPackets`, and run a probe loop. ⚠️ Lab account only, with a scripted rollback ready.
