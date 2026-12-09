# NET-032 — Network Firewall Resolved IP Validation: Wrong Availability Zone for Clients Behind a Transit Gateway Peering

**Tier:** Lab — reproducible end to end
**Status:** Case analysis written on 2026-11-25 from a sanitized field case. Lab run twice: 2026-11-25 in us-west-2 and 2026-12-03 in the field's own opt-in Region, with no context features, like the field (`lab/deploy_lab.py --prefix --region`). **Neither run reproduced the field symptom:** both carry the client's AZ across the TGW peering. AWS confirmed a service-side defect in the field firewall: no client AZ reaches the validation there, and the engine silently falls back to the endpoint's AZ. The trigger specific to the field environment is under investigation. Field tests on 2026-12-08/09 confirmed the endpoint-AZ signature (see Field tests).
**Services:** AWS Network Firewall (transit gateway-attached firewall, Suricata, resolved IP validation) · AWS Transit Gateway (peering attachment) · Route 53 Resolver · Route 53 Resolver DNS Firewall · CloudWatch · Elastic Load Balancing

[Architecture](architecture.png) · [Lab topology](lab-topology.png) · [Architecture (draw.io)](architecture.drawio) · [Interactive explainer](explainers/explainer.html)

![Architecture](architecture.png)

Related: [NET-029](../NET-029_resolved_ip_validation_non_http_domain_egress/) (resolved IP validation design and rollout). This scenario covers one gap that NET-029 doesn't: how the per-AZ validation scope behaves when the client reaches a transit gateway-attached firewall through a TGW peering.

## Business Context — Consumer Internet / On-demand Services Platform

- A consumer platform runs a data platform (query gateways, streaming brokers) in a production environment.
- Non-production workloads (Kubernetes, CI) need controlled TLS access to some production endpoints.
- Production and non-production each have their own transit gateway in the same Region. A TGW peering joins them.
- A centralized, transit gateway-attached Network Firewall inspects the traffic between the two environments. Access is allowed per domain: the TLS SNI **and** the Route 53 resolution must match.

## Problem Statement

- TLS from a non-production client to a production endpoint fails when the firewall endpoint that handles the flow is in a different Availability Zone from the client.
- From a client in az2: the connection to the endpoint's az2 IP passes 10/10, to the az3 IP fails 0/10, and to the az1 IP passes about 5/10.
- The TCP handshake completes. The firewall drops the TLS ClientHello.
- A connection that fails starts to pass, with no change, after another client in the destination's AZ resolves the same name.
- Removing only the `aws_route_53_resolved_domain` keyword from the rule makes all three AZs pass 10/10.
- The customer relied on the documentation: a transit gateway-attached firewall "carries the client's zone with the traffic". The documentation doesn't mention clients that arrive through a TGW peering.

## Architecture

```
client VPC (non-prod, az2)
  -> TGW non-prod
  -> TGW peering attachment
  -> TGW prod   (peering route table: 0.0.0.0/0 -> firewall attachment)
  -> Network Firewall, transit gateway-attached (endpoints in az2 and az3 only)
  -> server VPC attachment (prod, subnets in az1/az2/az3; internal load balancer with one IP per AZ)
```

- **Firewall:** transit gateway-attached (`network-function` attachment), `AvailabilityZoneMappings` = az2, az3. No endpoint in az1.
- **Policy:** `STRICT_ORDER`, stateful default action `aws:drop_established_app_layer_to_server`, stream exception policy `REJECT`. `Route53ResolvedIPValidation` with `Action = ALERT` and `DNSExpiryExceptionPolicy = CONTINUE`.
- **DNS Firewall rule group (anchor):** shared through AWS RAM and associated with the client and server VPCs.
- **Rule under test:**

```
pass tls $NONPROD_K8S any -> $PROD_PRIVATE_LB 443 (tls.sni; content:"query-gw.example.com"; nocase; startswith; endswith; aws_route_53_resolved_domain:"query-gw.example.com"; flow:to_server, established; sid:5010; rev:2;)
```

## Lab result (2026-11-25, us-west-2)

Same topology as the field case: two TGWs in one account and Region joined by a peering, a transit gateway-attached firewall with endpoints in az2 and az3, the peering route table sending `0.0.0.0/0` to the firewall, an internal ALB with one IP per AZ (az1/az2/az3), and Lambda clients in the client VPC (az2 and az3). Evidence: `lab/evidence.md`.

```
T1  az2 client resolves app, connects to the 3 AZ IPs        az1 10/10  az2 10/10  az3 10/10
    flows split across BOTH endpoints (per-flow hash), all route53_resolved_ip=true, no alerts
T2  nobody resolved app3; az2 client connects without DNS     0/6 on every IP (default action drops the ClientHello)
T3  az3 client resolves app3 (az2 client does not)
T4  az2 client connects to app3 without DNS                  0/6 on every IP, through BOTH endpoints
T5  az3 client connects to app3 without DNS                  6/6 on every IP, through BOTH endpoints
```

- T4 fails on the az3 endpoint although az3 holds the resolution, and T5 passes on the az2 endpoint although az2 doesn't. **Validation uses the client's AZ, also through the peering.** This matches the documentation.
- The endpoint is chosen per flow (both endpoints for every destination). In the field case, each destination always used the endpoint in its own AZ. That difference is unexplained.
- Not tested in this run: the field Region, and a cross-account server VPC.

## Lab result (2026-12-03, the field Region)

Same topology, rebuilt in the field's opt-in Region with new resource names. Like the field: **no context store on the firewall and no context sharing on either TGW**, appliance mode off on every VPC attachment. Resolver query logging was enabled on the client and server VPCs to prove which client resolved which name. Evidence: `lab/evidence.md`.

![Lab topology](lab-topology.png)

```
T1  cli-az2 resolves app, connects to the 3 AZ IPs           az1 10/10  az2 10/10  az3 10/10
T2  nobody resolved app3; cli-az2 connects without DNS       0/6 on every IP
T3  cli-az3 resolves app3 (only DNS query for app3)
T4  cli-az2 connects to app3 without DNS                    0/6 on every IP, through BOTH endpoints
T5  cli-az3 connects to app3 without DNS                    6/6 on every IP, through BOTH endpoints
T6  cli2-az2 (direct attachment) connects to app3, no DNS    0/6 on every IP
T7  cli2-az2 resolves app, connects                          10/10 on every IP
```

- **Same result as us-west-2.** T4 fails on the az3 endpoint, where the only `app3` resolution is. T5 passes on the az2 endpoint. Validation uses the **client's** AZ through the peering, in the field Region too.
- **Endpoint chosen per flow.** The FLOW log (132 client flows) shows every test spread over both endpoints for all three destination AZs.
- **ALERT log:** every block is the default action `aws:alert_established_app_layer_to_server` (`action: blocked`, `verdict: drop`), with `pkt_src: geneve encapsulation`.
- **DNS query log:** only three queries in the window (T1, T3, T7). The no-DNS tests made none.

| | Field | Lab us-west-2 | Lab field Region |
|---|---|---|---|
| Context store / context sharing | no / no | no / no | no / no |
| Endpoint selection | always the destination's AZ | per flow | per flow |
| AZ used for validation | the endpoint's | the client's | the client's |
| Server VPC | another account | same account | same account |

**Appliance mode (2026-12-04):** enabling `ApplianceModeSupport` on the client and server VPC attachments didn't change the result: validation still used the client's AZ and the endpoint was still chosen per flow (`lab/evidence.md`). The field attachments have appliance mode disabled, like the lab.

What this rules out: the peering itself, the Region, the absence of context features, and appliance mode. What is left is specific to the field environment. Two visible differences: the endpoint selection, and the cross-account server VPC.

## Field tests (2026-12-08 and 2026-12-09, during firewall-side packet captures)

The customer ran controlled tests in two 15-minute windows while AWS captured on the firewall hosts. Destinations: the load balancer IPs in az2 and az3, same name and rule (sid 5010). A pre-check without DNS (`curl --resolve`) ran before each window.

```
12-08  pre-check, no DNS     client az2      az2 3/3   az3 0/3
12-08  client az2 resolves, then loop       az2 10/10 az3 0/10   (handshake OK, ClientHello retransmitted, no reply)
12-08  same loop, repeated                  az2 10/10 az3 0/10
12-09  pre-check, no DNS     client az2      az2 pass  az3 fail
12-09  pre-check, no DNS     client az3      az2 pass  az3 fail
12-09  run 1: client az2 resolves, loop     az2 10/10 az3 0/10
12-09  run 2: client az3 resolves (first lookup from that client), loop
                                            az2 10/10 az3 10/10
```

- The az3 client passes to the az2 destination with no resolution from az3. With client-AZ validation it would fail.
- A resolution in az2 doesn't fix the az3 destination. A resolution in az3 fixes it at once.
- The resolution that counts is the one in the **endpoint's** AZ, which matches the field signature. The appliance-mode retest on the two test attachments was still pending at this point.

## Root Cause (service-side defect; trigger under investigation)

AWS confirmed that this is a **service-side defect, not a configuration problem.** In the field firewall, the client's AZ never reaches the validation lookup for this traffic. When it is missing, the engine silently uses the AZ of the endpoint that handles the flow: no error and no metric. Both labs, with the same topology, did receive the client's AZ, so the condition that drops it is specific to the field environment.

What the documentation says, and how the field evidence fits it:

The documentation says three things:

1. Resolutions are recorded per Availability Zone. A firewall endpoint validates against the resolutions recorded in its own zone.
2. The exception is a transit gateway-attached firewall: the transit gateway attachment carries the client's zone, so the firewall validates against the client's zone.
3. Every VPC associated with the DNS Firewall rule group contributes to one shared pool, per zone.

The evidence fits this explanation: **for traffic that enters the firewall's transit gateway through a peering attachment, the client's zone isn't carried.** The firewall then validates against the zone of the endpoint that handles the flow.

- The flow uses the endpoint in the destination's AZ, for both directions (flow logs).
- Destination in az2 → endpoint az2 → the client's own az2 resolution is there → the `pass` rule matches.
- Destination in az3 → endpoint az3 → no resolution in az3 → the `pass` rule doesn't match → the default action `drop_established_app_layer_to_server` drops the ClientHello. That is why the drop happens although the policy-level `Action` is `ALERT`.
- Destination in az1, with no endpoint → the flow goes to az2 or az3 → about 50%.
- When CI hosts in az3 resolve the name, the shared az3 pool now has the entry → the same az2 client passes.
- CloudWatch, daily sums over one week: the az2 endpoint shows about 67–77 resolved and 3–8 unresolved flows per day. The az3 endpoint shows about 65–84 unresolved and 0–6 resolved, except one day with 75 resolved and 4 unresolved (a day when something in az3 resolved the names).
- `DnsAzUnavailableFlows` is 0 on both endpoints: the zone that is used is supported. It is just not the client's zone.

**Confirmed by AWS:** a defect. **Not known yet:** why the client's AZ is missing for the field traffic, and when a fix will be available.

## Resolution

AWS confirmed that there is no configuration change that makes validation use the client's AZ for this traffic today; the correction is on the service side. Until then, options from the most to the least preferred (not tested in the field):

1. **Attach the client VPCs directly to the firewall's transit gateway** (no peering on the inspected path). Per the documentation, a VPC attachment carries the client's AZ.
2. **Inspect on the client side:** put a transit gateway-attached firewall on the non-production TGW, so that the clients' own attachments carry their zone.
3. **Interim:** for sources that arrive through the peering, keep the SNI condition and remove `aws_route_53_resolved_domain`. The customer's controlled test proves that this passes in all AZs. It loses the anti-spoofing protection of the resolved-domain check for those sources.

What doesn't help: adding a firewall endpoint in every AZ. The endpoint follows the destination's AZ, so a client in az2 would still fail toward az3. It only removes the 50% case for az1.

Cache retention after the TTL: the documentation says that a resolution is kept longer than its DNS TTL, but it doesn't publish the duration. When it expires, the DNS expiry exception policy applies to in-progress connections, and new connections fail as unresolved.

## Troubleshooting Path

1. Confirm that the failure is rule-level, not policy-level: the policy `Action` is `ALERT`, yet the ClientHello is dropped → the `pass` rule doesn't match and the default action drops.
2. Remove only `aws_route_53_resolved_domain` from one rule → if it passes, the resolved-domain check is the cause.
3. In the flow logs, map each flow to its endpoint AZ and to the destination AZ.
4. Compare `DnsResolvedFlows` and `DnsUnresolvedFlows` per endpoint (`AvailabilityZone` dimension). A strong asymmetry between endpoints points to zone scoping.
5. Check `DnsAzUnavailableFlows`. If it is 0, the zone is supported and the problem is which zone is used.
6. List the transit gateway attachments on the inspected path. Look for a `peering` attachment between the client and the firewall.
7. Watch for tests that pass "by themselves": another client that resolves the name in the endpoint's AZ fills the shared pool.

## Lab Reproduction Notes

- Use a lab account and a Region where resolved IP validation is available in the AZs that you pick. Two AZs for the firewall, three AZs for the server.
- Keep the client in one AZ only, and make sure that nothing else resolves the test name in the other AZ.
- Run the same test twice: client through the peering, then client attached directly to the firewall's TGW. The second run isolates the peering as the variable.
- `deploy_lab.py --prefix <name> --region <region>` builds a fresh copy with new names and its own state file, for example in another Region. Opt-in Regions must be enabled on the account first, and any Region-restriction SCP must allow the Region.
- For every test, use a new name (`app3`, `app4`, …): add a PHZ record and a `pass tls` rule with SNI + `aws_route_53_resolved_domain` for it, and make sure only one client resolves it.
- ALB node IPs can change while the lab runs. Before each run, read the current IPs from the ALB network interfaces and update the state file and the PHZ records; otherwise probes connect to old IPs and look like drops.
- Enable Resolver query logging on the client and server VPCs, so that the DNS log proves which client resolved which name. Teardown removes it.

### Replication Method — CLI-first

1. **Create two transit gateways and the peering.**
   ```
   aws ec2 create-transit-gateway --description tgw-fw --query TransitGateway.TransitGatewayId --output text
   aws ec2 create-transit-gateway --description tgw-clients --query TransitGateway.TransitGatewayId --output text
   aws ec2 create-transit-gateway-peering-attachment --transit-gateway-id <tgw-clients> \
     --peer-transit-gateway-id <tgw-fw> --peer-account-id <ACCOUNT_A> --peer-region <region>
   aws ec2 accept-transit-gateway-peering-attachment --transit-gateway-attachment-id <tgw-attach-peering>
   ```
   Expected: the peering attachment reaches `available`.
2. **Create the VPCs.** Client VPC on `tgw-clients` (one subnet in az2). Server VPC on `tgw-fw` (subnets in az1/az2/az3) with an internal load balancer that has one IP per AZ, and a private record `app.example.com`.
   ```
   aws ec2 create-transit-gateway-vpc-attachment --transit-gateway-id <tgw-clients> --vpc-id <vpc-client> --subnet-ids <subnet-az2>
   aws ec2 create-transit-gateway-vpc-attachment --transit-gateway-id <tgw-fw> --vpc-id <vpc-server> \
     --subnet-ids <subnet-az1> <subnet-az2> <subnet-az3>
   ```
3. **Create the DNS Firewall anchor rule group and associate it with both VPCs.**
   ```
   aws route53resolver create-firewall-rule-group --name anchor --query FirewallRuleGroup.Id --output text
   aws route53resolver associate-firewall-rule-group --firewall-rule-group-id <rslvr-frg-anchor> --vpc-id <vpc-client> --priority 101 --name a-client
   aws route53resolver associate-firewall-rule-group --firewall-rule-group-id <rslvr-frg-anchor> --vpc-id <vpc-server> --priority 101 --name a-server
   ```
4. **Create the rule group and the policy.** Rule: the `pass tls` rule above with `app.example.com`. Policy: `STRICT_ORDER`, `aws:drop_established_app_layer_to_server`, and
   ```
   "Route53ResolvedIPValidation": {"Action":"ALERT","DNSFirewallRuleGroupId":"<rslvr-frg-anchor>","DNSExpiryExceptionPolicy":"CONTINUE","SourceIPRanges":[{"AddressDefinition":"<client-cidr>"}]}
   ```
   ```
   aws network-firewall create-rule-group --rule-group-name rg-az-scope --type STATEFUL --capacity 100 --rule-group file://rg.json
   aws network-firewall create-firewall-policy --firewall-policy-name pol-az-scope --firewall-policy file://pol.json
   ```
5. **Create the transit gateway-attached firewall in az2 and az3, and route the peering through it.**
   ```
   aws network-firewall create-firewall --firewall-name fw-az-scope --firewall-policy-arn <pol-arn> \
     --transit-gateway-id <tgw-fw> --availability-zone-mappings AvailabilityZone=<az2-id> AvailabilityZone=<az3-id>
   aws network-firewall describe-firewall --firewall-name fw-az-scope \
     --query 'FirewallStatus.TransitGatewayAttachmentSyncState' --output table
   aws ec2 create-transit-gateway-route --transit-gateway-route-table-id <rtb-peering> \
     --destination-cidr-block 0.0.0.0/0 --transit-gateway-attachment-id <tgw-attach-fw>
   ```
   Expected: `READY`. Add the return route toward the client CIDR through the peering.
6. **Break: from the client (az2), resolve the name, then connect to the IP in each AZ.**
   ```
   dig +short app.example.com
   for ip in <ip-az1> <ip-az2> <ip-az3>; do ok=0; for i in $(seq 10); do
     curl -sk --max-time 3 --resolve app.example.com:443:$ip https://app.example.com/ -o /dev/null && ok=$((ok+1)); done
     echo "$ip $ok/10"; done
   ```
   Reproduced if: az2 10/10, az3 0/10, az1 about 5/10. 📸 Checkpoint: flow logs with `route53_resolved_ip` and the endpoint AZ of each flow (`screencapture -x lab/evidence/01-symptom.png`).
7. **Verify the metrics per endpoint.**
   ```
   for M in DnsResolvedFlows DnsUnresolvedFlows DnsAzUnavailableFlows; do for AZ in <az2-name> <az3-name>; do
   aws cloudwatch get-metric-statistics --namespace AWS/NetworkFirewall --metric-name $M \
     --dimensions Name=FirewallName,Value=fw-az-scope Name=AvailabilityZone,Value=$AZ Name=Engine,Value=Stateful \
     --start-time <t0> --end-time <t1> --period 300 --statistics Sum --query 'Datapoints[].Sum' --output text; done; done
   ```
8. **Fix / compare:** attach a client VPC directly to `tgw-fw` and repeat step 6. Expected per the documentation: 10/10 in all three AZs. 📸 Checkpoint (`lab/evidence/02-direct-attachment.png`).
9. **Teardown, in reverse order.** ⚠️ Lab account only. Confirm each name before you delete it.
   ```
   aws network-firewall delete-firewall --firewall-name fw-az-scope
   aws network-firewall delete-firewall-policy --firewall-policy-name pol-az-scope
   aws network-firewall delete-rule-group --rule-group-name rg-az-scope --type STATEFUL
   aws route53resolver disassociate-firewall-rule-group --firewall-rule-group-association-id <assoc-id>   # x2
   aws route53resolver delete-firewall-rule-group --firewall-rule-group-id <rslvr-frg-anchor>
   aws ec2 delete-transit-gateway-vpc-attachment --transit-gateway-attachment-id <tgw-attach-vpc>          # x2-3
   aws ec2 delete-transit-gateway-peering-attachment --transit-gateway-attachment-id <tgw-attach-peering>
   aws ec2 delete-transit-gateway --transit-gateway-id <tgw-clients>
   aws ec2 delete-transit-gateway --transit-gateway-id <tgw-fw>
   ```

## Learning Exercises

1. Predict the result for each destination AZ before you run step 6. Explain why az1 is about 50%.
2. Resolve the name from a second client in az3, then rerun the az2 client toward az3. Explain why it now passes.
3. Change the policy `Action` to `DROP` and compare with `ALERT`. Which drop comes from the policy level, and which from the default action?
4. Add an endpoint in az1. Which result changes and which doesn't?
5. Move the client to a direct VPC attachment on the firewall's TGW. Does validation now use the client's zone?

## References

- How resolved IP validation works — https://docs.aws.amazon.com/network-firewall/latest/developerguide/route53-resolved-ip-validation-how-it-works.html
- Recommendations for configuring resolved IP validation — https://docs.aws.amazon.com/network-firewall/latest/developerguide/route53-resolved-ip-validation-recommendations.html
- Monitoring and troubleshooting resolved IP validation — https://docs.aws.amazon.com/network-firewall/latest/developerguide/route53-resolved-ip-validation-troubleshooting.html
- Transit gateway-attached firewalls in Network Firewall — https://docs.aws.amazon.com/network-firewall/latest/developerguide/tgw-firewall.html
