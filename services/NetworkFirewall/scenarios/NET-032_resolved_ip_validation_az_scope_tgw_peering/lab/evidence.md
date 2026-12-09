# NET-032 lab evidence — 2026-11-25, us-west-2

Topology: `deploy_lab.py` (two TGWs + peering, TGW-attached firewall in az2/az3, internal ALB az1/az2/az3, Lambda clients).
Client az2 = 10.41.2.x, client az3 = 10.41.3.x. ALB: az1 10.43.1.x, az2 10.43.2.x, az3 10.43.3.x. Endpoint AZ names: az2 = us-west-2a, az3 = us-west-2c.

## Probe results
```
T1 22:04Z az2 client, app.example.com (resolved by itself)       az1 10/10 az2 10/10 az3 10/10
T2 22:20Z az2 client, app3 (nobody resolved), no DNS             az1 0/6  az2 0/6  az3 0/6  TimeoutError
T3 22:20Z az3 client resolves app3
T4 22:21Z az2 client, app3, no DNS                               az1 0/6  az2 0/6  az3 0/6  TimeoutError
T5 22:21Z az3 client, app3, no DNS                               az1 6/6  az2 6/6  az3 6/6
```

## Firewall flow logs (client -> server, TCP 443), count per (client, endpoint AZ, destination)
```
az2 client  endpoint az2: dest az1 9, az2 6, az3 4     endpoint az3: dest az1 5, az2 8, az3 6     (T2 + T4)
az3 client  endpoint az2: dest az1 3, az2 2, az3 2     endpoint az3: dest az1 3, az2 4, az3 4     (T5)
```
- T1: 30 flows, 16 on the az2 endpoint and 14 on the az3 endpoint, `DnsResolvedFlows` 16 / 14, `DnsUnresolvedFlows` 0 / 0, all passed.
- T2 + T4 (az2 client): alert log `aws:alert_established_app_layer_to_server` action blocked on BOTH endpoints (16 on az2, 17 on az3).
- T5 (az3 client): no alerts, all passed on both endpoints.
- `route53_resolved_ip` (policy level) = true on all flows: the destination IPs were resolved for some name in the client's AZ.

## Conclusion
Rule-level validation used the client's AZ, also for traffic that entered the firewall's TGW through the peering. The field symptom (validation scoped to the endpoint's AZ, endpoint = destination AZ) did not reproduce.

# NET-032 lab evidence — 2026-12-03, the field Region (prefix net032b)

Topology: same as above, new names. No context store on the firewall, no context sharing on either TGW, appliance mode off on all VPC attachments.
Clients: cli-az2 10.41.2.146, cli-az3 10.41.3.37 (through the peering), cli2-az2 10.42.2.165 (direct attachment). ALB: az1 10.43.1.180, az2 10.43.2.18, az3 10.43.3.197. Endpoints: az2, az3.
Rules: sid 5010/5011/5012 pass tls with tls.sni + aws_route_53_resolved_domain for app / app3 / app4. Resolver query logging on cli, cli2, srv.

## Probe results (UTC)
```
T1 17:53:51 cli-az2  app  (DNS)      az1 10/10  az2 10/10  az3 10/10
T2 17:53:54 cli-az2  app3 (no DNS)   az1 0/6    az2 0/6    az3 0/6   TimeoutError
T3 17:54:50 cli-az3  app3 resolve
T4 17:55:23 cli-az2  app3 (no DNS)   az1 0/6    az2 0/6    az3 0/6   TimeoutError
T5 17:56:19 cli-az3  app3 (no DNS)   az1 6/6    az2 6/6    az3 6/6
T6 17:56:22 cli2-az2 app3 (no DNS)   az1 0/6    az2 0/6    az3 0/6   TimeoutError
T7 17:57:18 cli2-az2 app  (DNS)      az1 10/10  az2 10/10  az3 10/10
```

## Resolver query log
```
17:53:53 10.41.2.146 app.example.com   NOERROR 10.43.1.180, 10.43.2.18, 10.43.3.197
17:54:53 10.41.3.37  app3.example.com  NOERROR 10.43.3.197, 10.43.2.18, 10.43.1.180
17:57:20 10.42.2.165 app.example.com   NOERROR 10.43.3.197, 10.43.1.180, 10.43.2.18
```

## Firewall flow logs (client -> ALB, TCP 443), count per (test, endpoint AZ)
```
T1 cli-az2   endpoint az2: 14 pass   endpoint az3: 16 pass
T2 cli-az2   endpoint az2: 10 drop   endpoint az3:  8 drop
T4 cli-az2   endpoint az2: 11 drop   endpoint az3:  7 drop
T5 cli-az3   endpoint az2:  8 pass   endpoint az3: 10 pass
T6 cli2-az2  endpoint az2:  7 drop   endpoint az3: 11 drop
T7 cli2-az2  endpoint az2: 14 pass   endpoint az3: 16 pass
```
- Every test used both endpoints for destinations in all three AZs (endpoint chosen per flow).
- ALERT log: 54 records, all `aws:alert_established_app_layer_to_server`, `action: blocked`, `verdict: drop`, `pkt_src: geneve encapsulation`.

## Conclusion
Same as us-west-2: validation used the client's AZ through the peering, in the field Region and without context features. The field symptom did not reproduce.

# NET-032 lab evidence — 2026-12-04, appliance mode test (prefix net032b, the field Region)

Question tested: does enabling appliance mode on the VPC attachments change which AZ resolved IP validation uses, or how the firewall endpoint is chosen? (Appliance mode is a VPC-attachment option; peering attachments don't have it.)
Each phase uses a new name resolved only by cli-az3. ALB IPs at the time: az1 10.43.1.14, az2 10.43.2.100, az3 10.43.3.202.

```
B0 18:44 baseline (appliance mode off)  cli-az2 app (DNS)         az1 5/5  az2 5/5  az3 5/5
A  18:45 ApplianceModeSupport=enable on the client VPC attachment (tgw-cli)
   A-T4 cli-az2 app6 (no DNS)   az1 0/6  az2 0/6  az3 0/6
   A-T5 cli-az3 app6 (no DNS)   az1 6/6  az2 6/6  az3 6/6   endpoints: az2 8, az3 10
B  18:47 + enable on the server VPC attachment (tgw-fw)
   B-T4 cli-az2 app7 (no DNS)   az1 0/6  az2 0/6  az3 0/6
   B-T5 cli-az3 app7 (no DNS)   az1 6/6  az2 6/6  az3 6/6   endpoints: az2 11, az3 7
B1 18:51 both reverted to disable       cli-az2 app (DNS)         az1 5/5  az2 5/5  az3 5/5
```

Conclusion: appliance mode doesn't change the result. Validation still uses the client's AZ and the endpoint is still chosen per flow.

Note: a first run at 18:15–18:21 UTC is invalid. The ALB had replaced its nodes and the probes connected to the old IPs (SYN-only flows, no reply). The lab state and the PHZ records were updated to the new ALB IPs before the valid run.
