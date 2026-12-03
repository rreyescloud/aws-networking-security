# NET-030 — Intermittent ~2-Second DNS Outages on Single ECS Hosts: Link-Local Packet Limit vs Fail-Closed DNS Firewall

**Tier:** Case analysis
**Status:** Investigation in progress. Two failure patterns identified; Resolver query log evidence pending. Lab method designed (CLI-first), not yet run.
**Services:** Route 53 Resolver (VPC Resolver, query logging) · Route 53 Resolver DNS Firewall · Route 53 public and private hosted zones · ECS on EC2 (bridge networking) · EC2 ENA network performance metrics · VPC interface endpoints · CloudWatch agent

Architecture diagram: [`architecture.drawio`](architecture.drawio) · Explainer: [`explainers/explainer.html`](explainers/explainer.html)

## Business Context — Technology / Internal Platform Service

A technology company runs a containerized internal service on ECS with EC2 container instances.
Tasks use **bridge networking** and each task carries a service-mesh proxy sidecar. The service
calls a dependency API through an interface VPC endpoint. A separate platform team owns the
DNS Firewall rule group, which redirects a list of domains to the mesh egress endpoint.

## Problem Statement

- For 2–4 seconds, **one host** cannot resolve names through the VPC Resolver. It recovers on
  its own. Other hosts in the same VPC are not affected at that moment.
- Six events in eight days, each on a different host, across two Availability Zones.
- About 1,200 outbound requests fail per event, which triggers a high-severity fault alarm.
- Client errors: a DNS read timeout (no answer) and Go's `server misbehaving` (SERVFAIL or
  another unusable answer).
- **What changed:** nothing known. The affected instances were already replaced when the case
  was opened.

The customer later split the events by error type, which turned out to be the key fact:

| Pattern | Events | What the client saw |
|---|---|---|
| **A** | 2 | 9–12 timeouts within ~5 ms, no SERVFAIL |
| **B** | 4 | a few timeouts, then 2–4 s of fast SERVFAIL responses |

## Architecture

- **Account:** `<ACCOUNT_A>`, one VPC (`<vpc-app>`), `10.0.0.0/16`, three AZs.
- **Compute:** ECS cluster on EC2. Bridge networking: every task and sidecar shares the
  instance's primary ENI and its private IP, so all DNS traffic from a host leaves through one
  ENI.
- **DNS chain** for `api.region.example.com`:
  1. Public hosted zone: weighted **CNAME, TTL 30 s** → `prod.api.region.example.com`. This is
     the only step that needs public recursion, and it repeats every 30 seconds.
  2. Private hosted zone `prod.api.region.example.com` associated with the VPC: alias A record
     → interface VPC endpoint `<vpce-api>`. Answered inside AWS.
- **DNS Firewall:** one rule group associated with the VPC. Rules use
  `INSPECT_REDIRECTION_DOMAIN`, so every name in a CNAME chain is evaluated. The VPC firewall
  configuration has **`FirewallFailOpen = DISABLED`**.
- **Logging:** Resolver query logging to an S3 bucket owned by a central security team. The
  application team gets `AccessDenied` on it.
- **Endpoint:** available in all three AZs, security group and NACLs open to the VPC. The
  failures happen during lookup, before any connection, so the endpoint is not in the path of
  the fault.

## Root Cause (working analysis)

Not confirmed yet. The two patterns point to two different mechanisms:

| Hypothesis | Explains | Evidence that confirms it |
|---|---|---|
| **H1** — the host exceeds the 1,024 packets/s per-ENI allowance to link-local services and the ENI drops DNS packets silently | Pattern A | `linklocal_allowance_exceeded` > 0 and increasing; in query logs, per-second rate for the host IP close to 1,024 before the window and gaps inside it (dropped queries never reach the Resolver, so they are not logged) |
| **H2** — DNS Firewall cannot finish an evaluation in time; with fail-open disabled the Resolver returns SERVFAIL | Pattern B | query logs with `rcode = SERVFAIL` for the host IP in the window; provider-side review of firewall evaluation at those times |
| **H3** — the public CNAME lookup fails upstream and the failure is cached for a few seconds | Pattern B (timeouts, then SERVFAIL) | SERVFAIL only for the public name, not for the private one; provider-side review of authoritative responses |

Supporting reasoning:

- **Scope argues against a global fault.** An authoritative zone outage would hit every host
  whose cache expired at that moment, not one host at a time. Per-host scope points at
  something local to the ENI or to that host's path to the Resolver.
- **Rough volume check for H1.** ~1,200 failed requests in ~2 s is ~600 requests/s per host. If
  the proxy resolved the name for every request, A + AAAA would generate ~1,200 queries/s, over
  the allowance. If the proxy caches for the TTL, the rate is orders of magnitude lower. The
  proxy's DNS caching behaviour is therefore the first thing to confirm.
- **Suspiciously exact windows.** Three pattern-B windows last almost exactly 2.000 s. Random
  load does not produce exact durations; a timer does. Candidates: resolver failure caching
  (RFC 9520 requires caching resolution failures for at least 1 s) or a backoff / negative
  cache in the client's DNS library. The timeout error string is not from Go's standard
  library, so the client uses its own DNS client — worth checking how it caches errors.
- **Raising the TTL does not reduce firewall exposure.** DNS Firewall evaluates every query that
  reaches the Resolver, whether the answer comes from cache or from a fresh lookup. A longer
  TTL cuts public recursion only.
- **Fail-open is a per-VPC setting**, set with `update-firewall-config`, not on the rule group
  association.

## Resolution

Recommended, in order of coverage:

1. **Host-level DNS cache with serve-stale** (unbound or dnsmasq), with tasks pointed at it.
   It is the only mitigation that acts on all three hypotheses: fewer packets on the ENI, fewer
   firewall evaluations, fewer public lookups, and the last good answer during short failures.
   In bridge mode, bind the cache to the bridge IP (for example `172.17.0.1`) and set
   `dnsServers` in the task definition; `127.0.0.1` inside a container is not the host.
2. **Connect to the private name** (`prod.api.region.example.com`) to remove the public step.
   The customer confirmed the TLS certificate and authentication accept it.
3. **Raise the public CNAME TTL** from 30 s to 3,600 s (in progress on the customer side).
   Weight changes will then take up to an hour to reach clients.
4. **Review fail-open with the rule group owner.** It removes SERVFAIL from incomplete
   evaluations, but redirected domains would resolve without redirection during such an event.
5. **Monitoring:** publish `linklocal_allowance_exceeded` and `pps_allowance_exceeded` with the
   CloudWatch agent `ethtool` plugin and alarm on any increase; copy query logs to CloudWatch
   Logs and alarm on SERVFAIL by source IP. There is no public metric for DNS Firewall
   evaluation latency or errors.

## Troubleshooting Path

1. **Split the events by error pattern** before looking for one cause. Timeout-only bursts and
   SERVFAIL bursts need different evidence.
2. **Map the resolution chain** from inside the VPC: which steps are public, which are private,
   which TTLs apply.
   ```bash
   aws route53 list-hosted-zones-by-vpc --vpc-id <vpc-app> --vpc-region <region>
   aws route53 list-resource-record-sets --hosted-zone-id <public-zone> \
     --query "ResourceRecordSets[?Name=='api.region.example.com.']"
   ```
3. **Read the DNS Firewall configuration** of the VPC.
   ```bash
   aws route53resolver list-firewall-rule-group-associations --vpc-id <vpc-app>
   aws route53resolver list-firewall-rules --firewall-rule-group-id <frg-id> \
     --query 'FirewallRules[].[Name,Action,FirewallDomainRedirectionAction]' --output table
   aws route53resolver get-firewall-config --resource-id <vpc-app> \
     --query FirewallConfig.FirewallFailOpen
   ```
4. **Read the ENA counters** on running hosts (two readings, compare). If the image has no
   `ethtool`, use a short-lived host-network container or SSM Run Command.
   ```bash
   ethtool -S eth0 | grep allowance_exceeded
   ```
5. **Query the Resolver query logs** for the host IPs and windows (± 1 minute): `rcode`,
   `firewall_rule_action`, and the per-second query count per `srcaddr`.
   ```sql
   SELECT query_timestamp, srcaddr, query_name, query_type, rcode,
          firewall_rule_action, firewall_rule_group_id
   FROM <resolver_query_log_table>
   WHERE vpc_id = '<vpc-app>'
     AND srcaddr IN ('10.0.1.10', '10.0.2.20')
     AND query_timestamp BETWEEN '<window start - 1 min>' AND '<window end + 1 min>'
   ORDER BY query_timestamp;
   ```
   No entries during a timeout-only window means the queries never reached the Resolver (H1).
6. **Confirm the client's DNS behaviour:** does the proxy cache answers for their TTL, does it
   send A and AAAA, and does its DNS library cache errors or back off (for how long)?

## Lab Reproduction Notes

Reproducible in a lab account: pattern A (link-local drops), the fail-open setting, and the
host-cache fix. **Not reproducible:** a DNS Firewall evaluation timeout (pattern B via H2).
AWS exposes no control to delay an evaluation, so the lab only shows the setting that decides
the outcome.

Prerequisites: a lab VPC with a private subnet and one Amazon Linux 2023 instance managed by
SSM. Never run this in a production account.

### Replication Method — CLI-first

| # | Phase | Goal | Command (summary) | Expected output |
|---|---|---|---|---|
| 0 | Set up | Variables | `export AWS_REGION=… VPC_ID=<vpc-app> INSTANCE_ID=<instance>` | — |
| 1 | Set up | Query logs to CloudWatch Logs | `aws logs create-log-group` · `aws route53resolver create-resolver-query-log-config` · `associate-resolver-query-log-config` | association `ACTIVE` |
| 2 | Set up | CNAME chain, TTL 30 s | `aws route53 create-hosted-zone --vpc …` · `change-resource-record-sets` (CNAME `api` → `prod`, A `prod` → `10.0.1.50`) | `INSYNC` |
| 3 | Set up | DNS Firewall, fail-closed | `create-firewall-domain-list` · `create-firewall-rule-group` · `create-firewall-rule --firewall-domain-redirection-action INSPECT_REDIRECTION_DOMAIN` · `associate-firewall-rule-group` · `get-firewall-config` | `DISABLED` |
| 4 | Baseline | Counter and resolution | `aws ssm start-session` → `ethtool -S eth0 \| grep allowance_exceeded`, `dig +short api.lab.example.com` | counter value noted; `10.0.1.50` |
| 5 | Break | 3,000 queries/s for 5 s | `python3 /tmp/flood.py` (UDP flood to `169.254.169.253`, prints sent/received/lost) | `lost` in the thousands |
| 6 | Verify 📸 | Drops in counter and logs | `ethtool -S eth0` · `aws logs start-query … stats count(*) by bin(1s)` · `get-query-results` | counter up; max ~1,000/s logged, not 3,000 |
| 7 | Verify | Setting that decides pattern B | `aws route53resolver get-firewall-config` · `update-firewall-config --firewall-fail-open ENABLED` (lab only) | `DISABLED` → `ENABLED` |
| 8 | Fix | Host cache with serve-stale | `dnf install -y unbound` · `/etc/unbound/conf.d/net030.conf` (`serve-expired: yes`, forward to `169.254.169.253`) · `systemctl enable --now unbound` | `dig @127.0.0.1` answers |
| 9 | Verify 📸 | Load against the cache | `python3 /tmp/flood.py 127.0.0.1` between two `ethtool` readings | `lost` ≈ 0; counter unchanged |
| 10 | Teardown | Reverse order | disable unbound · fail-open back to `DISABLED` · `disassociate-firewall-rule-group` · delete rule, rule group, domain list · disassociate and delete query log config · delete records and hosted zone · delete log group | no errors; no `net030` resources left |

Full commands, the flood script and expected outputs are in
[`explainers/explainer.html`](explainers/explainer.html) (section 8).

**Capture checkpoints (📸):**
- Step 6 — CloudWatch Logs Insights result showing the per-second cap:
  `screencapture -iW lab/evidence/06-linklocal-drops.png`
- Step 9 — terminal with both counter readings around the cached run:
  `screencapture -iW lab/evidence/09-cache-fix.png`

⚠️ Teardown runs only in the lab account, after confirming each resource ID.

## Learning Exercises

1. With bridge networking, 20 tasks each making 30 outbound requests/s, and a proxy that does
   not cache: how many packets/s reach the Resolver with A + AAAA? What if each proxy caches 3
   names for a 30 s TTL? What if one host cache serves all tasks?
2. Why do queries dropped by the link-local allowance not appear in Resolver query logs, and
   how can you still prove the drops from the logs?
3. A team raises a CNAME TTL from 30 s to 3,600 s to reduce DNS Firewall SERVFAILs. Why does
   that not work, and what does?
4. What is the difference between `INSPECT_REDIRECTION_DOMAIN` and `TRUST_REDIRECTION_DOMAIN`
   in the number of evaluations per lookup?
5. Three failure windows last exactly 2.000 s. List the components in the path that could own
   a 2-second timer and how you would test each one.
6. Why does a local cache bound to `127.0.0.1` not help tasks in ECS bridge mode, and how do
   you fix it?
