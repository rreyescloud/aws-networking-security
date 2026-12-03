# T1 — Turn on resolved IP validation (ALERT) and check whether existing connections survive

**Date:** 2026-11-11 · **Client:** client-a · **Policy:** `StreamExceptionPolicy = DROP`, default action order

Public IPs are replaced with documentation ranges: partner = `198.51.100.20`, evil = `203.0.113.99`.

## Change applied

`UpdateFirewallPolicy` with boto3 1.44.0 (botocore 1.44.0). AWS CLI 2.34.49 and AWS CLI v1 1.46.3 didn't recognize the field yet. The block sits directly under `FirewallPolicy`:

```json
"Route53ResolvedIPValidation": {
  "Action": "ALERT",
  "DNSFirewallRuleGroupId": "rslvr-frg-XXXXXXXXXXXX",
  "DNSExpiryExceptionPolicy": "CONTINUE"
}
```

| Time (UTC) | State |
|---|---|
| 17:45:58 | update sent, policy `ACTIVE` |
| 17:46:11 | firewall `READY`, sync `PENDING` |
| 17:46:50 | sync `IN_SYNC` (about 50 s) |

## Existing connections

Two long SSH sessions from client-a, each printing a heartbeat every 2 s (`ServerAliveInterval=5`, `ServerAliveCountMax=3`):

| Session | Destination | Last heartbeat | Exit |
|---|---|---|---|
| A | `sftp.partner.lab` (resolved through the VPC Resolver) | 17:46:26 | 17:46:46 `rc=255` |
| B | `203.0.113.99` (hardcoded IP, no DNS) | 17:46:23 | 17:46:43 `rc=255` |

## Takeaways

- Turning the feature on **restarted the stateful engine**. Both sessions stopped receiving data about 25 s after the update, inside the sync window.
- The legitimate, DNS-resolved session was cut too. The cause is the restart combined with `StreamExceptionPolicy = DROP`, not validation; `ALERT` doesn't block traffic.
- Make this change in a maintenance window, or set the stream exception policy to `CONTINUE` first. (Not tested yet.)
