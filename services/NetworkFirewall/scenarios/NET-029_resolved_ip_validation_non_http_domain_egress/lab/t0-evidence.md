# T0 — Baseline ("before"): classic SNI-only allowlist

**Date:** 2026-11-11 · **State:** resolved IP validation OFF · **Client:** client-a (spoke-a, 10.91.1.98)

Public IPs are replaced with documentation ranges: partner = `198.51.100.20`, evil = `203.0.113.99`.

Baseline rules (default action order):

```
pass tls ... 443 (tls.sni; content:"sftp.partner.lab"; ... sid:1001)
pass tls ... 443 (tls.sni; content:"api.partner.lab";  ... sid:1002)
pass tls ... 443 (tls.sni; content:"example.com";      ... sid:1003)
drop tls ... 443 (flow:to_server, established; sid:1099)
```

## Results

| # | Test | Command (from client-a) | Output | Verdict |
|---|---|---|---|---|
| 1 | DNS | `dig +short sftp.partner.lab` / `evil.lab` | `198.51.100.20` / `203.0.113.99` | — |
| 2 | Legitimate | `curl -sk https://sftp.partner.lab` | `PARTNER tls sni=sftp.partner.lab [200]` | PASS (sid 1001) |
| 3 | **SNI spoof** | `curl -sk --resolve sftp.partner.lab:443:203.0.113.99 https://sftp.partner.lab` | `EVIL tls sni=sftp.partner.lab [200]` | **PASS — spoof succeeds** |
| 4 | SNI not allowed | `curl -sk https://evil.lab` | `[000]` | DROP (sid 1099) |
| 5 | **SSH to any IP** | `bash -c 'exec 3<>/dev/tcp/203.0.113.99/22; head -n1 <&3'` | `SSH-2.0-OpenSSH_9.9` | **PASS — no domain control for SSH** |
| 6 | **HTTP Host spoof** | `curl -H 'Host: sftp.partner.lab' http://203.0.113.99/` | `EVIL http host=sftp.partner.lab [200]` | **PASS** (no HTTP rule in baseline) |

Alert log (only test 4 generates an alert; the spoof in test 3 leaves no alert because it matched a `pass` rule):

```
2026-11-11T15:39:22Z 10.91.1.98 -> 203.0.113.99:443 blocked sid 1099 "TLS SNI not in allowlist" sni=evil.lab
```

## Takeaways

- The evil server answers with `sni=sftp.partner.lab`: it ignores the SNI and serves its own self-signed certificate. `curl -k` doesn't validate it, just like the client program in the explainer.
- The classic rule checks only the SNI string. It never relates the name to the destination IP.
- SSH and plain HTTP to an arbitrary IP pass, because nothing in the baseline filters them by domain.

## Lab issues found and fixed during T0

- `target-evil` bootstrap: `dnf install nginx` stopped after the first line, so nginx wasn't installed. Re-ran the bootstrap. `deploy_lab.py` now retries `dnf` up to 30 times.
- The first SSH check used `head -c 40`, but the SSH banner is about 21 bytes, so the timeout fired and reported a false BLOCKED. Fixed with `head -n1`.
