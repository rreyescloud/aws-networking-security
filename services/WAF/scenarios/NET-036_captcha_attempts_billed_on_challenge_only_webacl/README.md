# NET-036 — CAPTCHA Attempts Billed on a Challenge-Only Web ACL: a Solver Service Reuses the Interstitial Context

**Tier:** Case analysis
**Status:** Analysis completed on 2026-12-03 from the customer's aggregated metrics and log sample, then verified read-only against the account configuration, CloudWatch metrics and CloudTrail. The verification found that one web ACL did serve CAPTCHA during the first billed period. The exact metering mechanism is with the service team. Not yet replicated in a lab.
**Services:** AWS WAF (Challenge action, CAPTCHA metering, token management, JA4 fingerprint, rate-based custom keys) · CloudFront · CloudWatch metrics · Billing

Architecture diagram: [`architecture.drawio`](architecture.drawio) · Explainer: [`explainers/explainer.html`](explainers/explainer.html) · Protocol walkthrough: [`explainers/protocol-explorer.html`](explainers/protocol-explorer.html)

## Business Context — Public Sector — judicial organization running public case-management portals

- Two public web portals (case lookup and electronic court filing) sit behind CloudFront with CLOUDFRONT-scope web ACLs.
- The team uses the Challenge action on HTML pages as a low-friction bot filter. It never deployed CAPTCHA.
- Cost per bot request is small, but the team must justify every charge line in a public budget.

## Problem Statement

- Both web ACLs use only the Challenge action today. There is no rule with the CAPTCHA action, no `CaptchaConfig` and no CAPTCHA JavaScript API key.
- The customer stated that this was also true during the billed periods. CloudTrail showed otherwise for one web ACL (see Root Cause).
- CloudWatch still reports `CaptchasAttempted` on both web ACLs, attributed to the Challenge rule, and billing charges the `CaptchaAttempted` usage type (USD 0.40 per 1,000).
- Volume: tens of thousands of attempts per day on bad days, about 300–360 k attempts per month; a few attempts per day on quiet days.
- The team asked five questions: can clients create CAPTCHA attempts on their own; is it documented and which call is metered; how to prevent it; a credit review; a per-day, per-web-ACL breakdown.

## Architecture

- One account, CLOUDFRONT scope (metrics in `us-east-1`).
- Web ACL: rule `CHAL_HTML` (Challenge on HTML page requests) → default Allow.
- Failing path: automated client (single JA4, single User-Agent, ~3,600 residential IPs/hour) → CloudFront → `CHAL_HTML` → HTTP 202 interstitial with the encrypted web ACL context → client hands the context to a third-party solver → the solver calls the AWS WAF CAPTCHA endpoints → attempt metered on the customer's web ACL → solver also solves the Challenge and returns a token → request reaches the origin.

## Root Cause / Recommendation

**Verification against the account (read-only).**

- Current configuration: no CAPTCHA anywhere, confirmed. No `CreateAPIKey` in CloudTrail for 90 days.
- **Web ACL B had two rules with the CAPTCHA action until the last day of month 1.** An `UpdateWebACL` removed them. `CaptchaRequests` on web ACL B was ~3.9 M during month 1 and 0 afterwards.
- The first billed week (month 1) therefore overlaps real CAPTCHA traffic (12 k–31 k puzzles served per day). Attempts still exceeded puzzles served (up to ~4×), but this period is not the anomaly.
- The anomaly is month 2: web ACL B had 18 k–73 k attempts per day with `CaptchaRequests = 0`, and web ACL A had ~82 k on its peak day.
- On web ACL A the pattern is still active two weeks later: attempts are 70–97 % of solved Challenges every day.
- Monthly CloudWatch totals per web ACL match billing for month 2 (difference of 4 attempts). Month 1 differs by ~7 %, cause not identified.

**What the metrics prove.** `CaptchaRequests` counts requests where the web ACL applied the CAPTCHA action. `CaptchasAttempted` counts submitted CAPTCHA solutions tied to the web ACL. The customer data shows:

```
signal                                  value
CaptchaRequests                          0 since the CAPTCHA rules were removed (web ACL B: ~3.9 M before)
CaptchasAttempted / ChallengesAttempted  ~81.6 k / ~82.5 k (peak day); 7,074 / 7,074 (peak hour)
web ACL B, 3 quiet weeks                 30 k–195 k solved Challenges/day, 39–1.9 k CAPTCHA attempts/day
token in logs                            challenge solved, captcha.solveTimestamp = 0
traffic profile                          1 JA4, 1 UA, ~3,600 IPs/hour, 2 paths
CloudTrail                               CAPTCHA rules removed from web ACL B at the end of month 1; no CreateAPIKey
```

**Two hypotheses fit the 1:1 ratio.**

- **A — Solver service.** The client sends the interstitial context to a third-party "AWS WAF solver". The solver calls the CAPTCHA puzzle and/or verification endpoints with that context. Each call is metered as a CAPTCHA attempt on the customer's web ACL.
- **B — Metering defect.** Solved Challenges are also counted as CAPTCHA attempts.

The quiet weeks rule out B: up to ~195 k solved Challenges per day create fewer than 2 k CAPTCHA attempts. A is the working explanation. The service team confirms the exact metered call; the public documentation does not cover a web ACL without a CAPTCHA action.

**Why no setting stops it.** There is no documented option to disable CAPTCHA per web ACL or to reject CAPTCHA solutions. `TokenDomains` only controls which domains accept the token; it does not restrict who calls the AWS endpoints.

## Resolution

Stop serving the interstitial to the bot. A 403 carries no context, so the solver has nothing to submit.

1. **Block rule before the Challenge rule.** `AndStatement` of `JA4Fingerprint` (`FallbackBehavior: NO_MATCH`) + `user-agent` header + the two abused paths. Start in Count for 24 h: the bot's JA4 is the one regular Chrome uses, so JA4 alone causes collateral.
2. **Rate-based rule with the JA4 fingerprint aggregation key** on the same paths. IP aggregation is useless against ~3,600 rotating IPs.
3. **Optional:** Bot Control TARGETED before the Challenge rule to survive a fingerprint change.
4. **Alarm** on `CaptchasAttempted > 0` per web ACL. On a web ACL without CAPTCHA, any value is a signal of solver traffic.
5. **Billing:** the credit review waits for the service team. Only the period after the CAPTCHA rules were removed is a clean case (`CaptchaRequests = 0`); the earlier week overlaps real CAPTCHA traffic. Daily per-web-ACL usage comes from CloudWatch (`CaptchasAttempted`, `WebACL` dimension, `--period 86400`); billing data is per account and usage type only.
6. From 1 February 2027 the AWS WAF pricing model removes the CAPTCHA and Challenge charges.

## Troubleshooting Path

1. Confirm there is no CAPTCHA anywhere: `aws wafv2 get-web-acl … --query '{r:WebACL.Rules[?Action.Captcha].Name,c:WebACL.CaptchaConfig}'`, and check managed-rule overrides to CAPTCHA.
2. Pull `CaptchaRequests`, `CaptchasAttempted` and `ChallengesAttempted` per day and per rule.
3. Compare a bot day with a quiet day. High `ChallengesAttempted` with ~0 `CaptchasAttempted` on the quiet day points to the client, not to metering.
4. In WAF logs for the peak hour, group by JA4, User-Agent and URI; read `challengeResponse` and `captchaResponse`.
5. Check CloudTrail `UpdateWebACL` request parameters for every billed day. The current configuration does not prove what the web ACL looked like during the billed period.

## Common Mistakes

- Reading `CaptchasAttempted` as "CAPTCHAs served". That is `CaptchaRequests`.
- Blocking on JA4 alone when the JA4 matches mainstream Chrome.
- Rate limiting by IP against residential proxies.
- Expecting `TokenDomains` to limit calls to the CAPTCHA endpoints.
- Promising a credit or naming the metered call before the service team answers.
- Accepting "we never used CAPTCHA" without checking `CaptchaRequests` and CloudTrail for the billed dates.

## Lab Reproduction Notes

No lab yet. A REGIONAL web ACL on a fixed-response ALB reproduces the metrics model (same metric names as CLOUDFRONT scope). The solver behavior is not reproduced with third-party solver services; step 6 tests the attribution with the official CAPTCHA JavaScript API only. Cost drivers: ALB hours and web ACL/rule fees.

### Replication Method — CLI-first

⚠️ Run only in a lab account. Placeholders are in `<...>`.

| # | Phase | Command | Expected |
|---|---|---|---|
| 1 | Build | `aws elbv2 create-load-balancer --name lab-chal-alb --subnets <subnet-a> <subnet-b> --security-groups <sg-web>`; `aws elbv2 create-listener … --default-actions 'Type=fixed-response,FixedResponseConfig={StatusCode=200,ContentType=text/html,MessageBody=<html>ok</html>}'` | ALB ARN and DNS name |
| 2 | Build | `aws wafv2 create-web-acl --scope REGIONAL --name webacl-portal --default-action Allow={} --rules file://rules-challenge.json …` (one Challenge rule, `UriPath` starts with `/app`) | Web ACL ARN |
| 3 | Build | `aws wafv2 associate-web-acl …`; `aws wafv2 get-web-acl … --query '{captchaRules:WebACL.Rules[?Action.Captcha].Name,captchaConfig:WebACL.CaptchaConfig,integrationUrl:ApplicationIntegrationURL}'` | `[]`, `null`, integration URL |
| 4 | Verify | `curl -s -o /tmp/chal.html -w '%{http_code}\n' http://<alb-dns>/app`; `grep -oE 'gokuProps\|challenge\.js' /tmp/chal.html` | `202` and the context markers |
| 5 | Verify | Open `/app` in 20 private browser windows; `aws cloudwatch get-metric-statistics --namespace AWS/WAFV2 --metric-name CaptchasAttempted …` (also `ChallengesAttempted`, `CaptchaRequests`) | `ChallengesAttempted > 0`, `CaptchasAttempted = 0` (rules out B). 📸 `lab/evidence/05-baseline.png` |
| 6 | Break | `aws wafv2 create-api-key --scope REGIONAL --token-domains <alb-dns>`; test page loads `<integrationUrl>/jsapi.js`, `AwsWafCaptcha.renderCaptcha(...)`, submit 10 wrong answers | Check whether `CaptchasAttempted` rises with `CaptchaRequests = 0`. 📸 `lab/evidence/06-symptom.png` |
| 7 | Fix | `aws wafv2 update-web-acl … --rules file://rules-fixed.json` (priority-0 Block: `user-agent` + path; production adds `JA4Fingerprint`, starts in Count) | `NextLockToken` |
| 8 | Verify | `curl -A 'lab-bot/1.0' … /app` → `403`, no `gokuProps`; `BlockedRequests` on `BLOCK_SOLVER_PROFILE` | No new attempts. 📸 `lab/evidence/08-fixed.png` |
| 9 | Report | `aws cloudwatch get-metric-statistics … --metric-name CaptchasAttempted --dimensions Name=WebACL,Value=<name> Name=Rule,Value=ALL --period 86400 --statistics Sum` | One row per day |
| 10 | Teardown | `disassociate-web-acl` → `delete-api-key` → `delete-web-acl --lock-token …` → `delete-load-balancer` | no errors |

The full commands, with copy buttons, are in the [interactive explainer](explainers/explainer.html#replicate).

## Learning Exercises

1. Put the Block rule after the Challenge rule. Explain why the attempts continue.
2. Replace the JA4 + UA + path match with JA4 alone and estimate the collateral on real Chrome users from a log sample.
3. Build the alarm on `CaptchasAttempted > 0` and decide which period avoids noise from the few attempts on quiet days.
4. Compare IP and JA4 aggregation keys on a rate-based rule against a pool that rotates ~3,600 IPs per hour.
5. Describe how the 1 February 2027 pricing model changes the cost impact of this attack.

## References

- [AWS WAF CAPTCHA and Challenge](https://docs.aws.amazon.com/waf/latest/developerguide/waf-captcha-and-challenge.html)
- [AWS WAF metrics and dimensions](https://docs.aws.amazon.com/waf/latest/developerguide/waf-metrics.html)
- [Token domains and integration](https://docs.aws.amazon.com/waf/latest/developerguide/waf-tokens-domains.html)
- [JA4 fingerprint field](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-fields-list.html)
- [AWS WAF pricing](https://aws.amazon.com/waf/pricing/)
