# NET-033 — Agentic Attack Tool Evades Static Fingerprint Rules: The Controls That Would Stop It Are in Count

**Tier:** Case analysis
**Status:** Analysis completed on 2026-11-26 from the web ACL configuration and 24 hours of per-rule CloudWatch metrics. WAF logs were not reviewed. Not yet replicated in a lab.
**Services:** AWS WAF (custom byte-match rules on User-Agent / JA3 / JA4, rate-based rules, Bot Control COMMON → TARGETED, Anonymous IP list, Account Takeover Prevention, Account Creation Fraud Prevention) · CloudFront · CloudWatch Metrics · AWS Shield Advanced

Architecture diagram: [`architecture.drawio`](architecture.drawio) · Explainer: [`explainers/explainer.html`](explainers/explainer.html)

## Business Context — HR Tech — global employment and payroll platform

- A global employment and payroll platform serves its customer web application through CloudFront with one CLOUDFRONT-scope web ACL (`<web-acl>`, default action Allow).
- The application has login and sign-in endpoints that handle customer and employee accounts.
- The security team writes WAF rules by hand during incidents.

## Problem Statement

- Attackers use an AI-agent-driven attack tool against the application. The tool automates login attempts and adapts its HTTP client.
- The team blocked the tool by its User-Agent prefix and by exact JA3 and JA4 fingerprints. They asked AWS what other offering helps against this kind of tooling.
- The case was opened at the highest severity, a few hours after the peak of the activity.

## Architecture

```
Attack tool / real users ──HTTPS──▶ CloudFront ──▶ web ACL (CLOUDFRONT scope) ──▶ ALB / application
                                                   │
                                                   ├─ 1   Allow: partner IP set
                                                   ├─ 2   Block: IP set
                                                   ├─ 4-6 Block: exact JA3 / JA4 of the tool
                                                   ├─ 10  Bot Control COMMON (HttpLibrary + NonBrowserUA → Count)
                                                   ├─ 15  Anonymous IP list (HostingProviderIPList → Count)
                                                   ├─ 20  Block: User-Agent starts with the tool name
                                                   ├─ 30-90 Managed rule groups (bad inputs, OS, PHP, SQLi, IP reputation, CRS, one Marketplace group)
                                                   └─ 100-102 Rate-based: global 1000/5 min, login 25/5 min, sign-in 25/5 min → all Count
```

## Root Cause / Recommendation

This is a design case, not a defect.

**What the metrics show (24 h, per hour, UTC):**

| Rule | Action | Result |
|---|---|---|
| Exact JA3 of the tool | Block | 9 → 28 → 840 blocks, all in the 15:00–17:00 window (the rule was added during the attack) |
| Exact JA4 (two rules) | Block | 1 block total |
| User-Agent prefix | Block | 0 blocks — the tool no longer sends that User-Agent |
| Login rate-based (25 / 5 min / IP) | **Count** | 7,700–37,556 requests per hour over the limit, peak at 15:00 UTC. None blocked |
| Web ACL `ALL` allowed | — | rises from ~15–20 k to 179 k requests per hour in the same window |

1. **Static fingerprints identify one configuration of the client, not the attacker.** An agentic tool changes its User-Agent and TLS stack between runs, or after it gets a block. The User-Agent rule already reads 0.
2. **The controls that measure behaviour are all in Count.** The login and sign-in rate-based rules recorded tens of thousands of requests per hour over the limit and blocked none.
3. **The Bot Control signals for scripted clients are overridden to Count.** `CategoryHttpLibrary` and `SignalNonBrowserUserAgent` are exactly the rules that catch non-browser automation.
4. **No token- or credential-based control exists.** No Bot Control TARGETED, no Challenge/CAPTCHA, no ATP or ACFP. Only these controls survive a tool that rotates its fingerprints.
5. `HostingProviderIPList` is in Count. Automated tools often run from cloud and VPS IP ranges.

## Resolution

Recommended, in order. Every new or changed rule starts in Count, then moves to Block after a sample review.

1. **Move the login and sign-in rate-based rules to Block.** They already have Count data. First check corporate NAT and partner IPs that can exceed 25 requests per 5 minutes.
2. **Add Account Takeover Prevention (`AWSManagedRulesATPRuleSet`) with a scope-down to the login path.** ATP inspects the username and password, checks stolen-credential lists and counts failed logins per IP and session. On CloudFront, ATP can also inspect the response, so it counts real login failures. Add **ACFP** if the attackers also create accounts.
3. **Move Bot Control to the TARGETED inspection level** and use `Challenge` on the sensitive paths. Integrate the AWS WAF JavaScript SDK where the application allows it, so tokens exist on real-user sessions.
4. **Remove the Count overrides** on `CategoryHttpLibrary` and `SignalNonBrowserUserAgent`, at least for the login paths (scope-down or a second instance). Exempt known integrations with a scoped Allow rule instead.
5. **Evaluate `HostingProviderIPList` in Block or Challenge** on the login paths.
6. Keep the JA3/JA4 rules as one signal among others, not as the main control.
7. If the activity continues or grows, **AWS Shield Advanced** adds the Shield Response Team and automatic application-layer DDoS mitigation.

```json
{
  "Name": "ATP",
  "Priority": 20,
  "OverrideAction": { "None": {} },
  "Statement": { "ManagedRuleGroupStatement": {
    "VendorName": "AWS", "Name": "AWSManagedRulesATPRuleSet",
    "ManagedRuleGroupConfigs": [ { "AWSManagedRulesATPRuleSet": {
      "LoginPath": "/login",
      "RequestInspection": { "PayloadType": "JSON",
        "UsernameField": { "Identifier": "/username" },
        "PasswordField": { "Identifier": "/password" } },
      "EnableRegexInPath": false } } ],
    "ScopeDownStatement": { "ByteMatchStatement": {
      "SearchString": "/login", "PositionalConstraint": "STARTS_WITH",
      "FieldToMatch": { "UriPath": {} },
      "TextTransformations": [ { "Priority": 0, "Type": "LOWERCASE" } ] } } } },
  "VisibilityConfig": { "SampledRequestsEnabled": true,
    "CloudWatchMetricsEnabled": true, "MetricName": "ATP" }
}
```

## Troubleshooting Path

1. Read the web ACL and list every rule action and every rule action override. Look for behaviour-based rules in Count.
   `aws wafv2 get-web-acl --scope CLOUDFRONT --region us-east-1 --name <web-acl> --id <web-acl-id> --query 'WebACL.Rules[].{p:Priority,n:Name,ov:Statement.ManagedRuleGroupStatement.RuleActionOverrides[].Name}' --output table`
2. Pull `BlockedRequests` and `CountedRequests` per rule for 24 h (`aws cloudwatch get-metric-statistics --namespace AWS/WAFV2 --dimensions Name=WebACL,Value=<web-acl> Name=Rule,Value=<rule-metric> …`). A signature rule at 0 means the attacker changed that signature.
3. Compare the Count volume of the rate-based rules with the total `AllowedRequests`. A rise in both at the same time is the attack window.
4. Check `get-logging-configuration`. Without logs you cannot group by JA4, IP or label.
5. With logs, group the login traffic by JA4 and by IP, and check how many distinct fingerprints appear after each new block rule.
6. Use `get-sampled-requests` on the rate-based rule to check for legitimate NAT IPs before you change it to Block.

## Common Mistakes

- Treating an exact User-Agent or JA3/JA4 block as the fix. The tool changes it in minutes.
- Leaving rate-based rules in Count "to observe" and never moving them to Block.
- Overriding Bot Control library rules to Count because they block your own integrations. Exempt the integrations with a scoped Allow rule.
- Enabling ATP without a scope-down. It inspects, and charges for, every request it evaluates.
- Expecting TARGETED to work without tokens. Without Challenge or the SDK, many signals are not produced.

## Lab Reproduction Notes

No lab yet. The lab uses a REGIONAL web ACL on an ALB with a fixed 200 response. The rules behave the same as on CloudFront, except that ATP response inspection is CloudFront-only. Minimum resources: one ALB, one web ACL, one log group with the `aws-waf-logs-` prefix. Cost drivers: ALB hours, Bot Control and ATP per-request fees.

### Replication Method — CLI-first

⚠️ Run only in a lab account. Placeholders are in `<...>`.

| # | Phase | Command | Expected |
|---|---|---|---|
| 1 | Build | `aws elbv2 create-load-balancer --name lab-waf-agent --type application --subnets <subnet-a> <subnet-b> --security-groups <sg-http>`; `aws elbv2 create-listener --load-balancer-arn <alb-arn> --protocol HTTP --port 80 --default-actions 'Type=fixed-response,FixedResponseConfig={StatusCode=200,ContentType=text/plain,MessageBody=ok}'` | ALB ARN and DNS name |
| 2 | Build | `aws wafv2 create-web-acl --name lab-waf-agent --scope REGIONAL --region <region> --default-action Allow={} --rules file://rules-count.json --visibility-config SampledRequestsEnabled=true,CloudWatchMetricsEnabled=true,MetricName=lab-waf-agent --query 'Summary.ARN' --output text` | Web ACL ARN. `rules-count.json` = User-Agent block rule, Bot Control COMMON with `CategoryHttpLibrary` + `SignalNonBrowserUserAgent` → Count, login rate-based (limit 10, 60 s window) in Count |
| 3 | Build | `aws logs create-log-group --log-group-name aws-waf-logs-lab-agent`; `aws wafv2 associate-web-acl --web-acl-arn <webacl-arn> --resource-arn <alb-arn>`; `aws wafv2 put-logging-configuration --logging-configuration ResourceArn=<webacl-arn>,LogDestinationConfigs=<log-group-arn>` | `LoggingConfiguration` returned |
| 4 | Break | `curl -s -o /dev/null -w '%{http_code}\n' -A 'labtool/1.0' http://<alb-dns>/login` then the same with `-A 'Mozilla/5.0 (Macintosh)'` | `403`, then `200`: evasion by changing the signature |
| 5 | Break | `for i in $(seq 1 200); do curl -s -o /dev/null -w '%{http_code}\n' -A 'Mozilla/5.0 (Macintosh)' -X POST -d 'user=a&pass=b' http://<alb-dns>/login; done \| sort \| uniq -c` | **Symptom:** `200 200`, nothing blocked. 📸 `lab/evidence/01-symptom.png` (rule `CountedRequests` in the WAF console) |
| 6 | Verify | `aws wafv2 get-sampled-requests --scope REGIONAL --web-acl-arn <webacl-arn> --rule-metric-name rate_limit_login --max-items 20 --time-window StartTime=$(date -u -v-15M +%s),EndTime=$(date -u +%s) --query 'SampledRequests[].[Action,Request.URI]' --output table` | Rows with `COUNT` on `/login` |
| 7 | Fix | `aws wafv2 get-web-acl … --query LockToken`; `aws wafv2 update-web-acl … --lock-token <token> --rules file://rules-fix.json` (rate-based → Block, Bot Control overrides removed, ATP with login scope-down) | `NextLockToken` returned |
| 8 | Verify | Repeat step 5 | `403` once the limit is exceeded (the rate-based rule can take up to about a minute). 📸 `lab/evidence/02-fix.png` |
| 9 | Teardown | `delete-logging-configuration` → `disassociate-web-acl` → `delete-web-acl --lock-token …` → `logs delete-log-group` → `elbv2 delete-load-balancer` | no errors |

The full commands and JSON, with copy buttons, are in the [interactive explainer](explainers/explainer.html#cli).
Capture screenshots with `screencapture -iW lab/evidence/<step>.png`.

## Learning Exercises

1. After step 5, change the client TLS stack (for example a different HTTP library) and confirm that a JA4 block rule built from the first run no longer matches.
2. Rotate the source across several lab instances so that each IP stays under the rate limit. Which control still detects the traffic?
3. Enable Bot Control TARGETED without the JavaScript SDK. Compare the labels on `curl` traffic and on a headless browser that runs the Challenge.
4. Add ATP with `PayloadType` set incorrectly (FORM vs JSON). What do the ATP labels show, and why does it not detect failures?
5. Estimate the ATP cost with and without a scope-down from the `AllowedRequests` metric of the web ACL.

## References

- [AWS WAF Bot Control rule group](https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-bot.html)
- [AWS WAF Fraud Control account takeover prevention (ATP)](https://docs.aws.amazon.com/waf/latest/developerguide/waf-atp.html)
- [AWS WAF Fraud Control account creation fraud prevention (ACFP)](https://docs.aws.amazon.com/waf/latest/developerguide/waf-acfp.html)
- [Rate-based rule statement](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-rate-based.html)
- [Request components: JA3 and JA4 fingerprints](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-fields-list.html)
- [CAPTCHA and Challenge in AWS WAF](https://docs.aws.amazon.com/waf/latest/developerguide/waf-captcha-and-challenge.html)
- [AWS Shield Advanced](https://docs.aws.amazon.com/waf/latest/developerguide/ddos-advanced-summary.html)
