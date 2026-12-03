# NET-031 — Residential Proxy Pool with Real Browsers Evades Bot Control ML: Scope Label Rules to the Abused Endpoints

**Tier:** Case analysis
**Status:** Analysis completed on 2026-11-19 from three sanitized WAF log samples (pool, known-good buyers, mixed cart-endpoint window, same 3-hour window) and the public Bot Control documentation (Version_6.1 → 7.0 → 8.0). Escalation to the service team as a coordinated-activity false negative is pending. Not yet replicated in a lab.
**Services:** AWS WAF (Bot Control targeted + ML, token management, labels, rate-based custom keys) · Application Load Balancer · CloudWatch Logs · CloudFront (static assets)

Architecture diagram: [`architecture.drawio`](architecture.drawio) · Explainer: [`explainers/explainer.html`](explainers/explainer.html)

## Business Context — Retail — consumer-electronics e-commerce shop

- A consumer-electronics online shop serves live prices and stock behind a regional ALB with AWS WAF. Static assets come from CloudFront.
- Every crawled or cart page also hits search, pricing and stock backends. The cost of bot traffic is much higher than the WAF request count suggests.
- The shop already uses every standard control: Bot Control targeted with ML, the JavaScript integration (tokens on all pages), CAPTCHA, IP reputation and anonymous IP lists, all 10 rate-based rule slots, JA4 and ASN rules.

## Problem Statement

- Residential proxy pools (hundreds of home-ISP IPs, 1–2 requests per IP before they rotate) crawl the catalog and then stuff carts through the cart Ajax endpoints.
- The pool runs real Chrome, obtains valid AWS WAF tokens, and shares its JA4 fingerprint with tens of thousands of real users.
- `TGT_ML_CoordinatedActivity` labels almost none of it, and only at `low`. Token reuse also stays at `low`.
- When the team blocked rejected tokens on the cart endpoints, the pool switched to fresh valid tokens and different cart endpoints within an hour.
- The team's workaround (blocking one User-Agent + country combination) costs legitimate customers, and the pool can change it at any time.
- The team asked four questions: escalate the false negative; explain the Version_8.0 confidence levels and anomaly labels; split `browser_inconsistency` by cause; and record a feature request for cross-IP detection of valid-token pools.

## Architecture

- One account, one Region (REGIONAL web ACL on an internet-facing ALB). Static assets are on a separate CloudFront distribution.
- Web ACL order: IP/ASN block lists → token-required rule on cart paths → Bot Control COMMON → several Allow rules (allow lists, a payment-path allow) → **Bot Control TARGETED + ML (Version_6.1)** → default Allow.
- Requests that end on an Allow rule before the targeted instance never receive `TGT_` labels.
- Failing path: pool browser → residential IP → ALB → web ACL (valid token, no terminating match) → default Allow → cart backend.

## Root Cause / Recommendation

**Why ML does not flag the pool.** The coordinated-activity model compares current traffic to baselines that AWS WAF computes from the traffic of this web ACL. It is optimised for low-intensity, long-duration distributed bots. A pool that was already active when the baselines formed, or that grows slowly, becomes part of "normal". The customer cannot tune or train the model. The false negative goes to the service team with the samples.

**What the samples show.** The same 3-hour window was cut into three files:

```
sample            requests  IPs    tokens  fingerprints
pool              5,077     443    1,535   4
known-good        6,956     70     60      36
cart window       3,698     1,613  1,745   486
```

```
label (share of requests)                pool (base 3,042 reaching TARGETED)  known-good (6,956)
targeted:signal:browser_inconsistency    100 %                                0 %
volumetric:session medium+high           4.5 %                                5.4 %
token_reuse ip/asn low                   0.7 %                                0.07 %
coordinated_activity low                 0.3 %                                0 %
coordinated_activity medium/high         0                                    0
captcha:accepted                         0                                    0
```

1. **`browser_inconsistency` on cart paths separates the pool almost perfectly.** In the cart window it is on 1,633 of 1,658 pool requests and on 1 of 2,040 other requests. Site-wide it is unusable because privacy browsers also trigger it, but on the few endpoints the pool needs it is clean.
2. **IP count per fingerprint does not separate. Request volume does.** A real mobile-Safari fingerprint has 215 IPs in the cart window, more than any pool fingerprint (max 55). But pool fingerprints peak at 43–81 requests per 5 minutes on the cart paths and real ones at 14 or fewer. None of the 4 pool fingerprints is used by a non-pool client on the cart paths. Site-wide they are.
3. **The signal rule is probably overridden.** The default action of `TGT_SignalBrowserInconsistency` is CAPTCHA. The pool carries the label and is allowed, so the web ACL most likely overrides it to Count (to be confirmed with `get-web-acl`).
4. **Version_8.0 (2026-11-17)** adds `TGT_SignalBotLow|Medium|High` (Count by default). They combine the targeted signals into one confidence level: high = one strong or ≥ 2 corroborating signals; medium = one uncorroborated signal; low = weak signals only. AWS recommends CAPTCHA / CAPTCHA / Challenge. The `targeted:anomaly:*` labels are not in the public documentation, so that question goes to the service team.
5. **`browser_inconsistency` has no published level or reason.** Splitting it is a feature request. Meanwhile, the Version_8.0 confidence level is the documented way to combine it with other signals.

## Resolution

Recommended, in order. Every new rule goes **after** the targeted Bot Control instance and starts in Count.

1. **Label rule scoped to the cart endpoints (no User-Agent):**

```json
{
  "Name": "CartBrowserInconsistency",
  "Priority": 695,
  "Statement": { "AndStatement": { "Statements": [
    { "LabelMatchStatement": { "Scope": "LABEL",
        "Key": "awswaf:managed:aws:bot-control:targeted:signal:browser_inconsistency" } },
    { "RegexMatchStatement": {
        "RegexString": "^/cart/(amount|ajax|add-accessories|add-item)",
        "FieldToMatch": { "UriPath": {} },
        "TextTransformations": [ { "Priority": 0, "Type": "NONE" } ] } }
  ] } },
  "Action": { "Count": {} },
  "VisibilityConfig": { "SampledRequestsEnabled": true,
    "CloudWatchMetricsEnabled": true, "MetricName": "CartBrowserInconsistency" }
}
```

2. **Rate-based rule per fingerprint, scoped to the same paths.** Use `CustomKeys` → `LabelNamespace` `awswaf:managed:token:fingerprint:` with a scope-down to the cart regex. Calibrate the limit from logs (the explainer has a simulator). It blocks only the excess over the limit, so it complements rule 1. It does not replace it.
3. **Move the targeted instance to Version_8.0**, count `bot_signal:*` and `token_provenance:ip_category_mismatch:*` for 24 h, and compare the pool and known-good traffic before you pick an action per level.
4. **Review the rule order.** Allow rules before the targeted instance remove requests from every label-based rule.
5. After 24 h in Count with no known-good matches, switch rule 1 to Block (or CAPTCHA) and rule 2 to Block.

## Troubleshooting Path

1. Ask for three samples from the same window: pool, known-good (sessions that completed an order), and every request to the abused endpoints. Without known-good traffic you cannot measure collateral.
2. Count labels per sample, using as the base only the requests that reached the targeted instance (`ruleGroupList` contains the TARGETED instance, no earlier terminating rule).
3. Cross-tab every candidate label against the abused paths. Look for a label that is near 100 % in the pool and near 0 % in the rest **on those paths**.
4. For fingerprints, compute both distinct IPs and requests per 5 minutes. Mobile fingerprints are widely shared, so IP count is misleading.
5. Check the web ACL for overrides on `TGT_Signal*` rules (`aws wafv2 get-web-acl … --query 'WebACL.Rules[].Statement.ManagedRuleGroupStatement.RuleActionOverrides'`).
6. Check the Bot Control changelog before you answer any "is there a feature for…" question. Versions 6.1 → 7.0 → 8.0 shipped in one month.

## Common Mistakes

- Blocking `browser_inconsistency` site-wide. Privacy browsers trigger it too.
- Using IP count per fingerprint as the signal.
- Placing label rules before the rule group that adds the label. The rule never matches.
- Relying on the User-Agent. The pool changes it within a day.
- Promising that ML coordinated activity will catch a pool that already shaped the baseline.

## Lab Reproduction Notes

No lab yet. A lab can reproduce the labels (automated browser with tokens) but not the residential IP spread. Minimum resources: one ALB with a fixed-response or small backend, one REGIONAL web ACL, one CloudWatch log group with the `aws-waf-logs-` prefix. The main cost drivers are Bot Control targeted (per-request fee) and the ALB hours.

### Replication Method — CLI-first

⚠️ Run only in a lab account. Placeholders are in `<...>`.

| # | Phase | Command | Expected |
|---|---|---|---|
| 1 | Build | `aws wafv2 create-web-acl --name lab-bot-pool --scope REGIONAL --region <region> --default-action Allow={} --visibility-config SampledRequestsEnabled=true,CloudWatchMetricsEnabled=true,MetricName=lab-bot-pool --rules file://rules-count.json --query 'Summary.ARN' --output text` | Web ACL ARN. `rules-count.json` = `AWSManagedRulesBotControlRuleSet`, `InspectionLevel=TARGETED`, `EnableMachineLearning=true`, `Version_8.0`, override Count |
| 2 | Build | `aws wafv2 associate-web-acl --web-acl-arn <webacl-arn> --resource-arn <alb-arn>`; `aws wafv2 put-logging-configuration --logging-configuration ResourceArn=<webacl-arn>,LogDestinationConfigs=<log-group-arn>` | `LoggingConfiguration` returned |
| 3 | Break | `node pool-sim.js --target https://<alb-dns>/ --sessions 20 --paths /cart/ajax,/cart/add-accessories` (Puppeteer/Playwright: load the page, get the token through the JavaScript SDK, call the cart endpoints from several sessions) | Requests allowed with valid tokens |
| 4 | Verify | `aws logs start-query --log-group-name <log-group> --start-time $(date -v-1H +%s) --end-time $(date +%s) --query-string 'fields @message \| filter httpRequest.uri like /cart/ \| parse @message /bot-control:targeted:signal:(?<sig>[a-z_]+)"/ \| stats count(*) by sig'`; `aws logs get-query-results --query-id <id> --output table` | **Symptom:** signal labels present, no terminating rule. 📸 `lab/evidence/01-symptom.png` |
| 5 | Fix | `aws wafv2 get-web-acl … --query LockToken`; `aws wafv2 update-web-acl … --lock-token <token> --rules file://rules-fix.json` (Bot Control + `CartBrowserInconsistency` + fingerprint rate-based with cart scope-down, both after Bot Control) | `NextLockToken` returned |
| 6 | Verify | Repeat 3; query `stats count(*) as reqs, count_distinct(ip) as ips by fp, bin(5m)` over `parse @message /token:fingerprint:(?<fp>[^"]+)"/`; `aws wafv2 get-sampled-requests --rule-metric-name CartBrowserInconsistency …` | New rules match the simulated pool. 📸 `lab/evidence/02-fix.png` |
| 7 | Teardown | `delete-logging-configuration` → `disassociate-web-acl` → `delete-web-acl --lock-token …` → `logs delete-log-group` → delete the ALB and backend | no errors |

The full commands, with copy buttons, are in the [interactive explainer](explainers/explainer.html#cli).
Capture screenshots with `screencapture -iW lab/evidence/<step>.png`.

## Learning Exercises

1. Move the label rule before the targeted instance. Explain why it never matches.
2. Apply the fingerprint rate-based rule site-wide instead of on the cart paths. Use the simulator data to estimate the known-good collateral.
3. Upgrade to Version_8.0 and check which `bot_signal` level a request with only `browser_inconsistency` receives. Is CAPTCHA at that level enough against a pool that pays for CAPTCHA solving?
4. Add a rule that runs only on `token_provenance:ip_category_mismatch:high`. Which part of a pool does it catch, and which part does it miss?
5. Add an Allow rule for the payment path before Bot Control. Measure how many known-good requests lose their `TGT_` labels.

## References

- [AWS WAF Bot Control rule group](https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-bot.html)
- [Bot confidence levels](https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-bot-confidence.html)
- [AWS Managed Rules changelog](https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-changelog.html)
- [Rate-based rule aggregation options](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-rate-based-aggregation-options.html)
- [Label match rule statement](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-label-match.html)
- [Token use in AWS WAF intelligent threat mitigation](https://docs.aws.amazon.com/waf/latest/developerguide/waf-tokens.html)
