# NET-035 — Brotli Decoder CVE Behind CloudFront: Why AWS WAF Can Only Block the Header, and Why the Rule Must Go Before Terminating Allows

**Tier:** Lab
**Status:** Lab deployed and run on 2026-12-02 (`lab/deploy_lab.py`): all tests pass. The customer's NLB hop is confirmed by the VPC origins documentation (a VPC origin NLB cannot have a TLS listener, so TLS terminates behind a TCP 443 NLB).
**Services:** AWS WAF (custom byte match rules, AWS managed rule groups, rule priority) · CloudFront (VPC Origins, origin request policies) · Elastic Load Balancing (NLB) · Shield Advanced

[Interactive explainer](explainers/explainer.html) · [Architecture diagram](architecture.drawio) (open in draw.io): Brotli request through CloudFront, the web ACL rule order and the VPC Origin to an internal NLB

## Business Context — Transportation / Enterprise asset management platform

An IT services provider runs an enterprise asset management (EAM) application for a transportation
customer. The application runs on a Kubernetes platform inside a VPC and includes a Node.js 24
component. Two CloudFront distributions publish it to the internet.

## Problem Statement

The application vendor published a security bulletin for CVE-2026-111497 (CVSS 9.8): a crafted
Brotli-compressed stream triggers an out-of-bounds write in the Brotli C decoder
(`c/dec/decode.c`, versions 1.0.3 – 1.2.0, fixed in 1.0.10 / 1.1.1 / 1.2.1). Exploitation can
disclose process memory, crash the process or run code in any process that decodes
attacker-influenced Brotli data.

The customer asked two questions:

1. Which AWS WAF rules or configuration protect the exposed application?
2. Do AWS Managed Rule Groups detect or block exploitation attempts?

## Architecture

```
internet ──► CloudFront ×2 (CLOUDFRONT-scope web ACL) ──► VPC Origin (https-only, TLSv1.2)
         ──► internal NLB :443 ──► Kubernetes ingress ──► Node.js 24 pod (Brotli decoder)
```

- One web ACL, scope `CLOUDFRONT`, shared by both distributions. No REGIONAL web ACLs.
- Cache policy `CachingDisabled`, origin request policy `AllViewer`, `compress=false`: every viewer
  header, including `Content-Encoding`, and the unchanged body reach the origin.
- The origin is a CloudFront VPC Origin pointing to an internal NLB. CloudFront is the only internet
  entry point, so the web ACL cannot be bypassed by going direct to origin.
- Web ACL rule order (default action Allow):

| Priority | Rule | Action |
|---|---|---|
| 1–6 | Allow rules by `uriPath` prefix, `host` header or IP set (API, config, pentest IPs, attachments, integrations, legacy web services) | **Allow** (terminating) |
| 7–11 | `AWSManagedRulesCommonRuleSet`, `KnownBadInputsRuleSet`, `SQLiRuleSet`, `LinuxRuleSet`, `AmazonIpReputationList` | Managed, Block |
| — | Shield Advanced automatic application layer mitigation rule group | Managed |

## Root Cause (design recommendation)

Two facts decide what AWS WAF can do here:

- **The body is opaque.** AWS WAF inspects the body as received. It does not apply
  `Content-Encoding`, and no text transformation decompresses Brotli. A crafted stream has no stable
  byte pattern, so no body signature (custom or managed) can detect it. `jsonBody` only fails to
  parse and falls back to `invalidFallbackBehavior`, which matches any broken JSON as well.
- **The only clear-text marker is the header.** `Content-Encoding: br` tells the server to run the
  decoder. Browsers never compress request bodies, so this header on a request comes from a
  programmatic client: an integration or an attacker.
- **Terminating Allows hide traffic from later rules.** Requests that match Allow rules 1–6 are never
  evaluated by the managed rule groups, and would not be evaluated by a new rule added at the end.

Answer to question 2: no AWS managed rule group targets this CVE. Managed rules match text patterns
(XSS, SQLi, LFI, Log4J, Java deserialization); a Brotli stream has none. Check the AWS Managed Rules
changelog for new releases.

## Resolution

1. Add a custom rule at **priority 0**, before the terminating Allows:
   ```json
   {
     "Name": "block-brotli-request-body",
     "Priority": 0,
     "Action": { "Count": {} },
     "Statement": { "ByteMatchStatement": {
       "FieldToMatch": { "SingleHeader": { "Name": "content-encoding" } },
       "PositionalConstraint": "CONTAINS", "SearchString": "br",
       "TextTransformations": [ { "Priority": 0, "Type": "LOWERCASE" } ] } },
     "VisibilityConfig": { "SampledRequestsEnabled": true, "CloudWatchMetricsEnabled": true,
       "MetricName": "block-brotli-request-body" }
   }
   ```
2. Run it in Count and check WAF logs for legitimate integrations that send compressed bodies.
3. Switch the action to Block.
4. Do **not** block `Accept-Encoding: br`. It asks for a compressed response; the server compresses,
   it does not decompress.
5. Stricter variant: if the application accepts no compressed request bodies at all, block any
   `Content-Encoding` value on requests.
6. The rule is a temporary mitigation. The fix is the vendor patch that ships a fixed Brotli decoder.

## Troubleshooting Path

1. Read the rule order and find terminating Allows before managed rules:
   `aws wafv2 get-web-acl --scope CLOUDFRONT --region us-east-1 --name <web-acl> --id <id> --query 'WebACL.Rules[].{p:Priority,n:Name,allow:Action.Allow!=null}' --output table`
2. List the distributions on the web ACL and their origins:
   `aws cloudfront list-distributions-by-web-acl-id --web-acl-id <web-acl-arn>`
3. Confirm the origin is private (VPC Origin) and the protocol:
   `aws cloudfront get-vpc-origin --id <vpc-origin-id> --query 'VpcOrigin.VpcOriginEndpointConfig'`
4. Check the origin request policy forwards `Content-Encoding` (`AllViewer` forwards all viewer headers).
5. With the rule in Count, query WAF logs (CloudWatch Logs Insights):
   ```
   fields @timestamp, httpRequest.uri, httpRequest.clientIp
   | filter @message like /block-brotli-request-body/
   | stats count(*) by httpRequest.uri, httpRequest.clientIp
   ```

## Common Mistakes

- Adding the new rule at the end of the web ACL, behind the terminating Allow rules.
- Blocking `Accept-Encoding: br` instead of `Content-Encoding: br`.
- Forgetting `LOWERCASE` (`BR`, `Br`) or using `EXACTLY` (misses `gzip, br`).
- Going straight to Block without a Count phase.
- Treating the rule as the fix. Any Brotli data that doesn't pass through the web ACL still reaches
  the vulnerable decoder.

## Lab Reproduction Notes

The lab script (`lab/deploy_lab.py deploy | status | rule | test | teardown`) reproduces the customer's CloudFront → VPC Origin → internal NLB path. The CLI-first method below uses a REGIONAL web ACL on an ALB with a Lambda target instead of CloudFront:
the rule evaluation order is the same. The body is ordinary JSON compressed with Brotli — no exploit.
On ALB, AWS WAF inspects at most 8 KB of body; on CloudFront the default is 16 KB. This doesn't change
the result, because the rule reads a header.

### Results observed (2026-12-02)

Lab: CloudFront (CachingDisabled + AllViewer, `compress=false`) → CLOUDFRONT web ACL → VPC Origin https-only
→ internal NLB TCP 443 → EC2 Node.js v24.23.0 terminating TLS. Payload: 1,812 bytes of JSON as 150 bytes of Brotli.
Web ACL priorities are shifted to leave room for a lab-only IP gate at P0 (Allow rules at P10–15, managed
groups at P20–24); the evaluation logic is the customer's.

| Test | Request | Header rule | Result |
|---|---|---|---|
| T0 | Uncompressed JSON to `/app/api/` | none | 200, `decoded=false` |
| T1 | Brotli to `/app/api/` (Allow path) | none | 200, **`decoded=true`**, `raw_bytes=150`: body unchanged through CloudFront and the NLB |
| T1b | Brotli to `/app/ui/` (5 managed groups evaluate it) | none | 200, `decoded=true`: no managed rule matches |
| T2 | Brotli to `/app/api/` | P30, Block | 200, `decoded=true`: the Allow rule ends evaluation first |
| T2b | Brotli to `/app/ui/` | P30, Block | 403 from the header rule |
| T3 | Brotli to `/app/api/` | P1, Count | 200, `decoded=true` |
| T4 | Brotli to `/app/api/` ×5 | P1, Block | 403; origin decoder counter unchanged (7 → 7) |
| T5 | `Content-Encoding: BR` / `gzip, br` | P1, Block | 403 / 403 |
| T6 | GET `Accept-Encoding: br`; uncompressed JSON POST | P1, Block | 200 / 200 |
| T7 | Runtime | — | Node.js v24.23.0 bundles Brotli **1.2.1** (a fixed release) |
| G | Anonymous client from another IP | — | 403 from the lab IP gate |

Notes:
- A change to a CLOUDFRONT web ACL took about a minute to reach every edge. During that window some
  requests still saw the previous rule state (T4 first run: 2 Brotli bodies reached the decoder after the
  update call returned). Measure only after the new state is observed.
- Sampled requests for the Count rule appeared with a delay of several minutes.
- T7: current Node.js 24 releases already ship the fixed decoder. The vendor patch that updates the
  bundled runtime is the real fix; the WAF rule covers the gap until it is applied.
- Account-level VPC Block Public Access (`block-ingress`) makes VPC origin creation fail ("endpoints in a
  subnet with Block Public Access enabled"). The lab adds `allow-bidirectional` exclusions for the two private
  subnets only (no route to the IGW), and removes them on teardown.

### Replication Method — CLI-first

All commands use `--profile lab` in a lab account only.

1. **Variables** — default VPC, two subnets, account ID.
   ```bash
   export AWS_REGION=us-east-1 PROFILE=lab
   export VPC=$(aws ec2 describe-vpcs --filters Name=is-default,Values=true --query 'Vpcs[0].VpcId' --output text --profile $PROFILE)
   export SUBNETS=$(aws ec2 describe-subnets --filters Name=vpc-id,Values=$VPC --query 'Subnets[0:2].SubnetId' --output text --profile $PROFILE)
   ```
   Expected: two subnet IDs.
2. **Build — echo Lambda** that returns `content-encoding` and body length (`aws iam create-role`,
   `aws lambda create-function --runtime python3.12`). Expected: function ARN.
3. **Build — ALB** with the Lambda as target, HTTP :80 listener, security group open to your IP only
   (`aws elbv2 create-load-balancer`, `create-target-group --target-type lambda`, `register-targets`,
   `create-listener`). Expected: `curl http://$DNS/` returns `"content_encoding": null`.
4. **Build — web ACL** with the customer's order: Allow rule `uriPath STARTS_WITH /api/` at priority 1,
   `AWSManagedRulesCommonRuleSet` at priority 7, default Allow (`aws wafv2 create-web-acl --scope REGIONAL`,
   `associate-web-acl`).
5. **Break** — send a Brotli body to the Allow path:
   ```bash
   printf '{"asset":"pump-01"}' | brotli -c > body.br
   curl -s -X POST "http://$DNS/api/asset" -H 'Content-Encoding: br' --data-binary @body.br
   ```
   Expected: `"content_encoding": "br"`, `body_len` > 0. 📸 checkpoint `lab/evidence/01-allow-terminates.png`
   (AWS WAF console → Sampled requests).
6. **Verify** — `aws wafv2 get-sampled-requests --rule-metric-name allow-api-prefix ...` shows `/api/asset` with `ALLOW`.
7. **Fix** — `aws wafv2 update-web-acl` with the header rule at priority 0 in Count, then in Block
   (full rule list + `--lock-token`).
8. **Verify** — Count: sampled request shows `COUNT`, response still 200. Block: Brotli request
   returns `403`, the same JSON uncompressed returns `200`. 📸 checkpoint `lab/evidence/02-header-rule-blocks.png`.
9. **Teardown** (reverse order, lab account only, confirm first): `disassociate-web-acl`,
   `delete-web-acl`, `delete-load-balancer` + `wait load-balancers-deleted`, `delete-target-group`,
   `delete-security-group`, `delete-function`, `detach-role-policy`, `delete-role`.

The explainer has every step as a copyable command with expected output.

## Learning Exercises

1. Put the header rule at priority 12 and show that requests to the Allow path never reach it.
2. Send `Content-Encoding: BR` and `gzip, br`; confirm `LOWERCASE` + `CONTAINS` match both.
3. Add a `jsonBody` rule with `invalidFallbackBehavior: MATCH` and compare what it catches against
   the header rule (Brotli bodies and any malformed JSON).
4. Compare body inspection limits: ALB (8 KB) vs CloudFront (16 KB default, up to 64 KB).

## References

- [AWS WAF rule statement: byte match](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-string-match.html)
- [Request components in AWS WAF (headers, body, JSON body)](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-fields-list.html)
- [Text transformations](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-transformation.html)
- [Rule priority and terminating actions](https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-processing-order.html)
- [AWS Managed Rules changelog](https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-changelog.html)
- [CloudFront VPC origins](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-vpc-origins.html)
- [Brotli compressed data format — RFC 7932](https://www.rfc-editor.org/rfc/rfc7932)
