# NET-038 — Firewall Manager "Block All Traffic" Incident Playbook: A Pre-Staged Kill Switch for API Gateway Stages

**Tier:** Lab
**Status:** Written on 2026-12-07 from a sanitized field case; lab replicated on 2026-12-08 (T0–T5 PASS) and extended on 2026-12-09 (T6–T8, see Lab results). The current customer policy state was confirmed with read-only API calls.
**Services:** AWS Firewall Manager (WAFV2 policy, `AWS::ApiGateway::Stage`, remediation, replace existing web ACLs) · AWS WAF (regional rule groups, rule group override Count / None) · Amazon API Gateway (REST API stages) · AWS Config · AWS Organizations · CloudWatch Metrics

![Architecture: FMS policy, the FMS-managed web ACL on a REST API stage and why the block would not land today](architecture.png)

`diagram.py` regenerates this view. Explainer: [`explainers/explainer.html`](explainers/explainer.html)

Related:
- [NET-034](../../../scenarios/NET-034_recon_tool_preventive_baseline_blue_green_fms/): a preventive WAF baseline pushed to blue/green web ACLs through Firewall Manager. NET-034 is the steady-state baseline; NET-038 is the emergency switch on top of it.
- [NET-024](../../../scenarios/NET-024_custom_block_response_managed_rule_groups/): Firewall Manager `RETROFIT_EXISTING` evaluation order (preProcess → account rules → postProcess), lab-verified. Retrofit is the alternative to "replace existing web ACLs" discussed below.

## Business Context — Insurance — property and casualty insurer with customer-facing APIs

- A property and casualty insurer runs customer-facing APIs (quotes, claims, policy self-service) on Amazon API Gateway.
- The security team writes incident playbooks. One playbook is an **emergency kill switch**: during a security event, block all HTTP traffic to every protected API at once, from one central place.
- Firewall Manager (FMS) already manages AWS WAF across the AWS Organization from a dedicated administrator account.
- Requirement: test the kill switch with automatic remediation in a **sandbox member account** before the team uses it in production.

## Problem Statement

- The team created an FMS WAF policy and a "block all traffic" rule group. They want to know if the policy blocks every request on the in-scope API stages when they turn it on.
- They also want a safe way to test it: confirm the block in the sandbox, then roll it back, without changes to API associations in the middle of an incident.
- Nothing was blocked yet, because remediation was never turned on. The question is about design: **would the block land today, and what is the safest way to stage it?**

## Architecture

- **AWS Organization.** FMS administrator account `<ACCOUNT_ADMIN>`. Sandbox member account `<ACCOUNT_SANDBOX>`. Region `us-east-2`.
- **Admin account, regional WAF rule groups:**
  - `Test-Rule`
  - `Block-All-Traffic` — capacity 100 WCU, one rule `Block-All-Traffic`, priority 0, statement `NOT(ByteMatch UriPath EXACTLY <value>, text transformation NONE)`, action Block, CloudWatch metrics on.
  - The admin account has **no regional web ACLs** in `us-east-2`. That is normal: FMS creates its web ACLs in the member accounts.
- **FMS policy** — type `WAFV2`, resource type `AWS::ApiGateway::Stage` (REST API stages only; HTTP APIs are not supported by AWS WAF), scope = the sandbox account, Region `us-east-2`.
- **Traffic path:** client on the Internet → HTTPS → API Gateway REST regional endpoint (TLS ends here) → web ACL evaluation → integration backend (Lambda or HTTP).

### Current policy state (read-only API)

| Field | Value | Effect |
|---|---|---|
| `preProcessRuleGroups` | `[Test-Rule, overrideAction NONE]` | `Block-All-Traffic` is not referenced |
| `postProcessRuleGroups` | `[]` | — |
| `defaultAction` | `ALLOW` | Requests that match no rule pass |
| `remediationEnabled` | `false` | FMS only reports noncompliance |
| `overrideCustomerWebACLAssociation` | `false` | An account-owned web ACL on the stage is not replaced |
| `optimizeUnassociatedWebACL` | `true` | FMS creates a web ACL only when an in-scope resource needs it |
| `deleteUnusedFMManagedResources` | `true` | FMS cleans up its web ACLs when a resource leaves scope |
| Policy status | `ACTIVE` | — |
| Compliance, sandbox account | `COMPLIANT`, 0 violators | See finding 4 |

Unconfirmed: the test stage may already have an account-owned web ACL.

### Web ACL evaluation order (FMS-managed web ACL)

```
FMManagedWebACLV2-<policy-name>-<suffix>     (one per in-scope account and Region)
  ├─ preProcess  1  Block-All-Traffic   override COUNT (armed)  → NONE during an event
  ├─ preProcess  2  Test-Rule           override NONE
  ├─ (rules the account adds between pre and post, if any)
  ├─ postProcess    (empty)
  └─ default action: Allow
```

- A terminating action (Block, Allow) stops evaluation. The first preProcess group therefore decides before anything else.
- A rule group override of **COUNT** turns every rule action in the group into Count. The rule still matches and still emits metrics and labels, but it does not block.
- An override of **NONE** means "use the actions defined in the rule group" — here, Block.

## Root Cause / Recommendation

This is a design case. Five reasons explain why the block would **not** reach the stage today:

1. **The block rule group is not in the policy.** Only `Test-Rule` is in `preProcessRuleGroups`. `Block-All-Traffic` exists in the admin account but nothing references it.
2. **"Replace existing web ACLs" is off** (`overrideCustomerWebACLAssociation = false`). A resource accepts **one** web ACL. If the stage already has an account-owned web ACL, FMS does not replace it, even with remediation on. The block never reaches that stage.
3. **Remediation is off** (`remediationEnabled = false`). FMS only reports noncompliance. It does not create or associate its web ACL.
4. **0 violators with remediation off** suggests that FMS does not see an in-scope stage. With remediation off, an unprotected in-scope stage normally shows as noncompliant. Check (unconfirmed):
   - the AWS Config recorder in the member account records `AWS::ApiGateway::Stage` in `us-east-2`;
   - the stage belongs to a **REST** API, not an HTTP API;
   - the stage is in the policy Region.
5. **The statement has an exception.** `NOT(UriPath EXACTLY <value>)` blocks everything **except** a request whose URI path is exactly `<value>`. That is a narrow bypass. Use a statement that always matches (for example a size constraint `UriPath` size `GE 0`), or document the exception (for example a health-check path) in the playbook.

### Recommended design — the "pre-staged kill switch"

Don't build the block during the incident. Build it in advance, keep it disarmed, and arm it with one field.

| # | Setting | Steady state | During the event |
|---|---|---|---|
| 1 | `Block-All-Traffic` position | First group in `preProcessRuleGroups` | unchanged |
| 2 | `overrideAction` of that group | `COUNT` | `NONE` |
| 3 | `remediationEnabled` | `true` | unchanged |
| 4 | `overrideCustomerWebACLAssociation` | `true` (after the inventory in step 6) | unchanged |
| 5 | Scope | By resource tag or OU, sandbox first, then production | unchanged |
| 6 | Inventory | Save every stage's current association (`aws wafv2 get-web-acl-for-resource`) before replace is turned on | used for restore |

Why this design:
- **One change to arm, one change to roll back.** The flip is a `put-policy` that changes only `overrideAction`. FMS updates the web ACLs it already manages. No association changes happen during the incident. Propagation takes minutes.
- **The switch is tested every day.** In COUNT, the rule matches every request. `CountedRequests` for the group rises with real traffic. If it stops rising, the switch is broken (scope, Config, association) and you know before the incident.
- **Replace has a cost.** When FMS replaces an account web ACL, the rules of that web ACL are **no longer evaluated**. Inventory first, and move the account rules you need into FMS rule groups (or use `RETROFIT_EXISTING`, see [NET-024](../../../scenarios/NET-024_custom_block_response_managed_rule_groups/), which keeps the account rules and inserts the FMS groups around them).
- **Use the remediation toggle only for onboarding.** Turning remediation on during an incident creates and associates web ACLs at that moment. That is the slowest and least predictable path.

What WAF can and cannot do:
- AWS WAF acts on **HTTP requests**. The TCP and TLS handshakes with API Gateway always complete. A "block all" web ACL does not stop SYN floods or TLS-level abuse. For that layer, rely on AWS Shield (Standard on every endpoint, Advanced if subscribed).
- When WAF blocks a request on a REST API stage, API Gateway returns `403` with body `{"message":"Forbidden"}` and header `x-amzn-ErrorType: ForbiddenException`. The backend receives nothing.

## Resolution

Recommended to the customer, in order (design, not yet applied):

1. Fix the statement in `Block-All-Traffic` so it always matches, or document the exception.
2. Confirm the AWS Config recorder in the sandbox account records `AWS::ApiGateway::Stage` in `us-east-2`, and that the test stage is a REST API stage.
3. Inventory the current web ACL association of every in-scope stage and save it.
4. Update the policy: `Block-All-Traffic` first in preProcess with override `COUNT`, remediation on, replace existing web ACLs on, scope by tag.
5. Confirm compliance, the `FMManagedWebACLV2-…` association, `200` responses and rising `CountedRequests`.
6. Test the flip in the sandbox: `COUNT` → `NONE` → `403`; then `NONE` → `COUNT` → `200`. Record the propagation time.
7. Extend the scope to production with the switch in COUNT. Write the flip and the rollback commands into the playbook.

Policy fragment (steady state):

```json
{
  "type": "WAFV2",
  "preProcessRuleGroups": [
    {"ruleGroupArn": "<block-all-rule-group-arn>", "overrideAction": {"type": "COUNT"},
     "ruleGroupType": "RuleGroup", "excludeRules": []},
    {"ruleGroupArn": "<test-rule-group-arn>", "overrideAction": {"type": "NONE"},
     "ruleGroupType": "RuleGroup", "excludeRules": []}
  ],
  "postProcessRuleGroups": [],
  "defaultAction": {"type": "ALLOW"},
  "overrideCustomerWebACLAssociation": true,
  "optimizeUnassociatedWebACL": true
}
```

Always-matching rule statement for `Block-All-Traffic`:

```json
{"SizeConstraintStatement": {"FieldToMatch": {"UriPath": {}}, "ComparisonOperator": "GE",
  "Size": 0, "TextTransformations": [{"Priority": 0, "Type": "NONE"}]}}
```

## Troubleshooting Path

1. **Admin account:** `aws fms get-admin-account` — confirm you are in the FMS administrator account.
2. **Policy content:** `aws fms get-policy --policy-id <policy-id>` and decode `ManagedServiceData`. Check which rule groups are referenced, their order and `overrideAction`, plus `RemediationEnabled` and `overrideCustomerWebACLAssociation`.
3. **Compliance:** `aws fms list-compliance-status --policy-id <policy-id>` then `aws fms get-compliance-detail --policy-id <policy-id> --member-account <ACCOUNT_SANDBOX>`. 0 violators with remediation off and an unprotected stage points to scope or Config.
4. **Member account, Config:** `aws configservice describe-configuration-recorders` — `allSupported = true`, or `AWS::ApiGateway::Stage` in `resourceTypes`, in `us-east-2`.
5. **Member account, stage type:** `aws apigateway get-stages --rest-api-id <api-id>`. If the API is not listed under `aws apigateway get-rest-apis`, it is an HTTP API and FMS can't protect it with WAF.
6. **Current association:** `aws wafv2 get-web-acl-for-resource --resource-arn <stage-arn>`. A name that starts with `FMManagedWebACLV2-` is FMS-owned; any other name is account-owned and blocks FMS unless replace is on.
7. **Verify the switch:** CloudWatch `AWS/WAFV2` metrics in the member account (`CountedRequests` while armed, `BlockedRequests` after the flip), `aws wafv2 get-sampled-requests`, and `curl` status codes.

## Common Mistakes

- Turning on remediation for the first time during the incident.
- Adding the block group as the last preProcess group or in postProcess. An Allow rule before it ends evaluation first.
- Testing with `curl` only on the exception path of a `NOT(EXACTLY …)` statement and concluding that the block does not work.
- Turning on "replace existing web ACLs" without saving the current associations. The account rules silently stop.
- Expecting WAF to stop connections. The TLS handshake completes; only the HTTP request gets `403`.

## Lab Reproduction Notes

![Lab topology](lab-topology.png)

`diagram.py` / `lab_diagram.py` regenerates this view.

Lab: `lab/deploy_lab.py` (`deploy | status | test T0..T8|all | teardown`, `--admin-profile` / `--member-profile`). It builds, in us-east-1, a REST API with MOCK methods `/` and `/health` behind **AWS_IAM authorization** (unsigned requests get `403 Missing Authentication Token`; a WAF block is `403 Forbidden`), stage `test` tagged `fms-scope=net038`, an account-owned web ACL associated to the stage, three regional rule groups in the administrator account and the FMS policy `net038-kill-switch` scoped to the member account and the tag. Every step prints the equivalent `aws` command. State is kept in `~/.net038-state.json`. Cost drivers: AWS Config recording, the FMS policy, WAF web ACL and rule groups, API Gateway requests.

### Lab results (2026-12-08/09, us-east-1)

| Test | Setting | Result |
|---|---|---|
| T0 | customer state: Test-Rule only, remediation off, replace off | **0 violators for 693 s** although the stage is in scope and recorded by Config. A zero count with remediation off does not prove the stage is out of scope. |
| T1 | remediation on, replace off | FMS keeps the account-owned web ACL on the stage; `RESOURCE_MISSING_WEB_ACL` appears intermittently; request → 200 |
| T2 | block-all first with override COUNT, remediation on, replace on | `FMManagedWebACLV2-…` associated after **152 s**; request → 200; logs show the rule group match with action BLOCK overridden to Count, terminating rule `Default_Action` |
| T3 | override COUNT → NONE | first `403 {"message":"Forbidden"}` **95 s** after `put-policy`; terminating rule `PREFMManaged-<rule-group>-<id>` |
| T4 | override NONE → COUNT | first 200 **107 s** after `put-policy` |
| T5 | swap to NOT(UriPath EXACTLY `/test/health`) → Block | FMS updated the web ACL **95 s** after `put-policy` (CloudTrail); `/test/` → 403, `/test/health` → 200. The probe stalled on the client side between 95 s and 578 s, so the 403 onset in this run was not measured. |
| T6 | retrofit: account-owned web ACL back on the stage, `webACLSource=RETROFIT_EXISTING`, replace off, Block-All COUNT | FMS inserted its two rule groups **inside** the account-owned web ACL in **127 s** (`RetrofittedByFirewallManager=true`); the stage kept its web ACL, 200. Flip COUNT → NONE: first `PutFirewallManagerRuleGroups` 47 s after `put-policy` (the 403 onset was not measured, client probe stalled again). Rollback NONE → COUNT: 200 after **175 s**. |
| T7 | change the rule action inside the rule group (admin account, `wafv2 update-rule-group`), override NONE, no FMS policy change | Block → Count: 200 after **11 s**. Count → Block: 403 after **15 s**. Baseline/rollback through FMS in retrofit mode took 121 s and 240 s. |
| T8 | second FMS WAF policy (baseline rule group) over the same stage, retrofit off | Inconclusive in 10 min: the second policy added no rule group and reported no violators; the first policy reported `WEB_ACL_CONFIGURATION_OR_SCOPE_OF_USE` on the stage and the web ACL before and after the second policy was deleted. Avoid overlapping WAF policies on one resource. |

FMS propagation from CloudTrail (member account): `PutPolicy` → `UpdateWebACL` took 75 s (T2), 85 s (T3), 95 s (T4), 95 s (T5); WAF applied the change about 10 s later. A rule-group swap and an override flip took the same time. In retrofit mode FMS writes the change with `PutFirewallManagerRuleGroups` into the account-owned web ACL, often in two passes; the second pass applied the change (105–165 s). The fastest switch measured is the rule action inside the shared rule group (11–15 s), with override NONE: it skips FMS but changes every policy and account that references that rule group. Findings: the WAF `UriPath` of a REST API stage includes the stage name (`/test/health`); FMS renames the rule inside its web ACL on every update (`PREFMManaged-<rule-group>-<new id>`), so log and metric queries must match the prefix; FMS names the rule group inside its web ACL `PREFMManaged-<rule-group>-<id>`, which is the value to search for in logs and metrics.

### Replication Method — CLI-first

⚠️ Run only in lab accounts, never production. Placeholders are in `<...>`. `--region us-east-2` on every command.

| # | Phase | Account | Command | Expected |
|---|---|---|---|---|
| 1 | Check | admin | `aws fms get-admin-account` | `AdminAccount = <ACCOUNT_ADMIN>`, `RoleStatus = READY` |
| 2 | Check | admin | `aws fms get-policy --policy-id <policy-id> --query 'Policy.SecurityServicePolicyData.ManagedServiceData' --output text \| jq .` | Only `Test-Rule` in `preProcessRuleGroups`; `overrideCustomerWebACLAssociation: false` |
| 3 | Check | member | `aws configservice describe-configuration-recorders --query 'ConfigurationRecorders[].recordingGroup'` | `allSupported: true` or `AWS::ApiGateway::Stage` listed |
| 4 | Check | member | `aws apigateway get-stages --rest-api-id <api-id> --query 'item[].stageName'` | `["<stage>"]` |
| 5 | Inventory | member | `aws wafv2 get-web-acl-for-resource --resource-arn arn:aws:apigateway:us-east-2::/restapis/<api-id>/stages/<stage> --query 'WebACL.[Name,ARN]'` | Save the output. Empty = no web ACL |
| 6 | Baseline | any | `curl -s -o /dev/null -w '%{http_code}\n' https://<api-id>.execute-api.us-east-2.amazonaws.com/<stage>/` | `200` |
| 7 | Build | admin | `aws fms get-policy --policy-id <policy-id> --query 'Policy' > policy.json`; edit it (Block-All first with `COUNT`, `RemediationEnabled: true`, `overrideCustomerWebACLAssociation: true`, keep `PolicyUpdateToken`); `aws fms put-policy --policy file://policy.json` | New `PolicyUpdateToken` |
| 8 | Verify | admin | `aws fms list-compliance-status --policy-id <policy-id>`; `aws fms get-compliance-detail --policy-id <policy-id> --member-account <ACCOUNT_SANDBOX>` | `COMPLIANT`, no violators, after a few minutes |
| 9 | Verify | member | Repeat step 5 | Name starts with `FMManagedWebACLV2-` |
| 10 | Verify | any + member | Repeat step 6; `aws cloudwatch get-metric-statistics --namespace AWS/WAFV2 --metric-name CountedRequests --dimensions Name=WebACL,Value=<FMManagedWebACLV2-...> Name=Region,Value=us-east-2 Name=Rule,Value=ALL --start-time <t-15m> --end-time <now> --period 300 --statistics Sum` | `200`; `Sum` rises with each request. 📸 `lab/evidence/01-armed-count.png` (web ACL rules in the member console) |
| 11 | Break (event) | admin | Set the Block-All `overrideAction` to `NONE` in `policy.json` (fresh `PolicyUpdateToken`); `aws fms put-policy --policy file://policy.json` | New token |
| 12 | Verify | any | `curl -s -i https://<api-id>.execute-api.us-east-2.amazonaws.com/<stage>/ \| head -n 20` | `403`, `x-amzn-ErrorType: ForbiddenException`, body `{"message":"Forbidden"}`; `BlockedRequests` rises. Note the propagation time. 📸 `lab/evidence/02-blocked.png` |
| 13 | Rollback | admin | Set the override back to `COUNT`; `aws fms put-policy --policy file://policy.json` | Step 6 returns `200` again |
| 14 | Teardown | admin | `aws fms delete-policy --policy-id <policy-id> --delete-all-policy-resources` | FMS web ACL disassociated and deleted |
| 15 | Teardown | member | `aws wafv2 associate-web-acl --web-acl-arn <saved-web-acl-arn> --resource-arn <stage-arn>` (only if step 5 returned one) | Original association restored |
| 16 | Teardown | admin + member | `aws wafv2 delete-rule-group --name Block-All-Traffic --scope REGIONAL --id <id> --lock-token <token>` (same for `Test-Rule`); `aws apigateway delete-stage --rest-api-id <api-id> --stage-name <stage>` | No errors |

Metric dimensions for rules inside an FMS rule group can differ from `Rule=ALL`. List them first with `aws cloudwatch list-metrics --namespace AWS/WAFV2 --dimensions Name=WebACL,Value=<FMManagedWebACLV2-...>` in the member account. The full commands, with copy buttons, are in the [interactive explainer](explainers/explainer.html#cli). Capture screenshots with `screencapture -iW lab/evidence/<step>.png`.

## Learning Exercises

1. **Why WAF can't drop a SYN.** Run step 12 with `curl -v`. Show that the TCP and TLS handshakes complete before the `403`. Explain which service protects the connection layer.
2. **One web ACL per resource.** Associate an account-owned web ACL to the stage, keep `overrideCustomerWebACLAssociation = false`, enable remediation and read the compliance detail. Then turn replace on and show which account rules stop being evaluated.
3. **Retrofit vs replace.** Repeat exercise 2 with `RETROFIT_EXISTING` (see NET-024). Compare where the account rules sit and whether the block group still runs first.
4. **COUNT override vs remediation toggle as the switch.** Measure the time from `put-policy` to the first `403` for (a) the override flip and (b) remediation off → on with the group already at `NONE`. Explain the difference.
5. **Config dependency.** Remove `AWS::ApiGateway::Stage` from the recorder in the member account. Create a new stage and observe that FMS does not detect it. Restore the recorder.
6. **The exception path.** Keep `NOT(UriPath EXACTLY /health)` and send a request to `/health` and to `/health/`. Explain which one passes and why the text transformation matters.

## References

- [AWS WAF policies in Firewall Manager](https://docs.aws.amazon.com/waf/latest/developerguide/waf-policies.html)
- [Rule group management for AWS WAF policies](https://docs.aws.amazon.com/waf/latest/developerguide/waf-policies-rule-groups.html)
- [Enabling AWS Config for using Firewall Manager](https://docs.aws.amazon.com/waf/latest/developerguide/enable-config.html)
- [Using AWS WAF to protect REST APIs in API Gateway](https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-control-access-aws-waf.html)
- [Rule group override actions](https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-rule-group-override-options.html)
- [AWS WAF metrics and dimensions](https://docs.aws.amazon.com/waf/latest/developerguide/waf-metrics.html)
