# Firewall Manager — Centralized Security Policy Management

## Enterprise Experience

Implemented Firewall Manager for enterprise customers requiring centralized WAF, Shield, and Network Firewall policy enforcement across multi-account AWS Organizations.

Key highlights:
- Guided **import of existing Network Firewall resources** into FWM for centralized management
- Resolved **Terraform state drift** when FWM modifies CloudFront resources outside Terraform control (known issue #31834)
- Configured **cross-account WAF logging** to centralized S3 bucket
- Identified **AWS Config dependency** — FWM relies on Config for compliance detection
- Managed **FMS Admin disassociation** from suspended accounts

18+ cases

## Documentation

| Topic | Description |
|---|---|
| [FWM Overview](docs/FWM.md) | Policies, cross-account, import, Organizations integration |
| [Cases Worked](docs/Cases-Worked.md) | Policy management, Terraform, cross-account patterns |

## Scenarios

- **[NET-038](scenarios/NET-038_fms_block_all_playbook_apigw_stage_staged_rollout/)** — "Block all traffic" incident playbook for API Gateway stages: a pre-staged kill switch (block rule group first in preProcess with override COUNT, flip to NONE during the event; why the block would not land today: group not in the policy, replace and remediation off, Config scope, `NOT(EXACTLY)` exception) · Insurance · *Case analysis*
