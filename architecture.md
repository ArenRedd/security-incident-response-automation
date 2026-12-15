# Security Incident Response Automation — System Architecture

> Companion document to the interactive explorer in [`architecture.html`](architecture.html).

## 1. Component Map (7 Components)

| Component | Module / IaC | Role |
| --- | --- | --- |
| **Security Detectors** | GuardDuty, Config, Inspector, Macie (`events/*.json`) | Emit normalized AWS Security Finding Format (ASFF) threat and posture alerts |
| **AWS Security Hub** | `infra/terraform/main.tf` | Aggregates findings, enables AWS Foundational Security Standard, hosts custom escalation actions & insights |
| **EventBridge Rules** | `infra/terraform/eventbridge.tf` | Splits `NEW` findings by severity: `HIGH`/`CRITICAL` (classify + remediate + notify) vs `MEDIUM` (notify only) |
| **Classify Lambda** | `lambdas/classification/handler.py` | Maps ASFF findings to `P1_IMMEDIATE_CONTAINMENT`, `P2_AUTO_REMEDIATE`, or `P3_NOTIFY_ONLY` |
| **Remediate Lambda** | `lambdas/remediation/handler.py` | Isolates compromised EC2 into quarantine SG + forensic EBS snap, revokes `0.0.0.0/0` sensitive ports, locks down S3 public access (`<3s` SLA) |
| **AWS Target Controls** | EC2, EBS, VPC SG, S3 / `lambdas/common/local_aws.py` | Live target infrastructure (or `LocalBoto3Session` in-memory control plane for offline tests/simulation) |
| **Notify Lambda & SNS** | `lambdas/notification/handler.py` + SNS topic | Dispatches structured containment evidence to Slack, PagerDuty, and SOC Email |

## 2. Severity Routing & SLA

1. **Critical / High Auto-Containment (`< 3s`)**: Cryptomining, open port `22`, and public S3 exposures are isolated automatically with full forensic/posture JSON captured in `console/data/incident-state.json`.
2. **Medium Notify-Only Path**: Non-destructive identity checks (e.g. hardware MFA missing) skip automated mutation and route straight to SOC alerts.
