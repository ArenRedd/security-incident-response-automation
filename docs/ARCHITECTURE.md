# Architecture Overview

## Event-Driven Containment Pipeline

1. **Detection & Aggregation (GuardDuty, Config, Inspector, Macie -> Security Hub)**
   - Findings are normalized into AWS Security Finding Format (ASFF).
2. **Severity-Based Routing (Amazon EventBridge)**
   - `high-critical-incident-rule`: Routes `HIGH` and `CRITICAL` findings (`Workflow.Status = NEW`) to Classification, Remediation, and Notification Lambdas.
   - `medium-incident-rule`: Routes `MEDIUM` findings to Classification and Notification only.
3. **Automated Lambda Triad**
   - `lambdas/classification/handler.py`: Maps finding titles/types to threat categories (`CRYPTOMINING_OR_COMPUTE_ABUSE`, `NETWORK_EXPOSURE`, `DATA_EXPOSURE_S3`, `IAM_PRIVILEGE_RISK`) and assigns `P1`/`P2`/`P3` escalation levels.
   - `lambdas/remediation/handler.py`: Isolates compromised EC2 instances into `sg-quarantine-0000`, creates forensic EBS snapshots, revokes `0.0.0.0/0` SSH/DB ingress rules, enforces S3 `PublicAccessBlock`, and disables exposed IAM access keys—all within a `< 3s` SLA.
   - `lambdas/notification/handler.py`: Formats structured JSON alerts with Security Hub deep links and publishes to SNS for SOC email, Slack, and PagerDuty fan-out.

## Local Mock Architecture

For zero-cost validation and portfolio demos without provisioning live AWS resources, `lambdas/common/aws_mock.py` provides an in-memory `MockBoto3Session` compatible with the exact Lambda handlers. Running `scripts/simulate_incident.py` drives the real Python handlers and updates `console/data/incident-state.json` for the Security Incident Console.
