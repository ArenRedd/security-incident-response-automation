# Security Incident Response Automation

![AWS Security Hub](https://img.shields.io/badge/AWS-Security%20Hub-FF9900?style=flat-square&logo=amazonaws&logoColor=white)
![EventBridge](https://img.shields.io/badge/AWS-EventBridge-3F8624?style=flat-square)
![Python](https://img.shields.io/badge/Lambda-Python%203.12-3776AB?style=flat-square&logo=python&logoColor=white)
![Terraform](https://img.shields.io/badge/IaC-Terraform-7B42BC?style=flat-square&logo=terraform&logoColor=white)
[![Interactive Architecture](https://img.shields.io/badge/Interactive-Architecture-8b5cf6?style=flat-square)](https://arenredd.github.io/security-incident-response-automation/architecture.html)

Automated security incident response on AWS — aggregate findings with Security Hub, trigger workflows with EventBridge, and respond with Lambda-powered classification, remediation, and notification.

## Problem

Security teams in enterprises face overwhelming volumes of security alerts and findings from multiple sources, making it challenging to respond effectively to genuine threats. Manual incident response processes are slow, error-prone, and often inconsistent, leading to delayed threat containment and increased security risks. Organizations need automated workflows to classify, prioritize, and respond to security incidents in real-time while maintaining proper audit trails and escalation procedures.

## Solution

An automated security incident response system using AWS Security Hub to aggregate and normalize security findings, EventBridge to trigger automated workflows, and Lambda functions to implement intelligent response actions. The solution includes automated threat classification, incident prioritization, remediation workflows, and notification systems that enable rapid response to security events while reducing manual intervention and ensuring a consistent security posture.

## Demo & Screenshots

### Interactive Console & Architecture Explorer Walkthrough (GIF)

<p align="center">
  <img src="docs/demo.gif" alt="Security Incident Response Console and Architecture Walkthrough" width="840" />
</p>

### End-to-End Automated Containment CLI Workflow (GIF)

![Security Incident Response Workflow Demo](assets/demo.gif)

<p align="center">
  <img src="https://media.giphy.com/media/YO7P8VC7nlQlO/giphy.gif" alt="SOC Red Alert Auto-Containment Vibe" width="320" />
</p>

### Security Incident Response Console

![Security Incident Response Console](assets/console-dashboard.png)

### AWS CLI & Lambda Containment Output

![Terminal Workflow Output](assets/terminal-workflow.png)

## Architecture

> **Interactive Architecture:** Click the diagram below to open the [live interactive architecture explorer](https://arenredd.github.io/security-incident-response-automation/architecture.html) (`architecture.html`), or read [`architecture.md`](architecture.md) for the complete 7-component breakdown.

<p align="center">
  <a href="https://arenredd.github.io/security-incident-response-automation/architecture.html">
    <img src="docs/architecture.svg" alt="Security Incident Response Automation Architecture Diagram" width="100%" />
  </a>
</p>

## Key Features

- **Centralized findings** — Security Hub aggregates GuardDuty, Config, Inspector, and Macie findings in the AWS Security Finding Format (ASFF)
- **Intelligent classification** — Lambda logic categorizes findings by severity and content (critical admin issues, malware, MFA/encryption compliance) with escalation decisions
- **Automated remediation** — revokes `0.0.0.0/0` security group rules, applies restrictive S3 bucket policies, and flags IAM issues for manual review
- **Rich notifications** — formatted SNS alerts with severity, affected resources, recommended actions, and deep links to Security Hub
- **Severity-based routing** — EventBridge rules trigger classify + remediate + notify for HIGH/CRITICAL findings, and notification-only for MEDIUM
- **Manual escalation** — Security Hub custom action ("Escalate to Security Team") wired to the notification workflow
- **Incident insights** — Security Hub insights tracking critical incidents and unresolved findings

## AWS Services

| Service | Purpose |
|---|---|
| Security Hub | Findings aggregation, insights, and custom actions |
| EventBridge | Severity-filtered event rules triggering response workflows |
| Lambda | Classification, remediation, and notification functions |
| SNS | Incident notification fan-out (email, Slack, PagerDuty) |
| IAM | Least-privilege incident response role |
| EC2 / S3 | Automated remediation targets (security groups, bucket policies) |
| CloudWatch | Lambda execution logs and audit trails |

## Prerequisites

1. AWS account with Security Hub, EventBridge, Lambda, and SNS permissions
2. AWS CLI v2 installed and configured (or AWS CloudShell)
3. Understanding of security incident response procedures
4. Knowledge of AWS security services (GuardDuty, Config, Inspector)
5. Familiarity with Lambda functions and EventBridge patterns
6. Estimated cost: **$20–50/month** for Security Hub and Lambda execution

> **Note:** This project assumes you have basic security services enabled. Additional costs may apply for GuardDuty, Config, and Inspector if not already active.

## Implementation Overview

1. **Enable Security Hub** — activate with default standards (AWS Foundational Security Standard, CIS AWS Foundations Benchmark)
2. **IAM roles** — incident response role with scoped Security Hub, SNS, EC2, IAM, and S3 permissions
3. **SNS topic** — central notification hub with topic policy granting Lambda publish access
4. **Classification Lambda** — severity/content-based triage that updates findings with categories and recommended actions
5. **Remediation Lambda** — security group restriction, S3 policy hardening, and IAM review flagging with finding status updates
6. **Notification Lambda** — formatted incident alerts with escalation levels, affected resources, and Security Hub deep links
7. **EventBridge rules** — HIGH/CRITICAL rule (classify + remediate + notify) and MEDIUM rule (classify + notify)
8. **Custom actions and insights** — manual escalation action plus insights for critical and unresolved findings
9. **End-to-end testing** — synthetic ASFF findings imported via `batch-import-findings` to validate the full workflow

## Validation & Testing

- Verify Security Hub status and enabled standards
- Invoke each Lambda individually with test payloads
- Confirm EventBridge rules are active with correct targets
- Import synthetic HIGH and CRITICAL test findings and observe classification, remediation, and notification within `< 3 seconds`
- Check Security Hub insight results for critical and unresolved findings

### Quick Start (Local Workflow)

Run the full Security Hub -> EventBridge -> Lambda -> SNS containment pipeline locally:

```bash
# 1. Run the incident response workflow (isolates High/Critical findings < 3s)
python3 scripts/simulate_incident.py

# 2. Run the local deployment helper
bash scripts/deploy.sh --local

# 3. Run unit tests across all Lambda handlers
python3 -m unittest discover -s tests -v

# 4. Open the Security Incident Response Console
python3 -m http.server 8080 --directory console
```

## Repository Structure

```text
├── assets/                          # CLI demo GIF and console/terminal screenshots
├── console/                         # Local Security Incident Response Console UI + state JSON
├── docs/
│   ├── architecture.svg             # Animated 7-component architecture diagram banner
│   ├── demo.gif                     # Console & architecture explorer walkthrough GIF
│   ├── ARCHITECTURE.md
│   └── RUNBOOK.md
├── architecture.html                # Interactive architecture flow explorer (AWS & Local modes)
├── architecture.md                  # Companion component & severity routing docs
├── events/                          # Sample ASFF findings (GuardDuty, Config, S3, IAM)
├── infra/terraform/                 # Terraform IaC for Security Hub, EventBridge, Lambda, SNS, IAM
├── lambdas/
│   ├── classification/handler.py    # Finding classification & severity triage Lambda
│   ├── remediation/handler.py       # Sub-3s automated containment Lambda (EC2, SG, S3, IAM)
│   ├── notification/handler.py      # Formatted SNS alert dispatcher Lambda
│   └── common/local_aws.py          # In-memory AWS control plane adapter for local runs/tests
├── scripts/
│   ├── simulate_incident.py         # End-to-end workflow runner & console state generator
│   ├── deploy.sh                    # Terraform / local deployment script
│   └── cleanup.sh                   # Resource cleanup script
└── tests/
    └── test_incident_response.py    # Unit tests for classification, remediation, and notification
```

## Documentation

- [Architecture Overview](docs/ARCHITECTURE.md)
- [Incident Response Runbook](docs/RUNBOOK.md)

## Cleanup

Remove EventBridge targets and rules, delete the three Lambda functions, delete Security Hub custom actions and insights, delete the SNS topic, remove the IAM role and policy, and clean up local artifacts. Optionally disable Security Hub if no longer needed. Full cleanup commands are documented in the implementation steps.

## License

This project is licensed under the [MIT License](LICENSE).
