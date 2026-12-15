# Incident Response Runbook

## Automated Actions by Threat Category

| Severity | Category | Automated Containment | Target SLA |
|---|---|---|---|
| CRITICAL | `CRYPTOMINING_OR_COMPUTE_ABUSE` | Swap instance SG to `sg-quarantine-0000` + create EBS forensic snapshot | `< 3.0s` |
| HIGH | `NETWORK_EXPOSURE` | Revoke `0.0.0.0/0` ingress on sensitive ports (`22`, `3389`, `5432`, `3306`) | `< 3.0s` |
| HIGH | `DATA_EXPOSURE_S3` | Enforce all 4 S3 `PublicAccessBlock` flags | `< 3.0s` |
| HIGH | `IAM_PRIVILEGE_RISK` | Set exposed IAM access key status to `Inactive` | `< 3.0s` |
| MEDIUM | `COMPLIANCE_DRIFT` | Classify + dispatch SNS alert (no destructive containment) | `< 1.0s` |

## Operator Verification Commands

```bash
# Run end-to-end local incident response workflow
python3 scripts/simulate_incident.py

# Run unit tests for all Lambda handlers
python3 -m unittest discover -s tests -v
```
