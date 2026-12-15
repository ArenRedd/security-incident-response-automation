"""Classification Lambda: normalizes ASFF findings and computes containment policy."""

from __future__ import annotations

import os
from typing import Any

try:
    import boto3
except ImportError:  # pragma: no cover - local environments may omit boto3
    boto3 = None


SEVERITY_PRIORITY = {
    "CRITICAL": 1,
    "HIGH": 2,
    "MEDIUM": 3,
    "LOW": 4,
    "INFORMATIONAL": 5,
}

CATEGORY_RULES = [
    ("cryptocurrency", "CRYPTOMINING_OR_COMPUTE_ABUSE", "Isolate EC2 instance and snapshot forensic volume"),
    ("bitcointool", "CRYPTOMINING_OR_COMPUTE_ABUSE", "Isolate EC2 instance and snapshot forensic volume"),
    ("0.0.0.0/0", "NETWORK_EXPOSURE", "Revoke unrestricted 0.0.0.0/0 ingress rules on sensitive ports"),
    ("ssh", "NETWORK_EXPOSURE", "Revoke public SSH ingress and enforce SSM Session Manager"),
    ("public", "DATA_EXPOSURE_S3", "Enable S3 Block Public Access and audit bucket policy"),
    ("s3", "DATA_EXPOSURE_S3", "Enable S3 Block Public Access and restrict bucket permissions"),
    ("iam", "IAM_PRIVILEGE_RISK", "Disable exposed access keys and flag IAM principal for review"),
    ("mfa", "COMPLIANCE_DRIFT", "Enforce MFA policy and notify security operations"),
]


def _get_client(service_name: str, client_factory: Any = None) -> Any:
    if client_factory is not None:
        return client_factory(service_name)
    if boto3 is None:
        raise RuntimeError("boto3 is required when no client_factory is provided")
    return boto3.client(service_name)


def classify_finding(finding: dict[str, Any]) -> dict[str, Any]:
    """Classify an ASFF Security Hub finding and decide automated containment vs notify-only."""
    title = finding.get("Title", "")
    description = finding.get("Description", "")
    finding_types = " ".join(finding.get("Types", []))
    combined_text = f"{title} {description} {finding_types}".lower()

    severity_label = (
        finding.get("Severity", {}).get("Label", "MEDIUM").upper()
    )
    priority = SEVERITY_PRIORITY.get(severity_label, 3)

    category = "GENERAL_SECURITY_FINDING"
    recommended_action = "Review finding details in Security Hub and assign owner"
    for keyword, matched_category, action in CATEGORY_RULES:
        if keyword in combined_text:
            category = matched_category
            recommended_action = action
            break

    auto_contain = severity_label in {"CRITICAL", "HIGH"}
    escalation_level = (
        "P1_IMMEDIATE_CONTAINMENT"
        if severity_label == "CRITICAL"
        else "P2_AUTO_REMEDIATE"
        if severity_label == "HIGH"
        else "P3_NOTIFY_ONLY"
    )

    resources = finding.get("Resources", [])
    primary_resource = resources[0] if resources else {}

    return {
        "finding_id": finding.get("Id", "unknown"),
        "product_arn": finding.get("ProductArn", ""),
        "title": title,
        "severity": severity_label,
        "priority": priority,
        "category": category,
        "escalation_level": escalation_level,
        "auto_contain": auto_contain,
        "recommended_action": recommended_action,
        "resource_type": primary_resource.get("Type", "Unknown"),
        "resource_id": primary_resource.get("Id", "Unknown"),
        "finding": finding,
    }


def lambda_handler(
    event: dict[str, Any],
    context: Any = None,
    client_factory: Any = None,
) -> dict[str, Any]:
    """Handle EventBridge 'Security Hub Findings - Imported' events."""
    findings = event.get("detail", {}).get("findings", [])
    if not findings and "Id" in event:
        findings = [event]

    sh_client = _get_client("securityhub", client_factory)
    classified = []

    for finding in findings:
        result = classify_finding(finding)
        sh_client.batch_update_findings(
            FindingIdentifiers=[
                {
                    "Id": result["finding_id"],
                    "ProductArn": result["product_arn"],
                }
            ],
            Note={
                "Text": f"[{result['escalation_level']}] {result['category']}: {result['recommended_action']}",
                "UpdatedBy": os.environ.get("LAMBDA_ACTOR", "security-ir-classification-lambda"),
            },
            Workflow={"Status": "NOTIFIED"},
            UserDefinedFields={
                "IncidentCategory": result["category"],
                "EscalationLevel": result["escalation_level"],
                "AutoContain": str(result["auto_contain"]).lower(),
            },
        )
        classified.append(result)

    return {
        "statusCode": 200,
        "classified_count": len(classified),
        "results": classified,
    }
