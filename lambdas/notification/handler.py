"""Notification Lambda: formats and publishes rich incident alerts to SNS."""

from __future__ import annotations

import json
import os
from typing import Any

try:
    import boto3
except ImportError:  # pragma: no cover
    boto3 = None


DEFAULT_TOPIC_ARN = os.environ.get(
    "INCIDENT_SNS_TOPIC_ARN",
    "arn:aws:sns:us-east-1:123456789012:security-incident-alerts",
)
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")


def _get_client(service_name: str, client_factory: Any = None) -> Any:
    if client_factory is not None:
        return client_factory(service_name)
    if boto3 is None:
        raise RuntimeError("boto3 is required when no client_factory is provided")
    return boto3.client(service_name)


def format_sns_alert(
    classified: dict[str, Any],
    remediation: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """Build SNS subject and structured alert body with Security Hub deep link."""
    severity = classified["severity"]
    finding_id = classified["finding_id"]
    deep_link = (
        f"https://{AWS_REGION}.console.aws.amazon.com/securityhub/home"
        f"?region={AWS_REGION}#/findings?search=Id%3D%5Coperator%5C%3AEQUALS%5C%3A{finding_id}"
    )

    subject = f"[{severity}] {classified['category']} - {classified['title']}"[:100]
    payload = {
        "severity": severity,
        "escalation_level": classified["escalation_level"],
        "finding_id": finding_id,
        "title": classified["title"],
        "category": classified["category"],
        "resource": {
            "type": classified["resource_type"],
            "id": classified["resource_id"],
        },
        "remediation": remediation or {"status": "NOTIFY_ONLY", "actions_taken": []},
        "recommended_action": classified["recommended_action"],
        "security_hub_link": deep_link,
    }
    return subject, json.dumps(payload, indent=2)


def lambda_handler(
    event: dict[str, Any],
    context: Any = None,
    client_factory: Any = None,
) -> dict[str, Any]:
    """Publish formatted incident alerts to the configured SNS topic."""
    sns = _get_client("sns", client_factory)
    classified_items = event.get("classified", [])
    remediation_map = {
        r["finding_id"]: r for r in event.get("remediations", [])
    }

    published = []
    for item in classified_items:
        rem = remediation_map.get(item["finding_id"])
        subject, message = format_sns_alert(item, rem)
        resp = sns.publish(
            TopicArn=DEFAULT_TOPIC_ARN,
            Subject=subject,
            Message=message,
        )
        published.append(
            {
                "finding_id": item["finding_id"],
                "message_id": resp["MessageId"],
                "subject": subject,
            }
        )

    return {
        "statusCode": 200,
        "published_count": len(published),
        "notifications": published,
    }
