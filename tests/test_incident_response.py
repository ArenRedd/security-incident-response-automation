"""Unit tests for Security Incident Response Automation Lambdas."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from lambdas.classification.handler import lambda_handler as classify_handler
from lambdas.common.local_aws import LocalBoto3Session
from lambdas.notification.handler import lambda_handler as notify_handler
from lambdas.remediation.handler import lambda_handler as remediate_handler


def _load_event(name: str) -> dict:
    return json.loads((REPO_ROOT / "events" / name).read_text(encoding="utf-8"))


class TestIncidentResponsePipeline(unittest.TestCase):
    def test_critical_guardduty_cryptomining_isolated_under_3s(self) -> None:
        session = LocalBoto3Session()
        event = _load_event("guardduty_cryptomining_critical.json")

        cls_out = classify_handler(event, client_factory=session.client)
        self.assertEqual(cls_out["classified_count"], 1)
        self.assertEqual(cls_out["results"][0]["category"], "CRYPTOMINING_OR_COMPUTE_ABUSE")
        self.assertTrue(cls_out["results"][0]["auto_contain"])

        rem_out = remediate_handler(cls_out, client_factory=session.client)
        rem = rem_out["remediations"][0]
        self.assertEqual(rem["status"], "CONTAINED")
        self.assertLess(rem["containment_ms"], 3000)

        inst = session.state.ec2_instances["i-0f8e7d6c5b4a32109"]
        self.assertEqual(inst["SecurityGroups"], ["sg-quarantine-0000"])
        self.assertEqual(inst["Tags"]["Quarantined"], "true")

        notif_out = notify_handler(
            {"classified": cls_out["results"], "remediations": rem_out["remediations"]},
            client_factory=session.client,
        )
        self.assertEqual(notif_out["published_count"], 1)
        self.assertEqual(len(session.state.sns_messages), 1)

    def test_high_sg_ssh_exposure_revokes_port_22(self) -> None:
        session = LocalBoto3Session()
        event = _load_event("security_group_exposure_high.json")

        cls_out = classify_handler(event, client_factory=session.client)
        rem_out = remediate_handler(cls_out, client_factory=session.client)
        self.assertEqual(rem_out["remediations"][0]["status"], "CONTAINED")

        sg = session.state.security_groups["sg-0a1b2c3d4e5f60001"]
        ports = [p["FromPort"] for p in sg["IpPermissions"]]
        self.assertNotIn(22, ports)
        self.assertIn(443, ports)

    def test_high_s3_public_bucket_blocked(self) -> None:
        session = LocalBoto3Session()
        event = _load_event("s3_public_bucket_high.json")

        cls_out = classify_handler(event, client_factory=session.client)
        rem_out = remediate_handler(cls_out, client_factory=session.client)
        self.assertEqual(rem_out["remediations"][0]["status"], "CONTAINED")

        bucket = session.state.s3_buckets["corp-analytics-raw-prod"]
        self.assertEqual(bucket["PolicyStatus"], "PRIVATE_ENFORCED")
        self.assertTrue(all(bucket["PublicAccessBlock"].values()))

    def test_medium_finding_notify_only(self) -> None:
        session = LocalBoto3Session()
        event = _load_event("iam_mfa_medium.json")

        cls_out = classify_handler(event, client_factory=session.client)
        self.assertFalse(cls_out["results"][0]["auto_contain"])

        rem_out = remediate_handler(cls_out, client_factory=session.client)
        self.assertEqual(rem_out["remediations"][0]["status"], "SKIPPED_NOTIFY_ONLY")


if __name__ == "__main__":
    unittest.main()
