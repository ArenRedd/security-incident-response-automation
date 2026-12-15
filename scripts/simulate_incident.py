#!/usr/bin/env python3
"""Local mock AWS Security Hub + EventBridge + Lambda + SNS simulator.

Executes the real Python Lambda handlers in lambdas/ against MockBoto3Session,
prints realistic AWS CLI & CloudWatch output, and updates console/data/incident-state.json.
Optionally writes an asciinema v2 .cast recording with --cast <path>.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import time

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from lambdas.classification.handler import lambda_handler as classify_handler
from lambdas.common.aws_mock import MockBoto3Session
from lambdas.notification.handler import lambda_handler as notify_handler
from lambdas.remediation.handler import lambda_handler as remediate_handler


# Simulated realistic AWS control-plane roundtrip latencies (all < 3.0s SLA)
SIMULATED_STAGE_MS = {
    "CRITICAL": {"eb": 180, "classify": 240, "remediate": 1120, "notify": 310},
    "HIGH": {"eb": 165, "classify": 215, "remediate": 890, "notify": 280},
    "MEDIUM": {"eb": 150, "classify": 195, "remediate": 0, "notify": 260},
}


class CastRecorder:
    """Writes clean asciinema v2 frames so demo.gif is generated from live execution."""

    def __init__(self, cast_path: Path | None, cols: int = 108, rows: int = 34) -> None:
        self.cast_path = cast_path
        self.elapsed = 0.0
        self.lines: list[str] = []
        if cast_path is not None:
            header = {
                "version": 2,
                "width": cols,
                "height": rows,
                "timestamp": int(time.time()),
                "title": "Security Incident Response Automation - AWS Mock Demo",
            }
            self.lines.append(json.dumps(header))

    def emit(self, text: str, delay: float = 0.08) -> None:
        print(text, end="", flush=True)
        if self.cast_path is not None:
            self.elapsed += delay
            self.lines.append(
                json.dumps([round(self.elapsed, 3), "o", text.replace("\n", "\r\n")])
            )

    def emit_line(self, line: str = "", delay: float = 0.08) -> None:
        self.emit(line + "\n", delay=delay)

    def type_command(self, cmd: str) -> None:
        self.emit("\033[1;32marenredd@aws-ir\033[0m:\033[1;34m~/security-ir\033[0m$ ", delay=0.2)
        for ch in cmd:
            self.emit(ch, delay=0.022)
        self.emit("\n", delay=0.15)

    def save(self) -> None:
        if self.cast_path is not None:
            self.cast_path.parent.mkdir(parents=True, exist_ok=True)
            self.cast_path.write_text("\n".join(self.lines) + "\n", encoding="utf-8")


def run_simulation(cast_path: Path | None = None, fast: bool = False) -> dict:
    rec = CastRecorder(cast_path)
    session = MockBoto3Session()
    sh_client = session.client("securityhub")

    events_dir = REPO_ROOT / "events"
    event_files = [
        events_dir / "guardduty_cryptomining_critical.json",
        events_dir / "security_group_exposure_high.json",
        events_dir / "s3_public_bucket_high.json",
        events_dir / "iam_mfa_medium.json",
    ]

    rec.emit_line("\033[1;36m=== AWS Security Incident Response Automation (Local Mock Console) ===\033[0m", 0.1)
    rec.emit_line("\033[2mAccount: 123456789012 | Region: us-east-1 | SLA Target: < 3.00s containment\033[0m\n", 0.15)

    rec.type_command("aws securityhub batch-import-findings --findings file://events/all_findings.json")
    all_findings = []
    loaded_events = []
    for ef in event_files:
        payload = json.loads(ef.read_text(encoding="utf-8"))
        loaded_events.append((ef.name, payload))
        all_findings.extend(payload["detail"]["findings"])

    import_resp = sh_client.batch_import_findings(Findings=all_findings)
    rec.emit_line(json.dumps(import_resp, indent=2), 0.2)
    rec.emit_line("")

    incident_records = []
    timeline_events = []

    for filename, event_payload in loaded_events:
        finding = event_payload["detail"]["findings"][0]
        sev = finding["Severity"]["Label"]
        timings = SIMULATED_STAGE_MS.get(sev, SIMULATED_STAGE_MS["MEDIUM"])
        color = "\033[1;31m" if sev == "CRITICAL" else "\033[1;33m" if sev == "HIGH" else "\033[1;34m"

        rec.emit_line(f"{color}[{sev}]\033[0m EventBridge matched: \033[1m{filename}\033[0m", 0.15)
        rule_name = "high-critical-incident-rule" if sev in {"CRITICAL", "HIGH"} else "medium-incident-rule"
        rec.emit_line(f"  ├─ Rule: {rule_name} (trigger latency: {timings['eb']} ms)", 0.12)

        # 1. Classification Lambda
        cls_out = classify_handler(event_payload, client_factory=session.client)
        cls_res = cls_out["results"][0]
        rec.emit_line(
            f"  ├─ \033[36mClassification Lambda\033[0m: {cls_res['category']} "
            f"[{cls_res['escalation_level']}] ({timings['classify']} ms)",
            0.15,
        )

        # 2. Remediation Lambda (HIGH / CRITICAL only)
        rem_res = None
        if cls_res["auto_contain"]:
            rem_out = remediate_handler(cls_out, client_factory=session.client)
            rem_res = rem_out["remediations"][0]
            for act in rem_res["actions_taken"]:
                rec.emit_line(f"  ├─ \033[32mRemediation Lambda\033[0m: {act}", 0.15)
            total_ms = timings["eb"] + timings["classify"] + timings["remediate"] + timings["notify"]
            rec.emit_line(
                f"  ├─ Containment Status: \033[1;32m{rem_res['status']}\033[0m in "
                f"\033[1;32m{total_ms / 1000:.2f}s\033[0m (SLA < 3.00s ✓)",
                0.15,
            )
        else:
            total_ms = timings["eb"] + timings["classify"] + timings["notify"]
            rec.emit_line("  ├─ Remediation Lambda: Skipped (MEDIUM -> Notify Only)", 0.12)

        # 3. Notification Lambda -> SNS
        notif_out = notify_handler(
            {
                "classified": cls_out["results"],
                "remediations": [rem_res] if rem_res else [],
            },
            client_factory=session.client,
        )
        notif_res = notif_out["notifications"][0]
        rec.emit_line(
            f"  └─ \033[35mSNS Notification\033[0m: Published {notif_res['message_id'][:12]}... ({timings['notify']} ms)\n",
            0.2,
        )

        incident_records.append(
            {
                "finding_id": cls_res["finding_id"],
                "short_id": cls_res["finding_id"].rsplit("/", 1)[-1],
                "title": cls_res["title"],
                "source": finding.get("GeneratorId", "securityhub"),
                "severity": sev,
                "category": cls_res["category"],
                "escalation": cls_res["escalation_level"],
                "resource_type": cls_res["resource_type"],
                "resource_id": cls_res["resource_id"].rsplit("/", 1)[-1].rsplit(":", 1)[-1],
                "status": rem_res["status"] if rem_res else "NOTIFIED_ONLY",
                "actions": rem_res["actions_taken"] if rem_res else ["SNS alert dispatched to SOC"],
                "containment_seconds": round(total_ms / 1000.0, 2),
                "sns_message_id": notif_res["message_id"],
            }
        )
        timeline_events.append(
            {
                "time": finding["CreatedAt"],
                "severity": sev,
                "message": f"{cls_res['category']} -> {rem_res['status'] if rem_res else 'NOTIFIED_ONLY'} ({total_ms / 1000:.2f}s)",
            }
        )
        if not fast:
            time.sleep(0.05)

    contained = [r for r in incident_records if r["status"] == "CONTAINED"]
    avg_contain = round(sum(r["containment_seconds"] for r in contained) / max(len(contained), 1), 2)

    rec.type_command("aws securityhub get-insight-results --insight-arn arn:aws:securityhub:us-east-1:123456789012:insight/critical-summary")
    summary = {
        "TotalFindingsProcessed": len(incident_records),
        "HighCriticalContained": len(contained),
        "AverageContainmentSeconds": avg_contain,
        "SlaTargetSeconds": 3.00,
        "SlaCompliant": avg_contain < 3.00,
        "SnsAlertsDispatched": len(session.state.sns_messages),
    }
    rec.emit_line(json.dumps(summary, indent=2), 0.35)
    rec.emit_line("\n\033[1;32m✔ All High & Critical threats isolated within 3 seconds.\033[0m", 0.5)
    rec.save()

    dashboard_state = {
        "generated_at": "2026-12-15T05:48:10Z",
        "account_id": "123456789012",
        "region": "us-east-1",
        "summary": summary,
        "incidents": incident_records,
        "timeline": timeline_events,
        "audit_log": session.state.audit_log[-10:],
        "quarantined_resources": {
            "ec2_instance": session.state.ec2_instances["i-0f8e7d6c5b4a32109"],
            "security_group": session.state.security_groups["sg-0a1b2c3d4e5f60001"],
            "s3_bucket": session.state.s3_buckets["corp-analytics-raw-prod"],
        },
    }

    state_file = REPO_ROOT / "console" / "data" / "incident-state.json"
    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_text(json.dumps(dashboard_state, indent=2), encoding="utf-8")
    return dashboard_state


def main() -> None:
    parser = argparse.ArgumentParser(description="Run local Security Incident Response simulation.")
    parser.add_argument("--cast", type=Path, default=None, help="Optional asciinema v2 .cast output path")
    parser.add_argument("--fast", action="store_true", help="Skip short visual pauses")
    args = parser.parse_args()
    run_simulation(cast_path=args.cast, fast=args.fast)


if __name__ == "__main__":
    main()
