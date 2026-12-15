"""In-memory local AWS backend for incident response simulation and testing."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
import uuid


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class LocalAWSState:
    """Tracks Security Hub findings, EC2 security groups, instances, S3 buckets, IAM keys, and SNS messages."""

    findings: dict[str, dict[str, Any]] = field(default_factory=dict)
    security_groups: dict[str, dict[str, Any]] = field(default_factory=dict)
    ec2_instances: dict[str, dict[str, Any]] = field(default_factory=dict)
    s3_buckets: dict[str, dict[str, Any]] = field(default_factory=dict)
    iam_users: dict[str, dict[str, Any]] = field(default_factory=dict)
    sns_messages: list[dict[str, Any]] = field(default_factory=list)
    audit_log: list[dict[str, Any]] = field(default_factory=list)

    @classmethod
    def with_defaults(cls) -> "LocalAWSState":
        return cls(
            security_groups={
                "sg-0a1b2c3d4e5f60001": {
                    "GroupId": "sg-0a1b2c3d4e5f60001",
                    "GroupName": "prod-web-ssh-exposed",
                    "VpcId": "vpc-0987654321abcdef0",
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 22,
                            "ToPort": 22,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "Temp debug"}],
                        },
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 443,
                            "ToPort": 443,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "HTTPS"}],
                        },
                    ],
                },
                "sg-quarantine-0000": {
                    "GroupId": "sg-quarantine-0000",
                    "GroupName": "incident-quarantine-deny-all",
                    "VpcId": "vpc-0987654321abcdef0",
                    "IpPermissions": [],
                    "IpPermissionsEgress": [],
                },
            },
            ec2_instances={
                "i-0f8e7d6c5b4a32109": {
                    "InstanceId": "i-0f8e7d6c5b4a32109",
                    "InstanceType": "c6i.xlarge",
                    "State": "running",
                    "SecurityGroups": ["sg-0a1b2c3d4e5f60001"],
                    "Tags": {"Name": "prod-worker-04", "Env": "production"},
                }
            },
            s3_buckets={
                "corp-analytics-raw-prod": {
                    "Bucket": "corp-analytics-raw-prod",
                    "PublicAccessBlock": {
                        "BlockPublicAcls": False,
                        "IgnorePublicAcls": False,
                        "BlockPublicPolicy": False,
                        "RestrictPublicBuckets": False,
                    },
                    "PolicyStatus": "PUBLIC",
                }
            },
            iam_users={
                "ci-deploy-bot": {
                    "UserName": "ci-deploy-bot",
                    "AccessKeys": {"LOCAL_ACCESS_KEY_0001": "Active"},
                    "InlinePolicies": [],
                }
            },
        )


class LocalSecurityHubClient:
    def __init__(self, state: LocalAWSState) -> None:
        self.state = state

    def batch_import_findings(self, Findings: list[dict[str, Any]]) -> dict[str, Any]:
        for finding in Findings:
            self.state.findings[finding["Id"]] = finding
            self.state.audit_log.append(
                {
                    "timestamp": utc_now_iso(),
                    "service": "securityhub",
                    "action": "BatchImportFindings",
                    "target": finding["Id"],
                }
            )
        return {"SuccessCount": len(Findings), "FailedCount": 0, "FailedFindings": []}

    def batch_update_findings(
        self,
        FindingIdentifiers: list[dict[str, str]],
        Note: dict[str, str] | None = None,
        Workflow: dict[str, str] | None = None,
        UserDefinedFields: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        processed = []
        for ident in FindingIdentifiers:
            fid = ident["Id"]
            finding = self.state.findings.setdefault(fid, {"Id": fid})
            if Note:
                finding["Note"] = Note
            if Workflow:
                finding["Workflow"] = Workflow
            if UserDefinedFields:
                finding.setdefault("UserDefinedFields", {}).update(UserDefinedFields)
            processed.append(ident)
            self.state.audit_log.append(
                {
                    "timestamp": utc_now_iso(),
                    "service": "securityhub",
                    "action": "BatchUpdateFindings",
                    "target": fid,
                    "workflow": Workflow,
                }
            )
        return {"ProcessedFindings": processed, "UnprocessedFindings": []}


class LocalEC2Client:
    def __init__(self, state: LocalAWSState) -> None:
        self.state = state

    def describe_security_groups(self, GroupIds: list[str]) -> dict[str, Any]:
        return {
            "SecurityGroups": [
                self.state.security_groups[gid]
                for gid in GroupIds
                if gid in self.state.security_groups
            ]
        }

    def revoke_security_group_ingress(
        self, GroupId: str, IpPermissions: list[dict[str, Any]]
    ) -> dict[str, Any]:
        sg = self.state.security_groups[GroupId]
        ports_to_revoke = {(p["FromPort"], p["ToPort"]) for p in IpPermissions}
        sg["IpPermissions"] = [
            perm
            for perm in sg["IpPermissions"]
            if (perm["FromPort"], perm["ToPort"]) not in ports_to_revoke
        ]
        self.state.audit_log.append(
            {
                "timestamp": utc_now_iso(),
                "service": "ec2",
                "action": "RevokeSecurityGroupIngress",
                "target": GroupId,
                "revoked_ports": sorted(ports_to_revoke),
            }
        )
        return {"Return": True}

    def modify_instance_attribute(
        self, InstanceId: str, Groups: list[str]
    ) -> dict[str, Any]:
        inst = self.state.ec2_instances[InstanceId]
        inst["SecurityGroups"] = list(Groups)
        inst["Tags"]["Quarantined"] = "true"
        inst["Tags"]["QuarantinedAt"] = utc_now_iso()
        self.state.audit_log.append(
            {
                "timestamp": utc_now_iso(),
                "service": "ec2",
                "action": "ModifyInstanceAttribute",
                "target": InstanceId,
                "groups": Groups,
            }
        )
        return {"ResponseMetadata": {"HTTPStatusCode": 200}}

    def create_snapshot(self, VolumeId: str, Description: str) -> dict[str, Any]:
        snap_id = f"snap-{uuid.uuid4().hex[:12]}"
        self.state.audit_log.append(
            {
                "timestamp": utc_now_iso(),
                "service": "ec2",
                "action": "CreateSnapshot",
                "target": VolumeId,
                "snapshot_id": snap_id,
            }
        )
        return {"SnapshotId": snap_id, "State": "pending", "Description": Description}


class LocalS3Client:
    def __init__(self, state: LocalAWSState) -> None:
        self.state = state

    def put_public_access_block(
        self, Bucket: str, PublicAccessBlockConfiguration: dict[str, bool]
    ) -> dict[str, Any]:
        bucket = self.state.s3_buckets.setdefault(Bucket, {"Bucket": Bucket})
        bucket["PublicAccessBlock"] = dict(PublicAccessBlockConfiguration)
        bucket["PolicyStatus"] = "PRIVATE_ENFORCED"
        self.state.audit_log.append(
            {
                "timestamp": utc_now_iso(),
                "service": "s3",
                "action": "PutPublicAccessBlock",
                "target": Bucket,
            }
        )
        return {"ResponseMetadata": {"HTTPStatusCode": 200}}


class LocalIAMClient:
    def __init__(self, state: LocalAWSState) -> None:
        self.state = state

    def update_access_key(
        self, UserName: str, AccessKeyId: str, Status: str
    ) -> dict[str, Any]:
        user = self.state.iam_users.setdefault(
            UserName, {"UserName": UserName, "AccessKeys": {}}
        )
        user["AccessKeys"][AccessKeyId] = Status
        self.state.audit_log.append(
            {
                "timestamp": utc_now_iso(),
                "service": "iam",
                "action": "UpdateAccessKey",
                "target": f"{UserName}:{AccessKeyId}",
                "status": Status,
            }
        )
        return {"ResponseMetadata": {"HTTPStatusCode": 200}}


class LocalSNSClient:
    def __init__(self, state: LocalAWSState) -> None:
        self.state = state

    def publish(self, TopicArn: str, Subject: str, Message: str) -> dict[str, Any]:
        msg_id = str(uuid.uuid4())
        entry = {
            "MessageId": msg_id,
            "TopicArn": TopicArn,
            "Subject": Subject,
            "Message": Message,
            "Timestamp": utc_now_iso(),
        }
        self.state.sns_messages.append(entry)
        self.state.audit_log.append(
            {
                "timestamp": utc_now_iso(),
                "service": "sns",
                "action": "Publish",
                "target": TopicArn,
                "message_id": msg_id,
            }
        )
        return {"MessageId": msg_id}


class LocalBoto3Session:
    """Drop-in replacement for boto3.client(...) during local execution and tests."""

    def __init__(self, state: LocalAWSState | None = None) -> None:
        self.state = state or LocalAWSState.with_defaults()
        self._clients = {
            "securityhub": LocalSecurityHubClient(self.state),
            "ec2": LocalEC2Client(self.state),
            "s3": LocalS3Client(self.state),
            "iam": LocalIAMClient(self.state),
            "sns": LocalSNSClient(self.state),
        }

    def client(self, service_name: str) -> Any:
        if service_name not in self._clients:
            raise ValueError(f"Unsupported local AWS service: {service_name}")
        return self._clients[service_name]
