from datetime import UTC, datetime
from typing import Any, NamedTuple

from driftfinder.models.enums import DriftType, EncryptionAlgorithm
from driftfinder.models.findings import DriftFinding
from driftfinder.remediation.models import ActionStatus, RemediationAction


class SafeFix(NamedTuple):
    api_call: str
    secure_value: Any
    detail: str


S3_PUBLIC_ACCESS_FLAGS = {
    "block_public_acls": "BlockPublicAcls",
    "ignore_public_acls": "IgnorePublicAcls",
    "block_public_policy": "BlockPublicPolicy",
    "restrict_public_buckets": "RestrictPublicBuckets",
}

SG_PORT_PROPERTIES = {
    "unrestricted_ssh_ingress": 22,
    "unrestricted_rdp_ingress": 3389,
}

ALLOWLIST: dict[tuple[str, str], SafeFix] = {
    ("NRMS3Bucket", "public_access_block_enabled"): SafeFix(
        "s3:PutPublicAccessBlock", True, "Turn on all four Block Public Access settings"
    ),
    **{
        ("NRMS3Bucket", prop): SafeFix(
            "s3:PutPublicAccessBlock", True, f"Set {flag} to true, keep the other settings"
        )
        for prop, flag in S3_PUBLIC_ACCESS_FLAGS.items()
    },
    ("NRMS3Bucket", "server_side_encryption_enabled"): SafeFix(
        "s3:PutBucketEncryption", True, "Turn on default encryption with SSE-S3 (AES256)"
    ),
    ("NRMS3Bucket", "encryption_algorithm"): SafeFix(
        "s3:PutBucketEncryption",
        EncryptionAlgorithm.AES256,
        "Set default encryption to SSE-S3 (AES256)",
    ),
    ("NRMS3Bucket", "versioning_enabled"): SafeFix(
        "s3:PutBucketVersioning", True, "Set versioning status to Enabled"
    ),
    ("NRMSecurityGroup", "unrestricted_ssh_ingress"): SafeFix(
        "ec2:RevokeSecurityGroupIngress",
        False,
        "Remove the ingress rule that opens port 22 to 0.0.0.0/0 or ::/0",
    ),
    ("NRMSecurityGroup", "unrestricted_rdp_ingress"): SafeFix(
        "ec2:RevokeSecurityGroupIngress",
        False,
        "Remove the ingress rule that opens port 3389 to 0.0.0.0/0 or ::/0",
    ),
    ("NRMSecurityGroup", "unrestricted_all_traffic_ingress"): SafeFix(
        "ec2:RevokeSecurityGroupIngress",
        False,
        "Remove the all traffic ingress rule from 0.0.0.0/0 or ::/0",
    ),
    ("NRMRDSInstance", "deletion_protection"): SafeFix(
        "rds:ModifyDBInstance",
        True,
        "Set DeletionProtection to true (applied immediately, no reboot)",
    ),
    ("NRMCloudTrail", "is_logging"): SafeFix(
        "cloudtrail:StartLogging", True, "Start logging on the trail"
    ),
    ("NRMCloudTrail", "log_file_validation_enabled"): SafeFix(
        "cloudtrail:UpdateTrail", True, "Set EnableLogFileValidation to true"
    ),
    ("NRMKMSKey", "key_rotation_enabled"): SafeFix(
        "kms:EnableKeyRotation", True, "Turn on automatic key rotation"
    ),
}

MANUAL_REASONS: dict[tuple[str, str], str] = {
    ("NRMS3Bucket", "mfa_delete_enabled"): (
        "MFA delete can only be changed by the root user with an MFA device"
    ),
    ("NRMS3Bucket", "access_logging_enabled"): (
        "the target log bucket is not part of the declared state"
    ),
    ("NRMS3Bucket", "ssl_requests_only"): (
        "the fix rewrites the bucket policy; apply the declared policy with your IaC tool"
    ),
    ("NRMSecurityGroup", "unrestricted_all_traffic_egress"): (
        "removing egress rules can cut off running workloads"
    ),
    ("NRMSecurityGroup", "egress_restricted"): (
        "removing egress rules can cut off running workloads"
    ),
    ("NRMRDSInstance", "storage_encrypted"): (
        "encryption cannot be changed in place; it needs a snapshot restore to a new instance"
    ),
    ("NRMRDSInstance", "publicly_accessible"): (
        "changing network access can break running database clients"
    ),
    ("NRMRDSInstance", "backup_retention_days"): (
        "changing retention to or from 0 restarts the instance"
    ),
    ("NRMRDSInstance", "multi_az"): (
        "converting to or from Multi-AZ affects performance and cost while it runs"
    ),
    ("NRMRDSInstance", "auto_minor_version_upgrade"): (
        "kept manual to avoid an unplanned engine upgrade"
    ),
    ("NRMEBSVolume", "encrypted"): (
        "an existing volume cannot be encrypted in place; copy a snapshot with encryption "
        "and replace the volume. Turning on EBS encryption by default only affects new volumes"
    ),
    ("NRMEBSVolume", "snapshot_encrypted"): (
        "existing snapshots cannot be encrypted in place; copy them with encryption"
    ),
    ("NRMEBSVolume", "delete_on_termination"): (
        "the attachment setting belongs to the instance and is changed through it"
    ),
    ("NRMCloudTrail", "multi_region_enabled"): (
        "this changes which regions the trail records and can duplicate other trails"
    ),
    ("NRMCloudTrail", "kms_encryption_enabled"): (
        "the KMS key for the trail is not part of the declared state"
    ),
    ("NRMCloudTrail", "cloudwatch_logs_enabled"): (
        "the log group and IAM role for the trail are not part of the declared state"
    ),
    ("NRMVPC", "flow_logs_enabled"): (
        "the flow log destination and IAM role are not part of the declared state"
    ),
    ("NRMVPC", "default_sg_has_no_rules"): (
        "removing rules from the default security group can cut off resources that use it"
    ),
    ("NRMVPC", "nacl_unrestricted_ingress"): (
        "network ACL changes can cut off traffic for whole subnets"
    ),
    ("NRMKMSKey", "key_enabled"): (
        "a key may have been disabled on purpose, for example during an incident"
    ),
    ("NRMKMSKey", "key_policy_allows_public_access"): (
        "key policies are rewritten only through IaC"
    ),
}

IAM_REASON = (
    "IAM policy documents are rewritten only through IaC; DriftFinder does not hold "
    "the declared document"
)
DELETED_REASON = "the resource no longer exists; re-create it with your IaC tool"
NOT_ALLOWLISTED_REASON = "this property is not on the remediation allowlist"
LESS_SECURE_REASON = (
    "the declared value is less secure than the live value; DriftFinder only makes "
    "changes that restore a secure setting, so update the IaC or change it by hand"
)
KMS_ENCRYPTION_REASON = (
    "the declared KMS key for bucket encryption is not part of the declared state"
)


def plan_remediation(
    findings: list[DriftFinding], now: datetime | None = None
) -> list[RemediationAction]:
    planned_at = now or datetime.now(tz=UTC)
    kms_buckets = {
        f.resource_id
        for f in findings
        if f.resource_type == "NRMS3Bucket"
        and f.property_path == "encryption_algorithm"
        and f.declared_value not in (None, EncryptionAlgorithm.AES256)
    }
    return [_plan_one(f, planned_at, kms_buckets) for f in findings]


def _plan_one(
    finding: DriftFinding, planned_at: datetime, kms_buckets: set[str]
) -> RemediationAction:
    key = (finding.resource_type, finding.property_path)
    fix = ALLOWLIST.get(key)
    reason: str | None = None

    if finding.drift_type == DriftType.DELETED and finding.property_path == "*":
        reason = DELETED_REASON
    elif fix is None:
        if finding.resource_type == "NRMIAMPolicy":
            reason = IAM_REASON
        else:
            reason = MANUAL_REASONS.get(key, NOT_ALLOWLISTED_REASON)
    elif (
        finding.resource_type == "NRMS3Bucket"
        and finding.resource_id in kms_buckets
        and (fix.api_call == "s3:PutBucketEncryption")
    ):
        reason = KMS_ENCRYPTION_REASON
    elif finding.declared_value != fix.secure_value:
        reason = LESS_SECURE_REASON

    return RemediationAction(
        resource_type=finding.resource_type,
        resource_id=finding.resource_id,
        resource_name=finding.resource_name,
        iac_tool=finding.iac_tool,
        property_path=finding.property_path,
        severity=finding.severity,
        live_value=finding.actual_value,
        target_value=finding.declared_value,
        api_call=fix.api_call if fix and not reason else None,
        detail=fix.detail if fix and not reason else None,
        status=ActionStatus.MANUAL if reason else ActionStatus.PLANNED,
        reason=reason,
        planned_at=planned_at,
    )
