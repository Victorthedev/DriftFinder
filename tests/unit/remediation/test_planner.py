import pytest

from driftfinder.models.enums import DriftType, EncryptionAlgorithm
from driftfinder.remediation.models import ActionStatus
from driftfinder.remediation.planner import (
    DELETED_REASON,
    IAM_REASON,
    KMS_ENCRYPTION_REASON,
    LESS_SECURE_REASON,
    NOT_ALLOWLISTED_REASON,
    plan_remediation,
)
from tests.unit.remediation.helpers import finding


@pytest.mark.parametrize(
    "resource_type,prop,declared,actual,api_call",
    [
        ("NRMS3Bucket", "public_access_block_enabled", True, False, "s3:PutPublicAccessBlock"),
        ("NRMS3Bucket", "block_public_acls", True, False, "s3:PutPublicAccessBlock"),
        ("NRMS3Bucket", "server_side_encryption_enabled", True, False, "s3:PutBucketEncryption"),
        ("NRMS3Bucket", "versioning_enabled", True, False, "s3:PutBucketVersioning"),
        (
            "NRMSecurityGroup",
            "unrestricted_ssh_ingress",
            False,
            True,
            "ec2:RevokeSecurityGroupIngress",
        ),
        ("NRMRDSInstance", "deletion_protection", True, False, "rds:ModifyDBInstance"),
        ("NRMCloudTrail", "is_logging", True, False, "cloudtrail:StartLogging"),
        ("NRMCloudTrail", "log_file_validation_enabled", True, False, "cloudtrail:UpdateTrail"),
        ("NRMKMSKey", "key_rotation_enabled", True, False, "kms:EnableKeyRotation"),
    ],
)
def test_allowlisted_secure_fix_is_planned(resource_type, prop, declared, actual, api_call):
    [action] = plan_remediation([finding(resource_type, "r-1", prop, declared, actual)])
    assert action.status == ActionStatus.PLANNED
    assert action.api_call == api_call
    assert action.live_value == actual
    assert action.target_value == declared
    assert action.reason is None


@pytest.mark.parametrize(
    "resource_type,prop",
    [
        ("NRMRDSInstance", "storage_encrypted"),
        ("NRMRDSInstance", "publicly_accessible"),
        ("NRMRDSInstance", "backup_retention_days"),
        ("NRMEBSVolume", "encrypted"),
        ("NRMVPC", "default_sg_has_no_rules"),
        ("NRMS3Bucket", "mfa_delete_enabled"),
        ("NRMKMSKey", "key_enabled"),
    ],
)
def test_risky_properties_need_manual_fix(resource_type, prop):
    [action] = plan_remediation([finding(resource_type, "r-1", prop, True, False)])
    assert action.status == ActionStatus.MANUAL
    assert action.api_call is None
    assert action.reason


def test_iam_policy_is_always_manual():
    [action] = plan_remediation(
        [finding("NRMIAMPolicy", "arn:aws:iam::1:policy/p", "has_wildcard_action", False, True)]
    )
    assert action.status == ActionStatus.MANUAL
    assert action.reason == IAM_REASON


def test_deleted_resource_is_manual():
    [action] = plan_remediation(
        [finding("NRMS3Bucket", "gone", "*", "<exists>", None, drift_type=DriftType.DELETED)]
    )
    assert action.status == ActionStatus.MANUAL
    assert action.reason == DELETED_REASON


def test_less_secure_declared_value_is_never_applied():
    [action] = plan_remediation([finding("NRMS3Bucket", "b", "versioning_enabled", False, True)])
    assert action.status == ActionStatus.MANUAL
    assert action.reason == LESS_SECURE_REASON


def test_unknown_property_is_not_allowlisted():
    [action] = plan_remediation([finding("NRMS3Bucket", "b", "made_up", True, False)])
    assert action.reason == NOT_ALLOWLISTED_REASON


def test_kms_bucket_encryption_is_manual():
    actions = plan_remediation(
        [
            finding("NRMS3Bucket", "b", "server_side_encryption_enabled", True, False),
            finding("NRMS3Bucket", "b", "encryption_algorithm", EncryptionAlgorithm.AWS_KMS, None),
        ]
    )
    assert all(a.status == ActionStatus.MANUAL for a in actions)
    assert all(a.reason == KMS_ENCRYPTION_REASON for a in actions)


def test_aes_bucket_encryption_is_planned():
    actions = plan_remediation(
        [
            finding("NRMS3Bucket", "b", "server_side_encryption_enabled", True, False),
            finding("NRMS3Bucket", "b", "encryption_algorithm", "AES256", None),
        ]
    )
    assert all(a.status == ActionStatus.PLANNED for a in actions)
