import boto3
import pytest
from moto import mock_aws

from driftfinder.remediation.executor import Remediator, sg_revocations
from driftfinder.remediation.models import ActionStatus
from driftfinder.remediation.planner import plan_remediation
from driftfinder.runtime.client import AWSRuntimeQuerier
from tests.unit.remediation.helpers import finding

REGION = "eu-west-1"


@pytest.fixture
def aws():
    with mock_aws():
        yield boto3.Session(region_name=REGION)


def _remediator() -> Remediator:
    return Remediator(AWSRuntimeQuerier(region=REGION))


def _run(findings):
    remediator = _remediator()
    actions = remediator.refine(plan_remediation(findings))
    return remediator.verify(remediator.apply(actions))


def _bucket(session, name="bkt"):
    s3 = session.client("s3")
    s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": REGION})
    return s3


def _group(session, rules):
    ec2 = session.client("ec2", region_name=REGION)
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    group_id = ec2.create_security_group(GroupName="web", Description="web", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=rules)
    return ec2, group_id


def _ssh(cidr="0.0.0.0/0", from_port=22, to_port=22):
    return {
        "IpProtocol": "tcp",
        "FromPort": from_port,
        "ToPort": to_port,
        "IpRanges": [{"CidrIp": cidr}],
    }


def test_s3_public_access_block_is_restored(aws):
    s3 = _bucket(aws)
    s3.put_public_access_block(
        Bucket="bkt",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": True,
        },
    )
    [action] = _run([finding("NRMS3Bucket", "bkt", "block_public_policy", True, False)])
    assert action.status == ActionStatus.APPLIED
    assert action.applied_at is not None
    assert action.verified_clean is True
    cfg = s3.get_public_access_block(Bucket="bkt")["PublicAccessBlockConfiguration"]
    assert all(cfg.values())


def test_s3_public_access_block_created_when_missing(aws):
    s3 = _bucket(aws)
    [action] = _run([finding("NRMS3Bucket", "bkt", "public_access_block_enabled", True, False)])
    assert action.verified_clean is True
    cfg = s3.get_public_access_block(Bucket="bkt")["PublicAccessBlockConfiguration"]
    assert all(cfg.values())


def test_s3_versioning_and_encryption(aws):
    s3 = _bucket(aws)
    actions = _run(
        [
            finding("NRMS3Bucket", "bkt", "versioning_enabled", True, False),
            finding("NRMS3Bucket", "bkt", "server_side_encryption_enabled", True, False),
        ]
    )
    assert [a.status for a in actions] == [ActionStatus.APPLIED, ActionStatus.APPLIED]
    assert all(a.verified_clean for a in actions)
    assert s3.get_bucket_versioning(Bucket="bkt")["Status"] == "Enabled"


def test_sg_exact_ssh_rule_is_revoked_and_other_rules_kept(aws):
    ec2, group_id = _group(
        aws,
        [
            _ssh(),
            _ssh(cidr="10.0.0.0/8"),
            _ssh(from_port=443, to_port=443),
        ],
    )
    [action] = _run(
        [finding("NRMSecurityGroup", group_id, "unrestricted_ssh_ingress", False, True)]
    )
    assert action.status == ActionStatus.APPLIED
    assert action.verified_clean is True
    perms = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]["IpPermissions"]
    cidrs = {(p.get("FromPort"), r["CidrIp"]) for p in perms for r in p.get("IpRanges", [])}
    assert (22, "10.0.0.0/8") in cidrs
    assert (443, "0.0.0.0/0") in cidrs
    assert (22, "0.0.0.0/0") not in cidrs


def test_sg_wide_port_range_needs_manual_fix(aws):
    ec2, group_id = _group(aws, [_ssh(from_port=0, to_port=1024)])
    remediator = _remediator()
    [action] = remediator.refine(
        plan_remediation(
            [finding("NRMSecurityGroup", group_id, "unrestricted_ssh_ingress", False, True)]
        )
    )
    assert action.status == ActionStatus.MANUAL
    assert "other ports" in action.reason
    [after] = remediator.apply([action])
    assert after.status == ActionStatus.MANUAL
    perms = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]["IpPermissions"]
    assert perms


def test_kms_rotation_enabled(aws):
    kms = aws.client("kms", region_name=REGION)
    key_id = kms.create_key()["KeyMetadata"]["KeyId"]
    [action] = _run([finding("NRMKMSKey", key_id, "key_rotation_enabled", True, False)])
    assert action.verified_clean is True
    assert kms.get_key_rotation_status(KeyId=key_id)["KeyRotationEnabled"] is True


def test_cloudtrail_start_logging(aws):
    _bucket(aws, "trail-logs")
    ct = aws.client("cloudtrail", region_name=REGION)
    ct.create_trail(Name="main", S3BucketName="trail-logs")
    [action] = _run([finding("NRMCloudTrail", "main", "is_logging", True, False)])
    assert action.status == ActionStatus.APPLIED
    assert ct.get_trail_status(Name="main")["IsLogging"] is True


def test_rds_deletion_protection(aws):
    rds = aws.client("rds", region_name=REGION)
    rds.create_db_instance(
        DBInstanceIdentifier="db1",
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        MasterUsername="admin",
        MasterUserPassword="not-a-real-password",
        AllocatedStorage=20,
    )
    [action] = _run([finding("NRMRDSInstance", "db1", "deletion_protection", True, False)])
    assert action.status == ActionStatus.APPLIED
    assert action.verified_clean is True


def test_failed_call_is_recorded_not_raised(aws):
    [action] = _run([finding("NRMKMSKey", "missing-key", "key_rotation_enabled", True, False)])
    assert action.status == ActionStatus.FAILED
    assert action.error
    assert action.verified_clean is None


def test_manual_actions_are_never_applied(aws):
    [action] = _run([finding("NRMEBSVolume", "vol-1", "encrypted", True, False)])
    assert action.status == ActionStatus.MANUAL
    assert action.applied_at is None


def test_sg_revocations_all_traffic():
    perms = [
        {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []},
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
    ]
    revocable, blocking = sg_revocations(perms, "unrestricted_all_traffic_ingress")
    assert revocable == [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
    assert blocking == []
    revocable, blocking = sg_revocations(perms, "unrestricted_ssh_ingress")
    assert blocking == ["all traffic from 0.0.0.0/0"]
