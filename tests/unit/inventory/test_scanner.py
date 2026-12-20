import json

import boto3
import pytest
from moto import mock_aws

from driftfinder.core.config import InventoryConfig
from driftfinder.inventory.scanner import InventoryScanner
from driftfinder.models.enums import IaCTool
from driftfinder.models.nrm import NRMIAMPolicy, NRMKMSKey, NRMS3Bucket, NRMSecurityGroup

REGION = "eu-west-1"
POLICY = json.dumps(
    {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}
)
TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)


def _base(cls, resource_id, name=None):
    return cls(
        resource_id=resource_id,
        resource_name=name or resource_id,
        iac_tool=IaCTool.TERRAFORM,
        region=REGION,
    )


@pytest.fixture
def account():
    with mock_aws():
        session = boto3.Session(region_name=REGION)
        s3 = session.client("s3")
        for name in ("managed-bucket", "console-bucket"):
            s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": REGION})
        boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="other-region")

        ec2 = session.client("ec2", region_name=REGION)
        vpc = ec2.create_vpc(CidrBlock="10.1.0.0/16")["Vpc"]["VpcId"]
        managed_sg = ec2.create_security_group(GroupName="app", Description="d", VpcId=vpc)[
            "GroupId"
        ]
        console_sg = ec2.create_security_group(GroupName="adhoc", Description="d", VpcId=vpc)[
            "GroupId"
        ]
        volume = ec2.create_volume(AvailabilityZone=f"{REGION}a", Size=1)["VolumeId"]

        iam = session.client("iam")
        managed_arn = iam.create_policy(PolicyName="managed", PolicyDocument=POLICY)["Policy"][
            "Arn"
        ]
        iam.create_policy(PolicyName="console", PolicyDocument=POLICY)
        iam.create_role(RoleName="app-role", AssumeRolePolicyDocument=TRUST)
        iam.put_role_policy(RoleName="app-role", PolicyName="inline", PolicyDocument=POLICY)
        iam.create_role(
            RoleName="AWSServiceRoleForX",
            AssumeRolePolicyDocument=TRUST,
            Path="/aws-service-role/x.amazonaws.com/",
        )
        iam.put_role_policy(RoleName="AWSServiceRoleForX", PolicyName="svc", PolicyDocument=POLICY)

        kms = session.client("kms", region_name=REGION)
        managed_key = kms.create_key()["KeyMetadata"]["KeyId"]
        console_key = kms.create_key(Description="console key")["KeyMetadata"]["KeyId"]
        doomed = kms.create_key()["KeyMetadata"]["KeyId"]
        kms.schedule_key_deletion(KeyId=doomed, PendingWindowInDays=7)

        yield {
            "session": session,
            "vpc": vpc,
            "managed_sg": managed_sg,
            "console_sg": console_sg,
            "volume": volume,
            "managed_arn": managed_arn,
            "managed_key": managed_key,
            "console_key": console_key,
            "doomed": doomed,
        }


def _declared(account):
    return [
        _base(NRMS3Bucket, "managed-bucket"),
        _base(NRMSecurityGroup, account["managed_sg"]),
        _base(NRMIAMPolicy, account["managed_arn"], "managed"),
        _base(NRMKMSKey, account["managed_key"]),
    ]


def _ids(unmanaged, resource_type):
    return {u.resource_id for u in unmanaged if u.resource_type == resource_type}


def test_finds_unmanaged_resources_and_skips_defaults(account):
    scanner = InventoryScanner(account["session"], REGION, InventoryConfig(enabled=True))
    unmanaged, errors = scanner.find_unmanaged(_declared(account))

    assert errors == []
    assert _ids(unmanaged, "NRMS3Bucket") == {"console-bucket"}
    assert _ids(unmanaged, "NRMSecurityGroup") == {account["console_sg"]}
    assert _ids(unmanaged, "NRMEBSVolume") == {account["volume"]}
    assert _ids(unmanaged, "NRMVPC") == {account["vpc"]}
    assert _ids(unmanaged, "NRMKMSKey") == {account["console_key"]}
    policies = _ids(unmanaged, "NRMIAMPolicy")
    assert any(p.endswith(":policy/console") for p in policies)
    assert "app-role:inline" in policies
    assert "AWSServiceRoleForX:svc" not in policies
    assert not any(p.startswith("arn:aws:iam::aws:") for p in policies)
    assert all(u.region == REGION for u in unmanaged)


def test_defaults_can_be_included(account):
    config = InventoryConfig(
        enabled=True,
        include_default_vpcs=True,
        include_default_security_groups=True,
        include_service_linked_roles=True,
    )
    unmanaged, _ = InventoryScanner(account["session"], REGION, config).find_unmanaged(
        _declared(account)
    )
    vpcs = [u for u in unmanaged if u.resource_type == "NRMVPC"]
    assert any(v.details["is_default"] for v in vpcs)
    groups = [u for u in unmanaged if u.resource_type == "NRMSecurityGroup"]
    assert any(g.details["is_default"] for g in groups)
    assert "AWSServiceRoleForX:svc" in _ids(unmanaged, "NRMIAMPolicy")


def test_resource_types_filter_and_inline_policies_switch(account):
    config = InventoryConfig(
        enabled=True, resource_types=["NRMIAMPolicy"], include_inline_role_policies=False
    )
    unmanaged, _ = InventoryScanner(account["session"], REGION, config).find_unmanaged([])
    assert {u.resource_type for u in unmanaged} == {"NRMIAMPolicy"}
    assert all(u.details["kind"] == "managed" for u in unmanaged)


def test_listing_error_is_reported_and_other_types_continue(account, monkeypatch):
    scanner = InventoryScanner(account["session"], REGION, InventoryConfig(enabled=True))

    def boom():
        raise RuntimeError("AccessDenied")

    monkeypatch.setitem(scanner._listers, "NRMKMSKey", boom)
    unmanaged, errors = scanner.find_unmanaged(_declared(account))
    assert [e.resource_type for e in errors] == ["NRMKMSKey"]
    assert "AccessDenied" in errors[0].error
    assert _ids(unmanaged, "NRMS3Bucket") == {"console-bucket"}


def test_matches_declared_name_as_well_as_id(account):
    declared = [_base(NRMIAMPolicy, "some-other-id", "console")]
    config = InventoryConfig(enabled=True, resource_types=["NRMIAMPolicy"])
    unmanaged, _ = InventoryScanner(account["session"], REGION, config).find_unmanaged(declared)
    assert not any(p.endswith(":policy/console") for p in _ids(unmanaged, "NRMIAMPolicy"))


def test_unknown_resource_type_in_config_is_rejected():
    with pytest.raises(ValueError):
        InventoryConfig(resource_types=["NRMNope"])
