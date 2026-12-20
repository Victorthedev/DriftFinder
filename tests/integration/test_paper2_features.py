import json

import boto3
from moto import mock_aws

from driftfinder.core.config import DriftFinderConfig
from driftfinder.core.engine import DriftFinderEngine
from driftfinder.core.ignore import IgnoreRule
from driftfinder.models.enums import IaCTool

REGION = "eu-west-1"


def _state(tmp_path, *buckets):
    tfstate = {
        "version": 4,
        "resources": [
            {
                "mode": "managed",
                "type": "aws_s3_bucket",
                "name": name.replace("-", "_"),
                "instances": [{"attributes": {"id": name, "bucket": name, "region": REGION}}],
            }
            for name in buckets
        ]
        + [
            {
                "mode": "managed",
                "type": "aws_s3_bucket_versioning",
                "name": name.replace("-", "_"),
                "instances": [
                    {
                        "attributes": {
                            "bucket": name,
                            "versioning_configuration": [{"status": "Enabled"}],
                        }
                    }
                ],
            }
            for name in buckets
        ],
    }
    path = tmp_path / "terraform.tfstate"
    path.write_text(json.dumps(tfstate))
    return DriftFinderConfig(iac_tool=IaCTool.TERRAFORM, state_file=str(path), aws_region=REGION)


def _buckets(*names):
    s3 = boto3.Session(region_name=REGION).client("s3")
    for name in names:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": REGION})


@mock_aws
def test_inventory_reports_console_bucket_without_changing_drift(tmp_path):
    _buckets("declared-bucket", "console-bucket")
    base = _state(tmp_path, "declared-bucket")

    plain = DriftFinderEngine(base).scan()
    assert plain.unmanaged is None

    config = base.model_copy(
        update={"inventory": base.inventory.model_copy(update={"enabled": True})}
    )
    result = DriftFinderEngine(config).scan()
    buckets = [u.resource_id for u in result.unmanaged if u.resource_type == "NRMS3Bucket"]
    assert buckets == ["console-bucket"]
    assert len(result.findings) == len(plain.findings)
    assert result.resources_with_drift == plain.resources_with_drift
    assert result.compliant == plain.compliant


@mock_aws
def test_ignore_rules_suppress_drift_and_unmanaged_end_to_end(tmp_path):
    _buckets("declared-bucket", "console-bucket")
    base = _state(tmp_path, "declared-bucket")
    plain = DriftFinderEngine(base).scan()
    assert [f.property_path for f in plain.findings] == ["versioning_enabled"]

    config = base.model_copy(
        update={
            "inventory": base.inventory.model_copy(update={"enabled": True}),
            "ignore": [
                IgnoreRule(property="versioning_enabled", reason="Versioning off for a test"),
                IgnoreRule(resource_id="console-*", reason="Owned by the data team"),
            ],
        }
    )
    result = DriftFinderEngine(config).scan()
    assert result.findings == []
    assert result.compliant is True
    assert result.resources_with_drift == 0
    assert [s.finding.property_path for s in result.suppressed] == ["versioning_enabled"]
    assert [s.resource.resource_id for s in result.suppressed_unmanaged] == ["console-bucket"]
