import json
from datetime import UTC, datetime

import boto3
import pytest
from click.testing import CliRunner
from moto import mock_aws

from driftfinder.cli.commands.remediate import remediate_command
from driftfinder.models.findings import ScanResult
from driftfinder.reporters.json_reporter import write_json
from tests.unit.remediation.helpers import finding

REGION = "eu-west-1"


@pytest.fixture
def bucket():
    with mock_aws():
        s3 = boto3.Session(region_name=REGION).client("s3")
        s3.create_bucket(Bucket="bkt", CreateBucketConfiguration={"LocationConstraint": REGION})
        yield s3


def _report(tmp_path, findings):
    result = ScanResult(
        findings=findings,
        scan_timestamp=datetime.now(tz=UTC),
        iac_tool="terraform",
        state_source="terraform.tfstate",
        resources_scanned=1,
        resources_with_drift=1 if findings else 0,
        compliant=not findings,
        scan_duration_seconds=0.1,
    )
    path = tmp_path / "report.json"
    write_json(result, str(path))
    return path


def _invoke(tmp_path, report, *extra, answer=None):
    log = tmp_path / "log.json"
    run = CliRunner().invoke(
        remediate_command,
        [
            "--config",
            str(tmp_path / "missing.yml"),
            "--report",
            str(report),
            "--region",
            REGION,
            "--log",
            str(log),
            *extra,
        ],
        input=answer,
    )
    return run, log


PAB = finding("NRMS3Bucket", "bkt", "public_access_block_enabled", True, False)
EBS = finding("NRMEBSVolume", "vol-1", "encrypted", True, False)


def _pab_set(s3):
    try:
        cfg = s3.get_public_access_block(Bucket="bkt")["PublicAccessBlockConfiguration"]
    except s3.exceptions.ClientError:
        return False
    return all(cfg.values())


def test_dry_run_makes_no_changes(tmp_path, bucket):
    run, log = _invoke(tmp_path, _report(tmp_path, [PAB]))
    assert run.exit_code == 1
    assert "dry run" in run.output
    assert "s3:PutPublicAccessBlock" in run.output
    assert not _pab_set(bucket)
    saved = json.loads(log.read_text())
    assert saved["mode"] == "dry-run"
    assert saved["actions"][0]["status"] == "planned"
    assert saved["actions"][0]["planned_at"]


def test_apply_with_yes_fixes_and_rescans(tmp_path, bucket):
    run, log = _invoke(tmp_path, _report(tmp_path, [PAB]), "--apply", "--yes")
    assert run.exit_code == 0, run.output
    assert _pab_set(bucket)
    assert "Clean after rescan: bkt" in run.output
    action = json.loads(log.read_text())["actions"][0]
    assert action["status"] == "applied"
    assert action["applied_at"]
    assert action["verified_clean"] is True


def test_apply_asks_and_declining_changes_nothing(tmp_path, bucket):
    run, log = _invoke(tmp_path, _report(tmp_path, [PAB]), "--apply", answer="n\n")
    assert run.exit_code == 1
    assert "No changes made" in run.output
    assert not _pab_set(bucket)
    assert json.loads(log.read_text())["actions"][0]["status"] == "declined"


def test_manual_fix_exits_one(tmp_path, bucket):
    run, log = _invoke(tmp_path, _report(tmp_path, [PAB, EBS]), "--apply", "--yes")
    assert run.exit_code == 1
    assert "Manual fix needed" in run.output
    assert _pab_set(bucket)


def test_nothing_to_do_exits_zero(tmp_path, bucket):
    run, log = _invoke(tmp_path, _report(tmp_path, []))
    assert run.exit_code == 0
    assert "Nothing to remediate" in run.output
    assert json.loads(log.read_text())["actions"] == []


def test_failed_change_exits_two(tmp_path, bucket):
    missing = finding("NRMS3Bucket", "no-such-bucket", "versioning_enabled", True, False)
    run, _ = _invoke(tmp_path, _report(tmp_path, [missing]), "--apply", "--yes")
    assert run.exit_code == 2


def test_secrets_are_redacted_in_output_and_log(tmp_path, bucket):
    leaky = finding("NRMS3Bucket", "bkt", "made_up", "password=hunter2", "x")
    run, log = _invoke(tmp_path, _report(tmp_path, [leaky]))
    assert "hunter2" not in run.output
    assert "hunter2" not in log.read_text()


def test_no_config_and_no_report_is_usage_error(tmp_path):
    run = CliRunner().invoke(remediate_command, ["--config", str(tmp_path / "none.yml")])
    assert run.exit_code == 2


def test_ignored_finding_is_never_remediated(tmp_path, bucket):
    config = tmp_path / "missing.yml"
    config.write_text(
        "iac_tool: terraform\n"
        "state_file: terraform.tfstate\n"
        "ignore:\n"
        "  - resource_id: bkt\n"
        "    property: public_access_block_enabled\n"
        "    reason: Public website bucket\n"
    )
    run, log = _invoke(tmp_path, _report(tmp_path, [PAB]), "--apply", "--yes")
    assert run.exit_code == 0
    assert "matched an ignore rule" in run.output
    assert not _pab_set(bucket)
    assert json.loads(log.read_text())["actions"] == []
