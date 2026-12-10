import json
from datetime import UTC, datetime
from types import SimpleNamespace

from click.testing import CliRunner

from driftfinder.cli.commands.scan import scan_command
from driftfinder.core.ignore import IgnoreRule, apply_ignore_rules
from driftfinder.models.enums import Severity
from driftfinder.models.findings import ScanResult
from tests.unit.remediation.helpers import finding

SSH = finding(
    "NRMSecurityGroup", "sg-123", "unrestricted_ssh_ingress", False, True, Severity.CRITICAL
)


def _result():
    raw = ScanResult(
        findings=[SSH],
        scan_timestamp=datetime.now(tz=UTC),
        iac_tool="terraform",
        state_source="terraform.tfstate",
        resources_scanned=1,
        resources_with_drift=1,
        compliant=False,
        scan_duration_seconds=0.1,
    )
    rules = [
        IgnoreRule(reason="Bastion host, approved in CHG-42", resource_id="sg-*"),
        IgnoreRule(name="stale", reason="old", resource_type="NRMKMSKey", expires="2020-01-01"),
    ]
    return apply_ignore_rules(raw, rules)


def _invoke(tmp_path, monkeypatch, result):
    config = tmp_path / ".driftfinder.yml"
    config.write_text("iac_tool: terraform\nstate_file: terraform.tfstate\noutput_format: both\n")
    monkeypatch.setattr(
        "driftfinder.cli.commands.scan.DriftFinderEngine",
        lambda cfg: SimpleNamespace(scan=lambda: result),
    )
    output = tmp_path / "report"
    run = CliRunner().invoke(scan_command, ["--config", str(config), "--output", str(output)])
    return run, output


def test_suppressed_findings_do_not_fail_the_scan(tmp_path, monkeypatch):
    run, output = _invoke(tmp_path, monkeypatch, _result())
    assert run.exit_code == 0
    assert "Suppressed         : 1" in run.output
    assert "stale expired on 2020-01-01" in run.output
    saved = json.loads(output.with_suffix(".json").read_text())
    assert saved["findings"] == []
    assert saved["critical_count"] == 0
    assert saved["suppressed"][0]["reason"] == "Bastion host, approved in CHG-42"
    assert saved["suppressed"][0]["finding"]["resource_id"] == "sg-123"
    assert saved["warnings"]
    html = output.with_suffix(".html").read_text()
    assert "Suppressed findings (1)" in html
    assert "Bastion host, approved in CHG-42" in html
    assert "stale expired" in html
