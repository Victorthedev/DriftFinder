import json
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from driftfinder.cli.commands.scan import scan_command
from driftfinder.models.findings import ScanError, ScanResult, UnmanagedResource
from driftfinder.reporters.html_reporter import render_html
from driftfinder.reporters.json_reporter import report_payload

UNMANAGED = UnmanagedResource(
    resource_type="NRMS3Bucket",
    resource_id="console-bucket",
    resource_name="console-bucket",
    region="eu-west-1",
)


def _result(unmanaged=None, inventory_errors=()):
    return ScanResult(
        findings=[],
        scan_timestamp=datetime.now(tz=UTC),
        iac_tool="terraform",
        state_source="terraform.tfstate",
        resources_scanned=1,
        resources_with_drift=0,
        compliant=True,
        scan_duration_seconds=0.1,
        unmanaged=unmanaged,
        inventory_errors=list(inventory_errors),
    )


def _invoke(tmp_path, monkeypatch, result, *extra):
    config = tmp_path / ".driftfinder.yml"
    config.write_text("iac_tool: terraform\nstate_file: terraform.tfstate\noutput_format: both\n")
    seen = {}

    def engine(cfg):
        seen["config"] = cfg
        return SimpleNamespace(scan=lambda: result)

    monkeypatch.setattr("driftfinder.cli.commands.scan.DriftFinderEngine", engine)
    output = tmp_path / "report"
    run = CliRunner().invoke(
        scan_command, ["--config", str(config), "--output", str(output), *extra]
    )
    return run, output, seen["config"]


def test_default_scan_does_not_enable_inventory_or_add_json_keys(tmp_path, monkeypatch):
    run, output, config = _invoke(tmp_path, monkeypatch, _result())
    assert run.exit_code == 0
    assert config.inventory.enabled is False
    saved = json.loads(output.with_suffix(".json").read_text())
    assert "unmanaged" not in saved
    assert "inventory_errors" not in saved
    assert "Unmanaged" not in run.output
    assert "Unmanaged resources" not in output.with_suffix(".html").read_text()


def test_inventory_flag_reports_without_changing_exit_code(tmp_path, monkeypatch):
    run, output, config = _invoke(tmp_path, monkeypatch, _result([UNMANAGED]), "--inventory")
    assert config.inventory.enabled is True
    assert run.exit_code == 0
    assert "Unmanaged resources: 1" in run.output
    assert "All resources comply" in run.output
    saved = json.loads(output.with_suffix(".json").read_text())
    assert saved["unmanaged"][0]["resource_id"] == "console-bucket"
    assert saved["compliant"] is True
    assert "console-bucket" in output.with_suffix(".html").read_text()


def test_fail_on_unmanaged_exits_one(tmp_path, monkeypatch):
    run, _, config = _invoke(tmp_path, monkeypatch, _result([UNMANAGED]), "--fail-on-unmanaged")
    assert config.inventory.enabled is True
    assert run.exit_code == 1


def test_fail_on_unmanaged_with_none_found_exits_zero(tmp_path, monkeypatch):
    run, _, _ = _invoke(tmp_path, monkeypatch, _result([]), "--fail-on-unmanaged")
    assert run.exit_code == 0


def test_report_only_never_exits_one_for_unmanaged(tmp_path, monkeypatch):
    run, _, _ = _invoke(
        tmp_path, monkeypatch, _result([UNMANAGED]), "--fail-on-unmanaged", "--mode", "report-only"
    )
    assert run.exit_code == 0


@pytest.mark.parametrize("flags,code", [(["--inventory"], 0), (["--fail-on-unmanaged"], 2)])
def test_incomplete_inventory(tmp_path, monkeypatch, flags, code):
    error = ScanError(resource_type="NRMKMSKey", resource_id="*", error="AccessDenied")
    run, _, _ = _invoke(tmp_path, monkeypatch, _result([], [error]), *flags)
    assert run.exit_code == code
    assert "Inventory incomplete" in run.output


def test_payload_and_html_unchanged_when_inventory_not_run():
    result = _result()
    assert set(report_payload(result)) == {
        "findings",
        "scan_timestamp",
        "iac_tool",
        "state_source",
        "resources_scanned",
        "resources_with_drift",
        "compliant",
        "scan_duration_seconds",
        "scan_errors",
        "critical_count",
        "high_count",
        "medium_count",
        "low_count",
    }
    assert "Unmanaged" not in render_html(result)
