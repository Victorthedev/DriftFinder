import asyncio
import json
import sys
from types import SimpleNamespace

import boto3
import pytest
from moto import mock_aws

from driftfinder.mcp_server.tools import DriftFinderTools, ToolError
from tests.unit.ai.test_suggest import FakeOpenAI

REGION = "eu-west-1"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    with mock_aws():
        s3 = boto3.Session(region_name=REGION).client("s3")
        for name in ("app-bucket", "console-bucket"):
            s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": REGION})
        state = {
            "version": 4,
            "resources": [
                {
                    "mode": "managed",
                    "type": "aws_s3_bucket",
                    "name": "app",
                    "instances": [{"attributes": {"id": "app-bucket", "bucket": "app-bucket"}}],
                },
                {
                    "mode": "managed",
                    "type": "aws_s3_bucket_versioning",
                    "name": "app",
                    "instances": [
                        {
                            "attributes": {
                                "bucket": "app-bucket",
                                "versioning_configuration": [{"status": "Enabled"}],
                            }
                        }
                    ],
                },
            ],
        }
        (tmp_path / "terraform.tfstate").write_text(json.dumps(state))
        config = tmp_path / ".driftfinder.yml"
        config.write_text(
            f"iac_tool: terraform\nstate_file: {tmp_path / 'terraform.tfstate'}\n"
            f"aws_region: {REGION}\nai:\n  model: gpt-test\n"
        )
        yield SimpleNamespace(s3=s3, config=config, reports=tmp_path / "reports")


def _tools(env, **kwargs):
    return DriftFinderTools(config_path=str(env.config), reports_dir=str(env.reports), **kwargs)


def _versioning(env):
    return env.s3.get_bucket_versioning(Bucket="app-bucket").get("Status")


def test_run_scan_saves_report_and_returns_summary(env):
    tools = _tools(env)
    summary = tools.run_scan()
    assert summary["findings"] == 1
    assert summary["medium"] == 1
    assert summary["compliant"] is False
    assert "unmanaged" not in summary
    saved = json.loads(open(summary["report_path"]).read())
    assert saved["findings"][0]["property_path"] == "versioning_enabled"


def test_run_scan_with_inventory(env):
    summary = _tools(env).run_scan(inventory=True)
    assert summary["unmanaged"] == 1
    listed = _tools(env).list_findings()
    assert [u["resource_id"] for u in listed["unmanaged"]] == ["console-bucket"]


def test_list_findings_uses_last_or_latest_report(env):
    _tools(env).run_scan()
    fresh = _tools(env)
    listed = fresh.list_findings()
    assert listed["findings"][0]["index"] == 0
    assert listed["findings"][0]["resource_id"] == "app-bucket"
    assert fresh.list_findings(min_severity="high")["findings"] == []


def test_list_findings_without_report_is_an_error(env):
    with pytest.raises(ToolError):
        _tools(env).list_findings()


def test_explain_finding_without_ai_key(env):
    tools = _tools(env)
    tools.run_scan()
    explained = tools.explain_finding(0)
    assert "versioning_enabled" in explained["summary"]
    assert explained["ai_status"].startswith("not configured: set OPENAI_API_KEY")
    assert "ai" not in explained
    with pytest.raises(ToolError):
        tools.explain_finding(5)


def test_explain_finding_with_ai(env, monkeypatch):
    tools = _tools(env)
    tools.run_scan()
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    monkeypatch.setitem(sys.modules, "openai", SimpleNamespace(OpenAI=FakeOpenAI))
    explained = tools.explain_finding(0)
    assert explained["ai"]["risk"] == "risk 0"
    assert explained["ai_status"].startswith("ok")


def test_remediation_plan_is_a_dry_run(env):
    tools = _tools(env)
    tools.run_scan()
    plan = tools.remediation_plan()
    [action] = plan["actions"]
    assert action["status"] == "planned"
    assert action["api_call"] == "s3:PutBucketVersioning"
    assert _versioning(env) is None


def test_remediation_plan_respects_ignore_rules(env):
    tools = _tools(env)
    tools.run_scan()
    env.config.write_text(
        env.config.read_text()
        + "ignore:\n  - property: versioning_enabled\n    reason: Accepted for now\n"
    )
    plan = tools.remediation_plan(report_path=str(tools.last_report))
    assert plan["actions"] == []
    assert plan["suppressed"] == 1


def test_apply_is_disabled_without_allow_flag(env):
    tools = _tools(env)
    tools.run_scan()
    with pytest.raises(ToolError, match="--allow-remediation"):
        tools.apply_remediation(confirm=True)
    assert _versioning(env) is None


def test_apply_needs_explicit_confirm(env):
    tools = _tools(env, allow_remediation=True)
    tools.run_scan()
    with pytest.raises(ToolError, match="confirm: true"):
        tools.apply_remediation()
    assert _versioning(env) is None


def test_apply_with_confirm_fixes_and_logs(env):
    tools = _tools(env, allow_remediation=True)
    tools.run_scan()
    out = tools.apply_remediation(confirm=True)
    [action] = out["actions"]
    assert action["status"] == "applied"
    assert action["verified_clean"] is True
    assert _versioning(env) == "Enabled"
    assert json.loads(open(out["log_path"]).read())["mode"] == "apply"


def test_server_registers_tools(env):
    pytest.importorskip("mcp")
    from driftfinder.mcp_server.server import build_server

    names = {t.name for t in asyncio.run(build_server(_tools(env)).list_tools())}
    assert names == {"run_scan", "list_findings", "explain_finding", "remediation_plan"}
    allowed = build_server(_tools(env, allow_remediation=True))
    schemas = {t.name: t.input_schema for t in asyncio.run(allowed.list_tools())}
    assert "confirm" in schemas["apply_remediation"]["properties"]
    assert schemas["explain_finding"]["required"] == ["index"]
    assert set(schemas["run_scan"]["properties"]) == {"config_path", "inventory", "ai"}


def test_mcp_command_without_extra(monkeypatch):
    from click.testing import CliRunner

    from driftfinder.cli.commands.mcp import mcp_command

    monkeypatch.setitem(sys.modules, "mcp", None)
    monkeypatch.setitem(sys.modules, "mcp.server", None)
    monkeypatch.setitem(sys.modules, "mcp.server.mcpserver", None)
    monkeypatch.setitem(sys.modules, "mcp.server.fastmcp", None)
    run = CliRunner().invoke(mcp_command, [])
    assert run.exit_code == 2
    assert "pip install 'driftfinder[mcp]'" in run.output
