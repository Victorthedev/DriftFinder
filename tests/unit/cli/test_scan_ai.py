import json
import sys
from types import SimpleNamespace

import pytest

from driftfinder.models.enums import Severity
from tests.unit.ai.test_suggest import FakeOpenAI
from tests.unit.cli.test_scan_inventory import _invoke, _result
from tests.unit.remediation.helpers import finding

SSH = finding(
    "NRMSecurityGroup", "sg-123", "unrestricted_ssh_ingress", False, True, Severity.CRITICAL
)


@pytest.fixture(autouse=True)
def no_keys(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)


def _drift():
    return _result().model_copy(update={"findings": [SSH], "compliant": False})


def test_no_ai_flag_makes_no_ai_call(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "openai", None)
    run, output, _ = _invoke(tmp_path, monkeypatch, _drift())
    assert "AI suggestions" not in run.output
    saved = json.loads(output.with_suffix(".json").read_text())
    assert "ai_suggestions" not in saved
    assert "ai_status" not in saved


def test_missing_key_keeps_scan_result_and_exit_code(tmp_path, monkeypatch):
    run, output, _ = _invoke(tmp_path, monkeypatch, _drift(), "--ai", "--ai-model", "gpt-test")
    assert run.exit_code == 1
    assert "AI suggestions unavailable: OPENAI_API_KEY is not set" in run.output
    saved = json.loads(output.with_suffix(".json").read_text())
    assert saved["ai_status"] == "unavailable: OPENAI_API_KEY is not set"
    assert saved["critical_count"] == 1


def test_ai_suggestions_in_console_json_and_html(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    monkeypatch.setitem(sys.modules, "openai", SimpleNamespace(OpenAI=FakeOpenAI))
    FakeOpenAI.instances.clear()
    run, output, config = _invoke(
        tmp_path, monkeypatch, _drift(), "--ai", "--ai-model", "gpt-test", "--ai-max-findings", "5"
    )
    assert run.exit_code == 1
    assert config.ai.model == "gpt-test"
    assert config.ai.max_findings == 5
    assert "Risk        : risk 0" in run.output
    assert FakeOpenAI.instances[0].requests[0]["model"] == "gpt-test"
    saved = json.loads(output.with_suffix(".json").read_text())
    assert saved["ai_suggestions"][0]["iac_fix"] == "iac 0"
    assert saved["ai_suggestions"][0]["resource_id"] == "sg-123"
    html = output.with_suffix(".html").read_text()
    assert "AI suggestions" in html
    assert "live 0" in html


def test_missing_model_says_how_to_choose_one(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    run, output, _ = _invoke(tmp_path, monkeypatch, _drift(), "--ai")
    assert run.exit_code == 1
    assert "no AI model is set" in run.output
    assert "driftfinder ai-models --ai-provider openai" in run.output
    saved = json.loads(output.with_suffix(".json").read_text())
    assert saved["ai_status"].startswith("unavailable: no AI model is set")
    assert saved["critical_count"] == 1
