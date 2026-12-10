import json
import sys
from types import SimpleNamespace

import pytest

from driftfinder.ai.suggest import (
    AnthropicProvider,
    OpenAIProvider,
    enrich_result,
    finding_payload,
    suggest,
)
from driftfinder.core.config import AIConfig
from driftfinder.models.enums import Severity
from tests.unit.cli.test_scan_inventory import _result
from tests.unit.remediation.helpers import finding

SSH = finding(
    "NRMSecurityGroup", "sg-123", "unrestricted_ssh_ingress", False, True, Severity.CRITICAL
)
VERSIONING = finding("NRMS3Bucket", "secret-bucket", "versioning_enabled", True, False)


def _reply(n):
    return json.dumps(
        {
            "suggestions": [
                {"id": i, "risk": f"risk {i}", "iac_fix": f"iac {i}", "live_fix": f"live {i}"}
                for i in range(n)
            ]
        }
    )


class FakeProvider:
    name = "fake"
    model = "fake-1"

    def __init__(self, reply=None, error=None):
        self.reply = reply
        self.error = error
        self.calls = []

    def complete(self, system, user):
        self.calls.append((system, user))
        if self.error:
            raise self.error
        return self.reply


@pytest.fixture(autouse=True)
def no_keys(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)


def test_payload_sends_only_the_minimum():
    arn_finding = finding(
        "NRMIAMPolicy",
        "arn:aws:iam::123456789012:policy/p",
        "policy_document_hash",
        "arn:aws:iam::123456789012:role/x",
        "AKIAABCDEFGHIJKLMNOP",
    )
    payload = finding_payload(arn_finding)
    assert set(payload) == {
        "resource_type",
        "property",
        "declared_value",
        "live_value",
        "severity",
        "drift_type",
        "cis_controls",
    }
    text = json.dumps(payload)
    assert "123456789012" not in text
    assert "AKIAABCDEFGHIJKLMNOP" not in text
    assert "policy/p" not in text


def test_payload_redacts_sensitive_properties():
    payload = finding_payload(finding("NRMRDSInstance", "db", "master_password", "a", "b"))
    assert payload["declared_value"] == "[redacted]"
    assert payload["live_value"] == "[redacted]"


def test_suggestions_are_mapped_to_findings():
    provider = FakeProvider(_reply(2))
    suggestions, status = suggest([VERSIONING, SSH], AIConfig(), provider)
    assert status.startswith("ok: 2 of 2")
    by_property = {s.property_path: s for s in suggestions}
    assert by_property["unrestricted_ssh_ingress"].risk == "risk 0"
    assert by_property["unrestricted_ssh_ingress"].resource_id == "sg-123"
    assert by_property["versioning_enabled"].live_fix == "live 1"
    sent = provider.calls[0][1]
    assert "sg-123" not in sent
    assert "secret-bucket" not in sent


def test_cap_sends_highest_severity_first():
    provider = FakeProvider(_reply(1))
    suggestions, status = suggest([VERSIONING, SSH], AIConfig(max_findings=1), provider)
    assert [s.property_path for s in suggestions] == ["unrestricted_ssh_ingress"]
    assert "capped at max_findings=1" in status
    assert len(json.loads(provider.calls[0][1])["findings"]) == 1


def test_zero_cap_sends_nothing():
    provider = FakeProvider(_reply(1))
    suggestions, status = suggest([SSH], AIConfig(max_findings=0), provider)
    assert suggestions == []
    assert status.startswith("unavailable")
    assert provider.calls == []


def test_no_findings_makes_no_call():
    provider = FakeProvider(_reply(0))
    assert suggest([], AIConfig(), provider) == ([], "ok: no findings to explain")
    assert provider.calls == []


@pytest.mark.parametrize(
    "provider",
    [FakeProvider(error=RuntimeError("boom")), FakeProvider(reply="not json")],
)
def test_provider_errors_are_reported_not_raised(provider):
    suggestions, status = suggest([SSH], AIConfig(), provider)
    assert suggestions == []
    assert status.startswith("unavailable")


def test_fenced_json_reply_is_accepted():
    suggestions, _ = suggest([SSH], AIConfig(), FakeProvider("```json\n" + _reply(1) + "\n```"))
    assert len(suggestions) == 1


@pytest.mark.parametrize(
    "provider,env", [("openai", "OPENAI_API_KEY"), ("anthropic", "ANTHROPIC_API_KEY")]
)
def test_missing_key_is_unavailable(provider, env):
    suggestions, status = suggest([SSH], AIConfig(provider=provider))
    assert suggestions == []
    assert status == f"unavailable: {env} is not set"


@pytest.mark.parametrize(
    "provider,env", [("openai", "OPENAI_API_KEY"), ("anthropic", "ANTHROPIC_API_KEY")]
)
def test_missing_extra_is_unavailable(monkeypatch, provider, env):
    monkeypatch.setenv(env, "test-key")
    monkeypatch.setitem(sys.modules, provider, None)
    _, status = suggest([SSH], AIConfig(provider=provider))
    assert "not installed" in status


class FakeOpenAI:
    instances = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.requests = []
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))
        FakeOpenAI.instances.append(self)

    def _create(self, **kwargs):
        self.requests.append(kwargs)
        message = SimpleNamespace(content=_reply(1))
        return SimpleNamespace(choices=[SimpleNamespace(message=message)])


def test_openai_provider_uses_env_key_and_json_mode(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-not-real-key-123456")
    monkeypatch.setitem(sys.modules, "openai", SimpleNamespace(OpenAI=FakeOpenAI))
    FakeOpenAI.instances.clear()
    suggestions, status = suggest([SSH], AIConfig())
    assert len(suggestions) == 1
    assert "openai gpt-5-mini" in status
    client = FakeOpenAI.instances[0]
    assert client.kwargs["api_key"] == "sk-test-not-real-key-123456"
    request = client.requests[0]
    assert request["model"] == "gpt-5-mini"
    assert request["response_format"] == {"type": "json_object"}
    assert "sk-test" not in json.dumps(request["messages"])


class FakeAnthropic:
    instances = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.calls = []
        self.stop_reason = "end_turn"
        self.messages = SimpleNamespace(create=lambda **kw: self._create("messages", kw))
        self.beta = SimpleNamespace(
            messages=SimpleNamespace(create=lambda **kw: self._create("beta", kw))
        )
        FakeAnthropic.instances.append(self)

    def _create(self, kind, kwargs):
        self.calls.append((kind, kwargs))
        return SimpleNamespace(
            stop_reason=self.stop_reason,
            content=[
                SimpleNamespace(type="thinking", thinking=""),
                SimpleNamespace(type="text", text=_reply(1)),
            ],
        )


@pytest.fixture
def fake_anthropic(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setitem(sys.modules, "anthropic", SimpleNamespace(Anthropic=FakeAnthropic))
    FakeAnthropic.instances.clear()
    return FakeAnthropic


def test_anthropic_default_model_uses_fallbacks_and_low_effort(fake_anthropic):
    suggestions, status = suggest([SSH], AIConfig(provider="anthropic"))
    assert len(suggestions) == 1
    assert "anthropic claude-opus-5-5" in status
    kind, request = fake_anthropic.instances[0].calls[0]
    assert kind == "beta"
    assert request["model"] == "claude-opus-5-5"
    assert request["fallbacks"] == "default"
    assert request["betas"] == ["server-side-fallback-2026-07-01"]
    assert request["output_config"] == {"effort": "low"}


def test_anthropic_older_model_uses_plain_request(fake_anthropic):
    suggest([SSH], AIConfig(provider="anthropic", model="claude-haiku-4-5"))
    kind, request = fake_anthropic.instances[0].calls[0]
    assert kind == "messages"
    assert "output_config" not in request
    assert "fallbacks" not in request


def test_anthropic_refusal_is_unavailable(fake_anthropic):
    provider = AnthropicProvider("claude-opus-5-5", 10)
    provider._client.stop_reason = "refusal"
    suggestions, status = suggest([SSH], AIConfig(provider="anthropic"), provider)
    assert suggestions == []
    assert "declined" in status


def test_enrich_result_sets_fields():
    result = _result()
    enriched = enrich_result(
        result.model_copy(update={"findings": [SSH]}), AIConfig(), FakeProvider(_reply(1))
    )
    assert enriched.ai_status.startswith("ok")
    assert enriched.ai_suggestions[0].resource_id == "sg-123"


def test_provider_classes_need_a_key():
    from driftfinder.ai.suggest import AIUnavailableError

    with pytest.raises(AIUnavailableError):
        OpenAIProvider("gpt-5-mini", 10)
