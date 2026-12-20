import sys
from types import SimpleNamespace

import pytest
import yaml
from click.testing import CliRunner

from driftfinder.ai.suggest import AIUnavailableError, build_provider, list_models
from driftfinder.cli.main import cli
from driftfinder.core.config import AIConfig

OPENAI_MODELS = [
    SimpleNamespace(id="gpt-old", created=1),
    SimpleNamespace(id="text-embedding-3-small", created=5),
    SimpleNamespace(id="gpt-new", created=9),
    SimpleNamespace(id="whisper-1", created=3),
    SimpleNamespace(id="dall-e-3", created=4),
    SimpleNamespace(id="gpt-4o-mini-tts", created=8),
]
ANTHROPIC_MODELS = [SimpleNamespace(id="claude-b"), SimpleNamespace(id="claude-a")]


class FakeClient:
    instances: list["FakeClient"] = []
    models_to_return: list[SimpleNamespace] = []
    fail = False

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.models = SimpleNamespace(list=self._list)
        FakeClient.instances.append(self)

    def _list(self):
        if FakeClient.fail:
            raise ConnectionError("down")
        return iter(FakeClient.models_to_return)


@pytest.fixture(autouse=True)
def fakes(monkeypatch):
    for env in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "DRIFTFINDER_AI_API_KEY"):
        monkeypatch.delenv(env, raising=False)
    monkeypatch.setitem(sys.modules, "openai", SimpleNamespace(OpenAI=FakeClient))
    monkeypatch.setitem(sys.modules, "anthropic", SimpleNamespace(Anthropic=FakeClient))
    FakeClient.instances.clear()
    FakeClient.models_to_return = OPENAI_MODELS
    FakeClient.fail = False


def test_openai_list_keeps_chat_models_newest_first(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    assert list_models(AIConfig()) == ["gpt-new", "gpt-old"]


def test_anthropic_list_keeps_api_order(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    FakeClient.models_to_return = ANTHROPIC_MODELS
    assert list_models(AIConfig(provider="anthropic")) == ["claude-b", "claude-a"]


def test_custom_server_lists_everything_and_never_gets_the_openai_key(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-real-key")
    models = list_models(AIConfig(base_url="http://localhost:11434/v1"))
    assert "whisper-1" in models
    client = FakeClient.instances[0]
    assert client.kwargs["base_url"] == "http://localhost:11434/v1"
    assert client.kwargs["api_key"] == "not-needed"


def test_custom_server_uses_its_own_key(monkeypatch):
    monkeypatch.setenv("DRIFTFINDER_AI_API_KEY", "server-key")
    list_models(AIConfig(base_url="https://example.test/v1"))
    assert FakeClient.instances[0].kwargs["api_key"] == "server-key"


def test_list_needs_a_key():
    with pytest.raises(AIUnavailableError, match="OPENAI_API_KEY is not set"):
        list_models(AIConfig())


def test_list_failure_is_reported(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    FakeClient.fail = True
    with pytest.raises(AIUnavailableError, match="could not list openai models"):
        list_models(AIConfig())


def test_no_model_has_no_default():
    with pytest.raises(AIUnavailableError, match="no AI model is set"):
        build_provider(AIConfig(provider="anthropic"))


def test_ai_models_command_prints_models(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    run = CliRunner().invoke(cli, ["ai-models", "--ai-provider", "openai"])
    assert run.exit_code == 0
    assert run.stdout.splitlines() == ["gpt-new", "gpt-old"]
    assert "--ai-model" in run.stderr


def test_ai_models_command_reads_config(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".driftfinder.yml").write_text(
        yaml.dump(
            {
                "iac_tool": "terraform",
                "state_file": "terraform.tfstate",
                "ai": {"provider": "openai", "base_url": "http://localhost:11434/v1"},
            }
        )
    )
    run = CliRunner().invoke(cli, ["ai-models"])
    assert run.exit_code == 0
    assert FakeClient.instances[0].kwargs["base_url"] == "http://localhost:11434/v1"


def test_ai_models_command_without_key_exits_2(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    run = CliRunner().invoke(cli, ["ai-models", "--ai-provider", "anthropic"])
    assert run.exit_code == 2
    assert "ANTHROPIC_API_KEY is not set" in run.stderr


def _init(tmp_path, answers):
    base = "terraform\nterraform.tfstate\neu-west-1\n\nCRITICAL\nboth\n"
    run = CliRunner().invoke(
        cli, ["init", "--config", str(tmp_path / "c.yml")], input=base + answers
    )
    return run, yaml.safe_load((tmp_path / "c.yml").read_text())


def test_init_picks_a_model_from_the_list(monkeypatch, tmp_path):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    run, data = _init(tmp_path, "y\nopenai\n\n2\n")
    assert run.exit_code == 0, run.output
    assert "1. gpt-new" in run.output
    assert data["ai"] == {"provider": "openai", "model": "gpt-old"}


def test_init_accepts_a_typed_model_when_listing_fails(tmp_path):
    run, data = _init(tmp_path, "y\nanthropic\nclaude-typed\n")
    assert run.exit_code == 0, run.output
    assert "Could not list models" in run.output
    assert data["ai"] == {"provider": "anthropic", "model": "claude-typed"}


def test_init_saves_a_local_server(tmp_path):
    run, data = _init(tmp_path, "y\nopenai\nhttp://localhost:11434/v1\nllama3\n")
    assert run.exit_code == 0, run.output
    assert data["ai"] == {
        "provider": "openai",
        "model": "llama3",
        "base_url": "http://localhost:11434/v1",
    }


def test_init_without_ai_writes_no_ai_section(tmp_path):
    run, data = _init(tmp_path, "n\n")
    assert run.exit_code == 0, run.output
    assert "ai" not in data
