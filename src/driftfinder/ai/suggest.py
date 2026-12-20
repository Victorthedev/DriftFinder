import importlib
import json
import logging
import os
from typing import Any, Protocol

from driftfinder.core.config import AIConfig
from driftfinder.models.enums import Severity
from driftfinder.models.findings import AISuggestion, DriftFinding, ScanResult
from driftfinder.utils.redact import REDACTED, is_sensitive_key, redact, scrub_account_ids

logger = logging.getLogger(__name__)

API_KEY_ENV = {"openai": "OPENAI_API_KEY", "anthropic": "ANTHROPIC_API_KEY"}
CUSTOM_SERVER_KEY_ENV = "DRIFTFINDER_AI_API_KEY"
LOCAL_SERVER_KEY = "not-needed"

_SEVERITY_RANK = {Severity.CRITICAL: 4, Severity.HIGH: 3, Severity.MEDIUM: 2, Severity.LOW: 1}
_OPENAI_NON_CHAT = (
    "embedding",
    "tts",
    "whisper",
    "dall-e",
    "image",
    "audio",
    "realtime",
    "moderation",
    "transcribe",
    "search",
    "sora",
    "davinci",
    "babbage",
    "computer-use",
)

SYSTEM_PROMPT = """You help cloud engineers understand infrastructure drift on AWS.
Drift means the live AWS value of a security setting differs from the value the
infrastructure as code (IaC) declares. You receive a JSON list of findings. Each
finding has an id, the DriftFinder resource type (for example NRMS3Bucket), the
property, the declared value, the live value, the severity, the drift type and any
CIS AWS Foundations Benchmark v3.0.0 controls.

For every finding return:
- risk: two or three plain sentences on what the live value exposes and why it matters.
- iac_fix: the change to make in the IaC so the code matches the live value, for
  when the live change was intended. Name the Terraform, CloudFormation or Pulumi
  setting where you can.
- live_fix: how to put the live resource back to the declared value, for when the
  change was not intended. Prefer an AWS CLI command or console step.

Do not invent resource names or account details; use placeholders such as
<bucket-name>. Reply with JSON only, in this shape:
{"suggestions": [{"id": 0, "risk": "...", "iac_fix": "...", "live_fix": "..."}]}"""


class AIUnavailableError(Exception):
    pass


class Provider(Protocol):
    name: str
    model: str

    def complete(self, system: str, user: str) -> str: ...


class OpenAIProvider:
    name = "openai"

    def __init__(self, model: str, timeout: float, base_url: str | None = None) -> None:
        self.model = model
        self._client = _client("openai", timeout, base_url)

    def complete(self, system: str, user: str) -> str:
        resp = self._client.chat.completions.create(
            model=self.model,
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            response_format={"type": "json_object"},
        )
        content = resp.choices[0].message.content
        if not content:
            raise AIUnavailableError("the model returned an empty reply")
        return str(content)


class AnthropicProvider:
    name = "anthropic"

    def __init__(self, model: str, timeout: float, base_url: str | None = None) -> None:
        self.model = model
        self._client = _client("anthropic", timeout, base_url)

    def complete(self, system: str, user: str) -> str:
        resp = self._client.messages.create(
            model=self.model,
            max_tokens=16000,
            system=system,
            messages=[{"role": "user", "content": user}],
        )
        if resp.stop_reason == "refusal":
            raise AIUnavailableError("the model declined the request")
        text = "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")
        if not text:
            raise AIUnavailableError("the model returned an empty reply")
        return text


_PROVIDERS: dict[str, type[OpenAIProvider] | type[AnthropicProvider]] = {
    "openai": OpenAIProvider,
    "anthropic": AnthropicProvider,
}


def _api_key(provider: str, base_url: str | None) -> str:
    if base_url:
        return os.environ.get(CUSTOM_SERVER_KEY_ENV, "").strip() or LOCAL_SERVER_KEY
    env = API_KEY_ENV[provider]
    key = os.environ.get(env, "").strip()
    if not key:
        raise AIUnavailableError(f"{env} is not set")
    return key


def _client(provider: str, timeout: float, base_url: str | None) -> Any:
    key = _api_key(provider, base_url)
    try:
        module = importlib.import_module(provider)
    except ImportError as exc:
        raise AIUnavailableError(
            f"the {provider} package is not installed (pip install 'driftfinder[ai]')"
        ) from exc
    factory = module.OpenAI if provider == "openai" else module.Anthropic
    kwargs: dict[str, Any] = {"api_key": key, "timeout": timeout, "max_retries": 1}
    if base_url:
        kwargs["base_url"] = base_url
    return factory(**kwargs)


def no_model_message(provider: str) -> str:
    return (
        "no AI model is set. Pass --ai-model or set ai.model in .driftfinder.yml. "
        f"Run 'driftfinder ai-models --ai-provider {provider}' to see the models you can use"
    )


def build_provider(config: AIConfig) -> Provider:
    if not config.model:
        raise AIUnavailableError(no_model_message(config.provider))
    return _PROVIDERS[config.provider](config.model, config.timeout_seconds, config.base_url)


def list_models(config: AIConfig) -> list[str]:
    client = _client(config.provider, config.timeout_seconds, config.base_url)
    try:
        models = list(client.models.list())
    except Exception as exc:
        raise AIUnavailableError(
            f"could not list {config.provider} models ({type(exc).__name__})"
        ) from exc
    if config.provider == "openai":
        models.sort(key=lambda m: getattr(m, "created", 0) or 0, reverse=True)
    ids = [str(m.id) for m in models]
    if config.provider == "openai" and not config.base_url:
        ids = [i for i in ids if not any(part in i for part in _OPENAI_NON_CHAT)]
    return ids


def finding_payload(finding: DriftFinding) -> dict[str, Any]:
    declared: Any = finding.declared_value
    live: Any = finding.actual_value
    if is_sensitive_key(finding.property_path):
        declared = REDACTED if declared is not None else None
        live = REDACTED if live is not None else None
    payload = {
        "resource_type": finding.resource_type,
        "property": finding.property_path,
        "declared_value": declared,
        "live_value": live,
        "severity": str(finding.severity),
        "drift_type": str(finding.drift_type),
        "cis_controls": list(finding.cis_controls),
    }
    scrubbed: dict[str, Any] = scrub_account_ids(redact(payload))
    return scrubbed


def select_findings(findings: list[DriftFinding], limit: int) -> list[DriftFinding]:
    ranked = sorted(findings, key=lambda f: _SEVERITY_RANK.get(f.severity, 0), reverse=True)
    return ranked[:limit]


def suggest(
    findings: list[DriftFinding], config: AIConfig, provider: Provider | None = None
) -> tuple[list[AISuggestion], str]:
    if not findings:
        return [], "ok: no findings to explain"
    selected = select_findings(findings, config.max_findings)
    if not selected:
        return [], "unavailable: max_findings is 0"

    try:
        active = provider or build_provider(config)
    except AIUnavailableError as exc:
        return [], f"unavailable: {exc}"
    except Exception as exc:
        return (
            [],
            f"unavailable: could not start the {config.provider} client ({type(exc).__name__})",
        )

    request = json.dumps(
        {"findings": [{"id": i, **finding_payload(f)} for i, f in enumerate(selected)]},
        default=str,
    )
    try:
        reply = json.loads(_strip_fences(active.complete(SYSTEM_PROMPT, request)))
        items = reply["suggestions"] if isinstance(reply, dict) else reply
    except AIUnavailableError as exc:
        return [], f"unavailable: {exc}"
    except Exception as exc:
        logger.warning("AI request failed: %s", type(exc).__name__)
        return [], f"unavailable: the {active.name} request failed ({type(exc).__name__})"

    suggestions: list[AISuggestion] = []
    for item in items if isinstance(items, list) else []:
        try:
            finding = selected[int(item["id"])]
            suggestions.append(
                AISuggestion(
                    resource_type=finding.resource_type,
                    resource_id=finding.resource_id,
                    property_path=finding.property_path,
                    risk=str(item["risk"]),
                    iac_fix=str(item["iac_fix"]),
                    live_fix=str(item["live_fix"]),
                    provider=active.name,
                    model=active.model,
                )
            )
        except (KeyError, IndexError, TypeError, ValueError):
            continue

    status = (
        f"ok: {len(suggestions)} of {len(findings)} finding(s) explained by "
        f"{active.name} {active.model}"
    )
    if len(selected) < len(findings):
        status += f" (capped at max_findings={config.max_findings})"
    return suggestions, status


def enrich_result(
    result: ScanResult, config: AIConfig, provider: Provider | None = None
) -> ScanResult:
    suggestions, status = suggest(list(result.findings), config, provider)
    return result.model_copy(update={"ai_suggestions": suggestions, "ai_status": status})


def _strip_fences(text: str) -> str:
    stripped = text.strip()
    if stripped.startswith("```"):
        stripped = stripped.split("\n", 1)[1] if "\n" in stripped else ""
        if stripped.rstrip().endswith("```"):
            stripped = stripped.rstrip()[:-3]
    return stripped.strip()
