import re
from typing import Any

REDACTED = "[redacted]"
ACCOUNT_PLACEHOLDER = "[account-id]"

_SENSITIVE_KEY = re.compile(
    r"(password|passwd|secret|token|credential|private[_-]?key|access[_-]?key|api[_-]?key)",
    re.IGNORECASE,
)

_SECRET_VALUE_PATTERNS = (
    re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"),
    re.compile(
        r"(?i)((?:password|passwd|secret|token|api[_-]?key)\s*[\"']?\s*[:=]\s*[\"']?)[^\s\"',}]+"
    ),
)

_ACCOUNT_ID = re.compile(r"(?<!\d)\d{12}(?!\d)")


def is_sensitive_key(key: str) -> bool:
    return bool(_SENSITIVE_KEY.search(key))


def redact_text(text: str) -> str:
    for pattern in _SECRET_VALUE_PATTERNS:
        if pattern.groups:
            text = pattern.sub(lambda m: f"{m.group(1)}{REDACTED}", text)
        else:
            text = pattern.sub(REDACTED, text)
    return text


def redact(value: Any, key: str | None = None) -> Any:
    if key is not None and is_sensitive_key(key) and value not in (None, "", True, False):
        return REDACTED
    if isinstance(value, dict):
        return {k: redact(v, str(k)) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [redact(v) for v in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def scrub_account_ids(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: scrub_account_ids(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [scrub_account_ids(v) for v in value]
    if isinstance(value, str):
        return _ACCOUNT_ID.sub(ACCOUNT_PLACEHOLDER, value)
    return value
