import json
from pathlib import Path

from driftfinder.remediation.executor import Remediator
from driftfinder.remediation.models import ActionStatus, RemediationAction, RemediationLog
from driftfinder.remediation.planner import ALLOWLIST, plan_remediation
from driftfinder.utils.redact import redact


def write_log(log: RemediationLog, output_path: str) -> None:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = redact(log.model_dump(mode="json"))
    path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")


__all__ = [
    "ALLOWLIST",
    "ActionStatus",
    "RemediationAction",
    "RemediationLog",
    "Remediator",
    "plan_remediation",
    "write_log",
]
