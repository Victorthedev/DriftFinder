import json
import logging
from pathlib import Path
from typing import Any

from driftfinder.models.findings import EXTENSION_FIELDS, ScanResult

logger = logging.getLogger(__name__)


def write_json(result: ScanResult, output_path: str) -> None:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = report_payload(result)
    path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    logger.info("JSON report written to %s", path)


def report_payload(result: ScanResult) -> dict[str, Any]:
    payload = result.model_dump(mode="json")
    for field in EXTENSION_FIELDS:
        if payload.get(field) in (None, [], {}):
            payload.pop(field, None)
    return payload


def as_json_string(result: ScanResult) -> str:
    payload = report_payload(result)
    return json.dumps(payload, indent=2, default=str)
