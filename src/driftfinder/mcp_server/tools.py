import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from driftfinder.ai.suggest import API_KEY_ENV, enrich_result, suggest
from driftfinder.core.config import CONFIG_FILE_NAME, AIConfig, DriftFinderConfig
from driftfinder.core.engine import DriftFinderEngine
from driftfinder.core.ignore import apply_ignore_rules
from driftfinder.models.enums import Severity
from driftfinder.models.findings import DriftFinding, ScanResult
from driftfinder.remediation import (
    ActionStatus,
    RemediationAction,
    RemediationLog,
    Remediator,
    plan_remediation,
    write_log,
)
from driftfinder.reporters.json_reporter import write_json
from driftfinder.runtime.client import AWSRuntimeQuerier
from driftfinder.utils.redact import redact

_SEVERITY_RANK = {Severity.CRITICAL: 4, Severity.HIGH: 3, Severity.MEDIUM: 2, Severity.LOW: 1}


class ToolError(Exception):
    pass


class DriftFinderTools:
    """State and tool functions behind the DriftFinder MCP server."""

    def __init__(
        self,
        config_path: str = CONFIG_FILE_NAME,
        reports_dir: str = "drift-reports",
        allow_remediation: bool = False,
    ) -> None:
        self.config_path = config_path
        self.reports_dir = Path(reports_dir)
        self.allow_remediation = allow_remediation
        self.last_report: Path | None = None

    def run_scan(
        self, config_path: str | None = None, inventory: bool = False, ai: bool = False
    ) -> dict[str, Any]:
        config = self._config(config_path)
        if inventory:
            config = config.model_copy(
                update={"inventory": config.inventory.model_copy(update={"enabled": True})}
            )
        result = DriftFinderEngine(config).scan()
        if ai:
            result = enrich_result(result, config.ai)

        stamp = datetime.now(tz=UTC).strftime("%Y%m%dT%H%M%S%fZ")
        path = self.reports_dir / f"driftfinder-mcp-{stamp}.json"
        write_json(result, str(path))
        self.last_report = path

        summary: dict[str, Any] = {
            "report_path": str(path),
            "resources_scanned": result.resources_scanned,
            "resources_with_drift": result.resources_with_drift,
            "findings": len(result.findings),
            "critical": result.critical_count,
            "high": result.high_count,
            "medium": result.medium_count,
            "low": result.low_count,
            "compliant": result.compliant,
            "suppressed": len(result.suppressed),
            "scan_errors": [e.model_dump() for e in result.scan_errors],
            "warnings": list(result.warnings),
        }
        if result.unmanaged is not None:
            summary["unmanaged"] = len(result.unmanaged)
        if result.ai_status is not None:
            summary["ai_status"] = result.ai_status
        return summary

    def list_findings(
        self,
        report_path: str | None = None,
        min_severity: str | None = None,
        include_suppressed: bool = False,
    ) -> dict[str, Any]:
        path, result = self._report(report_path)
        threshold = _SEVERITY_RANK[Severity(min_severity.upper())] if min_severity else 0
        findings = [
            {"index": i, **_finding_dict(f)}
            for i, f in enumerate(result.findings)
            if _SEVERITY_RANK.get(f.severity, 0) >= threshold
        ]
        payload: dict[str, Any] = {"report_path": str(path), "findings": findings}
        if include_suppressed:
            payload["suppressed"] = [
                {**_finding_dict(s.finding), "rule": s.rule, "reason": s.reason}
                for s in result.suppressed
            ]
        if result.unmanaged is not None:
            payload["unmanaged"] = [u.model_dump(mode="json") for u in result.unmanaged]
        return payload

    def explain_finding(self, index: int, report_path: str | None = None) -> dict[str, Any]:
        path, result = self._report(report_path)
        if not 0 <= index < len(result.findings):
            raise ToolError(
                f"No finding with index {index}. The report has {len(result.findings)}."
            )
        finding = result.findings[index]
        explanation: dict[str, Any] = {
            "report_path": str(path),
            "finding": _finding_dict(finding),
            "summary": _static_summary(finding),
        }

        for saved in result.ai_suggestions:
            if (saved.resource_id, saved.property_path) == (
                finding.resource_id,
                finding.property_path,
            ):
                explanation["ai"] = saved.model_dump(mode="json")
                explanation["ai_status"] = "ok: from the saved report"
                return explanation

        ai_config = self._ai_config()
        if os.environ.get(API_KEY_ENV[ai_config.provider], "").strip():
            suggestions, status = suggest([finding], ai_config)
            explanation["ai_status"] = status
            if suggestions:
                explanation["ai"] = suggestions[0].model_dump(mode="json")
        else:
            explanation["ai_status"] = (
                f"not configured: set {API_KEY_ENV[ai_config.provider]} to add AI suggestions"
            )
        return explanation

    def remediation_plan(self, report_path: str | None = None) -> dict[str, Any]:
        path, result, config = self._remediation_inputs(report_path)
        actions = plan_remediation(list(result.findings))
        if any(a.status == ActionStatus.PLANNED for a in actions):
            actions = self._remediator(config).refine(actions)
        return {
            "report_path": str(path),
            "mode": "dry-run",
            "suppressed": len(result.suppressed),
            "actions": _actions(actions),
        }

    def apply_remediation(
        self, report_path: str | None = None, confirm: bool = False
    ) -> dict[str, Any]:
        if not self.allow_remediation:
            raise ToolError(
                "Remediation is disabled. Restart the server with --allow-remediation to enable it."
            )
        if confirm is not True:
            raise ToolError(
                "Applying remediation changes live AWS resources. Call again with confirm: true."
            )
        path, result, config = self._remediation_inputs(report_path)
        started_at = datetime.now(tz=UTC)
        actions = plan_remediation(list(result.findings), now=started_at)
        if any(a.status == ActionStatus.PLANNED for a in actions):
            remediator = self._remediator(config)
            actions = remediator.verify(remediator.apply(remediator.refine(actions)))

        log_path = self.reports_dir / f"remediation-{started_at.strftime('%Y%m%dT%H%M%S%fZ')}.json"
        write_log(
            RemediationLog(
                mode="apply",
                region=config.aws_region,
                source=str(path),
                started_at=started_at,
                finished_at=datetime.now(tz=UTC),
                actions=actions,
            ),
            str(log_path),
        )
        return {"report_path": str(path), "log_path": str(log_path), "actions": _actions(actions)}

    def _config(self, config_path: str | None = None) -> DriftFinderConfig:
        path = config_path or self.config_path
        if not Path(path).exists():
            raise ToolError(f"No config file at '{path}'. Run 'driftfinder init' first.")
        return DriftFinderConfig.from_file(path)

    def _ai_config(self) -> AIConfig:
        try:
            return self._config().ai
        except Exception:
            return AIConfig()

    def _report(self, report_path: str | None) -> tuple[Path, ScanResult]:
        path = Path(report_path) if report_path else self.last_report or self._latest_report()
        if path is None or not path.exists():
            raise ToolError("No scan report found. Run run_scan first or pass report_path.")
        data = json.loads(path.read_text(encoding="utf-8"))
        return path, ScanResult.model_validate(data)

    def _latest_report(self) -> Path | None:
        if not self.reports_dir.is_dir():
            return None
        reports = sorted(
            self.reports_dir.glob("driftfinder-mcp-*.json"), key=lambda p: p.stat().st_mtime
        )
        return reports[-1] if reports else None

    def _remediation_inputs(
        self, report_path: str | None
    ) -> tuple[Path, ScanResult, DriftFinderConfig]:
        path, result = self._report(report_path)
        config = self._config()
        return path, apply_ignore_rules(result, config.ignore), config

    def _remediator(self, config: DriftFinderConfig) -> Remediator:
        return Remediator(AWSRuntimeQuerier(region=config.aws_region, profile=config.aws_profile))


def _finding_dict(finding: DriftFinding) -> dict[str, Any]:
    data: dict[str, Any] = redact(finding.model_dump(mode="json"))
    return data


def _actions(actions: list[RemediationAction]) -> list[dict[str, Any]]:
    return [redact(a.model_dump(mode="json")) for a in actions]


def _static_summary(finding: DriftFinding) -> str:
    controls = ", ".join(finding.cis_controls) or "no CIS v3.0.0 control"
    description = finding.cis_description or "No description available."
    return (
        f"{finding.severity} drift on {finding.resource_type} {finding.resource_id}: "
        f"{finding.property_path} is declared as {finding.declared_value!r} in IaC but is "
        f"{finding.actual_value!r} in AWS. {description} ({controls})."
    )
