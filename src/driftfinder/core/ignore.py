import logging
from datetime import UTC, date, datetime
from fnmatch import fnmatchcase
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from driftfinder.models.findings import (
    DriftFinding,
    ScanResult,
    SuppressedFinding,
    SuppressedUnmanaged,
    UnmanagedResource,
)

logger = logging.getLogger(__name__)

_MATCHERS = ("resource_type", "resource_id", "resource_name", "property_path")


class IgnoreRule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)

    reason: str
    name: str | None = None
    resource_type: str | None = None
    resource_id: str | None = None
    resource_name: str | None = None
    property_path: str | None = Field(default=None, alias="property")
    value: Any = None
    expires: date | None = None

    @field_validator("reason")
    @classmethod
    def reason_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("an ignore rule needs a reason")
        return value.strip()

    @model_validator(mode="after")
    def has_a_matcher(self) -> "IgnoreRule":
        if all(getattr(self, field) is None for field in _MATCHERS):
            raise ValueError(
                "an ignore rule must set at least one of resource_type, resource_id, "
                "resource_name or property"
            )
        return self

    @property
    def has_value(self) -> bool:
        return "value" in self.model_fields_set

    def is_expired(self, today: date) -> bool:
        return self.expires is not None and today > self.expires

    def label(self, index: int) -> str:
        return self.name or f"ignore rule #{index}"

    def matches_finding(self, finding: DriftFinding) -> bool:
        if not self._matches_resource(
            finding.resource_type, finding.resource_id, finding.resource_name
        ):
            return False
        if self.property_path is not None and not fnmatchcase(
            finding.property_path, self.property_path
        ):
            return False
        if self.has_value and not _same_value(self.value, finding.actual_value):
            return False
        return True

    def matches_unmanaged(self, resource: UnmanagedResource) -> bool:
        if self.property_path not in (None, "*") or self.has_value:
            return False
        return self._matches_resource(
            resource.resource_type, resource.resource_id, resource.resource_name
        )

    def _matches_resource(self, resource_type: str, resource_id: str, resource_name: str) -> bool:
        return (
            _glob(resource_type, self.resource_type)
            and _glob(resource_id, self.resource_id)
            and _glob(resource_name, self.resource_name)
        )


def _glob(value: str, pattern: str | None) -> bool:
    return pattern is None or fnmatchcase(value, pattern)


def _same_value(expected: Any, actual: Any) -> bool:
    if expected == actual:
        return True
    if isinstance(expected, bool) or isinstance(actual, bool):
        return False
    return str(expected) == str(actual)


def apply_ignore_rules(
    result: ScanResult, rules: list[IgnoreRule], today: date | None = None
) -> ScanResult:
    if not rules:
        return result
    today = today or datetime.now(tz=UTC).date()

    warnings = list(result.warnings)
    active: list[tuple[str, IgnoreRule]] = []
    for index, rule in enumerate(rules, start=1):
        label = rule.label(index)
        if rule.is_expired(today):
            message = f"{label} expired on {rule.expires} and no longer applies ({rule.reason})"
            logger.warning(message)
            warnings.append(message)
        else:
            active.append((label, rule))

    kept: list[DriftFinding] = []
    suppressed = list(result.suppressed)
    for finding in result.findings:
        match = next(((lbl, r) for lbl, r in active if r.matches_finding(finding)), None)
        if match is None:
            kept.append(finding)
        else:
            suppressed.append(
                SuppressedFinding(finding=finding, rule=match[0], reason=match[1].reason)
            )

    unmanaged = result.unmanaged
    suppressed_unmanaged = list(result.suppressed_unmanaged)
    if unmanaged is not None:
        still: list[UnmanagedResource] = []
        for resource in unmanaged:
            match = next(((lbl, r) for lbl, r in active if r.matches_unmanaged(resource)), None)
            if match is None:
                still.append(resource)
            else:
                suppressed_unmanaged.append(
                    SuppressedUnmanaged(resource=resource, rule=match[0], reason=match[1].reason)
                )
        unmanaged = still

    return result.model_copy(
        update={
            "findings": kept,
            "suppressed": suppressed,
            "unmanaged": unmanaged,
            "suppressed_unmanaged": suppressed_unmanaged,
            "warnings": warnings,
            "resources_with_drift": len({f.resource_id for f in kept}),
            "compliant": not kept and not result.scan_errors,
        }
    )
