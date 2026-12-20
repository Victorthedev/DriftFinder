from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, computed_field

from driftfinder.models.enums import DriftType, Severity


class DriftFinding(BaseModel):
    """
    A single detected drift instance.
    Formal tuple: f = (s, p, D(s)[p], A(s)[p], τ, σ, C)
    """

    model_config = ConfigDict(frozen=True)

    resource_type: str  # s  — NRM class name e.g. "NRMS3Bucket"
    resource_id: str  # s  — AWS resource identifier
    resource_name: str  # s  — human-readable name
    iac_tool: str  # terraform | cloudformation | pulumi
    property_path: str  # p  — NRM property name
    declared_value: Any  # D(s)[p] — value in IaC state
    actual_value: Any  # A(s)[p] — value observed in AWS
    drift_type: DriftType  # τ  — MODIFIED | DELETED | UNMANAGED
    severity: Severity  # σ  — CRITICAL | HIGH | MEDIUM | LOW
    cis_controls: list[str]  # C  — CIS control IDs e.g. ["2.1.1"]
    cis_description: str | None = None
    detected_at: datetime | None = None


class ScanError(BaseModel):
    model_config = ConfigDict(frozen=True)

    resource_type: str
    resource_id: str
    error: str


class UnmanagedResource(BaseModel):
    model_config = ConfigDict(frozen=True)

    resource_type: str
    resource_id: str
    resource_name: str
    region: str
    details: dict[str, Any] = {}


class SuppressedFinding(BaseModel):
    model_config = ConfigDict(frozen=True)

    finding: DriftFinding
    rule: str
    reason: str


class SuppressedUnmanaged(BaseModel):
    model_config = ConfigDict(frozen=True)

    resource: UnmanagedResource
    rule: str
    reason: str


class AISuggestion(BaseModel):
    model_config = ConfigDict(frozen=True)

    resource_type: str
    resource_id: str
    property_path: str
    risk: str
    iac_fix: str
    live_fix: str
    provider: str
    model: str


EXTENSION_FIELDS = (
    "unmanaged",
    "inventory_errors",
    "suppressed",
    "suppressed_unmanaged",
    "warnings",
    "ai_suggestions",
    "ai_status",
)


class ScanResult(BaseModel):
    """Complete result of one drift detection scan."""

    model_config = ConfigDict(frozen=True)

    findings: list[DriftFinding]
    scan_timestamp: datetime
    iac_tool: str
    state_source: str
    resources_scanned: int
    resources_with_drift: int
    compliant: bool
    scan_duration_seconds: float
    scan_errors: list[ScanError] = []
    unmanaged: list[UnmanagedResource] | None = None
    inventory_errors: list[ScanError] = []
    suppressed: list[SuppressedFinding] = []
    suppressed_unmanaged: list[SuppressedUnmanaged] = []
    warnings: list[str] = []
    ai_suggestions: list[AISuggestion] = []
    ai_status: str | None = None

    @computed_field  # type: ignore[misc]
    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @computed_field  # type: ignore[misc]
    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    @computed_field  # type: ignore[misc]
    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.MEDIUM)

    @computed_field  # type: ignore[misc]
    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.LOW)
