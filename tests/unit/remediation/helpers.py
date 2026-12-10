from datetime import UTC, datetime

from driftfinder.models.enums import DriftType, Severity
from driftfinder.models.findings import DriftFinding


def finding(
    resource_type: str,
    resource_id: str,
    prop: str,
    declared: object,
    actual: object,
    severity: Severity = Severity.HIGH,
    drift_type: DriftType = DriftType.MODIFIED,
) -> DriftFinding:
    return DriftFinding(
        resource_type=resource_type,
        resource_id=resource_id,
        resource_name=resource_id,
        iac_tool="terraform",
        property_path=prop,
        declared_value=declared,
        actual_value=actual,
        drift_type=drift_type,
        severity=severity,
        cis_controls=[],
        detected_at=datetime.now(tz=UTC),
    )
