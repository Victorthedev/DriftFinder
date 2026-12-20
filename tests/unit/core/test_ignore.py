from datetime import UTC, date, datetime

import pytest
from pydantic import ValidationError

from driftfinder.core.config import DriftFinderConfig
from driftfinder.core.ignore import IgnoreRule, apply_ignore_rules
from driftfinder.models.enums import Severity
from driftfinder.models.findings import ScanError, ScanResult, UnmanagedResource
from tests.unit.remediation.helpers import finding

TODAY = date(2026, 12, 10)

SSH = finding(
    "NRMSecurityGroup", "sg-123", "unrestricted_ssh_ingress", False, True, Severity.CRITICAL
)
VERSIONING = finding("NRMS3Bucket", "logs-prod", "versioning_enabled", True, False)
RETENTION = finding("NRMRDSInstance", "db-1", "backup_retention_days", 7, 14, Severity.MEDIUM)
CONSOLE_VOLUME = UnmanagedResource(
    resource_type="NRMEBSVolume", resource_id="vol-1", resource_name="root", region="eu-west-1"
)


def _result(findings, unmanaged=None, errors=()):
    return ScanResult(
        findings=findings,
        scan_timestamp=datetime.now(tz=UTC),
        iac_tool="terraform",
        state_source="s",
        resources_scanned=3,
        resources_with_drift=len({f.resource_id for f in findings}),
        compliant=not findings,
        scan_duration_seconds=0.1,
        unmanaged=unmanaged,
        scan_errors=list(errors),
    )


def _rule(**kwargs):
    kwargs.setdefault("reason", "known change")
    return IgnoreRule.model_validate(kwargs)


def test_no_rules_returns_result_unchanged():
    result = _result([SSH])
    assert apply_ignore_rules(result, [], TODAY) is result


@pytest.mark.parametrize(
    "rule",
    [
        {"resource_type": "NRMS3Bucket"},
        {"resource_type": "NRMS3*"},
        {"resource_id": "logs-*"},
        {"resource_name": "logs-prod"},
        {"property": "versioning_*"},
        {"resource_id": "logs-prod", "property": "versioning_enabled", "value": False},
    ],
)
def test_rule_matches(rule):
    out = apply_ignore_rules(_result([SSH, VERSIONING]), [_rule(**rule)], TODAY)
    assert out.findings == [SSH]
    assert [s.finding for s in out.suppressed] == [VERSIONING]
    assert out.suppressed[0].reason == "known change"
    assert out.suppressed[0].rule == "ignore rule #1"
    assert out.resources_with_drift == 1


def test_value_must_match_live_value():
    out = apply_ignore_rules(
        _result([VERSIONING]), [_rule(property="versioning_enabled", value=True)], TODAY
    )
    assert out.findings == [VERSIONING]


def test_numeric_value_matches():
    out = apply_ignore_rules(
        _result([RETENTION]), [_rule(property="backup_retention_days", value=14)], TODAY
    )
    assert out.findings == []


def test_null_value_is_a_real_match_condition():
    deleted = finding("NRMS3Bucket", "b", "encryption_algorithm", "AES256", None)
    out = apply_ignore_rules(
        _result([deleted, VERSIONING]), [_rule(resource_type="NRMS3Bucket", value=None)], TODAY
    )
    assert out.findings == [VERSIONING]


def test_all_suppressed_makes_scan_compliant_unless_errors():
    rule = [_rule(resource_type="*")]
    assert apply_ignore_rules(_result([SSH]), rule, TODAY).compliant is True
    error = ScanError(resource_type="NRMKMSKey", resource_id="k", error="x")
    assert apply_ignore_rules(_result([SSH], errors=[error]), rule, TODAY).compliant is False


def test_counts_exclude_suppressed():
    out = apply_ignore_rules(_result([SSH, VERSIONING]), [_rule(resource_id="sg-*")], TODAY)
    assert out.critical_count == 0
    assert out.high_count == 1


def test_expired_rule_warns_and_does_not_apply():
    rule = _rule(name="old", resource_id="sg-123", expires=date(2026, 12, 9))
    out = apply_ignore_rules(_result([SSH]), [rule], TODAY)
    assert out.findings == [SSH]
    assert out.suppressed == []
    assert out.warnings == ["old expired on 2026-12-09 and no longer applies (known change)"]


def test_rule_still_applies_on_expiry_day():
    rule = _rule(resource_id="sg-123", expires=TODAY)
    assert apply_ignore_rules(_result([SSH]), [rule], TODAY).findings == []


def test_first_matching_rule_is_recorded():
    rules = [_rule(name="a", reason="first", resource_id="sg-*"), _rule(resource_type="*")]
    out = apply_ignore_rules(_result([SSH]), rules, TODAY)
    assert (out.suppressed[0].rule, out.suppressed[0].reason) == ("a", "first")


def test_unmanaged_resources_are_suppressed_by_resource_rules_only():
    result = _result([], unmanaged=[CONSOLE_VOLUME])
    by_type = apply_ignore_rules(result, [_rule(resource_type="NRMEBSVolume")], TODAY)
    assert by_type.unmanaged == []
    assert by_type.suppressed_unmanaged[0].resource == CONSOLE_VOLUME

    by_property = apply_ignore_rules(
        result, [_rule(resource_type="NRMEBSVolume", property="encrypted")], TODAY
    )
    assert by_property.unmanaged == [CONSOLE_VOLUME]


def test_unmanaged_none_stays_none():
    out = apply_ignore_rules(_result([SSH]), [_rule(resource_type="*")], TODAY)
    assert out.unmanaged is None


@pytest.mark.parametrize(
    "data",
    [
        {"resource_type": "NRMS3Bucket"},
        {"resource_type": "NRMS3Bucket", "reason": "   "},
        {"reason": "no matcher"},
        {"reason": "typo", "resource_typ": "NRMS3Bucket"},
    ],
)
def test_invalid_rules_are_rejected(data):
    with pytest.raises(ValidationError):
        IgnoreRule.model_validate(data)


def test_rules_load_from_config_file(tmp_path):
    path = tmp_path / ".driftfinder.yml"
    path.write_text(
        "iac_tool: terraform\n"
        "state_file: terraform.tfstate\n"
        "ignore:\n"
        "  - resource_type: NRMRDSInstance\n"
        "    property: backup_retention_days\n"
        "    reason: Retention is managed by the DBA team\n"
        "    expires: 2027-03-31\n"
    )
    config = DriftFinderConfig.from_file(str(path))
    [rule] = config.ignore
    assert rule.property_path == "backup_retention_days"
    assert rule.expires == date(2027, 3, 31)


def test_config_without_ignore_has_no_rules(tmp_path):
    path = tmp_path / ".driftfinder.yml"
    path.write_text("iac_tool: terraform\nstate_file: terraform.tfstate\n")
    assert DriftFinderConfig.from_file(str(path)).ignore == []
