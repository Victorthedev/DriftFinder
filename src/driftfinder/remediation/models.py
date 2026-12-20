from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel

from driftfinder.models.enums import Severity


class ActionStatus(StrEnum):
    PLANNED = "planned"
    MANUAL = "manual"
    APPLIED = "applied"
    FAILED = "failed"
    DECLINED = "declined"


class RemediationAction(BaseModel):
    resource_type: str
    resource_id: str
    resource_name: str
    iac_tool: str
    property_path: str
    severity: Severity
    live_value: Any
    target_value: Any
    api_call: str | None = None
    detail: str | None = None
    status: ActionStatus
    reason: str | None = None
    error: str | None = None
    planned_at: datetime
    applied_at: datetime | None = None
    verified_at: datetime | None = None
    verified_clean: bool | None = None

    @property
    def resource_key(self) -> tuple[str, str]:
        return self.resource_type, self.resource_id


class RemediationLog(BaseModel):
    mode: str
    region: str
    source: str
    started_at: datetime
    finished_at: datetime | None = None
    actions: list[RemediationAction]
