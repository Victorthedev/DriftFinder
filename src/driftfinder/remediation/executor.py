import logging
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from botocore.exceptions import ClientError

from driftfinder.models.enums import IaCTool
from driftfinder.models.nrm import NRM_TYPES
from driftfinder.remediation.models import ActionStatus, RemediationAction
from driftfinder.remediation.planner import S3_PUBLIC_ACCESS_FLAGS, SG_PORT_PROPERTIES
from driftfinder.utils.redact import redact_text

logger = logging.getLogger(__name__)

_OPEN_V4 = "0.0.0.0/0"
_OPEN_V6 = "::/0"

Handler = Callable[[str, list[RemediationAction]], str | None]


class Remediator:

    def __init__(self, runtime: Any) -> None:
        self.runtime = runtime
        self.region: str = runtime.region
        session = runtime.session
        self._s3 = session.client("s3")
        self._ec2 = session.client("ec2", region_name=self.region)
        self._rds = session.client("rds", region_name=self.region)
        self._ct = session.client("cloudtrail", region_name=self.region)
        self._kms = session.client("kms", region_name=self.region)
        self._handlers: dict[str, Handler] = {
            "s3:PutPublicAccessBlock": self._s3_public_access_block,
            "s3:PutBucketEncryption": self._s3_encryption,
            "s3:PutBucketVersioning": self._s3_versioning,
            "ec2:RevokeSecurityGroupIngress": self._sg_revoke,
            "rds:ModifyDBInstance": self._rds_deletion_protection,
            "cloudtrail:StartLogging": self._trail_start_logging,
            "cloudtrail:UpdateTrail": self._trail_log_validation,
            "kms:EnableKeyRotation": self._kms_rotation,
        }

    def refine(self, actions: list[RemediationAction]) -> list[RemediationAction]:
        refined: list[RemediationAction] = []
        for action in actions:
            if (
                action.status == ActionStatus.PLANNED
                and action.api_call == "ec2:RevokeSecurityGroupIngress"
            ):
                action = self._refine_sg(action)
            refined.append(action)
        return refined

    def apply(self, actions: list[RemediationAction]) -> list[RemediationAction]:
        groups: dict[tuple[str, str, str], list[int]] = {}
        for index, action in enumerate(actions):
            if action.status == ActionStatus.PLANNED and action.api_call:
                key = (action.resource_type, action.resource_id, action.api_call)
                groups.setdefault(key, []).append(index)

        result = list(actions)
        for (_, resource_id, api_call), indexes in groups.items():
            group = [result[i] for i in indexes]
            handler = self._handlers[api_call]
            update: dict[str, Any]
            try:
                manual_reason = handler(resource_id, group)
            except Exception as exc:
                logger.error("Remediation %s on %s failed: %s", api_call, resource_id, exc)
                update = {"status": ActionStatus.FAILED, "error": _error_text(exc)}
            else:
                if manual_reason:
                    update = {"status": ActionStatus.MANUAL, "reason": manual_reason}
                else:
                    update = {"status": ActionStatus.APPLIED}
            update["applied_at"] = datetime.now(tz=UTC)
            for i in indexes:
                result[i] = result[i].model_copy(update=update)
        return result

    def verify(self, actions: list[RemediationAction]) -> list[RemediationAction]:
        resources: dict[tuple[str, str], list[int]] = {}
        for index, action in enumerate(actions):
            if action.status == ActionStatus.APPLIED:
                resources.setdefault(action.resource_key, []).append(index)

        result = list(actions)
        for (resource_type, resource_id), indexes in resources.items():
            group = [result[i] for i in indexes]
            now = datetime.now(tz=UTC)
            try:
                actual = self.runtime.query(self._declared(resource_type, resource_id, group))
            except Exception as exc:
                logger.error("Rescan of %s %s failed: %s", resource_type, resource_id, exc)
                for i in indexes:
                    result[i] = result[i].model_copy(
                        update={
                            "verified_at": now,
                            "verified_clean": False,
                            "error": f"rescan failed: {_error_text(exc)}",
                        }
                    )
                continue
            for i in indexes:
                action = result[i]
                clean = getattr(actual, action.property_path, None) == action.target_value
                result[i] = action.model_copy(update={"verified_at": now, "verified_clean": clean})
        return result

    def _declared(
        self, resource_type: str, resource_id: str, actions: list[RemediationAction]
    ) -> Any:
        cls = NRM_TYPES[resource_type]
        return cls(
            resource_id=resource_id,
            resource_name=actions[0].resource_name,
            iac_tool=IaCTool(actions[0].iac_tool),
            region=self.region,
            **{a.property_path: a.target_value for a in actions},
        )

    def _refine_sg(self, action: RemediationAction) -> RemediationAction:
        try:
            permissions = self._sg_permissions(action.resource_id)
        except Exception as exc:
            return action.model_copy(
                update={
                    "status": ActionStatus.FAILED,
                    "error": f"could not read the security group: {_error_text(exc)}",
                }
            )
        revocable, blocking = sg_revocations(permissions, action.property_path)
        if blocking:
            return action.model_copy(
                update={
                    "status": ActionStatus.MANUAL,
                    "api_call": None,
                    "reason": "an open rule also covers other ports ("
                    + "; ".join(blocking)
                    + "); remove it by hand or through IaC",
                }
            )
        if not revocable:
            return action.model_copy(
                update={
                    "status": ActionStatus.MANUAL,
                    "api_call": None,
                    "reason": "no matching open rule was found in the live security group",
                }
            )
        rules = "; ".join(describe_permission(p) for p in revocable)
        return action.model_copy(update={"detail": f"Revoke {rules}"})

    def _sg_permissions(self, group_id: str) -> list[dict[str, Any]]:
        resp = self._ec2.describe_security_groups(GroupIds=[group_id])
        groups = resp.get("SecurityGroups", [])
        if not groups:
            return []
        permissions: list[dict[str, Any]] = groups[0].get("IpPermissions", [])
        return permissions

    def _s3_public_access_block(self, bucket: str, actions: list[RemediationAction]) -> None:
        try:
            current = self._s3.get_public_access_block(Bucket=bucket).get(
                "PublicAccessBlockConfiguration", {}
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchPublicAccessBlockConfiguration":
                raise
            current = {}
        config = {flag: bool(current.get(flag)) for flag in S3_PUBLIC_ACCESS_FLAGS.values()}
        for action in actions:
            if action.property_path == "public_access_block_enabled":
                config = dict.fromkeys(config, True)
            else:
                config[S3_PUBLIC_ACCESS_FLAGS[action.property_path]] = True
        self._s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=config)
        return None

    def _s3_encryption(self, bucket: str, actions: list[RemediationAction]) -> None:
        self._s3.put_bucket_encryption(
            Bucket=bucket,
            ServerSideEncryptionConfiguration={
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
            },
        )
        return None

    def _s3_versioning(self, bucket: str, actions: list[RemediationAction]) -> None:
        self._s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
        return None

    def _sg_revoke(self, group_id: str, actions: list[RemediationAction]) -> str | None:
        permissions = self._sg_permissions(group_id)
        to_revoke: list[dict[str, Any]] = []
        for action in actions:
            revocable, blocking = sg_revocations(permissions, action.property_path)
            if blocking:
                return "an open rule also covers other ports (" + "; ".join(blocking) + ")"
            to_revoke.extend(p for p in revocable if p not in to_revoke)
        if to_revoke:
            self._ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=to_revoke)
        return None

    def _rds_deletion_protection(self, db_id: str, actions: list[RemediationAction]) -> None:
        self._rds.modify_db_instance(
            DBInstanceIdentifier=db_id, DeletionProtection=True, ApplyImmediately=True
        )
        return None

    def _trail_start_logging(self, trail: str, actions: list[RemediationAction]) -> None:
        self._ct.start_logging(Name=trail)
        return None

    def _trail_log_validation(self, trail: str, actions: list[RemediationAction]) -> None:
        self._ct.update_trail(Name=trail, EnableLogFileValidation=True)
        return None

    def _kms_rotation(self, key_id: str, actions: list[RemediationAction]) -> None:
        self._kms.enable_key_rotation(KeyId=key_id)
        return None


def sg_revocations(
    permissions: list[dict[str, Any]], property_path: str
) -> tuple[list[dict[str, Any]], list[str]]:
    revocable: list[dict[str, Any]] = []
    blocking: list[str] = []
    port = SG_PORT_PROPERTIES.get(property_path)
    for permission in permissions:
        open_v4 = [r for r in permission.get("IpRanges", []) if r.get("CidrIp") == _OPEN_V4]
        open_v6 = [r for r in permission.get("Ipv6Ranges", []) if r.get("CidrIpv6") == _OPEN_V6]
        if not open_v4 and not open_v6:
            continue
        protocol = str(permission.get("IpProtocol", "")).lower()
        from_port = permission.get("FromPort")
        to_port = permission.get("ToPort")

        if port is None:
            if protocol == "-1":
                revocable.append(_open_permission(permission, open_v4, open_v6))
            continue

        if protocol == "tcp" and from_port == port and to_port == port:
            revocable.append(_open_permission(permission, open_v4, open_v6))
        elif protocol == "-1" or (
            protocol == "tcp"
            and from_port is not None
            and to_port is not None
            and from_port <= port <= to_port
        ):
            blocking.append(describe_permission(permission))
    return revocable, blocking


def _open_permission(
    permission: dict[str, Any], open_v4: list[dict[str, Any]], open_v6: list[dict[str, Any]]
) -> dict[str, Any]:
    result: dict[str, Any] = {"IpProtocol": permission.get("IpProtocol")}
    if "FromPort" in permission:
        result["FromPort"] = permission["FromPort"]
    if "ToPort" in permission:
        result["ToPort"] = permission["ToPort"]
    if open_v4:
        result["IpRanges"] = [{"CidrIp": _OPEN_V4}]
    if open_v6:
        result["Ipv6Ranges"] = [{"CidrIpv6": _OPEN_V6}]
    return result


def describe_permission(permission: dict[str, Any]) -> str:
    protocol = str(permission.get("IpProtocol", ""))
    if protocol == "-1":
        ports = "all traffic"
    else:
        ports = f"{protocol} {permission.get('FromPort')}-{permission.get('ToPort')}"
    sources = [r.get("CidrIp") for r in permission.get("IpRanges", [])] + [
        r.get("CidrIpv6") for r in permission.get("Ipv6Ranges", [])
    ]
    open_sources = [s for s in sources if s in (_OPEN_V4, _OPEN_V6)]
    return f"{ports} from {', '.join(str(s) for s in open_sources)}"


def _error_text(exc: Exception) -> str:
    return redact_text(f"{type(exc).__name__}: {exc}")
