import logging
from collections.abc import Callable, Iterable, Iterator
from typing import Any

from botocore.exceptions import ClientError

from driftfinder.core.config import InventoryConfig
from driftfinder.models.findings import ScanError, UnmanagedResource
from driftfinder.models.nrm import NRM_TYPES, NRMResource

logger = logging.getLogger(__name__)

_SERVICE_ROLE_PATHS = ("/aws-service-role/", "/aws-reserved/")
_GONE_KEY_STATES = ("PendingDeletion", "PendingReplicaDeletion")


class LiveResource:
    __slots__ = ("resource_type", "resource_id", "resource_name", "identifiers", "details")

    def __init__(
        self,
        resource_type: str,
        resource_id: str,
        resource_name: str,
        identifiers: Iterable[str],
        details: dict[str, Any] | None = None,
    ) -> None:
        self.resource_type = resource_type
        self.resource_id = resource_id
        self.resource_name = resource_name
        self.identifiers = {i for i in identifiers if i}
        self.details = details or {}


class InventoryScanner:
    """Lists live resources of the supported types and reports the ones no IaC source declares."""

    def __init__(self, session: Any, region: str, config: InventoryConfig) -> None:
        self.region = region
        self.config = config
        self._s3 = session.client("s3")
        self._ec2 = session.client("ec2", region_name=region)
        self._iam = session.client("iam")
        self._rds = session.client("rds", region_name=region)
        self._ct = session.client("cloudtrail", region_name=region)
        self._kms = session.client("kms", region_name=region)
        self._listers: dict[str, Callable[[], Iterator[LiveResource]]] = {
            "NRMS3Bucket": self._s3_buckets,
            "NRMSecurityGroup": self._security_groups,
            "NRMIAMPolicy": self._iam_policies,
            "NRMRDSInstance": self._rds_instances,
            "NRMEBSVolume": self._ebs_volumes,
            "NRMCloudTrail": self._trails,
            "NRMVPC": self._vpcs,
            "NRMKMSKey": self._kms_keys,
        }

    def find_unmanaged(
        self, declared: Iterable[NRMResource]
    ) -> tuple[list[UnmanagedResource], list[ScanError]]:
        known: dict[str, set[str]] = {name: set() for name in NRM_TYPES}
        for resource in declared:
            ids = known.setdefault(type(resource).__name__, set())
            ids.add(resource.resource_id)
            ids.add(resource.resource_name)

        unmanaged: list[UnmanagedResource] = []
        errors: list[ScanError] = []
        for resource_type in self.config.resource_types or list(self._listers):
            try:
                live = list(self._listers[resource_type]())
            except Exception as exc:
                logger.error("Inventory of %s failed: %s", resource_type, exc)
                errors.append(
                    ScanError(
                        resource_type=resource_type,
                        resource_id="*",
                        error=f"{type(exc).__name__}: {exc}",
                    )
                )
                continue
            for item in live:
                if item.identifiers & known[resource_type]:
                    continue
                unmanaged.append(
                    UnmanagedResource(
                        resource_type=resource_type,
                        resource_id=item.resource_id,
                        resource_name=item.resource_name,
                        region=self.region,
                        details=item.details,
                    )
                )
        return unmanaged, errors

    def _s3_buckets(self) -> Iterator[LiveResource]:
        for bucket in self._s3.list_buckets().get("Buckets", []):
            name = bucket["Name"]
            if _bucket_region(self._s3, name) != self.region:
                continue
            yield LiveResource("NRMS3Bucket", name, name, [name, f"arn:aws:s3:::{name}"], {})

    def _security_groups(self) -> Iterator[LiveResource]:
        paginator = self._ec2.get_paginator("describe_security_groups")
        for page in paginator.paginate():
            for group in page.get("SecurityGroups", []):
                is_default = group.get("GroupName") == "default"
                if is_default and not self.config.include_default_security_groups:
                    continue
                group_id = group["GroupId"]
                yield LiveResource(
                    "NRMSecurityGroup",
                    group_id,
                    group.get("GroupName", group_id),
                    [group_id, group.get("SecurityGroupArn", "")],
                    {"vpc_id": group.get("VpcId"), "is_default": is_default},
                )

    def _iam_policies(self) -> Iterator[LiveResource]:
        scope = "All" if self.config.include_aws_managed_policies else "Local"
        paginator = self._iam.get_paginator("list_policies")
        for page in paginator.paginate(Scope=scope):
            for policy in page.get("Policies", []):
                arn = policy["Arn"]
                yield LiveResource(
                    "NRMIAMPolicy",
                    arn,
                    policy.get("PolicyName", arn),
                    [arn, policy.get("PolicyName", ""), policy.get("PolicyId", "")],
                    {"kind": "managed", "aws_managed": arn.startswith("arn:aws:iam::aws:")},
                )
        if not self.config.include_inline_role_policies:
            return
        for page in self._iam.get_paginator("list_roles").paginate():
            for role in page.get("Roles", []):
                if (
                    role.get("Path", "/").startswith(_SERVICE_ROLE_PATHS)
                    and not self.config.include_service_linked_roles
                ):
                    continue
                role_name = role["RoleName"]
                for policy_page in self._iam.get_paginator("list_role_policies").paginate(
                    RoleName=role_name
                ):
                    for policy_name in policy_page.get("PolicyNames", []):
                        inline_id = f"{role_name}:{policy_name}"
                        yield LiveResource(
                            "NRMIAMPolicy",
                            inline_id,
                            policy_name,
                            [inline_id],
                            {"kind": "inline", "role": role_name},
                        )

    def _rds_instances(self) -> Iterator[LiveResource]:
        for page in self._rds.get_paginator("describe_db_instances").paginate():
            for db in page.get("DBInstances", []):
                db_id = db["DBInstanceIdentifier"]
                yield LiveResource(
                    "NRMRDSInstance",
                    db_id,
                    db_id,
                    [db_id, db.get("DBInstanceArn", ""), db.get("DbiResourceId", "")],
                    {"engine": db.get("Engine")},
                )

    def _ebs_volumes(self) -> Iterator[LiveResource]:
        for page in self._ec2.get_paginator("describe_volumes").paginate():
            for volume in page.get("Volumes", []):
                volume_id = volume["VolumeId"]
                attachments = volume.get("Attachments", [])
                yield LiveResource(
                    "NRMEBSVolume",
                    volume_id,
                    _name_tag(volume.get("Tags")) or volume_id,
                    [volume_id],
                    {
                        "state": volume.get("State"),
                        "attached_to": attachments[0].get("InstanceId") if attachments else None,
                    },
                )

    def _trails(self) -> Iterator[LiveResource]:
        resp = self._ct.describe_trails(includeShadowTrails=False)
        for trail in resp.get("trailList", []):
            name = trail.get("Name", "")
            arn = trail.get("TrailARN", "")
            yield LiveResource(
                "NRMCloudTrail",
                arn or name,
                name,
                [name, arn],
                {"multi_region": trail.get("IsMultiRegionTrail")},
            )

    def _vpcs(self) -> Iterator[LiveResource]:
        for page in self._ec2.get_paginator("describe_vpcs").paginate():
            for vpc in page.get("Vpcs", []):
                is_default = bool(vpc.get("IsDefault"))
                if is_default and not self.config.include_default_vpcs:
                    continue
                vpc_id = vpc["VpcId"]
                yield LiveResource(
                    "NRMVPC",
                    vpc_id,
                    _name_tag(vpc.get("Tags")) or vpc_id,
                    [vpc_id],
                    {"cidr_block": vpc.get("CidrBlock"), "is_default": is_default},
                )

    def _kms_keys(self) -> Iterator[LiveResource]:
        for page in self._kms.get_paginator("list_keys").paginate():
            for key in page.get("Keys", []):
                meta = self._kms.describe_key(KeyId=key["KeyId"])["KeyMetadata"]
                aws_managed = meta.get("KeyManager") == "AWS"
                if aws_managed and not self.config.include_aws_managed_kms_keys:
                    continue
                if meta.get("KeyState") in _GONE_KEY_STATES:
                    continue
                key_id = meta["KeyId"]
                yield LiveResource(
                    "NRMKMSKey",
                    key_id,
                    meta.get("Description") or key_id,
                    [key_id, meta.get("Arn", "")],
                    {"key_state": meta.get("KeyState"), "aws_managed": aws_managed},
                )


def _bucket_region(s3: Any, bucket: str) -> str:
    try:
        location = s3.get_bucket_location(Bucket=bucket).get("LocationConstraint")
    except ClientError as exc:
        logger.warning("Could not read the region of bucket %s: %s", bucket, exc)
        raise
    if not location:
        return "us-east-1"
    if location == "EU":
        return "eu-west-1"
    return str(location)


def _name_tag(tags: list[dict[str, str]] | None) -> str | None:
    for tag in tags or []:
        if tag.get("Key") == "Name":
            return tag.get("Value")
    return None
