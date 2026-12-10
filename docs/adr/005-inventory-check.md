# ADR-005: Inventory Check for Unmanaged Resources

**Status:** Proposed  
**Date:** 2026-12-10

## Context

A drift scan only looks at resources the IaC declares. A bucket or security
group created in the console or by another tool is never checked. Users want to
see these resources, without changing what a normal scan reports.

## Decision

- The check is opt-in with `driftfinder scan --inventory`, or
  `inventory.enabled: true` in the config file. It is part of `scan` rather than
  a separate command because it needs the same declared state and AWS session,
  and one run then gives one report.
- `--fail-on-unmanaged` (or `inventory.fail_on_unmanaged: true`) turns the check
  on and makes the scan exit with code 1 when it finds unmanaged resources.
  Without it, unmanaged resources never change the exit code. `--mode
  report-only` still never exits with code 1.
- Unmanaged resources are listed separately from findings: under `unmanaged` in
  the JSON report, in their own section of the HTML report and as a separate
  table in the console. They do not change `findings`, `resources_with_drift`,
  the severity counts or `compliant`.
- When the check is not run, the JSON report has no `unmanaged` or
  `inventory_errors` key and the HTML report has no new section, so reports from
  a normal scan are the same as before.
- A live resource counts as managed when its id, ARN or name matches the
  `resource_id` or `resource_name` of a declared resource of the same type. This
  errs towards fewer false reports, since different parsers use different id
  forms (for example a trail name or trail ARN).
- Listing per type: S3 `ListBuckets` filtered to the scan region with
  `GetBucketLocation`; EC2 `DescribeSecurityGroups`, `DescribeVolumes` and
  `DescribeVpcs`; IAM `ListPolicies` and, for inline role policies, `ListRoles`
  and `ListRolePolicies`; RDS `DescribeDBInstances`; CloudTrail `DescribeTrails`
  (trails whose home region is the scan region); KMS `ListKeys` and
  `DescribeKey`. IAM is global, so IAM results are the same for every region.
- AWS defaults are skipped by default. Each one can be included in the config:

  ```yaml
  inventory:
    enabled: false
    fail_on_unmanaged: false
    resource_types: null            # or a list such as [NRMS3Bucket, NRMSecurityGroup]
    include_default_vpcs: false
    include_default_security_groups: false
    include_aws_managed_kms_keys: false
    include_aws_managed_policies: false
    include_service_linked_roles: false   # roles under /aws-service-role/ and /aws-reserved/
    include_inline_role_policies: true
  ```

- KMS keys that are pending deletion are always skipped.
- If a resource type cannot be listed (for example access denied), the other
  types still run and the error is reported under `inventory_errors` and in the
  console. With `--fail-on-unmanaged` the scan then exits with code 2, because it
  cannot say that there are no unmanaged resources. Without it the exit code
  does not change.
- Ignore rules (ADR-006) also apply to unmanaged resources.
- The extra read-only permissions are `s3:ListAllMyBuckets`,
  `s3:GetBucketLocation`, `iam:ListPolicies`, `iam:ListRoles`,
  `iam:ListRolePolicies` and `kms:ListKeys`. They are listed in the README.

## Consequences

- EBS root volumes created with an EC2 instance are reported as unmanaged when
  the IaC declares only the instance. An ignore rule can hide them.
- Inline policies attached to roles by IaC through an inline block of the role
  (rather than a separate policy resource) are reported as unmanaged, because
  the parsers do not turn them into NRM policies. Set
  `include_inline_role_policies: false` or add an ignore rule.
- The check adds one list call per type plus one call per bucket, per KMS key
  and per role, so it is slower on large accounts.
