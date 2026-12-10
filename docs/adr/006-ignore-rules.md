# ADR-006: Ignore Rules

**Status:** Proposed  
**Date:** 2026-12-10

## Context

Some drift is known and accepted, for example a property another team manages
outside IaC. Today every such change is reported on every scan and can fail a
pipeline. Users need a way to mark changes DriftFinder should not flag, without
losing sight of them.

## Decision

- Rules live in the existing config file (`.driftfinder.yml`) under `ignore:`.
  They are validated with the rest of the config, so a bad rule stops the scan
  with a config error (exit code 2).
- No rules are active by default. An empty or missing `ignore:` list leaves every
  scan exactly as before, which keeps paper 1 behaviour.
- A rule matches on any of these fields. All the fields that are set must match:

  | Field | Matches | Pattern |
  |---|---|---|
  | `resource_type` | NRM type, for example `NRMS3Bucket` | glob |
  | `resource_id` | Resource id, for example `sg-0abc*` | glob |
  | `resource_name` | Resource name | glob |
  | `property` | Property path, for example `backup_retention_*` | glob |
  | `value` | Live (actual) value, exact | equal |

  Globs use `fnmatch` and are case sensitive. `value` compares with the live
  value, so a rule can accept one specific live value and still flag any other
  one. `value: null` is a real condition (the live value is missing), which is
  why the code checks whether `value` was given rather than whether it is null.
- Every rule needs a non-empty `reason`. A rule may have a `name` (shown in
  reports instead of `ignore rule #N`) and an `expires` date. A rule applies up to
  and including that date. After it, the rule stops applying and the scan prints
  a warning, which is also saved under `warnings` in the JSON and HTML reports.
- A rule must set at least one of `resource_type`, `resource_id`,
  `resource_name` or `property`, so a rule cannot silence everything by mistake.
  Unknown keys are rejected to catch typos.
- Suppressed findings are not dropped. They move from `findings` to `suppressed`
  in the JSON report, each with the finding, the rule and the reason. The HTML
  report shows them in their own table, and the console shows a count. They do
  not count toward the severity counts, `resources_with_drift`, `compliant` or the
  exit code. When nothing is suppressed, none of these keys or sections appear.
- The first matching rule is the one recorded.
- Rules also apply to unmanaged resources from the inventory check (ADR-005).
  Only rules without `property` (or with `property: "*"`) and without `value` can
  match an unmanaged resource, because an unmanaged resource has no property.
  Suppressed unmanaged resources are listed under `suppressed_unmanaged`.
- `remediate` never changes a suppressed finding. When it runs a scan the engine
  applies the rules. When it reads a saved report with `--report` and a config
  file is present, the current rules are applied again before planning.

### Examples

These examples are not active anywhere. Copy the ones you need into
`.driftfinder.yml`. DriftFinder does not compare tags or autoscaling counts (they
are not part of the NRM), so the usual sources of noise in other drift tools do
not need rules here.

```yaml
ignore:
  - name: dba-retention
    resource_type: NRMRDSInstance
    property: backup_retention_days
    reason: Backup retention is set by the DBA team outside Terraform
    expires: 2027-03-31

  - resource_type: NRMSecurityGroup
    resource_id: sg-0bastion*
    property: unrestricted_ssh_ingress
    value: true
    reason: Temporary bastion access approved in change CHG-1234
    expires: 2027-01-15

  - resource_type: NRMEBSVolume
    reason: Root volumes are created with each EC2 instance and are not declared separately

  - resource_type: NRMS3Bucket
    resource_name: "*-scratch"
    reason: Scratch buckets are created by the data team's notebooks
```

## Consequences

- Accepted drift no longer fails pipelines, and every suppression stays visible
  with its reason in the reports.
- Expiry dates make temporary exceptions end on their own.
- A broad glob can hide real drift. The required reason and the suppressed table
  make this easy to review.
