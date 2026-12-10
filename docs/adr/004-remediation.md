# ADR-004: Remediation

**Status:** Proposed  
**Date:** 2026-12-10

## Context

DriftFinder reports drift but cannot fix it. Users asked for a way to put live
AWS back to what the IaC declares, with the IaC as the source of truth. Writing
to AWS is a large change for a tool that has been read-only, and the paper 1
results depend on scans staying read-only and unchanged.

## Decision

- Remediation is a separate command, `driftfinder remediate`. There is no
  `--remediate` flag on `scan`. `scan` stays strictly read-only, the write path
  is always typed on purpose and the two commands can run under different IAM
  policies.
- `remediate` runs a scan with the current config, or reads a saved JSON report
  with `--report`. With `--report` no config file is needed; `--region` and
  `--profile` pick the account.
- The default is a dry run. It prints, for every finding, the resource, the
  property, the live value, the value it will be set to and the AWS API call.
  Only `--apply` makes changes, and it asks for confirmation unless `--yes` is
  given.
- Only properties on an explicit allowlist are changed (`ALLOWLIST` in
  `src/driftfinder/remediation/planner.py`):

  | Resource | Property | API call |
  |---|---|---|
  | S3 bucket | Block Public Access (all four flags and the combined flag) | `s3:PutPublicAccessBlock` (keeps flags that are already on) |
  | S3 bucket | Default encryption on, algorithm AES256 | `s3:PutBucketEncryption` with SSE-S3 |
  | S3 bucket | Versioning on | `s3:PutBucketVersioning` |
  | Security group | Unrestricted SSH, RDP or all traffic ingress | `ec2:RevokeSecurityGroupIngress` |
  | RDS instance | Deletion protection on | `rds:ModifyDBInstance` (no reboot) |
  | CloudTrail | Logging on | `cloudtrail:StartLogging` |
  | CloudTrail | Log file validation on | `cloudtrail:UpdateTrail` |
  | KMS key | Rotation on | `kms:EnableKeyRotation` |

- A fix is only made in the secure direction. If the IaC declares the less
  secure value (for example versioning off while it is on in AWS), the finding is
  reported as a manual fix. DriftFinder never weakens a live setting.
- Everything else is reported as "manual fix needed" with a reason and is never
  changed. This covers all IAM policy findings (DriftFinder only keeps a hash of
  the declared document), RDS changes that reboot or replace the instance, EBS
  volume encryption (it cannot be changed in place; turning on EBS encryption by
  default is account wide and does not fix an existing volume, so DriftFinder does
  not do it), VPC flow logs, default security group rules, network ACLs,
  CloudTrail multi region, KMS and CloudWatch settings that need a key or role
  that is not in the declared state, MFA delete, bucket policies, deleted
  resources and KMS keys that are disabled.
- S3 encryption is only set to SSE-S3. If the IaC declares SSE-KMS the key is
  not part of the declared state, so the fix is manual.
- Security group fixes only revoke a rule whose ports match exactly (port 22 for
  SSH, 3389 for RDP, protocol -1 for all traffic) and only its `0.0.0.0/0` and
  `::/0` sources. Other sources in the same rule stay. If an open rule covers a
  wider port range, the fix is manual because revoking it would remove other
  access. The live rules are read during the dry run, so the plan already shows
  this.
- After `--apply`, each changed resource is queried again with the same runtime
  queriers the scan uses, and every action records whether the property is now
  clean.
- Every run writes a JSON log (`--log`, default `remediation-<timestamp>.json`)
  with the mode, region, source and every action with its status (`planned`,
  `manual`, `applied`, `failed` or `declined`) and its planned, applied and
  verified timestamps.
- Printed output and the log are passed through a redaction step that replaces
  values under sensitive keys (password, secret, token and similar) and known
  secret formats (AWS access key ids, API keys, `password=...`) with
  `[redacted]`.
- A separate least-privilege IAM policy for remediation is in
  `docs/iam/driftfinder-remediation-policy.json`. The scan policy stays read-only.
- Ignore rules (ADR-006) are applied before planning, so a suppressed finding is
  never fixed.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Nothing to remediate, or every change was applied and is clean after the rescan |
| `1` | A dry run planned changes, a manual fix is needed or the confirmation was declined |
| `2` | Error: config or report could not be loaded, an AWS call failed, a resource is still drifted after the rescan or the scan was incomplete |

## Consequences

- Most security relevant drift in the paper 1 scenarios that has a safe,
  reversible fix can be fixed in one command. Drift that needs a replacement, a
  reboot or data that DriftFinder does not hold is listed with a reason instead.
- `rds:ModifyDBInstance` cannot be limited to one parameter by IAM. The policy
  grants it, but DriftFinder only sends `DeletionProtection` and
  `ApplyImmediately`.
- Scans, findings, severities, CIS mappings and scan exit codes are unchanged.
