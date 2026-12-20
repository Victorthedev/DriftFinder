# Changelog

All notable changes to DriftFinder are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Versioning: [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

New features for the second study. A normal `driftfinder scan` is unchanged: same findings, severities, CIS mappings, reports and exit codes. Each feature is turned on by a new command, flag or config section.

### Fixed
- The read-only IAM policy in the README listed `s3:GetBucketEncryption`, which is not an IAM action. It is now `s3:GetEncryptionConfiguration`.

### Added
- `driftfinder remediate` puts live AWS back to the declared state for an allowlist of safe fixes. Dry run by default, `--apply` with confirmation (or `--yes`), a rescan of changed resources, a redacted JSON action log and a separate least-privilege IAM policy in `docs/iam/`. Risky changes are listed as manual fixes with a reason.
- Inventory check (`driftfinder scan --inventory`) that reports resources of the eight supported types that no configured IaC source declares, as unmanaged resources separate from drift findings. AWS defaults are skipped unless configured. `--fail-on-unmanaged` makes them fail the scan.
- Ignore rules in `.driftfinder.yml` that match by resource type, id, name, property and live value, each with a reason and an optional expiry date. Suppressed findings stay visible in the reports and do not affect exit codes. Remediation never changes a suppressed finding.
- AI explanations and fix suggestions (`driftfinder scan --ai`) through OpenAI or Anthropic in the `ai` extra, with redaction, a per run cap and a scan that still completes when AI is unavailable.
- `driftfinder ai-models` lists the chat models an AI key can use, and `driftfinder init` offers them as choices. There is no default model, so the user always picks one. `--ai-base-url` (or `ai.base_url`) works with any OpenAI compatible server, such as a local Ollama, and never sends `OPENAI_API_KEY` to it.
- MCP server (`driftfinder mcp`) in a new `mcp` extra, with tools to scan, list and explain findings and plan remediation. Applying remediation needs `--allow-remediation` and `confirm: true`.
- Design notes ADR-004 to ADR-007 in `docs/adr/`.

## [1.0.1] - 2026-11-04

Documentation and version number only. No other code changes and no data changes. The published results were produced with 1.0.0.

### Changed
- README corrected to match the paper: removed an out-of-date scan timing note, updated the planned next steps and added how to cite the release.
- Release title changed to match the paper, and the citation metadata now includes the Zenodo DOI.

## [1.0.0] - 2026-11-02

First release, accompanying the paper and its experiment package.

### Added
- Property-level drift detection for AWS resources declared in Terraform, CloudFormation (including CDK) and Pulumi, through a Normalised Resource Model covering eight resource types: S3 bucket, security group, IAM policy, RDS instance, EBS volume, CloudTrail trail, VPC and KMS key.
- Findings mapped to CIS AWS Foundations Benchmark v3.0.0 controls where one exists, with a severity on every finding.
- `driftfinder init`, `scan`, `schedule` and `report` commands, JSON and HTML reports, and exit codes that can fail a CI/CD pipeline by severity.
- Experiment runner (`experiment/run.py`) with `preflight`, `run`, `resume`, `teardown`, `benchmark` and `rescore-native` commands, automatic scoring against the ground truth and verified clean environments after every reset.
- Comparison with each IaC tool's own drift check (`terraform plan -refresh-only`, CloudFormation drift detection and `pulumi refresh --preview-only`) on the same scenarios.
- Docker image with every tool version pinned, a hashed `requirements.lock` for native installs and CI on Linux, macOS and Windows.
- Complete output of the reported experiment run and scan benchmark in `results/`.

### Fixed
- A scan in which a declared resource cannot be queried is reported as incomplete and exits with code 2, instead of being reported as compliant.

### Security
- Dependencies updated to versions without known vulnerabilities.
- The experiment runner masks values Terraform marks as sensitive before saving Terraform's raw output.
