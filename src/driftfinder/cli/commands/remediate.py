import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import click

from driftfinder.core.config import CONFIG_FILE_NAME, DriftFinderConfig
from driftfinder.core.engine import DriftFinderEngine
from driftfinder.core.ignore import apply_ignore_rules
from driftfinder.models.findings import DriftFinding, ScanResult
from driftfinder.remediation import (
    ActionStatus,
    RemediationAction,
    RemediationLog,
    Remediator,
    plan_remediation,
    write_log,
)
from driftfinder.runtime.client import AWSRuntimeQuerier
from driftfinder.utils.logging import configure_logging
from driftfinder.utils.redact import redact

_STATUS_COLOURS = {
    ActionStatus.PLANNED: "cyan",
    ActionStatus.MANUAL: "yellow",
    ActionStatus.APPLIED: "green",
    ActionStatus.FAILED: "red",
    ActionStatus.DECLINED: "yellow",
}


def _short(value: object, width: int) -> str:
    return str(redact(value))[:width]


def _print_actions(actions: list[RemediationAction], title: str) -> None:
    click.echo("")
    click.secho(f"  {title}", bold=True)
    click.echo(
        f"  {'STATUS':<10} {'RESOURCE':<22} {'PROPERTY':<34} {'LIVE':<10} {'SET TO':<10} API CALL"
    )
    click.echo("  " + "-" * 112)
    for a in actions:
        colour = _STATUS_COLOURS.get(a.status, "white")
        status = click.style(f"{a.status.value:<10}", fg=colour, bold=True)
        call = a.api_call or "-"
        click.echo(
            f"  {status} {a.resource_id[:20]:<22} {a.property_path[:32]:<34} "
            f"{_short(a.live_value, 8):<10} {_short(a.target_value, 8):<10} {call}"
        )
        if a.detail and a.status != ActionStatus.MANUAL:
            click.echo(f"  {'':<10} {_short(a.detail, 100)}")
        if a.reason:
            click.secho(f"  {'':<10} Manual fix needed: {a.reason}", fg="yellow")
        if a.error:
            click.secho(f"  {'':<10} Error: {_short(a.error, 200)}", fg="red")
        if a.verified_clean is not None:
            text = "clean after rescan" if a.verified_clean else "still drifted after rescan"
            click.secho(f"  {'':<10} {text}", fg="green" if a.verified_clean else "red")
    click.echo("")


def _load_config(
    config_path: str, report: str | None, profile: str | None, region: str | None
) -> DriftFinderConfig | None:
    config: DriftFinderConfig | None = None
    if Path(config_path).exists():
        config = DriftFinderConfig.from_file(config_path)
        updates: dict[str, str] = {}
        if profile:
            updates["aws_profile"] = profile
        if region:
            updates["aws_region"] = region
        if updates:
            config = config.model_copy(update=updates)
    elif not report:
        raise click.UsageError(
            f"No config file at '{config_path}'. Pass --report with a saved JSON scan "
            "result or run 'driftfinder init'."
        )
    return config


def _print_suppressed(result: ScanResult) -> None:
    for warning in result.warnings:
        click.secho(f"  Warning: {warning}", fg="yellow")
    if result.suppressed:
        click.echo(
            f"  {len(result.suppressed)} finding(s) matched an ignore rule and will not be changed."
        )


def _load_findings(
    config: DriftFinderConfig | None, report: str | None
) -> tuple[list[DriftFinding], str, bool]:
    if report:
        data = json.loads(Path(report).read_text(encoding="utf-8"))
        result = ScanResult.model_validate(data)
        if config is not None:
            result = apply_ignore_rules(result, config.ignore)
        _print_suppressed(result)
        return list(result.findings), report, bool(result.scan_errors)
    assert config is not None
    result = DriftFinderEngine(config).scan()
    _print_suppressed(result)
    return list(result.findings), result.state_source, bool(result.scan_errors)


def _exit_code(actions: list[RemediationAction], applied: bool, incomplete: bool) -> int:
    if incomplete or any(a.status == ActionStatus.FAILED for a in actions):
        return 2
    if any(a.status in (ActionStatus.MANUAL, ActionStatus.DECLINED) for a in actions):
        return 1
    if not applied and any(a.status == ActionStatus.PLANNED for a in actions):
        return 1
    if applied and any(a.verified_clean is False for a in actions):
        return 2
    return 0


@click.command("remediate")
@click.option(
    "--config", "config_path", default=CONFIG_FILE_NAME, show_default=True, help="Config file path."
)
@click.option(
    "--report",
    default=None,
    help="Remediate the findings in a saved JSON scan result instead of running a new scan.",
)
@click.option(
    "--apply",
    "apply_changes",
    is_flag=True,
    default=False,
    help="Make the planned changes in AWS. Without it only a plan is shown.",
)
@click.option("--yes", is_flag=True, default=False, help="Do not ask for confirmation.")
@click.option(
    "--log",
    "log_path",
    default=None,
    help="Path of the JSON action log. Defaults to remediation-<timestamp>.json.",
)
@click.option("--profile", default=None, help="AWS credentials profile.")
@click.option("--region", default=None, help="AWS region.")
@click.option("--verbose", is_flag=True, default=False, help="Enable debug logging.")
def remediate_command(
    config_path: str,
    report: str | None,
    apply_changes: bool,
    yes: bool,
    log_path: str | None,
    profile: str | None,
    region: str | None,
    verbose: bool,
) -> None:
    """Put live AWS back to what the IaC declares, for allowlisted safe fixes only.

    Runs as a dry run by default and only prints the plan. --apply makes the
    changes after a confirmation prompt (skip it with --yes), then rescans the
    changed resources.

    Exit codes: 0=nothing to do or every change applied and clean,
    1=changes planned in a dry run, a manual fix is needed or the run was
    declined, 2=error, a failed change, a resource still drifted after the
    rescan or an incomplete scan.
    """
    configure_logging(verbose=verbose)
    started_at = datetime.now(tz=UTC)

    try:
        config = _load_config(config_path, report, profile, region)
    except click.UsageError:
        raise
    except Exception as exc:
        click.secho(f"Config error: {exc}", fg="red", err=True)
        sys.exit(2)

    try:
        findings, source, incomplete = _load_findings(config, report)
    except Exception as exc:
        click.secho(f"Could not load findings: {exc}", fg="red", err=True)
        sys.exit(2)

    aws_region = region or (config.aws_region if config else "eu-west-1")
    aws_profile = profile or (config.aws_profile if config else None)

    if incomplete:
        click.secho(
            "  The scan was incomplete. Only the findings that were checked are planned.",
            fg="red",
        )

    actions = plan_remediation(findings, now=started_at)
    remediator: Remediator | None = None
    if any(a.status == ActionStatus.PLANNED for a in actions):
        try:
            remediator = Remediator(AWSRuntimeQuerier(region=aws_region, profile=aws_profile))
            actions = remediator.refine(actions)
        except Exception as exc:
            click.secho(f"AWS error: {exc}", fg="red", err=True)
            sys.exit(2)

    log = RemediationLog(
        mode="apply" if apply_changes else "dry-run",
        region=aws_region,
        source=source,
        started_at=started_at,
        actions=actions,
    )
    target_log = log_path or f"remediation-{started_at.strftime('%Y%m%dT%H%M%SZ')}.json"

    if not actions:
        click.secho("  No drift findings. Nothing to remediate.", fg="green")
        write_log(log.model_copy(update={"finished_at": datetime.now(tz=UTC)}), target_log)
        click.echo(f"  Action log: {target_log}")
        sys.exit(2 if incomplete else 0)

    planned = [a for a in actions if a.status == ActionStatus.PLANNED]
    _print_actions(actions, "Remediation plan" + ("" if apply_changes else " (dry run)"))
    click.echo(
        f"  {len(planned)} change(s) planned, "
        f"{sum(1 for a in actions if a.status == ActionStatus.MANUAL)} manual fix(es) needed."
    )

    applied = False
    if apply_changes and planned and remediator is not None:
        if yes or click.confirm(f"  Apply {len(planned)} change(s) to AWS?", default=False):
            actions = remediator.apply(actions)
            actions = remediator.verify(actions)
            applied = True
            _print_actions(actions, "Remediation result")
            clean = sorted(
                {a.resource_id for a in actions if a.verified_clean is True}
                - {a.resource_id for a in actions if a.verified_clean is False}
            )
            if clean:
                click.secho(f"  Clean after rescan: {', '.join(clean)}", fg="green")
        else:
            actions = [
                (
                    a.model_copy(update={"status": ActionStatus.DECLINED})
                    if a.status == ActionStatus.PLANNED
                    else a
                )
                for a in actions
            ]
            click.secho("  No changes made.", fg="yellow")
    elif not apply_changes and planned:
        click.echo("  Dry run only. Run again with --apply to make these changes.")

    write_log(
        log.model_copy(update={"actions": actions, "finished_at": datetime.now(tz=UTC)}),
        target_log,
    )
    click.echo(f"  Action log: {target_log}")
    sys.exit(_exit_code(actions, applied, incomplete))
