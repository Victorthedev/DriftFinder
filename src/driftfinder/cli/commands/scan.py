import sys
from pathlib import Path

import click

from driftfinder.ai.suggest import enrich_result
from driftfinder.core.config import CONFIG_FILE_NAME, DriftFinderConfig
from driftfinder.core.engine import DriftFinderEngine
from driftfinder.models.enums import FailOn, IaCTool, OutputFormat, ScanMode, Severity
from driftfinder.reporters.html_reporter import write_html
from driftfinder.reporters.json_reporter import write_json
from driftfinder.utils.logging import configure_logging

_SEVERITY_ORDER = {Severity.CRITICAL: 4, Severity.HIGH: 3, Severity.MEDIUM: 2, Severity.LOW: 1}
_FAIL_ON_ORDER = {FailOn.CRITICAL: 4, FailOn.HIGH: 3, FailOn.MEDIUM: 2, FailOn.LOW: 1}
_BADGE_COLOURS = {
    Severity.CRITICAL: "red",
    Severity.HIGH: "yellow",
    Severity.MEDIUM: "blue",
    Severity.LOW: "white",
}


def _exceeds_threshold(severity: Severity, fail_on: FailOn) -> bool:
    return _SEVERITY_ORDER.get(severity, 0) >= _FAIL_ON_ORDER.get(fail_on, 4)


def _print_summary(result) -> None:  # type: ignore[type-arg]
    click.echo("")
    click.echo(f"  Resources scanned  : {result.resources_scanned}")
    click.echo(f"  Resources with drift: {result.resources_with_drift}")
    click.echo(
        f"  Findings           : {len(result.findings)}"
        f"  (CRITICAL={result.critical_count}"
        f" HIGH={result.high_count}"
        f" MEDIUM={result.medium_count}"
        f" LOW={result.low_count})"
    )
    if result.suppressed:
        click.echo(
            f"  Suppressed         : {len(result.suppressed)}"
            "  (matched an ignore rule, not counted above)"
        )
    click.echo(f"  Duration           : {result.scan_duration_seconds}s")
    click.echo("")

    for warning in result.warnings:
        click.secho(f"  Warning: {warning}", fg="yellow")
    if result.warnings:
        click.echo("")

    if result.scan_errors:
        click.secho(
            f"  {len(result.scan_errors)} resource(s) could not be checked. The scan is incomplete:",
            fg="red",
            bold=True,
        )
        for e in result.scan_errors:
            click.secho(f"    {e.resource_type} {e.resource_id}: {e.error}", fg="red")
        click.echo("")

    if not result.findings:
        if not result.scan_errors:
            click.secho("  No drift detected. All resources comply.", fg="green")
        else:
            click.secho("  No drift found in the resources that could be checked.", fg="yellow")
        click.echo("")
        return

    rows = sorted(
        result.findings,
        key=lambda f: _SEVERITY_ORDER.get(f.severity, 0),
        reverse=True,
    )
    click.echo(f"  {'SEV':<10} {'RESOURCE':<22} {'PROPERTY':<36} {'DECLARED':<18} ACTUAL")
    click.echo("  " + "-" * 104)
    for f in rows:
        colour = _BADGE_COLOURS.get(f.severity, "white")
        sev = click.style(f"{f.severity:<10}", fg=colour, bold=True)
        resource = f"{f.resource_id[:20]:<22}"
        prop = f"{f.property_path[:34]:<36}"
        declared = f"{str(f.declared_value)[:16]:<18}"
        actual = str(f.actual_value)[:24]
        click.echo(f"  {sev} {resource} {prop} {declared} {actual}")
    click.echo("")


def _print_inventory(result) -> None:  # type: ignore[no-untyped-def]
    if result.unmanaged is None:
        return
    click.secho(
        f"  Unmanaged resources: {len(result.unmanaged)}"
        "  (in AWS but not declared in any configured IaC source)",
        bold=True,
    )
    if result.unmanaged:
        click.echo(f"  {'TYPE':<20} {'RESOURCE':<40} NAME")
        click.echo("  " + "-" * 84)
        for u in result.unmanaged:
            click.echo(f"  {u.resource_type:<20} {u.resource_id[:38]:<40} {u.resource_name[:30]}")
    if result.suppressed_unmanaged:
        click.echo(
            f"  {len(result.suppressed_unmanaged)} unmanaged resource(s) suppressed"
            " by ignore rules."
        )
    if result.inventory_errors:
        click.secho(
            f"  Inventory incomplete: {len(result.inventory_errors)} resource type(s) "
            "could not be listed:",
            fg="red",
        )
        for e in result.inventory_errors:
            click.secho(f"    {e.resource_type}: {e.error}", fg="red")
    click.echo("")


def _print_ai(result) -> None:  # type: ignore[no-untyped-def]
    if result.ai_status is None:
        return
    if result.ai_status.startswith("unavailable"):
        click.secho(
            f"  AI suggestions {result.ai_status}. The scan itself is complete.", fg="yellow"
        )
        click.echo("")
        return
    click.secho(f"  AI suggestions ({result.ai_status})", bold=True)
    for s in result.ai_suggestions:
        click.echo("")
        click.secho(f"  {s.resource_type} {s.resource_id}: {s.property_path}", bold=True)
        click.echo(f"    Risk        : {s.risk}")
        click.echo(f"    Fix in IaC  : {s.iac_fix}")
        click.echo(f"    Revert live : {s.live_fix}")
    click.echo("")
    click.secho(
        "  AI suggestions are generated by a language model. Check them before acting.",
        fg="yellow",
    )
    click.echo("")


@click.command("scan")
@click.option(
    "--config", "config_path", default=CONFIG_FILE_NAME, show_default=True, help="Config file path."
)
@click.option(
    "--tool", type=click.Choice([t.value for t in IaCTool]), default=None, help="Override IaC tool."
)
@click.option("--state", default=None, help="Override Terraform state file path.")
@click.option("--stack", default=None, help="Override CloudFormation stack name.")
@click.option(
    "--output", "output_path", default=None, help="Output path prefix (without extension)."
)
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["json", "html", "both"]),
    default=None,
    help="Output format.",
)
@click.option(
    "--fail-on",
    "fail_on",
    type=click.Choice([f.value for f in FailOn]),
    default=None,
    help="Severity threshold for non-zero exit.",
)
@click.option(
    "--mode",
    type=click.Choice(["default", "report-only"]),
    default=None,
    help="report-only mode never exits with code 1.",
)
@click.option("--profile", default=None, help="AWS credentials profile.")
@click.option("--region", default=None, help="AWS region.")
@click.option(
    "--inventory",
    is_flag=True,
    default=False,
    help="Also list resources in AWS that no configured IaC source declares.",
)
@click.option(
    "--fail-on-unmanaged",
    is_flag=True,
    default=False,
    help="Exit with code 1 when unmanaged resources are found. Implies --inventory.",
)
@click.option(
    "--ai",
    "ai",
    is_flag=True,
    default=False,
    help="Add AI explanations and fix suggestions (needs the ai extra and an API key).",
)
@click.option(
    "--ai-provider",
    type=click.Choice(["openai", "anthropic"]),
    default=None,
    help="AI provider. Default from config, else openai.",
)
@click.option(
    "--ai-model",
    default=None,
    help="AI model name. Needed with --ai unless set in config. See 'driftfinder ai-models'.",
)
@click.option(
    "--ai-base-url",
    default=None,
    help="URL of an OpenAI compatible server, for example http://localhost:11434/v1 for Ollama.",
)
@click.option(
    "--ai-max-findings",
    type=click.IntRange(min=0),
    default=None,
    help="Most findings sent to the AI provider in one run (default 20).",
)
@click.option("--verbose", is_flag=True, default=False, help="Enable debug logging.")
def scan_command(
    config_path: str,
    tool: str | None,
    state: str | None,
    stack: str | None,
    output_path: str | None,
    output_format: str | None,
    fail_on: str | None,
    mode: str | None,
    profile: str | None,
    region: str | None,
    inventory: bool,
    fail_on_unmanaged: bool,
    ai: bool,
    ai_provider: str | None,
    ai_model: str | None,
    ai_base_url: str | None,
    ai_max_findings: int | None,
    verbose: bool,
) -> None:
    """Run a drift detection scan against live AWS state.

    Exit codes: 0=compliant, 1=drift found at or above --fail-on severity
    (or unmanaged resources found with --fail-on-unmanaged), 2=error,
    including any declared resource that could not be checked.
    """
    configure_logging(verbose=verbose)

    try:
        if Path(config_path).exists():
            config = DriftFinderConfig.from_file(config_path)
        else:
            if not tool:
                raise click.UsageError(
                    f"No config file at '{config_path}' and --tool not provided. "
                    "Run 'driftfinder init' to create a config."
                )
            config = DriftFinderConfig(iac_tool=IaCTool(tool), state_file=state, stack_name=stack)
    except click.UsageError:
        raise
    except Exception as exc:
        click.secho(f"Config error: {exc}", fg="red", err=True)
        sys.exit(2)

    overrides: dict = {}
    if tool:
        overrides["iac_tool"] = IaCTool(tool)
    if state:
        overrides["state_file"] = state
    if stack:
        overrides["stack_name"] = stack
    if output_path:
        overrides["output_path"] = output_path
    if output_format:
        overrides["output_format"] = OutputFormat(output_format)
    if fail_on:
        overrides["fail_on"] = FailOn(fail_on)
    if mode:
        overrides["mode"] = ScanMode.REPORT_ONLY if mode == "report-only" else ScanMode.DEFAULT
    if profile:
        overrides["aws_profile"] = profile
    if region:
        overrides["aws_region"] = region
    if inventory or fail_on_unmanaged:
        overrides["inventory"] = config.inventory.model_copy(
            update={
                "enabled": True,
                "fail_on_unmanaged": fail_on_unmanaged or config.inventory.fail_on_unmanaged,
            }
        )

    ai_updates: dict = {}  # type: ignore[type-arg]
    if ai_provider:
        ai_updates["provider"] = ai_provider
    if ai_model:
        ai_updates["model"] = ai_model
    if ai_base_url:
        ai_updates["base_url"] = ai_base_url
    if ai_max_findings is not None:
        ai_updates["max_findings"] = ai_max_findings
    if ai_updates:
        overrides["ai"] = config.ai.model_copy(update=ai_updates)

    if overrides:
        try:
            config = config.model_copy(update=overrides)
        except Exception as exc:
            click.secho(f"Invalid option: {exc}", fg="red", err=True)
            sys.exit(2)

    try:
        engine = DriftFinderEngine(config)
        result = engine.scan()
    except Exception as exc:
        click.secho(f"Scan error: {exc}", fg="red", err=True)
        sys.exit(2)

    if ai:
        result = enrich_result(result, config.ai)

    _print_summary(result)
    _print_inventory(result)
    _print_ai(result)

    base = config.output_path or "drift-report"
    fmt = config.output_format

    if fmt in (OutputFormat.JSON, OutputFormat.BOTH):
        write_json(result, f"{base}.json")
        click.echo(f"  JSON report: {base}.json")

    if fmt in (OutputFormat.HTML, OutputFormat.BOTH):
        write_html(result, f"{base}.html")
        click.echo(f"  HTML report: {base}.html")

    if result.scan_errors:
        click.secho(
            f"Scan incomplete: {len(result.scan_errors)} resource(s) could not be checked.",
            fg="red",
            err=True,
        )
        sys.exit(2)

    fail_unmanaged = config.inventory.enabled and config.inventory.fail_on_unmanaged
    if fail_unmanaged and result.inventory_errors:
        click.secho(
            f"Inventory incomplete: {len(result.inventory_errors)} resource type(s) "
            "could not be listed.",
            fg="red",
            err=True,
        )
        sys.exit(2)

    if config.mode == ScanMode.REPORT_ONLY:
        sys.exit(0)

    has_blocking = any(_exceeds_threshold(f.severity, config.fail_on) for f in result.findings)
    has_unmanaged = fail_unmanaged and bool(result.unmanaged)
    sys.exit(1 if has_blocking or has_unmanaged else 0)
