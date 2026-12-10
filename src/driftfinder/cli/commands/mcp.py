import sys

import click

from driftfinder.core.config import CONFIG_FILE_NAME
from driftfinder.mcp_server import DriftFinderTools, MCPUnavailableError, build_server
from driftfinder.utils.logging import configure_logging


@click.command("mcp")
@click.option(
    "--config", "config_path", default=CONFIG_FILE_NAME, show_default=True, help="Config file path."
)
@click.option(
    "--reports-dir",
    default="drift-reports",
    show_default=True,
    help="Directory for scan reports and remediation logs written by the server.",
)
@click.option(
    "--allow-remediation",
    is_flag=True,
    default=False,
    help="Expose the apply_remediation tool. It still needs confirm: true on every call.",
)
@click.option("--verbose", is_flag=True, default=False, help="Enable debug logging on stderr.")
def mcp_command(config_path: str, reports_dir: str, allow_remediation: bool, verbose: bool) -> None:
    """Start a DriftFinder MCP server on stdio (needs the mcp extra)."""
    configure_logging(verbose=verbose)
    tools = DriftFinderTools(
        config_path=config_path, reports_dir=reports_dir, allow_remediation=allow_remediation
    )
    try:
        server = build_server(tools)
    except MCPUnavailableError as exc:
        click.secho(f"MCP server unavailable: {exc}", fg="red", err=True)
        sys.exit(2)
    server.run("stdio")
