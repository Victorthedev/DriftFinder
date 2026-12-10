import functools
import importlib
from collections.abc import Callable
from typing import Any

from driftfinder.mcp_server.tools import DriftFinderTools, ToolError

INSTRUCTIONS = (
    "DriftFinder detects security drift between IaC (Terraform, CloudFormation or Pulumi) "
    "and live AWS. Use run_scan first, then list_findings, explain_finding and "
    "remediation_plan on the saved report. Scans and plans are read-only. "
    "apply_remediation changes live AWS and needs confirm: true."
)


class MCPUnavailableError(Exception):
    pass


def _sdk() -> tuple[Any, type[Exception]]:
    try:
        from mcp.server.mcpserver import MCPServer
        from mcp.server.mcpserver.exceptions import ToolError as SDKToolError

        return MCPServer, SDKToolError
    except ImportError:
        pass
    try:
        legacy = importlib.import_module("mcp.server.fastmcp")
        legacy_errors = importlib.import_module("mcp.server.fastmcp.exceptions")
        return legacy.FastMCP, legacy_errors.ToolError
    except (ImportError, AttributeError) as exc:
        raise MCPUnavailableError(
            "the mcp package is not installed (pip install 'driftfinder[mcp]')"
        ) from exc


def _reporting(fn: Callable[..., Any], error_type: type[Exception]) -> Callable[..., Any]:
    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except ToolError as exc:
            raise error_type(str(exc)) from exc

    return wrapper


def build_server(tools: DriftFinderTools) -> Any:
    server_class, error_type = _sdk()
    server = server_class(name="driftfinder", instructions=INSTRUCTIONS)

    def register(fn: Callable[..., Any], name: str, description: str) -> None:
        server.add_tool(_reporting(fn, error_type), name=name, description=description)

    register(
        tools.run_scan,
        name="run_scan",
        description=(
            "Run a read-only drift scan with the DriftFinder config. Options: config_path, "
            "inventory (also list unmanaged resources) and ai (add AI suggestions if an API "
            "key is set). Saves a JSON report and returns a summary with its path."
        ),
    )
    register(
        tools.list_findings,
        name="list_findings",
        description=(
            "List drift findings from the last scan or a given report_path. Optional "
            "min_severity (CRITICAL, HIGH, MEDIUM or LOW) and include_suppressed."
        ),
    )
    register(
        tools.explain_finding,
        name="explain_finding",
        description=(
            "Explain one finding by its index from list_findings. Adds an AI explanation "
            "and fix suggestions only when an AI provider key is configured."
        ),
    )
    register(
        tools.remediation_plan,
        name="remediation_plan",
        description=(
            "Dry run: list the remediation action for each finding (allowlisted safe fixes "
            "or manual fix needed with a reason). Makes no changes."
        ),
    )
    if tools.allow_remediation:
        register(
            tools.apply_remediation,
            name="apply_remediation",
            description=(
                "Apply the allowlisted remediation plan to live AWS, then rescan the changed "
                "resources. Changes infrastructure. Requires confirm: true."
            ),
        )
    return server
