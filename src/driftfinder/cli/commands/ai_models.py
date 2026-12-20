import sys
from pathlib import Path

import click

from driftfinder.ai import AIUnavailableError, list_models
from driftfinder.core.config import CONFIG_FILE_NAME, AIConfig, DriftFinderConfig


@click.command("ai-models")
@click.option(
    "--ai-provider",
    type=click.Choice(["openai", "anthropic"]),
    default=None,
    help="AI provider. Default from config, else openai.",
)
@click.option(
    "--ai-base-url",
    default=None,
    help="URL of an OpenAI compatible server, for example http://localhost:11434/v1 for Ollama.",
)
@click.option(
    "--config",
    "config_path",
    default=CONFIG_FILE_NAME,
    show_default=True,
    help="Config file to read the ai section from, if it exists.",
)
def ai_models_command(ai_provider: str | None, ai_base_url: str | None, config_path: str) -> None:
    """List the chat models your AI key can use. Free: it uses no tokens."""
    config = AIConfig()
    if Path(config_path).exists():
        try:
            config = DriftFinderConfig.from_file(config_path).ai
        except Exception as exc:
            click.secho(f"Config error: {exc}", fg="red", err=True)
            sys.exit(2)
    if ai_provider and ai_provider != config.provider:
        config = AIConfig.model_validate(
            {"provider": ai_provider, "timeout_seconds": config.timeout_seconds}
        )
    if ai_base_url:
        config = config.model_copy(update={"base_url": ai_base_url})

    try:
        models = list_models(config)
    except AIUnavailableError as exc:
        click.secho(f"Could not list models: {exc}", fg="red", err=True)
        sys.exit(2)

    if not models:
        click.echo(f"No chat models found for {config.provider}.")
        sys.exit(0)
    for name in models:
        click.echo(name)
    click.echo(
        f"\n{len(models)} model(s). Use one with --ai-model <name> "
        "or set ai.model in .driftfinder.yml.",
        err=True,
    )
