"""Command-line interface for Aegis AI."""

from __future__ import annotations

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from aegis.config import get_settings
from aegis.guardrails.hallucination import HallucinationGuardrail
from aegis.guardrails.injection import InjectionGuardrail
from aegis.guardrails.output_validator import OutputValidator
from aegis.guardrails.pii import PIIGuardrail
from aegis.guardrails.rate_limiter import RateLimiter
from aegis.guardrails.toxicity import ToxicityGuardrail
from aegis.models.request import GuardrailRequest
from aegis.pipeline import GuardrailPipeline

console = Console()


def _build_pipeline() -> GuardrailPipeline:
    """Build a pipeline from current settings."""
    settings = get_settings()
    pipeline = GuardrailPipeline(fail_fast=False)  # Show all results in CLI

    if settings.rate_limit_enabled:
        pipeline.add(RateLimiter(rpm=settings.rate_limit_rpm, tpm=settings.rate_limit_tpm))
    if settings.pii_enabled:
        pipeline.add(PIIGuardrail(action=settings.pii_action))
    if settings.injection_enabled:
        pipeline.add(InjectionGuardrail(threshold=settings.injection_threshold))
    if settings.toxicity_enabled:
        pipeline.add(ToxicityGuardrail(threshold=settings.toxicity_threshold))
    if settings.hallucination_enabled:
        pipeline.add(
            HallucinationGuardrail(similarity_threshold=settings.hallucination_similarity_threshold)
        )
    if settings.output_validation_enabled:
        pipeline.add(OutputValidator(max_length=settings.max_output_tokens * 4))

    return pipeline


@click.group()
def cli():
    """Aegis AI — Modular LLM guardrails framework."""


@cli.command()
@click.argument("text")
@click.option("--direction", "-d", default="input", help="'input' or 'output'")
@click.option("--context", "-c", default="", help="Grounding context for hallucination checks")
@click.option("--user-id", "-u", default="cli-user", help="User ID for rate limiting")
def screen(text: str, direction: str, context: str, user_id: str):
    """Screen text through the guardrail pipeline."""
    pipeline = _build_pipeline()
    request = GuardrailRequest(
        text=text,
        context=context,
        direction=direction,
        metadata={"user_id": user_id},
    )

    result = pipeline.run(request)

    # Verdict panel
    color = {"pass": "green", "warn": "yellow", "block": "red"}[result.verdict.value]
    console.print(
        Panel(
            result.format_summary(),
            title=f"[bold {color}]Verdict: {result.verdict.value.upper()}[/]",
            border_style=color,
        )
    )

    # Detailed results table
    table = Table(title="Guardrail Results", show_lines=True)
    table.add_column("Guardrail", style="cyan")
    table.add_column("Verdict", justify="center")
    table.add_column("Score", justify="right")
    table.add_column("Message")

    for check in result.checks:
        v_style = {"pass": "green", "warn": "yellow", "block": "red"}[check.verdict.value]
        table.add_row(
            check.guardrail,
            f"[{v_style}]{check.verdict.value.upper()}[/]",
            f"{check.score:.2f}",
            check.message,
        )

    console.print(table)

    if result.text != text:
        console.print(Panel(result.text, title="[bold]Transformed Text[/]", border_style="blue"))


@cli.command()
def config():
    """Show current configuration."""
    settings = get_settings()
    table = Table(title="Aegis Configuration")
    table.add_column("Setting", style="cyan")
    table.add_column("Value")

    for key, value in settings.model_dump().items():
        display = "***" if "key" in key.lower() and value else str(value)
        table.add_row(key, display)

    console.print(table)


@cli.command()
def serve():
    """Start the FastAPI server."""
    import uvicorn

    settings = get_settings()
    console.print(f"[bold green]Starting Aegis API[/] on {settings.api_host}:{settings.api_port}")
    uvicorn.run(
        "aegis.api.app:app",
        host=settings.api_host,
        port=settings.api_port,
        reload=True,
    )


if __name__ == "__main__":
    cli()
