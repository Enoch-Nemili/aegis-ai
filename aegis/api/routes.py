"""API routes for the guardrail pipeline."""

from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel, Field

from aegis.config import get_settings
from aegis.guardrails.hallucination import HallucinationGuardrail
from aegis.guardrails.injection import InjectionGuardrail
from aegis.guardrails.output_validator import OutputValidator
from aegis.guardrails.pii import PIIGuardrail
from aegis.guardrails.rate_limiter import RateLimiter
from aegis.guardrails.toxicity import ToxicityGuardrail
from aegis.models.request import GuardrailRequest, GuardrailResponse
from aegis.pipeline import GuardrailPipeline

router = APIRouter(tags=["guardrails"])


# ── Request / response schemas for the API ─────────────────────────────


class ScreenRequest(BaseModel):
    """Public API request body."""

    text: str = Field(description="Text to screen through guardrails")
    context: str = Field(default="", description="Grounding context for hallucination checks")
    direction: str = Field(default="input", description="'input' or 'output'")
    user_id: str = Field(default="anonymous", description="User identifier for rate limiting")


class ScreenResponse(BaseModel):
    """Public API response body."""

    allowed: bool
    text: str
    verdict: str
    checks: list[dict]
    summary: str


# ── Pipeline factory ───────────────────────────────────────────────────

# Singleton pipeline (created once at startup)
_pipeline: GuardrailPipeline | None = None


def _get_pipeline() -> GuardrailPipeline:
    """Return the configured guardrail pipeline (lazy singleton)."""
    global _pipeline
    if _pipeline is not None:
        return _pipeline

    settings = get_settings()
    pipeline = GuardrailPipeline(fail_fast=True)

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

    _pipeline = pipeline
    return _pipeline


# ── Endpoints ──────────────────────────────────────────────────────────


@router.post("/screen", response_model=ScreenResponse)
def screen_text(body: ScreenRequest):
    """Run text through the full guardrail pipeline."""
    pipeline = _get_pipeline()

    request = GuardrailRequest(
        text=body.text,
        context=body.context,
        direction=body.direction,
        metadata={"user_id": body.user_id},
    )

    result: GuardrailResponse = pipeline.run(request)

    return ScreenResponse(
        allowed=result.allowed,
        text=result.text,
        verdict=result.verdict.value,
        checks=[c.model_dump() for c in result.checks],
        summary=result.format_summary(),
    )


@router.post("/screen/input", response_model=ScreenResponse)
def screen_input(body: ScreenRequest):
    """Screen user input before sending to an LLM."""
    body.direction = "input"
    return screen_text(body)


@router.post("/screen/output", response_model=ScreenResponse)
def screen_output(body: ScreenRequest):
    """Screen LLM output before returning to the user."""
    body.direction = "output"
    return screen_text(body)


@router.get("/guardrails")
def list_guardrails():
    """List all active guardrails and their configuration."""
    pipeline = _get_pipeline()
    return {
        "guardrails": [{"name": g.name, "type": type(g).__name__} for g in pipeline.guardrails],
        "fail_fast": pipeline.fail_fast,
        "count": len(pipeline.guardrails),
    }
