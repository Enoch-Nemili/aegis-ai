"""Request / response models for the guardrail pipeline."""

from __future__ import annotations

from pydantic import BaseModel, Field

from aegis.models.results import CheckResult, Verdict


class GuardrailRequest(BaseModel):
    """An input to be screened by the guardrail pipeline."""

    text: str = Field(description="The user prompt or LLM output to check")
    context: str = Field(
        default="",
        description="Optional grounding context for hallucination checks",
    )
    direction: str = Field(
        default="input",
        description="'input' for user prompts, 'output' for LLM responses",
    )
    metadata: dict = Field(
        default_factory=dict,
        description="Arbitrary metadata (user_id, session_id, etc.)",
    )


class GuardrailResponse(BaseModel):
    """Aggregated result from the full guardrail pipeline."""

    allowed: bool = Field(description="Whether the text is allowed through")
    text: str = Field(description="The (possibly redacted) text")
    verdict: Verdict = Field(description="Overall verdict: pass / warn / block")
    checks: list[CheckResult] = Field(
        default_factory=list, description="Individual guardrail results"
    )

    @property
    def blocked_checks(self) -> list[CheckResult]:
        """Return only the checks that issued a block."""
        return [c for c in self.checks if c.is_blocked()]

    def format_summary(self) -> str:
        """Return a human-readable summary of the pipeline run."""
        lines = [f"Verdict: {self.verdict.value.upper()}"]
        lines.append(f"Allowed: {self.allowed}")
        lines.append(f"Checks run: {len(self.checks)}")
        for check in self.checks:
            icon = {"pass": "\u2705", "warn": "\u26a0\ufe0f", "block": "\ud83d\udeab"}.get(
                check.verdict.value, "?"
            )
            lines.append(f"  {icon} {check.guardrail}: {check.verdict.value} — {check.message}")
        return "\n".join(lines)
