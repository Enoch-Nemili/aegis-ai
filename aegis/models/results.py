"""Guardrail check result models."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, Field


class Severity(StrEnum):
    """How severe a guardrail violation is."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Verdict(StrEnum):
    """Outcome of a single guardrail check."""

    PASS = "pass"
    WARN = "warn"
    BLOCK = "block"


class PIIEntity(BaseModel):
    """A detected PII span."""

    entity_type: str = Field(description="E.g. EMAIL, SSN, PHONE, CREDIT_CARD")
    start: int = Field(description="Character offset start")
    end: int = Field(description="Character offset end")
    text: str = Field(description="The original PII text")
    redacted: str = Field(description="The redacted replacement")


class CheckResult(BaseModel):
    """Result returned by a single guardrail."""

    guardrail: str = Field(description="Name of the guardrail that ran")
    verdict: Verdict = Field(description="pass / warn / block")
    severity: Severity = Field(default=Severity.LOW, description="Violation severity")
    message: str = Field(default="", description="Human-readable explanation")
    score: float = Field(default=0.0, ge=0.0, le=1.0, description="Confidence or severity score")
    details: dict = Field(default_factory=dict, description="Guardrail-specific details")

    def is_blocked(self) -> bool:
        """Return True if this check blocks the request."""
        return self.verdict == Verdict.BLOCK
