"""Abstract base class for all guardrails."""

from __future__ import annotations

from abc import ABC, abstractmethod

from aegis.models.request import GuardrailRequest
from aegis.models.results import CheckResult


class BaseGuardrail(ABC):
    """Every guardrail extends this class and implements ``check``."""

    name: str = "base"

    @abstractmethod
    def check(self, request: GuardrailRequest) -> CheckResult:
        """Run the guardrail against *request* and return a ``CheckResult``."""

    def transform(self, text: str, request: GuardrailRequest) -> str:
        """Optionally transform the text (e.g. redact PII).

        The default implementation returns the text unchanged.
        Guardrails that modify text (like PII redaction) should override this.
        """
        return text
