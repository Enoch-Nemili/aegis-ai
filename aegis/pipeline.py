"""Guardrail pipeline — chains multiple guardrails in sequence.

The pipeline processes each guardrail in order:
1. Run ``check()`` to get a verdict.
2. If the guardrail provides a ``transform()`` (e.g. PII redaction), apply it
   to the text before passing to the next guardrail.
3. Short-circuit on the first ``BLOCK`` verdict (fail-fast) unless
   ``fail_fast=False``.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from aegis.guardrails.base import BaseGuardrail
from aegis.models.request import GuardrailRequest, GuardrailResponse
from aegis.models.results import CheckResult, Verdict


@dataclass
class GuardrailPipeline:
    """Orchestrate a sequence of guardrails.

    Parameters
    ----------
    guardrails:
        Ordered list of guardrail instances to run.
    fail_fast:
        If True, stop on the first BLOCK verdict. Otherwise run all
        guardrails and collect every result.
    """

    guardrails: list[BaseGuardrail] = field(default_factory=list)
    fail_fast: bool = True

    def add(self, guardrail: BaseGuardrail) -> GuardrailPipeline:
        """Append a guardrail and return ``self`` for chaining."""
        self.guardrails.append(guardrail)
        return self

    def run(self, request: GuardrailRequest) -> GuardrailResponse:
        """Execute all guardrails against *request*."""
        checks: list[CheckResult] = []
        current_text = request.text
        blocked = False

        start = time.perf_counter()

        for guardrail in self.guardrails:
            # Build a request with the (possibly transformed) text
            step_request = GuardrailRequest(
                text=current_text,
                context=request.context,
                direction=request.direction,
                metadata=request.metadata,
            )

            result = guardrail.check(step_request)
            checks.append(result)

            if result.is_blocked():
                blocked = True
                if self.fail_fast:
                    break
            else:
                # Apply any text transformation (e.g. PII redaction)
                current_text = guardrail.transform(current_text, step_request)

        elapsed_ms = (time.perf_counter() - start) * 1000

        overall_verdict = (
            Verdict.BLOCK
            if blocked
            else Verdict.WARN
            if any(c.verdict == Verdict.WARN for c in checks)
            else Verdict.PASS
        )

        response = GuardrailResponse(
            allowed=not blocked,
            text=current_text,
            verdict=overall_verdict,
            checks=checks,
        )

        # Attach timing metadata
        response.checks  # noqa: B018 — ensure list is materialised
        for check in response.checks:
            check.details.setdefault("pipeline_elapsed_ms", round(elapsed_ms, 2))

        return response
