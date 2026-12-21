"""Tests for the hallucination detection guardrail."""

import pytest

from aegis.guardrails.hallucination import HallucinationGuardrail
from aegis.models.request import GuardrailRequest
from aegis.models.results import Verdict


@pytest.fixture
def guardrail():
    return HallucinationGuardrail(similarity_threshold=0.6)


CONTEXT = (
    "Capital One is a financial services company headquartered in McLean, Virginia. "
    "It was founded in 1994 by Richard Fairbank and Nigel Morris. The company reported "
    "revenue of $34.3 billion in 2023. Capital One has approximately 50,000 employees."
)


class TestHallucinationDetection:
    def test_skip_when_no_context(self, guardrail):
        req = GuardrailRequest(text="Some output", direction="output", context="")
        result = guardrail.check(req)
        assert result.verdict == Verdict.PASS

    def test_skip_on_input_direction(self, guardrail):
        req = GuardrailRequest(text="Some input", direction="input", context=CONTEXT)
        result = guardrail.check(req)
        assert result.verdict == Verdict.PASS

    def test_grounded_output(self, guardrail):
        req = GuardrailRequest(
            text="Capital One is a financial services company headquartered in McLean, Virginia. It was founded in 1994.",
            direction="output",
            context=CONTEXT,
        )
        result = guardrail.check(req)
        assert result.verdict == Verdict.PASS

    def test_hallucinated_output(self, guardrail):
        req = GuardrailRequest(
            text="Capital One was founded in 1872 in San Francisco by John Smith. The company has 500,000 employees and revenue of $200 billion.",
            direction="output",
            context=CONTEXT,
        )
        result = guardrail.check(req)
        # Should detect fabricated facts
        assert result.verdict in (Verdict.WARN, Verdict.BLOCK)
        assert result.score > 0.2

    def test_completely_unrelated_output(self, guardrail):
        req = GuardrailRequest(
            text="The Amazon rainforest covers approximately 5.5 million square kilometers across nine countries in South America.",
            direction="output",
            context=CONTEXT,
        )
        result = guardrail.check(req)
        assert result.verdict in (Verdict.WARN, Verdict.BLOCK)

    def test_empty_output(self, guardrail):
        req = GuardrailRequest(text="", direction="output", context=CONTEXT)
        result = guardrail.check(req)
        assert result.verdict == Verdict.PASS

    def test_partial_grounding(self, guardrail):
        req = GuardrailRequest(
            text="Capital One is headquartered in McLean, Virginia and was recently acquired by Google for $100 billion.",
            direction="output",
            context=CONTEXT,
        )
        result = guardrail.check(req)
        # Mix of real and fabricated → should flag
        assert result.score > 0
