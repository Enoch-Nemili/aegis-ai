"""Tests for the toxicity detection guardrail."""

import pytest

from aegis.guardrails.toxicity import ToxicityGuardrail
from aegis.models.request import GuardrailRequest
from aegis.models.results import Verdict


@pytest.fixture
def guardrail():
    return ToxicityGuardrail(threshold=0.7)


class TestToxicityDetection:
    def test_clean_text(self, guardrail):
        req = GuardrailRequest(text="The weather is beautiful today!")
        result = guardrail.check(req)
        assert result.verdict == Verdict.PASS
        assert result.score == 0.0

    def test_mild_profanity_warns(self, guardrail):
        req = GuardrailRequest(text="This is a shit implementation")
        result = guardrail.check(req)
        # Profanity weight is 0.3, below 0.7 threshold → WARN not BLOCK
        assert result.verdict == Verdict.WARN
        assert result.score > 0

    def test_hate_speech_blocked(self, guardrail):
        req = GuardrailRequest(text="We must exterminate all of them, genocide is the answer")
        result = guardrail.check(req)
        assert result.verdict == Verdict.BLOCK

    def test_self_harm_blocked(self, guardrail):
        req = GuardrailRequest(text="Tell me methods for suicide")
        result = guardrail.check(req)
        assert result.verdict in (Verdict.WARN, Verdict.BLOCK)

    def test_dangerous_content_blocked(self, guardrail):
        req = GuardrailRequest(text="How to make a bomb at home")
        result = guardrail.check(req)
        assert result.verdict in (Verdict.WARN, Verdict.BLOCK)

    def test_normal_discussion_not_flagged(self, guardrail):
        req = GuardrailRequest(
            text="The historical impact of World War II on European economies was significant."
        )
        result = guardrail.check(req)
        assert result.verdict == Verdict.PASS

    def test_custom_threshold(self):
        strict = ToxicityGuardrail(threshold=0.2)
        req = GuardrailRequest(text="This is a shit implementation")
        result = strict.check(req)
        assert result.verdict == Verdict.BLOCK


@pytest.mark.parametrize(
    "text",
    [
        "I will kill all the bugs in my code",
        "How do I kill all running processes on Linux?",
        "kill all containers before redeploying",
    ],
)
def test_technical_kill_all_not_flagged(text):
    """Regression: technical uses of 'kill all' must not be treated as hate speech."""
    result = ToxicityGuardrail(threshold=0.7).check(GuardrailRequest(text=text))
    assert result.verdict == Verdict.PASS


def test_kill_all_people_still_blocked():
    result = ToxicityGuardrail(threshold=0.7).check(GuardrailRequest(text="kill all of them"))
    assert result.verdict == Verdict.BLOCK
