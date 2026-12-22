"""Tests for the rate limiting guardrail."""

import pytest

from aegis.guardrails.rate_limiter import RateLimiter
from aegis.models.request import GuardrailRequest
from aegis.models.results import Verdict


@pytest.fixture
def guardrail():
    limiter = RateLimiter(rpm=5, tpm=1000)
    limiter.reset()  # Clean state for each test
    return limiter


class TestRateLimiting:
    def test_first_request_passes(self, guardrail):
        req = GuardrailRequest(text="Hello", metadata={"user_id": "user1"})
        result = guardrail.check(req)
        assert result.verdict == Verdict.PASS

    def test_rpm_limit(self, guardrail):
        """Exceed the 5 RPM limit."""
        for i in range(5):
            req = GuardrailRequest(text=f"Request {i}", metadata={"user_id": "user2"})
            result = guardrail.check(req)
            assert result.verdict == Verdict.PASS

        # 6th request should be blocked
        req = GuardrailRequest(text="One too many", metadata={"user_id": "user2"})
        result = guardrail.check(req)
        assert result.verdict == Verdict.BLOCK
        assert "RPM" in result.message

    def test_tpm_limit(self, guardrail):
        """Exceed the 1000 TPM limit across multiple requests."""
        # Each "word " is 5 chars ≈ 1.25 tokens. 200 words ≈ 250 tokens.
        medium_text = "word " * 200
        req = GuardrailRequest(text=medium_text, metadata={"user_id": "user3"})
        result = guardrail.check(req)
        assert result.verdict == Verdict.PASS

        # Send enough to exceed 1000 TPM
        for _ in range(4):
            guardrail.check(GuardrailRequest(text=medium_text, metadata={"user_id": "user3"}))

        # Next request should be blocked
        req2 = GuardrailRequest(text=medium_text, metadata={"user_id": "user3"})
        result2 = guardrail.check(req2)
        assert result2.verdict == Verdict.BLOCK
        assert "TPM" in result2.message

    def test_separate_user_limits(self, guardrail):
        """Different users have independent limits."""
        for i in range(5):
            req = GuardrailRequest(text=f"Req {i}", metadata={"user_id": "alice"})
            guardrail.check(req)

        # Alice is now at her RPM limit, but Bob should be fine
        req = GuardrailRequest(text="Hello", metadata={"user_id": "bob"})
        result = guardrail.check(req)
        assert result.verdict == Verdict.PASS

    def test_reset_clears_limits(self, guardrail):
        for i in range(5):
            req = GuardrailRequest(text=f"Req {i}", metadata={"user_id": "user4"})
            guardrail.check(req)

        guardrail.reset("user4")

        req = GuardrailRequest(text="After reset", metadata={"user_id": "user4"})
        result = guardrail.check(req)
        assert result.verdict == Verdict.PASS

    def test_anonymous_user(self, guardrail):
        """Requests without user_id use 'anonymous'."""
        req = GuardrailRequest(text="No user id")
        result = guardrail.check(req)
        assert result.verdict == Verdict.PASS
        assert result.details["user_id"] == "anonymous"


def test_concurrent_requests_respect_rpm_limit():
    """Regression: 50 simultaneous requests must not exceed rpm=10."""
    from concurrent.futures import ThreadPoolExecutor

    limiter = RateLimiter(rpm=10, tpm=1_000_000)
    req = GuardrailRequest(text="hello", metadata={"user_id": "burst"})
    with ThreadPoolExecutor(max_workers=50) as pool:
        verdicts = list(pool.map(lambda _: limiter.check(req).verdict, range(50)))
    assert verdicts.count(Verdict.PASS) == 10
