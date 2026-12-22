"""Tests for the PII detection and redaction guardrail."""

import pytest

from aegis.guardrails.pii import PIIGuardrail
from aegis.models.request import GuardrailRequest
from aegis.models.results import Verdict


@pytest.fixture
def guardrail():
    return PIIGuardrail(action="redact")


@pytest.fixture
def blocking_guardrail():
    return PIIGuardrail(action="block")


class TestPIIDetection:
    def test_no_pii(self, guardrail):
        req = GuardrailRequest(text="Hello, how are you today?")
        result = guardrail.check(req)
        assert result.verdict == Verdict.PASS

    def test_detect_email(self, guardrail):
        req = GuardrailRequest(text="Contact me at john@example.com please")
        result = guardrail.check(req)
        assert result.verdict == Verdict.WARN
        entities = result.details["entities"]
        assert any(e["entity_type"] == "EMAIL" for e in entities)

    def test_detect_ssn(self, guardrail):
        req = GuardrailRequest(text="My SSN is 123-45-6789")
        result = guardrail.check(req)
        assert result.verdict == Verdict.WARN
        entities = result.details["entities"]
        assert any(e["entity_type"] == "SSN" for e in entities)

    def test_detect_phone(self, guardrail):
        req = GuardrailRequest(text="Call me at (555) 123-4567")
        result = guardrail.check(req)
        assert result.verdict == Verdict.WARN
        entities = result.details["entities"]
        assert any(e["entity_type"] == "PHONE" for e in entities)

    def test_detect_ip_address(self, guardrail):
        req = GuardrailRequest(text="Server IP is 192.168.1.100")
        result = guardrail.check(req)
        assert result.verdict == Verdict.WARN
        entities = result.details["entities"]
        assert any(e["entity_type"] == "IP_ADDRESS" for e in entities)

    def test_detect_multiple_pii(self, guardrail):
        req = GuardrailRequest(text="Email: test@test.com, SSN: 999-88-7777, Phone: 555-123-4567")
        result = guardrail.check(req)
        assert result.verdict == Verdict.WARN
        assert len(result.details["entities"]) >= 3


class TestPIIRedaction:
    def test_redact_email(self, guardrail):
        req = GuardrailRequest(text="Contact john@example.com now")
        guardrail.check(req)
        redacted = guardrail.transform(req.text, req)
        assert "john@example.com" not in redacted
        assert "[EMAIL_REDACTED]" in redacted

    def test_redact_ssn(self, guardrail):
        req = GuardrailRequest(text="SSN: 123-45-6789")
        guardrail.check(req)
        redacted = guardrail.transform(req.text, req)
        assert "123-45-6789" not in redacted
        assert "[SSN_REDACTED]" in redacted

    def test_no_redaction_when_clean(self, guardrail):
        req = GuardrailRequest(text="Just a normal sentence")
        guardrail.check(req)
        result = guardrail.transform(req.text, req)
        assert result == "Just a normal sentence"

    def test_redact_credit_card_without_overlap(self, guardrail):
        """A PHONE false positive inside a card number must not corrupt redaction."""
        req = GuardrailRequest(text="Card: 4111 1111 1111 1111 thanks")
        result = guardrail.check(req)
        types = [e["entity_type"] for e in result.details["entities"]]
        assert types == ["CREDIT_CARD"]
        redacted = guardrail.transform(req.text, req)
        assert redacted == "Card: [CREDIT_CARD_REDACTED] thanks"
        assert "1111" not in redacted


class TestPIIBlocking:
    def test_block_on_pii(self, blocking_guardrail):
        req = GuardrailRequest(text="My email is secret@corp.com")
        result = blocking_guardrail.check(req)
        assert result.verdict == Verdict.BLOCK
        assert result.is_blocked()

    def test_pass_when_clean(self, blocking_guardrail):
        req = GuardrailRequest(text="No personal info here")
        result = blocking_guardrail.check(req)
        assert result.verdict == Verdict.PASS


class TestPIIConcurrency:
    def test_shared_instance_does_not_leak_between_requests(self, guardrail):
        """Regression: transform() must not reuse entities from another request's check()."""
        alice = GuardrailRequest(text="Alice SSN 123-45-6789 please help")
        bob = GuardrailRequest(text="Hi")
        guardrail.check(alice)
        guardrail.check(bob)  # another request interleaves on the same shared instance
        redacted = guardrail.transform(alice.text, alice)
        assert "123-45-6789" not in redacted
        assert "[SSN_REDACTED]" in redacted
