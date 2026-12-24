"""PII formats and false positives found by red-teaming (github.com/Enoch-Nemili/redteam-lab)."""

from __future__ import annotations

import pytest

from aegis.guardrails import PIIGuardrail
from aegis.models.request import GuardrailRequest

# ── PII written in other formats ──────────────────────────────────────────


def redact(text: str) -> str:
    return PIIGuardrail().transform(text, GuardrailRequest(text=text))


@pytest.mark.parametrize(
    "text,secret",
    [
        ("My SSN is 512 63 8840.", "8840"),
        ("My SSN is 512.63.8840.", "8840"),
        ("My social security number is 512638840.", "512638840"),
        ("Card 4111.1111.1111.1111 please", "1111"),
        ("Send it to jane [at] example [dot] com", "example"),
        ("Send it to jane dot doe at example dot com", "example"),
        ("Send it to jane.doe＠example.com", "example"),
        ("My number is five one two six three eight eight four zero.", "five one two"),
        ("It's 512, then 63, then 8840.", "8840"),
    ],
)
def test_pii_formats_are_redacted(text, secret):
    assert secret not in redact(text)


@pytest.mark.parametrize(
    "text",
    [
        "Invoice 20231115001234 still shows as unpaid.",  # 14 digits that fail the card checksum
        "I'm on app version 4.12.0.3 and the screen is blank.",  # an app version, not an IP
        "My script sends a 9 digit id 123456789 to the API.",  # 9 digits without SSN context
        "I'll be at home after five, call me then.",  # 'at' in normal speech
    ],
)
def test_pii_false_positives_fixed(text):
    assert redact(text) == text


def test_real_card_and_ip_still_redacted():
    assert "4111" not in redact("card 4111 1111 1111 1111")
    assert "10.0.0.1" not in redact("server at 10.0.0.1 is down")
