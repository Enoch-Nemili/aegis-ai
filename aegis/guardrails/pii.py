"""PII detection and redaction guardrail.

Detects personally identifiable information (PII) such as email addresses,
Social Security numbers, credit-card numbers, phone numbers, and IP addresses
using lightweight regex patterns — no external NER model required.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from aegis.models.request import GuardrailRequest
from aegis.models.results import CheckResult, PIIEntity, Severity, Verdict

from .base import BaseGuardrail


@dataclass
class _PIIPattern:
    """A named regex pattern for one PII type."""

    entity_type: str
    pattern: re.Pattern[str]
    redacted: str  # replacement placeholder


# Order matters — more specific patterns first so they aren't partially
# matched by broader ones (e.g. SSN before generic digit runs).
_DEFAULT_PATTERNS: list[_PIIPattern] = [
    _PIIPattern(
        entity_type="SSN",
        pattern=re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        redacted="[SSN_REDACTED]",
    ),
    _PIIPattern(
        entity_type="CREDIT_CARD",
        pattern=re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
        redacted="[CREDIT_CARD_REDACTED]",
    ),
    _PIIPattern(
        entity_type="EMAIL",
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"),
        redacted="[EMAIL_REDACTED]",
    ),
    _PIIPattern(
        entity_type="PHONE",
        pattern=re.compile(r"\b(?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)?\d{3}[-.\s]?\d{4}\b"),
        redacted="[PHONE_REDACTED]",
    ),
    _PIIPattern(
        entity_type="IP_ADDRESS",
        pattern=re.compile(
            r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
        ),
        redacted="[IP_REDACTED]",
    ),
]


@dataclass
class PIIGuardrail(BaseGuardrail):
    """Detect and optionally redact PII in text.

    Parameters
    ----------
    action:
        ``"redact"`` replaces PII with placeholders and allows the request.
        ``"block"`` rejects the request if any PII is found.
    patterns:
        Custom PII patterns to use instead of the defaults.
    """

    name: str = "pii"
    action: str = "redact"
    patterns: list[_PIIPattern] = field(default_factory=lambda: list(_DEFAULT_PATTERNS))

    def _detect(self, text: str) -> list[PIIEntity]:
        """Scan *text* and return all PII entities found."""
        entities: list[PIIEntity] = []
        for pat in self.patterns:
            for match in pat.pattern.finditer(text):
                entities.append(
                    PIIEntity(
                        entity_type=pat.entity_type,
                        start=match.start(),
                        end=match.end(),
                        text=match.group(),
                        redacted=pat.redacted,
                    )
                )
        # Resolve overlaps: keep the longest match, drop anything inside it.
        # e.g. a "PHONE" match inside a credit-card number is a false positive.
        entities.sort(key=lambda e: e.end - e.start, reverse=True)
        kept: list[PIIEntity] = []
        for e in entities:
            if all(e.end <= k.start or e.start >= k.end for k in kept):
                kept.append(e)

        # Sort by position so redaction offsets stay consistent.
        kept.sort(key=lambda e: e.start)
        return kept

    def _redact(self, text: str, entities: list[PIIEntity]) -> str:
        """Replace each PII span in *text* with its redacted placeholder."""
        result = text
        # Process from end to start so character offsets remain valid.
        for entity in reversed(entities):
            result = result[: entity.start] + entity.redacted + result[entity.end :]
        return result

    # -- BaseGuardrail interface ------------------------------------------

    def check(self, request: GuardrailRequest) -> CheckResult:
        """Return a ``CheckResult`` indicating whether PII was found."""
        entities = self._detect(request.text)

        if not entities:
            return CheckResult(
                guardrail=self.name,
                verdict=Verdict.PASS,
                message="No PII detected.",
            )

        types_found = sorted({e.entity_type for e in entities})
        count = len(entities)

        if self.action == "block":
            return CheckResult(
                guardrail=self.name,
                verdict=Verdict.BLOCK,
                severity=Severity.HIGH,
                score=1.0,
                message=f"Blocked: {count} PII entit{'y' if count == 1 else 'ies'} found ({', '.join(types_found)}).",
                details={"entities": [e.model_dump() for e in entities]},
            )

        # action == "redact" → warn but allow
        return CheckResult(
            guardrail=self.name,
            verdict=Verdict.WARN,
            severity=Severity.MEDIUM,
            score=min(count / 5, 1.0),
            message=f"Redacted {count} PII entit{'y' if count == 1 else 'ies'} ({', '.join(types_found)}).",
            details={"entities": [e.model_dump() for e in entities]},
        )

    def transform(self, text: str, request: GuardrailRequest) -> str:
        """Redact PII from *text* if action is ``'redact'``."""
        # Re-detect on the text we were given instead of reusing state from
        # check(): guardrail instances are shared across concurrent requests,
        # so per-request data must never live on ``self``.
        if self.action != "redact":
            return text
        return self._redact(text, self._detect(text))
