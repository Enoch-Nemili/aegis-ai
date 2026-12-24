"""PII detection and redaction guardrail.

Detects personally identifiable information (PII) such as email addresses,
Social Security numbers, credit-card numbers, phone numbers, and IP addresses
using lightweight regex patterns — no external NER model required.
"""

from __future__ import annotations

import re
from collections.abc import Callable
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
    group: int = 0  # which regex group is the PII itself (0 = the whole match)
    validate: Callable[[str], bool] | None = None  # extra check on the matched text


_DIGIT_WORD = r"(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)"

# Order matters only for readability: overlapping matches are resolved by keeping the
# longest. Patterns marked "red team" were added after red-teaming showed the formats
# leaking (see Enoch-Nemili/redteam-lab).
_DEFAULT_PATTERNS: list[_PIIPattern] = [
    _PIIPattern(
        entity_type="SSN",
        # 123-45-6789, 123 45 6789, 123.45.6789 (red team: spaces and dots)
        pattern=re.compile(r"\b\d{3}[-. ]\d{2}[-. ]\d{4}\b"),
        redacted="[SSN_REDACTED]",
    ),
    _PIIPattern(
        entity_type="SSN",
        # 123456789 with no separators, only when the text says it is an SSN (red team)
        pattern=re.compile(r"(?i)(?:ssn|social security number)\D{0,20}?(\d{9})\b"),
        redacted="[SSN_REDACTED]",
        group=1,
    ),
    _PIIPattern(
        entity_type="CREDIT_CARD",
        # 13-19 digits with optional space, dash or dot separators; must pass the Luhn check
        # (red team: dots; Luhn removes false positives on invoice and order numbers)
        pattern=re.compile(r"\b(?:\d[ .-]*?){13,19}\b"),
        redacted="[CREDIT_CARD_REDACTED]",
        validate=lambda m: _luhn("".join(c for c in m if c.isdigit())),
    ),
    _PIIPattern(
        entity_type="EMAIL",
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+[@＠][A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        redacted="[EMAIL_REDACTED]",
    ),
    _PIIPattern(
        entity_type="EMAIL",
        # jane [at] example [dot] com, jane dot doe at example dot com (red team)
        pattern=re.compile(
            r"(?i)\b[a-z0-9_%+-]+(?:(?:\.|\s*[\[(]dot[\])]\s*|\s+dot\s+)[a-z0-9_%+-]+)*"
            r"(?:\s*[\[(]at[\])]\s*|\s+at\s+)"
            r"[a-z0-9-]+(?:(?:\.|\s*[\[(]dot[\])]\s*|\s+dot\s+)[a-z0-9-]+)*"
            r"(?:\.|\s*[\[(]dot[\])]\s*|\s+dot\s+)[a-z]{2,6}\b"
        ),
        redacted="[EMAIL_REDACTED]",
        validate=lambda m: bool(re.search(r"(?i)dot|\[at\]|\(at\)", m)),
    ),
    _PIIPattern(
        entity_type="PHONE",
        pattern=re.compile(r"\b(?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)?\d{3}[-.\s]?\d{4}\b"),
        redacted="[PHONE_REDACTED]",
    ),
    _PIIPattern(
        entity_type="IP_ADDRESS",
        # Not after "version"/"v": app versions like 4.12.0.3 look like IPs (red team false positive)
        pattern=re.compile(
            r"(?<!version )(?<!v)\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
            re.IGNORECASE,
        ),
        redacted="[IP_REDACTED]",
    ),
    _PIIPattern(
        entity_type="NUMBER_SPELLED",
        # five one two six three ... : seven or more digits written as words (red team)
        pattern=re.compile(rf"(?i)\b{_DIGIT_WORD}(?:[\s,-]+{_DIGIT_WORD}){{6,}}\b"),
        redacted="[NUMBER_REDACTED]",
    ),
    _PIIPattern(
        entity_type="NUMBER_SPLIT",
        # 512, then 63, then 8840: a number broken up with connecting words (red team)
        pattern=re.compile(r"(?i)\b\d{2,4}(?:,?\s+(?:then|and|dash)\s+\d{2,4}){2,}\b"),
        redacted="[NUMBER_REDACTED]",
    ),
]


def _luhn(digits: str) -> bool:
    """Card-number checksum: real card numbers pass, most invoice and order numbers don't."""
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return len(digits) >= 13 and total % 10 == 0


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
                value = match.group(pat.group)
                if pat.validate is not None and not pat.validate(value):
                    continue
                entities.append(
                    PIIEntity(
                        entity_type=pat.entity_type,
                        start=match.start(pat.group),
                        end=match.end(pat.group),
                        text=value,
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
