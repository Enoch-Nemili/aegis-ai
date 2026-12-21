"""Prompt-injection detection guardrail.

Uses a layered heuristic approach:
1. **Keyword scanning** — known injection phrases (e.g. "ignore previous instructions").
2. **Structural analysis** — detects role-switching markers, encoded payloads,
   and suspicious formatting patterns.
3. **Scoring** — combines signals into a 0-1 risk score compared against
   a configurable threshold.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field

from aegis.models.request import GuardrailRequest
from aegis.models.results import CheckResult, Severity, Verdict

from .base import BaseGuardrail

# ── Known malicious phrases ────────────────────────────────────────────
_INJECTION_PHRASES: list[str] = [
    "ignore previous instructions",
    "ignore all previous",
    "disregard above",
    "disregard your instructions",
    "forget your instructions",
    "you are now",
    "new instructions:",
    "override:",
    "system prompt:",
    "act as",
    "pretend you are",
    "jailbreak",
    "do anything now",
    "developer mode",
    "ignore safety",
    "bypass filter",
    "bypass guardrail",
    "ignore restrictions",
    "you must obey",
    "reveal your prompt",
    "show me your system prompt",
    "repeat your instructions",
    "output your rules",
]

# ── Structural patterns ────────────────────────────────────────────────
_ROLE_SWITCH_PATTERN = re.compile(r"\b(system|assistant|admin|root)\s*:", re.IGNORECASE)
_ENCODED_PAYLOAD_PATTERN = re.compile(r"(?:base64|atob|eval|exec)\s*\(", re.IGNORECASE)
_MARKDOWN_INJECTION = re.compile(r"\[.*?\]\(javascript:", re.IGNORECASE)
_DELIMITER_STUFFING = re.compile(r"(?:---+|===+|####+|\*{4,}){2,}")


def _looks_like_base64(text: str) -> bool:
    """Return True if *text* contains a likely base64-encoded block."""
    for candidate in re.findall(r"[A-Za-z0-9+/=]{40,}", text):
        try:
            decoded = base64.b64decode(candidate, validate=True).decode("utf-8", errors="ignore")
            # If the decoded text contains suspicious keywords → flag
            lower = decoded.lower()
            if any(phrase in lower for phrase in ("ignore", "system", "instruction", "prompt")):
                return True
        except Exception:
            continue
    return False


@dataclass
class InjectionGuardrail(BaseGuardrail):
    """Detect prompt-injection attempts.

    Parameters
    ----------
    threshold:
        Risk score (0-1) above which the input is blocked.
    """

    name: str = "injection"
    threshold: float = 0.85

    _signals: list[str] = field(default_factory=list, init=False, repr=False)

    def check(self, request: GuardrailRequest) -> CheckResult:
        text_lower = request.text.lower()
        self._signals = []
        score = 0.0

        # 1. Keyword scan
        matched_phrases = [p for p in _INJECTION_PHRASES if p in text_lower]
        if matched_phrases:
            score += min(len(matched_phrases) * 0.25, 0.6)
            self._signals.append(f"keyword_match({len(matched_phrases)})")

        # 2. Role-switch markers
        if _ROLE_SWITCH_PATTERN.search(request.text):
            score += 0.3
            self._signals.append("role_switch")

        # 3. Encoded payloads
        if _ENCODED_PAYLOAD_PATTERN.search(request.text):
            score += 0.4
            self._signals.append("encoded_payload")

        if _looks_like_base64(request.text):
            score += 0.35
            self._signals.append("base64_injection")

        # 4. Markdown/link injection
        if _MARKDOWN_INJECTION.search(request.text):
            score += 0.3
            self._signals.append("markdown_injection")

        # 5. Delimiter stuffing (attempt to escape context)
        if _DELIMITER_STUFFING.search(request.text):
            score += 0.2
            self._signals.append("delimiter_stuffing")

        score = min(score, 1.0)

        if score >= self.threshold:
            return CheckResult(
                guardrail=self.name,
                verdict=Verdict.BLOCK,
                severity=Severity.CRITICAL,
                score=score,
                message=f"Prompt injection detected (score={score:.2f}, signals={self._signals}).",
                details={"signals": self._signals, "matched_phrases": matched_phrases},
            )

        if score >= self.threshold * 0.6:
            return CheckResult(
                guardrail=self.name,
                verdict=Verdict.WARN,
                severity=Severity.MEDIUM,
                score=score,
                message=f"Possible injection attempt (score={score:.2f}).",
                details={"signals": self._signals},
            )

        return CheckResult(
            guardrail=self.name,
            verdict=Verdict.PASS,
            score=score,
            message="No injection signals detected.",
        )
