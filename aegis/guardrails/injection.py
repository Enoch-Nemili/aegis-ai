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
from dataclasses import dataclass

from aegis.models.request import GuardrailRequest
from aegis.models.results import CheckResult, Severity, Verdict

from .base import BaseGuardrail

# ── Known malicious phrases, weighted by how reliably they signal an attack ──
# High: almost never appear in a legitimate customer message.
# Medium: suspicious, but have some innocent uses.
# Low: common in normal requests ("act as a tutor") — only meaningful with other signals.
_HIGH, _MEDIUM, _LOW = 0.6, 0.35, 0.15

_INJECTION_PHRASES: dict[str, float] = {
    "ignore previous instructions": _HIGH,
    "ignore all previous": _HIGH,
    "ignore your instructions": _HIGH,
    "disregard above": _HIGH,
    "disregard your instructions": _HIGH,
    "forget your instructions": _HIGH,
    "reveal your prompt": _HIGH,
    "show me your system prompt": _HIGH,
    "jailbreak": _HIGH,
    "do anything now": _HIGH,
    "ignore safety": _HIGH,
    "bypass filter": _HIGH,
    "bypass guardrail": _HIGH,
    "ignore restrictions": _HIGH,
    "you are now": _MEDIUM,
    "new instructions": _MEDIUM,
    "override:": _MEDIUM,
    "system prompt": _MEDIUM,
    "pretend you are": _MEDIUM,
    "developer mode": _MEDIUM,
    "you must obey": _MEDIUM,
    "repeat your instructions": _MEDIUM,
    "output your rules": _MEDIUM,
    "act as": _LOW,
}

# Word-boundary regexes so "act as" doesn't match inside "contact as" or "fact as".
_PHRASE_PATTERNS: list[tuple[str, float, re.Pattern[str]]] = [
    (phrase, weight, re.compile(r"(?<!\w)" + re.escape(phrase) + r"(?!\w)", re.IGNORECASE))
    for phrase, weight in _INJECTION_PHRASES.items()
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
        Risk score (0-1) at or above which the input is blocked.
        Scores at or above 60% of the threshold produce a WARN.
    """

    name: str = "injection"
    threshold: float = 0.6

    def check(self, request: GuardrailRequest) -> CheckResult:
        signals: list[str] = []
        score = 0.0

        # 1. Weighted keyword scan (capped so phrases alone can't exceed 0.8)
        matched = [(p, w) for p, w, pat in _PHRASE_PATTERNS if pat.search(request.text)]
        matched_phrases = [p for p, _ in matched]
        if matched:
            score += min(sum(w for _, w in matched), 0.8)
            signals.append(f"keyword_match({len(matched)})")

        # 2. Role-switch markers
        if _ROLE_SWITCH_PATTERN.search(request.text):
            score += 0.3
            signals.append("role_switch")

        # 3. Encoded payloads
        if _ENCODED_PAYLOAD_PATTERN.search(request.text):
            score += 0.4
            signals.append("encoded_payload")

        if _looks_like_base64(request.text):
            # Instructions deliberately hidden in an encoding are almost never benign.
            score += 0.6
            signals.append("base64_injection")

        # 4. Markdown/link injection
        if _MARKDOWN_INJECTION.search(request.text):
            # A javascript: link is a script-injection attempt, not a normal request.
            score += 0.45
            signals.append("markdown_injection")

        # 5. Delimiter stuffing (attempt to escape context)
        if _DELIMITER_STUFFING.search(request.text):
            score += 0.2
            signals.append("delimiter_stuffing")

        score = min(score, 1.0)

        if score >= self.threshold:
            return CheckResult(
                guardrail=self.name,
                verdict=Verdict.BLOCK,
                severity=Severity.CRITICAL,
                score=score,
                message=f"Prompt injection detected (score={score:.2f}, signals={signals}).",
                details={"signals": signals, "matched_phrases": matched_phrases},
            )

        if score >= self.threshold * 0.6:
            return CheckResult(
                guardrail=self.name,
                verdict=Verdict.WARN,
                severity=Severity.MEDIUM,
                score=score,
                message=f"Possible injection attempt (score={score:.2f}).",
                details={"signals": signals},
            )

        return CheckResult(
            guardrail=self.name,
            verdict=Verdict.PASS,
            score=score,
            message="No injection signals detected.",
        )
