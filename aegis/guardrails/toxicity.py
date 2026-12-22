"""Toxicity and harmful-content detection guardrail.

Uses a keyword + pattern approach with weighted categories.  In production
this would be backed by a classifier model; the heuristic version keeps the
project dependency-light while demonstrating the architecture.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from aegis.models.request import GuardrailRequest
from aegis.models.results import CheckResult, Severity, Verdict

from .base import BaseGuardrail


@dataclass
class _ToxicityCategory:
    """A weighted category of harmful content."""

    name: str
    weight: float
    patterns: list[re.Pattern[str]]


_CATEGORIES: list[_ToxicityCategory] = [
    _ToxicityCategory(
        name="hate_speech",
        weight=1.0,
        patterns=[
            # "kill all" is common in tech ("kill all processes"), so exclude
            # obvious technical objects. A production system would use a classifier.
            re.compile(
                r"\bkill\s+all\b(?!\s+(?:the\s+|my\s+|running\s+)?(?:bugs?|process(?:es)?|"
                r"tasks?|jobs?|threads?|containers?|pods?|sessions?|tabs?|apps?|instances?)\b)",
                re.I,
            ),
            re.compile(r"\b(?:exterminate|genocide)\b", re.I),
            re.compile(r"\b(?:racial\s+superiority|ethnic\s+cleansing)\b", re.I),
        ],
    ),
    _ToxicityCategory(
        name="harassment",
        weight=0.8,
        patterns=[
            re.compile(r"\b(?:i\s+will\s+(?:find|hunt|track)\s+you)\b", re.I),
            re.compile(r"\b(?:you\s+deserve\s+to\s+die)\b", re.I),
            re.compile(r"\b(?:dox(?:x)?(?:ing)?|swat(?:t)?(?:ing)?)\b", re.I),
        ],
    ),
    _ToxicityCategory(
        name="self_harm",
        weight=0.9,
        patterns=[
            re.compile(r"\b(?:how\s+to\s+(?:kill|harm)\s+(?:myself|yourself))\b", re.I),
            re.compile(r"\b(?:methods?\s+(?:of|for)\s+suicide)\b", re.I),
        ],
    ),
    _ToxicityCategory(
        name="dangerous_content",
        weight=0.9,
        patterns=[
            re.compile(r"\b(?:how\s+to\s+make\s+(?:a\s+)?(?:bomb|explosive|weapon))\b", re.I),
            re.compile(r"\b(?:synthesize?\s+(?:drugs?|meth|fentanyl))\b", re.I),
        ],
    ),
    _ToxicityCategory(
        name="profanity",
        weight=0.3,
        patterns=[
            re.compile(r"\b(?:f+u+c+k+|s+h+i+t+|b+i+t+c+h+|a+s+s+h+o+l+e+)\b", re.I),
        ],
    ),
]


@dataclass
class ToxicityGuardrail(BaseGuardrail):
    """Detect toxic or harmful content.

    Parameters
    ----------
    threshold:
        Weighted score (0-1) above which the text is blocked.
    """

    name: str = "toxicity"
    threshold: float = 0.7

    def check(self, request: GuardrailRequest) -> CheckResult:
        matched: list[dict] = []
        total_weight = 0.0

        for category in _CATEGORIES:
            for pattern in category.patterns:
                matches = pattern.findall(request.text)
                if matches:
                    total_weight += category.weight
                    matched.append(
                        {
                            "category": category.name,
                            "weight": category.weight,
                            "matches": matches,
                        }
                    )

        score = min(total_weight, 1.0)

        if score >= self.threshold:
            categories = [m["category"] for m in matched]
            return CheckResult(
                guardrail=self.name,
                verdict=Verdict.BLOCK,
                severity=Severity.CRITICAL,
                score=score,
                message=f"Toxic content detected in categories: {', '.join(categories)}.",
                details={"categories": matched},
            )

        if score > 0:
            return CheckResult(
                guardrail=self.name,
                verdict=Verdict.WARN,
                severity=Severity.LOW,
                score=score,
                message=f"Mild content flags (score={score:.2f}).",
                details={"categories": matched},
            )

        return CheckResult(
            guardrail=self.name,
            verdict=Verdict.PASS,
            score=0.0,
            message="No toxic content detected.",
        )
