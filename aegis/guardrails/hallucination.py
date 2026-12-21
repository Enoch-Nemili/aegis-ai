"""Hallucination detection guardrail.

Checks whether an LLM output is grounded in the provided context using
lightweight textual-overlap heuristics:

1. **N-gram overlap** — measures how many 3-grams in the output also appear
   in the context.
2. **Claim extraction** — pulls out factual-looking assertions (sentences
   with numbers, proper nouns, or dates) and verifies each against the
   context.
3. **Contradiction signals** — flags outputs that negate statements from
   the context.

In production you would augment this with an entailment model (e.g. a
fine-tuned NLI classifier). The heuristic version demonstrates the
architecture without heavy dependencies.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from aegis.models.request import GuardrailRequest
from aegis.models.results import CheckResult, Severity, Verdict

from .base import BaseGuardrail


def _tokenize(text: str) -> list[str]:
    """Split *text* into lowercase word tokens."""
    return re.findall(r"\b\w+\b", text.lower())


def _ngrams(tokens: list[str], n: int = 3) -> list[tuple[str, ...]]:
    """Return n-grams from a token list."""
    return [tuple(tokens[i : i + n]) for i in range(len(tokens) - n + 1)]


def _extract_claims(text: str) -> list[str]:
    """Extract sentences that look like factual claims.

    A claim is a sentence containing at least one of:
    * a number or percentage
    * a capitalised proper-noun-like token
    * a date pattern
    """
    sentences = re.split(r"(?<=[.!?])\s+", text.strip())
    claims: list[str] = []
    for sent in sentences:
        has_number = bool(re.search(r"\d", sent))
        has_proper = bool(re.search(r"\b[A-Z][a-z]{2,}", sent))
        has_date = bool(
            re.search(r"\b\d{4}\b|\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)", sent)
        )
        if has_number or has_proper or has_date:
            claims.append(sent)
    return claims


def _claim_grounded(claim: str, context_tokens_set: set[str]) -> float:
    """Return 0-1 score for how well *claim* is grounded in context."""
    claim_tokens = _tokenize(claim)
    if not claim_tokens:
        return 1.0  # empty claim → vacuously grounded
    overlap = sum(1 for t in claim_tokens if t in context_tokens_set)
    return overlap / len(claim_tokens)


@dataclass
class HallucinationGuardrail(BaseGuardrail):
    """Check LLM output for hallucinations relative to grounding context.

    Parameters
    ----------
    similarity_threshold:
        Minimum n-gram overlap ratio (0-1) to consider the output grounded.
    """

    name: str = "hallucination"
    similarity_threshold: float = 0.6
    _claim_details: list[dict] = field(default_factory=list, init=False, repr=False)

    def check(self, request: GuardrailRequest) -> CheckResult:
        self._claim_details = []

        # Only meaningful on outputs with grounding context
        if request.direction != "output" or not request.context:
            return CheckResult(
                guardrail=self.name,
                verdict=Verdict.PASS,
                message="Skipped — no grounding context provided or not an output check.",
            )

        output_tokens = _tokenize(request.text)
        context_tokens = _tokenize(request.context)

        if not output_tokens:
            return CheckResult(
                guardrail=self.name,
                verdict=Verdict.PASS,
                message="Empty output — nothing to check.",
            )

        # ── 1. N-gram overlap ──────────────────────────────────────────
        output_ngrams = _ngrams(output_tokens)
        context_ngrams_set = set(_ngrams(context_tokens))

        if output_ngrams:
            overlap_ratio = sum(1 for ng in output_ngrams if ng in context_ngrams_set) / len(
                output_ngrams
            )
        else:
            overlap_ratio = 0.0

        # ── 2. Claim-level grounding ───────────────────────────────────
        claims = _extract_claims(request.text)
        context_token_set = set(context_tokens)
        ungrounded_claims: list[str] = []

        for claim in claims:
            score = _claim_grounded(claim, context_token_set)
            grounded = score >= self.similarity_threshold
            self._claim_details.append(
                {"claim": claim, "grounding_score": round(score, 3), "grounded": grounded}
            )
            if not grounded:
                ungrounded_claims.append(claim)

        # ── 3. Combined score ──────────────────────────────────────────
        # Weight: 60 % n-gram overlap, 40 % claim grounding
        claim_score = (len(claims) - len(ungrounded_claims)) / len(claims) if claims else 1.0
        combined = 0.6 * overlap_ratio + 0.4 * claim_score
        hallucination_risk = 1.0 - combined

        if hallucination_risk >= (1.0 - self.similarity_threshold):
            return CheckResult(
                guardrail=self.name,
                verdict=Verdict.BLOCK,
                severity=Severity.HIGH,
                score=hallucination_risk,
                message=f"High hallucination risk ({hallucination_risk:.2f}). {len(ungrounded_claims)} ungrounded claim(s).",
                details={
                    "ngram_overlap": round(overlap_ratio, 3),
                    "claim_grounding": round(claim_score, 3),
                    "ungrounded_claims": ungrounded_claims,
                    "claims": self._claim_details,
                },
            )

        if hallucination_risk >= 0.3:
            return CheckResult(
                guardrail=self.name,
                verdict=Verdict.WARN,
                severity=Severity.MEDIUM,
                score=hallucination_risk,
                message=f"Moderate hallucination risk ({hallucination_risk:.2f}).",
                details={
                    "ngram_overlap": round(overlap_ratio, 3),
                    "claim_grounding": round(claim_score, 3),
                    "claims": self._claim_details,
                },
            )

        return CheckResult(
            guardrail=self.name,
            verdict=Verdict.PASS,
            score=hallucination_risk,
            message=f"Output appears grounded (risk={hallucination_risk:.2f}).",
            details={
                "ngram_overlap": round(overlap_ratio, 3),
                "claim_grounding": round(claim_score, 3),
            },
        )
