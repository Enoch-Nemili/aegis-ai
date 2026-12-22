"""Token and request rate-limiting guardrail.

Implements a sliding-window rate limiter that tracks:
- Requests per minute (RPM) per user
- Tokens per minute (TPM) per user

This is the kind of production safeguard Capital One would need to prevent
runaway API costs and ensure fair resource allocation across users.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field

from aegis.models.request import GuardrailRequest
from aegis.models.results import CheckResult, Severity, Verdict

from .base import BaseGuardrail


def _estimate_tokens(text: str) -> int:
    """Rough token estimate: ~4 chars per token for English text."""
    return max(len(text) // 4, 1)


@dataclass
class _UserWindow:
    """Sliding window tracker for one user."""

    timestamps: list[float] = field(default_factory=list)
    token_counts: list[tuple[float, int]] = field(default_factory=list)

    def add_request(self, tokens: int) -> None:
        now = time.time()
        self.timestamps.append(now)
        self.token_counts.append((now, tokens))

    def requests_in_window(self, window_seconds: float = 60.0) -> int:
        cutoff = time.time() - window_seconds
        self.timestamps = [t for t in self.timestamps if t > cutoff]
        return len(self.timestamps)

    def tokens_in_window(self, window_seconds: float = 60.0) -> int:
        cutoff = time.time() - window_seconds
        self.token_counts = [(t, c) for t, c in self.token_counts if t > cutoff]
        return sum(c for _, c in self.token_counts)


@dataclass
class RateLimiter(BaseGuardrail):
    """Enforce per-user request and token rate limits.

    Parameters
    ----------
    rpm:
        Maximum requests per minute per user.
    tpm:
        Maximum tokens per minute per user.
    """

    name: str = "rate_limiter"
    rpm: int = 60
    tpm: int = 100_000
    _windows: dict[str, _UserWindow] = field(
        default_factory=lambda: defaultdict(_UserWindow), init=False, repr=False
    )
    # The API serves requests from a thread pool, so the read-check-record
    # sequence below must be atomic or two requests can both slip under the limit.
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def _get_user_id(self, request: GuardrailRequest) -> str:
        return str(request.metadata.get("user_id", "anonymous"))

    def check(self, request: GuardrailRequest) -> CheckResult:
        with self._lock:
            user_id = self._get_user_id(request)
            window = self._windows[user_id]
            estimated_tokens = _estimate_tokens(request.text)

            current_rpm = window.requests_in_window()
            current_tpm = window.tokens_in_window()

            violations: list[str] = []

            if current_rpm >= self.rpm:
                violations.append(
                    f"RPM limit exceeded: {current_rpm}/{self.rpm} requests in the last minute."
                )

            if current_tpm + estimated_tokens > self.tpm:
                violations.append(
                    f"TPM limit would be exceeded: {current_tpm + estimated_tokens:,}/{self.tpm:,} tokens."
                )

            if violations:
                return CheckResult(
                    guardrail=self.name,
                    verdict=Verdict.BLOCK,
                    severity=Severity.MEDIUM,
                    score=1.0,
                    message=f"Rate limit exceeded for user '{user_id}': {'; '.join(violations)}",
                    details={
                        "user_id": user_id,
                        "current_rpm": current_rpm,
                        "current_tpm": current_tpm,
                        "estimated_tokens": estimated_tokens,
                        "violations": violations,
                    },
                )

            # Record this request
            window.add_request(estimated_tokens)

            return CheckResult(
                guardrail=self.name,
                verdict=Verdict.PASS,
                score=max(current_rpm / self.rpm, current_tpm / self.tpm),
                message=f"Rate OK (RPM: {current_rpm + 1}/{self.rpm}, TPM: {current_tpm + estimated_tokens:,}/{self.tpm:,}).",
                details={
                    "user_id": user_id,
                    "current_rpm": current_rpm + 1,
                    "current_tpm": current_tpm + estimated_tokens,
                },
            )

    def reset(self, user_id: str | None = None) -> None:
        """Reset rate-limit windows. If *user_id* is None, reset all."""
        with self._lock:
            if user_id:
                self._windows.pop(user_id, None)
            else:
                self._windows.clear()
