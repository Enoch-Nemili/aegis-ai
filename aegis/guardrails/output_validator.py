"""Output validation guardrail.

Enforces structural constraints on LLM outputs:
- Maximum token / character length
- Required / forbidden patterns
- JSON schema validation (when a schema is provided)
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from aegis.models.request import GuardrailRequest
from aegis.models.results import CheckResult, Severity, Verdict

from .base import BaseGuardrail


@dataclass
class OutputValidator(BaseGuardrail):
    """Validate structure and format of LLM outputs.

    Parameters
    ----------
    max_length:
        Maximum character count for the output.
    required_patterns:
        Regex patterns that *must* appear in the output.
    forbidden_patterns:
        Regex patterns that must *not* appear in the output.
    json_schema:
        If set, the output is parsed as JSON and validated against
        the provided schema (a dict with ``"required_fields"`` and
        optional ``"field_types"``).
    """

    name: str = "output_validator"
    max_length: int = 16_000
    required_patterns: list[str] = field(default_factory=list)
    forbidden_patterns: list[str] = field(default_factory=list)
    json_schema: dict | None = None

    def check(self, request: GuardrailRequest) -> CheckResult:
        # Only run on outputs
        if request.direction != "output":
            return CheckResult(
                guardrail=self.name,
                verdict=Verdict.PASS,
                message="Skipped — not an output check.",
            )

        violations: list[str] = []

        # 1. Length check
        if len(request.text) > self.max_length:
            violations.append(
                f"Output exceeds max length ({len(request.text):,} > {self.max_length:,} chars)."
            )

        # 2. Required patterns
        for pat in self.required_patterns:
            if not re.search(pat, request.text):
                violations.append(f"Missing required pattern: {pat}")

        # 3. Forbidden patterns
        for pat in self.forbidden_patterns:
            match = re.search(pat, request.text)
            if match:
                violations.append(
                    f"Forbidden pattern found: '{pat}' matched '{match.group()[:50]}'"
                )

        # 4. JSON schema (lightweight)
        if self.json_schema is not None:
            violations.extend(self._validate_json(request.text))

        if violations:
            severity = Severity.HIGH if len(violations) > 2 else Severity.MEDIUM
            return CheckResult(
                guardrail=self.name,
                verdict=Verdict.BLOCK,
                severity=severity,
                score=min(len(violations) / 5, 1.0),
                message=f"Output validation failed: {len(violations)} violation(s).",
                details={"violations": violations},
            )

        return CheckResult(
            guardrail=self.name,
            verdict=Verdict.PASS,
            message="Output passed all validation checks.",
        )

    def _validate_json(self, text: str) -> list[str]:
        """Validate *text* as JSON against ``self.json_schema``."""
        violations: list[str] = []
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            violations.append(f"Invalid JSON: {exc}")
            return violations

        if not isinstance(data, dict):
            violations.append(f"Expected JSON object, got {type(data).__name__}.")
            return violations

        schema = self.json_schema or {}
        required = schema.get("required_fields", [])
        field_types = schema.get("field_types", {})

        for field_name in required:
            if field_name not in data:
                violations.append(f"Missing required JSON field: '{field_name}'")

        for field_name, expected_type in field_types.items():
            if field_name in data:
                actual = type(data[field_name]).__name__
                if actual != expected_type:
                    violations.append(
                        f"Field '{field_name}': expected {expected_type}, got {actual}."
                    )

        return violations
