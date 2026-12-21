"""Tests for the output validation guardrail."""

import json

import pytest

from aegis.guardrails.output_validator import OutputValidator
from aegis.models.request import GuardrailRequest
from aegis.models.results import Verdict


@pytest.fixture
def guardrail():
    return OutputValidator(max_length=1000)


class TestOutputValidation:
    def test_skip_input_direction(self, guardrail):
        req = GuardrailRequest(text="user input", direction="input")
        result = guardrail.check(req)
        assert result.verdict == Verdict.PASS

    def test_valid_output(self, guardrail):
        req = GuardrailRequest(text="Here is the answer.", direction="output")
        result = guardrail.check(req)
        assert result.verdict == Verdict.PASS

    def test_exceeds_max_length(self):
        validator = OutputValidator(max_length=50)
        req = GuardrailRequest(text="x" * 100, direction="output")
        result = validator.check(req)
        assert result.verdict == Verdict.BLOCK
        assert "exceeds max length" in result.details["violations"][0]

    def test_required_pattern_present(self):
        validator = OutputValidator(required_patterns=[r"\bsources?\b"])
        req = GuardrailRequest(
            text="According to our source, the data shows...", direction="output"
        )
        result = validator.check(req)
        assert result.verdict == Verdict.PASS

    def test_required_pattern_missing(self):
        validator = OutputValidator(required_patterns=[r"\bsources?\b"])
        req = GuardrailRequest(text="The data shows improvement.", direction="output")
        result = validator.check(req)
        assert result.verdict == Verdict.BLOCK

    def test_forbidden_pattern_absent(self):
        validator = OutputValidator(forbidden_patterns=[r"(?i)\btodo\b"])
        req = GuardrailRequest(text="The implementation is complete.", direction="output")
        result = validator.check(req)
        assert result.verdict == Verdict.PASS

    def test_forbidden_pattern_present(self):
        validator = OutputValidator(forbidden_patterns=[r"(?i)\btodo\b"])
        req = GuardrailRequest(text="TODO: finish this later", direction="output")
        result = validator.check(req)
        assert result.verdict == Verdict.BLOCK


class TestJSONValidation:
    def test_valid_json_with_schema(self):
        schema = {
            "required_fields": ["name", "age"],
            "field_types": {"name": "str", "age": "int"},
        }
        validator = OutputValidator(json_schema=schema)
        data = json.dumps({"name": "Alice", "age": 30})
        req = GuardrailRequest(text=data, direction="output")
        result = validator.check(req)
        assert result.verdict == Verdict.PASS

    def test_missing_required_field(self):
        schema = {"required_fields": ["name", "age"]}
        validator = OutputValidator(json_schema=schema)
        data = json.dumps({"name": "Alice"})
        req = GuardrailRequest(text=data, direction="output")
        result = validator.check(req)
        assert result.verdict == Verdict.BLOCK

    def test_wrong_field_type(self):
        schema = {"field_types": {"age": "int"}}
        validator = OutputValidator(json_schema=schema)
        data = json.dumps({"age": "thirty"})
        req = GuardrailRequest(text=data, direction="output")
        result = validator.check(req)
        assert result.verdict == Verdict.BLOCK

    def test_invalid_json(self):
        schema = {"required_fields": ["name"]}
        validator = OutputValidator(json_schema=schema)
        req = GuardrailRequest(text="not json at all {", direction="output")
        result = validator.check(req)
        assert result.verdict == Verdict.BLOCK
