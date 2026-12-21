"""Application configuration loaded from environment variables."""

from __future__ import annotations

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Centralised settings — values come from env vars or a ``.env`` file."""

    # LLM
    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"

    # PII guardrail
    pii_enabled: bool = True
    pii_action: str = "redact"  # "redact" | "block"

    # Injection guardrail
    injection_enabled: bool = True
    injection_threshold: float = 0.85

    # Toxicity guardrail
    toxicity_enabled: bool = True
    toxicity_threshold: float = 0.7

    # Hallucination guardrail
    hallucination_enabled: bool = True
    hallucination_similarity_threshold: float = 0.6

    # Output validation
    output_validation_enabled: bool = True
    max_output_tokens: int = 4096

    # Rate limiting
    rate_limit_enabled: bool = True
    rate_limit_rpm: int = 60  # requests per minute
    rate_limit_tpm: int = 100_000  # tokens per minute

    # API
    api_host: str = "0.0.0.0"
    api_port: int = 8000

    model_config = {"env_file": ".env", "env_prefix": "AEGIS_"}


def get_settings() -> Settings:
    """Return a cached ``Settings`` instance."""
    return Settings()
