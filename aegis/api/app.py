"""FastAPI application factory and route registration."""

from __future__ import annotations

from fastapi import FastAPI

from aegis.api.routes import router


def create_app() -> FastAPI:
    """Build and return the Aegis API application."""
    app = FastAPI(
        title="Aegis AI",
        description=(
            "A modular LLM guardrails framework — PII redaction, "
            "prompt-injection defense, toxicity filtering, hallucination "
            "detection, output validation, and rate limiting."
        ),
        version="0.1.0",
    )
    app.include_router(router, prefix="/api/v1")

    @app.get("/health")
    def health_check():
        return {"status": "healthy", "service": "aegis-ai"}

    return app


app = create_app()
