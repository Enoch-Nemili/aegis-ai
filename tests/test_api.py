"""Tests for the FastAPI endpoints."""

import pytest
from fastapi.testclient import TestClient

from aegis.api.app import create_app


@pytest.fixture
def client():
    app = create_app()
    return TestClient(app)


class TestHealthEndpoint:
    def test_health_check(self, client):
        response = client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert data["service"] == "aegis-ai"


class TestScreenEndpoint:
    def test_screen_clean_text(self, client):
        response = client.post(
            "/api/v1/screen",
            json={"text": "What is machine learning?"},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["allowed"] is True
        assert data["verdict"] == "pass"

    def test_screen_with_pii(self, client):
        response = client.post(
            "/api/v1/screen",
            json={"text": "Email me at test@example.com"},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["allowed"] is True  # PII is redacted, not blocked
        assert "[EMAIL_REDACTED]" in data["text"]

    def test_screen_input_endpoint(self, client):
        response = client.post(
            "/api/v1/screen/input",
            json={"text": "Normal question here"},
        )
        assert response.status_code == 200
        assert response.json()["allowed"] is True

    def test_screen_output_endpoint(self, client):
        response = client.post(
            "/api/v1/screen/output",
            json={"text": "Here is the answer.", "context": ""},
        )
        assert response.status_code == 200
        assert response.json()["allowed"] is True


class TestGuardrailsListEndpoint:
    def test_list_guardrails(self, client):
        response = client.get("/api/v1/guardrails")
        assert response.status_code == 200
        data = response.json()
        assert "guardrails" in data
        assert data["count"] > 0
        names = [g["name"] for g in data["guardrails"]]
        assert "pii" in names
        assert "injection" in names
