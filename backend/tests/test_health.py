"""Tests for GET /api/health."""

import pytest
from fastapi.testclient import TestClient


def test_health_returns_application_status_and_version(client: TestClient) -> None:
    response = client.get("/api/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "healthy",
        "application": "API Sentinel",
        "version": "0.2.0",
        "database": "connected",
    }


def test_health_reports_database_outage_without_internal_details(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_connection() -> None:
        raise RuntimeError("disk unavailable at /secret/path")

    monkeypatch.setattr("app.api.health.check_database_connection", fail_connection)

    response = client.get("/api/health")

    assert response.status_code == 503
    assert response.json() == {
        "status": "unhealthy",
        "application": "API Sentinel",
        "version": "0.2.0",
        "database": "unavailable",
    }
    assert "secret" not in response.text


def test_cors_allows_local_frontend_origin(client: TestClient) -> None:
    response = client.get(
        "/api/health",
        headers={"Origin": "http://127.0.0.1:5173"},
    )

    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://127.0.0.1:5173"


def test_cors_does_not_allow_unconfigured_origin(client: TestClient) -> None:
    response = client.get(
        "/api/health",
        headers={"Origin": "https://example.com"},
    )

    assert response.status_code == 200
    assert "access-control-allow-origin" not in response.headers
