"""Pytest fixtures.

Environment variables are set before the application is imported so the
SQLAlchemy engine is created against an isolated in-memory database.
"""

import os

os.environ["DATABASE_URL"] = "sqlite:///:memory:"
os.environ["APP_NAME"] = "API Sentinel"
os.environ["APP_VERSION"] = "0.2.0"
os.environ["CORS_ORIGINS"] = "http://localhost:5173,http://127.0.0.1:5173"

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from app.main import create_app


@pytest.fixture
def client() -> Iterator[TestClient]:
    """Return a client whose lifespan opens and closes with the test."""
    application = create_app()
    with TestClient(application) as test_client:
        yield test_client
