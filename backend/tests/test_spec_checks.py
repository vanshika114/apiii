"""Tests for spec-derived (static) scanner checks."""

import pytest

from app.scanner.checks import spec_checks
from helpers import make_ctx, make_endpoint, run_check


@pytest.fixture
def ctx_no_auth():
    endpoints = [
        make_endpoint("GET", "/users/{id}", requires_auth=False),
        make_endpoint("GET", "/public/status", requires_auth=False),
        make_endpoint("GET", "/admin/users", requires_auth=False),
        make_endpoint("POST", "/items", requires_auth=True,
                      request_body={"content_types": ["application/json"], "schema": {"type": "object"}}),
        make_endpoint("GET", "/search", requires_auth=False,
                      parameters=[{"name": "q", "in": "query", "schema": {"type": "string"}}]),
        make_endpoint("GET", "/fetch", requires_auth=False,
                      parameters=[{"name": "url", "in": "query", "schema": {"type": "string"}}]),
    ]
    return make_ctx(None, endpoints=endpoints, spec_info={"security_schemes": {}})  # type: ignore[arg-type]


def test_auth_coverage_no_schemes(ctx_no_auth) -> None:
    findings = run_check(spec_checks.check_auth_coverage, ctx_no_auth)
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert "authentication scheme" in findings[0].title.lower()


def test_auth_coverage_per_endpoint() -> None:
    endpoints = [
        make_endpoint("GET", "/users", requires_auth=False),
        make_endpoint("GET", "/secure", requires_auth=True),
    ]
    ctx = make_ctx(None, endpoints=endpoints, spec_info={"security_schemes": {"bearerAuth": {}}})  # type: ignore[arg-type]
    findings = run_check(spec_checks.check_auth_coverage, ctx)
    assert len(findings) == 1
    assert findings[0].endpoint_path == "/users"
    assert findings[0].severity == "high"  # sensitive path


def test_bfla_surface_flags_admin_without_auth() -> None:
    endpoints = [
        make_endpoint("GET", "/admin/users", requires_auth=False),
        make_endpoint("GET", "/admin/config", requires_auth=True),
    ]
    ctx = make_ctx(None, endpoints=endpoints, spec_info={"security_schemes": {"b": {}}})  # type: ignore[arg-type]
    findings = run_check(spec_checks.check_bfla_surface, ctx)
    severities = {f.endpoint_path: f.severity for f in findings}
    assert severities["/admin/users"] == "high"
    assert severities["/admin/config"] == "info"


def test_mass_assignment_surface() -> None:
    endpoints = [
        make_endpoint("POST", "/items", request_body={"schema": {"type": "object"}}),
        make_endpoint("GET", "/items", request_body={"schema": {"type": "object"}}),
    ]
    ctx = make_ctx(None, endpoints=endpoints)  # type: ignore[arg-type]
    findings = run_check(spec_checks.check_mass_assignment_surface, ctx)
    assert len(findings) == 1
    assert findings[0].endpoint_method == "POST"


def test_injection_and_consumption_surface(ctx_no_auth) -> None:
    injection = run_check(spec_checks.check_injection_surface, ctx_no_auth)
    assert any(f.endpoint_path == "/search" for f in injection)
    consumption = run_check(spec_checks.check_unsafe_consumption, ctx_no_auth)
    assert any(f.endpoint_path == "/fetch" for f in consumption)
