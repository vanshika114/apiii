"""Tests for active HTTP checks against the vulnerable lab (in-process)."""

import asyncio
import json
from typing import Any

import httpx
import pytest

from app.lab import data
from app.lab.app import app as lab_app
from app.scanner.checks import http_checks, injection_checks
from helpers import make_ctx, make_endpoint, run_check

BASE = "http://127.0.0.1:8001"


@pytest.fixture(autouse=True)
def reset_lab():
    data.reset_state()
    yield
    data.reset_state()


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=lab_app),
        base_url=BASE,
        timeout=10.0,
    )


def _run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# Transport checks
# ---------------------------------------------------------------------------


def test_security_headers_missing_on_v1() -> None:
    async def go():
        async with _client() as client:
            ctx = make_ctx(client, base_url=BASE)
            return await http_checks.check_security_headers(ctx)

    findings = _run(go())
    titles = " ".join(f.title for f in findings)
    assert "security headers" in titles.lower()


def test_https_flags_cleartext() -> None:
    async def go():
        async with _client() as client:
            ctx = make_ctx(client, base_url=BASE)
            return await http_checks.check_https(ctx)

    findings = _run(go())
    assert len(findings) == 1
    assert findings[0].severity == "medium"


def test_cors_flags_wildcard() -> None:
    async def go():
        async with _client() as client:
            ctx = make_ctx(client, base_url=BASE, endpoints=[make_endpoint("GET", "/lab/v1/config")])
            return await http_checks.check_cors(ctx)

    findings = _run(go())
    assert any("CORS" in f.title for f in findings)


def test_undocumented_endpoints_finds_internal_metrics() -> None:
    async def go():
        async with _client() as client:
            ctx = make_ctx(
                client,
                base_url=BASE,
                endpoints=[make_endpoint("GET", "/lab/v1/users/{user_id}")],
            )
            return await http_checks.check_undocumented_endpoints(ctx)

    findings = _run(go())
    paths = {f.evidence.get("path") for f in findings}
    assert "/lab/v1/internal/metrics" in paths


# ---------------------------------------------------------------------------
# Dynamic checks — vulnerable vs secure differentiation
# ---------------------------------------------------------------------------

DYNAMIC_CONFIG = {
    "dynamic_testing": True,
    "test_accounts": {
        "user_a": "lab-token-alice",
        "user_b": "lab-token-bob",
        "admin": "lab-token-admin",
    },
}

V1_ENDPOINTS = [
    make_endpoint("GET", "/lab/v1/users/{user_id}", requires_auth=True,
                  parameters=[{"name": "user_id", "in": "path", "required": True, "schema": {"type": "integer"}}]),
    make_endpoint("GET", "/lab/v1/admin/users", requires_auth=True),
    make_endpoint("POST", "/lab/v1/items", requires_auth=True,
                  request_body={"content_types": ["application/json"], "schema": {"type": "object", "properties": {}}}),
    make_endpoint("GET", "/lab/v1/search", requires_auth=False,
                  parameters=[{"name": "q", "in": "query", "schema": {"type": "string"}}]),
]

V2_ENDPOINTS = [
    make_endpoint("GET", "/lab/v2/users/{user_id}", requires_auth=True,
                  parameters=[{"name": "user_id", "in": "path", "required": True, "schema": {"type": "integer"}}]),
    make_endpoint("GET", "/lab/v2/admin/users", requires_auth=True),
    make_endpoint("POST", "/lab/v2/items", requires_auth=True,
                  request_body={"content_types": ["application/json"], "schema": {"type": "object", "properties": {"name": {}, "price": {}}}}),
    make_endpoint("GET", "/lab/v2/search", requires_auth=False,
                  parameters=[{"name": "q", "in": "query", "schema": {"type": "string"}}]),
]


def test_bola_detected_on_v1_not_v2() -> None:
    async def go():
        async with _client() as client:
            v1 = make_ctx(client, base_url=BASE, endpoints=V1_ENDPOINTS, config=DYNAMIC_CONFIG)
            v2 = make_ctx(client, base_url=BASE, endpoints=V2_ENDPOINTS, config=DYNAMIC_CONFIG)
            return await http_checks.check_bola(v1), await http_checks.check_bola(v2)

    v1_findings, v2_findings = _run(go())
    assert len(v1_findings) == 1
    assert v1_findings[0].severity == "high"
    # v0.4.0: /me identity resolution demonstrates owner mismatch -> confirmed.
    assert v1_findings[0].confidence == "confirmed"
    assert v1_findings[0].evidence["detection_result"] == "confirmed"
    assert v2_findings == []


def test_bfla_detected_on_v1_not_v2() -> None:
    async def go():
        async with _client() as client:
            v1 = make_ctx(client, base_url=BASE, endpoints=V1_ENDPOINTS, config=DYNAMIC_CONFIG)
            v2 = make_ctx(client, base_url=BASE, endpoints=V2_ENDPOINTS, config=DYNAMIC_CONFIG)
            return await http_checks.check_bfla(v1), await http_checks.check_bfla(v2)

    v1_findings, v2_findings = _run(go())
    assert len(v1_findings) == 1
    assert v1_findings[0].check_id == "http.bfla"
    assert v2_findings == []


def test_mass_assignment_detected_on_v1_not_v2() -> None:
    async def go():
        async with _client() as client:
            v1 = make_ctx(client, base_url=BASE, endpoints=V1_ENDPOINTS, config=DYNAMIC_CONFIG)
            v2 = make_ctx(client, base_url=BASE, endpoints=V2_ENDPOINTS, config=DYNAMIC_CONFIG)
            return await http_checks.check_mass_assignment(v1), await http_checks.check_mass_assignment(v2)

    v1_findings, v2_findings = _run(go())
    assert len(v1_findings) == 1
    assert v1_findings[0].confidence == "confirmed"
    assert v2_findings == []


def test_injection_indicator_on_v1() -> None:
    async def go():
        async with _client() as client:
            ctx = make_ctx(client, base_url=BASE, endpoints=V1_ENDPOINTS, config=DYNAMIC_CONFIG)
            return await injection_checks.check_injection(ctx)

    findings = _run(go())
    assert any(f.endpoint_path == "/lab/v1/search" for f in findings)


def test_injection_not_flagged_on_v2() -> None:
    async def go():
        async with _client() as client:
            ctx = make_ctx(client, base_url=BASE, endpoints=V2_ENDPOINTS, config=DYNAMIC_CONFIG)
            return await injection_checks.check_injection(ctx)

    findings = _run(go())
    assert all(f.endpoint_path != "/lab/v2/search" for f in findings)


def test_auth_enforcement_detects_open_endpoint() -> None:
    # v1 users endpoint requires a token; unauthenticated request -> 401, no finding.
    # We simulate a misconfigured endpoint by marking a public path as protected.
    endpoints = [make_endpoint("GET", "/lab/v1/ratelimited/data", requires_auth=True)]

    async def go():
        async with _client() as client:
            ctx = make_ctx(client, base_url=BASE, endpoints=endpoints, config=DYNAMIC_CONFIG)
            return await http_checks.check_auth_enforcement(ctx)

    findings = _run(go())
    assert len(findings) == 1
    assert findings[0].confidence == "confirmed"


def test_rate_limiting_flags_v1_but_not_v2() -> None:
    async def go():
        async with _client() as client:
            v1 = make_ctx(client, base_url=BASE, endpoints=[make_endpoint("GET", "/lab/v1/ratelimited/data")])
            v2 = make_ctx(client, base_url=BASE, endpoints=[make_endpoint("GET", "/lab/v2/ratelimited/data")])
            return await http_checks.check_rate_limiting(v1), await http_checks.check_rate_limiting(v2)

    v1_findings, v2_findings = _run(go())
    assert len(v1_findings) == 1
    assert "No rate limiting" in v1_findings[0].title
    # v2 rate limiter allows 10/min; 20 probes must trip it.
    assert v2_findings == []


# ---------------------------------------------------------------------------
# BOLA accuracy — MockTransport scenarios (no lab needed)
# ---------------------------------------------------------------------------

BOLA_ENDPOINT = make_endpoint(
    "GET", "/items/{item_id}", requires_auth=True,
    parameters=[{"name": "item_id", "in": "path", "required": True, "schema": {"type": "integer"}}],
)
BOLA_CONFIG = {"dynamic_testing": True, "test_accounts": {"user_a": "tok-a", "user_b": "tok-b"}}


def _mock_ctx(handler) -> "object":
    import httpx
    from helpers import make_ctx as _mc

    client = httpx.AsyncClient(
        transport=httpx.MockTransport(handler), base_url="http://targets.test"
    )
    return _mc(client, base_url="http://targets.test", endpoints=[BOLA_ENDPOINT], config=BOLA_CONFIG)


def _run_with_client(coro_fn):
    return _run(coro_fn())


def test_bola_potential_for_cross_account_object() -> None:
    """Two accounts, same object, JSON record -> potential (never confirmed)."""
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"id": 1, "owner": "someone", "secret": "x"})

    async def go():
        ctx = _mock_ctx(handler)
        async with ctx.client:
            return await http_checks.check_bola(ctx)

    findings = _run_with_client(go)
    assert len(findings) == 1
    assert findings[0].confidence == "potential"
    assert findings[0].severity == "high"
    assert findings[0].evidence["object_tests"][0]["statuses"] == [200, 200]


def test_bola_potential_even_when_spec_declares_auth() -> None:
    """requires_auth=True must NOT upgrade confidence — ownership is unknown."""
    ep = make_endpoint("GET", "/items/{item_id}", requires_auth=True,
                       parameters=[{"name": "item_id", "in": "path", "required": True, "schema": {"type": "integer"}}])

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"id": 1})

    async def go():
        import httpx
        from helpers import make_ctx
        client = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://t.test")
        ctx = make_ctx(client, base_url="http://t.test", endpoints=[ep], config=BOLA_CONFIG)
        async with client:
            return await http_checks.check_bola(ctx)

    findings = _run_with_client(go)
    assert len(findings) == 1
    assert findings[0].confidence == "potential"


def test_bola_no_finding_when_second_account_denied() -> None:
    """403 for one account -> object-level authz working, no finding."""
    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        if "tok-a" in auth:
            return httpx.Response(200, json={"id": 1})
        return httpx.Response(403, json={"detail": "Forbidden"})

    async def go():
        ctx = _mock_ctx(handler)
        async with ctx.client:
            return await http_checks.check_bola(ctx)

    assert _run_with_client(go) == []


def test_bola_no_finding_for_non_json_shared_response() -> None:
    """Both 200 but HTML (not an object record) -> not meaningful evidence."""
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>shared page</html>",
                              headers={"content-type": "text/html"})

    async def go():
        ctx = _mock_ctx(handler)
        async with ctx.client:
            return await http_checks.check_bola(ctx)

    assert _run_with_client(go) == []


def test_bola_shared_object_documented_as_potential() -> None:
    """Legitimate shared object (identical bodies) still yields only 'potential'."""
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"doc": "shared-org-doc"})

    async def go():
        ctx = _mock_ctx(handler)
        async with ctx.client:
            return await http_checks.check_bola(ctx)

    findings = _run_with_client(go)
    assert len(findings) == 1
    assert findings[0].confidence == "potential"
    assert findings[0].evidence["object_tests"][0]["identical_bodies"] is True


def test_bola_no_finding_for_asymmetric_payload_shapes() -> None:
    """One account gets an object, the other a list -> not object evidence."""
    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        if "tok-a" in auth:
            return httpx.Response(200, json={"id": 1, "owner": "a"})
        return httpx.Response(200, json=[{"id": 1}])

    async def go():
        ctx = _mock_ctx(handler)
        async with ctx.client:
            return await http_checks.check_bola(ctx)

    assert _run_with_client(go) == []


def test_bola_uses_first_two_accounts_only() -> None:
    """With 3+ accounts, detection still uses the first two user tokens."""
    config = {
        "dynamic_testing": True,
        "test_accounts": {"user_a": "tok-a", "user_b": "tok-b", "user_c": "tok-c"},
    }

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"id": 1, "shared": True})

    async def go():
        import httpx
        from helpers import make_ctx
        client = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://t.test")
        ctx = make_ctx(client, base_url="http://t.test", endpoints=[BOLA_ENDPOINT], config=config)
        async with client:
            return await http_checks.check_bola(ctx)

    findings = _run_with_client(go)
    assert len(findings) == 1
    assert findings[0].confidence == "potential"
