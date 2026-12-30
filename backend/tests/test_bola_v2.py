"""v0.4.0 BOLA evidence-backed verification tests (MockTransport)."""

import asyncio
import sys
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).parent))
from helpers import make_ctx, make_endpoint  # noqa: E402

from app.scanner.checks import http_checks  # noqa: E402

EP = make_endpoint(
    "GET", "/items/{item_id}", requires_auth=True,
    parameters=[{"name": "item_id", "in": "path", "required": True, "schema": {"type": "integer"}}],
)
CONFIG = {"dynamic_testing": True, "test_accounts": {"user_a": "tok-a", "user_b": "tok-b"}}


def _ctx(handler, config=None, endpoints=None):
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://t.test")
    return make_ctx(client, base_url="http://t.test",
                    endpoints=endpoints or [EP], config=config or CONFIG)


def _run(ctx):
    async def go():
        async with ctx.client:
            return await http_checks.check_bola(ctx)
    return asyncio.run(go())


def _me_handler(identities: dict[str, str]):
    """Handler where /me returns per-token identity and /items/{id} an owned object."""
    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        token = auth.removeprefix("Bearer ")
        if request.url.path == "/me":
            name = identities.get(token)
            if name is None:
                return httpx.Response(401, json={"detail": "bad token"})
            return httpx.Response(200, json={"username": name, "id": 1})
        if "/items/" in request.url.path:
            return httpx.Response(200, json={"id": 1, "owner": "alice", "data": "secret"})
        return httpx.Response(404)
    return handler


def test_bola_confirmed_on_owner_identity_mismatch() -> None:
    """Observed identities + owner mismatch -> CONFIRMED."""
    ctx = _ctx(_me_handler({"tok-a": "alice", "tok-b": "bob"}))
    findings = _run(ctx)
    assert len(findings) == 1
    f = findings[0]
    assert f.confidence == "confirmed"
    assert f.evidence["detection_result"] == "confirmed"
    mismatches = f.evidence["object_tests"][0]["mismatches"]
    assert any(m["account"] == "user_b" and m["owner"] == "alice" for m in mismatches)


def test_bola_potential_when_identity_unresolved() -> None:
    """No /me endpoint -> two 200s stay POTENTIAL, never confirmed."""
    def handler(request: httpx.Request) -> httpx.Response:
        if "/items/" in request.url.path:
            return httpx.Response(200, json={"id": 1, "owner": "alice"})
        return httpx.Response(404)
    findings = _run(_ctx(handler))
    assert len(findings) == 1
    assert findings[0].confidence == "potential"
    assert findings[0].evidence["detection_result"] == "potential"


def test_bola_config_hint_alone_stays_potential() -> None:
    """Caller-supplied identity hints are unverified -> potential only."""
    config = {"dynamic_testing": True, "test_accounts": {
        "user_a": {"token": "tok-a", "identity": "alice"},
        "user_b": {"token": "tok-b", "identity": "bob"},
    }}
    def handler(request: httpx.Request) -> httpx.Response:
        if "/items/" in request.url.path:
            return httpx.Response(200, json={"id": 1, "owner": "alice"})
        return httpx.Response(404)
    findings = _run(_ctx(handler, config=config))
    assert len(findings) == 1
    assert findings[0].confidence == "potential"


def test_bola_same_identity_is_inconclusive() -> None:
    """Both tokens resolving to the same identity -> inconclusive, no finding."""
    ctx = _ctx(_me_handler({"tok-a": "alice", "tok-b": "alice"}))
    findings = _run(ctx)
    assert findings == []


def test_bola_rejected_credentials_informational() -> None:
    """All identity probes 401 -> inconclusive informational finding."""
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"detail": "unauthorized"})
    findings = _run(_ctx(handler))
    assert len(findings) == 1
    assert findings[0].confidence == "informational"
    assert "credentials" in findings[0].title.lower()


def test_bola_mixed_statuses_not_detected() -> None:
    """One 200 one 403 -> authorization working, no finding."""
    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        if "/items/" in request.url.path:
            return httpx.Response(200 if "tok-a" in auth else 403, json={"id": 1})
        return httpx.Response(404)
    assert _run(_ctx(handler)) == []


def test_bola_non_object_responses_inconclusive_no_finding() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if "/items/" in request.url.path:
            return httpx.Response(200, text="<html>ok</html>")
        return httpx.Response(404)
    assert _run(_ctx(handler)) == []


def test_bola_owner_matching_caller_not_flagged() -> None:
    """Object owner == each caller's own identity pattern -> no mismatch."""
    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        if request.url.path == "/me":
            name = "alice" if "tok-a" in auth else "bob"
            return httpx.Response(200, json={"username": name})
        if "/items/" in request.url.path:
            # Each account sees only its own record (secure behavior).
            owner = "alice" if "tok-a" in auth else "bob"
            return httpx.Response(200, json={"id": 1, "owner": owner})
        return httpx.Response(404)
    # alice sees owner=alice (match), bob sees owner=bob (match) -> no mismatch.
    findings = _run(_ctx(handler))
    assert findings == []


def test_credentials_redacted_from_evidence() -> None:
    """Tokens must never appear in stored evidence bodies."""
    ep = make_endpoint("GET", "/admin/users", requires_auth=True)

    def handler(request: httpx.Request) -> httpx.Response:
        # Simulate an API that echoes the Authorization header back.
        return httpx.Response(200, json={"debug": request.headers.get("authorization", "")})

    config = {"dynamic_testing": True,
              "test_accounts": {"user_a": "tok-a-secret", "user_b": "tok-b-secret"}}
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://t.test")
    ctx = make_ctx(client, base_url="http://t.test", endpoints=[ep], config=config)

    async def go():
        async with client:
            return await http_checks.check_bfla(ctx)

    findings = asyncio.run(go())
    assert len(findings) == 1
    blob = str(findings[0].evidence)
    assert "tok-a-secret" not in blob
    assert "tok-b-secret" not in blob
    assert "***REDACTED***" in blob


# --- v0.4.0 remediation regression tests (D1/D2) ----------------------------

def test_bola_third_party_owner_never_confirmed() -> None:
    """D1: owner attributable to NO configured account -> potential, not confirmed."""
    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        if request.url.path == "/me":
            name = "alice" if "tok-a" in auth else "bob"
            return httpx.Response(200, json={"username": name})
        if "/items/" in request.url.path:
            return httpx.Response(200, json={"id": 1, "owner": "shared-team", "doc": "public"})
        return httpx.Response(404)
    findings = _run(_ctx(handler))
    assert len(findings) == 1
    assert findings[0].confidence == "potential"
    assert findings[0].evidence["detection_result"] == "potential"


def test_bola_numeric_owner_vs_username_identity_not_confirmed() -> None:
    """D2: user_id owner vs username identity -> format mismatch -> potential."""
    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        if request.url.path == "/me":
            name = "alice" if "tok-a" in auth else "bob"
            return httpx.Response(200, json={"username": name})
        if "/items/" in request.url.path:
            return httpx.Response(200, json={"id": 1, "user_id": 2, "data": "x"})
        return httpx.Response(404)
    findings = _run(_ctx(handler))
    assert len(findings) == 1
    assert findings[0].confidence == "potential"


def test_bola_confirmed_when_owner_is_other_account_by_email() -> None:
    """Owner given as email still matches the other account's /me email field."""
    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        if request.url.path == "/me":
            if "tok-a" in auth:
                return httpx.Response(200, json={"username": "alice", "email": "alice@x.test"})
            return httpx.Response(200, json={"username": "bob", "email": "bob@x.test"})
        if "/items/" in request.url.path:
            return httpx.Response(200, json={"id": 1, "owner": "alice@x.test", "data": "x"})
        return httpx.Response(404)
    findings = _run(_ctx(handler))
    assert len(findings) == 1
    assert findings[0].confidence == "confirmed"


def test_bola_confirmed_requires_owner_side_observed() -> None:
    """Owner account identified only via config hint -> potential, not confirmed."""
    config = {"dynamic_testing": True, "test_accounts": {
        "user_a": {"token": "tok-a", "identity": "alice"},
        "user_b": {"token": "tok-b", "identity": "bob"},
    }}
    def handler(request: httpx.Request) -> httpx.Response:
        if "/items/" in request.url.path:
            return httpx.Response(200, json={"id": 1, "owner": "alice", "data": "x"})
        return httpx.Response(404)
    findings = _run(_ctx(handler, config=config))
    assert len(findings) == 1
    assert findings[0].confidence == "potential"


# --- credential-reflection remediation tests --------------------------------

def test_redact_covers_url_encoded_secret_forms() -> None:
    """URL-encoded (%XX and +-for-space) credential forms are redacted."""
    from urllib.parse import quote, quote_plus

    ctx = make_ctx(None, config={
        "test_accounts": {"a": "tok+plus/secret"},
        "auth_token": "auth token/x",
    })
    body = (
        f"plain tok+plus/secret | pct {quote('tok+plus/secret', safe='')} | "
        f"plus {quote_plus('tok+plus/secret', safe='')} | "
        f"auth {quote('auth token/x', safe='')} {quote_plus('auth token/x', safe='')}"
    )
    out = ctx.redact(body)
    for leaked in ("tok+plus/secret", "tok%2Bplus%2Fsecret", "tok%2Bplus%2Fsecret",
                   "auth%20token%2Fx", "auth+token%2Fx", "auth token/x"):
        assert leaked not in out, leaked
    # Unrelated content must survive untouched.
    assert "plain" in out and "pct" in out


def test_security_header_evidence_redacts_reflected_credentials() -> None:
    """A target reflecting a token into Server/X-Powered-By must not leak it."""
    token = "header-reflect-secret"
    config = {"test_accounts": {"user_a": token, "user_b": "tok-b"}}

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, text="ok",
            headers={
                "server": f"nginx {token}",
                "x-powered-by": f"framework/{token}",
            },
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://t.test")
    ctx = make_ctx(client, base_url="http://t.test", endpoints=[], config=config)

    async def go():
        async with client:
            return await http_checks.check_security_headers(ctx)

    findings = asyncio.run(go())
    blob = str([f.evidence for f in findings])
    assert token not in blob
    assert "***REDACTED***" in blob
