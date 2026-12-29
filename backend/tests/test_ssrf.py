"""Tests for SSRF / target-validation safeguards."""

import pytest

from app.security.ssrf import TargetValidationError, validate_scan_url


def test_rejects_non_http_schemes() -> None:
    for url in ("ftp://example.com", "file:///etc/passwd", "gopher://x", "notaurl"):
        with pytest.raises(TargetValidationError):
            validate_scan_url(url, allow_local=True)


def test_rejects_loopback_for_external() -> None:
    for url in ("http://127.0.0.1:8000", "http://localhost:8000", "http://[::1]:8000"):
        with pytest.raises(TargetValidationError):
            validate_scan_url(url, allow_local=False)


def test_allows_loopback_for_local_targets() -> None:
    assert validate_scan_url("http://127.0.0.1:8001", allow_local=True).startswith("http")
    assert validate_scan_url("http://localhost:8001", allow_local=True).startswith("http")


def test_rejects_private_ip_literal() -> None:
    for url in ("http://10.0.0.5", "http://192.168.1.10", "http://169.254.169.254/latest"):
        with pytest.raises(TargetValidationError):
            validate_scan_url(url, allow_local=False)


def test_rejects_unresolvable_host() -> None:
    with pytest.raises(TargetValidationError):
        validate_scan_url("http://nonexistent.invalid", allow_local=False)


def test_rejects_embedded_credentials() -> None:
    with pytest.raises(TargetValidationError):
        validate_scan_url("http://user:pass@example.com", allow_local=True)


# --- pin_request_url / transport regression tests ---------------------------


def test_pin_request_url_rewrites_to_validated_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    import ipaddress

    from app.security import ssrf

    monkeypatch.setattr(
        ssrf, "resolve_host_ips",
        lambda host: [ipaddress.ip_address("93.184.216.34")],
    )
    url, headers = ssrf.pin_request_url("http://example.com:8080/a/b?x=1")
    assert url == "http://93.184.216.34:8080/a/b?x=1"
    assert headers == {"Host": "example.com:8080"}


def test_pin_request_url_blocks_private_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    import ipaddress

    from app.security import ssrf

    monkeypatch.setattr(
        ssrf, "resolve_host_ips",
        lambda host: [ipaddress.ip_address("10.1.2.3")],
    )
    with pytest.raises(TargetValidationError):
        ssrf.pin_request_url("http://rebind.example.com/")


def test_pin_request_url_leaves_ip_literals_and_https(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.security import ssrf

    called = []
    monkeypatch.setattr(ssrf, "resolve_host_ips", lambda h: called.append(h) or [])
    url, headers = ssrf.pin_request_url("http://93.184.216.34/x")
    assert url == "http://93.184.216.34/x" and headers == {}
    url, headers = ssrf.pin_request_url("https://example.com/x")
    assert url == "https://example.com/x" and headers == {}
    assert called == []


def test_context_rejects_absolute_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """A crafted endpoint path must never leave the target origin."""
    import asyncio
    from types import SimpleNamespace

    from app.scanner.context import ScanContext

    ctx = ScanContext(
        target=SimpleNamespace(base_url="http://127.0.0.1:8001"),  # type: ignore[arg-type]
        scan=SimpleNamespace(),  # type: ignore[arg-type]
        endpoints=[], spec_info={}, config={}, client=None,  # type: ignore[arg-type]
    )
    for bad in ("http://169.254.169.254/latest", "//evil.com/x", "evil.com/x", "https://x"):
        assert asyncio.run(ctx.get(bad)) is None


def test_transport_validates_and_pins(monkeypatch: pytest.MonkeyPatch) -> None:
    """PinnedAsyncTransport validates each new host and pins HTTP to the IP."""
    import asyncio
    import ipaddress

    import httpx

    from app.security import ssrf

    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["host"] = request.headers.get("host", "")
        return httpx.Response(200, json={"ok": True})

    monkeypatch.setattr(
        ssrf, "resolve_host_ips",
        lambda host: [ipaddress.ip_address("93.184.216.34")],
    )

    async def go():
        transport = ssrf.PinnedAsyncTransport(allow_local=False, inner=httpx.MockTransport(handler))
        async with httpx.AsyncClient(transport=transport) as client:
            return await client.get("http://example.com:8080/path")

    resp = asyncio.run(go())
    assert resp.status_code == 200
    assert seen["url"] == "http://93.184.216.34:8080/path"
    assert seen["host"] == "example.com:8080"


def test_transport_rejects_blocked_host() -> None:
    import asyncio

    import httpx

    from app.security.ssrf import PinnedAsyncTransport, TargetValidationError

    async def go():
        transport = PinnedAsyncTransport(allow_local=False, inner=httpx.MockTransport(lambda r: httpx.Response(200)))
        async with httpx.AsyncClient(transport=transport) as client:
            await client.get("http://127.0.0.1:8001/")

    with pytest.raises((TargetValidationError, httpx.HTTPError)):
        asyncio.run(go())
