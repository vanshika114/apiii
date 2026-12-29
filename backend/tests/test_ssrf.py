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


# --- v0.3.1: lab hostname validation (V2) -----------------------------------


def _patch_ips(monkeypatch: pytest.MonkeyPatch, ips: list[str]) -> None:
    import ipaddress
    from app.security import ssrf

    monkeypatch.setattr(
        ssrf, "resolve_host_ips",
        lambda host: [ipaddress.ip_address(i) for i in ips],
    )


def test_lab_allows_loopback_literals() -> None:
    assert validate_scan_url("http://127.0.0.1:8001", allow_local=True)
    assert validate_scan_url("http://[::1]:8001", allow_local=True)
    assert validate_scan_url("http://localhost:8001", allow_local=True)


def test_lab_blocks_private_ip_literals() -> None:
    for url in ("http://192.168.1.10", "http://10.0.0.5", "http://169.254.169.254"):
        with pytest.raises(TargetValidationError):
            validate_scan_url(url, allow_local=True)


def test_lab_blocks_hostname_resolving_to_rfc1918(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_ips(monkeypatch, ["192.168.1.20"])
    with pytest.raises(TargetValidationError):
        validate_scan_url("http://nas.local", allow_local=True)


def test_lab_blocks_public_hostname(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_ips(monkeypatch, ["93.184.216.34"])
    with pytest.raises(TargetValidationError):
        validate_scan_url("http://example.com", allow_local=True)


def test_lab_blocks_metadata_and_intranet_hostnames(monkeypatch: pytest.MonkeyPatch) -> None:
    for host, ip in (("metadata.google.internal", "169.254.169.254"),
                     ("intranet.corp", "10.1.2.3")):
        _patch_ips(monkeypatch, [ip])
        with pytest.raises(TargetValidationError):
            validate_scan_url(f"http://{host}/", allow_local=True)


def test_lab_blocks_mixed_public_private_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_ips(monkeypatch, ["127.0.0.1", "192.168.1.5"])
    with pytest.raises(TargetValidationError):
        validate_scan_url("http://sneaky.local", allow_local=True)


def test_lab_allows_hostname_resolving_to_loopback(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_ips(monkeypatch, ["127.0.0.1"])
    assert validate_scan_url("http://my-lab-box.local", allow_local=True)


def test_lab_fails_closed_on_resolution_error(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.security import ssrf

    def boom(host: str):
        raise TargetValidationError("cannot resolve")

    monkeypatch.setattr(ssrf, "resolve_host_ips", boom)
    with pytest.raises(TargetValidationError):
        validate_scan_url("http://anything.example", allow_local=True)


def test_external_still_allows_public_hostname(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_ips(monkeypatch, ["93.184.216.34"])
    assert validate_scan_url("http://example.com", allow_local=False)


# --- v0.3.1: pinning applies to EVERY request (V1) ---------------------------


def test_every_request_to_same_host_is_pinned(monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression for V1: request 2..N must be pinned, not just request 1."""
    import asyncio
    import ipaddress

    import httpx

    from app.security import ssrf

    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, json={})

    monkeypatch.setattr(
        ssrf, "resolve_host_ips",
        lambda host: [ipaddress.ip_address("93.184.216.34")],
    )

    async def go():
        transport = ssrf.PinnedAsyncTransport(allow_local=False, inner=httpx.MockTransport(handler))
        async with httpx.AsyncClient(transport=transport) as client:
            for path in ("/a", "/b", "/c"):
                await client.get(f"http://example.com{path}")

    asyncio.run(go())
    assert seen == [
        "http://93.184.216.34/a",
        "http://93.184.216.34/b",
        "http://93.184.216.34/c",
    ]


def test_host_header_preserved_on_every_pinned_request(monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio
    import ipaddress

    import httpx

    from app.security import ssrf

    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("host", ""))
        return httpx.Response(200)

    monkeypatch.setattr(
        ssrf, "resolve_host_ips",
        lambda host: [ipaddress.ip_address("93.184.216.34")],
    )

    async def go():
        transport = ssrf.PinnedAsyncTransport(allow_local=False, inner=httpx.MockTransport(handler))
        async with httpx.AsyncClient(transport=transport) as client:
            await client.get("http://example.com:8080/x")
            await client.get("http://example.com:8080/y")

    asyncio.run(go())
    assert seen == ["example.com:8080", "example.com:8080"]


def test_pinning_falls_back_across_multiple_ips(monkeypatch: pytest.MonkeyPatch) -> None:
    """If the first pinned IP refuses connection, the next validated IP is tried."""
    import asyncio
    import ipaddress

    import httpx

    from app.security import ssrf

    attempts: list[str] = []

    class FlakyInner(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            attempts.append(str(request.url))
            if "93.184.216.34" in str(request.url):
                raise httpx.ConnectError("refused", request=request)
            return httpx.Response(200, json={"ok": True})

        async def aclose(self) -> None:
            pass

    monkeypatch.setattr(
        ssrf, "resolve_host_ips",
        lambda host: [ipaddress.ip_address("93.184.216.34"), ipaddress.ip_address("93.184.216.35")],
    )

    async def go():
        transport = ssrf.PinnedAsyncTransport(allow_local=False, inner=FlakyInner())
        async with httpx.AsyncClient(transport=transport) as client:
            return await client.get("http://example.com/x")

    resp = asyncio.run(go())
    assert resp.status_code == 200
    assert attempts == ["http://93.184.216.34/x", "http://93.184.216.35/x"]


def test_https_requests_validated_but_not_pinned(monkeypatch: pytest.MonkeyPatch) -> None:
    """HTTPS must keep hostname (TLS SNI/cert verification) - never IP-pinned."""
    import asyncio
    import ipaddress

    import httpx

    from app.security import ssrf

    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200)

    monkeypatch.setattr(
        ssrf, "resolve_host_ips",
        lambda host: [ipaddress.ip_address("93.184.216.34")],
    )

    async def go():
        transport = ssrf.PinnedAsyncTransport(allow_local=False, inner=httpx.MockTransport(handler))
        async with httpx.AsyncClient(transport=transport) as client:
            await client.get("https://example.com/secure")
            await client.get("https://example.com/secure2")

    asyncio.run(go())
    # Hostname preserved so TLS verification still validates the real cert.
    assert seen == ["https://example.com/secure", "https://example.com/secure2"]


def test_transport_rejects_invalid_port_and_credentials() -> None:
    import asyncio

    import httpx

    from app.security.ssrf import PinnedAsyncTransport

    async def go():
        transport = PinnedAsyncTransport(allow_local=False, inner=httpx.MockTransport(lambda r: httpx.Response(200)))
        async with httpx.AsyncClient(transport=transport) as client:
            await client.get("http://user:pass@example.com/")

    with pytest.raises(httpx.HTTPError):
        asyncio.run(go())
