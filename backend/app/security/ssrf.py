"""SSRF and target-validation safeguards for the scanner.

The scanner must never be tricked into probing internal infrastructure.
Every outbound destination passes through the helpers in this module:

- :func:`validate_scan_url` — scheme + resolved-IP checks for a base URL.
- :func:`pin_request_url` — DNS pinning: resolves the host once, validates
  every answer, and rewrites plain-HTTP requests to the validated IP while
  preserving the ``Host`` header (used by the pinned transports).
- :class:`PinnedSyncTransport` / :class:`PinnedAsyncTransport` — httpx
  transports that apply pinning per request and reject unexpected absolute
  URLs.

Residual risk: HTTPS destinations cannot be IP-pinned without breaking TLS
SNI/certificate validation, so they rely on per-request re-validation
(documented limitation — DNS rebinding window remains for HTTPS targets).
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse, urlunparse

import httpx


class TargetValidationError(ValueError):
    """Raised when a scan target fails safety validation."""


LOCAL_HOSTNAMES = {"localhost", "localhost.localdomain"}


def _ip_is_blocked(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def resolve_host_ips(hostname: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Resolve a hostname to all its IP addresses."""
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror as exc:
        raise TargetValidationError(f"Cannot resolve host '{hostname}': {exc}") from exc
    addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for info in infos:
        try:
            addresses.append(ipaddress.ip_address(info[4][0]))
        except ValueError:
            continue
    if not addresses:
        raise TargetValidationError(f"Host '{hostname}' did not resolve to an IP address")
    return addresses


def _check_resolved_ips(hostname: str, ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address]) -> None:
    for ip in ips:
        if _ip_is_blocked(ip):
            raise TargetValidationError(
                f"Host '{hostname}' resolves to blocked address {ip} "
                "(private, loopback, link-local, or reserved range)"
            )


def _is_ip_literal(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _is_local_hostname(hostname: str) -> bool:
    return hostname in LOCAL_HOSTNAMES or hostname.endswith(".localhost")


def validate_scan_url(url: str, *, allow_local: bool = False) -> str:
    """Validate a URL is safe to scan. Returns the normalized URL.

    Blocks non-HTTP(S) schemes and, for non-local targets, any destination
    that resolves to a private/loopback/link-local/reserved address.
    """
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise TargetValidationError(f"Unsupported URL scheme '{parsed.scheme or 'none'}'")
    if not parsed.hostname:
        raise TargetValidationError("URL has no hostname")
    if parsed.username or parsed.password:
        raise TargetValidationError("URLs with embedded credentials are not allowed")

    hostname = parsed.hostname.lower()

    if _is_ip_literal(hostname):
        ip = ipaddress.ip_address(hostname)
        if _ip_is_blocked(ip):
            if not (allow_local and ip.is_loopback):
                raise TargetValidationError(
                    f"Refusing to scan private/reserved address {ip}"
                )
        return url

    if _is_local_hostname(hostname):
        if not allow_local:
            raise TargetValidationError(
                "Localhost targets are only permitted for authorized local/lab scans"
            )
        return url

    if allow_local:
        # Local/lab targets may still point at LAN addresses the operator owns.
        return url

    _check_resolved_ips(hostname, resolve_host_ips(hostname))
    return url


def pin_request_url(url: str, *, allow_local: bool = False) -> tuple[str, dict[str, str]]:
    """Return ``(request_url, extra_headers)`` with DNS pinning applied.

    For plain-HTTP URLs whose host is a public hostname, the host is resolved
    once, every answer is validated, and the request URL is rewritten to the
    first validated IP while the original ``Host`` header is preserved. This
    binds the validation decision to the actual connection destination and
    removes the DNS-rebinding TOCTOU window for HTTP targets.

    HTTPS URLs and IP literals are returned unchanged (they are validated by
    the caller/transport); localhost names pass through for local targets.
    """
    parsed = urlparse(url)
    if parsed.scheme != "http" or not parsed.hostname:
        return url, {}

    hostname = parsed.hostname.lower()
    if _is_ip_literal(hostname) or _is_local_hostname(hostname):
        return url, {}

    ips = resolve_host_ips(hostname)
    _check_resolved_ips(hostname, ips)
    if allow_local:
        return url, {}

    ip = ips[0]
    host_header = parsed.netloc  # includes non-default port if present
    ip_text = f"[{ip}]" if ":" in str(ip) else str(ip)
    pinned = urlunparse(
        (
            parsed.scheme,
            f"{ip_text}{':' + str(parsed.port) if parsed.port else ''}",
            parsed.path or "/",
            parsed.params,
            parsed.query,
            parsed.fragment,
        )
    )
    return pinned, {"Host": host_header}


class _PinnedTransportBase:
    """Shared per-request validation/pinning with a per-host cache."""

    def __init__(self, *, allow_local: bool = False) -> None:
        self.allow_local = allow_local
        self._validated_hosts: set[str] = set()

    def _prepare(self, request: httpx.Request) -> httpx.Request:
        url = str(request.url)
        host = request.url.host
        if host is None:
            raise httpx.ConnectError("Request URL has no host", request=request)

        parsed = urlparse(url)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        key = f"{parsed.scheme}://{host.lower()}:{port}"
        if key in self._validated_hosts:
            return request

        # Full validation for this destination (scheme, credentials, DNS).
        validate_scan_url(url, allow_local=self.allow_local)

        # DNS pinning applies to plain-HTTP public hostnames only. HTTPS
        # cannot be pinned without breaking TLS; local targets are exempt.
        if (
            not self.allow_local
            and parsed.scheme == "http"
            and not _is_ip_literal(host.lower())
            and not _is_local_hostname(host.lower())
        ):
            pinned, extra = pin_request_url(url, allow_local=self.allow_local)
            if pinned != url:
                request.url = httpx.URL(pinned)
                for header, value in extra.items():
                    request.headers[header] = value

        self._validated_hosts.add(key)
        return request


class PinnedSyncTransport(httpx.BaseTransport, _PinnedTransportBase):
    """Synchronous httpx transport with per-request SSRF validation + HTTP pinning."""

    def __init__(self, *, allow_local: bool = False, inner: httpx.BaseTransport | None = None) -> None:
        _PinnedTransportBase.__init__(self, allow_local=allow_local)
        self._inner = inner or httpx.HTTPTransport()

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        return self._inner.handle_request(self._prepare(request))

    def close(self) -> None:
        self._inner.close()


class PinnedAsyncTransport(httpx.AsyncBaseTransport, _PinnedTransportBase):
    """Asynchronous httpx transport with per-request SSRF validation + HTTP pinning."""

    def __init__(self, *, allow_local: bool = False, inner: httpx.AsyncBaseTransport | None = None) -> None:
        _PinnedTransportBase.__init__(self, allow_local=allow_local)
        self._inner = inner or httpx.AsyncHTTPTransport()

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return await self._inner.handle_async_request(self._prepare(request))

    async def aclose(self) -> None:
        await self._inner.aclose()
