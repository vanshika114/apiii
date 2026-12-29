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
        # Lab/local targets: hostnames must resolve and EVERY answer must be
        # loopback. RFC1918, link-local, metadata, and public answers are all
        # rejected — a self-declared "lab" type is not a bypass.
        ips = resolve_host_ips(hostname)  # fail closed on resolution errors
        if ips and all(ip.is_loopback for ip in ips):
            return url
        raise TargetValidationError(
            f"Lab/local target '{hostname}' resolves to a non-loopback address "
            f"({ips[0] if ips else 'unresolvable'}); lab targets are restricted "
            "to loopback destinations"
        )

    _check_resolved_ips(hostname, resolve_host_ips(hostname))
    return url


def pin_request_candidates(url: str) -> list[tuple[str, dict[str, str]]]:
    """Return ordered ``(request_url, extra_headers)`` pinning candidates.

    The host is resolved once, every answer is validated, and each validated
    IP produces a candidate URL with the original ``Host`` header preserved.
    Callers may try candidates in order (safe fallback across IPs).

    Non-HTTP URLs, IP literals, and local hostnames yield a single unchanged
    candidate — they are validated by the caller.
    """
    parsed = urlparse(url)
    if parsed.scheme != "http" or not parsed.hostname:
        return [(url, {})]

    hostname = parsed.hostname.lower()
    if _is_ip_literal(hostname) or _is_local_hostname(hostname):
        return [(url, {})]

    ips = resolve_host_ips(hostname)
    _check_resolved_ips(hostname, ips)

    host_header = parsed.netloc  # includes non-default port if present
    candidates: list[tuple[str, dict[str, str]]] = []
    for ip in ips:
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
        candidates.append((pinned, {"Host": host_header}))
    return candidates


def pin_request_url(url: str, *, allow_local: bool = False) -> tuple[str, dict[str, str]]:
    """Backward-compatible wrapper returning the first pinning candidate."""
    candidates = pin_request_candidates(url)
    return candidates[0]


class _PinnedTransportBase:
    """Per-request SSRF validation and HTTP DNS pinning.

    Every request is validated independently — no host cache is kept, so a
    cached result can never cause a later request to skip validation or
    pinning. Plain-HTTP public hostnames are pinned to validated IPs (with
    fallback across all resolved addresses); HTTPS and local targets are
    validated per request but cannot be IP-pinned without breaking TLS.
    """

    # Errors that justify trying the next pinned IP candidate.
    _RETRYABLE = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)

    def __init__(self, *, allow_local: bool = False) -> None:
        self.allow_local = allow_local

    def _candidates(self, request: httpx.Request) -> list[tuple[str, dict[str, str]]]:
        url = str(request.url)
        host = request.url.host
        if host is None:
            raise httpx.ConnectError("Request URL has no host", request=request)

        parsed = urlparse(url)
        try:
            _ = parsed.port
        except ValueError as exc:
            raise httpx.ConnectError(f"Invalid port in URL: {exc}", request=request) from exc
        if parsed.scheme not in {"http", "https"}:
            raise httpx.ConnectError(f"Unsupported scheme '{parsed.scheme}'", request=request)
        if parsed.username or parsed.password:
            raise httpx.ConnectError("URLs with embedded credentials are not allowed", request=request)

        hostname = host.lower()
        try:
            if (
                not self.allow_local
                and parsed.scheme == "http"
                and not _is_ip_literal(hostname)
                and not _is_local_hostname(hostname)
            ):
                # Pinning validates every resolved IP internally.
                return pin_request_candidates(url)
            validate_scan_url(url, allow_local=self.allow_local)
        except TargetValidationError as exc:
            raise httpx.ConnectError(str(exc), request=request) from exc
        return [(url, {})]

    def _apply(self, request: httpx.Request, url: str, headers: dict[str, str]) -> None:
        if str(request.url) != url:
            request.url = httpx.URL(url)
        for header, value in headers.items():
            request.headers[header] = value


class PinnedSyncTransport(httpx.BaseTransport, _PinnedTransportBase):
    """Synchronous httpx transport with per-request SSRF validation + HTTP pinning."""

    def __init__(self, *, allow_local: bool = False, inner: httpx.BaseTransport | None = None) -> None:
        _PinnedTransportBase.__init__(self, allow_local=allow_local)
        self._inner = inner or httpx.HTTPTransport()

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        candidates = self._candidates(request)
        last_exc: Exception | None = None
        for url, headers in candidates:
            self._apply(request, url, headers)
            try:
                return self._inner.handle_request(request)
            except self._RETRYABLE as exc:
                last_exc = exc
                continue
        raise last_exc if last_exc is not None else httpx.ConnectError(
            "No usable pinned destination", request=request
        )

    def close(self) -> None:
        self._inner.close()


class PinnedAsyncTransport(httpx.AsyncBaseTransport, _PinnedTransportBase):
    """Asynchronous httpx transport with per-request SSRF validation + HTTP pinning."""

    def __init__(self, *, allow_local: bool = False, inner: httpx.AsyncBaseTransport | None = None) -> None:
        _PinnedTransportBase.__init__(self, allow_local=allow_local)
        self._inner = inner or httpx.AsyncHTTPTransport()

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        candidates = self._candidates(request)
        last_exc: Exception | None = None
        for url, headers in candidates:
            self._apply(request, url, headers)
            try:
                return await self._inner.handle_async_request(request)
            except self._RETRYABLE as exc:
                last_exc = exc
                continue
        raise last_exc if last_exc is not None else httpx.ConnectError(
            "No usable pinned destination", request=request
        )

    async def aclose(self) -> None:
        await self._inner.aclose()
