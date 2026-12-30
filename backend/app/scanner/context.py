"""Shared scanner context and check registry."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

import httpx
from urllib.parse import quote, quote_plus

from app.risk.engine import FindingDraft

if TYPE_CHECKING:
    from app.models import Endpoint, Scan, Target

CheckFn = Callable[["ScanContext"], Awaitable[list[FindingDraft]]]


@dataclass
class ScanContext:
    """Everything a check needs: target, endpoints, HTTP client, budget."""

    target: "Target"
    scan: "Scan"
    endpoints: list["Endpoint"]
    spec_info: dict[str, Any]
    config: dict[str, Any]
    client: httpx.AsyncClient
    request_count: int = 0
    max_requests: int = 300
    findings: list[FindingDraft] = field(default_factory=list)

    @property
    def dynamic(self) -> bool:
        return bool(self.config.get("dynamic_testing"))

    @property
    def base_url(self) -> str:
        return self.target.base_url.rstrip("/")

    @property
    def test_accounts(self) -> dict[str, str]:
        """Label -> bearer token. Accepts plain strings or {token, identity}."""
        accounts = self.config.get("test_accounts") or {}
        tokens: dict[str, str] = {}
        for label, value in accounts.items():
            if isinstance(value, dict):
                token = value.get("token")
            else:
                token = value
            if token:
                tokens[str(label)] = str(token)
        return tokens

    @property
    def account_identities(self) -> dict[str, str]:
        """Label -> caller-supplied identity hint (unverified)."""
        accounts = self.config.get("test_accounts") or {}
        hints: dict[str, str] = {}
        for label, value in accounts.items():
            if isinstance(value, dict) and value.get("identity"):
                hints[str(label)] = str(value["identity"])
        return hints

    def redact(self, text: str) -> str:
        """Remove configured credentials from text before it is stored.

        Covers the literal secret plus its URL-encoded forms (``%XX`` and
        ``+``-for-space). Matching stays exact — no broad patterns — so
        redaction cannot destroy unrelated evidence.
        """
        secrets = list(self.test_accounts.values())
        auth_token = self.config.get("auth_token")
        if auth_token:
            secrets.append(str(auth_token))
        for secret in secrets:
            if not secret or len(secret) < 4:
                continue
            variants = {secret, quote(secret, safe=""), quote_plus(secret, safe="")}
            for variant in variants:
                if variant:
                    text = text.replace(variant, "***REDACTED***")
        return text

    def budget_ok(self, cost: int = 1) -> bool:
        return self.request_count + cost <= self.max_requests

    async def get(self, path: str, **kwargs: Any) -> httpx.Response | None:
        return await self._request("GET", path, **kwargs)

    async def options(self, path: str, **kwargs: Any) -> httpx.Response | None:
        return await self._request("OPTIONS", path, **kwargs)

    async def post(self, path: str, **kwargs: Any) -> httpx.Response | None:
        return await self._request("POST", path, **kwargs)

    async def request(self, method: str, path: str, **kwargs: Any) -> httpx.Response | None:
        """Issue an arbitrary-method request within budget."""
        return await self._request(method, path, **kwargs)

    async def _request(self, method: str, path: str, **kwargs: Any) -> httpx.Response | None:
        """Issue one request, honoring the scan-wide request budget."""
        if not self.budget_ok():
            return None
        # Endpoint paths must be site-relative. Anything else (absolute URLs,
        # protocol-relative "//host", missing leading slash) is rejected so a
        # crafted spec can never redirect scanner traffic off-target.
        if not path.startswith("/") or path.startswith("//") or "://" in path:
            return None
        self.request_count += 1
        url = f"{self.base_url}{path}"
        try:
            return await self.client.request(method, url, **kwargs)
        except httpx.HTTPError:
            return None


def auth_headers(ctx: ScanContext, token: str) -> dict[str, str]:
    """Build an Authorization-style header for a test account token."""
    header_name = str(ctx.config.get("auth_header") or "Authorization")
    if header_name.lower() == "authorization":
        return {"Authorization": f"Bearer {token}"}
    return {header_name: token}
