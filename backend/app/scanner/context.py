"""Shared scanner context and check registry."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

import httpx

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
        accounts = self.config.get("test_accounts") or {}
        return {str(k): str(v) for k, v in accounts.items() if v}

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
