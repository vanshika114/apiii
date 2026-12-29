"""Shared test helpers for scanner tests."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

import httpx

from app.models import Endpoint
from app.scanner.checks import http_checks, spec_checks
from app.scanner.context import ScanContext


def make_endpoint(
    method: str = "GET",
    path: str = "/items",
    *,
    requires_auth: bool = False,
    parameters: list[dict[str, Any]] | None = None,
    request_body: dict[str, Any] | None = None,
) -> Endpoint:
    return Endpoint(
        id=0,
        scan_id=0,
        target_id=0,
        method=method,
        path=path,
        operation_id="",
        summary="",
        description="",
        parameters=parameters or [],
        request_body=request_body or {},
        requires_auth=requires_auth,
        security=[],
        source="openapi",
    )


def make_ctx(
    client: httpx.AsyncClient,
    *,
    base_url: str = "http://127.0.0.1:8001",
    endpoints: list[Endpoint] | None = None,
    spec_info: dict[str, Any] | None = None,
    config: dict[str, Any] | None = None,
) -> ScanContext:
    target = SimpleNamespace(id=1, name="lab", base_url=base_url, target_type="lab", is_local=True)
    scan = SimpleNamespace(id=1, config=config or {})
    return ScanContext(
        target=target,  # type: ignore[arg-type]
        scan=scan,  # type: ignore[arg-type]
        endpoints=endpoints or [],
        spec_info=spec_info or {},
        config=config or {},
        client=client,
        max_requests=400,
    )


def run_check(fn, ctx: ScanContext):
    """Run an async check synchronously."""
    return asyncio.run(fn(ctx))


def all_checks():
    return [*vars(spec_checks).values(), *vars(http_checks).values()]
