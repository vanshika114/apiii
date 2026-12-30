"""Scan orchestration: run checks, deduplicate, persist findings."""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import Endpoint, Finding, Scan, Target
from app.risk.engine import FindingDraft, OWASP, severity_rank
from app.scanner.checks import http_checks, injection_checks, spec_checks
from app.scanner.context import ScanContext
from app.security.ssrf import PinnedAsyncTransport, TargetValidationError, validate_scan_url

logger = logging.getLogger(__name__)

# Registry of implemented checks. ``None`` config.checks enables all of them.
SPEC_CHECKS = [
    spec_checks.check_auth_coverage,
    spec_checks.check_bfla_surface,
    spec_checks.check_mass_assignment_surface,
    spec_checks.check_injection_surface,
    spec_checks.check_unsafe_consumption,
]

HTTP_CHECKS = [
    http_checks.check_security_headers,
    http_checks.check_https,
    http_checks.check_cors,
    http_checks.check_undocumented_endpoints,
    http_checks.check_auth_enforcement,
    http_checks.check_bola,
    http_checks.check_bfla,
    http_checks.check_mass_assignment,
    injection_checks.check_injection,
    http_checks.check_rate_limiting,
]

CHECK_REGISTRY: dict[str, Any] = {
    fn.__name__.removeprefix("check_"): fn for fn in [*SPEC_CHECKS, *HTTP_CHECKS]
}

ALL_CHECK_IDS = sorted(CHECK_REGISTRY)

# Per-target scan locks prevent concurrent assessments against the same API.
SCAN_LOCKS: dict[int, asyncio.Lock] = {}


def get_scan_lock(target_id: int) -> asyncio.Lock:
    """Return the asyncio lock serializing scans for ``target_id``."""
    lock = SCAN_LOCKS.get(target_id)
    if lock is None:
        lock = asyncio.Lock()
        SCAN_LOCKS[target_id] = lock
    return lock


def recover_interrupted_scans(session: Session) -> int:
    """Mark scans abandoned by a previous process as failed.

    Called once at application startup. Any scan still ``pending`` or
    ``running`` cannot be executing (its event loop is gone), so it is
    transitioned to an accurate terminal state.
    """
    from sqlalchemy import update

    result = session.execute(
        update(Scan)
        .where(Scan.status.in_(["pending", "running"]))
        .values(
            status="failed",
            error="Scan interrupted by application restart",
            finished_at=_utcnow(),
        )
    )
    session.commit()
    return int(result.rowcount or 0)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def load_scan_endpoints(session: Session, target_id: int) -> tuple[Scan | None, list[Endpoint]]:
    """Return the most recent completed discovery scan + its endpoints."""
    scan = session.scalar(
        select(Scan)
        .where(Scan.target_id == target_id, Scan.kind == "discovery", Scan.status == "completed")
        .order_by(Scan.id.desc())
    )
    if scan is None:
        return None, []
    endpoints = list(session.scalars(select(Endpoint).where(Endpoint.scan_id == scan.id)))
    return scan, endpoints


def _deduplicate(drafts: list[FindingDraft]) -> list[FindingDraft]:
    """Collapse duplicate fingerprints, keeping the highest-severity draft."""
    best: dict[str, FindingDraft] = {}
    for d in drafts:
        fp = d.fingerprint()
        existing = best.get(fp)
        if existing is None or severity_rank(d.severity) < severity_rank(existing.severity):
            best[fp] = d
    return list(best.values())


async def run_scan(session: Session, scan: Scan, target: Target) -> None:
    """Execute all enabled checks for ``scan`` and persist findings."""
    settings = get_settings()
    scan.status = "running"
    scan.started_at = _utcnow()
    session.commit()

    try:
        config = dict(scan.config or {})
        allow_local = bool(target.is_local or target.target_type == "lab")

        # Authorization gate for external targets.
        if not allow_local and not config.get("authorized_external"):
            raise TargetValidationError(
                "External target scanning requires authorized_external=true in the "
                "scan config (explicit authorization confirmation)."
            )

        base_url = validate_scan_url(target.base_url, allow_local=allow_local)
        target.base_url = base_url.rstrip("/")

        # Prefer endpoints discovered by the latest spec import; fall back to
        # endpoints attached to this scan (set by the API layer).
        _, endpoints = load_scan_endpoints(session, target.id)
        if not endpoints:
            endpoints = list(session.scalars(select(Endpoint).where(Endpoint.scan_id == scan.id)))

        spec_info = dict(scan.spec_info or {})
        # Path-only server base (e.g. /api) from the spec is prepended to
        # paths for THIS scan only. Discovery endpoint rows are never mutated:
        # checks receive lightweight copies with the adjusted path, and a
        # separate lookup maps adjusted (method, path) back to the real row.
        spec_base = spec_info.get("base_path") or ""
        scan_endpoints: list[Any] = endpoints
        path_to_endpoint: dict[tuple[str, str], Endpoint] = {}
        if spec_base.startswith("/") and spec_base != "/":
            scan_endpoints = []
            prefix = spec_base.rstrip("/")
            for ep in endpoints:
                if ep.path.startswith(spec_base):
                    scan_endpoints.append(ep)
                    path_to_endpoint[(ep.method, ep.path)] = ep
                else:
                    adjusted = prefix + ep.path
                    copy_ep = SimpleNamespace(
                        id=ep.id, scan_id=ep.scan_id, target_id=ep.target_id,
                        method=ep.method, path=adjusted, operation_id=ep.operation_id,
                        summary=ep.summary, description=ep.description,
                        parameters=ep.parameters, request_body=ep.request_body,
                        requires_auth=ep.requires_auth, security=ep.security,
                        source=ep.source,
                    )
                    scan_endpoints.append(copy_ep)
                    path_to_endpoint[(ep.method, adjusted)] = ep
        else:
            path_to_endpoint = {(e.method, e.path): e for e in endpoints}

        enabled = config.get("checks")
        check_ids = enabled if enabled else ALL_CHECK_IDS
        checks = [CHECK_REGISTRY[cid] for cid in check_ids if cid in CHECK_REGISTRY]

        max_requests = int(
            config.get("max_requests_per_endpoint")
            or settings.scan_max_requests_per_endpoint
        )
        del max_requests  # per-endpoint cap is enforced inside checks

        timeout = httpx.Timeout(settings.scan_request_timeout_seconds)
        headers = {}
        auth_token = config.get("auth_token")
        if auth_token:
            header_name = str(config.get("auth_header") or "Authorization")
            headers[header_name] = (
                f"Bearer {auth_token}" if header_name.lower() == "authorization" else auth_token
            )

        # Whole-scan wall-clock budget (per-check remaining time is enforced).
        scan_timeout = float(
            config.get("scan_timeout_seconds") or settings.scan_timeout_seconds
        )
        deadline = time.monotonic() + scan_timeout
        timed_out = False

        transport = PinnedAsyncTransport(allow_local=allow_local)
        async with httpx.AsyncClient(
            base_url=target.base_url,
            transport=transport,
            timeout=timeout,
            headers=headers,
            # Never inherit HTTP(S)_PROXY etc. — proxy-side DNS resolution
            # would bypass the SSRF IP checks.
            trust_env=False,
            follow_redirects=False,
        ) as client:
            ctx = ScanContext(
                target=target,
                scan=scan,
                endpoints=scan_endpoints,
                spec_info=spec_info,
                config=config,
                client=client,
                max_requests=settings.scan_max_total_requests,
            )
            for check in checks:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                try:
                    drafts = await asyncio.wait_for(check(ctx), timeout=remaining)
                except asyncio.TimeoutError:
                    timed_out = True
                    logger.error(
                        "Scan %s exceeded whole-scan timeout (%ss) during %s",
                        scan.id, scan_timeout, check.__name__,
                    )
                    break
                except Exception:
                    logger.exception("Check %s failed", check.__name__)
                    continue
                ctx.findings.extend(drafts)
                logger.info("Check %s produced %d finding(s)", check.__name__, len(drafts))

        drafts = _deduplicate(ctx.findings)

        for d in drafts:
            ep = path_to_endpoint.get((d.endpoint_method or "", d.endpoint_path or ""))
            session.add(
                Finding(
                    scan_id=scan.id,
                    endpoint_id=ep.id if ep else None,
                    fingerprint=d.fingerprint(),
                    title=d.title[:300],
                    category=d.category[:60],
                    owasp=d.owasp or "",
                    severity=d.severity,
                    confidence=d.confidence,
                    status=(
                        "confirmed" if d.confidence == "confirmed"
                        else "informational" if d.confidence == "informational"
                        else "potential"
                    ),
                    evidence=d.evidence,
                    explanation=d.explanation,
                    impact=d.impact,
                    remediation=d.remediation,
                    check_id=d.check_id,
                )
            )

        if timed_out:
            scan.status = "failed"
            scan.error = (
                f"Scan timed out after {scan_timeout:g}s; "
                "partial findings were preserved"
            )
        else:
            scan.status = "completed"
        scan.finished_at = _utcnow()
        session.commit()
        logger.info(
            "Scan %s %s: %d finding(s), %d request(s)",
            scan.id, scan.status, len(drafts), ctx.request_count,
        )

    except Exception as exc:
        session.rollback()
        scan.status = "failed"
        scan.error = str(exc)[:2000]
        scan.finished_at = _utcnow()
        session.commit()
        logger.exception("Scan %s failed", scan.id)
