"""Scan lifecycle: create, list, inspect, compare."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.database import get_db
from app.models import Endpoint, Finding, Scan, Target
from app.risk.engine import compare_scans
from app.schemas.scans import (
    FindingOut,
    ScanCompareOut,
    ScanConfigIn,
    ScanCreate,
    ScanOut,
)
from app.scanner.engine import ALL_CHECK_IDS, get_scan_lock, run_scan

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/scans", tags=["scans"])


def _scan_out(scan: Scan, endpoint_count: int = 0, finding_count: int = 0) -> ScanOut:
    out = ScanOut.model_validate(scan)
    out.endpoint_count = endpoint_count
    out.finding_count = finding_count
    return out


def _counts(db: Session, scan_ids: list[int]) -> dict[int, tuple[int, int]]:
    if not scan_ids:
        return {}
    ep_counts = dict(
        db.execute(
            select(Endpoint.scan_id, func.count()).where(Endpoint.scan_id.in_(scan_ids)).group_by(Endpoint.scan_id)
        ).all()
    )
    fi_counts = dict(
        db.execute(
            select(Finding.scan_id, func.count()).where(Finding.scan_id.in_(scan_ids)).group_by(Finding.scan_id)
        ).all()
    )
    return {sid: (ep_counts.get(sid, 0), fi_counts.get(sid, 0)) for sid in scan_ids}


@router.get("", response_model=list[ScanOut])
def list_scans(
    target_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[ScanOut]:
    stmt = select(Scan).order_by(Scan.id.desc())
    if target_id is not None:
        stmt = stmt.where(Scan.target_id == target_id)
    scans = db.scalars(stmt).all()
    counts = _counts(db, [s.id for s in scans])
    return [_scan_out(s, *counts.get(s.id, (0, 0))) for s in scans]


@router.post("", response_model=ScanOut, status_code=status.HTTP_201_CREATED)
async def create_scan(payload: ScanCreate, db: Session = Depends(get_db)) -> ScanOut:
    """Start an assessment scan and run it to completion (synchronous)."""
    target = db.get(Target, payload.target_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Target not found")

    config = payload.config.model_dump()
    if config.get("checks"):
        unknown = [c for c in config["checks"] if c not in ALL_CHECK_IDS]
        if unknown:
            raise HTTPException(status_code=422, detail=f"Unknown check ids: {unknown}")

    # Serialize scans per target. The locked() check and the acquire happen
    # with no intervening await, so on the single event loop this is atomic.
    lock = get_scan_lock(target.id)
    if lock.locked():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A scan is already running for this target",
        )

    scan = Scan(target_id=target.id, kind="assessment", status="pending", config=config)
    db.add(scan)
    db.commit()
    db.refresh(scan)

    async with lock:
        await run_scan(db, scan, target)
    db.refresh(scan)

    ep_count = db.scalar(
        select(func.count()).select_from(Endpoint).where(Endpoint.scan_id == scan.id)
    ) or 0
    fi_count = db.scalar(
        select(func.count()).select_from(Finding).where(Finding.scan_id == scan.id)
    ) or 0
    return _scan_out(scan, ep_count, fi_count)


@router.get("/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: int, db: Session = Depends(get_db)) -> ScanOut:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    counts = _counts(db, [scan.id]).get(scan.id, (0, 0))
    return _scan_out(scan, *counts)


@router.get("/{scan_id}/findings", response_model=list[FindingOut])
def scan_findings(
    scan_id: int,
    severity: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
) -> list[FindingOut]:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    stmt = (
        select(Finding)
        .options(selectinload(Finding.endpoint))
        .where(Finding.scan_id == scan_id)
        .order_by(Finding.created_at)
    )
    if severity:
        stmt = stmt.where(Finding.severity == severity.lower())
    if status_filter:
        stmt = stmt.where(Finding.status == status_filter)
    return [FindingOut.model_validate(f) for f in db.scalars(stmt).all()]


@router.get("/{scan_id}/compare/{other_scan_id}", response_model=ScanCompareOut)
def compare_scan(
    scan_id: int,
    other_scan_id: int,
    db: Session = Depends(get_db),
) -> ScanCompareOut:
    """Compare ``scan_id`` (current) against ``other_scan_id`` (baseline)."""
    current = db.get(Scan, scan_id)
    baseline = db.get(Scan, other_scan_id)
    if current is None or baseline is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    if current.target_id != baseline.target_id:
        raise HTTPException(status_code=400, detail="Scans belong to different targets")

    def _dicts(scan: Scan) -> list[dict[str, Any]]:
        findings = db.scalars(
            select(Finding)
            .options(selectinload(Finding.endpoint))
            .where(Finding.scan_id == scan.id)
        ).all()
        return [
            {
                "fingerprint": f.fingerprint,
                "severity": f.severity,
                "title": f.title,
                "id": f.id,
                "scan_id": f.scan_id,
                "endpoint_id": f.endpoint_id,
                "category": f.category,
                "owasp": f.owasp,
                "confidence": f.confidence,
                "status": f.status,
                "evidence": f.evidence,
                "explanation": f.explanation,
                "impact": f.impact,
                "remediation": f.remediation,
                "check_id": f.check_id,
                "created_at": f.created_at.isoformat() if f.created_at else None,
                "endpoint": (
                    {
                        "id": f.endpoint.id,
                        "scan_id": f.endpoint.scan_id,
                        "target_id": f.endpoint.target_id,
                        "method": f.endpoint.method,
                        "path": f.endpoint.path,
                        "operation_id": f.endpoint.operation_id,
                        "summary": f.endpoint.summary,
                        "description": f.endpoint.description,
                        "parameters": f.endpoint.parameters,
                        "request_body": f.endpoint.request_body,
                        "requires_auth": f.endpoint.requires_auth,
                        "source": f.endpoint.source,
                    }
                    if f.endpoint
                    else None
                ),
            }
            for f in findings
        ]

    result = compare_scans(_dicts(baseline), _dicts(current))

    def _out(item: dict[str, Any]) -> FindingOut:
        return FindingOut.model_validate(item)

    return ScanCompareOut(
        previous_scan_id=baseline.id,
        current_scan_id=current.id,
        new_findings=[_out(f) for f in result["new_findings"]],
        resolved_findings=[_out(f) for f in result["resolved_findings"]],
        persistent_findings=[_out(f) for f in result["persistent_findings"]],
        previous_severity=result["previous_severity"],
        current_severity=result["current_severity"],
        previous_total=result["previous_total"],
        current_total=result["current_total"],
    )
