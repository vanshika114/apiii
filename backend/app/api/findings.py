"""Finding queries and status management."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.database import get_db
from app.models import Finding
from app.schemas.scans import FindingOut, FindingStatusUpdate

router = APIRouter(prefix="/findings", tags=["findings"])


@router.get("", response_model=list[FindingOut])
def list_findings(
    scan_id: int | None = Query(default=None),
    target_id: int | None = Query(default=None),
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    limit: int = Query(default=200, le=1000),
    db: Session = Depends(get_db),
) -> list[FindingOut]:
    stmt = (
        select(Finding)
        .options(selectinload(Finding.endpoint), selectinload(Finding.scan))
        .order_by(Finding.created_at.desc())
        .limit(limit)
    )
    if scan_id is not None:
        stmt = stmt.where(Finding.scan_id == scan_id)
    if target_id is not None:
        stmt = stmt.join(Finding.scan).where(Finding.scan.has(target_id=target_id))
    if severity:
        stmt = stmt.where(Finding.severity == severity.lower())
    if status:
        stmt = stmt.where(Finding.status == status)
    return [FindingOut.model_validate(f) for f in db.scalars(stmt).all()]


@router.get("/{finding_id}", response_model=FindingOut)
def get_finding(finding_id: str, db: Session = Depends(get_db)) -> FindingOut:
    finding = db.scalar(
        select(Finding)
        .options(selectinload(Finding.endpoint), selectinload(Finding.scan))
        .where(Finding.id == finding_id)
    )
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return FindingOut.model_validate(finding)


@router.patch("/{finding_id}", response_model=FindingOut)
def update_finding_status(
    finding_id: str, payload: FindingStatusUpdate, db: Session = Depends(get_db)
) -> FindingOut:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    finding.status = payload.status
    db.commit()
    db.refresh(finding)
    return FindingOut.model_validate(finding)
