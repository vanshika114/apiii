"""Dashboard summary endpoint — all metrics derived from real data."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Endpoint, Finding, Scan, Target
from app.schemas.reports import DashboardSummary, SeverityCounts

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/summary", response_model=DashboardSummary)
def summary(db: Session = Depends(get_db)) -> DashboardSummary:
    targets = db.scalar(select(func.count()).select_from(Target)) or 0
    scans = db.scalar(select(func.count()).select_from(Scan)) or 0
    endpoints = db.scalar(select(func.count()).select_from(Endpoint)) or 0

    sev_rows = db.execute(
        select(Finding.severity, func.count()).group_by(Finding.severity)
    ).all()
    by_severity = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
    total_findings = 0
    for sev, count in sev_rows:
        key = (sev or "info").lower()
        by_severity[key if key in by_severity else "info"] = count
        total_findings += count

    recent_scans = [
        {
            "id": s.id,
            "target_id": s.target_id,
            "kind": s.kind,
            "status": s.status,
            "created_at": s.created_at.isoformat() if s.created_at else None,
        }
        for s in db.scalars(select(Scan).order_by(Scan.id.desc()).limit(10)).all()
    ]
    recent_findings = [
        {
            "id": f.id,
            "scan_id": f.scan_id,
            "title": f.title,
            "severity": f.severity,
            "confidence": f.confidence,
            "status": f.status,
            "created_at": f.created_at.isoformat() if f.created_at else None,
        }
        for f in db.scalars(select(Finding).order_by(Finding.created_at.desc()).limit(10)).all()
    ]

    return DashboardSummary(
        targets=targets,
        scans=scans,
        endpoints=endpoints,
        findings_total=total_findings,
        findings_by_severity=SeverityCounts(**by_severity),
        recent_scans=recent_scans,
        recent_findings=recent_findings,
    )
