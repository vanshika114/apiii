"""Report generation, listing, and download."""

from __future__ import annotations

import logging
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.database import get_db
from app.models import Endpoint, Finding, Report, Scan, Target
from app.reporting import service as report_service
from app.schemas.reports import ReportOut

logger = logging.getLogger(__name__)
router = APIRouter(tags=["reports"])

MEDIA_TYPES = {"json": "application/json", "html": "text/html", "pdf": "application/pdf"}


class ReportCreate(BaseModel):
    format: Literal["json", "html", "pdf"] = "json"
    include_evidence: bool = True


def _load_scan_bundle(db: Session, scan_id: int):
    scan = db.scalar(
        select(Scan)
        .options(selectinload(Scan.target), selectinload(Scan.endpoints), selectinload(Scan.findings).selectinload(Finding.endpoint))
        .where(Scan.id == scan_id)
    )
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan.status != "completed":
        raise HTTPException(status_code=409, detail=f"Scan is not completed (status={scan.status})")
    return scan


@router.post("/scans/{scan_id}/reports", response_model=ReportOut, status_code=status.HTTP_201_CREATED)
def generate_report(scan_id: int, payload: ReportCreate, db: Session = Depends(get_db)) -> ReportOut:
    scan = _load_scan_bundle(db, scan_id)
    data = report_service.build_report_data(
        scan, scan.target, list(scan.endpoints), list(scan.findings),
        include_evidence=payload.include_evidence,
    )
    content, media_type, suffix = report_service.render_report(data, payload.format)
    stored = report_service.encode_for_storage(content, payload.format)

    report = Report(scan_id=scan.id, format=payload.format, content=stored)
    db.add(report)
    db.commit()
    db.refresh(report)
    logger.info("Generated %s report %s for scan %s (%d bytes)", payload.format, report.id, scan.id, len(content))
    return ReportOut(
        id=report.id, scan_id=report.scan_id, format=report.format,
        created_at=report.created_at, size_bytes=len(content),
    )


@router.get("/scans/{scan_id}/reports", response_model=list[ReportOut])
def list_reports(scan_id: int, db: Session = Depends(get_db)) -> list[ReportOut]:
    if db.get(Scan, scan_id) is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    reports = db.scalars(select(Report).where(Report.scan_id == scan_id).order_by(Report.id.desc())).all()
    return [
        ReportOut(id=r.id, scan_id=r.scan_id, format=r.format, created_at=r.created_at,
                  size_bytes=len(report_service.decode_from_storage(r.content, r.format)))
        for r in reports
    ]


@router.get("/reports/{report_id}/download")
def download_report(report_id: int, db: Session = Depends(get_db)) -> Response:
    report = db.get(Report, report_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found")
    content = report_service.decode_from_storage(report.content, report.format)
    media = MEDIA_TYPES.get(report.format, "application/octet-stream")
    return Response(
        content=content,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="api-sentinel-scan-{report.scan_id}.{report.format}"'},
    )
