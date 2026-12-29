"""Schemas for dashboard summary and reports."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel


class SeverityCounts(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0


class DashboardSummary(BaseModel):
    targets: int
    scans: int
    endpoints: int
    findings_total: int
    findings_by_severity: SeverityCounts
    recent_scans: list[dict[str, Any]]
    recent_findings: list[dict[str, Any]]


class ReportOut(BaseModel):
    id: int
    scan_id: int
    format: str
    created_at: datetime
    size_bytes: int

    model_config = {"from_attributes": True}
