"""SQLAlchemy persistence models for API Sentinel."""

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def _uuid() -> str:
    return uuid.uuid4().hex


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Target(Base):
    """An API target registered for assessment."""

    __tablename__ = "targets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    base_url: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    # "external" targets require explicit authorization before active scanning.
    # "lab" targets point at the bundled vulnerable lab and are always local.
    target_type: Mapped[str] = mapped_column(String(20), default="external")
    is_local: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)

    scans: Mapped[list["Scan"]] = relationship(back_populates="target", cascade="all, delete-orphan")


class Scan(Base):
    """A single assessment run against a target."""

    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), nullable=False)
    kind: Mapped[str] = mapped_column(String(20), default="assessment")  # discovery | assessment
    status: Mapped[str] = mapped_column(String(20), default="pending")  # pending|running|completed|failed
    config: Mapped[dict] = mapped_column(JSON, default=dict)
    # Parsed spec-level metadata: security schemes, spec title/version, etc.
    spec_info: Mapped[dict] = mapped_column(JSON, default=dict)
    error: Mapped[str] = mapped_column(Text, default="")
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)

    target: Mapped[Target] = relationship(back_populates="scans")
    endpoints: Mapped[list["Endpoint"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    findings: Mapped[list["Finding"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    reports: Mapped[list["Report"]] = relationship(back_populates="scan", cascade="all, delete-orphan")


class Endpoint(Base):
    """A discovered API endpoint (operation) from an OpenAPI spec or probing."""

    __tablename__ = "endpoints"
    __table_args__ = (UniqueConstraint("scan_id", "method", "path", name="uq_endpoint_scan_method_path"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), nullable=False)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), nullable=False)
    method: Mapped[str] = mapped_column(String(10), nullable=False)
    path: Mapped[str] = mapped_column(String(500), nullable=False)
    operation_id: Mapped[str] = mapped_column(String(200), default="")
    summary: Mapped[str] = mapped_column(String(300), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    parameters: Mapped[list] = mapped_column(JSON, default=list)
    request_body: Mapped[dict] = mapped_column(JSON, default=dict)
    requires_auth: Mapped[bool] = mapped_column(Boolean, default=False)
    security: Mapped[list] = mapped_column(JSON, default=list)
    source: Mapped[str] = mapped_column(String(20), default="openapi")  # openapi | probed
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)

    scan: Mapped[Scan] = relationship(back_populates="endpoints")
    findings: Mapped[list["Finding"]] = relationship(back_populates="endpoint")


class Finding(Base):
    """A security finding produced by a scan."""

    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), nullable=False)
    endpoint_id: Mapped[int | None] = mapped_column(ForeignKey("endpoints.id"), nullable=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    category: Mapped[str] = mapped_column(String(60), nullable=False)
    owasp: Mapped[str] = mapped_column(String(60), default="")
    severity: Mapped[str] = mapped_column(String(20), nullable=False)  # critical|high|medium|low|info
    confidence: Mapped[str] = mapped_column(String(20), nullable=False)  # confirmed|potential|informational
    status: Mapped[str] = mapped_column(String(20), default="potential")
    # confirmed | potential | informational | false_positive | accepted_risk
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    explanation: Mapped[str] = mapped_column(Text, default="")
    impact: Mapped[str] = mapped_column(Text, default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    check_id: Mapped[str] = mapped_column(String(60), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)

    scan: Mapped[Scan] = relationship(back_populates="findings")
    endpoint: Mapped[Endpoint | None] = relationship(back_populates="findings")


class Report(Base):
    """A generated report for a scan."""

    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), nullable=False)
    format: Mapped[str] = mapped_column(String(10), nullable=False)  # json | html | pdf
    # JSON/HTML stored as text; PDF stored base64-encoded.
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_utcnow)

    scan: Mapped[Scan] = relationship(back_populates="reports")
