"""Schemas for scans, endpoints, and findings."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_serializer

from app.security.redaction import redact_scan_config


class ScanConfigIn(BaseModel):
    """Configuration for an assessment scan.

    ``authorized_external`` must be true before an external (non-local) target
    is actively scanned — this is the explicit authorization gate.
    ``dynamic_testing`` enables authenticated BOLA/BFLA/mass-assignment probes
    and requires ``test_accounts`` to be configured.
    """

    checks: list[str] | None = None  # None = all implemented checks
    dynamic_testing: bool = False
    authorized_external: bool = False
    # Map of account label -> bearer token, or {token, identity} object.
    # ``identity`` is an optional caller-supplied hint used only as evidence;
    # it is never treated as verified.
    test_accounts: dict[str, Any] = Field(default_factory=dict)
    # Optional credentials applied to all requests.
    auth_token: str | None = None
    auth_header: str = "Authorization"
    max_requests_per_endpoint: int | None = None
    # Whole-scan wall-clock budget in seconds (default from settings).
    scan_timeout_seconds: float | None = None


class ScanCreate(BaseModel):
    target_id: int
    config: ScanConfigIn = Field(default_factory=ScanConfigIn)


class EndpointOut(BaseModel):
    id: int
    scan_id: int
    target_id: int
    method: str
    path: str
    operation_id: str
    summary: str
    description: str
    parameters: list[Any]
    request_body: dict[str, Any]
    requires_auth: bool
    source: str

    model_config = {"from_attributes": True}


class FindingOut(BaseModel):
    id: str
    scan_id: int
    endpoint_id: int | None
    fingerprint: str
    title: str
    category: str
    owasp: str
    severity: str
    confidence: str
    status: str
    evidence: dict[str, Any]
    explanation: str
    impact: str
    remediation: str
    check_id: str
    created_at: datetime
    endpoint: EndpointOut | None = None

    model_config = {"from_attributes": True}


class ScanOut(BaseModel):
    id: int
    target_id: int
    kind: str
    status: str
    config: dict[str, Any]
    spec_info: dict[str, Any]
    error: str
    started_at: datetime | None
    finished_at: datetime | None
    created_at: datetime
    endpoint_count: int = 0
    finding_count: int = 0

    model_config = {"from_attributes": True}

    @field_serializer("config")
    def _serialize_config(self, value: dict[str, Any]) -> dict[str, Any]:
        # Tokens/API keys are needed at scan runtime but must never be
        # returned by the API.
        return redact_scan_config(value)


class FindingStatusUpdate(BaseModel):
    status: Literal["confirmed", "potential", "informational", "false_positive", "accepted_risk"]


class ScanCompareOut(BaseModel):
    previous_scan_id: int
    current_scan_id: int
    new_findings: list[FindingOut]
    resolved_findings: list[FindingOut]
    persistent_findings: list[FindingOut]
    previous_severity: dict[str, int]
    current_severity: dict[str, int]
    previous_total: int
    current_total: int
