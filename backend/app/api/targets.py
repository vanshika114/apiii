"""Target management and OpenAPI spec import."""

from __future__ import annotations

import logging

import httpx
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.discovery.openapi_parser import SpecParseError, parse_spec
from app.models import Endpoint, Scan, Target
from app.schemas.targets import SpecImportRequest, TargetCreate, TargetOut, TargetUpdate
from app.security.ssrf import PinnedSyncTransport, TargetValidationError, validate_scan_url

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/targets", tags=["targets"])


def _to_out(target: Target) -> TargetOut:
    out = TargetOut.model_validate(target)
    out.is_local = bool(target.is_local or target.target_type == "lab")
    return out


@router.get("", response_model=list[TargetOut])
def list_targets(db: Session = Depends(get_db)) -> list[TargetOut]:
    targets = db.scalars(select(Target).order_by(Target.id.desc())).all()
    return [_to_out(t) for t in targets]


@router.post("", response_model=TargetOut, status_code=status.HTTP_201_CREATED)
def create_target(payload: TargetCreate, db: Session = Depends(get_db)) -> TargetOut:
    is_local = payload.target_type == "lab"
    try:
        # Validate now so bad URLs fail fast; localhost only allowed for lab.
        validate_scan_url(payload.base_url, allow_local=is_local)
    except TargetValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    target = Target(
        name=payload.name,
        base_url=payload.base_url,
        description=payload.description,
        target_type=payload.target_type,
        is_local=is_local,
    )
    db.add(target)
    db.commit()
    db.refresh(target)
    return _to_out(target)


@router.get("/{target_id}", response_model=TargetOut)
def get_target(target_id: int, db: Session = Depends(get_db)) -> TargetOut:
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Target not found")
    return _to_out(target)


@router.patch("/{target_id}", response_model=TargetOut)
def update_target(target_id: int, payload: TargetUpdate, db: Session = Depends(get_db)) -> TargetOut:
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Target not found")
    if payload.name is not None:
        target.name = payload.name
    if payload.description is not None:
        target.description = payload.description
    db.commit()
    db.refresh(target)
    return _to_out(target)


@router.delete("/{target_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_target(target_id: int, db: Session = Depends(get_db)) -> None:
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Target not found")
    db.delete(target)
    db.commit()


@router.get("/{target_id}/endpoints")
def list_target_endpoints(target_id: int, db: Session = Depends(get_db)) -> list[dict]:
    """Return endpoints from the target's latest completed discovery scan."""
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Target not found")
    scan = db.scalar(
        select(Scan)
        .where(Scan.target_id == target_id, Scan.kind == "discovery", Scan.status == "completed")
        .order_by(Scan.id.desc())
    )
    if scan is None:
        return []
    endpoints = db.scalars(select(Endpoint).where(Endpoint.scan_id == scan.id)).all()
    return [
        {
            "id": e.id,
            "method": e.method,
            "path": e.path,
            "operation_id": e.operation_id,
            "summary": e.summary,
            "requires_auth": e.requires_auth,
            "parameters": e.parameters,
            "request_body": e.request_body,
            "source": e.source,
        }
        for e in endpoints
    ]


@router.post("/{target_id}/specs", status_code=status.HTTP_201_CREATED)
def import_spec(target_id: int, payload: SpecImportRequest, db: Session = Depends(get_db)) -> dict:
    """Import an OpenAPI JSON/YAML spec and store discovered endpoints.

    Accepts inline ``content`` or a ``spec_url`` (fetched with the same SSRF
    protections used for scanning).
    """
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Target not found")

    content = payload.content
    if content is None and payload.spec_url:
        try:
            validate_scan_url(payload.spec_url, allow_local=bool(target.is_local))
        except TargetValidationError as exc:
            raise HTTPException(status_code=400, detail=f"spec_url rejected: {exc}") from exc
        try:
            allow_local = bool(target.is_local)
            with httpx.Client(
                transport=PinnedSyncTransport(allow_local=allow_local),
                timeout=15.0,
                trust_env=False,
                follow_redirects=False,
            ) as client:
                resp = client.get(payload.spec_url)
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=502, detail=f"Could not fetch spec_url: {exc}") from exc
        if resp.status_code != 200:
            raise HTTPException(status_code=502, detail=f"spec_url returned HTTP {resp.status_code}")
        content = resp.text

    if not content:
        raise HTTPException(status_code=400, detail="Provide 'content' or 'spec_url'")

    try:
        parsed = parse_spec(content)
    except SpecParseError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    scan = Scan(
        target_id=target.id,
        kind="discovery",
        status="completed",
        config={"spec_name": payload.name},
        spec_info={
            "title": parsed.title,
            "version": parsed.version,
            "openapi_version": parsed.openapi_version,
            "base_path": parsed.base_path,
            "security_schemes": parsed.security_schemes,
            "has_global_security": parsed.has_global_security,
        },
        started_at=None,
        finished_at=None,
    )
    db.add(scan)
    db.flush()

    for ep in parsed.endpoints:
        db.add(
            Endpoint(
                scan_id=scan.id,
                target_id=target.id,
                method=ep.method,
                path=ep.path,
                operation_id=ep.operation_id,
                summary=ep.summary,
                description=ep.description,
                parameters=ep.parameters,
                request_body=ep.request_body,
                requires_auth=ep.requires_auth,
                security=ep.security,
                source="openapi",
            )
        )
    db.commit()
    db.refresh(scan)

    count = db.scalar(select(func.count()).select_from(Endpoint).where(Endpoint.scan_id == scan.id))
    return {
        "scan_id": scan.id,
        "spec": {
            "title": parsed.title,
            "version": parsed.version,
            "openapi_version": parsed.openapi_version,
            "base_path": parsed.base_path,
        },
        "endpoints_discovered": count or 0,
        "security_schemes": list(parsed.security_schemes.keys()),
    }
