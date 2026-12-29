"""Vulnerable lab information endpoint."""

from __future__ import annotations

from fastapi import APIRouter

from app.config import get_settings

router = APIRouter(prefix="/lab", tags=["lab"])


@router.get("/info")
def lab_info() -> dict:
    settings = get_settings()
    return {
        "description": "Isolated synthetic API for verifying scanner detections.",
        "base_url": settings.lab_base_url,
        "start_command": f"uvicorn app.lab.app:app --host {settings.lab_host} --port {settings.lab_port}",
        "openapi_url": f"{settings.lab_base_url}/openapi.json",
        "vulnerable_prefix": "/lab/v1",
        "secure_prefix": "/lab/v2",
        "docs": "docs/VULNERABILITIES.md",
        "warning": "Local testing only. Do not expose to the public internet.",
    }
