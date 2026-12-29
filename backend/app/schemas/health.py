"""Health-check response schema."""

from typing import Literal

from pydantic import BaseModel


class HealthResponse(BaseModel):
    """Structured status returned by GET /api/health."""

    status: Literal["healthy", "unhealthy"]
    application: str
    version: str
    database: Literal["connected", "unavailable"]
