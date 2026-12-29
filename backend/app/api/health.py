"""Health-check route."""

import logging

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from app.config import get_settings
from app.database import check_database_connection
from app.schemas.health import HealthResponse

logger = logging.getLogger(__name__)

router = APIRouter(tags=["health"])


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Application health",
    responses={
        200: {"description": "Application and database are reachable."},
        503: {"model": HealthResponse, "description": "The database is unavailable."},
    },
)
def read_health() -> HealthResponse | JSONResponse:
    """Report application status, version, and database connectivity."""
    settings = get_settings()
    try:
        check_database_connection()
    except Exception:
        logger.exception("Database health check failed")
        payload = HealthResponse(
            status="unhealthy",
            application=settings.app_name,
            version=settings.app_version,
            database="unavailable",
        )
        return JSONResponse(status_code=503, content=payload.model_dump())

    return HealthResponse(
        status="healthy",
        application=settings.app_name,
        version=settings.app_version,
        database="connected",
    )
