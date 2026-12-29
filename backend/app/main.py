"""FastAPI application entrypoint."""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

# Import models so Base.metadata.create_all() sees every table.
import app.models  # noqa: F401
from app.api import dashboard, findings, health, lab, reports, scans, targets
from app.config import get_settings
from app.database import SessionLocal, init_db
from app.scanner.engine import recover_interrupted_scans

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize the database when the process starts."""
    try:
        init_db()
        # Any scan left pending/running belongs to a dead process — fail it.
        session = SessionLocal()
        try:
            recovered = recover_interrupted_scans(session)
            if recovered:
                logger.warning("Marked %d interrupted scan(s) as failed", recovered)
        finally:
            session.close()
    except Exception:
        logger.exception("Database initialization failed")
        raise
    logger.info("Database connection verified")
    yield


def create_app() -> FastAPI:
    """Build the FastAPI application."""
    settings = get_settings()
    application = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "Automated API Security Assessment & Risk Intelligence Platform. "
            "Phases implement discovery, scanning, findings, and reporting."
        ),
        lifespan=lifespan,
    )
    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )
    application.include_router(health.router, prefix="/api")
    application.include_router(dashboard.router, prefix="/api")
    application.include_router(targets.router, prefix="/api")
    application.include_router(scans.router, prefix="/api")
    application.include_router(findings.router, prefix="/api")
    application.include_router(reports.router, prefix="/api")
    application.include_router(lab.router, prefix="/api")
    return application


app = create_app()
