"""SQLAlchemy engine, session factory, and connection checks."""

from collections.abc import Generator

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import get_settings


class Base(DeclarativeBase):
    """Declarative base for future persistence models.

    Phase 1 does not define domain tables. The base exists so session
    management and schema creation are ready for later phases.
    """


def create_db_engine(database_url: str) -> Engine:
    """Create a SQLAlchemy engine for the configured database URL."""
    connect_args: dict[str, object] = {}
    engine_kwargs: dict[str, object] = {}

    if database_url.startswith("sqlite"):
        # FastAPI may access the session from different threads.
        connect_args["check_same_thread"] = False
        # An in-memory database is only shared when every checkout uses one connection.
        if database_url in {"sqlite://", "sqlite:///:memory:"}:
            engine_kwargs["poolclass"] = StaticPool

    return create_engine(database_url, connect_args=connect_args, **engine_kwargs)


engine = create_db_engine(get_settings().database_url)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, class_=Session)


def get_db() -> Generator[Session, None, None]:
    """Yield a database session and always close it."""
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


def check_database_connection() -> None:
    """Open a connection and run a trivial query.

    Raises the underlying database exception when the database is unavailable.
    Callers decide how to present that failure.
    """
    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))


def init_db() -> None:
    """Create declared tables and verify the database accepts a connection."""
    Base.metadata.create_all(bind=engine)
    check_database_connection()
