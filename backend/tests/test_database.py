"""Tests for database session management."""

from sqlalchemy import text

from app.database import SessionLocal, check_database_connection, init_db


def test_database_connection_succeeds() -> None:
    check_database_connection()


def test_session_can_execute_query() -> None:
    session = SessionLocal()
    try:
        result = session.execute(text("SELECT 1")).scalar_one()
    finally:
        session.close()

    assert result == 1


def test_init_db_creates_schema_and_keeps_connection() -> None:
    init_db()
    check_database_connection()
