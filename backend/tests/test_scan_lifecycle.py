"""Tests for scan lifecycle: concurrency lock, timeout, restart recovery."""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from app.database import SessionLocal
from app.main import create_app
from app.models import Scan, Target


@pytest.fixture()
def target(client: TestClient) -> dict:
    r = client.post(
        "/api/targets",
        json={"name": "Lifecycle", "base_url": "http://127.0.0.1:9", "target_type": "lab"},
    )
    assert r.status_code == 201, r.text
    return r.json()


def test_concurrent_scan_rejected_with_409(
    client: TestClient, target: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A second scan on the same target while one runs must get 409."""
    import app.api.scans as scans_api

    release = threading.Event()

    async def slow_run_scan(db, scan, tgt):
        scan.status = "running"
        db.commit()
        # Wait until the test releases us (simulates a long scan).
        while not release.is_set():
            await asyncio.sleep(0.05)
        scan.status = "completed"
        db.commit()

    monkeypatch.setattr(scans_api, "run_scan", slow_run_scan)

    results: dict[str, int] = {}

    def first():
        r = client.post("/api/scans", json={"target_id": target["id"], "config": {}})
        results["first"] = r.status_code

    t = threading.Thread(target=first, daemon=True)
    t.start()
    # Give the first request time to acquire the lock and start scanning.
    deadline = time.time() + 10
    while time.time() < deadline:
        with SessionLocal() as s:
            running = s.query(Scan).filter(Scan.status == "running").count()
        if running:
            break
        time.sleep(0.05)

    r2 = client.post("/api/scans", json={"target_id": target["id"], "config": {}})
    assert r2.status_code == 409
    assert "already running" in r2.json()["detail"]

    release.set()
    t.join(timeout=15)
    assert results.get("first") == 201


def test_whole_scan_timeout_marks_failed(client: TestClient, target: dict) -> None:
    """scan_timeout_seconds ~0 must fail the scan, not hang forever."""
    r = client.post(
        "/api/scans",
        json={"target_id": target["id"], "config": {"scan_timeout_seconds": 0.001}},
    )
    assert r.status_code == 201, r.text
    scan = r.json()
    assert scan["status"] == "failed"
    assert "timed out" in scan["error"].lower()


def test_interrupted_scan_recovered_on_startup(target: dict) -> None:
    """A scan left 'running' by a dead process is failed at app startup."""
    session = SessionLocal()
    try:
        orphan = Scan(target_id=target["id"], kind="assessment", status="running", config={})
        session.add(orphan)
        session.commit()
        orphan_id = orphan.id
    finally:
        session.close()

    # Booting the app runs the lifespan recovery.
    with TestClient(create_app()):
        pass

    session = SessionLocal()
    try:
        scan = session.get(Scan, orphan_id)
        assert scan is not None
        assert scan.status == "failed"
        assert "interrupted" in scan.error.lower()
        assert scan.finished_at is not None
    finally:
        session.close()
