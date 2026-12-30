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


# --- v0.3.1: additional lifecycle negative tests -----------------------------


def test_scans_on_different_targets_run_concurrently(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Locks are per-target: two different targets must both proceed."""
    import app.api.scans as scans_api

    ids = []
    for name in ("T-A", "T-B"):
        r = client.post(
            "/api/targets",
            json={"name": name, "base_url": "http://127.0.0.1:9", "target_type": "lab"},
        )
        ids.append(r.json()["id"])

    release = threading.Event()

    async def slow_run_scan(db, scan, tgt):
        scan.status = "running"
        db.commit()
        while not release.is_set():
            await asyncio.sleep(0.05)
        scan.status = "completed"
        db.commit()

    monkeypatch.setattr(scans_api, "run_scan", slow_run_scan)

    results: dict[str, int] = {}

    def post(tid: int, key: str) -> None:
        results[key] = client.post("/api/scans", json={"target_id": tid, "config": {}}).status_code

    threads = [threading.Thread(target=post, args=(tid, f"t{tid}"), daemon=True) for tid in ids]
    for t in threads:
        t.start()
    time.sleep(0.5)  # both should be inside their locks now
    release.set()
    for t in threads:
        t.join(timeout=15)
    assert results == {f"t{tid}": 201 for tid in ids}


def test_lock_released_after_run_scan_exception(
    client: TestClient, target: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unexpected scan failure must not wedge the target lock."""
    import app.api.scans as scans_api

    real_run_scan = scans_api.run_scan
    calls = {"n": 0}

    async def flaky(db, scan, tgt):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("simulated crash")
        return await real_run_scan(db, scan, tgt)

    monkeypatch.setattr(scans_api, "run_scan", flaky)

    # TestClient re-raises server exceptions; the 500 path still releases the lock.
    with pytest.raises(RuntimeError, match="simulated crash"):
        client.post("/api/scans", json={"target_id": target["id"], "config": {}})
    r2 = client.post("/api/scans", json={"target_id": target["id"], "config": {}})
    assert r2.status_code == 201, r2.text


def test_timeout_preserves_partial_findings(
    client: TestClient, target: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A scan that times out after producing findings keeps them (status=failed)."""
    import asyncio

    import app.api.scans as scans_api
    from app.risk.engine import FindingDraft
    from app.scanner import engine

    monkeypatch.setattr(scans_api, "ALL_CHECK_IDS", ["fast_check", "slow_check"])

    async def fast_check(ctx) -> list[FindingDraft]:
        return [
            FindingDraft(
                title="partial finding", category="misconfiguration",
                severity="low", confidence="informational", check_id="test.fast",
            )
        ]

    async def slow_check(ctx) -> list[FindingDraft]:
        await asyncio.sleep(30)
        return []

    monkeypatch.setitem(engine.CHECK_REGISTRY, "fast_check", fast_check)
    monkeypatch.setitem(engine.CHECK_REGISTRY, "slow_check", slow_check)

    r = client.post(
        "/api/scans",
        json={
            "target_id": target["id"],
            "config": {
                "checks": ["fast_check", "slow_check"],
                "scan_timeout_seconds": 1.0,
            },
        },
    )
    assert r.status_code == 201, r.text
    scan = r.json()
    assert scan["status"] == "failed"
    assert "timed out" in scan["error"].lower()
    assert scan["finding_count"] == 1
