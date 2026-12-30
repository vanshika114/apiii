"""End-to-end API workflow tests: target -> spec import -> scan -> findings -> report.

The scan engine performs real HTTP requests, so the lab is served over a real
localhost port via uvicorn in a background thread.
"""

from __future__ import annotations

import json
import socket
import threading
import time
from collections.abc import Iterator

import httpx
import pytest
import uvicorn
from fastapi.testclient import TestClient

from app.database import SessionLocal
from app.lab import data
from app.lab.app import app as lab_app
from app.models import Finding, Scan


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def lab_server() -> Iterator[str]:
    data.reset_state()
    port = _free_port()
    config = uvicorn.Config(lab_app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 15
    while not server.started and time.time() < deadline:
        time.sleep(0.05)
    assert server.started, "lab server did not start"
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=10)


@pytest.fixture()
def lab_target(client: TestClient, lab_server: str) -> dict:
    """Register the lab as a target and import its live OpenAPI spec."""
    r = client.post(
        "/api/targets",
        json={
            "name": "Vulnerable Lab",
            "base_url": lab_server,
            "target_type": "lab",
            "description": "Bundled test lab",
        },
    )
    assert r.status_code == 201, r.text
    target = r.json()

    spec = httpx.get(f"{lab_server}/openapi.json", timeout=10).json()
    r = client.post(
        f"/api/targets/{target['id']}/specs",
        json={"content": json.dumps(spec), "name": "lab-openapi"},
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["endpoints_discovered"] >= 15
    return target


def _scan_config() -> dict:
    return {
        "dynamic_testing": True,
        "test_accounts": {
            "user_a": "lab-token-alice",
            "user_b": "lab-token-bob",
            "admin": "lab-token-admin",
        },
    }


def test_full_scan_workflow(client: TestClient, lab_target: dict) -> None:
    r = client.post(
        "/api/scans",
        json={"target_id": lab_target["id"], "config": _scan_config()},
    )
    assert r.status_code == 201, r.text
    scan = r.json()
    assert scan["status"] == "completed", scan.get("error")
    assert scan["finding_count"] > 0

    # Findings endpoint returns the persisted findings.
    r = client.get(f"/api/scans/{scan['id']}/findings")
    assert r.status_code == 200
    findings = r.json()
    assert len(findings) == scan["finding_count"]
    categories = {f["category"] for f in findings}
    assert "authorization" in categories

    # BOLA/BFLA should be confirmed against the vulnerable lab.
    titles = " ".join(f["title"] for f in findings).lower()
    assert "bola" in titles or "object" in titles or "account" in titles

    # Report generation for all three formats.
    for fmt in ("json", "html", "pdf"):
        r = client.post(f"/api/scans/{scan['id']}/reports", json={"format": fmt})
        assert r.status_code == 201, (fmt, r.text)
        report_id = r.json()["id"]
        dl = client.get(f"/api/reports/{report_id}/download")
        assert dl.status_code == 200
        assert len(dl.content) > 100


def test_scan_requires_authorization_for_external(client: TestClient) -> None:
    r = client.post(
        "/api/targets",
        json={"name": "External", "base_url": "https://example.com", "target_type": "external"},
    )
    # example.com resolves publicly; target creation validates URL only.
    if r.status_code != 201:
        pytest.skip("external target creation rejected in this environment")
    target = r.json()
    r = client.post("/api/scans", json={"target_id": target["id"], "config": {}})
    assert r.status_code == 201
    scan = r.json()
    assert scan["status"] == "failed"
    assert "authorized_external" in scan["error"]


def test_dashboard_summary_reflects_real_data(client: TestClient, lab_target: dict) -> None:
    r = client.get("/api/dashboard/summary")
    assert r.status_code == 200
    body = r.json()
    assert body["targets"] >= 1
    assert body["scans"] >= 1  # discovery scan from spec import
    assert "findings_by_severity" in body


def test_scan_comparison(client: TestClient, lab_target: dict) -> None:
    ids = []
    for _ in range(2):
        r = client.post("/api/scans", json={"target_id": lab_target["id"], "config": _scan_config()})
        assert r.status_code == 201, r.text
        ids.append(r.json()["id"])
    baseline, current = ids
    r = client.get(f"/api/scans/{current}/compare/{baseline}")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["previous_scan_id"] == baseline
    assert body["current_scan_id"] == current
    assert body["previous_total"] > 0
    assert body["current_total"] > 0
    assert "new_findings" in body and "resolved_findings" in body


def test_finding_status_update(client: TestClient, lab_target: dict) -> None:
    client.post("/api/scans", json={"target_id": lab_target["id"], "config": _scan_config()})
    r = client.get("/api/findings", params={"limit": 5})
    assert r.status_code == 200
    findings = r.json()
    if not findings:
        pytest.skip("no findings to update")
    fid = findings[0]["id"]
    r = client.patch(f"/api/findings/{fid}", json={"status": "false_positive"})
    assert r.status_code == 200
    assert r.json()["status"] == "false_positive"


# --- v0.3.1: spec_url SSRF validation ---------------------------------------


def test_spec_url_rejects_private_ip_for_external_target(client: TestClient) -> None:
    r = client.post(
        "/api/targets",
        json={"name": "ext", "base_url": "http://93.184.216.34", "target_type": "external"},
    )
    assert r.status_code == 201, r.text
    tid = r.json()["id"]
    r2 = client.post(f"/api/targets/{tid}/specs", json={"spec_url": "http://192.168.1.5/spec.json"})
    assert r2.status_code == 400
    assert "rejected" in r2.json()["detail"]


def test_spec_url_rejects_hostname_resolving_private(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    import ipaddress

    from app.security import ssrf

    monkeypatch.setattr(
        ssrf, "resolve_host_ips",
        lambda host: [ipaddress.ip_address("10.9.9.9")],
    )
    r = client.post(
        "/api/targets",
        json={"name": "ext2", "base_url": "http://93.184.216.34", "target_type": "external"},
    )
    tid = r.json()["id"]
    r2 = client.post(f"/api/targets/{tid}/specs", json={"spec_url": "http://internal.corp/spec.json"})
    assert r2.status_code == 400


def test_spec_url_lab_rejects_arbitrary_hostname(client: TestClient, lab_target: dict) -> None:
    """V2 regression: a lab target must not fetch specs from internal hostnames."""
    r = client.post(
        f"/api/targets/{lab_target['id']}/specs",
        json={"spec_url": "http://intranet.corp/spec.json"},
    )
    assert r.status_code == 400


def test_spec_url_lab_allows_loopback_spec(client: TestClient, lab_server: str) -> None:
    """Lab targets may still fetch specs from loopback (the lab itself)."""
    r = client.post(
        "/api/targets",
        json={"name": "lab2", "base_url": "http://127.0.0.1:1", "target_type": "lab"},
    )
    tid = r.json()["id"]
    r2 = client.post(
        f"/api/targets/{tid}/specs",
        json={"spec_url": f"{lab_server}/openapi.json"},
    )
    assert r2.status_code == 201, r2.text
    assert r2.json()["endpoints_discovered"] > 0


def test_scan_config_never_exposes_tokens(client: TestClient) -> None:
    """D6: credentials must be masked in every scan API serialization."""
    r = client.post(
        "/api/targets",
        json={"name": "cred-test", "base_url": "http://127.0.0.1:9", "target_type": "lab"},
    )
    assert r.status_code == 201, r.text
    target = r.json()

    cfg = {
        "dynamic_testing": True,
        "auth_token": "auth-secret-999",
        "test_accounts": {
            "user_a": "super-secret-token-123",
            "user_b": {"token": "tok-b-secret", "identity": "bob"},
        },
    }
    r = client.post("/api/scans", json={"target_id": target["id"], "config": cfg})
    assert r.status_code == 201, r.text
    scan = r.json()

    blob = json.dumps(scan["config"])
    for secret in ("super-secret-token-123", "tok-b-secret", "auth-secret-999"):
        assert secret not in blob
    assert scan["config"]["test_accounts"]["user_a"] == "***REDACTED***"
    assert scan["config"]["test_accounts"]["user_b"]["token"] == "***REDACTED***"
    assert scan["config"]["test_accounts"]["user_b"]["identity"] == "bob"
    assert scan["config"]["auth_token"] == "***REDACTED***"

    # GET single + list are masked too.
    r = client.get(f"/api/scans/{scan['id']}")
    assert "super-secret" not in json.dumps(r.json())
    r = client.get("/api/scans")
    assert all("super-secret" not in json.dumps(s) for s in r.json())


def test_scan_report_never_exposes_tokens(client: TestClient) -> None:
    """D6: exported reports must not contain configured credentials."""
    r = client.post(
        "/api/targets",
        json={"name": "cred-report", "base_url": "http://127.0.0.1:9", "target_type": "lab"},
    )
    target = r.json()
    cfg = {"test_accounts": {"user_a": "report-secret-token"}}
    r = client.post("/api/scans", json={"target_id": target["id"], "config": cfg})
    scan = r.json()

    r = client.post(f"/api/scans/{scan['id']}/reports", json={"format": "json"})
    assert r.status_code == 201, r.text
    report_id = r.json()["id"]
    dl = client.get(f"/api/reports/{report_id}/download")
    assert dl.status_code == 200
    assert b"report-secret-token" not in dl.content
