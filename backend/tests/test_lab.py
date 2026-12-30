"""Tests for the vulnerable lab itself: vulnerable vs secure behavior."""

import pytest
from fastapi.testclient import TestClient

from app.lab import data
from app.lab.app import app as lab_app


@pytest.fixture()
def client():
    data.reset_state()
    yield TestClient(lab_app)
    data.reset_state()


ALICE = {"Authorization": "Bearer lab-token-alice"}
BOB = {"Authorization": "Bearer lab-token-bob"}
ADMIN = {"Authorization": "Bearer lab-token-admin"}


# --- BOLA -----------------------------------------------------------------

def test_v1_bola_any_user_reads_any_user(client: TestClient) -> None:
    # Alice reads Bob's record — should succeed on the vulnerable API.
    r = client.get("/lab/v1/users/2", headers=ALICE)
    assert r.status_code == 200
    assert r.json()["username"] == "bob"


def test_v2_bola_blocked(client: TestClient) -> None:
    r = client.get("/lab/v2/users/2", headers=ALICE)
    assert r.status_code == 403
    # Own record still works.
    r = client.get("/lab/v2/users/1", headers=ALICE)
    assert r.status_code == 200


# --- BFLA -----------------------------------------------------------------

def test_v1_bfla_non_admin_lists_users(client: TestClient) -> None:
    r = client.get("/lab/v1/admin/users", headers=ALICE)
    assert r.status_code == 200
    assert len(r.json()["users"]) == 3


def test_v2_bfla_non_admin_denied(client: TestClient) -> None:
    assert client.get("/lab/v2/admin/users", headers=ALICE).status_code == 403
    assert client.get("/lab/v2/admin/users", headers=ADMIN).status_code == 200


# --- Broken auth -----------------------------------------------------------

def test_v1_login_accepts_any_password(client: TestClient) -> None:
    r = client.post("/lab/v1/auth/login", json={"username": "alice", "password": "wrong"})
    assert r.status_code == 200
    assert r.json()["token"] == "lab-token-alice"


def test_v2_login_rejects_wrong_password(client: TestClient) -> None:
    r = client.post("/lab/v2/auth/login", json={"username": "alice", "password": "wrong"})
    assert r.status_code == 401
    r = client.post("/lab/v2/auth/login", json={"username": "alice", "password": "alice-pass"})
    assert r.status_code == 200


# --- Mass assignment --------------------------------------------------------

def test_v1_mass_assignment_persists_privilege_fields(client: TestClient) -> None:
    r = client.post(
        "/lab/v1/items",
        headers=ALICE,
        json={"name": "x", "price": 1.0, "is_admin": True, "role": "admin"},
    )
    assert r.status_code == 201
    assert r.json()["is_admin"] is True
    assert r.json()["role"] == "admin"


def test_v2_mass_assignment_strips_privilege_fields(client: TestClient) -> None:
    r = client.post(
        "/lab/v2/items",
        headers=ALICE,
        json={"name": "x", "price": 1.0, "is_admin": True, "role": "admin"},
    )
    assert r.status_code == 201
    assert "is_admin" not in r.json()
    assert r.json().get("role") != "admin"


# --- Injection indicator ----------------------------------------------------

def test_v1_search_leaks_error(client: TestClient) -> None:
    r = client.get("/lab/v1/search", params={"q": "' OR '1'='1"})
    assert r.status_code == 500
    assert "sqlite3.OperationalError" in r.json()["detail"]


def test_v2_search_safe(client: TestClient) -> None:
    r = client.get("/lab/v2/search", params={"q": "' OR '1'='1"})
    assert r.status_code == 200


# --- Rate limiting ----------------------------------------------------------

def test_v1_no_rate_limit(client: TestClient) -> None:
    codes = {client.get("/lab/v1/ratelimited/data").status_code for _ in range(25)}
    assert codes == {200}


def test_v2_rate_limit_trips(client: TestClient) -> None:
    codes = [client.get("/lab/v2/ratelimited/data").status_code for _ in range(15)]
    assert 429 in codes


# --- Misconfiguration / headers / CORS --------------------------------------

def test_v1_config_exposes_debug(client: TestClient) -> None:
    r = client.get("/lab/v1/config")
    assert r.status_code == 200
    assert r.json()["debug"] is True


def test_v2_config_minimal(client: TestClient) -> None:
    r = client.get("/lab/v2/config")
    body = r.json()
    assert "debug" not in body
    assert "database_path" not in body


def test_v1_lacks_security_headers(client: TestClient) -> None:
    r = client.get("/lab/v1/config")
    assert "x-content-type-options" not in r.headers


def test_v2_has_security_headers(client: TestClient) -> None:
    r = client.get("/lab/v2/config")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"


def test_v1_verbose_error_traceback(client: TestClient) -> None:
    r = client.get("/lab/v1/error")
    assert r.status_code == 500
    assert "Traceback" in r.json()["detail"]


def test_v2_generic_error(client: TestClient) -> None:
    r = client.get("/lab/v2/error")
    assert r.status_code == 500
    assert r.json()["detail"] == "Internal Server Error"


def test_lab_openapi_includes_both_versions(client: TestClient) -> None:
    spec = client.get("/openapi.json").json()
    paths = spec["paths"]
    assert "/lab/v1/users/{user_id}" in paths
    assert "/lab/v2/users/{user_id}" in paths


# --- v0.4.0 fixtures: identity + injection categories ----------------------

def test_v1_me_returns_caller_identity(client: TestClient) -> None:
    r = client.get("/lab/v1/me", headers=ALICE)
    assert r.status_code == 200
    assert r.json()["username"] == "alice"


def test_v2_me_returns_caller_identity(client: TestClient) -> None:
    r = client.get("/lab/v2/me", headers=BOB)
    assert r.status_code == 200
    assert r.json()["username"] == "bob"


def test_v1_ping_command_injection_indicator(client: TestClient) -> None:
    r = client.get("/lab/v1/ping", params={"host": "localhost; id"})
    assert r.status_code == 500
    assert "not found" in r.json()["detail"]


def test_v2_ping_rejects_metacharacters(client: TestClient) -> None:
    r = client.get("/lab/v2/ping", params={"host": "localhost; id"})
    assert r.status_code == 400
    r = client.get("/lab/v2/ping", params={"host": "example.com"})
    assert r.status_code == 200


def test_v1_files_traversal_disclosure(client: TestClient) -> None:
    r = client.get("/lab/v1/files", params={"path": "../../etc/passwd"})
    assert r.status_code == 200
    assert "root:x:0:0" in r.json()["content"]


def test_v2_files_blocks_traversal(client: TestClient) -> None:
    r = client.get("/lab/v2/files", params={"path": "../../etc/passwd"})
    assert r.status_code == 400


def test_v1_render_ssti_evaluation(client: TestClient) -> None:
    r = client.get("/lab/v1/render", params={"name": "{{7*7}}"})
    assert "49" in r.json()["rendered"]


def test_v2_render_escapes_input(client: TestClient) -> None:
    r = client.get("/lab/v2/render", params={"name": "{{7*7}}"})
    assert "49" not in r.json()["rendered"]
    assert "{{7*7}}" in r.json()["rendered"]
