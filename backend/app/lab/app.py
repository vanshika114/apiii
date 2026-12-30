"""Vulnerable API lab — synthetic target for scanner verification.

Run locally only::

    uvicorn app.lab.app:app --host 127.0.0.1 --port 8001

``/lab/v1/*`` endpoints are intentionally vulnerable.
``/lab/v2/*`` endpoints implement the secure counterparts.

Routes live on APIRouters (not mounted sub-apps) so they appear in this
app's ``/openapi.json`` and can be exercised by the discovery engine.

The same ASGI app is imported directly by tests; it does not need a
separate process unless you want to scan it over real HTTP.
"""

from __future__ import annotations

import re
import time
import traceback
from typing import Any

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from app.lab import data

# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------


def get_bearer_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    parts = authorization.split(None, 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1]
    return None


def current_user(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    """Resolve a Bearer token to a lab user. 401 when missing/invalid."""
    token = get_bearer_token(authorization)
    user = data.TOKENS.get(token or "")
    if user is None:
        raise HTTPException(status_code=401, detail="Invalid or missing token")
    return user


def admin_user(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    return user


# ---------------------------------------------------------------------------
# Rate limiting (secure side only — simple in-memory fixed window)
# ---------------------------------------------------------------------------

_rate_windows: dict[str, list[float]] = {}


def rate_limit(key: str, limit: int, window_seconds: float = 60.0) -> None:
    now = time.monotonic()
    hits = [t for t in _rate_windows.get(key, []) if now - t < window_seconds]
    if len(hits) >= limit:
        _rate_windows[key] = hits
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    hits.append(now)
    _rate_windows[key] = hits


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


# ---------------------------------------------------------------------------
# App + security middleware
# ---------------------------------------------------------------------------

app = FastAPI(
    title="API Sentinel Vulnerable Lab",
    version="1.0.0",
    description="Isolated synthetic API used to verify API Sentinel scanners.",
)

# The lab is permissive by design: wildcard CORS and no security headers on
# /lab/v1 so scanners have something real to find. /lab/v2 gets the hardened
# posture via middleware below.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

_SECURE_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'none'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Referrer-Policy": "no-referrer",
}


@app.middleware("http")
async def lab_security_posture(request: Request, call_next):
    """Apply the secure posture only to /lab/v2; leave /lab/v1 exposed."""
    response = await call_next(request)
    path = request.url.path
    if path.startswith("/lab/v2"):
        for header, value in _SECURE_HEADERS.items():
            response.headers.setdefault(header, value)
        # Replace the wildcard CORS header for secure endpoints.
        origin = request.headers.get("origin")
        if origin in {"http://localhost:5173", "http://127.0.0.1:5173"}:
            response.headers["access-control-allow-origin"] = origin
            response.headers["vary"] = "Origin"
        elif "access-control-allow-origin" in response.headers:
            del response.headers["access-control-allow-origin"]
    return response


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------


class LoginRequest(BaseModel):
    username: str
    password: str


# ===========================================================================
# VULNERABLE API — /lab/v1
# ===========================================================================

v1 = APIRouter(prefix="/lab/v1", tags=["lab-v1-vulnerable"])


@v1.post("/auth/login")
def v1_login(body: LoginRequest) -> dict[str, Any]:
    """BROKEN AUTHENTICATION: any username/password yields a token.

    There is no password verification, no rate limiting, and tokens never
    expire. Compare with /lab/v2/auth/login.
    """
    user_id = data.USERNAME_TO_ID.get(body.username)
    if user_id is None:
        # Even unknown users get a token — authentication is effectively absent.
        return {"token": f"lab-token-{body.username}", "role": "user"}
    user = data.LAB_USERS[user_id]
    return {"token": user["token"], "role": user["role"], "user_id": user_id}


@v1.get("/users/{user_id}")
def v1_get_user(user_id: int, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    """BOLA: any authenticated user can read any other user's record."""
    target = data.LAB_USERS.get(user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="User not found")
    return target


@v1.get("/admin/users")
def v1_admin_users(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    """BFLA: admin functionality is reachable by any authenticated user."""
    return {"users": list(data.LAB_USERS.values())}


@v1.post("/items", status_code=201)
def v1_create_item(body: dict[str, Any], user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    """MASS ASSIGNMENT: every client-supplied field is persisted.

    A client can inject ``is_admin``/``role`` and have them stored verbatim.
    """
    item = {"id": data.next_item_id(), **body}
    data.LAB_ITEMS.append(item)
    return item


@v1.get("/search")
def v1_search(q: str = Query(default="")) -> dict[str, Any]:
    """INJECTION INDICATOR: naive string-built 'query' + verbose errors.

    A single quote triggers a simulated database error whose message leaks
    internals — the same pattern real string-concatenated queries produce.
    """
    if "'" in q or ";" in q or "--" in q:
        raise HTTPException(
            status_code=500,
            detail=(
                "sqlite3.OperationalError: near \"" + q.split("'")[0] +
                "\": syntax error — query was: SELECT * FROM products WHERE name LIKE '%" + q + "%'"
            ),
        )
    results = [i for i in data.LAB_ITEMS if q.lower() in str(i.get("name", "")).lower()]
    return {"query": q, "results": results}


@v1.get("/ratelimited/data")
def v1_rate_limited_data() -> dict[str, Any]:
    """MISSING RATE LIMITING: unlimited requests are always served."""
    return {"data": "ok", "note": "this endpoint has no rate limiting"}


@v1.get("/config")
def v1_config() -> dict[str, Any]:
    """SECURITY MISCONFIGURATION: debug/environment internals exposed."""
    return {
        "debug": True,
        "environment": "development",
        "database_path": "/srv/lab/data.sqlite",
        "secret_key_prefix": "lab-",
        "internal_services": ["payments-internal:9090", "cache:6379"],
    }


@v1.get("/error")
def v1_error() -> None:
    """VERBOSE ERROR: returns a full Python traceback to the client."""
    try:
        raise RuntimeError("lab simulated failure")
    except RuntimeError:
        raise HTTPException(status_code=500, detail=traceback.format_exc())


@v1.get("/internal/metrics")
def v1_internal_metrics() -> dict[str, Any]:
    """IMPROPER INVENTORY: undocumented operational endpoint, no auth."""
    return {"requests_total": 1337, "active_sessions": 42, "queue_depth": 3}


@v1.get("/fetch")
async def v1_fetch(url: str = Query(...)) -> dict[str, Any]:
    """UNSAFE CONSUMPTION: accepts an arbitrary URL parameter.

    A real implementation would request the URL server-side (SSRF). The lab
    simulates the fetch so scanners can flag the pattern without the lab
    itself becoming an SSRF proxy.
    """
    return {
        "requested_url": url,
        "fetched": False,
        "note": "lab simulation: a real service would fetch this URL server-side",
    }


@v1.get("/me")
def v1_me(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    """Caller-identity endpoint used by the scanner's BOLA verification."""
    return user


_SHELL_METACHARS = re.compile(r"[;&|`$(){}<>\\]")


@v1.get("/ping")
def v1_ping(host: str = Query(default="localhost")) -> dict[str, Any]:
    """COMMAND INJECTION INDICATOR: naive shell-string construction.

    Shell metacharacters trigger a simulated shell error leaking internals —
    the same pattern as unsanitized ``os.system(f"ping {host}")``.
    """
    if _SHELL_METACHARS.search(host):
        raise HTTPException(
            status_code=500,
            detail=f"sh: 1: {host}: not found\nquery was: ping {host}",
        )
    return {"host": host, "reachable": True, "note": "lab simulation"}


@v1.get("/files")
def v1_files(path: str = Query(default="readme.txt")) -> dict[str, Any]:
    """PATH TRAVERSAL: naive path join serving simulated file contents."""
    if ".." in path:
        return {
            "path": path,
            "content": "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
            "note": "lab simulation of /etc/passwd disclosure",
        }
    return {"path": path, "content": f"contents of {path}"}


@v1.get("/render")
def v1_render(name: str = Query(default="world")) -> dict[str, Any]:
    """SSTI INDICATOR: naive template evaluation of client input."""
    rendered = name
    if "{{" in name:
        rendered = rendered.replace("{{7*7}}", "49").replace("{{7*'7'}}", "7777777").replace("{{config}}", "lab-secret-config")
    return {"template": "Hello {{name}}!", "rendered": f"Hello {rendered}!"}


# ===========================================================================
# SECURE API — /lab/v2 (counterparts)
# ===========================================================================

v2 = APIRouter(prefix="/lab/v2", tags=["lab-v2-secure"])


@v2.post("/auth/login")
def v2_login(body: LoginRequest, request: Request) -> dict[str, Any]:
    """SECURE AUTH: real password check + login rate limiting."""
    rate_limit(f"login:{client_ip(request)}", limit=10, window_seconds=60)
    user_id = data.USERNAME_TO_ID.get(body.username)
    if user_id is None or data.LAB_PASSWORDS.get(body.username) != body.password:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    user = data.LAB_USERS[user_id]
    return {"token": user["token"], "role": user["role"], "user_id": user_id}


@v2.get("/users/{user_id}")
def v2_get_user(user_id: int, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    """SECURE BOLA fix: users may only read their own record."""
    if user.get("role") != "admin" and user.get("id") != user_id:
        raise HTTPException(status_code=403, detail="Forbidden")
    target = data.LAB_USERS.get(user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="User not found")
    return target


@v2.get("/admin/users")
def v2_admin_users(user: dict[str, Any] = Depends(admin_user)) -> dict[str, Any]:
    """SECURE BFLA fix: admin role enforced."""
    return {"users": list(data.LAB_USERS.values())}


class ItemCreateSecure(BaseModel):
    name: str
    price: float


@v2.post("/items", status_code=201)
def v2_create_item(body: ItemCreateSecure, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    """SECURE mass-assignment fix: strict schema, extra fields rejected."""
    item = {"id": data.next_item_id(), "name": body.name, "price": body.price, "owner_id": user["id"]}
    data.LAB_ITEMS.append(item)
    return item


_PRODUCTS = [
    {"id": 1, "name": "lab-widget", "price": 9.99},
    {"id": 2, "name": "lab-gadget", "price": 19.99},
]


@v2.get("/search")
def v2_search(q: str = Query(default="")) -> dict[str, Any]:
    """SECURE injection fix: parameterized-style filtering, no error leakage."""
    results = [p for p in _PRODUCTS if q.lower() in p["name"].lower()]
    return {"query": q, "results": results}


@v2.get("/ratelimited/data")
def v2_rate_limited_data(request: Request) -> dict[str, Any]:
    """SECURE rate limiting: fixed window per client IP."""
    rate_limit(f"data:{client_ip(request)}", limit=10, window_seconds=60)
    return {"data": "ok"}


@v2.get("/config")
def v2_config() -> dict[str, Any]:
    """SECURE config: only public, non-sensitive values."""
    return {"app": "api-sentinel-lab", "version": "2.0.0"}


@v2.get("/error")
def v2_error() -> None:
    """SECURE errors: generic message, no internals."""
    raise HTTPException(status_code=500, detail="Internal Server Error")


@v2.get("/internal/metrics")
def v2_internal_metrics(user: dict[str, Any] = Depends(admin_user)) -> dict[str, Any]:
    """SECURE inventory: internal endpoint requires admin role."""
    return {"requests_total": 1337, "active_sessions": 42, "queue_depth": 3}


@v2.get("/me")
def v2_me(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    """Caller-identity endpoint (secure counterpart)."""
    return user


@v2.get("/ping")
def v2_ping(host: str = Query(default="localhost")) -> dict[str, Any]:
    """SECURE command injection fix: strict hostname validation, no shell."""
    if not re.fullmatch(r"[a-zA-Z0-9.\-]+", host):
        raise HTTPException(status_code=400, detail="Invalid hostname")
    return {"host": host, "reachable": True}


@v2.get("/files")
def v2_files(path: str = Query(default="readme.txt")) -> dict[str, Any]:
    """SECURE traversal fix: path normalized and confined to a base dir."""
    if ".." in path or path.startswith("/"):
        raise HTTPException(status_code=400, detail="Invalid path")
    return {"path": path, "content": f"contents of {path}"}


@v2.get("/render")
def v2_render(name: str = Query(default="world")) -> dict[str, Any]:
    """SECURE SSTI fix: input is escaped, never evaluated."""
    return {"rendered": f"Hello {name}!"}


app.include_router(v1)
app.include_router(v2)


@app.get("/lab/health")
def lab_health() -> dict[str, str]:
    return {"status": "ok", "service": "api-sentinel-lab"}


@app.get("/lab/docs-info")
def lab_docs_info() -> dict[str, Any]:
    """Machine-readable pointer to the lab's vulnerability documentation."""
    return {
        "vulnerable_prefix": "/lab/v1",
        "secure_prefix": "/lab/v2",
        "openapi_url": "/openapi.json",
        "test_accounts": {
            "user_a": {"username": "alice", "password": "alice-pass", "token": "lab-token-alice"},
            "user_b": {"username": "bob", "password": "bob-pass", "token": "lab-token-bob"},
            "admin": {"username": "admin", "password": "admin-pass", "token": "lab-token-admin"},
        },
    }
