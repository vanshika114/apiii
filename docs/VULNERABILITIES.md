# Vulnerable API Lab

The lab (`backend/app/lab/`) is an isolated FastAPI application with synthetic
data. It exists so scanner checks can be verified against known-bad and
known-good implementations.

**Run locally only:**

```powershell
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.lab.app:app --host 127.0.0.1 --port 8001
```

- Vulnerable API: `/lab/v1/*`
- Secure counterparts: `/lab/v2/*`
- OpenAPI spec: `http://127.0.0.1:8001/openapi.json`

Test accounts (Bearer tokens): `lab-token-alice`, `lab-token-bob`,
`lab-token-admin` (passwords: `alice-pass`, `bob-pass`, `admin-pass`).

## Vulnerability catalog

| # | Vulnerability | OWASP API Top 10 | Vulnerable endpoint | Secure counterpart |
|---|---|---|---|---|
| 1 | BOLA | API1:2023 | `GET /lab/v1/users/{user_id}` — any user reads any record | `GET /lab/v2/users/{user_id}` — ownership enforced (403) |
| 2 | BFLA | API5:2023 | `GET /lab/v1/admin/users` — any authenticated user | `GET /lab/v2/admin/users` — admin role required |
| 3 | Broken Authentication | API2:2023 | `POST /lab/v1/auth/login` — any password works, no rate limit | `POST /lab/v2/auth/login` — password verified + login throttling |
| 4 | Mass Assignment | API3:2023 | `POST /lab/v1/items` — extra fields (`is_admin`, `role`) persisted | `POST /lab/v2/items` — strict schema, fields stripped |
| 5 | Security Misconfiguration | API8:2023 | `GET /lab/v1/config` (debug internals), `GET /lab/v1/error` (traceback) | `GET /lab/v2/config` (minimal), `GET /lab/v2/error` (generic 500) |
| 6 | Missing Rate Limiting | API4:2023 | `GET /lab/v1/ratelimited/data` — unlimited | `GET /lab/v2/ratelimited/data` — 429 after 10/min |
| 7 | Improper Inventory | API9:2023 | `GET /lab/v1/internal/metrics` — undocumented, unauthenticated | `GET /lab/v2/internal/metrics` — admin only |
| 8 | Unsafe Consumption | API10:2023 | `GET /lab/v1/fetch?url=` — arbitrary URL parameter (SSRF pattern; fetch is simulated) | pattern flagged from spec; no v2 equivalent needed |
| 9 | Injection indicator | API8:2023 | `GET /lab/v1/search?q=` — quote triggers verbose DB error | `GET /lab/v2/search?q=` — parameterized-style, no leakage |
| 10 | Transport/headers/CORS | API8:2023 | `/lab/v1/*` — no security headers, wildcard CORS | `/lab/v2/*` — headers + restricted CORS via middleware |
| 11 | Caller identity | — | `GET /lab/v1/me`, `GET /lab/v2/me` — return the authenticated caller's record (used by BOLA identity resolution) | same |
| 12 | Command injection | API8:2023 | `GET /lab/v1/ping?host=` — shell metacharacters trigger simulated shell errors | `GET /lab/v2/ping?host=` — strict hostname validation |
| 13 | Path traversal | API8:2023 | `GET /lab/v1/files?path=` — `..` returns simulated `/etc/passwd` content | `GET /lab/v2/files?path=` — traversal rejected (400) |
| 14 | SSTI | API8:2023 | `GET /lab/v1/render?name=` — `{{7*7}}` evaluates to `49` | `GET /lab/v2/render?name=` — input escaped, never evaluated |

## Expected scanner results

Scanning the lab target (`http://127.0.0.1:8001`) with an imported
`/openapi.json` and `dynamic_testing=true` plus the three test-account tokens
should produce findings for BOLA, BFLA, mass assignment, injection
categories (error-based SQLi on `/search`, command injection on `/ping`,
path traversal on `/files`, **confirmed** SSTI on `/render`), missing rate
limiting, undocumented `/lab/v1/internal/metrics`, missing security
headers, cleartext HTTP, wildcard CORS, and unsafe consumption — while
`/lab/v2` endpoints do **not** produce the corresponding confirmed
findings. With `/me` available, the BOLA finding on
`/lab/v1/users/{user_id}` is reported as `confirmed` (observed owner
identity `alice` differs from caller `bob`); without an identity endpoint
it degrades to `potential`.

## Security notice

All data is synthetic. Passwords are stored in plaintext **only** inside this
lab to keep the broken-auth demonstration readable — never copy that pattern.
The lab binds to `127.0.0.1` by default; do not expose it.
