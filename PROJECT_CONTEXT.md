# Project Context

## What this is

API Sentinel â€” Automated API Security Assessment & Risk Intelligence
Platform. Phase: v0.4.0 advanced detection (evidence-backed BOLA, categorized
injection, auth-aware probing, credential redaction).

## Stack

- Backend: Python 3.11+ (developed on 3.14), FastAPI, Pydantic v2,
  SQLAlchemy 2.x, SQLite, httpx, PyYAML, pytest, uvicorn.
- Frontend: React 19, TypeScript, Vite 8, Tailwind CSS 4, Recharts,
  lucide-react, react-router-dom, Vitest.
- OS: Windows; all commands verified in PowerShell.

## How to run

```powershell
# Backend (port 8000)
cd backend; .\.venv\Scripts\Activate.ps1; uvicorn app.main:app --reload --port 8000

# Lab (port 8001, optional)
cd backend; .\.venv\Scripts\python.exe -m uvicorn app.lab.app:app --host 127.0.0.1 --port 8001

# Frontend (port 5173)
cd frontend; npm run dev
```

Config via `backend/.env` (see `.env.example`): `DATABASE_URL`,
`CORS_ORIGINS`, `LAB_HOST`/`LAB_PORT`, scanner limits.

## Key workflows

1. Register target (type `lab` allows localhost).
2. Import OpenAPI spec (paste/upload/URL) â†’ discovery scan + endpoints.
3. New scan â†’ optional dynamic testing + test account tokens; external
   targets require the authorization checkbox.
4. Review findings (severity/confidence/status), compare scans, export
   JSON/HTML/PDF reports.

## Conventions to preserve

- Findings must carry evidence; confidence â‰  status.
- Checks live in `app/scanner/checks/` and return `FindingDraft`s.
- The lab stays isolated from scanner code; never merge them.
- Dashboard shows only real backend data.
- Update `BUILD_LOG.md` when adding features; keep
  `docs/REQUIREMENT_AUDIT.md` honest.

## State

- v0.4.0: BOLA resolves caller identity via `/me`-style probes; CONFIRMED
  only on observed owner-identity mismatch. Injection split into
  `injection_checks.py` (sqli_error/sqli_boolean/cmdi/traversal/ssti;
  SSTI confirmed on double evaluation). `ScanContext.redact()` strips
  credentials from evidence. Lab gained `/me`, `/ping`, `/files`, `/render`.
- Backend tests: 146 passing. Frontend: 4 vitest + 5 Playwright e2e passing,
  production build clean.
- v0.3.1: adversarial-review remediation â€” per-request DNS pinning (no
  host cache), lab targets restricted to loopback-resolving destinations,
  spec_url validation hardened, endpoint-mutation side effect removed.
- v0.3.1 backend tests were 104; v0.4.0 suite is 146.
- v0.3.0 hardening: SSRF pinned transports + path-injection fixes,
  `trust_env=False`, BOLA potential-only, per-target scan lock (409),
  whole-scan timeout, restart recovery.
- DB file: `backend/api_sentinel.db` (gitignored).
