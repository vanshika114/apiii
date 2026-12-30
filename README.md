# API Sentinel

**Automated API Security Assessment & Risk Intelligence Platform**

API Sentinel helps developers and security engineers assess APIs for common
security weaknesses: register a target, import its OpenAPI specification,
discover endpoints, run security assessments, review findings with evidence
and remediation guidance, compare scans, and export reports.

## Features

- **API Discovery** — OpenAPI 3.x / Swagger JSON & YAML import; extracts
  endpoints, methods, parameters, request bodies, and auth requirements.
- **Security Scanner** — modular checks for authentication, authorization
  (evidence-backed BOLA with caller-identity resolution, BFLA), mass
  assignment, categorized injection testing (SQLi error/boolean, command
  injection, path traversal, SSTI), security headers, HTTPS, CORS, rate
  limiting, inventory, and misconfiguration. See `docs/SCANNERS.md`.
- **Vulnerable API Lab** — isolated local test API (`/lab/v1` vulnerable,
  `/lab/v2` secure counterparts) with synthetic data.
- **Risk Intelligence** — severity/confidence model, OWASP API Top 10 mapping,
  deduplication, finding statuses, and scan comparison.
- **Reports** — JSON, HTML, and PDF export per scan.
- **Dashboard** — real metrics only: targets, scans, endpoints, findings by
  severity, recent activity.

## Architecture

```
api sentinel/
├── backend/                  # FastAPI + SQLAlchemy + SQLite
│   ├── app/
│   │   ├── api/              # REST routers (targets, scans, findings, reports, dashboard, lab)
│   │   ├── discovery/        # OpenAPI parser
│   │   ├── lab/              # Vulnerable lab app (separate ASGI app)
│   │   ├── reporting/        # JSON / HTML / PDF report generation
│   │   ├── risk/             # Severity, confidence, dedup, comparison
│   │   ├── scanner/          # Scan engine + spec/http checks
│   │   ├── security/         # SSRF / target validation
│   │   ├── models.py         # SQLAlchemy models
│   │   └── main.py           # App entrypoint
│   └── tests/
└── frontend/                 # React + TypeScript + Vite + Tailwind
    └── src/pages/            # Dashboard, Targets, Scans, Findings, Endpoints, Lab
```

See `docs/ARCHITECTURE.md` for details.

## Quick start (Windows PowerShell)

### Backend

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
uvicorn app.main:app --reload --port 8000
```

API docs: <http://127.0.0.1:8000/docs>

### Vulnerable lab (optional but recommended)

```powershell
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.lab.app:app --host 127.0.0.1 --port 8001
```

### Frontend

```powershell
cd frontend
npm install
npm run dev
```

Open <http://localhost:5173>. Set `VITE_API_BASE_URL` in `frontend/.env` if the
backend runs on a different host/port (default `http://127.0.0.1:8000`).

## Typical workflow

1. Start the backend (and the lab if you want a local test target).
2. In the UI, **Targets → Register target**. For the lab use
   `http://127.0.0.1:8001` with type *Local lab*.
3. **Import spec** — paste the lab's `http://127.0.0.1:8001/openapi.json`,
   fetch it by URL, or upload a file.
4. **Scans → New scan** — enable *Dynamic testing* and supply the lab test
   account tokens (listed on the Lab page) to exercise BOLA/BFLA checks.
5. Review findings on the scan page; generate JSON/HTML/PDF reports.

## Testing

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest

cd ..\frontend
npm test
npm run build
```

## Security notes

- The scanner performs **non-destructive** checks only: no DoS, no credential
  brute-forcing, conservative timeouts and request budgets.
- External targets require `authorized_external=true` in the scan config —
  an explicit authorization confirmation.
- SSRF protections block private, loopback, link-local, and reserved
  destinations for external targets; localhost is allowed only for targets
  explicitly marked as lab/local.
- Dynamic authorization tests require explicitly configured test accounts.

See `SECURITY.md` for the full policy and `docs/SCANNERS.md` for check details.

## Documentation

- `docs/ARCHITECTURE.md` — system design
- `docs/SCANNERS.md` — scanner check reference
- `docs/VULNERABILITIES.md` — lab vulnerability explanations
- `CONTRIBUTING.md`, `SECURITY.md`, `BUILD_LOG.md`, `PROJECT_CONTEXT.md`
