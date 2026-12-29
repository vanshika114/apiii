# Architecture

## Overview

API Sentinel is a two-tier application:

- **Backend** — FastAPI (Python 3.11+) serving a REST API, running the
  discovery parser, security scanner, risk engine, and report generators.
  Persistence is SQLAlchemy 2.x over SQLite (migration-friendly to PostgreSQL).
- **Frontend** — React + TypeScript + Vite + Tailwind CSS SPA that consumes
  the REST API. No business logic lives in the frontend; all metrics come
  from backend endpoints.

The two tiers are fully independent: the frontend only needs
`VITE_API_BASE_URL`, and the backend has no dependency on the frontend.

## Backend layout (`backend/app/`)

| Module | Responsibility |
|---|---|
| `main.py` | App factory, CORS (local dev origins only), router registration, DB init on startup |
| `config.py` | `pydantic-settings` env config (DB URL, CORS, scanner limits, lab host/port) |
| `database.py` | Engine, session factory, `get_db` dependency, `init_db` |
| `models.py` | `Target`, `Scan`, `Endpoint`, `Finding`, `Report` |
| `schemas/` | Pydantic request/response models |
| `api/` | Routers: `health`, `dashboard`, `targets`, `scans`, `findings`, `reports`, `lab` |
| `discovery/openapi_parser.py` | OpenAPI 3.x / Swagger 2.0 JSON+YAML → endpoint records |
| `scanner/engine.py` | Scan orchestration, check registry, dedup, persistence |
| `scanner/context.py` | `ScanContext`: HTTP client, request budget, test accounts |
| `scanner/checks/spec_checks.py` | Static spec analysis (5 checks) |
| `scanner/checks/http_checks.py` | Active HTTP checks (10 checks) |
| `risk/engine.py` | Severity ordering, fingerprints, dedup, scan comparison |
| `reporting/service.py` | Report data model + JSON/HTML renderers + minimal PDF writer |
| `security/ssrf.py` | URL/scheme/IP validation, private-range blocking |
| `lab/app.py` + `lab/data.py` | Isolated vulnerable lab (`/lab/v1` vs `/lab/v2`) |

## Data model

```
Target 1──* Scan *──* Endpoint
              │
              ├──* Finding (endpoint_id nullable → target-level findings)
              └──* Report
```

- A **discovery scan** (`kind="discovery"`) is created by spec import and
  holds the `Endpoint` inventory.
- An **assessment scan** (`kind="assessment"`) runs the scanner; findings
  reference endpoints discovered by the latest discovery scan of the same
  target (matched by method+path).
- `Finding.fingerprint` = SHA-1 of `check_id|method|path|variant` — used for
  deduplication within a scan and for scan-to-scan comparison.

## Scan pipeline

1. `POST /api/scans` validates config, creates `Scan(status=pending)`.
2. `run_scan` enforces the external-authorization gate and SSRF validation.
3. `ScanContext` wraps an `httpx.AsyncClient` with a request budget.
4. Enabled checks run sequentially; each returns `FindingDraft`s.
5. Drafts are deduplicated by fingerprint (highest severity wins) and
   persisted as `Finding` rows with status mapped from confidence.
6. Scan status → `completed` or `failed` (error stored on the scan).

## Security boundaries

- Scanner → target: `validate_scan_url` (SSRF), authorization gate,
  request budget, timeouts.
- Frontend → backend: CORS restricted to `CORS_ORIGINS` (localhost Vite only).
- Lab: separate ASGI app, localhost binding, synthetic data only.

## Reporting

`build_report_data` produces a format-neutral dict; `render_report` emits
JSON, a self-contained HTML document, or a minimal PDF (pure-Python writer,
no dependency). Reports are persisted as `Report` rows (PDF stored base64).
