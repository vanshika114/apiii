# Build Log

## v0.3.0 — Security Hardening Sprint

### Implemented (per docs/SECOND_STAGE_REVIEW.md)

**SSRF hardening**
- `app/security/ssrf.py` rewritten: `resolve_host_ips`, `pin_request_url`,
  `PinnedSyncTransport`, `PinnedAsyncTransport` (per-host validation cache,
  HTTP→IP pinning with Host-header preservation, credentials rejection).
- `openapi_parser.py`: rejects path keys not starting with single `/`.
- `ScanContext._request`: rejects absolute/protocol-relative paths.
- Scan engine + spec fetch clients: pinned transports + `trust_env=False`;
  redirects remain disabled.

**BOLA accuracy**
- `check_bola` now always reports `potential`, requires a JSON-object
  response, and records `identical_bodies` + unverified-authorization note.

**Scan lifecycle**
- `get_scan_lock`/`SCAN_LOCKS` per-target serialization; `POST /api/scans`
  returns 409 on conflict.
- `scan_timeout_seconds` (settings + per-scan config) → whole-scan deadline;
  timeout ⇒ `failed` + partial findings preserved.
- `recover_interrupted_scans` at startup marks orphaned pending/running
  scans `failed`.

**Frontend verification**
- Playwright e2e (`frontend/e2e/smoke.spec.ts`, system Chrome channel):
  dashboard, target registration, spec import, scan, findings, comparison.
- `Scans.tsx`: added `id="scan-target"` for stable e2e selection.

### Tests executed (v0.3.0)

- Backend `pytest -q`: **81 passed** (+16 new).
- Frontend `npm test`: 4 passed; `npm run build`: clean.
- `npx playwright test`: **5 passed** against live backend+lab+frontend.
- Live dynamic scan: BOLA `potential` on `/lab/v1/users/{user_id}` only;
  no inappropriate confirmed findings on `/lab/v2`.

## Phase: Full platform build (post-Phase-1)

### Implemented

**Backend**
- SQLAlchemy models: `Target`, `Scan` (discovery/assessment), `Endpoint`,
  `Finding`, `Report` with FK relationships and cascade deletes.
- OpenAPI 3.x/Swagger JSON+YAML parser (`app/discovery/openapi_parser.py`):
  endpoints, methods, params, request bodies, security requirements.
- SSRF/target validation (`app/security/ssrf.py`): scheme check, DNS
  resolution, private/loopback/link-local/reserved blocking; localhost only
  for lab/local targets.
- Scanner engine (`app/scanner/engine.py`): check registry (5 spec + 10 HTTP
  checks), request budget, fingerprint dedup, persistence, failure capture.
- Risk engine (`app/risk/engine.py`): severity ordering, stable fingerprints,
  `compare_scans` (new/resolved/persistent + severity deltas).
- Reporting (`app/reporting/service.py`): format-neutral report data, JSON,
  self-contained HTML, minimal pure-Python PDF writer; Report persistence.
- REST API: health, dashboard summary, targets CRUD + spec import
  (inline/URL/file content), scans create/list/get/findings/compare,
  findings list/detail/status update, reports generate/list/download,
  lab info.
- Vulnerable lab (`app/lab/`): `/lab/v1` vulnerable + `/lab/v2` secure
  counterparts covering BOLA, BFLA, broken auth, mass assignment, misconfig,
  rate limiting, inventory, unsafe consumption, injection indicator,
  headers/HTTPS/CORS posture differences.

**Frontend**
- React Router SPA: Dashboard (real metrics + Recharts severity chart),
  Targets (register/import spec/delete), Scans (history + new-scan wizard
  with authorization gate and test-account config), Scan detail (findings,
  severity filter, status updates, compare, report generation/download),
  Findings (cross-scan list + filters), Endpoints explorer, Lab page.
- Sidebar nav with live backend status + app version.

### Files created (major)

- `backend/app/models.py`, `scanner/{engine,context}.py`,
  `scanner/checks/{spec_checks,http_checks}.py`, `risk/engine.py`,
  `reporting/service.py`, `security/ssrf.py`, `discovery/openapi_parser.py`,
  `lab/{app,data}.py`, `api/{targets,scans,findings,reports,dashboard,lab}.py`,
  `schemas/{targets,scans,reports}.py`
- `backend/tests/`: `test_openapi_parser.py`, `test_spec_checks.py`,
  `test_http_checks.py`, `test_risk_engine.py`, `test_reports.py`,
  `test_lab.py`, `test_api_workflow.py`, `helpers.py`
- `frontend/src/api/client.ts`, `components/ui.tsx`, `pages/{Dashboard,
  Targets,Scans,ScanDetail,Findings,Endpoints,Lab}.tsx`
- `docs/{ARCHITECTURE,SCANNERS,VULNERABILITIES,REQUIREMENT_AUDIT,
  FINAL_VERIFICATION_REPORT}.md`, `README.md`, `CONTRIBUTING.md`,
  `SECURITY.md`

### Tests executed

- `backend`: `pytest -q` → **65 passed** (parser, spec checks, HTTP checks vs
  lab via ASGI transport, lab behavior, risk engine, reports, full API
  workflow with real uvicorn-hosted lab).
- `frontend`: `npm test` → 4 passed; `npm run build` → clean (tsc + vite).

### Known limitations

- Scans run synchronously inside the request (fine for lab/small APIs;
  background jobs would be needed for large targets).
- BOLA detection is heuristic (two accounts, same object → potential unless
  spec declares auth).
- Injection check detects error-disclosure indicators, not exploitation.
- PDF report is a minimal text PDF (no styling/charts).
- No authentication on the Sentinel API itself (single-user local tool).
- SQLite only; no migrations tool yet (create_all).

### Next recommended phase

- Async/background scan jobs with status polling.
- PostgreSQL support + Alembic migrations.
- CVSS v3.1 scoring with documented vector methodology.
- Auth/RBAC for the Sentinel app itself; audit log.
- OOB/callback-based checks and broader spec coverage (GraphQL, gRPC).
