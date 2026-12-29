# Changelog

## v0.3.0 — Security Hardening Sprint (2026-12-29)

Driven by `docs/SECOND_STAGE_REVIEW.md`. No new product features; all changes
harden existing security boundaries.

### Fixed vulnerabilities / weaknesses

- **SSRF — absolute-URL path injection (High).** Crafted OpenAPI specs could
  define path keys like `http://169.254.169.254/...` that bypassed target
  validation entirely. Fixed at three layers:
  - `openapi_parser.py` rejects any path key not starting with a single `/`.
  - `ScanContext._request` refuses non-relative paths before any request.
  - `PinnedSyncTransport`/`PinnedAsyncTransport` re-validate every outbound
    destination per host.
- **SSRF — DNS rebinding (Medium, HTTP mitigated).** New pinned transports
  resolve the host once, validate every answer, and rewrite plain-HTTP
  requests to the validated IP while preserving the `Host` header. HTTPS
  cannot be IP-pinned without breaking TLS — it relies on per-request
  re-validation; residual risk documented.
- **SSRF — proxy bypass (Medium).** Scanner and spec-fetch clients now use
  `trust_env=False`, so `HTTP(S)_PROXY` can no longer route traffic through a
  proxy that resolves DNS remotely.
- **BOLA overclaiming (Medium).** Two HTTP 200 responses are no longer
  treated as proof: confidence is always `potential`, requires at least one
  JSON-object response, and evidence records `identical_bodies` plus an
  explicit "authorization unverified" note.

### Scan lifecycle

- Per-target `asyncio.Lock` serializes scans; a concurrent scan on the same
  target now returns **409 Conflict** instead of running in parallel.
- Configurable whole-scan timeout (`scan_timeout_seconds`, default 120s,
  per-scan overridable). On timeout the scan is marked `failed` with partial
  findings preserved.
- Startup recovery: scans left `pending`/`running` by a dead process are
  marked `failed` ("interrupted by application restart") on boot.

### Tests added

- Backend: 16 new tests — SSRF pinning/transport/credential/path regressions,
  BOLA MockTransport scenarios (cross-account, denied, non-JSON, shared
  object), scan concurrency/timeout/restart recovery. **81 backend tests
  total, all passing.**
- Frontend: Playwright e2e smoke suite (5 tests, system Chrome channel) —
  dashboard, target registration, spec import, scan creation, findings,
  comparison — **all passing against the live backend + lab**.

### Remaining limitations (honest)

- HTTPS DNS-rebinding window remains (per-request validation only).
- BOLA remains heuristic: `potential` confidence only; shared-object false
  positives are possible by design and documented.
- Scan timeout granularity is per-check deadline enforcement, not a hard
  kill of in-flight HTTP requests (httpx per-request timeout still applies).
- Docker image still unverified; no Alembic; SQLite only.

### Verification performed

- `pytest -q`: 81 passed.
- `npm test` (vitest): 4 passed. `npm run build`: clean.
- `npx playwright test`: 5 passed (real Chrome, live stack).
- Live lab scan (dynamic): BOLA reported as `potential` on
  `/lab/v1/users/{user_id}` only; `/lab/v2` produced no inappropriate
  confirmed findings.
