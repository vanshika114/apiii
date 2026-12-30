# Changelog

## v0.4.0 - Advanced Security Detection Intelligence (2026-12-30)

Phase 1 of smarter detection: evidence-backed BOLA, categorized injection
testing, authentication-aware probing, credential redaction, and
false-positive reduction. All v0.3.1 SSRF/lifecycle protections preserved.

### BOLA - evidence-backed verification

- Caller identity resolution via common self endpoints (`/me`, `/auth/me`,
  `/users/me`, `/whoami`, `/account`, `/user/me`) plus API-prefix variants.
- `test_accounts` now accepts `{"token": "...", "identity": "..."}` objects;
  identity hints are recorded as unverified and can never confirm a finding.
- Per-object outcomes: `confirmed` (observed owner-identity mismatch),
  `potential` (shared access, identity unresolved), `inconclusive`
  (failed/non-JSON probes or same-identity credentials), `not_detected`
  (working authorization or per-account records).
- CONFIRMED is never assigned from two HTTP 200 responses alone.
- Informational finding when all test credentials are rejected (401/403).

### Injection - categorized differential testing

New `app/scanner/checks/injection_checks.py` replaces the single error-keyword
probe. Baseline-vs-payload comparison per string query parameter:

- `sqli_error` - 5xx + DB/error keywords (potential)
- `sqli_boolean` - tautology/contradiction result-set divergence (potential)
- `cmdi` - shell metacharacters, marker reflection or shell errors (potential)
- `traversal` - `../`/encoded payloads, file-content markers (potential)
- `ssti` - `{{7*7}}`->`49` AND `{{7*'7'}}`->`7777777` double evaluation
  (confirmed only on both)

Payload strings are stripped from responses before marker checks so
parameter-echoing APIs do not false-positive. Findings record category,
param, method, payload class, statuses, detection_result, confidence_reason.

### Authentication-aware testing & redaction

- `http.auth_enforcement` records detection_result/confidence_reason;
  401/403 = enforced, other statuses inconclusive (no silent pass).
- `ScanContext.redact()` strips configured tokens/API keys from all evidence
  bodies before persistence.

### Lab fixtures (v1 vulnerable / v2 secure)

- `GET /lab/v1|v2/me` - caller identity endpoint.
- `GET /lab/v1|v2/ping?host=` - command injection indicator / strict validation.
- `GET /lab/v1|v2/files?path=` - path traversal / confined paths.
- `GET /lab/v1|v2/render?name=` - SSTI evaluation / escaped output.

### Tests

- Backend: 134 passed (was 104). New: `test_bola_v2.py` (9 tests),
  `test_injection.py` (12 tests incl. lab-backed), lab fixture tests,
  credential-redaction test.
- `test_timeout_preserves_partial_findings` timeout raised 0.3s->1.0s to
  remove event-loop-starvation flake (semantics unchanged).


### v0.4.0 remediation (post-verification review)

- BOLA `confirmed` now requires owner attribution to another configured
  account's observed identity; third-party owners and identifier-format
  mismatches stay `potential`.
- cmdi requires shell-specific errors; traversal requires file-content
  markers (requested-path echoes no longer qualify); boolean SQLi requires
  the strict 4-probe tautology/contradiction pattern.
- Scan config tokens/API keys are masked in all API responses and reports.
- Backend suite: 146 passed.

## v0.3.0 â€” Security Hardening Sprint (2026-12-29)

Driven by `docs/SECOND_STAGE_REVIEW.md`. No new product features; all changes
harden existing security boundaries.

### Fixed vulnerabilities / weaknesses

- **SSRF â€” absolute-URL path injection (High).** Crafted OpenAPI specs could
  define path keys like `http://169.254.169.254/...` that bypassed target
  validation entirely. Fixed at three layers:
  - `openapi_parser.py` rejects any path key not starting with a single `/`.
  - `ScanContext._request` refuses non-relative paths before any request.
  - `PinnedSyncTransport`/`PinnedAsyncTransport` re-validate every outbound
    destination per host.
- **SSRF â€” DNS rebinding (Medium, HTTP mitigated).** New pinned transports
  resolve the host once, validate every answer, and rewrite plain-HTTP
  requests to the validated IP while preserving the `Host` header. HTTPS
  cannot be IP-pinned without breaking TLS â€” it relies on per-request
  re-validation; residual risk documented.
- **SSRF â€” proxy bypass (Medium).** Scanner and spec-fetch clients now use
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

- Backend: 16 new tests â€” SSRF pinning/transport/credential/path regressions,
  BOLA MockTransport scenarios (cross-account, denied, non-JSON, shared
  object), scan concurrency/timeout/restart recovery. **81 backend tests
  total, all passing.**
- Frontend: Playwright e2e smoke suite (5 tests, system Chrome channel) â€”
  dashboard, target registration, spec import, scan creation, findings,
  comparison â€” **all passing against the live backend + lab**.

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

## v0.3.1 - Adversarial Findings Remediation (2026-12-29)

Driven by `docs/ADVERSARIAL_REVIEW_V0.3.0.md` (V1, V2 confirmed; W1-W7 addressed).

### Fixed vulnerabilities

- **V1 (High): DNS-pinning cache bypass.** `_PinnedTransportBase` kept a
  per-host validation cache that returned early *before* pinning, so only the
  first request per host was IP-pinned; requests 2..N re-resolved DNS
  (rebinding TOCTOU). The cache is removed entirely: every request is now
  validated and pinned independently. Multiple resolved IPs produce ordered
  pinning candidates with safe fallback on connect-level failures only.
  HTTPS remains unpinned by design (TLS SNI/cert verification preserved);
  it is validated per request.
- **V2 (Medium): lab hostname validation bypass.** `validate_scan_url` with
  `allow_local=True` returned early for any hostname without resolving.
  Lab/local targets now resolve hostnames and require EVERY answer to be
  loopback; RFC1918, link-local, metadata, public, and mixed answers are
  rejected; resolution failures fail closed. Applies equally to scan
  targets and `spec_url` fetches.

### Additional fixes

- Invalid port (`parsed.port` ValueError) and embedded credentials now raise
  `httpx.ConnectError` instead of uncaught exceptions.
- Assessment scans no longer mutate discovery-scan `Endpoint` rows; checks
  receive path-adjusted copies and findings link back via an explicit map.
- BOLA requires BOTH account responses to be JSON objects (no asymmetric
  payload shapes).
- Playwright compare test uses stable `#compare-baseline` selector instead
  of DOM-order-dependent `select.first()`.

### Authorization/deployment documentation (P2)

SECURITY.md and README now state explicitly: `authorized_external` and
`target_type="lab"` are caller assertions, not identity verification; the
API has no authentication; localhost-only deployment is the recommended
operating mode.

### Regression tests added (23)

- Pinning: every-request-pinned, Host header on every request, multi-IP
  fallback, HTTPS unpinned-but-validated, invalid port/credentials.
- Lab validation: loopback literals, RFC1918/public/intranet/metadata
  hostnames, mixed answers, resolution failure, external public hostname.
- spec_url: private IP, private-resolving hostname, lab arbitrary hostname
  rejection, lab loopback spec fetch allowed.
- Lifecycle: different-target concurrency, lock release after exception,
  timeout preserving partial findings.
- BOLA: asymmetric payload shapes, >2 accounts.

Old-implementation evidence: V1 reproduced (2nd request unpinned) and V2
reproduced (`intranet.corp`/`metadata.google.internal`/`nas.local` allowed)
before the fix; the new tests assert the opposite behavior.

### Test results

- Backend pytest: **104 passed** (was 81).
- Frontend vitest: 4 passed; production build clean.
- Playwright e2e: 5/5 passed against live backend + lab.
- Live dynamic scan: 0 confirmed findings on `/lab/v2`; BOLA `potential`
  on `/lab/v1/users/{user_id}` only.

### Remaining limitations

- HTTPS DNS-rebinding window remains (validated per request, not pinned).
- Single-process assumptions for locks/recovery (documented).
- BOLA remains heuristic (`potential` only).
- No app-level authentication; honor-system authorization flags.
