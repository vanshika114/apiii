# Final Verification Report

Date: 2026-12-29 · Version: 0.2.0

## Requirement totals (see REQUIREMENT_AUDIT.md; updated for v0.3.1)

- Total requirements identified: **112**
- PASS: **105**
- PARTIAL: **7**
- FAIL: **0**
- NOT VERIFIED: **0**
- BLOCKED: **0**

PARTIAL items: Docker image build, background/async scan jobs, PostgreSQL
runtime, CVSS scoring, Sentinel app authn/RBAC, Alembic migrations, and the
HTTPS DNS-rebinding residual (documented limitation).

## v0.3.0 Security Hardening verification

| Fix | Regression tests | Live verification |
|---|---|---|
| Absolute-URL/protocol-relative path injection | parser + context + transport tests | spec import rejects bad paths |
| DNS pinning (HTTP) | pin_request_url + transport tests | scans complete through pinned transport |
| Proxy bypass (`trust_env=False`) | transport construction | n/a (config-level) |
| BOLA confidence capped at `potential` | 5 MockTransport scenarios | live scan: BOLA `potential` on `/lab/v1` only; `/lab/v2` clean |
| Per-target scan lock (409) | concurrent-scan test | — |
| Whole-scan timeout | timeout test | — |
| Restart recovery | orphan-scan recovery test | — |
| Frontend e2e | — | 5/5 Playwright tests pass (real Chrome) |

## Test execution summary (v0.3.0)

| Suite | Command | Result |
|---|---|---|
| Backend unit + integration | `backend\.venv\Scripts\python.exe -m pytest -q` | **104 passed** |
| Frontend unit | `npm test` (vitest) | **4 passed** |
| Frontend build | `npm run build` (tsc -b && vite build) | **clean** |
| Frontend e2e | `npx playwright test` (system Chrome) | **5 passed** |
| Backend live | `uvicorn app.main:app --port 8000` | healthy; /api/health 200 |
| Lab live | `uvicorn app.lab.app:app --port 8001` | /lab/health ok |
| Frontend live | `npm run dev` | serves :5173, proxies to API |

## Features verified through actual execution (not just code inspection)

1. `GET /api/health` → `{"status":"healthy","version":"0.2.0","database":"connected"}`.
2. Target registration → `POST /api/targets` returned id 1 (lab type).
3. OpenAPI import → lab `/openapi.json` imported; **21 endpoints discovered**.
4. Assessment scan → completed; **22 findings** (scan 2) and **20 findings**
   (scan 3) persisted with severity/confidence/evidence.
5. Dynamic checks fired on `/lab/v1` and stayed silent on `/lab/v2`:
   - BOLA: "same object readable by two different accounts" (potential —
     spec declares no auth, honest confidence).
   - BFLA: confirmed on `/lab/v1/admin/users` + `/lab/v1/internal/metrics`
     only (false positives on public `/config` endpoints found during
     verification and fixed).
   - Mass assignment: confirmed — privilege fields echoed by v1, rejected by v2.
   - Injection indicator: v1 `/search` 500 with sqlite error; v2 clean.
   - Rate limiting: v1 unlimited; v2 returned 429.
   - Transport: cleartext HTTP, missing security headers, wildcard CORS flagged.
6. Scan comparison → `GET /scans/3/compare/2` returned new=0, resolved=2
   (the fixed BFLA false positives), persistent=20.
7. Reports → PDF generated (13 KB, valid `%PDF`), JSON/HTML paths tested;
   download endpoint returns correct bytes.
8. Dashboard summary → real counts only.
9. Finding status update → PATCH verified in tests.
10. External-target gate → scan fails with `authorized_external` error
    (test_scan_requires_authorization_for_external).
11. SSRF guard → unit tests cover schemes, loopback, private IPs, RFC1918,
    link-local metadata IP, unresolvable hosts.

## Security validation summary

- SSRF: private/loopback/link-local/reserved/multicast/unspecified blocked
  for external targets; localhost permitted only for `target_type="lab"`.
- Authorization: external scans require explicit `authorized_external=true`.
- Dynamic testing: opt-in, requires caller-supplied test-account tokens;
  no default credentials.
- Request safety: budget cap (300/scan), per-check endpoint caps, 10s
  timeouts, GET/OPTIONS + benign POST probes only.
- Lab isolation: separate ASGI app, localhost default, synthetic data.

## Outstanding issues / limitations (post-v0.3.0)

- HTTPS targets still have a DNS-rebinding window (per-request validation,
  no IP pinning possible without breaking TLS) — documented PARTIAL.
- BOLA is heuristic by design: `potential` confidence only; shared-object
  false positives possible.
- Injection checks detect error-disclosure indicators only.
- Scan timeout is deadline-enforced between checks; an in-flight HTTP
  request is still bounded by the 10s per-request timeout, not killed early.
- PDF report is minimal text-only.
- No app-level authn/authz on the Sentinel API itself.
- SQLite only; schema via `create_all` (no migrations yet).
- Dockerfile provided for backend but image build not verified.
- Scans remain synchronous (per-target serialized; no background queue).

## Requirements that could not be recovered/verified

None — both the Phase-1 prompt and the full-platform prompt were present in
context and all recoverable requirements are traced in the audit matrix.

## v0.3.1 Adversarial remediation verification

| Finding | Fix | Regression evidence |
|---|---|---|
| V1 pinning cache bypass | cache removed; every request validated+pinned; multi-IP fallback | test_every_request_to_same_host_is_pinned (requests 1-3 all pinned), Host-header, fallback, HTTPS tests |
| V2 lab hostname bypass | allow_local requires all-loopback DNS answers | 8 validation tests + 4 spec_url API tests |
| V3 honor-system authz | documented as caller assertions in SECURITY.md | docs |
| W2 endpoint mutation | copies + lookup map | workflow tests pass; no ORM writes |
| W3 port/credentials | ConnectError | transport test |
| W4 single-IP pinning | ordered candidates + connect-error fallback | fallback test |
| W6 BOLA asymmetry | both responses must be dicts | asymmetric-shape test |
| W7 e2e DOM order | #compare-baseline | Playwright 5/5 |

Old-code demonstration: V1 (2nd request unpinned) and V2 (intranet/metadata
hostnames allowed) were reproduced against the v0.3.0 implementation before
patching; the new tests assert the fixed behavior and pass.

Test totals at v0.3.1: backend 104 passed, vitest 4 passed, Playwright 5/5,
production build clean, live lab scan clean on /lab/v2.
