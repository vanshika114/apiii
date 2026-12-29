# Second-Stage Review — Audit Reconciliation & Security Review

Date: 2026-12-29 · Scope: verification-only; no application code was modified.

---

## 1. Corrected requirement counts

The audit table in `REQUIREMENT_AUDIT.md` contains **88 requirement rows**:

| Status | Audit table (actual) | Final report (was) |
|---|---|---|
| PASS | **81** | 70 |
| PARTIAL | **7** | 9 |
| FAIL | 0 | 0 |
| NOT VERIFIED | 0 | 0 |
| BLOCKED | 0 | 0 |
| **Total** | **88** | 79 |

The earlier report's totals (79/70/9) were estimates written before the table
was counted and are **wrong**. `FINAL_VERIFICATION_REPORT.md` has been
corrected to 88/81/7/0/0/0.

## 2. Missing or inconsistent audit entries

- The 7 PARTIAL rows are exactly the ones listed in the review request:
  Docker support, background/async scans, PostgreSQL runtime, CVSS scoring,
  Sentinel authn/RBAC, frontend e2e tests, Alembic migrations. The report's
  "9" was a miscount, not missing rows.
- Several audit rows are sourced "implied", "not required", or "optional"
  rather than explicit requirements (async scans, CVSS, authn/RBAC, e2e,
  Alembic). They are retained for completeness but are scope decisions, not
  acceptance criteria — consistent with the PARTIAL status.
- The "Scan configurations" requirement is satisfied via the `config` JSON
  column on `Scan` (not a separate table) — acceptable, noted here.
- Verification-method cells that previously said only "Code", "Design",
  "Architecture", or "Files exist" were tightened to explicit
  "code inspection" / "design inspection" / "architecture inspection" where
  the PASS rests on inspection rather than execution. No status was changed
  solely to make numbers match.

## 3. BOLA detection review

**Implementation** (`app/scanner/checks/http_checks.py::check_bola`):

- Candidates: GET endpoints whose path contains `{...}` (max 8), when
  `dynamic_testing=true` and ≥2 non-admin-labeled test accounts are
  configured.
- For object ids `"1","2","3"`, it substitutes path params and requests the
  same URL with **each of the first two user tokens**.
- Finding condition: **all** responses are HTTP 200 → "BOLA: same object
  readable by two different accounts".
- Confidence: `confirmed` if the spec declares `requires_auth`, else
  `potential`.

**How identities/permissions are established:** they are *not*. The scanner
trusts caller-supplied bearer tokens in `scan.config.test_accounts`. The only
role inference is the substring `"admin"` in the account **label**
(`_account_groups`). There is no verification that tokens are distinct,
valid, belong to different users, or have the claimed roles.

**False-positive analysis:**

- *Yes, FPs are possible.* Two legitimately-authorized users reading a shared
  object (e.g., `/orgs/{id}/docs/{id}` visible to all org members) produces
  the same signal. When `requires_auth` is declared, the finding is marked
  `confirmed` — that is stronger than the evidence warrants, because the
  check proves *access*, not *unauthorized* access.
- Mislabeled accounts (e.g., two tokens for the same user, or an admin token
  placed under a non-admin label) also produce the signal.
- Public-by-design object endpoints are partially mitigated by the
  `requires_auth` confidence downgrade, but only when the spec is accurate —
  and spec auth declarations are exactly what this tool distrusts.

**Is unauthorized cross-account access demonstrated?** Partially. The check
demonstrates that *two distinct credentials* retrieve the same object. It
does not demonstrate that either caller lacked authorization — that requires
ownership semantics the scanner cannot know. On the lab it works because
`/lab/v1/users/{id}` returns another user's PII record; the evidence field
records the response snippet for manual confirmation.

**Potential vs confirmed:** distinguished, but `confirmed` is too strong for
the declared-auth case (see above). Recommendation: cap BOLA at `potential`
unless response evidence shows object ownership mismatch (e.g., record `id`
differs from the caller's known id — which the scanner does not currently
track per account).

**Tests:** `test_bola_detected_on_v1_not_v2` covers the lab positive/negative
case. No test covers the shared-object false-positive scenario — recommended
addition (a `/lab/v2/shared/{id}` endpoint returning 200 to both users would
currently still flag if declared `requires_auth`).

## 4. SSRF protection review

`app/security/ssrf.py::validate_scan_url` is applied to `target.base_url`
(at target creation and again in `run_scan`) and to `spec_url` fetches.

**What works (verified):**

- Non-HTTP(S) schemes rejected.
- IP literals checked via `ipaddress`: private, loopback, link-local,
  multicast, reserved, unspecified all blocked for external targets
  (`test_ssrf.py`).
- IPv4-mapped IPv6 (`::ffff:127.0.0.1`) correctly reports
  `is_private`/`is_loopback` → blocked (verified on Python 3.14).
- NAT64 (`64:ff9b::/96`) and 6to4 (`2002::/16`) embedded loopback forms are
  blocked via `is_reserved`/`is_private` (verified).
- DNS resolution via `getaddrinfo`; **any** resolved blocked address rejects
  the host (defeats round-robin partial-private answers).
- Decimal/hex/octal IP spellings (`2130706433`, `0x7f000001`, `127.1`) fail
  `getaddrinfo` on this platform → fail-closed rejection (platform-dependent;
  other resolvers may accept them, but they would then resolve to a blocked
  IP and still be rejected).
- Redirects: `follow_redirects=False` on both the scan client and the
  `spec_url` fetch client — redirect destinations are never followed, so no
  redirect-revalidation is needed (trade-off: legitimate redirects are not
  followed either).

**Concrete weaknesses found:**

1. **Absolute-URL path injection (HIGH).** `ScanContext._request` treats any
   path starting with `"http"` as absolute
   (`url = path if path.startswith("http") else base+path`). The OpenAPI
   parser does not require path keys to start with `/`. A crafted spec can
   therefore define `paths: {"http://169.254.169.254/latest/meta-data": ...}`
   and the scanner will request it **without any SSRF validation** —
   `validate_scan_url` only ever sees `target.base_url`.
   *Fix:* require spec paths to start with `/` in the parser, and/or always
   prefix `base_url` in `_request` (reject absolute paths outright).
2. **DNS rebinding TOCTOU (MEDIUM).** Validation resolves the hostname once;
   `httpx` resolves again at connect time. An attacker-controlled DNS server
   can return a public IP for validation and a private IP for the actual
   request. *Fix options:* resolve once and connect to the pinned IP with
   correct `Host`/SNI (complex with httpx), or document as residual risk and
   re-validate on each request (still TOCTOU but narrower), or use a
   DNS-pinning transport.
3. **Proxy env vars (MEDIUM).** `httpx.AsyncClient` defaults
   `trust_env=True`, so `HTTP_PROXY`/`HTTPS_PROXY` are honored. A proxy
   resolves DNS remotely — bypassing local IP checks entirely — and scan
   traffic may egress through an unintended proxy. *Fix:* pass
   `trust_env=False` to scanner/spec-fetch clients (or document the
   requirement).
4. **No per-request revalidation (LOW).** Only the base URL is validated;
   individual endpoint paths are trusted (compounded by weakness 1).
5. **Port/userinfo not restricted (LOW).** Any port is allowed; URL userinfo
   is not stripped (could embed credentials in logs/requests).
6. **spec_url indirect path (LOW).** `spec_url` itself is validated, but the
   fetched spec's paths feed weakness 1 downstream.

## 5. Scan execution review

- **Maximum duration:** request budget is 300/scan (`scan_max_total_requests`)
  with a 10s per-request timeout → theoretical worst case ≈ 50 minutes if
  every request times out; observed lab scans complete in ~1.5s (~200
  requests). The rate-limit check alone can consume up to 160 requests
  (8 endpoints × 20 probes).
- **Concurrency:** `create_scan` is `async def` and awaits `run_scan`; httpx
  awaits yield to the event loop, so other API requests are *mostly*
  unaffected. However sync SQLAlchemy commits inside the async handler
  briefly block the loop, and — more importantly — **there is no scan lock**:
  two `POST /api/scans` for the same target run concurrently, doubling
  request load against the target and potentially interfering with each
  other's rate-limit observations (a real 429 caused by the sibling scan
  would mask a missing-rate-limit finding → false negative).
- **Budget enforcement:** consistent — every request goes through
  `ScanContext._request`/`request`, which checks `budget_ok()`; checks share
  one `ScanContext`, so the 300 cap is global per scan. Verified in logs
  (197 and 209 requests used).
- **Timeout/restart:** per-request timeout exists, but there is **no
  whole-scan timeout**. If the backend restarts mid-scan the `Scan` row stays
  `status="running"` forever — no reaper, heartbeat, or startup recovery.
  Findings already written remain, but the scan never reaches a terminal
  state.
- **Duplicate scans:** allowed; no uniqueness constraint or in-flight guard.

## 6. Audit verification quality

Classification of the 81 PASS rows:

- **Automated-test verified (~55):** health, DB, parser, spec checks, HTTP
  checks vs lab, lab behavior, risk engine, reports, SSRF unit tests, API
  workflow (target→spec→scan→findings→reports→compare→status), CORS,
  finding statuses, dedup, comparison.
- **Live-workflow verified (~15):** health curl, target create, spec import
  (21 endpoints), two completed scans, findings payload, PDF download,
  compare endpoint, dashboard summary, lab health, vite serving.
- **Code-inspection only (~8):** no fabricated CVSS, type hints, dependency
  minimality, no auth-bypass design, Postgres portability, frontend/backend
  independence, error-handling breadth, honest-confidence design.
- **Build + inspection, render not captured (~3):** the UI/visual-direction
  row — `tsc`+`vite build` pass and pages are wired to verified API shapes,
  but no browser render/console check was programmatically confirmed
  (preview was opened for the user).

**Concern:** the UI row is the weakest PASS — a runtime error in a page
component would not be caught by `vite build`. Recommend a smoke render
test (vitest + jsdom) or a manual checklist sign-off.

## 7. Prioritized recommendations

| # | Priority | Item |
|---|---|---|
| 1 | High | Fix absolute-URL path injection: enforce leading `/` in parser and/or prefix `base_url` unconditionally in `ScanContext._request` |
| 2 | High | Add BOLA false-positive test (shared object endpoint) and consider capping confidence at `potential` unless ownership mismatch is proven |
| 3 | Medium | Set `trust_env=False` on scanner and spec-fetch HTTP clients |
| 4 | Medium | Add whole-scan timeout + startup reaper marking stale `running` scans `failed` |
| 5 | Medium | Prevent concurrent duplicate scans (per-target lock or unique in-flight constraint) |
| 6 | Medium | Add browser smoke test for frontend pages (vitest+jsdom or Playwright) |
| 7 | Low | DNS-pinning or per-request revalidation documentation for rebinding residual risk |
| 8 | Low | Strip URL userinfo; consider port allow-listing for external targets |
| 9 | Low | Build & verify backend Dockerfile when Docker is available |

## Statement of scope

This review changed **no application code**. It corrected audit/report
counts, tightened verification-method labels, and documented findings for a
future implementation phase.

## Resolution status (v0.3.0)

All Priority 1-4 items implemented; see docs/CHANGELOG.md and REQUIREMENT_AUDIT.md rows sourced 'v0.3.0'. HTTPS rebinding remains a documented PARTIAL. BOLA remains heuristic (potential-only by design).
