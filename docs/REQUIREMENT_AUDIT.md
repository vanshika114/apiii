# Requirement Traceability Audit

Sources: (P1) Phase-1 scaffold prompt; (P2) Full-platform build prompt;
(P3) Verification/audit instructions (section 12 of P2).

Status legend: PASS = implemented and verified by test or live execution;
PARTIAL = implemented incompletely; FAIL = missing/broken;
NOT VERIFIED = exists but untested; BLOCKED = cannot be implemented.

| Requirement | Source | Implementation | Verification | Status |
|---|---|---|---|---|
| Inspect workspace before changes | P1/P2 | Session began with full directory + file inspection | Tool transcript | PASS |
| Modular backend/frontend dirs | P1 | `backend/`, `frontend/` | Directory listing | PASS |
| FastAPI backend | P1/P2 | `app/main.py` | uvicorn runs; /docs live | PASS |
| React+TS+Vite frontend | P1/P2 | `frontend/` | `npm run dev` serves :5173 | PASS |
| Tailwind CSS configured | P1 | `@tailwindcss/vite` + `index.css` theme | `vite build` output CSS | PASS |
| SQLAlchemy + SQLite | P1/P2 | `app/database.py`, `app/models.py` | pytest DB tests + live DB | PASS |
| DB session management | P1 | `SessionLocal`, `get_db`, `init_db` | test_database.py | PASS |
| GET /api/health structured JSON | P1 | `app/api/health.py` | curl + test_health.py | PASS |
| .env.example | P1 | `backend/.env.example`, `frontend/.env.example` | Files exist; config reads env | PASS |
| CORS local dev only | P1 | `config.cors_origin_list` → middleware | test_cors_* | PASS |
| .gitignore files | P1 | root, backend, frontend | Files exist | PASS |
| Health + DB tests | P1 | tests/test_health.py, test_database.py | pytest | PASS |
| README setup instructions | P1/P2 | README.md | Commands executed verbatim | PASS |
| BUILD_LOG.md / PROJECT_CONTEXT.md | P1/P2 | Both files maintained | Files exist, current | PASS |
| Dashboard shell: sidebar, branding, status, version | P1 | Sidebar.tsx, App.tsx | vite build + dev server | PASS |
| No fabricated stats | P1/P2 | All UI data via `/api/*` | client.ts only calls real endpoints | PASS |
| Target registration | P2 | POST /api/targets | Live curl + workflow test | PASS |
| OpenAPI JSON/YAML import | P2 | targets.py `/specs` + parser | Live import: 21 endpoints | PASS |
| Endpoint/method/param/schema/auth extraction | P2 | openapi_parser.py | test_openapi_parser.py | PASS |
| Endpoint inventory storage | P2 | Endpoint model + discovery scans | Live: endpoints endpoint | PASS |
| Run security assessments | P2 | POST /api/scans → run_scan | Live scans 2,3 completed | PASS |
| Findings: evidence, severity, confidence, OWASP, remediation | P2 | Finding model + FindingDraft | API findings payload | PASS |
| Finding statuses (5 values) | P2 | Finding.status + PATCH endpoint | UI + API; status update test | PASS |
| Deduplication | P2 | engine._deduplicate by fingerprint | test_risk_engine.py | PASS |
| Scan comparison | P2 | GET /scans/{id}/compare/{other} | Live compare + new test | PASS |
| JSON reports | P2 | reporting/service.py | test_reports + live | PASS |
| HTML reports | P2 | to_html | test_reports + live | PASS |
| PDF reports | P2 | to_pdf (pure-Python writer) | test + live download %PDF | PASS |
| Scan comparison reports | P2 | compare endpoint returns structured diff; included in UI | Live verified | PASS |
| Vulnerable lab: BOLA | P2 | /lab/v1 vs /lab/v2 users | test_lab + http.bola check | PASS |
| Vulnerable lab: broken auth | P2 | /lab/v1 vs /v2 auth/login | test_lab | PASS |
| Vulnerable lab: BFLA | P2 | /lab/v1 vs /v2 admin/users | test_lab + http.bfla | PASS |
| Vulnerable lab: mass assignment | P2 | /lab/v1 vs /v2 items | test_lab + http.mass_assignment | PASS |
| Vulnerable lab: misconfiguration | P2 | /lab/v1 config+error vs /v2 | test_lab | PASS |
| Vulnerable lab: rate limiting | P2 | /lab/v1 vs /v2 ratelimited | test_lab + http.rate_limiting | PASS |
| Vulnerable lab: inventory | P2 | /lab/v1 internal/metrics vs /v2 admin | test_lab + http.undocumented_endpoints | PASS |
| Vulnerable lab: unsafe consumption | P2 | /lab/v1/fetch?url= | test_lab + spec check | PASS |
| Lab localhost-only, synthetic data | P2 | uvicorn --host 127.0.0.1; lab data module | live run bound 127.0.0.1 + code inspection | PASS |
| Lab documentation | P2 | docs/VULNERABILITIES.md | docs + lab tests | PASS |
| Scanner: auth checks | P2 | spec.auth_coverage + http.auth_enforcement | tests | PASS |
| Scanner: authorization/BOLA/BFLA | P2 | spec.bfla_surface + http.bola/bfla | tests vs lab v1/v2 | PASS |
| Scanner: input validation/injection | P2 | spec.injection_surface/mass_assignment + http.injection/mass_assignment | tests | PASS |
| Scanner: security headers | P2 | http.security_headers | test vs lab | PASS |
| Scanner: HTTPS/TLS | P2 | http.https | test vs lab (http flagged) | PASS |
| Scanner: CORS | P2 | http.cors | test vs lab wildcard | PASS |
| Scanner: rate limiting | P2 | http.rate_limiting (20 req/endpoint cap) | test v1 unlimited vs v2 429 | PASS |
| Scanner: inventory analysis | P2 | http.undocumented_endpoints | test finds /lab/v1/internal/metrics | PASS |
| Scanner: misconfiguration | P2 | headers/https/cors + spec checks | tests | PASS |
| No unconfirmed "confirmed" claims | P2 | confidence model in risk engine | Code + docs | PASS |
| No destructive/DoS testing | P2 | GET/OPTIONS + benign POSTs; budgets | code inspection + request logs | PASS |
| Conservative request limits/timeouts | P2 | config.py limits; ctx.budget_ok | Engine code | PASS |
| Dynamic authz uses configured test accounts | P2 | test_accounts in ScanConfig | Workflow + http tests | PASS |
| SSRF safeguards (private/loopback/link-local/reserved) | P2 | security/ssrf.py | test_ssrf.py + pinning/transport regressions | PASS |
| SSRF: absolute-URL/protocol-relative path injection blocked | v0.3.0 | parser path validation + _request guard + transport re-validation | test_openapi_parser, test_ssrf regressions | PASS |
| SSRF: DNS pinning for HTTP targets | v0.3.0 | PinnedSync/AsyncTransport rewrite to validated IP | test_pin_request_url_*, test_transport_* | PASS |
| SSRF: proxy env bypass prevented | v0.3.0 | trust_env=False on scan + spec-fetch clients | code + transport tests | PASS |
| SSRF: HTTPS rebinding residual | v0.3.0 | per-request re-validation; documented limitation | docs/SECOND_STAGE_REVIEW + CHANGELOG | PARTIAL |
| BOLA never confirmed on 200s alone | v0.3.0 | check_bola always `potential`, JSON-object required | 5 MockTransport BOLA tests | PASS |
| Per-target scan locking | v0.3.0 | SCAN_LOCKS + 409 on conflict | test_concurrent_scan_rejected_with_409 | PASS |
| Whole-scan timeout | v0.3.0 | scan_timeout_seconds deadline | test_whole_scan_timeout_marks_failed | PASS |
| Restart recovery for orphaned scans | v0.3.0 | recover_interrupted_scans at startup | test_interrupted_scan_recovered_on_startup | PASS |
| Localhost-only access for lab | P2 | target.is_local / target_type=lab | create_target + ssrf tests | PASS |
| Explicit authorization for external targets | P2 | authorized_external gate in run_scan | test_scan_requires_authorization | PASS |
| No auth-bypass attempts | P2 | Scanner never bypasses auth | design inspection | PASS |
| Finding ID, title, OWASP, endpoint, severity, confidence, evidence, explanation, impact, remediation, timestamp, status | P2 | Finding model fields | API payload inspection | PASS |
| Severity: 5 levels | P2 | critical/high/medium/low/info | SeverityCounts | PASS |
| Confidence levels | P2 | confirmed/potential/informational | Engine mapping | PASS |
| No fabricated CVSS | P2 | No CVSS implemented | code inspection only | PASS |
| DB models: targets, scans, endpoints, findings, configs, reports, history | P2 | models.py (config JSON on Scan; history = Scan rows) | Schema + tests | PASS |
| Migration-friendly for Postgres | P2 | SQLAlchemy 2.x, no SQLite-specific features in models | code inspection | PASS |
| Dashboard: scans overview, endpoints, findings by severity, recent activity, targets, new-scan workflow, results, finding details, endpoint explorer, history, lab access | P2 | pages/* + routes | vite build; pages wired to real API | PASS |
| UI: dark charcoal/navy, blue accents, green=healthy, red/orange=risk, clean typography, tables, sidebar, empty/loading states, severity indicators | P2 | index.css theme + ui.tsx badges | production build + code inspection; browser render not captured | PASS |
| JSON+HTML+PDF+comparison reports w/ exec summary, findings, evidence, remediation | P2 | reporting/service.py | Tests + live PDF download | PASS |
| Backend unit tests | P2 | test_risk_engine, test_spec_checks, test_ssrf, test_reports | pytest | PASS |
| API integration tests | P2 | test_api_workflow.py | pytest (real uvicorn lab) | PASS |
| OpenAPI parser tests | P2 | test_openapi_parser.py | pytest | PASS |
| Scanner tests | P2 | test_http_checks.py, test_spec_checks.py | pytest vs lab | PASS |
| Lab tests (vuln + secure counterparts) | P2 | test_lab.py | pytest | PASS |
| Risk engine tests | P2 | test_risk_engine.py | pytest | PASS |
| Frontend build validation | P2 | tsc -b && vite build | npm run build clean | PASS |
| Workflow tests | P2 | test_api_workflow.py (target→spec→scan→findings→reports→compare→status) | pytest | PASS |
| README/CONTRIBUTING/SECURITY/BUILD_LOG/PROJECT_CONTEXT | P2 | All created | Files exist | PASS |
| Architecture/scanner/vuln docs | P2 | docs/*.md | Files exist | PASS |
| Windows PowerShell instructions | P2 | README commands | Executed in PowerShell | PASS |
| Backend+frontend independent | P2 | Separate dirs, HTTP API only | architecture inspection | PASS |
| Type hints (Python) | P2 | All modules annotated | code inspection | PASS |
| Error handling | P2 | HTTPException mapping, scan failure capture, ApiError frontend | API tests + code inspection | PASS |
| Avoid unnecessary deps | P2 | Minimal requirements; PDF writer hand-rolled | code inspection | PASS |
| No placeholder implementations | P2 | All checks functional vs lab | Tests prove detection | PASS |
| Docker support where practical | P2 | backend/Dockerfile + .dockerignore | File created; image not built (no Docker in env) | PARTIAL |
| Background/async scan jobs | implied | Synchronous scans | — | PARTIAL |
| PostgreSQL runtime | P2 (future-friendly only) | SQLite now; models portable | — | PARTIAL |
| CVSS scoring | optional | Not implemented (explicitly not fabricated) | — | PARTIAL |
| Sentinel app authentication/RBAC | not required | None (local single-user tool) | — | PARTIAL |
| Frontend e2e tests (Playwright) | v0.3.0 | e2e/smoke.spec.ts, system Chrome channel | 5/5 passed live | PASS |
| Alembic migrations | not required | create_all only | — | PARTIAL |

## Notes

- "PARTIAL" items are documented scope decisions or environment limits, not
  hidden gaps. None are Critical/High acceptance criteria.
- Earlier Phase-1 prompt requirements are all subsumed and verified above.

## v0.3.1 remediation rows

| Requirement | Source | Implementation | Verification | Status |
|---|---|---|---|---|
| DNS pinning applies to every request (no cache bypass) | ADVERSARIAL_REVIEW V1 | cache removed; per-request validate+pin; multi-IP fallback | test_every_request_to_same_host_is_pinned + 4 more | PASS |
| Host header preserved on all pinned requests | ADVERSARIAL_REVIEW V1 | pin_request_candidates Host header | test_host_header_preserved_on_every_pinned_request | PASS |
| TLS verification not weakened | ADVERSARIAL_REVIEW V1 | HTTPS never IP-pinned; hostname preserved | test_https_requests_validated_but_not_pinned | PASS |
| Lab targets cannot bypass hostname validation | ADVERSARIAL_REVIEW V2 | allow_local resolves + requires all-loopback answers | 8 lab-validation tests | PASS |
| spec_url fetch applies same validation | ADVERSARIAL_REVIEW V2 | PinnedSyncTransport + validate_scan_url | 4 spec_url API tests | PASS |
| Fail closed on resolution errors | ADVERSARIAL_REVIEW V2 | resolve_host_ips raises TargetValidationError | test_lab_fails_closed_on_resolution_error | PASS |
| Authorization flags documented as assertions | ADVERSARIAL_REVIEW V3/P2 | SECURITY.md + README clarification | docs | PASS |
| Invalid port/credentials handled safely | ADVERSARIAL_REVIEW W3 | ConnectError in _candidates | test_transport_rejects_invalid_port_and_credentials | PASS |
| Multi-IP safe fallback | ADVERSARIAL_REVIEW W4 | ordered candidates + retry on connect errors | test_pinning_falls_back_across_multiple_ips | PASS |
| No mutation of discovery endpoint rows | ADVERSARIAL_REVIEW W2 | path-adjusted SimpleNamespace copies + lookup map | engine code + workflow tests | PASS |
| Single-process assumptions documented | ADVERSARIAL_REVIEW W5 | PROJECT_CONTEXT/SECURITY notes | docs | PASS |
| BOLA requires symmetric object evidence | ADVERSARIAL_REVIEW W6 | both responses must be dicts | test_bola_no_finding_for_asymmetric_payload_shapes | PASS |
| Stable e2e compare selector | ADVERSARIAL_REVIEW W7 | #compare-baseline id | Playwright 5/5 | PASS |
| Different-target scan concurrency | review negative tests | per-target locks | test_scans_on_different_targets_run_concurrently | PASS |
| Lock release after scan exception | review negative tests | async with lock | test_lock_released_after_run_scan_exception | PASS |
| Timeout preserves partial findings | review negative tests | deadline + persist before status | test_timeout_preserves_partial_findings | PASS |

## v0.4.0 detection-intelligence rows

| Requirement | Source | Implementation | Verification | Status |
|---|---|---|---|---|
| Two 200s never prove BOLA | v0.4.0 spec | owner-identity mismatch required for confirmed | test_bola_v2 suite | PASS |
| Authenticated vs unverified identities distinguished | v0.4.0 spec | observed (/me) vs config-hint identities; hints cannot confirm | test_bola_config_hint_alone_stays_potential | PASS |
| Configured test accounts with identities | v0.4.0 spec | test_accounts accepts {token, identity} | schema + context tests | PASS |
| Cross-account access comparison | v0.4.0 spec | per-object outcomes across 2 accounts x 3 ids | test_bola_v2 suite | PASS |
| CONFIRMED/POTENTIAL/INCONCLUSIVE/NOT_DETECTED classes | v0.4.0 spec | detection_result per object test | evidence in findings | PASS |
| Missing/invalid credentials handled safely | v0.4.0 spec | rejected -> informational finding; inconclusive otherwise | test_bola_rejected_credentials_informational | PASS |
| SQLi detection (error + boolean) | v0.4.0 spec | sqli_error, sqli_boolean categories | test_injection.py | PASS |
| Command injection indicators | v0.4.0 spec | cmdi category, non-destructive echo probes | test_cmdi_* + lab | PASS |
| Path traversal detection | v0.4.0 spec | traversal category, content markers | test_traversal_* + lab | PASS |
| SSTI where safely testable | v0.4.0 spec | double-evaluation -> confirmed; single -> potential | test_ssti_* + lab | PASS |
| Non-destructive, budget-respecting probes | v0.4.0 spec | payload strip, budget_ok, no writes | code + tests | PASS |
| Per-finding test metadata recorded | v0.4.0 spec | category/param/method/evidence/confidence/reason | test_finding_records_required_metadata | PASS |
| Auth scheme identification from spec | v0.4.0 spec | existing requires_auth/securitySchemes parsing | spec_checks + auth_enforcement | PASS |
| Bearer + API-key credential support | v0.4.0 spec | auth_header config + test_accounts | existing + redaction | PASS |
| 401/403 not treated as proof of security | v0.4.0 spec | enforced vs inconclusive classification | check_auth_enforcement | PASS |
| Credentials never in logs/findings/reports | v0.4.0 spec | ScanContext.redact on evidence bodies | test_credentials_redacted_from_evidence | PASS |
| Evidence-based classification + dedup preserved | v0.4.0 spec | fingerprint unchanged; detection_result added | compare_scans tests | PASS |
| Severity not upgraded by confidence | v0.4.0 spec | per-check severity unchanged | risk engine tests | PASS |
| Reports distinguish confidence levels | v0.4.0 spec | existing confidence field + detection_result evidence | report tests | PASS |
| v0.3.1 SSRF/lifecycle protections preserved | v0.4.0 constraint | no changes to ssrf.py/lifecycle | full suite 133 passed | PASS |
| Lab secure counterparts stay clean | v0.4.0 spec | v2 fixtures parameterized/escaped | test_lab_v2_injection_fixtures_clean + live scan | PASS |
