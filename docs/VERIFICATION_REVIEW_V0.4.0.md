# v0.4.0 Independent Verification-Only Review

Scope: uncommitted Phase-1 detection changes (BOLA rewrite, `injection_checks.py`,
redaction, lab fixtures, tests, docs). Verification-only — no code was modified.
Method: code inspection + throwaway MockTransport probes + live API queries
against the running v0.4.0 backend/lab. All reproductions below were executed.

## 1. Executive summary

The v0.4.0 detection upgrades are real and mostly well-evidenced: BOLA now
resolves caller identity and records per-object outcomes; injection is
categorized with baseline differentials; SSTI confirmation genuinely requires
double evaluation; live scan evidence quality is good. However, the review
confirmed **two ways `confirmed` can be reached on weak evidence** (BOLA
third-party owner, BOLA identifier-format mismatch) and **three injection
false-positive paths** plus **credential exposure via `scan.config`** that the
redaction work does not cover. Verdict: **PASS WITH CONDITIONS**.

## 2. Verified implementation claims

- Identity probing covers `/me`, `/auth/me`, `/users/me`, `/whoami`,
  `/account`, `/user/me` + prefix variants — `http_checks.py:306-317`.
- Only `username`/`email` count as identity; bare ids rejected — `:348-357`.
- Config hints (`observed=False`) cannot produce `confirmed` — `:492-503`
  requires `observed_mismatch`.
- Same-identity credentials → `inconclusive`; all-401/403 → `not_detected`;
  mixed statuses → `not_detected`; non-JSON → `inconclusive` — `:472-481,504-539`.
- Per-account records (`distinct_owners`) → `not_detected` — `:484,504-510`.
- Rejected credentials → single informational finding — `:598-618`.
- SSTI `confirmed` requires BOTH `{{7*7}}`→49 and `{{7*'7'}}`→7777777 —
  `injection_checks.py:206-224`.
- Payload-echo stripping prevents marker reflection FPs — `:96-101`.
- Live scan 19: BOLA `confirmed` on `/lab/v1/users/{user_id}` with correct
  mismatch evidence (`owner=alice`, `caller=bob`, source `/lab/v1/me`);
  SSTI `confirmed` on `/lab/v1/render`; 0 confirmed findings on `/lab/v2`.
- Evidence records `detection_result`, `confidence_reason`, per-object
  `object_tests` — verified in live API response.

## 3. Confirmed security defects

### D1 — HIGH: BOLA `confirmed` fires for objects owned by a third party

`http_checks.py:492-523`. A mismatch is recorded whenever an object's owner
identifier differs from a caller's observed identity — **without checking
that the owner is one of the other configured accounts**. A legitimately
shared resource (owner `"shared-team"`, `"system"`, an unrelated user)
produces `confirmed` for both callers.

Reproduction (executed): `/me` → alice/bob; `/items/1` →
`{"id":1,"owner":"shared-team","doc":"public-spec"}` for both tokens.
Actual: `confidence=confirmed`, `detection_result=confirmed`.
Expected: `potential` — shared/third-party ownership is not proof of
unauthorized access. Stronger rule: `confirmed` only when owner equals a
*different* account's observed identity.

### D2 — MEDIUM: identifier-format mismatch produces `confirmed`

`http_checks.py:350,363-371,493-503`. Caller identity is `username`/`email`;
object owner may be a numeric `user_id`/`owner_id`. `{"user_id":2}` vs
identity `"bob"` mismatches even when user_id 2 **is** bob — the
`owner not in str(fields)` guard only helps when `/me` happens to return the
matching field. Executed reproduction: `/me`→`{"username":"bob"}`,
object→`{"id":1,"user_id":2}` → `confirmed`. Type/format-incompatible
comparisons should cap at `potential`.

### D3 — MEDIUM: `cmdi` false positive on generic "not found" errors

`injection_checks.py:34,180-182`. `_CMD_ERROR` includes bare `not found`
(case-insensitive) with no status restriction. Any API answering metachar
payloads with 404 `{"detail":"Not Found"}` or "user not found" yields a
`cmdi` potential. Executed reproduction confirmed the finding.

### D4 — MEDIUM: `traversal` marker matches the requested path itself

`injection_checks.py:35,196`. `_TRAVERSAL_MARKERS` includes `/etc/passwd` —
the literal target path. An API that echoes a normalized/rejected path
(`{"error":"invalid path: /etc/passwd is not allowed"}`) triggers `traversal`
without disclosing file content. Executed reproduction confirmed.
Content markers (`root:x:`, `daemon:x:`, `[boot loader]`) should be required;
the path string alone is not evidence.

### D5 — MEDIUM: `sqli_boolean` fires on unrelated result-count changes

`injection_checks.py:155-164`. `t_size != f_size` compares two *different
literal strings*; a safe substring-search API legitimately returns different
counts for `'1'='1` vs `'1'='2`. Executed reproduction confirmed a
`potential` finding on a parameterized-safe mock. Only `potential`, but
noisy; should require the difference to correlate with SQL semantics
(e.g., contradiction → empty/smaller, tautology → superset of baseline).

### D6 — MEDIUM: credentials exposed via `GET /api/scans/{id}` config

`engine.py:124` + `scans.py:86` persist `scan.config` verbatim;
`ScanOut.config` returns it. Verified live: `GET /api/scans/19` returns
`test_accounts` tokens in plaintext. `ScanContext.redact()` only covers
evidence bodies — the "credentials never exposed" claim does not extend to
the scans API or exported scan configs. Pre-existing design, but v0.4.0's
redaction work does not address it and docs could be read as covering it.

## 4. Potential false positives / negatives (theoretical, not reproduced)

- **FN**: `_probe` (`injection_checks.py:104-106`) interpolates values without
  URL-encoding; `%`-containing payloads may be double-encoded server-side,
  weakening the encoded-traversal variant. Payloads containing `&`/`=` would
  corrupt the query structure (none currently do).
- **FN**: identity probing costs up to ~60 requests/scan (15 paths × 4
  accounts); tight request budgets degrade BOLA to inconclusive silently.
- **FN**: `check_auth_enforcement` probes all protected endpoints with GET —
  POST-only endpoints return 405 → no finding (pre-existing).
- **FP (low)**: `/me` returning only `username` while objects key owners by
  `email` (or vice versa) → format mismatch → see D2.
- **Spoofing**: `/me` is target-controlled; a malicious/buggy identity
  endpoint can manufacture `confirmed`. Documented in SCANNERS.md — accepted
  residual, but worth restating: `confirmed` BOLA is "strong evidence",
  not proof.

## 5. Missing adversarial test cases

- BOLA: third-party/shared owner (D1), numeric-owner vs username-identity
  (D2), `/me` returning attacker-chosen identity (spoofed identity),
  `/me` returning only email while objects use username, owner field absent
  in one payload only.
- Injection: "Not Found"/404 JSON on metachar payloads (D3), path-echo
  without content (D4), literal-substring boolean divergence (D5),
  URL-encoded payload echo variants, payload containing `&`/`=`.
- Redaction: token inside `scan.config` API response (D6), URL-encoded or
  JSON-escaped token forms in evidence bodies.
- Auth: POST-only protected endpoint, 3xx-to-login behavior.

## 6. Documentation accuracy

- `docs/SCANNERS.md` BOLA table says confirmed = "owner-identity mismatch"
  — accurate but omits the third-party-owner caveat (D1) and
  format-mismatch caveat (D2); mildly overstated.
- `docs/V0.4.0_CHANGELOG.md` / `BUILD_LOG.md` claim credential redaction —
  true for evidence bodies only; `scan.config` still returns tokens (D6).
- "0 confirmed findings on /lab/v2" — verified true (live scan 19: 7 v2
  findings, all potential/informational).
- Injection category claims match implementation; SSTI double-evaluation
  claim verified.
- `test_timeout_preserves_partial_findings` timeout bump (0.3→1.0s) is
  documented and semantics-preserving — acceptable, noted as flake fix.

## 7. Findings by severity

| ID | Severity | Summary |
|---|---|---|
| D1 | High | BOLA `confirmed` on third-party/shared owner |
| D2 | Medium | BOLA `confirmed` on identifier-format mismatch |
| D3 | Medium | cmdi FP on generic "not found" responses |
| D4 | Medium | traversal FP on path-echo without content |
| D5 | Medium | sqli_boolean FP on literal-string divergence |
| D6 | Medium | tokens exposed via scan config API |
| — | Low | identity-probe budget cost; unencoded probe values; POST auth-enforcement gap; doc overstatements |

## 8. File/line references

- `backend/app/scanner/checks/http_checks.py:350` (identity fields),
  `:363-371` (`_owner_identity`), `:483-537` (outcome logic),
  `:492-503` (mismatch → confirmed), `:504-510` (distinct_owners).
- `backend/app/scanner/checks/injection_checks.py:34` (`_CMD_ERROR`),
  `:35` (`_TRAVERSAL_MARKERS`), `:104-106` (`_probe`), `:155-164`
  (sqli_boolean), `:176-182` (cmdi), `:195-198` (traversal).
- `backend/app/scanner/context.py:65-74` (`redact` scope).
- `backend/app/scanner/engine.py:124`, `backend/app/api/scans.py:86` +
  `ScanOut.config` (token persistence/return).

## 9. Reproduction steps

All reproductions executed during this review via MockTransport handlers
(throwaway scripts, since removed) and live API queries:

- D1: `/me`→alice/bob, `/items/1`→`{"owner":"shared-team"}` both tokens →
  `confirmed` (expected `potential`).
- D2: `/me`→`{"username":"bob"}`, object→`{"user_id":2}` → `confirmed`.
- D3: metachar param → 404 `{"detail":"Not Found"}` → `cmdi` potential.
- D4: `..` param → 400 `{"error":"invalid path: /etc/passwd …"}` →
  `traversal` potential.
- D5: safe search, `'1'='1`→2 rows, `'1'='2`→0 rows → `sqli_boolean`
  potential.
- D6: `GET /api/scans/19` → `config.test_accounts` contains plaintext tokens.

## 10. Final assessment

**PASS WITH CONDITIONS.** Core architecture, evidence recording, SSTI
confirmation, and lab differentiation are sound and verified live. Before
calling v0.4.0 detection "reliable", remediate D1–D2 (BOLA confirmed
criteria) and D3–D5 (injection marker specificity), and decide whether D6
requires config redaction or an explicit documented exception. All fixes are
localized; no architectural rework needed.

## Remediation status (v0.4.0 security remediation phase)

All six defects fixed at root cause; regression + adversarial tests added.

| ID | Status | Fix | Regression tests |
|---|---|---|---|
| D1 | FIXED | `confirmed` now requires the object owner to match another configured account's observed identity (`owner_account` attribution); third-party owners -> `potential` | test_bola_third_party_owner_never_confirmed |
| D2 | FIXED | normalized `_identity_values` sets (all /me fields) compared per account; incompatible formats -> `potential` | test_bola_numeric_owner_vs_username_identity_not_confirmed, test_bola_confirmed_when_owner_is_other_account_by_email, test_bola_confirmed_requires_owner_side_observed |
| D3 | FIXED | `_CMD_ERROR` restricted to shell-specific patterns (`sh: N`, `command not found`, `/bin/(ba)?sh`, `bash:`); bare "not found"/"syntax error" removed | test_cmdi_generic_not_found_is_not_evidence, test_cmdi_shell_error_still_detected |
| D4 | FIXED | `/etc/passwd` removed from markers; only file-content signatures (`root:x:`, `daemon:x:`, `[boot loader]`, `[fonts]`, `bin/bash`) qualify | test_traversal_echoed_path_without_content_not_flagged, test_traversal_real_content_still_detected |
| D5 | FIXED | boolean SQLi now requires 4-probe pattern: AND/OR tautologies equal & >0, AND/OR contradictions ==0 | test_sqli_boolean_safe_literal_divergence_not_flagged, test_sqli_boolean_true_vulnerable_pattern_detected |
| D6 | FIXED | `redact_scan_config` masks tokens/auth_token in `ScanOut` serializer and report payloads; stored config untouched for scan runtime | test_scan_config_never_exposes_tokens, test_scan_report_never_exposes_tokens |

Verification: backend 146 passed (+12), vitest 4, build clean, Playwright 5/5.
Live scan 26: BOLA confirmed on /lab/v1 (owner attributed to user_a), SSTI
confirmed, cmdi/traversal/sqli_error potential, 0 confirmed on /lab/v2,
config tokens masked in API responses.

## Follow-up remediation (credential-reflection residuals)

- URL-encoded credential forms: `ScanContext.redact` now also strips
  `quote()`/`quote_plus()` variants of configured secrets (exact-match only).
- Header evidence: `check_security_headers` redacts all stored header values
  (`observed`, `headers`) via `ctx.redact`.
- Regression tests: URL-encoded redaction + header-reflection redaction.
- Backend suite: 148 passed. Live scan 30: detections intact, no leaks.
