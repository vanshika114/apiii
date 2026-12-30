# Scanner Reference

All checks are non-destructive. Active checks honor a per-scan request budget
(default 300 total), per-request timeouts, and a whole-scan wall-clock budget.
Dynamic checks require `dynamic_testing=true` in the scan config.

## Static checks (`spec_checks.py`) â€” run on imported OpenAPI data

| Check ID | What it detects | Typical severity |
|---|---|---|
| `spec.auth_coverage` | No `securitySchemes` defined, or operations without auth requirements | high/medium, potential |
| `spec.bfla_surface` | Admin-looking paths without auth; privileged paths needing role verification | high/info |
| `spec.mass_assignment_surface` | Write endpoints with open/unconstrained body schemas | low, informational |
| `spec.injection_surface` | String params without `maxLength`/format constraints | info |
| `spec.unsafe_consumption` | Parameters named like `url`, `uri`, `webhook`, `callback` | low, potential |

## Active checks (`http_checks.py`, `injection_checks.py`)

| Check ID | What it does | Evidence required for "confirmed" |
|---|---|---|
| `http.security_headers` | GET `/`; checks `X-Content-Type-Options`, CSP/X-Frame-Options, HSTS (HTTPS only), `Server`/`X-Powered-By` disclosure | Missing/present headers observed |
| `http.https` | Flags `http://` base URLs | URL scheme |
| `http.cors` | OPTIONS preflight + simple GET with an untrusted `Origin` | ACAO reflection/wildcard (+credentials) |
| `http.undocumented_endpoints` | GETs ~10 common ops paths (`/internal`, `/metrics`, `/debug`, `/.git/HEAD`, â€¦) at root and under discovered prefixes | HTTP 200 on undeclared path |
| `http.auth_enforcement` *(dynamic)* | Requests spec-protected endpoints **without** credentials | HTTP 200 unauthenticated |
| `http.bola` *(dynamic)* | Two configured user accounts request the same `{id}` object; caller identities resolved via `/me`-style endpoints or `identity` hints | **Owner-identity mismatch with an observed identity** â€” see below |
| `http.bfla` *(dynamic)* | Non-admin account requests admin/internal paths | HTTP 200 for non-admin |
| `http.mass_assignment` *(dynamic)* | POSTs privilege fields (`is_admin`, `role`, `admin`) to write endpoints | Response echoes persisted privilege fields |
| `http.injection` *(dynamic)* | Categorized differential probes on string query params | See injection categories below |
| `http.rate_limiting` | 20 rapid GETs per endpoint (max 8) | Absence of 429/`Retry-After` â†’ informational/low |

## BOLA verification (v0.4.0)

`http.bola` no longer treats "two HTTP 200s" as meaningful by itself. For each
object-bearing GET endpoint it:

1. Resolves caller identities best-effort via common self endpoints
   (`/me`, `/auth/me`, `/users/me`, `/whoami`, `/account`, `/user/me`, plus
   API-prefix variants such as `/lab/v1/me`). Only `username`/`email` count â€”
   bare numeric ids are ambiguous across tenants.
2. Accepts caller-supplied `identity` hints via
   `test_accounts: {"user_a": {"token": "â€¦", "identity": "alice"}}` â€” always
   recorded as *unverified*.
3. Compares each object's owner identifier (`username`, `email`, `owner`,
   `owner_id`, `user_id`, `account_id`) against caller identities.

Per-object outcomes recorded in `evidence.object_tests[]`:

| `detection_result` | Meaning |
|---|---|
| `confirmed` | Object owner is **another configured account's observed identity** â€” third-party/unattributed owners stay `potential` |
| `potential` | Both accounts read the object but ownership could not be established (shared resources, same-principal tokens, hint-only identity) |
| `inconclusive` | Probes failed, non-JSON bodies, or both credentials resolve to the same identity |
| `not_detected` | Authorization behaved correctly (403/404 mix, all denied, or per-account records) |

CONFIRMED requires observed-identity mismatch â€” never two 200s alone, and
never caller-supplied hints. If every identity probe is rejected (401/403),
an informational finding reports the credential problem instead of silent
inconclusive coverage.

## Injection categories (`injection_checks.py`)

Each probe compares a **baseline** response (benign value) against crafted
payloads. Payloads are non-destructive; the payload string itself is stripped
from responses before marker checks so parameter-echoing APIs do not produce
false positives.

| Category | Technique | Confidence |
|---|---|---|
| `sqli_error` | Quote/comment payloads â†’ HTTP 5xx + DB/error keywords | potential |
| `sqli_boolean` | 4-probe differential: AND/OR tautologies equal & >0, contradictions ==0 | potential |
| `cmdi` | Shell metacharacters â†’ reflected marker or shell error keywords | potential |
| `traversal` | `../` and encoded variants â†’ file-content markers (`root:x:`, `/etc/passwd`â€¦) | potential |
| `ssti` | `{{7*7}}`â†’`49` **and** `{{7*'7'}}`â†’`7777777` both evaluated | **confirmed** only on double evaluation; single â†’ potential |

Every injection finding records `test_category`, `param`, `param_location`,
`test_method`, `payload_class`, baseline/probe statuses,
`detection_result`, and `confidence_reason`.

## Authentication-aware testing

- Spec `securitySchemes`/`requires_auth` drive `http.auth_enforcement`;
  bearer tokens and custom-header API keys are supported via
  `auth_token`/`auth_header` and per-account `test_accounts`.
- 401/403 on unauthenticated probes = enforced (no finding); other statuses
  are inconclusive and produce no finding â€” never a silent pass.
- `ScanContext.redact()` strips all configured tokens/API keys (literal + URL-encoded forms)\n  from evidence bodies and stored header values before persistence; `redact_scan_config()` masks the same values in
  `ScanOut` API responses and exported reports (stored config is untouched
  so scanning still works).

## Confidence model

- **confirmed** â€” direct observed evidence (e.g., 200 where auth was
  declared, echoed privilege field, SSTI double-evaluation, BOLA
  owner-identity mismatch).
- **potential** â€” strong indicator needing manual verification.
- **informational** â€” review surface, not a verified weakness
  (e.g., inconclusive dynamic tests, rejected credentials).

Detection outcomes (`confirmed`/`potential`/`inconclusive`/`not_detected`)
are recorded per-test in `evidence.detection_result`; finding `confidence`
remains the triage signal. Severity is never upgraded because confidence is
high â€” each check assigns severity with documented rationale.

## Deliberate limitations

- BOLA identity resolution depends on the target exposing a self endpoint;
  without one, results stay `potential`. Identity hints are caller-supplied
  and unverified â€” they can never produce `confirmed`.
- "Confirmed" BOLA still relies on the target's own identity claims; a
  malicious or buggy `/me` could mislead it. Treat confirmed findings as
  strong evidence requiring analyst review, not proof beyond doubt.
- Injection coverage is limited to the five categories above on string
  query parameters of GET endpoints; body/path/header injection, NoSQL,
  XXE, and deserialization are not tested.
- Rate-limit probing uses â‰¤20 requests per endpoint and stops at the first
  429; it cannot measure exact thresholds.
- Spec-declared auth may diverge from enforcement; `http.auth_enforcement`
  exists precisely to catch that drift (requires `dynamic_testing`).
- No CVSS scoring is fabricated; severity is assigned per-check with
  documented rationale in each check's remediation text.
