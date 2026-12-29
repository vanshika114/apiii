# Scanner Reference

All checks are non-destructive. Active checks honor a per-scan request budget
(default 300 total) and HTTP timeouts (default 10s). Dynamic checks require
`dynamic_testing=true` in the scan config.

## Static checks (`spec_checks.py`) — run on imported OpenAPI data

| Check ID | What it detects | Typical severity |
|---|---|---|
| `spec.auth_coverage` | No `securitySchemes` defined, or operations without auth requirements | high/medium, potential |
| `spec.bfla_surface` | Admin-looking paths without auth; privileged paths needing role verification | high/info |
| `spec.mass_assignment_surface` | Write endpoints with open/unconstrained body schemas | low, informational |
| `spec.injection_surface` | String params without `maxLength`/format constraints | info |
| `spec.unsafe_consumption` | Parameters named like `url`, `uri`, `webhook`, `callback` | low, potential |

## Active checks (`http_checks.py`)

| Check ID | What it does | Evidence required for "confirmed" |
|---|---|---|
| `http.security_headers` | GET `/`; checks `X-Content-Type-Options`, CSP/X-Frame-Options, HSTS (HTTPS only), `Server`/`X-Powered-By` disclosure | Missing/present headers observed |
| `http.https` | Flags `http://` base URLs | URL scheme |
| `http.cors` | OPTIONS preflight + simple GET with an untrusted `Origin` | ACAO reflection/wildcard (+credentials) |
| `http.undocumented_endpoints` | GETs ~10 common ops paths (`/internal`, `/metrics`, `/debug`, `/.git/HEAD`, …) at root and under discovered prefixes | HTTP 200 on undeclared path |
| `http.auth_enforcement` *(dynamic)* | Requests spec-protected endpoints **without** credentials | HTTP 200 unauthenticated |
| `http.bola` *(dynamic)* | Two configured user accounts request the same `{id}` object; requires a JSON-object response | **Always `potential`** — two 200s prove shared access, not unauthorized access |
| `http.bfla` *(dynamic)* | Non-admin account requests admin/internal paths | HTTP 200 for non-admin |
| `http.mass_assignment` *(dynamic)* | POSTs privilege fields (`is_admin`, `role`, `admin`) to write endpoints | Response echoes persisted privilege fields |
| `http.injection` *(dynamic)* | Sends quote/comment payloads to string query params | HTTP 5xx with DB/error keywords |
| `http.rate_limiting` | 20 rapid GETs per endpoint (max 8) | Absence of 429/`Retry-After` → informational/low |

## Confidence model

- **confirmed** — direct observed evidence (e.g., 200 where 401/403 expected,
  echoed privilege field, missing header).
- **potential** — strong indicator needing manual verification (e.g., two
  accounts read the same object on an endpoint without declared auth).
- **informational** — review surface, not a verified weakness.

## Deliberate limitations

- BOLA detection is heuristic and capped at `potential` confidence: it proves
  *two credentials can read the same object*, never that access was
  unauthorized. Legitimately shared objects will still produce a `potential`
  finding — review the evidence (statuses, `identical_bodies`) before triage.
- Injection checks look for error disclosure indicators only — they do not
  attempt exploitation.
- Rate-limit probing uses ≤20 requests per endpoint and stops at the first
  429; it cannot measure exact thresholds.
- Spec-declared auth may diverge from enforcement; `http.auth_enforcement`
  exists precisely to catch that drift (requires `dynamic_testing`).
- No CVSS scoring is fabricated; severity is assigned per-check with
  documented rationale in each check's remediation text.
