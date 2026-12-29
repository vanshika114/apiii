# Adversarial Review — API Sentinel v0.3.0

Date: 2026-12-29 · Scope: verification-only review of actual code; no
application code was modified during this review. All findings were
confirmed by reading source and, where noted, by live execution.

Test baseline at review time: **81 backend pytest passed, 4 vitest passed,
5 Playwright e2e passed, production build clean.**

---

## Findings ranked by severity

### V1 — HIGH (confirmed vulnerability): DNS pinning is defeated by the host cache

**File:** `backend/app/security/ssrf.py`, `_PinnedTransportBase._prepare`
(lines 172–202)

**What happens:** `_prepare` caches validated hosts in
`self._validated_hosts` keyed by `scheme://host:port` and returns early for
cached hosts — **before** applying `pin_request_url`. Only the *first*
request to each host is rewritten to the validated IP. Every subsequent
request to the same host goes out with the original hostname, so httpx
re-resolves DNS at connect time — the exact DNS-rebinding TOCTOU window the
pinning was added to close.

**Reproduction (executed):**

```python
transport = PinnedAsyncTransport(allow_local=False, inner=httpx.MockTransport(handler))
# resolve_host_ips monkeypatched -> 93.184.216.34
await client.get("http://example.com/a")   # -> http://93.184.216.34/a  (pinned)
await client.get("http://example.com/b")   # -> http://example.com/b    (UNPINNED)
await client.get("http://other.com/c")     # -> http://93.184.216.34/c  (pinned)
```

Observed output confirms request 2 was **not** pinned.

**Impact:** For any external HTTP target, requests 2..N of a scan are
vulnerable to DNS rebinding: a malicious/compromised target DNS server can
return a public IP for the first request and a private/link-local IP
subsequently, causing the scanner to probe internal infrastructure from the
scanner host. The v0.3.0 changelog claim "removes the DNS-rebinding TOCTOU
window for HTTP targets" is therefore **not accurate** — it holds only for
the first request per host.

**Recommended fix:** Cache the *pinning result*, not just validation —
e.g. store `host -> (pinned_netloc, host_header)` and rewrite every request,
or simply re-run `pin_request_url` per request (resolution cost is one
`getaddrinfo` per request; acceptable within the 300-request budget). Add a
regression test asserting the *second* request to a host is also pinned.

---

### V2 — MEDIUM (confirmed weakness): `target_type="lab"` bypasses DNS/IP validation for hostnames

**Files:** `backend/app/security/ssrf.py` `validate_scan_url` (lines
116–118), `backend/app/api/targets.py` `create_target` (line 36),
`import_spec` (lines 131–142)

**What happens:** `create_target` accepts `target_type="lab"` for **any**
`base_url` and sets `is_local=True` — self-asserted via an unauthenticated
API. For `allow_local=True`, `validate_scan_url` returns early for any
non-IP-literal hostname **without resolving it**. IP literals are still
range-checked (only loopback exempted), but hostnames are not — an
inconsistency.

**Reproduction (executed):**

```python
validate_scan_url("http://intranet.corp/admin", allow_local=True)      # -> allowed
validate_scan_url("http://metadata.google.internal/", allow_local=True) # -> allowed
validate_scan_url("http://nas.local/", allow_local=True)                # -> allowed
validate_scan_url("http://192.168.1.5/", allow_local=True)              # -> BLOCKED
```

A hostname that resolves to `169.254.169.254` or `192.168.x.x` passes
validation for lab targets. The same bypass applies to `spec_url` fetches:
`PinnedSyncTransport(allow_local=True)` inherits the early return, so a lab
target can make the server fetch `http://<internal-hostname>/…` (response
must parse as OpenAPI, limiting exfiltration, but the request itself hits
internal infrastructure).

**Impact:** Any API caller can create a "lab" target pointing at internal
hostnames and scan them (or fetch specs from them) with **no**
`authorized_external` flag and no IP checks. Combined with V3 this is the
practical SSRF exposure of the tool.

**Recommended fix:** For `allow_local`, still resolve hostnames and permit
only loopback + RFC1918 (operator LAN) ranges — block link-local,
metadata (`169.254.0.0/16`), multicast, reserved. Better: restrict lab
`base_url` to loopback literals at target creation, since the bundled lab
always binds `127.0.0.1`.

---

### V3 — MEDIUM (design limitation, confirmed by code): authorization model is honor-system

**Files:** `backend/app/api/scans.py` `create_scan`, `backend/app/api/targets.py`
`create_target`, `backend/app/scanner/engine.py` `run_scan` (lines 130–135)

`authorized_external=true` and `target_type="lab"` are self-asserted fields
in unauthenticated API requests. There is no authentication on the Sentinel
API itself, so the "explicit authorization" gate and the lab exemption are
procedural guardrails, not security boundaries. The SSRF transport protects
against *spec-driven/accidental* escapes (crafted paths, redirects,
proxies), **not** against a caller who simply declares a target lab-type or
checks the authorization box.

This is acceptable for a local single-user tool **if documented as such** —
`SECURITY.md` should state explicitly that the API must not be exposed
beyond localhost without adding authentication. Currently it implies the
gate is enforceable.

**Recommended fix:** Documentation change (SECURITY.md/README) + optional
`SENTINEL_API_TOKEN` env var for non-local deployments.

---

### W1 — LOW (potential weakness): HTTPS targets have no rebinding protection

**File:** `ssrf.py` `_prepare` (lines 187–199)

HTTPS requests are validated once per host (then cached) but never pinned —
httpx re-resolves DNS at connect. Documented in the module docstring and
CHANGELOG, but the cache makes it slightly worse: after the first request,
even re-validation is skipped. Residual risk is real for HTTPS external
targets. **Fix options:** document more prominently; or implement
`httpx` transport-level connection pinning with SNI preservation (complex).

### W2 — LOW (potential weakness): assessment scan mutates discovery endpoint rows

**File:** `backend/app/scanner/engine.py` lines 148–152

`run_scan` prepends `spec_base` to `ep.path` on ORM `Endpoint` objects that
belong to the *discovery* scan, and the later `session.commit()` persists
the mutation. It is idempotent (`startswith` guard) but is a hidden
write-side-effect on shared inventory data; a future change to the prefix
logic could double-prefix or corrupt the endpoint explorer. **Fix:** copy
paths into a local structure for the scan instead of mutating ORM rows.

### W3 — LOW (robustness): uncaught `ValueError` paths

- `ssrf.py` `_prepare` line 179: `parsed.port` can raise `ValueError` for
  out-of-range ports → propagates as non-httpx exception → 500 on spec
  fetch, check failure on scan.
- `engine.py` line 162: `del max_requests` is dead code (cosmetic).

### W4 — LOW (availability): pinning uses only `ips[0]`

`pin_request_url` rewrites to the first resolved IP. If that IP is
unreachable but another validated answer works, the scan fails spuriously.
**Fix:** fall back across validated IPs on connect failure, or document.

### W5 — LOW (design limitation): in-memory locks and recovery assume single process

- `SCAN_LOCKS` (engine.py line 53) is per-process; multi-worker uvicorn
  deployments would not serialize scans. Acceptable for the documented
  single-process model — state it in PROJECT_CONTEXT.
- `recover_interrupted_scans` marks **all** pending/running scans failed at
  startup. Correct single-process; would kill valid scans if two app
  instances shared one DB. Same documentation caveat.

### W6 — INFO: BOLA evidence asymmetry

`check_bola` requires only *one* of the two responses to be a JSON dict
(`any(isinstance(p, dict) ...)`). If account A gets an object and account B
gets a differently-shaped JSON payload, it still flags. Confidence stays
`potential`, so impact is limited to triage noise. **Fix (optional):**
require both responses to be dicts, or record per-account payload shapes in
evidence.

### W7 — INFO: Playwright compare test is DOM-order dependent

`e2e/smoke.spec.ts` uses `page.locator("select").first()` for the compare
baseline. This is currently correct (compare card precedes the findings
card in `ScanDetail.tsx`) but brittle — a future UI reorder silently breaks
it or, worse, selects the severity filter (the `#`-prefix option check
would then fail the test, so it fails loudly — acceptable). Assertions
verify counts are *visible* but not their *values*; consider asserting
`comparison.new_findings.length >= 0` semantics via API cross-check.

---

## Verified-correct behaviors (evidence, not assumption)

- **Host header preservation under pinning:** verified end-to-end against a
  real local HTTP server — explicit `Host: example.com:8080` reached the
  origin correctly (`httpcore` honors the header). Vhost-compatible pinning
  works.
- **Absolute-URL path injection:** parser rejects `http://…`, `//…`, and
  bare hosts; `ScanContext._request` rejects non-`/` paths before any
  request; transport re-validates per host. Regression tests exist.
- **Redirects:** `follow_redirects=False` on scan client, spec-fetch client;
  no redirect destination is ever followed.
- **IPv4/IPv6 edge cases:** IPv4-mapped IPv6, NAT64, 6to4 blocked;
  decimal/hex/octal IP spellings fail closed on this platform.
- **Scan lock:** `locked()` check → sync DB writes → `async with lock` has
  no intervening `await`, so the check-then-acquire is atomic on the event
  loop. Lock releases on exception (context manager). 409 verified by test.
- **Timeout:** `asyncio.wait_for` cancels the in-flight check coroutine
  (cancellation propagates into httpx), partial findings are persisted,
  status `failed` with accurate error. Verified by test.
- **Restart recovery:** orphaned pending/running scans → `failed` with
  "interrupted by application restart"; verified by test. No race within a
  single process (recovery runs in lifespan before serving).
- **BOLA:** always `potential`, requires JSON-object response,
  `identical_bodies` recorded but does not upgrade confidence. Live scan:
  `/lab/v1/users/{user_id}` → `potential`; `/lab/v2` produced no BOLA
  finding (403 mix). MockTransport tests cover denied/non-JSON/shared cases.
- **Spec-fetch transport:** `PinnedSyncTransport` + `trust_env=False` +
  `follow_redirects=False` used for `spec_url` fetches.

## Missing negative tests (recommended additions)

1. Second request to the same host must also be pinned (would have caught V1).
2. `spec_url` fetch rejecting a hostname resolving to a private/link-local
   IP for external targets.
3. Lab-target `spec_url`/scan hostname bypass (V2) — currently untested.
4. Scans on **different** targets running concurrently (lock is per-target).
5. Lock release after `run_scan` raises unexpectedly.
6. Timeout preserving *partial* findings (current test only covers the
   zero-finding case).
7. HTTPS transport path (validation + no pinning) — currently untested.
8. BOLA with >2 accounts and asymmetric response shapes (W6).

## Distinction summary

- **Confirmed vulnerabilities:** V1 (pinning cache), V2 (lab hostname bypass).
- **Potential weaknesses:** W1–W4, W6.
- **Design limitations:** V3 (honor-system authz), W5 (single-process),
  synchronous scans, BOLA heuristic confidence, no app-level authn.

## Statement of scope

No application code was modified during this review. V1 and V2 are
confirmed by executed reproduction; fixes are recommended but **not yet
implemented** — awaiting approval.

## Remediation status (v0.3.1)

- **V1 � FIXED.** Host cache removed; every request validated and pinned;
  multi-IP fallback added. Regression tests prove requests 1..N stay pinned.
- **V2 � FIXED.** Lab targets resolve hostnames and require all-loopback
  answers; spec_url fetches share the same validation.
- **V3 � DOCUMENTED.** SECURITY.md/README state flags are assertions, not
  authorization; localhost-only deployment recommended.
- **W1** � unchanged (documented HTTPS limitation).
- **W2 � FIXED** (no ORM mutation). **W3 � FIXED.** **W4 � FIXED** (fallback).
- **W5** � documented single-process assumption. **W6 � FIXED.** **W7 � FIXED.**
- All 8 missing negative tests added (23 new backend tests total).
