# Security Policy

## Scope

API Sentinel is a defensive security tool. It scans APIs **only** with
explicit authorization. This policy covers both the application's own
security posture and the rules the scanner itself obeys.

## Scanner safety rules (enforced in code)

1. **Authorization gate** — scanning an external (non-local) target requires
   `authorized_external=true` in the scan config. Local targets are limited to
   the bundled lab or operator-designated `target_type="lab"` entries.
2. **SSRF protection** — `app/security/ssrf.py` resolves target hosts and
   refuses private, loopback, link-local, multicast, reserved, and unspecified
   addresses for external targets. Localhost is permitted only for lab/local
   targets. Spec imports via `spec_url` go through the same validation.
3. **Non-destructive checks** — the scanner issues only GET/OPTIONS and a
   small number of benign POST probes with synthetic payloads. It never
   performs denial-of-service testing, credential brute-forcing, destructive
   writes, or authentication bypass attempts.
4. **Conservative limits** — per-scan request budget (default 300), per-check
   endpoint caps, and HTTP timeouts (default 10s) configured in
   `app/config.py`.
5. **Dynamic testing is opt-in** — authenticated BOLA/BFLA/mass-assignment
   probes run only when `dynamic_testing=true` **and** test account tokens are
   supplied in the scan config. No default credentials exist.
6. **Honest findings** — checks distinguish `confirmed`, `potential`, and
   `informational` results. A finding is only "confirmed" when the observed
   response is direct evidence (e.g., HTTP 200 where 401/403 was expected).

## The vulnerable lab

`app/lab/` contains **intentionally vulnerable** endpoints. It binds to
localhost by default, uses synthetic data only, and must never be deployed or
exposed publicly. Do not reuse lab patterns (plaintext passwords, missing
checks) in production code.

## Reporting vulnerabilities in API Sentinel itself

Please do not open public issues for security vulnerabilities. Report them
privately to the maintainers via the repository's security contact channel.
Include reproduction steps, affected version, and potential impact.

## Secrets

Never commit `.env` files, tokens, or credentials. `.env.example` documents
required variables; real values stay local.

## v0.3.1 authorization model clarification

- `authorized_external=true` in a scan config is a **caller assertion**, not
  identity verification. It records intent; it does not prove permission.
- `target_type="lab"` is **not** an authentication mechanism. It only relaxes
  destination validation to loopback addresses � it does not grant access to
  anything else, and it must not be used to point at systems you do not own.
- The Sentinel API itself has **no authentication**. Do not expose it beyond
  localhost or a trusted network without adding application-level auth.
- Recommended operating mode: backend + lab + frontend on localhost only.
