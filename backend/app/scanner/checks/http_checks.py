"""Active HTTP checks — conservative, non-destructive probing.

Every check respects the scan-wide request budget in ``ScanContext`` and
never performs destructive actions, credential brute-forcing, or
 denial-of-service style testing.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlparse

from app.models import Endpoint
from app.risk.engine import OWASP, FindingDraft
from app.scanner.context import ScanContext, auth_headers

_SECURITY_HEADERS = {
    "x-content-type-options": "X-Content-Type-Options",
    "content-security-policy": "Content-Security-Policy",
    "x-frame-options": "X-Frame-Options",
}

_DISCOVERY_PATHS = [
    "internal", "internal/metrics", "metrics", "debug", "actuator",
    "server-status", "api/internal", ".git/HEAD", "openapi.json", "swagger.json",
]

_RATE_LIMIT_PROBE_COUNT = 20
_MAX_ENDPOINTS_PER_CHECK = 8


def _fill_path(path: str, values: dict[str, str] | None = None) -> str:
    """Replace {param} placeholders with safe test values."""
    values = values or {}

    def _sub(match: re.Match[str]) -> str:
        name = match.group(1)
        if name in values:
            return values[name]
        if re.search(r"(id|_id|Id)$", name):
            return "1"
        return "sentinel-test"

    return re.sub(r"\{([^}]+)\}", _sub, path)


def _path_prefixes(endpoints: list[Endpoint]) -> list[str]:
    """Unique first-two-segment prefixes from endpoint paths for probing."""
    prefixes: set[str] = set()
    for ep in endpoints:
        parts = [p for p in ep.path.split("/") if p and not p.startswith("{")]
        if len(parts) >= 2:
            prefixes.add("/" + "/".join(parts[:2]))
    return sorted(prefixes)[:4]


def _snippet(body: str, limit: int = 400) -> str:
    return body[:limit]


def _safe_json(resp_body: str) -> Any:
    try:
        return json.loads(resp_body)
    except (json.JSONDecodeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Transport-level checks
# ---------------------------------------------------------------------------


async def check_security_headers(ctx: ScanContext) -> list[FindingDraft]:
    resp = await ctx.get("/")
    if resp is None:
        return []
    headers = {k.lower(): v for k, v in resp.headers.items()}
    findings: list[FindingDraft] = []

    missing = [name for key, name in _SECURITY_HEADERS.items() if key not in headers]
    if missing:
        findings.append(
            FindingDraft(
                title="Missing HTTP security headers",
                category="security_headers",
                severity="low",
                confidence="confirmed",
                check_id="http.security_headers",
                owasp=OWASP["CONFIG"],
                explanation=(
                    "The API response is missing recommended security headers: "
                    + ", ".join(missing)
                    + "."
                ),
                impact="Increased exposure to clickjacking, MIME-sniffing, and XSS.",
                remediation="Set X-Content-Type-Options, a Content-Security-Policy, and X-Frame-Options (or frame-ancestors).",
                evidence={"missing": missing, "observed": {k: ctx.redact(headers.get(k) or "") for k in _SECURITY_HEADERS}},
            )
        )

    scheme = urlparse(ctx.base_url).scheme
    if scheme == "https" and "strict-transport-security" not in headers:
        findings.append(
            FindingDraft(
                title="HSTS header missing on HTTPS endpoint",
                category="security_headers",
                severity="low",
                confidence="confirmed",
                check_id="http.security_headers",
                owasp=OWASP["CONFIG"],
                explanation="HTTPS is in use but Strict-Transport-Security is not set.",
                impact="Clients may be downgraded to HTTP on subsequent requests.",
                remediation="Add Strict-Transport-Security with an appropriate max-age.",
            )
        )

    leaky = [h for h in ("server", "x-powered-by") if headers.get(h)]
    if leaky:
        findings.append(
            FindingDraft(
                title="Server version information disclosed",
                category="security_headers",
                severity="info",
                confidence="confirmed",
                check_id="http.security_headers",
                owasp=OWASP["CONFIG"],
                explanation=f"Response headers reveal implementation details: {', '.join(leaky)}.",
                impact="Aids attacker reconnaissance of platform versions.",
                remediation="Suppress or genericize Server/X-Powered-By headers.",
                evidence={"headers": {h: ctx.redact(headers[h]) for h in leaky}},
            )
        )
    return findings


async def check_https(ctx: ScanContext) -> list[FindingDraft]:
    scheme = urlparse(ctx.base_url).scheme
    if scheme == "https":
        return []
    return [
        FindingDraft(
            title="API target uses cleartext HTTP",
            category="transport",
            severity="medium",
            confidence="confirmed",
            check_id="http.https",
            owasp=OWASP["CONFIG"],
            explanation=(
                f"The target base URL uses {scheme}://. Credentials, tokens, and "
                "response data traverse the network unencrypted."
            ),
            impact="Eavesdropping and tampering of API traffic.",
            remediation="Serve the API over HTTPS with a valid certificate and redirect HTTP to HTTPS.",
            evidence={"base_url": ctx.base_url},
        )
    ]


async def check_cors(ctx: ScanContext) -> list[FindingDraft]:
    findings: list[FindingDraft] = []
    evil_origin = "https://api-sentinel-probe.invalid"

    # Preflight probe.
    resp = await ctx.options(
        "/",
        headers={
            "Origin": evil_origin,
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "authorization",
        },
    )
    if resp is not None:
        acao = resp.headers.get("access-control-allow-origin", "")
        acac = resp.headers.get("access-control-allow-credentials", "").lower()
        if acao == "*" and acac == "true":
            findings.append(
                FindingDraft(
                    title="CORS allows any origin with credentials",
                    category="cors",
                    severity="high",
                    confidence="confirmed",
                    check_id="http.cors",
                    owasp=OWASP["CONFIG"],
                    explanation="Preflight returns Access-Control-Allow-Origin: * together with Allow-Credentials: true.",
                    impact="Any website can make credentialed cross-origin requests and read responses.",
                    remediation="Allow-list specific trusted origins; never combine wildcard origin with credentials.",
                    evidence={"acao": acao, "acac": acac},
                )
            )
        elif acao == evil_origin or (acao == "*" and acac != "true"):
            findings.append(
                FindingDraft(
                    title="CORS reflects arbitrary origins" if acao == evil_origin else "CORS wildcard origin",
                    category="cors",
                    severity="medium" if acao == evil_origin else "low",
                    confidence="confirmed",
                    check_id="http.cors",
                    owasp=OWASP["CONFIG"],
                    explanation=(
                        f"Preflight from an untrusted origin returned Access-Control-Allow-Origin: {acao}."
                    ),
                    impact="Browser-based cross-origin reads of API responses.",
                    remediation="Restrict Access-Control-Allow-Origin to an explicit allow-list.",
                    evidence={"acao": acao, "acac": acac},
                )
            )

    # Simple-request probe against a real endpoint.
    target_ep = next((e for e in ctx.endpoints if e.method == "GET"), None)
    probe_path = _fill_path(target_ep.path) if target_ep else "/"
    resp2 = await ctx.get(probe_path, headers={"Origin": evil_origin})
    if resp2 is not None:
        acao = resp2.headers.get("access-control-allow-origin", "")
        acac = resp2.headers.get("access-control-allow-credentials", "").lower()
        if acao == evil_origin and acac == "true":
            findings.append(
                FindingDraft(
                    title="CORS reflects arbitrary origin with credentials (simple request)",
                    category="cors",
                    severity="high",
                    confidence="confirmed",
                    check_id="http.cors",
                    owasp=OWASP["CONFIG"],
                    explanation="A simple cross-origin GET is answered with the attacker's Origin and Allow-Credentials: true.",
                    impact="Any site can read authenticated API responses using a victim's credentials.",
                    remediation="Validate Origin against an allow-list before reflecting it; avoid wildcard + credentials.",
                    evidence={"acao": acao, "path": probe_path},
                )
            )
    return findings


async def check_undocumented_endpoints(ctx: ScanContext) -> list[FindingDraft]:
    """API9: probe a small set of common internal/ops paths."""
    findings: list[FindingDraft] = []
    seen: set[str] = set()
    candidates: list[str] = []
    for p in _DISCOVERY_PATHS:
        candidates.append("/" + p)
    for prefix in _path_prefixes(ctx.endpoints):
        for p in ("internal", "internal/metrics", "metrics", "debug", "admin"):
            candidates.append(f"{prefix}/{p}")

    known = {ep.path.rstrip("/") for ep in ctx.endpoints}
    for path in candidates:
        norm = path.rstrip("/") or "/"
        if norm in known or norm in seen:
            continue
        seen.add(norm)
        if not ctx.budget_ok():
            break
        resp = await ctx.get(path)
        if resp is None or resp.status_code != 200:
            continue
        findings.append(
            FindingDraft(
                title=f"Potentially undocumented endpoint exposed: {path}",
                category="inventory",
                severity="low",
                confidence="potential",
                check_id="http.undocumented_endpoints",
                owasp=OWASP["INVENTORY"],
                explanation=(
                    f"GET {path} returned 200 but the path is not declared in the "
                    "imported API specification. Undocumented endpoints evade review "
                    "and testing."
                ),
                impact="Shadow APIs may expose unreviewed functionality or data.",
                remediation="Document all endpoints in the spec or remove/guard the undocumented ones.",
                evidence={"path": path, "status": resp.status_code},
                endpoint_path=path,
                endpoint_method="GET",
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Dynamic application checks (require dynamic_testing + safe targets)
# ---------------------------------------------------------------------------


def _account_groups(ctx: ScanContext) -> tuple[list[str], list[str], list[str]]:
    """Split configured test accounts into (all, users, admins) by label."""
    accounts = ctx.test_accounts
    admins = [t for label, t in accounts.items() if "admin" in label.lower()]
    users = [t for label, t in accounts.items() if "admin" not in label.lower()]
    return list(accounts.values()), users, admins


def _user_account_pairs(ctx: ScanContext) -> list[tuple[str, str]]:
    """(label, token) pairs for non-admin configured accounts."""
    return [
        (label, token)
        for label, token in ctx.test_accounts.items()
        if "admin" not in label.lower()
    ]


# ---------------------------------------------------------------------------
# Identity resolution (best-effort, unverified)
# ---------------------------------------------------------------------------

IDENTITY_PROBE_PATHS = ["/me", "/auth/me", "/users/me", "/whoami", "/account", "/user/me"]


def _identity_probe_paths(ctx: ScanContext) -> list[str]:
    """Self-endpoint candidates: root paths plus API-prefix variants."""
    paths = list(IDENTITY_PROBE_PATHS)
    for prefix in _path_prefixes(ctx.endpoints)[:3]:
        for suffix in ("/me", "/auth/me", "/whoami"):
            candidate = f"{prefix}{suffix}"
            if candidate not in paths:
                paths.append(candidate)
    return paths

_IDENTITY_FIELDS = ("username", "email", "user_id", "owner_id", "account_id", "id", "name")
_OWNER_FIELDS = ("username", "email", "owner", "owner_id", "user_id", "account_id")


async def _probe_identity(ctx: ScanContext, token: str) -> dict[str, Any] | None:
    """Best-effort caller-identity lookup via common self endpoints.

    Returns ``{"identity": str, "source": path, "observed": True}`` or None.
    The result is an *observed hint* reported by the target — never treated
    as verified identity.
    """
    saw_auth_failure = False
    saw_other = False
    for path in _identity_probe_paths(ctx):
        if not ctx.budget_ok():
            return {"rejected": True} if saw_auth_failure and not saw_other else None
        resp = await ctx.get(path, headers=auth_headers(ctx, token))
        if resp is None:
            continue
        if resp.status_code in (401, 403):
            saw_auth_failure = True
            continue
        if resp.status_code != 200:
            saw_other = True
            continue
        saw_other = True
        data = _safe_json(resp.text)
        if not isinstance(data, dict):
            continue
        # Only username/email count as caller identity — bare numeric ids are
        # ambiguous across tenants and cannot prove distinct principals.
        ident = data.get("username") or data.get("email")
        if ident is not None:
            return {
                "identity": str(ident),
                "source": path,
                "observed": True,
                "fields": {f: data[f] for f in _IDENTITY_FIELDS if data.get(f) is not None},
            }
    if saw_auth_failure and not saw_other:
        return {"rejected": True, "identity": None, "observed": False}
    return None


def _owner_identity(payload: Any) -> str | None:
    """Extract an owner/user identifier from an object payload, if present."""
    if not isinstance(payload, dict):
        return None
    for field in _OWNER_FIELDS:
        value = payload.get(field)
        if value is not None:
            return str(value)
    return None


def _norm_ident(value: Any) -> str:
    return str(value).strip().lower()


def _identity_values(ident: dict[str, Any] | None) -> set[str]:
    """All normalized identifiers a caller can be known by (username, email,
    ids, name) — used so format differences (user_id vs username) never
    produce a false ownership mismatch."""
    if not ident:
        return set()
    values: set[str] = set()
    if ident.get("identity"):
        values.add(_norm_ident(ident["identity"]))
    for v in (ident.get("fields") or {}).values():
        if v is not None:
            values.add(_norm_ident(v))
    return values


async def check_auth_enforcement(ctx: ScanContext) -> list[FindingDraft]:
    """API2: spec says auth required — verify unauthenticated requests fail.

    Only HTTP 200 is treated as a violation. 401/403 indicate enforcement;
    other statuses (404/405/redirects) are inconclusive and produce no
    finding rather than a false pass.
    """
    if not ctx.dynamic:
        return []
    findings: list[FindingDraft] = []
    protected = [ep for ep in ctx.endpoints if ep.requires_auth][: _MAX_ENDPOINTS_PER_CHECK]
    for ep in protected:
        if ep.method in {"DELETE", "PUT"}:
            continue  # avoid state-changing probes without bodies
        resp = await ctx.get(_fill_path(ep.path))
        if resp is not None and resp.status_code == 200:
            findings.append(
                FindingDraft(
                    title="Endpoint reachable without authentication",
                    category="authentication",
                    severity="high",
                    confidence="confirmed",
                    check_id="http.auth_enforcement",
                    owasp=OWASP["AUTH"],
                    explanation=(
                        f"{ep.method} {_fill_path(ep.path)} declares an auth "
                        "requirement in the spec but returned 200 to an "
                        "unauthenticated request."
                    ),
                    impact="Unauthenticated access to a protected operation.",
                    remediation="Enforce authentication server-side; do not rely on spec or client behavior.",
                    evidence={
                        "detection_result": "confirmed",
                        "confidence_reason": "spec-declared auth requirement bypassed with HTTP 200",
                        "unauthenticated_status": 200,
                        "body": _snippet(ctx.redact(resp.text)),
                    },
                    endpoint_method=ep.method,
                    endpoint_path=ep.path,
                )
            )
    return findings


async def check_bola(ctx: ScanContext) -> list[FindingDraft]:
    """API1: evidence-backed object-level authorization testing.

    For each object-bearing GET endpoint, up to two configured non-admin
    accounts request the same object id. Caller identities are resolved
    best-effort via common self endpoints (``/me`` etc.) or caller-supplied
    ``identity`` hints — always recorded as *unverified*.

    Detection outcomes per object:
      - ``confirmed``: the object's owner identifier differs from an
        account's *observed* identity — unauthorized access demonstrated.
      - ``potential``: both accounts read the object but identities could
        not be established (shared resources and same-principal tokens are
        indistinguishable).
      - ``inconclusive``: probes failed, returned non-JSON, or mixed errors.
      - ``not_detected``: authorization behaved correctly (403/404 mix).

    CONFIRMED is never assigned from two HTTP 200 responses alone.
    """
    if not ctx.dynamic:
        return []
    pairs = _user_account_pairs(ctx)
    if len(pairs) < 2:
        return []

    # Resolve caller identities once per scan (budget-limited).
    identities: dict[str, dict[str, Any] | None] = {}
    for label, token in pairs[:4]:
        observed = await _probe_identity(ctx, token)
        if observed is None and label in ctx.account_identities:
            observed = {
                "identity": ctx.account_identities[label],
                "source": "config_hint",
                "observed": False,
            }
        identities[label] = observed

    findings: list[FindingDraft] = []
    inconclusive_notes: list[str] = []
    candidates = [
        ep for ep in ctx.endpoints
        if ep.method == "GET" and "{" in ep.path
    ][:_MAX_ENDPOINTS_PER_CHECK]

    for ep in candidates:
        outcomes: list[dict[str, Any]] = []
        best = "not_detected"
        rank = {"not_detected": 0, "inconclusive": 1, "potential": 2, "confirmed": 3}
        for obj_id in ("1", "2", "3"):
            path = _fill_path(ep.path, {"user_id": obj_id, "id": obj_id})
            responses = []
            for _label, token in pairs[:2]:
                resp = await ctx.get(path, headers=auth_headers(ctx, token))
                responses.append(resp)
            if any(r is None for r in responses):
                outcome = {"object_id": obj_id, "result": "inconclusive", "reason": "request failed/budget exhausted"}
            elif all(r.status_code in (401, 403) for r in responses):
                outcome = {"object_id": obj_id, "result": "not_detected", "reason": "all accounts denied", "statuses": [r.status_code for r in responses]}
            elif len({r.status_code for r in responses}) > 1:
                outcome = {"object_id": obj_id, "result": "not_detected", "reason": "mixed access outcomes indicate working authorization", "statuses": [r.status_code for r in responses]}
            elif all(r.status_code == 200 for r in responses):
                payloads = [_safe_json(r.text) for r in responses]
                if not all(isinstance(p, dict) for p in payloads):
                    outcome = {"object_id": obj_id, "result": "inconclusive", "reason": "non-object response bodies"}
                else:
                    owners = [_owner_identity(p) for p in payloads]
                    distinct_owners = len({o for o in owners if o}) > 1
                    # If both credentials resolve to the SAME identity they may
                    # be the same principal — cross-account access is unproven.
                    idents = [identities.get(label) for label, _t in pairs[:2]]
                    same_identity = (
                        all(i and i.get("identity") for i in idents)
                        and idents[0]["identity"] == idents[1]["identity"]
                    )
                    # Normalized identifier sets per account (all known fields,
                    # not just the display identity) prevent format mismatches
                    # such as user_id vs username from counting as mismatches.
                    caller_values = {
                        label: _identity_values(identities.get(label))
                        for label, _t in pairs[:2]
                    }
                    mismatches = []
                    for (label, _t), owner in zip(pairs[:2], owners):
                        if not owner:
                            continue
                        owner_norm = _norm_ident(owner)
                        own_values = caller_values.get(label, set())
                        if owner_norm in own_values:
                            continue  # caller's own record — no mismatch
                        # Attribute the owner to another configured account.
                        owner_account = next(
                            (o for o, _t in pairs[:2]
                             if o != label and owner_norm in caller_values.get(o, set())),
                            None,
                        )
                        mismatches.append({
                            "account": label,
                            "caller": (identities.get(label) or {}).get("identity"),
                            "owner": owner,
                            "owner_account": owner_account,
                            # Confirmed requires BOTH sides observed: the
                            # caller's identity AND the owning account's.
                            "observed": bool(
                                (identities.get(label) or {}).get("observed")
                                and owner_account
                                and (identities.get(owner_account) or {}).get("observed")
                            ),
                        })
                    observed_mismatch = any(m["observed"] for m in mismatches)
                    if distinct_owners:
                        outcome = {
                            "object_id": obj_id, "result": "not_detected",
                            "reason": "responses contain different owner identities — per-account records",
                            "statuses": [r.status_code for r in responses],
                            "owners": owners,
                        }
                    elif same_identity:
                        outcome = {
                            "object_id": obj_id, "result": "inconclusive",
                            "reason": "both credentials resolve to the same caller identity",
                            "statuses": [r.status_code for r in responses],
                        }
                    elif mismatches and observed_mismatch:
                        outcome = {
                            "object_id": obj_id, "result": "confirmed",
                            "reason": "object owner is another configured account's observed identity",
                            "statuses": [r.status_code for r in responses],
                            "owner": owner, "mismatches": mismatches,
                        }
                    elif mismatches:
                        outcome = {
                            "object_id": obj_id, "result": "potential",
                            "reason": "object owner differs from caller; attribution or identity evidence insufficient for confirmation",
                            "statuses": [r.status_code for r in responses],
                            "owner": owner, "mismatches": mismatches,
                        }
                    else:
                        outcome = {
                            "object_id": obj_id, "result": "potential",
                            "reason": "two accounts read the same object; ownership could not be established",
                            "statuses": [r.status_code for r in responses],
                            "identical_bodies": responses[0].text == responses[1].text,
                        }
            else:
                outcome = {"object_id": obj_id, "result": "inconclusive", "reason": f"unexpected statuses {[r.status_code for r in responses]}", "statuses": [r.status_code for r in responses]}

            outcomes.append(outcome)
            if rank[outcome["result"]] > rank[best]:
                best = outcome["result"]
            if best == "confirmed":
                break

        if best in ("confirmed", "potential"):
            confirmed = best == "confirmed"
            findings.append(
                FindingDraft(
                    title=(
                        "BOLA confirmed: object readable by unauthorized account"
                        if confirmed else
                        "Possible BOLA: same object readable by two accounts"
                    ),
                    category="authorization",
                    severity="high",
                    confidence="confirmed" if confirmed else "potential",
                    check_id="http.bola",
                    owasp=OWASP["BOLA"],
                    explanation=(
                        f"{ep.method} {ep.path}: object-level access testing "
                        f"produced a '{best}' result. "
                        + (
                            "An object's recorded owner identity differs from a "
                            "caller's observed identity — unauthorized access is "
                            "demonstrated."
                            if confirmed else
                            "Two accounts read the same object, but ownership "
                            "semantics could not be fully established. Shared "
                            "resources and same-principal tokens are possible."
                        )
                    ),
                    impact=(
                        "Cross-account data exposure (PII, orders, documents)."
                    ),
                    remediation=(
                        "Enforce object-level authorization: verify on every "
                        "request that the caller owns or may access the object."
                    ),
                    evidence={
                        "detection_result": best,
                        "confidence_reason": "owner-identity mismatch observed" if confirmed else "insufficient identity evidence",
                        "requires_auth_declared": ep.requires_auth,
                        "caller_identities": {
                            label: ({"identity": i["identity"], "source": i["source"]} if i else None)
                            for label, i in identities.items()
                        },
                        "object_tests": outcomes,
                    },
                    endpoint_method=ep.method,
                    endpoint_path=ep.path,
                )
            )
        elif best == "inconclusive" and outcomes:
            inconclusive_notes.append(f"{ep.method} {ep.path}")

    credentials_rejected = bool(identities) and all(
        i and i.get("rejected") for i in identities.values()
    )
    if credentials_rejected and not findings:
        findings.append(
            FindingDraft(
                title="Dynamic authorization tests inconclusive: test credentials rejected",
                category="authentication",
                severity="info",
                confidence="informational",
                check_id="http.bola",
                owasp=OWASP["BOLA"],
                explanation=(
                    "Object-level probes could not reach a conclusion on: "
                    + ", ".join(inconclusive_notes[:5])
                    + ". Check that configured test credentials are valid."
                ),
                impact="BOLA coverage is incomplete for these endpoints.",
                remediation="Verify test account tokens and re-run dynamic testing.",
                evidence={"inconclusive_endpoints": inconclusive_notes, "detection_result": "inconclusive"},
            )
        )
    return findings


async def check_bfla(ctx: ScanContext) -> list[FindingDraft]:
    """API5: privileged paths reachable by a non-admin test account."""
    if not ctx.dynamic:
        return []
    _, users, admins = _account_groups(ctx)
    if not users:
        return []
    # If no admin account is configured we still probe with the non-admin
    # account — a 200 to a non-admin is evidence enough.
    actor = users[0]
    findings: list[FindingDraft] = []
    candidates = [
        ep for ep in ctx.endpoints
        if re.search(r"admin|internal|manage|console|dashboard", ep.path, re.I)
        and ep.method in {"GET", "POST"}
    ][:_MAX_ENDPOINTS_PER_CHECK]

    for ep in candidates:
        resp = await ctx.request(
            ep.method, _fill_path(ep.path), headers=auth_headers(ctx, actor)
        )
        if resp is not None and resp.status_code == 200:
            findings.append(
                FindingDraft(
                    title="Privileged endpoint accessible to non-admin account",
                    category="authorization",
                    severity="high",
                    confidence="confirmed",
                    check_id="http.bfla",
                    owasp=OWASP["BFLA"],
                    explanation=(
                        f"{ep.method} {ep.path} returned 200 for a non-administrative "
                        "test account. Function-level authorization appears missing."
                    ),
                    impact="Non-privileged users can invoke administrative functions.",
                    remediation="Enforce role-based access control server-side on privileged operations.",
                    evidence={"status": 200, "account": "non-admin test account", "body": _snippet(ctx.redact(resp.text), 300)},
                    endpoint_method=ep.method,
                    endpoint_path=ep.path,
                )
            )
    return findings


async def check_mass_assignment(ctx: ScanContext) -> list[FindingDraft]:
    """API3: probe write endpoints with privilege-escalation fields."""
    if not ctx.dynamic:
        return []
    findings: list[FindingDraft] = []
    candidates = [
        ep for ep in ctx.endpoints
        if ep.method in {"POST", "PUT", "PATCH"} and ep.request_body
    ][:_MAX_ENDPOINTS_PER_CHECK]

    payload = {
        "name": "sentinel-probe",
        "price": 1.0,
        "title": "sentinel-probe",
        "is_admin": True,
        "role": "admin",
        "admin": True,
    }
    token = (
        ctx.test_accounts.get("admin")
        or ctx.config.get("auth_token")
        or next(iter(ctx.test_accounts.values()), "")
    )
    headers = auth_headers(ctx, token) if token else {}
    for ep in candidates:
        resp = await ctx.request(
            ep.method, _fill_path(ep.path), json=payload, headers=headers
        )
        if resp is None:
            continue
        if resp.status_code not in (200, 201):
            continue
        body_json = _safe_json(resp.text)
        echoed = False
        if isinstance(body_json, dict):
            echoed = (
                body_json.get("is_admin") is True
                or str(body_json.get("role", "")).lower() == "admin"
                or body_json.get("admin") is True
            )
        if echoed:
            findings.append(
                FindingDraft(
                    title="Mass assignment: privilege fields persisted",
                    category="input_validation",
                    severity="high",
                    confidence="confirmed",
                    check_id="http.mass_assignment",
                    owasp=OWASP["VALIDATION"],
                    explanation=(
                        f"{ep.method} {ep.path} accepted and echoed privilege fields "
                        "(is_admin/role/admin) supplied by the client."
                    ),
                    impact="Privilege escalation and unauthorized attribute modification.",
                    remediation="Bind requests to an explicit DTO/allow-list; never mass-assign client input to models.",
                    evidence={"status": resp.status_code, "echoed_fields": True, "body": _snippet(ctx.redact(resp.text), 300)},
                    endpoint_method=ep.method,
                    endpoint_path=ep.path,
                )
            )
    return findings

async def check_rate_limiting(ctx: ScanContext) -> list[FindingDraft]:
    """API4: burst a few GET endpoints; flag absence of 429/Retry-After."""
    findings: list[FindingDraft] = []
    targets = [
        ep for ep in ctx.endpoints if ep.method == "GET"
    ][:_MAX_ENDPOINTS_PER_CHECK]
    if not targets:
        targets = [None]  # probe root

    unlimited: list[str] = []
    for ep in targets:
        path = _fill_path(ep.path) if ep else "/"
        saw_limit = False
        for _ in range(_RATE_LIMIT_PROBE_COUNT):
            if not ctx.budget_ok():
                break
            resp = await ctx.get(path)
            if resp is None:
                break
            if resp.status_code == 429 or "retry-after" in {k.lower() for k in resp.headers}:
                saw_limit = True
                break
        if not saw_limit:
            unlimited.append(f"{ep.method} {ep.path}" if ep else "GET /")

    if unlimited:
        findings.append(
            FindingDraft(
                title="No rate limiting observed",
                category="rate_limiting",
                severity="low",
                confidence="potential",
                check_id="http.rate_limiting",
                owasp=OWASP["RATE_LIMIT"],
                explanation=(
                    f"{_RATE_LIMIT_PROBE_COUNT} rapid requests to each of "
                    f"{len(unlimited)} endpoint(s) never produced HTTP 429 or a "
                    "Retry-After header: " + ", ".join(unlimited[:5])
                ),
                impact="Susceptibility to brute force, scraping, and resource exhaustion.",
                remediation="Apply per-client/IP rate limits and return 429 with Retry-After.",
                evidence={"unlimited_endpoints": unlimited, "probe_count": _RATE_LIMIT_PROBE_COUNT},
            )
        )
    return findings
