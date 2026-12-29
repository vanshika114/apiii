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

ERROR_KEYWORDS = re.compile(
    r"(sql|syntax error|operationalerror|traceback|exception|stack trace|"
    r"internal server error|odbc|jdbc|psycopg|sqlite|mysql|postgres)",
    re.I,
)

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
                evidence={"missing": missing, "observed": {k: headers.get(k) for k in _SECURITY_HEADERS}},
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
                evidence={"headers": {h: headers[h] for h in leaky}},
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


async def check_auth_enforcement(ctx: ScanContext) -> list[FindingDraft]:
    """API2: spec says auth required — verify unauthenticated requests fail."""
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
                    evidence={"status": 200, "body": _snippet(resp.text)},
                    endpoint_method=ep.method,
                    endpoint_path=ep.path,
                )
            )
    return findings


async def check_bola(ctx: ScanContext) -> list[FindingDraft]:
    """API1: two distinct accounts retrieving the same object.

    Detection signal: two configured non-admin credentials both receive
    HTTP 200 with a JSON object for the same ``{id}`` path.

    Confidence is ALWAYS ``potential`` — never ``confirmed``. Two successful
    reads prove shared accessibility, not unauthorized access: the object
    may legitimately be visible to both accounts (shared/org resources), the
    tokens may map to the same principal, or spec-declared auth may be
    inaccurate. The scanner cannot establish object-ownership semantics, so
    it reports the indicator and leaves confirmation to the analyst reviewing
    the recorded evidence.
    """
    if not ctx.dynamic:
        return []
    _, users, _ = _account_groups(ctx)
    if len(users) < 2:
        return []

    findings: list[FindingDraft] = []
    candidates = [
        ep for ep in ctx.endpoints
        if ep.method == "GET" and "{" in ep.path
    ][:_MAX_ENDPOINTS_PER_CHECK]

    for ep in candidates:
        for obj_id in ("1", "2", "3"):
            path = _fill_path(ep.path, {"user_id": obj_id, "id": obj_id})
            responses = []
            for token in users[:2]:
                resp = await ctx.get(path, headers=auth_headers(ctx, token))
                responses.append(resp)
            if any(r is None for r in responses):
                break
            if all(r.status_code == 200 for r in responses):
                # Require at least one JSON-object response — a shared HTML
                # page or error payload is not meaningful object evidence.
                payloads = [_safe_json(r.text) for r in responses]
                if not any(isinstance(p, dict) for p in payloads):
                    continue
                identical = responses[0].text == responses[1].text
                findings.append(
                    FindingDraft(
                        title="Possible BOLA: same object readable by two accounts",
                        category="authorization",
                        severity="high",
                        confidence="potential",
                        check_id="http.bola",
                        owasp=OWASP["BOLA"],
                        explanation=(
                            f"{ep.method} {ep.path} returned 200 with a JSON "
                            f"object for object id {obj_id} under two distinct "
                            "test credentials. This shows shared object "
                            "accessibility but does NOT prove unauthorized "
                            "access — the resource may be legitimately shared. "
                            "Verify ownership semantics using the evidence."
                        ),
                        impact=(
                            "If object-level authorization is missing, this "
                            "pattern exposes cross-account data (PII, orders, "
                            "documents)."
                        ),
                        remediation=(
                            "Enforce object-level authorization: verify on every "
                            "request that the caller owns or may access the object."
                        ),
                        evidence={
                            "object_id": obj_id,
                            "statuses": [r.status_code for r in responses],
                            "identical_bodies": identical,
                            "note": "Two-account access demonstrated; the "
                                    "authorization relationship between the "
                                    "accounts and the object is unverified.",
                            "body": _snippet(responses[0].text, 300),
                        },
                        endpoint_method=ep.method,
                        endpoint_path=ep.path,
                    )
                )
                break  # one finding per endpoint is enough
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
                    evidence={"status": 200, "account": "non-admin test account", "body": _snippet(resp.text, 300)},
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
                    evidence={"status": resp.status_code, "echoed_fields": True, "body": _snippet(resp.text, 300)},
                    endpoint_method=ep.method,
                    endpoint_path=ep.path,
                )
            )
    return findings


async def check_injection(ctx: ScanContext) -> list[FindingDraft]:
    """API8: probe string parameters for error-based injection indicators."""
    if not ctx.dynamic:
        return []
    findings: list[FindingDraft] = []
    payloads = ["sentinel' OR '1'='1", "sentinel\"); DROP TABLE--"]

    for ep in ctx.endpoints[:_MAX_ENDPOINTS_PER_CHECK]:
        query_params = [
            p.get("name") for p in ep.parameters
            if isinstance(p, dict) and (p.get("in") == "query")
        ]
        for pname in query_params[:2]:
            for payload in payloads:
                path = _fill_path(ep.path)
                sep = "&" if "?" in path else "?"
                url = f"{path}{sep}{pname}={payload}"
                resp = await ctx.get(url)
                if resp is None:
                    continue
                if resp.status_code >= 500 and ERROR_KEYWORDS.search(resp.text):
                    findings.append(
                        FindingDraft(
                            title="Injection indicator: error disclosure on crafted input",
                            category="injection",
                            severity="medium",
                            confidence="potential",
                            check_id="http.injection",
                            owasp=OWASP["INJECTION"],
                            explanation=(
                                f"{ep.method} {ep.path} returned HTTP {resp.status_code} "
                                f"containing database/error keywords when parameter "
                                f"'{pname}' was probed. This is an indicator, not proof "
                                "of exploitability."
                            ),
                            impact="Possible SQL/NoSQL injection and internal error disclosure.",
                            remediation="Use parameterized queries/prepared statements; return generic error messages.",
                            evidence={"param": pname, "status": resp.status_code, "body": _snippet(resp.text, 300)},
                            endpoint_method=ep.method,
                            endpoint_path=ep.path,
                        )
                    )
                    break
            else:
                continue
            break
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
