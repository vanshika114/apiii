"""Static (spec-derived) checks — no network requests required."""

from __future__ import annotations

import re
from typing import Any

from app.models import Endpoint
from app.risk.engine import OWASP, FindingDraft
from app.scanner.context import ScanContext

SENSITIVE_PATH = re.compile(r"admin|user|account|profile|order|payment|billing|internal", re.I)
ADMIN_PATH = re.compile(r"(^|/)admin(/|$)|/admin|admin/", re.I)
URLISH_PARAM = re.compile(r"^(url|uri|endpoint|webhook|callback|target|dest|redirect|fetch|proxy)$", re.I)
BODY_METHODS = {"POST", "PUT", "PATCH"}


def _endpoint_finding(
    ctx: ScanContext,
    ep: Endpoint | None,
    draft: FindingDraft,
) -> FindingDraft:
    if ep is not None:
        draft.endpoint_method = ep.method
        draft.endpoint_path = ep.path
    return draft


async def check_auth_coverage(ctx: ScanContext) -> list[FindingDraft]:
    """API2/BOLA surface: endpoints that do not declare authentication."""
    findings: list[FindingDraft] = []
    schemes = ctx.spec_info.get("security_schemes") or {}

    if not schemes:
        findings.append(
            FindingDraft(
                title="API defines no authentication scheme",
                category="authentication",
                severity="high",
                confidence="potential",
                check_id="spec.auth_coverage",
                owasp=OWASP["AUTH"],
                explanation=(
                    "The OpenAPI document does not define any securitySchemes. "
                    "Unless authentication is enforced outside the spec (gateway, "
                    "service mesh), endpoints may be reachable without credentials."
                ),
                impact="Unauthenticated access to API functionality and data.",
                remediation=(
                    "Define a security scheme (e.g. bearerAuth/oauth2) and apply "
                    "it to operations that require authentication."
                ),
                evidence={"security_schemes": schemes},
            )
        )
        return findings

    for ep in ctx.endpoints:
        if ep.requires_auth:
            continue
        sensitive = bool(SENSITIVE_PATH.search(ep.path))
        findings.append(
            _endpoint_finding(
                ctx,
                ep,
                FindingDraft(
                    title="Endpoint does not require authentication",
                    category="authentication",
                    severity="high" if sensitive else "medium",
                    confidence="potential",
                    check_id="spec.auth_coverage",
                    owasp=OWASP["AUTH"],
                    explanation=(
                        f"{ep.method} {ep.path} has no security requirement in the "
                        "specification. Spec declarations can drift from enforcement, "
                        "so this is verified dynamically when dynamic testing is enabled."
                    ),
                    impact="Possible unauthenticated access to this operation.",
                    remediation="Require an authentication security scheme on this operation.",
                    evidence={"requires_auth_declared": False},
                ),
            )
        )
    return findings


async def check_bfla_surface(ctx: ScanContext) -> list[FindingDraft]:
    """API5: privileged-looking paths lacking an auth requirement."""
    findings: list[FindingDraft] = []
    for ep in ctx.endpoints:
        if not ADMIN_PATH.search(ep.path):
            continue
        if not ep.requires_auth:
            findings.append(
                _endpoint_finding(
                    ctx,
                    ep,
                    FindingDraft(
                        title="Privileged endpoint without declared authentication",
                        category="authorization",
                        severity="high",
                        confidence="potential",
                        check_id="spec.bfla_surface",
                        owasp=OWASP["BFLA"],
                        explanation=(
                            f"{ep.method} {ep.path} appears to be an administrative "
                            "operation but declares no authentication requirement."
                        ),
                        impact="Any caller could invoke administrative functionality.",
                        remediation=(
                            "Require authentication and enforce role-based authorization "
                            "(e.g. admin role) on this operation."
                        ),
                    ),
                )
            )
        else:
            findings.append(
                _endpoint_finding(
                    ctx,
                    ep,
                    FindingDraft(
                        title="Privileged endpoint — verify function-level authorization",
                        category="authorization",
                        severity="info",
                        confidence="informational",
                        check_id="spec.bfla_surface",
                        owasp=OWASP["BFLA"],
                        explanation=(
                            f"{ep.method} {ep.path} requires authentication, but the "
                            "spec cannot express role checks. Confirm non-admin users "
                            "receive 403."
                        ),
                        impact="If role checks are missing, any authenticated user gains admin access.",
                        remediation="Enforce server-side role authorization; test with non-privileged accounts.",
                    ),
                )
            )
    return findings


def _schema_props(schema: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(schema, dict):
        return {}
    props = schema.get("properties")
    return props if isinstance(props, dict) else {}


async def check_mass_assignment_surface(ctx: ScanContext) -> list[FindingDraft]:
    """API3: write endpoints whose body schema permits unexpected properties."""
    findings: list[FindingDraft] = []
    for ep in ctx.endpoints:
        if ep.method not in BODY_METHODS or not ep.request_body:
            continue
        schema = ep.request_body.get("schema") or {}
        additional = schema.get("additionalProperties", True)
        props = _schema_props(schema)
        open_schema = additional is not False or not props
        if open_schema:
            findings.append(
                _endpoint_finding(
                    ctx,
                    ep,
                    FindingDraft(
                        title="Request body may allow mass assignment",
                        category="input_validation",
                        severity="low",
                        confidence="informational",
                        check_id="spec.mass_assignment_surface",
                        owasp=OWASP["VALIDATION"],
                        explanation=(
                            f"{ep.method} {ep.path} accepts a JSON body without a "
                            "closed property schema (additionalProperties not false or "
                            "no declared properties). Servers that bind request bodies "
                            "directly to models may persist unintended fields such as "
                            "role or is_admin."
                        ),
                        impact="Privilege escalation or data corruption via unexpected fields.",
                        remediation=(
                            "Use an explicit allow-list/DTO for writable fields and "
                            "reject or ignore unexpected properties."
                        ),
                        evidence={"content_types": ep.request_body.get("content_types", [])},
                    ),
                )
            )
    return findings


async def check_injection_surface(ctx: ScanContext) -> list[FindingDraft]:
    """API8: string inputs without length/format constraints (review surface)."""
    findings: list[FindingDraft] = []
    for ep in ctx.endpoints:
        loose = []
        for p in ep.parameters:
            if not isinstance(p, dict):
                continue
            schema = p.get("schema") or {}
            ptype = schema.get("type") or p.get("type")
            if ptype == "string" and "maxLength" not in schema:
                loose.append(p.get("name"))
        if loose:
            findings.append(
                _endpoint_finding(
                    ctx,
                    ep,
                    FindingDraft(
                        title="Unconstrained string parameters — injection review",
                        category="input_validation",
                        severity="info",
                        confidence="informational",
                        check_id="spec.injection_surface",
                        owasp=OWASP["INJECTION"],
                        explanation=(
                            f"{ep.method} {ep.path} has string parameter(s) "
                            f"{', '.join(str(x) for x in loose)} without maxLength/format "
                            "constraints. These are worth probing for injection and "
                            "reflected-content issues during dynamic testing."
                        ),
                        impact="Potential injection or denial-of-service via oversized/unvalidated input.",
                        remediation="Apply length limits, type/format validation, and parameterized queries.",
                        evidence={"parameters": loose},
                    ),
                )
            )
    return findings


async def check_unsafe_consumption(ctx: ScanContext) -> list[FindingDraft]:
    """API10: parameters that look like they accept remote URLs/resources."""
    findings: list[FindingDraft] = []
    for ep in ctx.endpoints:
        names = [
            str(p.get("name", ""))
            for p in ep.parameters
            if isinstance(p, dict)
        ]
        hits = [n for n in names if URLISH_PARAM.match(n)]
        if hits:
            findings.append(
                _endpoint_finding(
                    ctx,
                    ep,
                    FindingDraft(
                        title="Endpoint accepts URL-like parameter (unsafe consumption?)",
                        category="api_consumption",
                        severity="low",
                        confidence="potential",
                        check_id="spec.unsafe_consumption",
                        owasp=OWASP["CONSUMPTION"],
                        explanation=(
                            f"{ep.method} {ep.path} has parameter(s) {', '.join(hits)} "
                            "that may cause the server to fetch remote resources. Without "
                            "allow-listing this is a classic SSRF pattern."
                        ),
                        impact="Server-side request forgery to internal services or cloud metadata.",
                        remediation=(
                            "Allow-list permitted destinations, block private/link-local "
                            "ranges, and validate schemes before fetching."
                        ),
                        evidence={"parameters": hits},
                    ),
                )
            )
    return findings
