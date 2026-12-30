"""Categorized injection detection — safe, differential, evidence-backed.

Each probe compares a *baseline* response (benign value) against crafted
payloads and classifies by category. Payloads are non-destructive: no
writes, no command execution beyond harmless echo markers, no destructive
SQL. Confidence is earned, not assumed:

- ``ssti`` → ``confirmed`` only when template evaluation is directly
  observed (``{{7*7}}`` renders ``49`` AND ``{{7*'7'}}`` renders ``7777777``).
- ``sqli_boolean`` → ``potential`` when tautology/contradiction payloads
  produce divergent result-set sizes.
- ``sqli_error``, ``cmdi``, ``traversal`` → ``potential`` on error/content
  indicators; never ``confirmed`` without direct exploit evidence.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import unquote

from app.risk.engine import OWASP, FindingDraft
from app.scanner.checks.http_checks import _fill_path
from app.scanner.context import ScanContext

_ERROR_KEYWORDS = re.compile(
    r"(sql|syntax error|operationalerror|traceback|exception|stack trace|"
    r"internal server error|odbc|jdbc|psycopg|sqlite|mysql|postgres|"
    r"command not found|not found|/bin/sh|/bin/bash|sh: \d+)",
    re.I,
)

# Shell-specific evidence only — generic phrases like "not found" or
# "syntax error" appear in ordinary HTTP errors and must not qualify.
_CMD_ERROR = re.compile(r"(sh:\s*\d+|command not found|/bin/(ba)?sh|bash:|/bin/sh)", re.I)
# File-*content* markers only — the requested path itself (e.g. /etc/passwd)
# may be echoed by error handlers without any disclosure.
_TRAVERSAL_MARKERS = re.compile(r"(root:x:0:0|daemon:x:1:1|\[boot loader\]|bin/bash|\[fonts\])", re.I)

_MAX_ENDPOINTS = 6
_MAX_PARAMS = 2
_BASELINE_VALUE = "sentinel-baseline-1"


def _safe_json(text: str) -> Any:
    try:
        return json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return None


def _collection_size(payload: Any) -> int | None:
    """Size of the first list found in a JSON payload (result-set proxy)."""
    if isinstance(payload, list):
        return len(payload)
    if isinstance(payload, dict):
        for value in payload.values():
            if isinstance(value, list):
                return len(value)
    return None


def _detection(category: str, param: str, method: str, payload_class: str,
               base: Any, probe: Any, reason: str, confidence: str,
               ep_method: str, ep_path: str) -> FindingDraft:
    return FindingDraft(
        title=f"Injection indicator ({category}): suspicious response to crafted input",
        category="injection",
        severity="medium" if confidence == "potential" else "high",
        confidence=confidence,
        check_id="http.injection",
        owasp=OWASP["INJECTION"],
        explanation=(
            f"{ep_method} {ep_path} parameter '{param}' was tested with a "
            f"{category} payload ({payload_class}). {reason}"
        ),
        impact="Possible injection leading to data exposure or code execution.",
        remediation=(
            "Use parameterized queries/prepared statements, strict input "
            "validation, and generic error responses."
        ),
        evidence={
            "detection_result": "confirmed" if confidence == "confirmed" else "potential",
            "confidence_reason": reason,
            "test_category": category,
            "param": param,
            "param_location": "query",
            "test_method": "baseline-vs-payload differential",
            "payload_class": payload_class,
            "baseline_status": getattr(base, "status_code", None),
            "probe_status": getattr(probe, "status_code", None),
        },
        endpoint_method=ep_method,
        endpoint_path=ep_path,
        fingerprint_extra=f"{category}:{param}",
    )


def _strip_payload(text: str, payload: str) -> str:
    """Remove payload echoes (raw, URL-decoded, URL-encoded) from a response."""
    for variant in {payload, unquote(payload), unquote(payload.replace("%", "%25"))}:
        if variant:
            text = text.replace(variant, "")
    return text


async def _probe(ctx: ScanContext, path: str, param: str, value: str):
    sep = "&" if "?" in path else "?"
    return await ctx.get(f"{path}{sep}{param}={value}")


async def check_injection(ctx: ScanContext) -> list[FindingDraft]:
    """Categorized injection probes over string query parameters."""
    if not ctx.dynamic:
        return []
    findings: list[FindingDraft] = []

    endpoints = [ep for ep in ctx.endpoints if ep.method == "GET"
                 and any(isinstance(p, dict) and p.get("in") == "query" for p in ep.parameters)
                 ][:_MAX_ENDPOINTS]

    for ep in endpoints:
        params = [
            p.get("name") for p in ep.parameters
            if isinstance(p, dict) and p.get("in") == "query"
            and isinstance(p.get("schema", {}).get("type"), str)
            and p.get("schema", {}).get("type") in ("string", None)
        ][: _MAX_PARAMS]
        if not params:
            params = [
                p.get("name") for p in ep.parameters
                if isinstance(p, dict) and p.get("in") == "query"
            ][: _MAX_PARAMS]
        base_path = _fill_path(ep.path)
        if "{" in base_path:
            continue

        for param in params:
            if not param or not ctx.budget_ok():
                continue
            baseline = await _probe(ctx, base_path, param, _BASELINE_VALUE)
            if baseline is None:
                continue
            base_text = baseline.text

            # ---- SQLi: error-based ----
            for payload, cls in (("sentinel' OR '1'='1", "quote-tautology"),
                                 ("sentinel\"); DROP TABLE--", "stacked-comment")):
                probe = await _probe(ctx, base_path, param, payload)
                if probe is not None and probe.status_code >= 500 and _ERROR_KEYWORDS.search(probe.text):
                    findings.append(_detection(
                        "sqli_error", param, "GET", cls, baseline, probe,
                        "HTTP 5xx with database/error keywords after crafted input",
                        "potential", ep.method, ep.path))
                    break

            # ---- SQLi: boolean differential (4 probes) ----
            # AND-tautology and OR-tautology should both return the full
            # result set; AND/OR contradictions should return none. A safe
            # substring search treats all four as unrelated literals, so the
            # strict pattern (T==C>0, F==D==0) is unlikely to occur by chance.
            bool_payloads = [
                ("sentinel' AND '1'='1", "and-tautology"),
                ("sentinel' AND '1'='2", "and-contradiction"),
                ("sentinel' OR '1'='1", "or-tautology"),
                ("sentinel' OR '1'='2", "or-contradiction"),
            ]
            sizes = []
            probes = []
            for payload, _cls in bool_payloads:
                probe = await _probe(ctx, base_path, param, payload)
                probes.append(probe)
                if probe is not None and probe.status_code == 200:
                    sizes.append(_collection_size(_safe_json(probe.text)))
                else:
                    sizes.append(None)
            if all(s is not None for s in sizes):
                a, b, c, d = sizes
                if a == c and a > 0 and b == 0 and d == 0:
                    findings.append(_detection(
                        "sqli_boolean", param, "GET", "tautology-vs-contradiction",
                        baseline, probes[0],
                        f"AND/OR tautologies both returned {a} result(s) while contradictions returned 0",
                        "potential", ep.method, ep.path))

            # ---- Command injection indicators ----
            cmdi_hit = None
            for payload, cls in (("; echo sentinel-cmd-probe", "semicolon-echo"),
                                 ("| echo sentinel-cmd-probe", "pipe-echo"),
                                 ("`echo sentinel-cmd-probe`", "backtick-echo")):
                probe = await _probe(ctx, base_path, param, payload)
                if probe is None:
                    continue
                # Remove the payload itself before checking — APIs that echo
                # the parameter would otherwise reflect the marker verbatim.
                residual = _strip_payload(probe.text, payload)
                if "sentinel-cmd-probe" in residual and "sentinel-cmd-probe" not in base_text:
                    cmdi_hit = (cls, probe, "payload marker reflected in response")
                    break
                if _CMD_ERROR.search(probe.text) and not _CMD_ERROR.search(base_text):
                    cmdi_hit = (cls, probe, "shell error keywords after metacharacter payload")
                    break
            if cmdi_hit:
                cls, probe, reason = cmdi_hit
                findings.append(_detection(
                    "cmdi", param, "GET", cls, baseline, probe, reason,
                    "potential", ep.method, ep.path))

            # ---- Path traversal ----
            trav_hit = None
            for payload, cls in (("....//....//....//etc/passwd", "dot-dot-slash"),
                                 ("..%2f..%2f..%2fetc%2fpasswd", "encoded-traversal")):
                probe = await _probe(ctx, base_path, param, payload)
                if probe is not None:
                    residual = _strip_payload(probe.text, payload)
                    if _TRAVERSAL_MARKERS.search(residual) and not _TRAVERSAL_MARKERS.search(base_text):
                        trav_hit = (cls, probe)
                        break
            if trav_hit:
                cls, probe = trav_hit
                findings.append(_detection(
                    "traversal", param, "GET", cls, baseline, probe,
                    "response contains file-system content markers after traversal payload",
                    "potential", ep.method, ep.path))

            # ---- SSTI: requires BOTH evaluations to confirm ----
            ssti_evals = 0
            ssti_probe = None
            for payload, expected, cls in (("{{7*7}}", "49", "math-eval"),
                                           ("{{7*'7'}}", "7777777", "math-eval-2")):
                probe = await _probe(ctx, base_path, param, payload)
                if probe is None:
                    continue
                ssti_probe = probe
                # '49' must appear where the baseline did not contain it.
                if re.search(rf"(?<!\d){re.escape(expected)}(?!\d)", probe.text) and not re.search(
                    rf"(?<!\d){re.escape(expected)}(?!\d)", base_text
                ):
                    ssti_evals += 1
            if ssti_evals == 2 and ssti_probe is not None:
                findings.append(_detection(
                    "ssti", param, "GET", "template-eval", baseline, ssti_probe,
                    "both {{7*7}}->49 and {{7*'7'}}->7777777 evaluated — direct template execution evidence",
                    "confirmed", ep.method, ep.path))
            elif ssti_evals == 1 and ssti_probe is not None:
                findings.append(_detection(
                    "ssti", param, "GET", "template-eval", baseline, ssti_probe,
                    "single template expression evaluated; needs a second probe to confirm",
                    "potential", ep.method, ep.path))

    return findings
