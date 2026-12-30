"""Generate JSON, HTML, and PDF reports from scan + findings data.

PDF output uses a small self-contained writer (no external dependency) that
emits a valid multi-page text PDF.
"""

from __future__ import annotations

import base64
import json
from datetime import datetime, timezone
from typing import Any

from app.security.redaction import redact_scan_config

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def _severity_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        sev = str(f.get("severity", "info")).lower()
        counts[sev if sev in counts else "info"] += 1
    return counts


def _finding_dict(f: Any) -> dict[str, Any]:
    """Serialize a Finding ORM object (or dict) to a report-friendly dict."""
    if isinstance(f, dict):
        return f
    ep = getattr(f, "endpoint", None)
    return {
        "id": f.id,
        "title": f.title,
        "category": f.category,
        "owasp": f.owasp,
        "severity": f.severity,
        "confidence": f.confidence,
        "status": f.status,
        "check_id": f.check_id,
        "endpoint": (
            {"method": ep.method, "path": ep.path} if ep is not None else None
        ),
        "evidence": f.evidence or {},
        "explanation": f.explanation,
        "impact": f.impact,
        "remediation": f.remediation,
        "created_at": f.created_at.isoformat() if f.created_at else None,
    }


def build_report_data(
    scan: Any,
    target: Any,
    endpoints: list[Any],
    findings: list[Any],
    *,
    include_evidence: bool = True,
) -> dict[str, Any]:
    """Structured report payload shared by all output formats."""
    finding_dicts = [_finding_dict(f) for f in findings]
    severity = _severity_counts(finding_dicts)
    confirmed = sum(1 for f in finding_dicts if f["confidence"] == "confirmed")

    summary = (
        f"Assessment of {target.name} ({target.base_url}) discovered "
        f"{len(endpoints)} endpoint(s) and {len(finding_dicts)} finding(s): "
        f"{severity['critical']} critical, {severity['high']} high, "
        f"{severity['medium']} medium, {severity['low']} low, "
        f"{severity['info']} informational. {confirmed} finding(s) were "
        "confirmed by active verification."
    )

    return {
        "report": "API Sentinel Security Assessment",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scan": {
            "id": scan.id,
            "kind": scan.kind,
            "status": scan.status,
            "started_at": scan.started_at.isoformat() if scan.started_at else None,
            "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
            "config": redact_scan_config(scan.config or {}),
        },
        "target": {
            "id": target.id,
            "name": target.name,
            "base_url": target.base_url,
            "target_type": target.target_type,
        },
        "spec_info": getattr(scan, "spec_info", None) or {},
        "summary": {
            "text": summary,
            "endpoints_discovered": len(endpoints),
            "findings_total": len(finding_dicts),
            "by_severity": severity,
            "confirmed_count": confirmed,
        },
        "endpoints": [
            {
                "method": e.method,
                "path": e.path,
                "operation_id": e.operation_id,
                "summary": e.summary,
                "requires_auth": e.requires_auth,
            }
            for e in endpoints
        ],
        "findings": [
            {k: v for k, v in f.items() if include_evidence or k != "evidence"}
            for f in finding_dicts
        ],
    }


def to_json(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2, default=str)


def to_html(data: dict[str, Any]) -> str:
    """Render a self-contained HTML report (no external assets)."""
    sev_color = {
        "critical": "#7f1d1d",
        "high": "#b91c1c",
        "medium": "#b45309",
        "low": "#1d4ed8",
        "info": "#475569",
    }
    rows = []
    for f in data["findings"]:
        ep = f.get("endpoint") or {}
        ep_str = f"{ep.get('method', '')} {ep.get('path', '')}" if ep else "—"
        color = sev_color.get(f["severity"], "#475569")
        rows.append(
            f"""<tr>
<td><span style="color:{color};font-weight:600">{f['severity'].upper()}</span></td>
<td>{_esc(f['title'])}</td>
<td>{_esc(ep_str)}</td>
<td>{_esc(f.get('owasp') or '')}</td>
<td>{_esc(f.get('confidence') or '')}</td>
<td>{_esc(f.get('status') or '')}</td>
</tr>
<tr><td colspan="6" style="padding:0 12px 16px">
<div><strong>Explanation:</strong> {_esc(f.get('explanation') or '')}</div>
<div><strong>Impact:</strong> {_esc(f.get('impact') or '')}</div>
<div><strong>Remediation:</strong> {_esc(f.get('remediation') or '')}</div>
{f"<pre style='background:#0f172a;color:#cbd5e1;padding:8px;border-radius:6px;overflow:auto'>{_esc(json.dumps(f.get('evidence') or {}, indent=2))}</pre>" if f.get('evidence') else ""}
</td></tr>"""
        )
    findings_table = (
        "<table border='1' cellspacing='0' cellpadding='8' "
        "style='border-collapse:collapse;width:100%;font-family:Segoe UI,Arial,sans-serif;font-size:13px'>"
        "<thead><tr style='background:#0f172a;color:#e2e8f0'>"
        "<th>Severity</th><th>Finding</th><th>Endpoint</th><th>OWASP</th><th>Confidence</th><th>Status</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>"
        if rows
        else "<p>No findings.</p>"
    )

    ep_rows = "".join(
        f"<tr><td>{e['method']}</td><td>{_esc(e['path'])}</td><td>{_esc(e.get('summary') or '')}</td><td>{'yes' if e['requires_auth'] else 'no'}</td></tr>"
        for e in data["endpoints"]
    )

    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>API Sentinel Report — Scan {data['scan']['id']}</title></head>
<body style="font-family:Segoe UI,Arial,sans-serif;color:#0f172a;max-width:1100px;margin:24px auto;padding:0 16px">
<h1>API Sentinel — Security Assessment Report</h1>
<p><strong>Target:</strong> {_esc(data['target']['name'])} ({_esc(data['target']['base_url'])})<br>
<strong>Scan:</strong> #{data['scan']['id']} ({_esc(data['scan']['status'])}) ·
<strong>Generated:</strong> {_esc(data['generated_at'])}</p>
<h2>Executive Summary</h2>
<p>{_esc(data['summary']['text'])}</p>
<h2>Findings ({data['summary']['findings_total']})</h2>
{findings_table}
<h2>Endpoint Inventory ({data['summary']['endpoints_discovered']})</h2>
<table border='1' cellspacing='0' cellpadding='8' style='border-collapse:collapse;width:100%;font-size:13px'>
<thead><tr style='background:#0f172a;color:#e2e8f0'><th>Method</th><th>Path</th><th>Summary</th><th>Auth</th></tr></thead>
<tbody>{ep_rows}</tbody></table>
<p style='color:#64748b;font-size:12px'>Generated by API Sentinel. Findings marked
"potential" require manual verification; "confirmed" findings were verified
during the scan.</p>
</body></html>"""


def _esc(text: Any) -> str:
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


# ---------------------------------------------------------------------------
# Minimal PDF writer (Helvetica text, multi-page)
# ---------------------------------------------------------------------------


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _sanitize_pdf_text(text: str) -> str:
    """PDFDocEncoding-safe subset: keep ASCII printable, map the rest."""
    out = []
    for ch in text:
        code = ord(ch)
        if 32 <= code <= 126:
            out.append(ch)
        elif ch in "\n\r\t":
            out.append(" ")
        else:
            out.append("?")
    return "".join(out)


def to_pdf(data: dict[str, Any]) -> bytes:
    """Render the report data as a simple valid PDF document."""
    lines: list[str] = []
    lines.append("API SENTINEL - SECURITY ASSESSMENT REPORT")
    lines.append("")
    lines.append(f"Target: {data['target']['name']} ({data['target']['base_url']})")
    lines.append(f"Scan #{data['scan']['id']} - status: {data['scan']['status']}")
    lines.append(f"Generated: {data['generated_at']}")
    lines.append("")
    lines.append("EXECUTIVE SUMMARY")
    lines.append(_sanitize_pdf_text(data["summary"]["text"]))
    lines.append("")
    lines.append(
        f"Findings: {data['summary']['findings_total']} total | "
        + " | ".join(f"{k}: {v}" for k, v in data["summary"]["by_severity"].items())
    )
    lines.append("")
    lines.append("FINDINGS")
    for f in data["findings"]:
        ep = f.get("endpoint") or {}
        ep_str = f"{ep.get('method', '')} {ep.get('path', '')}".strip() or "-"
        lines.append(f"[{f['severity'].upper()}] {f['title']}")
        lines.append(f"  Endpoint: {ep_str} | OWASP: {f.get('owasp') or '-'} | "
                     f"Confidence: {f.get('confidence')} | Status: {f.get('status')}")
        if f.get("explanation"):
            lines.append(f"  {f['explanation']}")
        if f.get("remediation"):
            lines.append(f"  Remediation: {f['remediation']}")
        lines.append("")
    if not data["findings"]:
        lines.append("No findings.")

    # Wrap lines to ~95 chars and paginate (50 lines/page).
    pages: list[list[str]] = [[]]
    for raw in lines:
        text = _sanitize_pdf_text(str(raw))
        while len(text) > 95:
            pages[-1].append(text[:95])
            text = "    " + text[95:]
        pages[-1].append(text)
        if len(pages[-1]) >= 50:
            pages.append([])

    # Build PDF objects.
    objects: list[bytes] = []

    def add(obj: bytes) -> int:
        objects.append(obj)
        return len(objects)

    catalog_id = add(b"")  # placeholder, filled later
    pages_id = add(b"")
    font_id = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    page_ids: list[int] = []
    content_ids: list[int] = []

    for page_lines in pages:
        stream_lines = ["BT", "/F1 10 Tf", "50 780 Td", "14 TL"]
        for ln in page_lines:
            stream_lines.append(f"({_pdf_escape(ln)}) Tj T*")
        stream_lines.append("ET")
        stream = "\n".join(stream_lines).encode("latin-1", "replace")
        content_ids.append(add(b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream"))
        page_ids.append(
            add(
                b"<< /Type /Page /Parent %d 0 R /MediaBox [0 0 612 792] "
                b"/Resources << /Font << /F1 %d 0 R >> >> /Contents %d 0 R >>"
                % (pages_id, font_id, content_ids[-1])
            )
        )

    kids = b" ".join(b"%d 0 R" % pid for pid in page_ids)
    objects[pages_id - 1] = b"<< /Type /Pages /Kids [%s] /Count %d >>" % (kids, len(page_ids))
    objects[catalog_id - 1] = b"<< /Type /Catalog /Pages %d 0 R >>" % pages_id

    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for i, obj in enumerate(objects, start=1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i + obj + b"\nendobj\n"
    xref_pos = len(out)
    out += b"xref\n0 %d\n" % (len(objects) + 1)
    out += b"0000000000 65535 f \n"
    for off in offsets[1:]:
        out += b"%010d 00000 n \n" % off
    out += b"trailer\n<< /Size %d /Root %d 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (
        len(objects) + 1, catalog_id, xref_pos
    )
    return bytes(out)


def render_report(data: dict[str, Any], fmt: str) -> tuple[bytes, str, str]:
    """Return (content_bytes, media_type, filename_suffix)."""
    if fmt == "json":
        return to_json(data).encode("utf-8"), "application/json", "json"
    if fmt == "html":
        return to_html(data).encode("utf-8"), "text/html", "html"
    if fmt == "pdf":
        return to_pdf(data), "application/pdf", "pdf"
    raise ValueError(f"Unsupported report format: {fmt}")


def encode_for_storage(content: bytes, fmt: str) -> str:
    """Store report content as text; binary formats are base64-encoded."""
    if fmt == "pdf":
        return base64.b64encode(content).decode("ascii")
    return content.decode("utf-8")


def decode_from_storage(content: str, fmt: str) -> bytes:
    if fmt == "pdf":
        return base64.b64decode(content)
    return content.encode("utf-8")
