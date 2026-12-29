"""Tests for report generation (JSON, HTML, PDF)."""

import base64
import json
from types import SimpleNamespace

from app.reporting import service


def _data() -> dict:
    finding = SimpleNamespace(
        id="abc123",
        title="Test <finding> & \"quotes\"",
        category="authorization",
        owasp="API1:2023",
        severity="high",
        confidence="confirmed",
        status="confirmed",
        check_id="http.bola",
        evidence={"status": 200},
        explanation="Cross-account access.",
        impact="Data exposure.",
        remediation="Check ownership.",
        created_at=None,
        endpoint=SimpleNamespace(method="GET", path="/users/{id}"),
    )
    scan = SimpleNamespace(id=7, kind="assessment", status="completed",
                           started_at=None, finished_at=None, config={})
    target = SimpleNamespace(id=1, name="Lab", base_url="http://127.0.0.1:8001", target_type="lab")
    endpoint = SimpleNamespace(method="GET", path="/users/{id}", operation_id="",
                               summary="Get user", requires_auth=True)
    return service.build_report_data(scan, target, [endpoint], [finding])


def test_json_report() -> None:
    data = _data()
    content, media, suffix = service.render_report(data, "json")
    assert media == "application/json"
    parsed = json.loads(content)
    assert parsed["summary"]["findings_total"] == 1
    assert parsed["findings"][0]["severity"] == "high"


def test_html_report_escapes_content() -> None:
    data = _data()
    content, media, _ = service.render_report(data, "html")
    html = content.decode()
    assert media == "text/html"
    assert "Test &lt;finding&gt;" in html
    assert "<finding>" not in html
    assert "API1:2023" in html


def test_pdf_report_is_valid_pdf() -> None:
    data = _data()
    content, media, _ = service.render_report(data, "pdf")
    assert media == "application/pdf"
    assert content.startswith(b"%PDF-1.4")
    assert b"startxref" in content and b"%%EOF" in content


def test_pdf_storage_roundtrip() -> None:
    raw = b"%PDF-fake"
    stored = service.encode_for_storage(raw, "pdf")
    assert base64.b64decode(stored) == raw
    assert service.decode_from_storage(stored, "pdf") == raw
    assert service.decode_from_storage("hello", "json") == b"hello"
