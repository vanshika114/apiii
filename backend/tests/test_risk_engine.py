"""Tests for the risk intelligence engine: dedup, severity, comparison."""

from app.risk.engine import FindingDraft, compare_scans, severity_rank, sort_findings


def _draft(**kw) -> FindingDraft:
    base = dict(
        title="t", category="c", severity="low", confidence="potential",
        check_id="check.x",
    )
    base.update(kw)
    return FindingDraft(**base)


def test_fingerprint_stable_and_scoped() -> None:
    a = _draft(endpoint_method="GET", endpoint_path="/x")
    b = _draft(endpoint_method="GET", endpoint_path="/x")
    c = _draft(endpoint_method="GET", endpoint_path="/y")
    assert a.fingerprint() == b.fingerprint()
    assert a.fingerprint() != c.fingerprint()


def test_severity_rank_ordering() -> None:
    assert severity_rank("critical") < severity_rank("high") < severity_rank("info")


def test_sort_findings() -> None:
    class F:
        def __init__(self, s, t):
            self.severity, self.title = s, t
    sorted_ = sort_findings([F("info", "b"), F("critical", "a"), F("low", "c")])
    assert [f.severity for f in sorted_] == ["critical", "low", "info"]


def test_dedup_keeps_highest_severity() -> None:
    from app.scanner.engine import _deduplicate

    drafts = [
        _draft(severity="low", title="dup"),
        _draft(severity="high", title="dup"),
        _draft(severity="medium", endpoint_path="/other"),
    ]
    out = _deduplicate(drafts)
    assert len(out) == 2
    assert any(d.severity == "high" for d in out)


def test_compare_scans() -> None:
    prev = [
        {"fingerprint": "a", "severity": "high", "title": "old"},
        {"fingerprint": "b", "severity": "low", "title": "fixed"},
    ]
    curr = [
        {"fingerprint": "a", "severity": "high", "title": "old"},
        {"fingerprint": "c", "severity": "critical", "title": "new"},
    ]
    result = compare_scans(prev, curr)
    assert [f["fingerprint"] for f in result["new_findings"]] == ["c"]
    assert [f["fingerprint"] for f in result["resolved_findings"]] == ["b"]
    assert [f["fingerprint"] for f in result["persistent_findings"]] == ["a"]
    assert result["current_severity"]["critical"] == 1
    assert result["previous_total"] == 2
    assert result["current_total"] == 2
