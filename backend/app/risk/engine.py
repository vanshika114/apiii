"""Finding model helpers, deduplication, and scan comparison.

Severity ordering is used for sorting and comparison. Confidence describes
how certain we are that the issue is real; finding *status* is the analyst's
workflow state and is never changed by the engine.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITY_ORDER)}

CONFIDENCE_LEVELS = ["confirmed", "potential", "informational"]
FINDING_STATUSES = [
    "confirmed",
    "potential",
    "informational",
    "false_positive",
    "accepted_risk",
]

# OWASP API Security Top 10 (2023) labels used across checks.
OWASP = {
    "BOLA": "API1:2023 Broken Object Level Authorization",
    "BFLA": "API5:2023 Broken Function Level Authorization",
    "AUTH": "API2:2023 Broken Authentication",
    "INJECTION": "API8:2023 Security Misconfiguration / Injection",
    "CONFIG": "API8:2023 Security Misconfiguration",
    "RATE_LIMIT": "API4:2023 Unrestricted Resource Consumption",
    "INVENTORY": "API9:2023 Improper Inventory Management",
    "CONSUMPTION": "API10:2023 Unsafe Consumption of APIs",
    "VALIDATION": "API3:2023 Broken Object Property Level Authorization",
}


@dataclass
class FindingDraft:
    """A finding produced by a check, before persistence."""

    title: str
    category: str
    severity: str
    confidence: str
    check_id: str
    explanation: str = ""
    impact: str = ""
    remediation: str = ""
    owasp: str = ""
    endpoint_method: str | None = None
    endpoint_path: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    fingerprint_extra: str = ""

    def fingerprint(self) -> str:
        """Stable dedup key: same check + endpoint + variant collapses."""
        raw = "|".join(
            [
                self.check_id,
                self.endpoint_method or "",
                self.endpoint_path or "",
                self.fingerprint_extra,
            ]
        )
        return hashlib.sha1(raw.encode("utf-8")).hexdigest()


def severity_rank(severity: str) -> int:
    return SEVERITY_RANK.get(severity.lower(), len(SEVERITY_ORDER))


def sort_findings(findings: list[Any]) -> list[Any]:
    """Sort findings by severity (critical first), then title."""
    return sorted(
        findings,
        key=lambda f: (severity_rank(getattr(f, "severity", "info")), getattr(f, "title", "")),
    )


def compare_scans(
    previous: list[dict[str, Any]], current: list[dict[str, Any]]
) -> dict[str, Any]:
    """Compare two scans' findings by fingerprint.

    ``previous``/``current`` are lists of dicts with at least ``fingerprint``
    and ``severity``. Returns new, resolved, and persistent findings plus a
    severity summary for each side.
    """

    def _index(items: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        return {item["fingerprint"]: item for item in items}

    prev = _index(previous)
    curr = _index(current)

    new = [curr[k] for k in curr if k not in prev]
    resolved = [prev[k] for k in prev if k not in curr]
    persistent = [curr[k] for k in curr if k in prev]

    def _severity_counts(items: list[dict[str, Any]]) -> dict[str, int]:
        counts = {name: 0 for name in SEVERITY_ORDER}
        for item in items:
            sev = str(item.get("severity", "info")).lower()
            counts[sev if sev in counts else "info"] += 1
        return counts

    return {
        "new_findings": new,
        "resolved_findings": resolved,
        "persistent_findings": persistent,
        "previous_severity": _severity_counts(previous),
        "current_severity": _severity_counts(current),
        "previous_total": len(previous),
        "current_total": len(current),
    }
