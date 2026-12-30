"""Credential redaction for scan configuration serialization.

``test_accounts`` tokens and ``auth_token`` are required at scan runtime but
must never appear in API responses, reports, or logs. The stored scan config
is left intact; redaction happens at serialization boundaries.
"""

from __future__ import annotations

import copy
from typing import Any

REDACTED = "***REDACTED***"


def redact_scan_config(config: dict[str, Any] | None) -> dict[str, Any]:
    """Return a copy of a scan config with credential values masked."""
    if not config:
        return {}
    out = copy.deepcopy(config)
    accounts = out.get("test_accounts")
    if isinstance(accounts, dict):
        masked: dict[str, Any] = {}
        for label, value in accounts.items():
            if isinstance(value, dict):
                masked[label] = {**value, "token": REDACTED}
            else:
                masked[label] = REDACTED
        out["test_accounts"] = masked
    if out.get("auth_token"):
        out["auth_token"] = REDACTED
    return out
