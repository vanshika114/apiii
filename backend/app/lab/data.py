"""Synthetic users, credentials, and tokens for the vulnerable lab."""

from __future__ import annotations

# Passwords are stored in plaintext ONLY inside this lab so the broken-auth
# and secure-auth demonstrations stay easy to follow. Never copy this
# pattern into real code — see docs/VULNERABILITIES.md.
LAB_PASSWORDS = {
    "alice": "alice-pass",
    "bob": "bob-pass",
    "admin": "admin-pass",
}

LAB_USERS = {
    1: {
        "id": 1,
        "username": "alice",
        "email": "alice@example.test",
        "role": "user",
        "phone": "+1-555-0101",
        "token": "lab-token-alice",
    },
    2: {
        "id": 2,
        "username": "bob",
        "email": "bob@example.test",
        "role": "user",
        "phone": "+1-555-0102",
        "token": "lab-token-bob",
    },
    3: {
        "id": 3,
        "username": "admin",
        "email": "admin@example.test",
        "role": "admin",
        "phone": "+1-555-0199",
        "token": "lab-token-admin",
    },
}

TOKENS = {u["token"]: u for u in LAB_USERS.values()}
USERNAME_TO_ID = {u["username"]: u["id"] for u in LAB_USERS.values()}

# In-memory item store for the mass-assignment demo.
LAB_ITEMS: list[dict] = []
_item_seq = 0


def next_item_id() -> int:
    global _item_seq
    _item_seq += 1
    return _item_seq


def reset_state() -> None:
    """Reset mutable lab state (used by tests)."""
    global _item_seq
    LAB_ITEMS.clear()
    _item_seq = 0
