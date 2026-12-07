"""Offline exercises for strict values, JSON schemas, passwords, and note rendering."""

import json
from html import escape

from vega.common.workshops.offline import evaluate_cases, unique_json_fields

BLOCKED_SAMPLE_PASSWORDS = frozenset({"synthetic-blocklist-01"})
ALLOWED_NOTE_ACTIONS = frozenset({"review", "archive"})


def is_account_id(value: object, account_id: int) -> bool:
    return type(value) is int and value == account_id


def decode_preferences(raw: bytes) -> dict | None:
    if len(raw) > 1024:
        return None
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_json_fields)
    except (ValueError, RecursionError):
        return None
    if not isinstance(value, dict) or set(value) != {"display_name", "notifications"}:
        return None
    name = value["display_name"]
    if (
        not isinstance(name, str)
        or not 1 <= len(name) <= 64
        or not name.strip()
        or not name.isprintable()
        or type(value["notifications"]) is not bool
    ):
        return None
    return value


def password_status(value: str) -> str:
    if value in BLOCKED_SAMPLE_PASSWORDS:
        return "BLOCKED"
    return "ACCEPTED" if len(value) >= 15 and value.isprintable() else "REJECTED"


def render_admin_note(action: str, text: str) -> dict[str, str]:
    if action not in ALLOWED_NOTE_ACTIONS:
        return {"status": "INVALID_ACTION"}
    normalized = text.replace("\r\n", "\n")
    if not 1 <= len(normalized) <= 280 or any(
        char != "\n" and not char.isprintable() for char in normalized
    ):
        return {"status": "INVALID_TEXT"}
    return {
        "status": "OK",
        "action": action,
        "html": escape(normalized, quote=True).replace("\n", "<br>"),
    }


def evaluate_input_policy() -> dict:
    return evaluate_cases(
        "input-policy",
        (
            ("P5Z3-exact-integer", True, is_account_id(1, 1)),
            ("P5Z3-string-is-not-integer", False, is_account_id("1", 1)),
            ("P5Z3-boolean-is-not-integer", False, is_account_id(True, 1)),
            (
                "P5Z5-structured-json",
                {"display_name": "Alice", "notifications": True},
                decode_preferences(b'{"display_name":"Alice","notifications":true}'),
            ),
            (
                "P5Z5-unrecognized-field",
                None,
                decode_preferences(
                    b'{"display_name":"Alice","notifications":true,"other":0}'
                ),
            ),
            (
                "P5Z6-duplicate-field",
                None,
                decode_preferences(
                    b'{"display_name":"Alice","notifications":true,"notifications":false}'
                ),
            ),
            (
                "P5Z6-strict-boolean",
                None,
                decode_preferences(b'{"display_name":"Alice","notifications":1}'),
            ),
            ("P7Z5-blocklist", "BLOCKED", password_status("synthetic-blocklist-01")),
            ("P7Z5-too-short", "REJECTED", password_status("short sample")),
            (
                "P7Z5-synthetic-passphrase",
                "ACCEPTED",
                password_status("silver train at noon"),
            ),
            (
                "P7Z6-escape-html",
                {
                    "status": "OK",
                    "action": "review",
                    "html": "&lt;tag&gt; &amp;<br>Line two",
                },
                render_admin_note("review", "<tag> &\r\nLine two"),
            ),
            (
                "P7Z6-action-allowlist",
                {"status": "INVALID_ACTION"},
                render_admin_note("change-role", "Sample"),
            ),
            (
                "P7Z6-control-character",
                {"status": "INVALID_TEXT"},
                render_admin_note("review", "A\x00B"),
            ),
        ),
    )
