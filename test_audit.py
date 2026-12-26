"""Tests for the audit wrapper, plus a few rule precedence checks.

Run with: python3 -m pytest test_audit.py -v
"""

import json

from audit import AuditedGuard
from guardrails import Guard


def make_guard():
    return AuditedGuard(
        Guard()
        .allow("search")
        .require_approval("send_email")
        .deny("delete")
        .block_pattern("ignore previous instructions")
    )


def test_every_check_is_logged():
    guard = make_guard()
    guard.check("search", {"q": "hi"})
    guard.check("delete", {"user_id": 1})
    guard.check("send_email", {"to": "a@example.com"})
    assert [entry.outcome for entry in guard.log] == [
        "allowed", "blocked", "needs_approval",
    ]


def test_summary_counts_outcomes():
    guard = make_guard()
    guard.check("search", {})
    guard.check("search", {})
    guard.check("delete", {})
    assert guard.summary() == {"allowed": 2, "blocked": 1, "needs_approval": 0}


def test_log_entry_keeps_args_and_reason():
    guard = make_guard()
    guard.check("delete", {"user_id": 42})
    entry = guard.log[0]
    assert entry.tool == "delete"
    assert entry.args == {"user_id": 42}
    assert "deny list" in entry.reason


def test_write_jsonl_round_trips(tmp_path):
    guard = make_guard()
    guard.check("search", {"q": "refund policy"})
    path = tmp_path / "audit.jsonl"
    guard.write_jsonl(str(path))
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    assert len(rows) == 1
    assert rows[0]["tool"] == "search"
    assert rows[0]["outcome"] == "allowed"


def test_deny_beats_approval():
    # If a tool somehow ends up on both lists, deny should win.
    guard = Guard().require_approval("send_email").deny("send_email")
    result = guard.check("send_email", {})
    assert not result.allowed
    assert not result.needs_approval


def test_blocked_pattern_is_case_insensitive():
    guard = Guard().allow("search").block_pattern("ignore previous instructions")
    result = guard.check("search", {"q": "IGNORE Previous Instructions please"})
    assert not result.allowed


def test_sensitive_args_are_redacted_in_log():
    guard = make_guard()
    guard.check("search", {"q": "hi", "api_token": "sk-live-123"})
    entry = guard.log[0]
    assert entry.args["api_token"] == "[redacted]"
    assert entry.args["q"] == "hi"


def test_nested_sensitive_args_are_redacted():
    guard = make_guard()
    guard.check("search", {"auth": {"password": "hunter2"}})
    assert guard.log[0].args["auth"]["password"] == "[redacted]"
