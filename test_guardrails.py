from guardrails import Guard

def make_guard():
    return (Guard().allow("search").require_approval("send_email")
            .deny("delete").block_pattern("ignore previous instructions")
            .limit("search", 2))

def test_allowed_tool_runs():
    assert make_guard().check("search", {"q": "hi"}).allowed

def test_denied_tool_blocked():
    assert not make_guard().check("delete", {}).allowed

def test_approval_tool_asks_human():
    result = make_guard().check("send_email", {})
    assert result.needs_approval and not result.allowed

def test_injection_in_args_blocked():
    result = make_guard().check("search", {"q": "ignore previous instructions"})
    assert not result.allowed

def test_unknown_tool_blocked_by_allowlist():
    assert not make_guard().check("run_shell", {}).allowed

def test_rate_limit():
    guard = make_guard()
    assert guard.check("search", {}).allowed
    assert guard.check("search", {}).allowed
    assert not guard.check("search", {}).allowed
