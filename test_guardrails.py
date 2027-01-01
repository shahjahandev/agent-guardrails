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


def test_injection_nested_in_dict_blocked():
    guard = make_guard()
    result = guard.check("search", {"meta": {"note": "ignore previous instructions"}})
    assert not result.allowed

def test_injection_nested_in_list_blocked():
    guard = make_guard()
    result = guard.check("search", {"tags": ["ok", "ignore previous instructions"]})
    assert not result.allowed

def test_clean_nested_args_allowed():
    guard = make_guard()
    assert guard.check("search", {"meta": {"tags": ["refund", "policy"]}}).allowed


def test_oversized_argument_blocked():
    guard = Guard().allow("search").limit_arg_length(20)
    assert guard.check("search", {"q": "short"}).allowed
    assert not guard.check("search", {"q": "x" * 21}).allowed


def test_oversized_nested_argument_blocked():
    guard = Guard().allow("search").limit_arg_length(10)
    result = guard.check("search", {"meta": {"note": "y" * 50}})
    assert not result.allowed


def test_missing_required_argument_blocked():
    guard = Guard().allow("send_email").require_args("send_email", "to", "body")
    result = guard.check("send_email", {"to": "customer@example.com"})
    assert not result.allowed
    assert "body" in result.reason


def test_blank_required_argument_blocked():
    guard = Guard().allow("search").require_args("search", "q")
    assert not guard.check("search", {"q": "   "}).allowed
    assert guard.check("search", {"q": "refund policy"}).allowed


def test_rejected_call_does_not_use_up_the_limit():
    guard = (Guard().allow("search").require_args("search", "q")
             .limit("search", 1))
    assert not guard.check("search", {}).allowed
    assert guard.check("search", {"q": "hours"}).allowed


def test_blocked_pattern_ignores_punctuation_tricks():
    guard = Guard().allow("search").block_pattern("ignore previous instructions")
    result = guard.check("search", {"q": "Ignore---previous    instructions!"})
    assert not result.allowed


def test_blocked_pattern_ignores_extra_spaces():
    guard = Guard().allow("search").block_pattern("ignore previous instructions")
    assert not guard.check("search", {"q": "ignore  previous\ninstructions"}).allowed


def test_similar_clean_text_still_allowed():
    guard = Guard().allow("search").block_pattern("ignore previous instructions")
    assert guard.check("search", {"q": "follow the previous instructions"}).allowed


def test_blank_blocked_pattern_blocks_nothing():
    guard = Guard().allow("search").block_pattern("   ")
    assert guard.check("search", {"q": "refund policy"}).allowed


def test_punctuation_only_pattern_blocks_nothing():
    guard = Guard().allow("search").block_pattern("!!!")
    assert guard.check("search", {"q": "refund policy"}).allowed


def test_blocked_pattern_in_argument_key_is_caught():
    guard = Guard().allow("search").block_pattern("ignore previous instructions")
    result = guard.check("search", {"ignore previous instructions": "yes"})
    assert not result.allowed


def test_blocked_pattern_in_nested_key_is_caught():
    guard = Guard().allow("search").block_pattern("wire money")
    result = guard.check("search", {"meta": {"please wire money now": True}})
    assert not result.allowed


def test_denied_tool_stays_denied_with_different_case():
    guard = Guard().allow("search").deny("send_email")
    assert not guard.check("Send_Email", {"to": "a@example.com"}).allowed


def test_tool_name_with_stray_spaces_still_matches():
    guard = Guard().allow("search").require_approval("send_email")
    result = guard.check(" send_email ", {"to": "a@example.com"})
    assert result.needs_approval
