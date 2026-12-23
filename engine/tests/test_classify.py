"""The classifier's ambiguous cases.

These are the ones where the status alone is not enough, and they are exactly
where a from-memory port of this logic went wrong in eleven places when it was
written for Go earlier in the project. Each test names the ambiguity rather than
just asserting a value.
"""
from engine.classify import classify, detect_envelope, normalize_error


def openai_err(message, **fields):
    return {"error": dict({"message": message}, **fields)}


# ── envelopes: a finding in their own right ────────────────────────────────


def test_the_three_envelopes_are_distinguished():
    assert detect_envelope(openai_err("x")) == "openai"
    assert detect_envelope({"type": "error", "error": {"message": "x"}}) == "anthropic"
    # FINDINGS F-1 / LM-1: the shape no OpenAI SDK can parse.
    assert detect_envelope({"error": "rate limit exceeded"}) == "flat"
    assert detect_envelope({"ok": True}) == "none"
    assert detect_envelope("not a dict") == "none"


def test_in_the_flat_shape_the_token_is_the_code_not_the_message():
    """`{"error":"guardrail_violation"}` carries a machine-readable token, not
    prose. Mapping it to `message` would lose the only thing worth matching on."""
    err = normalize_error({"error": "guardrail_violation"})
    assert err["code"] == "guardrail_violation"


# ── the guardrail ordering, which is the load-bearing one ──────────────────


def test_a_guardrail_block_is_a_400_and_beats_the_generic_branch():
    """A guardrail block arrives as 400 with a flat envelope. If the marker is
    not checked BEFORE the status branches, every block reads as a malformed
    request and the reader goes looking for a bug in their own payload."""
    v = classify(400, {}, {"error": "guardrail_violation", "guardrailName": "pii"})
    assert v["kind"] == "guardrail"
    assert 'Blocked by guardrail "pii"' == v["detail"]


def test_a_guardrail_block_without_a_name_still_classifies():
    v = classify(400, {}, {"error": "guardrail_violation"})
    assert v["kind"] == "guardrail"
    assert v["detail"] == "Blocked by content guardrails"


# ── two different 429s ─────────────────────────────────────────────────────


def test_a_budget_429_is_not_a_rate_limit():
    v = classify(429, {}, openai_err("Spend cap hit", type="insufficient_quota",
                                     budget_name="monthly"))
    assert v["kind"] == "budget"
    assert '("monthly")' in v["detail"]


def test_an_rpm_429_is_not_a_budget_and_carries_the_retry_hint():
    v = classify(429, {"retry-after": "30"}, {"error": "rate limit exceeded"})
    assert v["kind"] == "ratelimit"
    assert "retry after 30s" in v["detail"]


# ── four different 403s ────────────────────────────────────────────────────


def test_model_denied_403():
    v = classify(403, {}, openai_err("nope", code="model_not_allowed_for_key"))
    assert v["kind"] == "model-denied"


def test_no_credential_403():
    v = classify(403, {}, openai_err("nope", code="no_credential_for_provider"))
    assert v["kind"] == "no-credential"


def test_ip_blocked_403():
    # The real body, from internal/ipallow/middleware.go denyResponse: flat.
    v = classify(403, {}, {"error": "ip_not_allowed", "message": "Your IP address is not allowed"})
    assert v["kind"] == "ip-blocked"
    assert v["envelope"] == "flat"
    assert v["detail"] == "Your IP address is not allowed"


def test_ip_is_matched_on_the_code_not_on_two_letters_of_prose():
    """The old test was `"ip" in haystack`, which also matched "relationship",
    "description" and "tip" - any 403 whose message contained them was
    labelled an IP block."""
    v = classify(403, {}, openai_err("Not permitted by this relationship", code="something_new"))
    assert v["kind"] == "unknown"


def test_tool_policy_403():
    v = classify(403, {}, openai_err("tool blocked by policy"))
    assert v["kind"] == "tool-policy"


def test_an_unexplained_403_is_unknown_not_auth():
    """`unknown`, deliberately. An unexplained 403 is not evidence of an auth
    problem, and calling it one sends the reader to the wrong place. The Go port
    got this wrong."""
    v = classify(403, {}, {})
    assert v["kind"] == "unknown"
    assert v["detail"] == "Forbidden (unclassified)"


# ── the rest ───────────────────────────────────────────────────────────────


def test_success_records_the_status_as_the_detail():
    v = classify(200, {}, {"ok": True})
    assert v == {"kind": "ok", "envelope": "none", "detail": "200"}


def test_a_transport_error_short_circuits_everything():
    v = classify(0, {}, None, transport_error="Connection refused")
    assert v["kind"] == "transport-error"
    assert v["detail"] == "Connection refused"


def test_code_and_type_ride_along_when_present():
    v = classify(401, {}, openai_err("bad key", code="invalid_api_key",
                                     type="authentication_error"))
    assert v["kind"] == "auth"
    assert v["code"] == "invalid_api_key"
    assert v["type"] == "authentication_error"


def test_statuses_fall_through_in_the_right_order():
    assert classify(404, {}, {})["kind"] == "not-found"
    assert classify(500, {}, {})["kind"] == "server-error"
    assert classify(418, {}, {})["kind"] == "bad-request"
    assert classify(302, {}, {})["kind"] == "unknown"
