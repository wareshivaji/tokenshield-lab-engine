"""Reading the CURRENT gateway's answers: headers, error codes, stream failures.

Each fixture is the gateway's own shape, with the source file it came from, as
read on 2026-12-23. When the gateway changes one of these, the fixture here is
what should change first.
"""
import pytest

from engine.classify import (VERDICT_LABELS, classify, classify_stream,
                             reclassify_stream_exchange, stream_error)
from engine.signal import parse_budget, parse_gateway_signal


def openai_err(message, code, type_="permission_error"):
    """apierror.SendError's envelope (internal/apierror/openai.go)."""
    return {"error": {"message": message, "type": type_, "param": None, "code": code}}


# ── headers ────────────────────────────────────────────────────────────────


def test_x_budget_is_the_org_scope_not_a_request_scope():
    """internal/budget/middleware.go:245-256 sets X-Budget-* from the ORG
    budgets. The lab used to file it under "request", a scope that does not
    exist."""
    budget = parse_budget({"x-budget-spend": "1.25", "x-budget-limit": "10.00"})
    assert budget == {"org": {"limit": 10, "spend": 1.25}}
    assert "request" not in budget


def test_every_budget_scope_is_read_in_the_order_the_gateway_checks_them():
    headers = {
        "x-budget-limit": "100.00", "x-budget-spend": "1.00",
        "x-team-budget-limit": "50.00", "x-team-budget-spend": "2.00",
        "x-team-budget-warning": "80%",
        "x-group-budget-limit": "40.00", "x-group-budget-spend": "3.00",
        "x-user-budget-limit": "30.00", "x-user-budget-spend": "4.00",
        "x-key-budget-limit": "20.00", "x-key-budget-spend": "5.00",
    }
    budget = parse_budget(headers)
    assert list(budget) == ["org", "team", "group", "user", "key"]
    assert budget["team"] == {"limit": 50, "spend": 2, "warning": "80%"}


def test_a_user_grant_breakdown_is_kept_with_the_user_scope():
    """:510-513 - base + granted = limit, and when the soonest grant expires.
    Sent only when a grant exists."""
    budget = parse_budget({
        "x-user-budget-limit": "150.00", "x-user-budget-spend": "12.50",
        "x-user-budget-base": "100.00", "x-user-budget-granted": "50.00",
        "x-user-budget-grant-expires": "2027-01-31T00:00:00Z",
    })
    assert budget["user"] == {"limit": 150, "spend": 12.5, "base": 100, "granted": 50,
                              "grantExpires": "2027-01-31T00:00:00Z"}


def test_a_grant_header_alone_does_not_invent_a_user_scope():
    assert parse_budget({"x-user-budget-base": "100.00"}) is None


def test_mcp_tool_counts_are_read_as_numbers():
    """internal/proxy/handler_mcp.go:258 - written only when a tool ran."""
    signal = parse_gateway_signal({"x-mcp-tool-calls": "3", "x-mcp-tool-errors": "1"})
    assert signal["mcpToolCalls"] == 3
    assert signal["mcpToolErrors"] == 1
    assert "mcpToolCalls" not in parse_gateway_signal({})


def test_retrieval_headers_are_read():
    """internal/proxy/vectorstore.go:261-264."""
    signal = parse_gateway_signal({
        "x-tokenshield-vector-stores": "vs_a, vs_b",
        "x-tokenshield-retrieved-chunks": "7",
        "x-tokenshield-retrieval-errors": "0",
    })
    assert signal["vectorStores"] == ["vs_a", "vs_b"]
    assert signal["retrievedChunks"] == 7
    assert signal["retrievalErrors"] == 0


def test_the_older_readings_are_unchanged():
    signal = parse_gateway_signal({
        "x-request-id": "req-1", "x-organization-id": "org-1", "x-should-retry": "false",
        "retry-after": "30", "x-tokenshield-guardrail-ms": "4", "mcp-session-id": "s-1",
    })
    assert signal == {"requestId": "req-1", "organizationId": "org-1", "shouldRetry": "false",
                      "mcpSessionId": "s-1", "retryAfterSeconds": 30, "guardrailMs": 4}


# ── guardrails ─────────────────────────────────────────────────────────────

#: internal/guardrail/middleware.go:131-138, an INPUT block.
INPUT_BLOCK = {
    "error": "guardrail_violation",
    "message": 'Request blocked by content guardrails. Guardrail "No PII" (PII Detection) '
               "found an email address in the latest message.",
    "guardrailName": "No PII",
    "guardrailType": "PII_DETECTION",
    "violations": [{"type": "pii", "rule": "email", "direction": "input", "detail": "x"}],
    "overheadMs": 3,
}
#: internal/guardrail/block_message.go OutputBlockBody - no overheadMs.
OUTPUT_BLOCK = {
    "error": "guardrail_violation",
    "message": 'Response blocked by content guardrails. Guardrail "No secrets" (Custom Code) '
               "found content it does not allow in the model's answer.",
    "guardrailName": "No secrets",
    "guardrailType": "CUSTOM_CODE",
    "violations": [{"type": "keyword", "rule": "r", "detail": "x"}],
}


def test_an_input_block_keeps_the_gateways_own_sentence_and_type():
    v = classify(400, {}, INPUT_BLOCK)
    assert v["kind"] == "guardrail"
    assert v["detail"] == INPUT_BLOCK["message"]
    assert v["guardrailName"] == "No PII"
    assert v["guardrailType"] == "PII_DETECTION"
    assert v["guardrailStage"] == "input"
    assert v["envelope"] == "flat"


def test_an_output_block_is_told_apart_from_an_input_block():
    """The model ran and was paid for; only its answer was withheld."""
    v = classify(400, {}, OUTPUT_BLOCK)
    assert v["kind"] == "guardrail"
    assert v["guardrailStage"] == "output"
    assert v["guardrailType"] == "CUSTOM_CODE"
    assert v["detail"].startswith("Response blocked")


def test_the_old_generic_sentence_still_falls_back_to_the_name():
    v = classify(400, {}, {"error": "guardrail_violation", "guardrailName": "pii",
                           "message": "Request blocked by content guardrails"})
    assert v["detail"] == 'Blocked by guardrail "pii"'
    assert v["guardrailStage"] == "input"


# ── codes, by status ───────────────────────────────────────────────────────


@pytest.mark.parametrize("code,message", [
    ("missing_api_key", "missing api key"),
    ("invalid_api_key", "invalid API key"),
    ("api_key_expired", "This API key has expired"),
    ("invalid_identity_token", "identity token was not accepted"),
    ("expired_key", "Token Expired"),
    ("federated_access_disabled", "federated identity is not configured for this gateway"),
])
def test_every_401_is_auth_and_keeps_its_code(code, message):
    v = classify(401, {}, openai_err(message, code, "authentication_error"))
    assert v["kind"] == "auth"
    assert v["code"] == code
    assert v["detail"] == message


@pytest.mark.parametrize("status,code,message", [
    (400, "ambiguous_credentials", "send either an API key or a workload identity token, not both"),
    (403, "key_owner_inactive", "This API key's owner has left your organization's directory."),
    (403, "jwt_key_mapping_required", "JWT Key Mapping: No registered mapping for x. Access denied."),
    (403, "ambiguous_jwt_key_mapping", "JWT Key Mapping: more than one equally specific mapping"),
    (403, "sso_policy_required", "Your organization has not assigned you an AI policy. Ask your admin."),
    (403, "sso_policy_unavailable", "Your AI policy is no longer available. Ask your admin."),
])
def test_identity_refusals_outside_401_are_auth(status, code, message):
    """A 400 or 403 here is still "this credential cannot be used" - not a
    malformed body and not an unexplained 403."""
    v = classify(status, {}, openai_err(message, code))
    assert v["kind"] == "auth"
    assert v["detail"] == message


@pytest.mark.parametrize("code,message", [
    ("model_not_allowed", "model not allowed for this organization: gpt-4o"),
    ("model_disabled_by_org", "This model has been disabled by your organization admin: gpt-4o"),
    ("gateway_disabled", "ai gateway is disabled for this organization"),
])
def test_org_settings_are_not_the_keys_allowlist(code, message):
    """internal/proxy/handler.go:571-600. Fixed in the org's settings, not on
    the key, so they must not read as `model-denied`."""
    v = classify(403, {}, openai_err(message, code))
    assert v["kind"] == "org-policy"
    assert v["detail"] == message
    assert VERDICT_LABELS["org-policy"] == "Organization policy"


def test_the_keys_own_model_gate_is_model_denied():
    v = classify(403, {}, openai_err("Model not allowed for this API key: gpt-4o",
                                     "model_not_allowed_for_key"))
    assert v["kind"] == "model-denied"


def test_an_alias_with_no_usable_target_is_model_denied_in_both_envelopes():
    """internal/alias/middleware.go:251-262."""
    msg = 'Model alias "fast" has no model this API key can use: a (not allowed)'
    assert classify(403, {}, openai_err(msg, "alias_no_usable_model"))["kind"] == "model-denied"
    anthropic = {"type": "error", "error": {"type": "permission_error", "message": msg}}
    v = classify(403, {}, anthropic)
    assert v["kind"] == "model-denied"
    assert v["envelope"] == "anthropic"


def test_a_key_with_no_budget_for_the_provider_is_no_credential():
    """internal/binding/middleware.go:143 - `provider_budget_missing`."""
    v = classify(403, {}, openai_err("This API key has no budget for the requested provider",
                                     "provider_budget_missing"))
    assert v["kind"] == "no-credential"


def test_a_direct_mcp_call_to_a_blocked_tool_is_tool_policy():
    """internal/proxy/handler_mcp.go:420, a flat body."""
    v = classify(403, {}, {"error": "this tool is blocked by your organization's policy"})
    assert v["kind"] == "tool-policy"


def test_model_not_found_and_routing_failures():
    v = classify(404, {}, openai_err("model is not available: smart-router",
                                     "model_not_found", "not_found_error"))
    assert v["kind"] == "not-found"
    v = classify(400, {}, openai_err("Smart routing could not select a model. Check the key's "
                                     "tier and default-model configuration.",
                                     "smart_routing_unresolved", "invalid_request_error"))
    assert v["kind"] == "bad-request"
    assert v["code"] == "smart_routing_unresolved"


@pytest.mark.parametrize("code,budget", [
    ("budget_exceeded", "Org monthly"),
    ("team_budget_exceeded", "Platform team"),
    ("group_budget_exceeded", "Data group"),
    ("user_budget_exceeded", None),
    ("key_budget_exceeded", None),
    ("no_budget", None),
])
def test_every_budget_429_is_a_budget(code, budget):
    body = {"error": {"message": "Budget limit has been reached", "type": "insufficient_quota",
                      "param": None, "code": code, "spend_usd": 10.5, "limit_usd": 10.0}}
    if budget:
        body["error"]["budget_name"] = budget
    v = classify(429, {"x-should-retry": "false"}, body)
    assert v["kind"] == "budget"
    if budget:
        assert v["detail"].endswith('("%s")' % budget)


def test_a_budget_429_on_messages_uses_billing_error():
    """internal/apierror/anthropic.go SendQuota."""
    body = {"type": "error", "error": {"type": "billing_error", "message": "User budget limit "
                                       "has been reached", "budget_name": "Platform team"}}
    v = classify(429, {}, body)
    assert v["kind"] == "budget"
    assert v["envelope"] == "anthropic"


@pytest.mark.parametrize("code,type_", [
    ("budget_store_unavailable", "insufficient_quota"),
    ("auth_provider_unavailable", "api_error"),
])
def test_a_store_outage_is_a_server_error_not_a_cap(code, type_):
    """503s that mean "a store the gateway depends on was down". Calling the
    first one a budget would send a reader to raise a limit that was never hit."""
    v = classify(503, {}, openai_err("Service Unavailable", code, type_))
    assert v["kind"] == "server-error"
    assert v["code"] == code


def test_auth_errors_on_messages_still_arrive_in_the_openai_envelope():
    """FINDINGS F-18. The auth middleware uses apierror.SendError on every path."""
    v = classify(401, {}, {"error": {"message": "missing api key", "type": "authentication_error",
                                     "param": None, "code": "missing_api_key"}})
    assert v["envelope"] == "openai"


# ── a stream that opened, then failed ──────────────────────────────────────


def frame(parsed, event=None, seq=0):
    f = {"seq": seq, "t": seq, "raw": "", "parsed": parsed}
    if event is not None:
        f["event"] = event
    return f


DONE = {"seq": 9, "t": 9, "raw": "[DONE]", "done": True}
CHAT_DELTA = frame({"choices": [{"index": 0, "delta": {"content": "po"}}]})


def test_a_clean_stream_is_still_ok():
    assert stream_error([CHAT_DELTA, DONE]) is None
    assert classify_stream(200, {}, [CHAT_DELTA, DONE])["kind"] == "ok"


def test_a_mid_stream_provider_failure_is_not_ok():
    """streaming.go:279 - `{"error":"stream_error","message":...}` then nothing."""
    chunks = [CHAT_DELTA, frame({"error": "stream_error", "message": "upstream reset"}, seq=1)]
    v = classify_stream(200, {}, chunks)
    assert v["kind"] == "server-error"
    assert v["envelope"] == "flat"
    assert v["code"] == "stream_error"
    assert v["detail"] == "Stream broke after it started: upstream reset"


def test_a_streamed_chat_output_block_is_a_guardrail_verdict():
    """streaming.go:37 - `data: {OutputBlockBody}` then `data: [DONE]`."""
    v = classify_stream(200, {}, [CHAT_DELTA, frame(OUTPUT_BLOCK, seq=1), DONE])
    assert v["kind"] == "guardrail"
    assert v["guardrailStage"] == "output"


def test_a_streamed_responses_output_block_arrives_under_event_error():
    """streaming_responses.go:175."""
    v = classify_stream(200, {}, [frame(OUTPUT_BLOCK, event="error")])
    assert v["kind"] == "guardrail"


def test_an_anthropic_error_event_keeps_its_envelope():
    """messages.go:833 writeSSEError."""
    body = {"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}}
    v = classify_stream(200, {}, [frame(body, event="error")])
    assert v["kind"] == "server-error"
    assert v["envelope"] == "anthropic"
    assert v["type"] == "overloaded_error"


def test_a_responses_failed_event_is_read():
    failed = {"type": "response.failed",
              "response": {"id": "r", "error": {"code": "server_error", "message": "boom"}}}
    v = classify_stream(200, {}, [frame(failed)])
    assert v["kind"] == "server-error"
    assert "boom" in v["detail"]


def test_mcp_tool_frames_are_not_mistaken_for_errors():
    """`mcp_tool_call` frames carry status "error" for a failed tool, but no
    top-level `error` key - the turn carries on, and so must the verdict."""
    tool = frame({"type": "mcp_tool_call", "tool": "t", "server": "s", "status": "error",
                  "result": "denied"})
    assert classify_stream(200, {}, [tool, CHAT_DELTA, DONE])["kind"] == "ok"


def test_reclassify_leaves_refusals_and_transport_errors_alone():
    refused = {"response": {"status": 401, "headers": {}, "body": MISSING},
               "verdict": {"kind": "auth", "envelope": "openai", "detail": "x"}}
    assert reclassify_stream_exchange(dict(refused))["verdict"]["kind"] == "auth"
    broken = {"transportError": "Stopped", "response": {"status": 0, "headers": {}, "chunks": []},
              "verdict": {"kind": "transport-error", "envelope": "none", "detail": "Stopped"}}
    assert reclassify_stream_exchange(dict(broken))["verdict"]["kind"] == "transport-error"


MISSING = {"error": {"message": "missing api key", "type": "authentication_error",
                     "param": None, "code": "missing_api_key"}}
