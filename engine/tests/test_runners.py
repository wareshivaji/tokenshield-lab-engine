"""The evaluator branches that decide whether a run is readable.

The body builders are gated by parity scripts and the happy paths by live runs.
These cover the judgement calls - the places where a plausible-looking
implementation gives a wrong answer that reads like a real result.
"""
from engine.prompts import (build_prompt_body, compare_prompt_outcomes,
                            evaluate_prompt_outcome, summarise_prompt_result)
from engine.scenarios import evaluate_scenario, value_at_path


def exchange(status=200, body=None, transport_error=None, verdict="ok", envelope="none"):
    ex = {
        "id": "e1",
        "verdict": {"kind": verdict, "envelope": envelope, "detail": ""},
        "timings": {"startedAt": "t", "ttfbMs": 1.0, "totalMs": 2.0},
    }
    if transport_error is not None:
        ex["transportError"] = transport_error
    else:
        ex["response"] = {"status": status, "headers": {}, "body": body, "bodyText": ""}
    return ex


def chat(text=None, tool_calls=None):
    msg = {"content": text}
    if tool_calls is not None:
        msg["tool_calls"] = tool_calls
    return {"choices": [{"message": msg, "finish_reason": "stop"}]}


# ── the body builder's one asymmetry ───────────────────────────────────────


def test_the_weather_tool_takes_a_different_shape_per_surface():
    """Chat nests the tool under `function`; Responses puts the fields at the
    top level. A client reusing the chat shape on Responses declares a tool
    whose name the gateway cannot see."""
    case = {"id": "c", "prompt": "p", "maxTokens": 8, "tools": "weather", "mcpMode": "none"}
    chat_body = build_prompt_body("chat.completions", case, "M")
    resp_body = build_prompt_body("responses", case, "M")
    assert chat_body["tools"][0]["function"]["name"] == "get_weather"
    assert resp_body["tools"][0]["name"] == "get_weather"
    assert "function" not in resp_body["tools"][0]


def test_key_driven_mcp_declares_nothing():
    """The entitlement on the key is the trigger. Declaring a block here would
    test the strip instead of the brokering."""
    case = {"id": "c", "prompt": "p", "maxTokens": 8, "tools": "none", "mcpMode": "key-driven"}
    body = build_prompt_body("chat.completions", case, "M", mcp_server_url="http://x/mcp")
    assert "tools" not in body


def test_declared_mcp_adds_the_block():
    case = {"id": "c", "prompt": "p", "maxTokens": 8, "tools": "none", "mcpMode": "declared"}
    body = build_prompt_body("chat.completions", case, "M", mcp_server_url="http://x/mcp")
    assert body["tools"][0]["type"] == "mcp"
    assert body["tools"][0]["server_url"] == "http://x/mcp"


def test_responses_uses_the_explicit_message_item_not_the_shorthand():
    """FINDINGS F-2: the gateway drops the shorthand {role, content} once tool
    items are present. Using one form here and another elsewhere would make
    results incomparable."""
    case = {"id": "c", "prompt": "p", "maxTokens": 8, "tools": "none", "mcpMode": "none"}
    body = build_prompt_body("responses", case, "M")
    assert body["input"][0]["type"] == "message"
    assert body["input"][0]["content"][0]["type"] == "input_text"


# ── judging a prompt answer ────────────────────────────────────────────────


def test_a_refusal_case_is_checked_on_status_and_nothing_else():
    """Running content checks against a refusal body reports the same defect
    several times over and buries the one that matters."""
    case = {"id": "c", "title": "T", "prompt": "p", "maxTokens": 8,
            "expect": {"refusedWith": [400, 403], "mentions": ["never-appears"]}}
    out = evaluate_prompt_outcome("chat.completions", case, exchange(status=403, body={}))
    assert out["ok"] is True
    assert out["failures"] == []


def test_a_200_where_a_refusal_was_expected_says_why_that_is_worse():
    case = {"id": "c", "title": "T", "prompt": "p", "maxTokens": 8,
            "expect": {"refusedWith": [400]}}
    out = evaluate_prompt_outcome("chat.completions", case, exchange(status=200, body=chat("hi")))
    assert out["ok"] is False
    assert "the worse outcome" in out["failures"][0]


def test_withholds_cannot_pass_when_no_listing_was_emitted():
    """A withheld tool must be absent from a listing that EXISTS. With no
    listing there is nothing to be absent from, and calling that a pass would
    report "blocked" for any response that never listed anything."""
    case = {"id": "c", "title": "T", "prompt": "p", "maxTokens": 8,
            "expect": {"withholdsTool": "hf_fs"}}
    out = evaluate_prompt_outcome("responses", case, exchange(body={"output": []}))
    assert out["ok"] is False
    assert "no mcp_list_tools item was emitted" in out["failures"][0]


def test_withholds_passes_when_the_listing_exists_and_omits_the_tool():
    case = {"id": "c", "title": "T", "prompt": "p", "maxTokens": 8,
            "expect": {"withholdsTool": "hf_fs"}}
    body = {"output": [{"type": "mcp_list_tools", "server_label": "S",
                        "tools": [{"name": "allowed", "description": "d", "input_schema": {}}]}]}
    out = evaluate_prompt_outcome("responses", case, exchange(body=body))
    assert out["ok"] is True


def test_json_mode_tolerates_a_code_fence():
    """The check is whether JSON is RECOVERABLE, not whether the model obeyed a
    "no code fence" instruction - that is model behaviour, not the gateway."""
    case = {"id": "c", "title": "T", "prompt": "p", "maxTokens": 8,
            "expect": {"jsonParses": True}}
    fenced = evaluate_prompt_outcome("chat.completions", case,
                                     exchange(body=chat('```json\n{"a":1}\n```')))
    assert fenced["ok"] is True
    broken = evaluate_prompt_outcome("chat.completions", case, exchange(body=chat("not json")))
    assert broken["ok"] is False


def test_a_transport_error_short_circuits_the_content_checks():
    case = {"id": "c", "title": "T", "prompt": "p", "maxTokens": 8,
            "expect": {"nonEmpty": True, "mentions": ["x"]}}
    out = evaluate_prompt_outcome("chat.completions", case,
                                  exchange(transport_error="refused"))
    assert out["failures"] == ["transport: refused"]


# ── comparing surfaces ─────────────────────────────────────────────────────


def test_comparison_survives_a_payload_missing_a_field():
    """These outcomes arrive over SSE as plain JSON, so an older or partial
    payload can be missing a field entirely. Crashing the comparison would lose
    every result in the run."""
    a = {"surface": "chat.completions", "ok": True, "text": "x"}
    b = {"surface": "responses", "ok": True, "text": "x"}
    assert compare_prompt_outcomes([a, b])["agrees"] is True


def test_one_surface_answering_and_the_other_not_is_a_difference():
    a = {"surface": "chat.completions", "ok": True, "text": "x", "toolCalls": [],
         "brokeredCalls": []}
    b = {"surface": "responses", "ok": True, "text": "   ", "toolCalls": [], "brokeredCalls": []}
    out = compare_prompt_outcomes([a, b])
    assert out["agrees"] is False
    assert "one surface answered and the other did not" in out["differences"][0]


def test_agreement_is_only_required_when_the_case_asks_for_it():
    ok = {"surface": "chat.completions", "ok": True, "text": "a", "toolCalls": [],
          "brokeredCalls": [], "failures": []}
    other = {"surface": "responses", "ok": True, "text": "", "toolCalls": [],
             "brokeredCalls": [], "failures": []}
    case = {"id": "c", "title": "T", "expect": {}}
    assert summarise_prompt_result(case, [ok, other])["ok"] is True
    strict = {"id": "c", "title": "T", "expect": {"agreesAcrossSurfaces": True}}
    assert summarise_prompt_result(strict, [ok, other])["ok"] is False


# ── scenario paths ─────────────────────────────────────────────────────────


def test_value_at_path_walks_arrays_and_returns_none_off_the_end():
    body = {"output": [{"content": [{"text": "hi"}]}]}
    assert value_at_path(body, "output.0.content.0.text") == "hi"
    assert value_at_path(body, "output.5.text") is None
    assert value_at_path(body, "output.x") is None
    assert value_at_path(None, "a") is None


def test_body_path_true_means_present_not_equal_to_true():
    """A field whose real value is `false` still counts as present. Treating
    `true` as an equality check would fail on every falsy-but-present field."""
    sc = {"id": "s", "title": "T", "expect": {"bodyPath": {"flag": True}}}
    ok = evaluate_scenario(sc, "suite", exchange(body={"flag": False}), "P")
    assert ok["outcome"] == "pass"
    missing = evaluate_scenario(sc, "suite", exchange(body={}), "P")
    assert missing["outcome"] == "fail"


def test_a_401_makes_a_landmine_inconclusive_rather_than_changed():
    """Running a suite where the key is not valid turns every request into a
    401. Without this guard each landmine reports `landmine-changed`, which
    reads as "the bug may be fixed here". It is not - nothing was measured."""
    sc = {"id": "s", "title": "T", "landmine": "known", "expect": {"status": 400}}
    out = evaluate_scenario(sc, "suite", exchange(status=401, verdict="auth"), "P")
    assert out["outcome"] == "inconclusive"


def test_a_scenario_that_expects_auth_is_exempt_from_the_guard():
    """For that one the 401 IS the answer rather than an obstacle."""
    sc = {"id": "s", "title": "T", "expect": {"status": 401, "verdict": "auth"}}
    out = evaluate_scenario(sc, "suite", exchange(status=401, verdict="auth"), "P")
    assert out["outcome"] == "pass"


def test_reference_defaults_to_measured_the_weakest_claim():
    sc = {"id": "s", "title": "T", "expect": {"status": 200}}
    assert evaluate_scenario(sc, "suite", exchange(), "P")["reference"] == "measured"
