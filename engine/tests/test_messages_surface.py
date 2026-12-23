"""The Anthropic Messages surface, end to end against a recorded gateway.

`/v1/messages` came back into scope on 2026-12-23. These run the real
transport, classifier, SSE parser and scenario evaluator against answers
recorded from the gateway's own source (see `_fakes.py`), so nothing here
reaches a network.

The last test holds the Python and TypeScript surface tables together: the web
renders the TypeScript one and the engine serves this one, and a surface that
exists on one side only is a tab that 400s.
"""
import json
import pathlib
import re

import pytest

from engine.classify import reclassify_stream_exchange
from engine.probe import exchange_from_attempt
from engine.scenario_bodies import SCENARIO_BODIES, SUITE_ORDER, resolve_body
from engine.scenarios import evaluate_scenario
from engine.surfaces import (ANTHROPIC_SDK_SURFACES, CLIENT_MODES, OPENAI_SDK_SURFACES,
                             STREAMABLE, SURFACES, is_streamable, read_output, read_usage,
                             sdk_modes_for, surface_by_id)
from engine.tests import _fakes
from engine.transport import Transport

MESSAGES = surface_by_id("messages")


def test_messages_is_a_surface_with_its_own_family():
    assert MESSAGES == {
        "id": "messages", "label": "Anthropic Messages", "path": "/v1/messages",
        "method": "POST", "family": "anthropic", "needsModel": True,
        "docs": "What Claude Code, Claude Desktop and the Anthropic SDK send. "
                "Claude models only.",
    }
    assert is_streamable(MESSAGES)


def test_the_anthropic_sdk_is_offered_on_messages_and_only_there():
    assert sdk_modes_for("messages") == ["raw", "anthropic-sdk", "anthropic-python"]
    assert sdk_modes_for("mcp.servers") == ["raw"]


def test_chat_and_responses_offer_the_docs_clients_in_the_docs_order():
    # cloudgov-ui models/model-samples.ts: CLIENTS for chat completions,
    # CLIENTS_FOR.responses for responses. `raw` first, as the lab's baseline.
    assert sdk_modes_for("chat.completions") == [
        "raw", "openai-python", "langchain", "openai-sdk", "curl", "requests",
        "langgraph", "llamaindex", "go-openai", "litellm", "crewai", "openai-agents"]
    assert sdk_modes_for("responses") == ["raw", "openai-python", "openai-sdk", "curl",
                                          "requests"]


def test_every_client_offered_has_a_runner():
    """Once both runner modules exist: a client the UI offers that no runner
    takes would only ever answer 503."""
    frameworks = pytest.importorskip("engine.frameworks")
    cliclients = pytest.importorskip("engine.cliclients")
    import engine.app as app
    runners = (set(app.PYTHON_SDK_SCHEME) | set(app.NODE_SDK_PACKAGES)
               | set(frameworks.FRAMEWORK_MODES) | set(cliclients.CLI_MODES))
    offered = {mode for modes in CLIENT_MODES.values() for mode in modes}
    assert offered == runners


def test_output_is_read_from_text_blocks_with_the_stop_reason():
    assert read_output("messages", _fakes.MESSAGES_OK) == {"text": "pong",
                                                           "finishReason": "end_turn"}


def test_a_tool_only_turn_says_so_instead_of_showing_nothing():
    body = {"content": [{"type": "tool_use", "id": "t", "name": "get_weather", "input": {}}],
            "stop_reason": "tool_use"}
    assert read_output("messages", body) == {"note": "1 tool_use block(s), no text.",
                                             "finishReason": "tool_use"}


def test_usage_is_input_and_output_tokens():
    usage = read_usage(_fakes.MESSAGES_OK)
    assert (usage["input"], usage["output"], usage["total"]) == (12, 4, 16)


# ── one call, through the real transport ───────────────────────────────────


def test_a_buffered_call_is_ok_and_readable(monkeypatch):
    gateway = _fakes.install(monkeypatch, _fakes.FakeResponse(
        200, _fakes.MESSAGES_OK, dict(_fakes.OK_HEADERS, **{"X-Key-Budget-Limit": "5.00",
                                                            "X-Key-Budget-Spend": "0.01"})))
    t = Transport(_fakes.PROFILE, key_alias="K", secret=_fakes.KEY, scheme="x-api-key")
    ex = t.call(MESSAGES, resolve_body(SCENARIO_BODIES["messages-basic"]["body"], "claude-haiku-4-5", "e"))

    assert gateway.calls[0]["url"] == "http://gateway.test/v1/messages"
    assert ex["verdict"]["kind"] == "ok"
    assert ex["gateway"]["requestId"] == "req-123"
    assert ex["gateway"]["budget"] == {"key": {"limit": 5, "spend": 0.01}}
    assert read_output("messages", ex["response"]["body"])["text"] == "pong"


@pytest.mark.parametrize("status,body,kind,envelope", [
    (401, _fakes.MISSING_KEY_401, "auth", "openai"),
    (400, _fakes.MESSAGES_UNKNOWN_MODEL_400, "bad-request", "anthropic"),
    (403, _fakes.MESSAGES_KEY_GATE_403, "model-denied", "anthropic"),
])
def test_errors_are_classified_in_whichever_envelope_arrived(monkeypatch, status, body, kind,
                                                            envelope):
    _fakes.install(monkeypatch, _fakes.FakeResponse(status, body, {"Content-Type": "application/json"}))
    ex = Transport(_fakes.PROFILE, secret=_fakes.KEY).call(MESSAGES, {"model": "m"})
    assert ex["verdict"]["kind"] == kind
    assert ex["verdict"]["envelope"] == envelope


def test_a_stream_is_parsed_into_anthropic_events(monkeypatch):
    _fakes.install(monkeypatch, _fakes.FakeResponse(
        200, headers={"Content-Type": "text/event-stream", "X-Request-ID": "req-9"},
        reads=_fakes.split_reads(_fakes.MESSAGES_STREAM)))
    seen = []
    ex = Transport(_fakes.PROFILE, secret=_fakes.KEY).stream(
        "messages", "POST", "/v1/messages", body={"model": "m", "stream": True},
        on_chunk=seen.append)
    ex = reclassify_stream_exchange(ex)

    events = [c.get("event") for c in ex["response"]["chunks"]]
    assert events == ["message_start", "content_block_start", "ping", "content_block_delta",
                      "content_block_delta", "content_block_stop", "message_delta",
                      "message_stop"]
    assert len(seen) == len(events)
    text = "".join(c["parsed"]["delta"]["text"] for c in ex["response"]["chunks"]
                   if c.get("event") == "content_block_delta")
    assert text == "pong"
    assert ex["verdict"]["kind"] == "ok"
    assert ex["gateway"]["requestId"] == "req-9"


def test_a_stream_that_ends_on_an_error_event_is_not_ok(monkeypatch):
    broken = _fakes.MESSAGES_STREAM.split("event: content_block_stop")[0] + _fakes.sse(
        ("error", {"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}}))
    _fakes.install(monkeypatch, _fakes.FakeResponse(
        200, headers={"Content-Type": "text/event-stream"}, reads=_fakes.split_reads(broken)))
    ex = reclassify_stream_exchange(Transport(_fakes.PROFILE, secret=_fakes.KEY).stream(
        "messages", "POST", "/v1/messages", body={"model": "m", "stream": True}))
    assert ex["verdict"]["kind"] == "server-error"
    assert ex["verdict"]["envelope"] == "anthropic"
    assert ex["verdict"]["detail"] == "Stream broke after it started: Overloaded"


def test_a_refused_stream_is_read_as_the_json_it_is(monkeypatch):
    """A rejection answers JSON even when a stream was asked for."""
    _fakes.install(monkeypatch, _fakes.FakeResponse(
        400, _fakes.MESSAGES_UNKNOWN_MODEL_400, {"Content-Type": "application/json"}))
    ex = reclassify_stream_exchange(Transport(_fakes.PROFILE, secret=_fakes.KEY).stream(
        "messages", "POST", "/v1/messages", body={"model": "nope", "stream": True}))
    assert ex["verdict"]["kind"] == "bad-request"
    assert ex["verdict"]["envelope"] == "anthropic"


# ── the scenarios, judged against recorded answers ─────────────────────────


def run_scenario(monkeypatch, scenario_id, response, secret=_fakes.KEY):
    _fakes.install(monkeypatch, response)
    sc = dict(SCENARIO_BODIES[scenario_id], title="T")
    unauth = sc.get("unauthenticated") is True
    t = Transport(_fakes.PROFILE, key_alias=None if unauth else "K",
                  secret=None if unauth else secret, scheme="none" if unauth else "bearer")
    surface = surface_by_id(sc["surface"])
    ex = t.call(surface, resolve_body(sc["body"], "claude-haiku-4-5", "embed"))
    return evaluate_scenario(sc, sc["suiteId"], ex, "Recorded")


def test_the_messages_suite_is_in_order():
    assert SUITE_ORDER["messages"] == ["messages-auth-401", "messages-unknown-model",
                                       "messages-basic"]
    assert SUITE_ORDER["surfaces"][-1] == "responses-smart-router"


def test_messages_auth_401_reports_the_envelope_landmine(monkeypatch):
    out = run_scenario(monkeypatch, "messages-auth-401", _fakes.FakeResponse(
        401, _fakes.MISSING_KEY_401, {"Content-Type": "application/json"}))
    assert out["outcome"] == "landmine-present"
    assert out["landmine"] == "F-18"


def test_messages_auth_401_reports_a_change_once_the_envelope_is_fixed(monkeypatch):
    fixed = {"type": "error", "error": {"type": "authentication_error",
                                        "message": "missing api key"}}
    out = run_scenario(monkeypatch, "messages-auth-401", _fakes.FakeResponse(
        401, fixed, {"Content-Type": "application/json"}))
    assert out["outcome"] == "landmine-changed"


@pytest.mark.parametrize("status,body", [
    (400, _fakes.MESSAGES_UNKNOWN_MODEL_400),
    (403, _fakes.MESSAGES_KEY_GATE_403),
])
def test_messages_unknown_model_passes_either_way_the_gateway_refuses(monkeypatch, status, body):
    out = run_scenario(monkeypatch, "messages-unknown-model", _fakes.FakeResponse(
        status, body, {"Content-Type": "application/json"}))
    assert out["outcome"] == "pass", out["failures"]


def test_messages_basic_passes_on_a_real_shaped_answer(monkeypatch):
    out = run_scenario(monkeypatch, "messages-basic", _fakes.FakeResponse(
        200, _fakes.MESSAGES_OK, _fakes.OK_HEADERS))
    assert out["outcome"] == "pass", out["failures"]


def test_messages_basic_fails_on_a_chat_shaped_answer(monkeypatch):
    """The point of the shape checks: a 200 in the wrong shape is not a pass."""
    out = run_scenario(monkeypatch, "messages-basic", _fakes.FakeResponse(
        200, _fakes.CHAT_OK, _fakes.OK_HEADERS))
    assert out["outcome"] == "fail"
    assert "missing content.0.text" in out["failures"]


def test_responses_does_not_route_the_smart_router(monkeypatch):
    out = run_scenario(monkeypatch, "responses-smart-router", _fakes.FakeResponse(
        404, _fakes.RESPONSES_ROUTER_404, {"Content-Type": "application/json"}))
    assert out["outcome"] == "pass", out["failures"]


def test_responses_smart_router_flags_a_change_if_responses_starts_routing(monkeypatch):
    out = run_scenario(monkeypatch, "responses-smart-router", _fakes.FakeResponse(
        200, _fakes.RESPONSES_OK, _fakes.OK_HEADERS))
    assert out["outcome"] == "fail"


# ── the Anthropic SDK through the probe ────────────────────────────────────


def test_an_anthropic_sdk_attempt_records_x_api_key_not_bearer():
    """The Anthropic SDK sends `x-api-key`. Recording it as `bearer` - the
    only value this field could take before - would misstate the request."""
    attempt = {
        "surface": "messages", "mode": "anthropic-sdk", "method": "POST",
        "url": "http://gateway.test/v1/messages",
        "requestHeaders": {"x-api-key": "cg-ak-FAKE…ABCD", "anthropic-version": "2023-06-01"},
        "body": {"model": "m", "max_tokens": 16, "messages": []},
        "status": 200, "statusText": "OK", "responseHeaders": {"x-request-id": "r"},
        "responseBodyText": json.dumps(_fakes.MESSAGES_OK),
        "startedAt": "2026-12-23T00:00:00.000Z", "ttfbMs": 1, "totalMs": 2,
    }
    ex = exchange_from_attempt(attempt, _fakes.PROFILE, "K", _fakes.KEY)
    assert ex["authScheme"] == "x-api-key"
    assert ex["mode"] == "anthropic-sdk"
    assert ex["verdict"]["kind"] == "ok"
    openai_attempt = dict(attempt, requestHeaders={"authorization": "Bearer cg-ak-FAKE…ABCD"})
    assert exchange_from_attempt(openai_attempt, _fakes.PROFILE, "K", _fakes.KEY)["authScheme"] \
        == "bearer"


# ── the two surface tables agree ───────────────────────────────────────────

_TS_SURFACES = (pathlib.Path(__file__).resolve().parents[3]
                / "tokenshield-client-sdk" / "packages" / "client" / "src" / "surfaces.ts")
_FIELD = re.compile(r"""(\w+):\s*('(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"|true|false)""")


def _ts_string(token):
    if token in ("true", "false"):
        return token == "true"
    inner = token[1:-1]
    return inner.replace("\\'", "'").replace('\\"', '"')


def _ts_specs(source):
    """Every `{ id: ..., ... sample: ... }` literal, as a dict of its fields."""
    specs = []
    for block in re.findall(r"\{\s*\n\s*id: '[^']+',(?:.|\n)*?\n\s*sample:", source):
        fields = {name: _ts_string(value) for name, value in _FIELD.findall(block)
                  if name in ("id", "label", "path", "method", "family", "needsModel", "docs")}
        specs.append(fields)
    return specs


@pytest.mark.skipif(not _TS_SURFACES.exists(), reason="client-sdk checkout not beside this repo")
def test_the_python_and_typescript_surface_tables_match():
    source = _TS_SURFACES.read_text(encoding="utf-8")
    assert _ts_specs(source) == SURFACES

    streamable = re.search(r"const STREAMABLE = new Set\(\[([^\]]*)\]\)", source).group(1)
    assert set(re.findall(r"'([^']+)'", streamable)) == set(STREAMABLE)
    openai = re.search(r"OPENAI_SDK_SURFACES = \[([^\]]*)\]", source).group(1)
    assert tuple(re.findall(r"'([^']+)'", openai)) == OPENAI_SDK_SURFACES
    anthropic = re.search(r"ANTHROPIC_SDK_SURFACES: readonly string\[\] = \[([^\]]*)\]",
                          source).group(1)
    assert tuple(re.findall(r"'([^']+)'", anthropic)) == ANTHROPIC_SDK_SURFACES

    # The same clients per surface, in the same order, so the UI never offers a
    # client the engine would refuse.
    block = re.search(r"CLIENT_MODES: [^=]*= \{(.*?)\n\};", source, re.S).group(1)
    ts_modes = {key: tuple(re.findall(r"'([^']+)'", modes))
                for key, modes in re.findall(r"'?([\w.]+)'?: \[([^\]]*)\]", block)}
    assert ts_modes == CLIENT_MODES


@pytest.mark.skipif(not _TS_SURFACES.exists(), reason="client-sdk checkout not beside this repo")
def test_the_ui_knows_which_clients_do_not_stream():
    frameworks = pytest.importorskip("engine.frameworks")
    cliclients = pytest.importorskip("engine.cliclients")
    source = _TS_SURFACES.read_text(encoding="utf-8")
    listed = re.search(r"NO_STREAM_MODES: [^=]*= \[([^\]]*)\]", source).group(1)
    assert set(re.findall(r"'([^']+)'", listed)) == (
        set(frameworks.NO_STREAM_MODES) | set(cliclients.NO_STREAM_MODES))
