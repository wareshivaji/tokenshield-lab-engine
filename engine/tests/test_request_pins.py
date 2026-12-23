"""The exact request the lab sends on the two surfaces customers use most.

Chat Completions and Responses with an API key worked before the 2026-12-23
changes and must keep working byte for byte. These pin what reaches the wire -
method, URL, every header and the body bytes - for both credential schemes,
buffered and streamed, so a change to the transport, the surface table or the
scenario bodies that alters a request shows up here first.

`requests.request` is replaced by a recorder; nothing leaves the process.
"""
import json

import pytest

from engine.prompts import build_prompt_body
from engine.cases import PROMPT_CASES
from engine.scenario_bodies import SCENARIO_BODIES, resolve_body
from engine.surfaces import surface_by_id
from engine.tests import _fakes
from engine.transport import Transport

CHAT_BODY = {"model": "bedrock-nova-micro",
             "messages": [{"role": "user", "content": "Reply with exactly: pong"}],
             "max_tokens": 16}
RESPONSES_BODY = {"model": "bedrock-nova-micro", "input": "Reply with exactly: pong",
                  "max_output_tokens": 32}

BASE_HEADERS = {"Accept": "application/json", "User-Agent": "tokenshield-lab/0.1.0",
                "Content-Type": "application/json"}
AUTH = {"bearer": {"Authorization": "Bearer " + _fakes.KEY},
        "x-api-key": {"x-api-key": _fakes.KEY}}


def wire(body):
    return json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


@pytest.mark.parametrize("scheme", ["bearer", "x-api-key"])
@pytest.mark.parametrize("surface_id,path,body,answer", [
    ("chat.completions", "/v1/chat/completions", CHAT_BODY, _fakes.CHAT_OK),
    ("responses", "/v1/responses", RESPONSES_BODY, _fakes.RESPONSES_OK),
])
def test_a_buffered_call_sends_exactly_this(monkeypatch, scheme, surface_id, path, body, answer):
    gateway = _fakes.install(monkeypatch, _fakes.FakeResponse(200, answer, _fakes.OK_HEADERS))
    t = Transport(_fakes.PROFILE, key_alias="K", secret=_fakes.KEY, scheme=scheme)
    ex = t.call(surface_by_id(surface_id), body)

    assert len(gateway.calls) == 1
    sent = gateway.calls[0]
    assert sent["method"] == "POST"
    assert sent["url"] == "http://gateway.test" + path
    assert sent["headers"] == dict(BASE_HEADERS, **AUTH[scheme])
    assert sent["data"] == wire(body)
    assert sent["kwargs"]["allow_redirects"] is False

    # And the record says what was sent, with the key masked rather than gone.
    assert ex["authScheme"] == scheme
    assert ex["keyAlias"] == "K"
    assert ex["request"]["path"] == path
    assert ex["request"]["body"] == body
    assert _fakes.KEY not in json.dumps(ex)
    assert ex["verdict"]["kind"] == "ok"


@pytest.mark.parametrize("scheme", ["bearer", "x-api-key"])
@pytest.mark.parametrize("surface_id,path,body", [
    ("chat.completions", "/v1/chat/completions", dict(CHAT_BODY, stream=True)),
    ("responses", "/v1/responses", dict(RESPONSES_BODY, stream=True)),
])
def test_a_streamed_call_sends_exactly_this(monkeypatch, scheme, surface_id, path, body):
    stream = _fakes.sse({"choices": [{"index": 0, "delta": {"content": "pong"}}]}, "[DONE]")
    gateway = _fakes.install(monkeypatch, _fakes.FakeResponse(
        200, headers={"Content-Type": "text/event-stream"}, reads=_fakes.split_reads(stream)))
    spec = surface_by_id(surface_id)
    Transport(_fakes.PROFILE, key_alias="K", secret=_fakes.KEY, scheme=scheme).stream(
        spec["id"], spec["method"], spec["path"], body=body)

    sent = gateway.calls[0]
    assert sent["method"] == "POST"
    assert sent["url"] == "http://gateway.test" + path
    assert sent["headers"] == dict(BASE_HEADERS, Accept="text/event-stream", **AUTH[scheme])
    assert sent["data"] == wire(body)


def test_messages_goes_to_its_own_path_with_the_same_credential_headers(monkeypatch):
    """The raw client adds `anthropic-version: 2023-06-01` on Messages only,
    as every Claude client does. The gateway would fill in the same default
    (forwardAnthropicHeaders, internal/proxy/messages.go:753), so this changes
    nothing on its side; chat and responses never get the header (pinned in
    test_transport.py)."""
    gateway = _fakes.install(monkeypatch, _fakes.FakeResponse(200, _fakes.MESSAGES_OK,
                                                              _fakes.OK_HEADERS))
    body = {"model": "claude-haiku-4-5", "max_tokens": 16,
            "messages": [{"role": "user", "content": "Reply with exactly: pong"}]}
    Transport(_fakes.PROFILE, secret=_fakes.KEY, scheme="x-api-key").call(
        surface_by_id("messages"), body)
    sent = gateway.calls[0]
    assert sent["url"] == "http://gateway.test/v1/messages"
    assert sent["headers"] == dict(BASE_HEADERS, **{"anthropic-version": "2023-06-01"},
                                   **AUTH["x-api-key"])
    assert sent["data"] == wire(body)


# ── the bodies the suites build, pinned ────────────────────────────────────


def test_the_chat_and_responses_scenario_bodies_are_unchanged():
    """The scenario bodies for the two protected surfaces, as they were before
    the Messages suite was added. A regenerated body file that changed one of
    these would change a request customers' traffic is compared against."""
    m = "test-model"
    assert resolve_body(SCENARIO_BODIES["chat-basic"]["body"], m, "e") == dict(
        CHAT_BODY, model=m)
    assert resolve_body(SCENARIO_BODIES["responses-basic"]["body"], m, "e") == dict(
        RESPONSES_BODY, model=m)
    assert resolve_body(SCENARIO_BODIES["auth-401"]["body"], m, "e") == dict(CHAT_BODY, model=m)
    assert SCENARIO_BODIES["auth-401"]["unauthenticated"] is True


def test_the_prompt_lab_bodies_are_unchanged():
    smoke = next(c for c in PROMPT_CASES if c["id"] == "smoke")
    chat = build_prompt_body("chat.completions", smoke, "m")
    assert set(chat) == {"model", "messages", "max_tokens"}
    assert chat["messages"][-1] == {"role": "user", "content": smoke["prompt"]}
    responses = build_prompt_body("responses", smoke, "m")
    assert set(responses) == {"model", "input", "max_output_tokens"}
    assert responses["input"][-1] == {"type": "message", "role": "user",
                                      "content": [{"type": "input_text", "text": smoke["prompt"]}]}
