"""The official Python SDKs, driven by engine/pysdk.py.

Every call goes to a MockTransport: httpx for openai, httpx2 for anthropic
(the package anthropic 2.x is built on). No network and no real key. Every
case also feeds its attempts through `outcome_from_probe`, so the records are
proven to work with the engine's converter unchanged.
"""
import json
import sys
import time

import anthropic
import httpx
import httpx2
import openai
import pytest

from engine import pysdk
from engine.probe import ProbeUnavailable, outcome_from_probe
from engine.tests._fakes import (
    CHAT_OK, MESSAGES_OK, MESSAGES_STREAM, MISSING_KEY_401, OK_HEADERS, RESPONSES_OK, sse)

KEY = "cg-ak-FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEABCD"
MASKED = "cg-ak-FAKE…ABCD"
#: Stands in for a key in the engine's environment, which must never be sent.
ENV_KEY = "sk-ENVFAKEENVFAKEENVFAKEENVFAKE9999"
BASE = "https://gateway.test"
PROFILE = {"id": "test", "label": "Test gateway", "baseUrl": BASE}

CHAT_BODY = {"model": "m", "messages": [{"role": "user", "content": "ping"}]}
RESPONSES_BODY = {"model": "m", "input": "ping"}
MESSAGES_BODY = {"model": "m", "max_tokens": 16,
                 "messages": [{"role": "user", "content": "ping"}]}
SURFACES = {
    "chat.completions": ("openai-python", CHAT_BODY, CHAT_OK, "/v1/chat/completions"),
    "responses": ("openai-python", RESPONSES_BODY, RESPONSES_OK, "/v1/responses"),
    "messages": ("anthropic-python", MESSAGES_BODY, MESSAGES_OK, "/v1/messages"),
}

GUARDRAIL_400 = {"error": "guardrail_violation", "message": "Request blocked by guardrail",
                 "guardrailName": "pii"}
RATE_429 = {"error": {"message": "Rate limit exceeded", "type": "rate_limit_error",
                      "code": "rate_limit_exceeded"}}
SSE_HEADERS = {"Content-Type": "text/event-stream"}


def chunk(content, finish=None):
    return {"id": "c1", "object": "chat.completion.chunk", "created": 1, "model": "m",
            "choices": [{"index": 0, "delta": {"content": content}, "finish_reason": finish}]}


#: Answer for a handler that cannot connect.
REFUSED = object()


def gateway(sdk, *answers):
    """A MockTransport giving `answers` in turn (the last repeats), and the requests it saw."""
    http = httpx2 if sdk == "anthropic-python" else httpx
    seen = []

    def handler(request):
        seen.append(request)
        answer = answers[min(len(seen), len(answers)) - 1]
        if answer is REFUSED:
            raise http.ConnectError("connection refused", request=request)
        status, body, headers = answer
        if isinstance(body, str):
            return http.Response(status, text=body, headers=headers)
        return http.Response(status, json=body, headers=headers)

    return http.MockTransport(handler), seen


def run(surface, transport, **over):
    sdk, body, _answer, _path = SURFACES[surface]
    args = dict(sdk=sdk, surface_id=surface, base_url=BASE, secret=KEY, scheme="bearer",
                body=body, transport=transport)
    args.update(over)
    return pysdk.run_sdk(**args)


def exchanges(outcome):
    """The attempts as Exchanges, through the converter the Node probe uses."""
    done = outcome_from_probe(outcome, PROFILE, "test-key", KEY)
    assert len(done["attempts"]) == len(outcome["attempts"])
    assert KEY not in json.dumps(done)
    return done["attempts"]


@pytest.fixture
def sleeps(monkeypatch):
    """The SDK's waits between retries, recorded instead of slept."""
    waited = []
    monkeypatch.setattr(time, "sleep", waited.append)
    return waited


# ── answers ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("surface", list(SURFACES))
def test_success_on_each_surface(surface):
    sdk, _body, answer, path = SURFACES[surface]
    transport, _ = gateway(sdk, (200, answer, OK_HEADERS))
    out = run(surface, transport)

    assert out["ok"] is True and "failure" not in out
    assert out["mode"] == sdk
    assert out["result"]["id"] == answer["id"]
    [attempt] = out["attempts"]
    assert attempt["method"] == "POST"
    assert attempt["url"] == BASE + path
    assert attempt["body"]["model"] == "m"
    assert attempt["status"] == 200 and attempt["statusText"] == "OK"
    assert attempt["responseHeaders"]["x-request-id"] == "req-123"
    assert json.loads(attempt["responseBodyText"]) == answer
    assert attempt["totalMs"] >= attempt["ttfbMs"] >= 0
    assert "x-stainless-lang" in out["sdkHeaders"]
    assert "host" not in out["sdkHeaders"]
    [exchange] = exchanges(out)
    assert exchange["verdict"]["kind"] == "ok"
    assert exchange["mode"] == sdk


def test_a_field_the_sdk_does_not_name_still_reaches_the_wire():
    transport, _ = gateway("openai-python", (200, CHAT_OK, OK_HEADERS))
    out = run("chat.completions", transport, body=dict(CHAT_BODY, lab_field=1))
    assert out["attempts"][0]["body"]["lab_field"] == 1


def test_401_openai_envelope_on_chat():
    transport, _ = gateway("openai-python", (401, MISSING_KEY_401, {}))
    out = run("chat.completions", transport)

    assert out["ok"] is False
    failure = out["failure"]
    assert failure["name"] == "AuthenticationError"
    assert failure["status"] == 401 and failure["typed"] is True
    assert failure["type"] == "authentication_error"
    assert failure["code"] == "missing_api_key"
    # The OpenAI SDK keeps only the inner `error` object as the body.
    assert failure["body"] == MISSING_KEY_401["error"]
    assert len(out["attempts"]) == 1  # a 401 is not retried
    assert exchanges(out)[0]["verdict"]["kind"] == "auth"


def test_401_openai_envelope_on_messages():
    """The gateway answers /v1/messages auth errors in the OpenAI envelope.

    The Anthropic SDK still finds `error.type`, but the `code` is lost: it
    reads only `error.details.error_code`.
    """
    transport, _ = gateway("anthropic-python", (401, MISSING_KEY_401, {}))
    out = run("messages", transport)

    failure = out["failure"]
    assert failure["name"] == "AuthenticationError"
    assert failure["status"] == 401
    assert failure["type"] == "authentication_error"
    assert "code" not in failure
    assert failure["body"] == MISSING_KEY_401
    assert exchanges(out)[0]["verdict"]["kind"] == "auth"


def test_guardrail_400_flat_body():
    """`error` is a string here, and the OpenAI SDK takes it as the whole body:
    no type, no code, and the gateway's message only inside the exception text."""
    transport, _ = gateway("openai-python", (400, GUARDRAIL_400, {}))
    out = run("chat.completions", transport)

    failure = out["failure"]
    assert failure["name"] == "BadRequestError" and failure["status"] == 400
    assert failure["body"] == "guardrail_violation"
    assert "type" not in failure and "code" not in failure
    assert "Request blocked by guardrail" in failure["message"]
    assert exchanges(out)[0]["verdict"]["kind"] == "guardrail"


def test_429_with_retry_after_is_retried_by_the_sdk(sleeps):
    transport, _ = gateway("openai-python", (429, RATE_429, {"retry-after": "1"}))
    out = run("chat.completions", transport)

    # The SDK's default: two retries, each waiting what retry-after asked.
    assert [a["status"] for a in out["attempts"]] == [429, 429, 429]
    assert [a["requestHeaders"]["x-stainless-retry-count"] for a in out["attempts"]] \
        == ["0", "1", "2"]
    assert sleeps == [1.0, 1.0]
    assert out["failure"]["name"] == "RateLimitError"
    assert out["failure"]["status"] == 429
    assert [e["verdict"]["kind"] for e in exchanges(out)] == ["ratelimit"] * 3


def test_max_retries_zero_is_one_attempt(sleeps):
    transport, _ = gateway("anthropic-python", (429, RATE_429, {"retry-after": "1"}))
    out = run("messages", transport, max_retries=0)
    assert len(out["attempts"]) == 1 and sleeps == []


def test_a_refused_connection_is_a_transport_error_per_attempt(sleeps):
    transport, _ = gateway("openai-python", REFUSED)
    out = run("chat.completions", transport)

    assert [a["transportError"] for a in out["attempts"]] == ["connection refused"] * 3
    assert all("status" not in a for a in out["attempts"])
    assert out["failure"]["name"] == "APIConnectionError"
    assert out["failure"]["typed"] is False
    assert [e["verdict"]["kind"] for e in exchanges(out)] == ["transport-error"] * 3


# ── streams ─────────────────────────────────────────────────────────────────

def test_streamed_chat():
    frames = sse(chunk("po"), chunk("ng", "stop"), "[DONE]")
    transport, _ = gateway("openai-python", (200, frames, SSE_HEADERS))
    out = run("chat.completions", transport, stream=True)

    assert out["ok"] is True
    assert "".join(c["choices"][0]["delta"]["content"] for c in out["result"]) == "pong"
    [attempt] = out["attempts"]
    assert attempt["body"]["stream"] is True
    assert attempt["responseBodyText"] == frames
    assert exchanges(out)[0]["verdict"]["kind"] == "ok"


def test_streamed_messages():
    transport, _ = gateway("anthropic-python", (200, MESSAGES_STREAM, SSE_HEADERS))
    out = run("messages", transport, stream=True)

    assert out["ok"] is True
    kinds = [event["type"] for event in out["result"]]
    assert kinds[0] == "message_start" and kinds[-1] == "message_stop"
    assert "ping" not in kinds  # the SDK drops pings
    assert out["attempts"][0]["responseBodyText"] == MESSAGES_STREAM
    exchanges(out)


def test_chat_stream_ending_on_error_frame():
    """The gateway's chat stream error is `data: {"error":"stream_error",...}`.

    The OpenAI SDK raises a bare APIError and, because `error` is a string,
    swaps the gateway's message for a generic one.
    """
    frames = sse(chunk("po"), {"error": "stream_error", "message": "upstream reset"})
    transport, _ = gateway("openai-python", (200, frames, SSE_HEADERS))
    out = run("chat.completions", transport, stream=True)

    assert out["ok"] is False
    assert out["failure"] == {"name": "APIError", "typed": False,
                              "message": "An error occurred during streaming",
                              "body": "stream_error"}
    assert len(out["result"]) == 1  # the chunk that arrived before the error
    assert out["attempts"][0]["responseBodyText"] == frames
    exchanges(out)


def test_messages_stream_ending_on_error_frame():
    """messages.go writeSSEError: `event: error` with an Anthropic error object.
    The SDK raises a status error carrying the stream's HTTP status, 200."""
    frames = sse(
        ("message_start", {"type": "message_start", "message": {
            "id": "msg_01", "type": "message", "role": "assistant", "model": "m",
            "content": [], "stop_reason": None,
            "usage": {"input_tokens": 12, "output_tokens": 1}}}),
        ("error", {"type": "error",
                   "error": {"type": "api_error", "message": "upstream reset"}}),
    )
    transport, _ = gateway("anthropic-python", (200, frames, SSE_HEADERS))
    out = run("messages", transport, stream=True)

    failure = out["failure"]
    assert failure["name"] == "APIStatusError"
    assert failure["status"] == 200
    assert failure["type"] == "api_error"
    assert failure["body"]["error"]["message"] == "upstream reset"
    assert [e["type"] for e in out["result"]] == ["message_start"]
    exchanges(out)


# ── credentials ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("surface,scheme,sent", [
    ("chat.completions", "bearer", {"authorization": "Bearer " + KEY}),
    ("chat.completions", "x-api-key", {"x-api-key": KEY}),
    ("chat.completions", "none", {}),
    ("messages", "bearer", {"authorization": "Bearer " + KEY}),
    ("messages", "x-api-key", {"x-api-key": KEY}),
    ("messages", "none", {}),
])
def test_exactly_one_credential_and_it_is_masked(monkeypatch, surface, scheme, sent):
    for name in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"):
        monkeypatch.setenv(name, ENV_KEY)
    sdk, _body, answer, _path = SURFACES[surface]
    transport, seen = gateway(sdk, (200, answer, OK_HEADERS))
    out = run(surface, transport, scheme=scheme)

    [request] = seen
    assert {k: v for k, v in request.headers.items()
            if k in ("authorization", "x-api-key")} == sent
    recorded = out["attempts"][0]["requestHeaders"]
    for name, value in sent.items():
        assert recorded[name] == value.replace(KEY, MASKED)
    assert KEY not in json.dumps(out)
    assert ENV_KEY not in json.dumps(out)
    assert exchanges(out)[0]["authScheme"] == scheme


def test_the_secret_is_scrubbed_from_the_failure():
    echo = {"error": {"message": "invalid key " + KEY, "type": "authentication_error"}}
    transport, _ = gateway("openai-python", (401, echo, {}))
    out = run("chat.completions", transport)
    assert KEY not in json.dumps(out["failure"])
    assert MASKED in out["failure"]["body"]["message"]


# ── the lab, not the gateway ────────────────────────────────────────────────

def test_a_missing_package_is_a_broken_lab(monkeypatch):
    monkeypatch.setitem(sys.modules, "anthropic", None)
    with pytest.raises(pysdk.SdkUnavailable) as raised:
        run("messages", None)
    assert isinstance(raised.value, ProbeUnavailable)  # the 503 path
    assert raised.value.package == "anthropic"
    assert "pip install anthropic" in str(raised.value)


def test_sdk_versions(monkeypatch):
    assert pysdk.sdk_versions() == {"openai-python": openai.__version__,
                                    "anthropic-python": anthropic.__version__}

    def missing(name):
        raise pysdk.metadata.PackageNotFoundError(name)
    monkeypatch.setattr(pysdk.metadata, "version", missing)
    assert pysdk.sdk_versions() == {"openai-python": None, "anthropic-python": None}


@pytest.mark.parametrize("over", [
    {"sdk": "openai-sdk"},
    {"surface_id": "messages"},
    {"scheme": "x-admin-key"},
    {"body": ["not", "an", "object"]},
])
def test_caller_errors_are_value_errors(over):
    with pytest.raises(ValueError):
        run("chat.completions", None, **over)
