"""The docs' Python frameworks, driven by engine/frameworks.py.

Every call goes to a mock: an httpx MockTransport under the recorder (sync and
async), or a requests adapter. Real sockets to anything but loopback are
refused for the whole module, so a framework that phones home fails the test
instead of reaching the internet. CrewAI cannot be installed on Python 3.14 and
is tested with a fake module only.
"""
import io
import json
import socket
import sys
import time
import types

import anyio
import httpx
import openai
import pytest
import requests
from requests.adapters import BaseAdapter

from engine import frameworks
from engine.probe import ProbeUnavailable, outcome_from_probe
from engine.pysdk import SdkUnavailable
from engine.tests._fakes import CHAT_OK, MISSING_KEY_401, OK_HEADERS, RESPONSES_OK, sse

KEY = "cg-ak-FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEABCD"
MASKED = "Bearer cg-ak-FAKE…ABCD"
ENV_KEY = "sk-ENVFAKEENVFAKEENVFAKEENVFAKE9999"
BASE = "https://gateway.test"
PROFILE = {"id": "test", "label": "Test gateway", "baseUrl": BASE}
BODY = {"model": "m", "lab_field": 1,
        "messages": [{"role": "system", "content": "be brief"},
                     {"role": "user", "content": "ping"}]}
RATE_429 = {"error": {"message": "Rate limit exceeded", "type": "rate_limit_error"}}
SSE_HEADERS = {"Content-Type": "text/event-stream"}

HTTPX_MODES = ("langchain", "langgraph", "llamaindex", "litellm", "openai-agents")
RUNNABLE = HTTPX_MODES + ("requests",)
STREAMING = ("langchain", "langgraph", "llamaindex", "litellm", "requests")


def chunk(content, finish=None):
    return {"id": "c1", "object": "chat.completion.chunk", "created": 1, "model": "m",
            "choices": [{"index": 0, "delta": {"content": content}, "finish_reason": finish}]}


STREAM = sse(chunk("po"), chunk("ng", "stop"), "[DONE]")


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    real = socket.socket.connect

    def connect(self, address):
        # Loopback stays open: asyncio on Windows builds its wake-up pipe on it.
        if isinstance(address, tuple) and address[0] not in ("127.0.0.1", "::1"):
            raise OSError("test tried to reach %r" % (address,))
        return real(self, address)

    monkeypatch.setattr(socket.socket, "connect", connect)


@pytest.fixture
def sleeps(monkeypatch):
    """Waits between retries, recorded instead of slept (sync and async clients)."""
    waited = []

    async def async_sleep(seconds, *args, **kwargs):
        waited.append(seconds)

    monkeypatch.setattr(time, "sleep", waited.append)
    monkeypatch.setattr(anyio, "sleep", async_sleep)
    return waited


class Gateway:
    """Answers in turn (the last repeats), for httpx or requests, and keeps what it saw."""

    def __init__(self, *answers):
        self.answers = answers
        self.seen = []  # (method, url, headers, body bytes)

    def answer(self):
        return self.answers[min(len(self.seen), len(self.answers)) - 1]

    def httpx(self):
        def handler(request):
            self.seen.append((request.method, str(request.url),
                              dict(request.headers.items()), request.read()))
            answer = self.answer()
            if answer == "refused":
                raise httpx.ConnectError("connection refused", request=request)
            status, body, headers = answer
            if isinstance(body, str):
                return httpx.Response(status, text=body, headers=headers)
            return httpx.Response(status, json=body, headers=headers)
        return httpx.MockTransport(handler)

    def requests(self):
        gateway = self

        class Adapter(BaseAdapter):
            def send(self, request, **kwargs):
                gateway.seen.append((request.method, request.url,
                                     {k.lower(): v for k, v in request.headers.items()},
                                     request.body))
                answer = gateway.answer()
                if answer == "refused":
                    raise requests.ConnectionError("connection refused", request=request)
                status, body, headers = answer
                text = body if isinstance(body, str) else json.dumps(body)
                response = requests.Response()
                response.status_code = status
                response.reason = {200: "OK", 401: "Unauthorized",
                                   429: "Too Many Requests"}.get(status, "")
                response.headers = requests.structures.CaseInsensitiveDict(
                    {"Content-Type": "application/json", **headers})
                response.raw = io.BytesIO(text.encode("utf-8"))
                response.url = request.url
                response.request = request
                response.encoding = "utf-8"
                return response

            def close(self):
                pass

        return Adapter()

    def transport(self, mode):
        return self.requests() if mode == "requests" else self.httpx()


def run(mode, gateway, surface="chat.completions", **over):
    args = dict(mode=mode, surface_id=surface, base_url=BASE, secret=KEY, body=BODY,
                transport=gateway.transport(mode) if gateway else None)
    args.update(over)
    return frameworks.run_framework(**args)


def exchanges(outcome, secret=KEY):
    """The attempts as Exchanges, through the converter the Node probe uses."""
    done = outcome_from_probe(outcome, PROFILE, "test-key", secret)
    assert len(done["attempts"]) == len(outcome["attempts"])
    assert KEY not in json.dumps(done)
    return done["attempts"]


# ── the contract lab-endpoints wires against ───────────────────────────────

def test_contract_names():
    assert frameworks.FRAMEWORK_MODES == ("langchain", "langgraph", "llamaindex", "litellm",
                                          "crewai", "openai-agents", "requests")
    assert frameworks.NO_STREAM_MODES == frozenset({"crewai", "openai-agents"})
    assert frameworks.FRAMEWORK_SURFACES == {
        "langchain": ("chat.completions",), "langgraph": ("chat.completions",),
        "llamaindex": ("chat.completions",), "litellm": ("chat.completions",),
        "crewai": ("chat.completions",), "openai-agents": ("chat.completions",),
        "requests": ("chat.completions", "responses"),
    }


# ── answers ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("mode", RUNNABLE)
def test_success_on_chat(monkeypatch, mode):
    monkeypatch.setenv("OPENAI_API_KEY", ENV_KEY)
    gateway = Gateway((200, CHAT_OK, OK_HEADERS))
    out = run(mode, gateway)

    assert out["ok"] is True and "failure" not in out
    assert out["mode"] == mode
    assert "pong" in json.dumps(out["result"])
    [attempt] = out["attempts"]
    assert attempt["mode"] == mode and attempt["surface"] == "chat.completions"
    assert attempt["method"] == "POST"
    assert attempt["url"] == BASE + "/v1/chat/completions"
    assert attempt["status"] == 200
    assert attempt["responseHeaders"]["x-request-id"] == "req-123"
    sent = attempt["body"]
    assert sent["model"] == "m"
    assert sent["messages"][-1] == {"role": "user", "content": "ping"}
    assert sent["lab_field"] == 1  # through each framework's pass-through
    # Exactly one credential, Bearer, and masked in the record.
    [(_method, _url, headers, _body)] = gateway.seen
    assert {k: v for k, v in headers.items() if k in ("authorization", "x-api-key")} \
        == {"authorization": "Bearer " + KEY}
    assert attempt["requestHeaders"]["authorization"] == MASKED
    assert KEY not in json.dumps(out) and ENV_KEY not in json.dumps(out)
    [exchange] = exchanges(out)
    assert exchange["verdict"]["kind"] == "ok"
    assert exchange["authScheme"] == "bearer"


def test_openai_agents_sends_system_messages_as_instructions():
    gateway = Gateway((200, CHAT_OK, OK_HEADERS))
    out = run("openai-agents", gateway)
    messages = out["attempts"][0]["body"]["messages"]
    assert messages[0] == {"role": "system", "content": "be brief"}
    assert messages[1] == {"role": "user", "content": "ping"}
    assert out["result"] == "pong"


def test_requests_sends_the_body_as_is_on_both_surfaces():
    for surface, answer, path in (("chat.completions", CHAT_OK, "/v1/chat/completions"),
                                  ("responses", RESPONSES_OK, "/v1/responses")):
        out = run("requests", Gateway((200, answer, OK_HEADERS)), surface=surface)
        assert out["attempts"][0]["url"] == BASE + path
        assert out["attempts"][0]["body"] == BODY
        assert out["result"] == answer
        assert out["sdkHeaders"] == []


@pytest.mark.parametrize("mode", RUNNABLE)
def test_no_secret_sends_missing_key(mode):
    gateway = Gateway((200, CHAT_OK, OK_HEADERS))
    out = run(mode, gateway, secret=None)
    assert gateway.seen[0][2]["authorization"] == "Bearer missing-key"
    assert exchanges(out, secret=None)[0]["keyAlias"] is None


@pytest.mark.parametrize("mode,name", [
    ("langchain", "AuthenticationError"),
    ("langgraph", "AuthenticationError"),
    ("llamaindex", "AuthenticationError"),
    ("litellm", "AuthenticationError"),
    ("openai-agents", "AuthenticationError"),
    ("requests", "HTTPError"),
])
def test_401_is_the_frameworks_own_error(mode, name):
    out = run(mode, Gateway((401, MISSING_KEY_401, {})))
    assert out["ok"] is False
    failure = out["failure"]
    assert failure["name"] == name
    assert failure["status"] == 401 and failure["typed"] is True
    assert len(out["attempts"]) == 1
    assert exchanges(out)[0]["verdict"]["kind"] == "auth"


def test_litellm_401_loses_the_gateway_type_and_code():
    failure = run("litellm", Gateway((401, MISSING_KEY_401, {})))["failure"]
    assert failure["message"].startswith("litellm.AuthenticationError")
    assert "type" not in failure and "code" not in failure


# ── retries ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("mode,attempts", [
    ("langchain", 3),
    ("langgraph", 3),
    # LlamaIndex retries in its own loop (3 tries) around an OpenAI client that
    # also retries (max_retries=3, so 4 tries): 12 requests for one call.
    ("llamaindex", 12),
    ("litellm", 3),
    ("openai-agents", 3),
    ("requests", 1),
])
def test_429_retries_with_each_frameworks_defaults(sleeps, mode, attempts):
    out = run(mode, Gateway((429, RATE_429, {"retry-after": "1"})))
    assert [a["status"] for a in out["attempts"]] == [429] * attempts
    assert out["ok"] is False and out["failure"]["status"] == 429
    assert [e["verdict"]["kind"] for e in exchanges(out)] == ["ratelimit"] * attempts


@pytest.mark.parametrize("mode", HTTPX_MODES)
def test_max_retries_zero_is_one_attempt(sleeps, mode):
    out = run(mode, Gateway((429, RATE_429, {"retry-after": "1"})), max_retries=0)
    assert len(out["attempts"]) == 1 and sleeps == []


@pytest.mark.parametrize("mode,attempts,name", [
    ("openai-agents", 3, "APIConnectionError"),  # the async recorder
    ("requests", 1, "ConnectionError"),
])
def test_a_refused_connection_is_a_transport_error_per_attempt(sleeps, mode, attempts, name):
    out = run(mode, Gateway("refused"))
    assert [a["transportError"] for a in out["attempts"]] == ["connection refused"] * attempts
    assert out["failure"]["name"] == name and out["failure"]["typed"] is False
    assert [e["verdict"]["kind"] for e in exchanges(out)] == ["transport-error"] * attempts


# ── streams ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("mode", STREAMING)
def test_streamed_chat(mode):
    out = run(mode, Gateway((200, STREAM, SSE_HEADERS)), body=dict(BODY, stream=True))
    assert out["ok"] is True
    assert isinstance(out["result"], list) and len(out["result"]) >= 2
    text = json.dumps(out["result"])
    assert '"po' in text and '"ng' in text
    [attempt] = out["attempts"]
    assert attempt["body"]["stream"] is True
    assert attempt["responseBodyText"] == STREAM
    exchanges(out)


def test_a_broken_stream_keeps_the_chunks_that_arrived():
    frames = sse(chunk("po"), {"error": "stream_error", "message": "upstream reset"})
    out = run("langchain", Gateway((200, frames, SSE_HEADERS)), body=dict(BODY, stream=True))
    assert out["ok"] is False and out["failure"]["name"] == "APIError"
    assert len(out["result"]) == 1 and out["result"][0]["content"] == "po"
    exchanges(out)


def test_openai_agents_never_streams():
    out = run("openai-agents", Gateway((200, CHAT_OK, OK_HEADERS)), body=dict(BODY, stream=True))
    assert out["ok"] is True
    assert out["attempts"][0]["body"].get("stream") is not True


# ── CrewAI, with a fake module ──────────────────────────────────────────────

def fake_crewai(made):
    """crewai's documented LLM, standing in for its native OpenAI provider."""

    class LLM:
        def __init__(self, model, base_url, api_key, **options):
            made.append(dict(options, model=model, base_url=base_url, api_key=api_key))
            self.client = openai.OpenAI(base_url=base_url, api_key=api_key,
                                        **options.get("client_params", {}))
            self.model = model.split("/", 1)[1]

        def call(self, messages):
            reply = self.client.chat.completions.create(model=self.model, messages=messages)
            return reply.choices[0].message.content

    return types.SimpleNamespace(LLM=LLM)


def test_crewai_through_its_documented_llm(monkeypatch):
    made = []
    monkeypatch.setitem(sys.modules, "crewai", fake_crewai(made))
    out = run("crewai", Gateway((200, CHAT_OK, OK_HEADERS)), body=dict(BODY, stream=True))

    assert out["ok"] is True and out["result"] == "pong"
    [options] = made
    assert options["model"] == "openai/m"
    assert options["base_url"] == BASE + "/v1"
    assert options["api_key"] == KEY
    [attempt] = out["attempts"]
    assert attempt["mode"] == "crewai"
    assert attempt["url"] == BASE + "/v1/chat/completions"
    assert attempt["body"].get("stream") is not True
    assert "lab_field" not in attempt["body"]  # CrewAI's sample has no pass-through
    exchanges(out)


def test_crewai_error_is_the_observation(monkeypatch):
    monkeypatch.setitem(sys.modules, "crewai", fake_crewai([]))
    out = run("crewai", Gateway((401, MISSING_KEY_401, {})))
    assert out["ok"] is False and out["failure"]["status"] == 401


def test_crewai_missing_says_it_needs_an_older_python(monkeypatch):
    monkeypatch.setitem(sys.modules, "crewai", None)
    with pytest.raises(SdkUnavailable) as raised:
        run("crewai", None)
    assert isinstance(raised.value, ProbeUnavailable)
    expected = "Python 3.13 or older" if sys.version_info >= (3, 14) else "pip install crewai"
    assert expected in str(raised.value)


# ── the lab, not the gateway ────────────────────────────────────────────────

def test_a_missing_package_is_a_broken_lab(monkeypatch):
    monkeypatch.setitem(sys.modules, "langchain_openai", None)
    with pytest.raises(SdkUnavailable) as raised:
        run("langgraph", None)
    assert raised.value.package == "langchain-openai"
    assert "pip install langchain-openai" in str(raised.value)


def test_framework_versions():
    versions = frameworks.framework_versions()
    assert set(versions) == set(frameworks.FRAMEWORK_MODES)
    assert versions["langchain"] == frameworks.metadata.version("langchain-openai")
    assert versions["llamaindex"] == frameworks.metadata.version("llama-index-llms-openai-like")
    assert versions["openai-agents"] == frameworks.metadata.version("openai-agents")
    assert all(isinstance(versions[m], str) for m in RUNNABLE)


@pytest.mark.parametrize("over", [
    {"mode": "crew-ai"},
    {"mode": "langchain", "surface": "responses"},
    {"body": ["not", "an", "object"]},
])
def test_caller_errors_are_value_errors(over):
    args = dict(mode="requests", gateway=None)
    args.update(over)
    with pytest.raises(ValueError):
        run(**args)
