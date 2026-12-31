"""Other gateways in the client runners: the kind-aware SDK base URL and the
default headers, through every runner SDK compare and "Send with" use.

The Python SDKs and frameworks answer from an httpx MockTransport or a
requests adapter. curl and the Go probe talk to the in-process fake gateway
test_cliclients.py already uses (a local HTTP server, never a real gateway),
and are skipped when curl or go is not on PATH. The Node probe is not run:
its job is read off a fake subprocess.
"""
import json
import shutil
import subprocess

import pytest

from engine import cliclients, frameworks, probe, pysdk
from engine.mask import mask_secret
from engine.probe import exchange_from_attempt, outcome_from_probe, run_probe
from engine.redact import redact_headers
from engine.tests._fakes import CHAT_OK, KEY, MESSAGES_OK, OK_HEADERS
from engine.tests.test_cliclients import FakeGateway
from engine.tests.test_frameworks import Gateway
from engine.tests.test_pysdk import gateway as sdk_gateway

CHAT = {"model": "m", "messages": [{"role": "user", "content": "ping"}]}
MESSAGES = {"model": "m", "max_tokens": 16, "messages": [{"role": "user", "content": "ping"}]}
EXTRA = {"x-portkey-api-key": KEY, "x-portkey-config": "pc-poc"}
PROFILE = {"id": "pk", "label": "Portkey", "baseUrl": "https://pk.test", "kind": "portkey"}


def test_the_other_gateways_credential_headers_are_masked_like_every_credential():
    """The same four the client's redact.ts lists. x-portkey-config is one: an
    inline config can carry provider keys."""
    masked = redact_headers({"x-portkey-api-key": KEY, "x-bf-vk": KEY,
                             "x-portkey-virtual-key": KEY, "X-Portkey-Config": KEY,
                             "x-litellm-tags": "poc"})
    assert masked == {"x-portkey-api-key": mask_secret(KEY), "x-bf-vk": mask_secret(KEY),
                      "x-portkey-virtual-key": mask_secret(KEY),
                      "X-Portkey-Config": mask_secret(KEY), "x-litellm-tags": "poc"}


# ── the official Python SDKs ───────────────────────────────────────────────


def test_openai_python_uses_the_kinds_base_and_adds_the_headers():
    transport, seen = sdk_gateway("openai-python", (200, CHAT_OK, OK_HEADERS))
    out = pysdk.run_sdk("openai-python", "chat.completions", "https://tfy.test", KEY, "bearer",
                        CHAT, transport=transport, headers=EXTRA,
                        sdk_base_url="https://tfy.test")
    assert out["ok"] is True
    [request] = seen
    assert str(request.url) == "https://tfy.test/chat/completions"     # no /v1 on TrueFoundry
    assert request.headers["x-portkey-config"] == "pc-poc"
    assert request.headers["x-portkey-api-key"] == KEY
    assert request.headers["authorization"] == "Bearer " + KEY
    # Ours, not the SDK's: left out of sdkHeaders, and the key is masked.
    assert "x-portkey-config" not in out["sdkHeaders"]
    assert "x-portkey-api-key" not in out["sdkHeaders"]
    assert out["attempts"][0]["requestHeaders"]["x-portkey-api-key"] == mask_secret(KEY)
    assert KEY not in json.dumps(outcome_from_probe(out, PROFILE, "A", KEY, kind="portkey"))


def test_anthropic_python_on_bifrosts_drop_in_base():
    transport, seen = sdk_gateway("anthropic-python", (200, MESSAGES_OK, OK_HEADERS))
    out = pysdk.run_sdk("anthropic-python", "messages", "http://bf.test", KEY, "x-api-key",
                        MESSAGES, transport=transport, headers={"x-bf-vk": KEY},
                        sdk_base_url="http://bf.test/anthropic")
    assert out["ok"] is True
    assert str(seen[0].url) == "http://bf.test/anthropic/v1/messages"
    assert seen[0].headers["x-bf-vk"] == KEY and seen[0].headers["x-api-key"] == KEY


def test_the_credential_headers_win_over_a_default_header():
    transport, seen = sdk_gateway("anthropic-python", (200, MESSAGES_OK, OK_HEADERS))
    pysdk.run_sdk("anthropic-python", "messages", "http://gw.test", KEY, "x-api-key", MESSAGES,
                  transport=transport, headers={"x-api-key": "not-this-one"})
    assert seen[0].headers["x-api-key"] == KEY


def test_without_a_base_or_headers_the_sdk_is_built_as_before():
    transport, seen = sdk_gateway("openai-python", (200, CHAT_OK, OK_HEADERS))
    pysdk.run_sdk("openai-python", "chat.completions", "https://gw.test", KEY, "bearer", CHAT,
                  transport=transport)
    assert str(seen[0].url) == "https://gw.test/v1/chat/completions"


@pytest.mark.parametrize("headers", [{"x-a": "1\n2"}, {"x-a": 3}, ["x-a"]])
def test_bad_default_headers_are_a_caller_error(headers):
    with pytest.raises(ValueError):
        pysdk.run_sdk("openai-python", "chat.completions", "https://gw.test", KEY, "bearer",
                      CHAT, headers=headers)
    with pytest.raises(ValueError):
        frameworks.run_framework("requests", "chat.completions", "https://gw.test", KEY, CHAT,
                                 headers=headers)
    with pytest.raises(ValueError):
        cliclients.run_cli("curl", "chat.completions", "https://gw.test", KEY, CHAT,
                           headers=headers)


# ── the frameworks ─────────────────────────────────────────────────────────


@pytest.mark.parametrize("mode", ["requests", "langchain", "litellm"])
def test_a_framework_uses_the_kinds_base_and_sends_the_headers(mode):
    gateway = Gateway((200, CHAT_OK, OK_HEADERS))
    out = frameworks.run_framework(mode, "chat.completions", "https://tfy.test", KEY, CHAT,
                                   transport=gateway.transport(mode), headers=EXTRA,
                                   sdk_base_url="https://tfy.test")
    assert out["ok"] is True, out.get("failure")
    method, url, headers, _body = gateway.seen[0]
    headers = {k.lower(): v for k, v in headers.items()}
    assert url == "https://tfy.test/chat/completions"
    assert headers["x-portkey-config"] == "pc-poc" and headers["x-portkey-api-key"] == KEY
    assert headers["authorization"] == "Bearer " + KEY
    assert not {"x-portkey-config", "x-portkey-api-key"} & set(out["sdkHeaders"])


def test_a_framework_without_headers_is_given_none():
    """No default_headers argument at all, so every framework call is as before."""
    plain = frameworks._Call("requests", "chat.completions", "https://gw.test", KEY, CHAT,
                             1000, None, None)
    assert plain.v1 == "https://gw.test/v1" and plain.header_options == {}
    other = frameworks._Call("requests", "chat.completions", "https://gw.test", KEY, CHAT,
                             1000, None, None, headers={"x-a": "1"},
                             sdk_base_url="https://gw.test/api/v1/")
    assert other.v1 == "https://gw.test/api/v1"
    assert other.header_options == {"default_headers": {"x-a": "1"}}


# ── curl and Go ────────────────────────────────────────────────────────────


def test_curls_config_adds_the_headers_after_the_samples_two():
    assert cliclients._curl_config("k") == (
        'header = "Authorization: Bearer k"\nheader = "Content-Type: application/json"\n')
    assert cliclients._curl_config("k", {"x-a": 'say "hi"'}).endswith(
        'header = "x-a: say \\"hi\\""\n')


@pytest.fixture
def fake_gateway():
    fake = FakeGateway()
    yield fake
    fake.close()


@pytest.mark.skipif(not shutil.which("curl"), reason="curl is not on PATH")
def test_curl_posts_to_the_kinds_base_with_the_headers(fake_gateway, monkeypatch):
    argvs = []
    real_run = cliclients.subprocess.run

    def spy(cmd, *args, **kwargs):
        argvs.append(list(cmd))
        return real_run(cmd, *args, **kwargs)
    monkeypatch.setattr(cliclients.subprocess, "run", spy)

    out = cliclients.run_cli("curl", "chat.completions", fake_gateway.base, KEY, CHAT,
                             timeout_ms=10000, headers={"x-bf-vk": KEY, "x-team": "blue"},
                             sdk_base_url=fake_gateway.base + "/gw")
    assert out["ok"] is True
    [request] = fake_gateway.requests
    assert request["path"] == "/gw/chat/completions"
    assert request["headers"]["x-bf-vk"] == KEY and request["headers"]["x-team"] == "blue"
    assert out["attempts"][0]["requestHeaders"]["x-bf-vk"] == mask_secret(KEY)
    assert "x-team" not in out["sdkHeaders"]
    assert not any(KEY in arg for argv in argvs for arg in argv)   # never on the command line


@pytest.mark.skipif(not shutil.which("go"), reason="go is not on PATH")
def test_go_uses_the_kinds_base_and_sends_the_headers(fake_gateway):
    out = cliclients.run_cli("go-openai", "chat.completions", fake_gateway.base, KEY, CHAT,
                             timeout_ms=20000, headers={"x-bf-vk": KEY, "x-team": "blue"},
                             sdk_base_url=fake_gateway.base + "/gw")
    assert out["ok"] is True, out.get("failure")
    request = fake_gateway.requests[0]
    assert request["path"] == "/gw/chat/completions"
    assert request["headers"]["x-bf-vk"] == KEY and request["headers"]["x-team"] == "blue"
    assert out["attempts"][0]["requestHeaders"]["x-bf-vk"] == mask_secret(KEY)
    assert not {"x-team", "x-bf-vk"} & set(out["sdkHeaders"])


# ── the Node probe's job ───────────────────────────────────────────────────


def captured_job(monkeypatch, **kw):
    jobs = []

    def fake_run(cmd, input=None, **_kw):  # noqa: A002 - subprocess's name
        jobs.append(json.loads(input))
        outcome = {"mode": "openai-sdk", "ok": True, "attempts": [], "sdkHeaders": []}
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(outcome), stderr="")
    monkeypatch.setattr(probe.subprocess, "run", fake_run)
    run_probe("openai-sdk", "chat.completions", CHAT, "https://tfy.test", KEY, **kw)
    return jobs[0]


def test_the_probe_job_carries_headers_and_the_exact_sdk_base(monkeypatch):
    job = captured_job(monkeypatch, headers={"x-tfy-metadata": "{}"},
                       sdk_base_url="https://tfy.test")
    assert job["baseUrl"] == "https://tfy.test"            # the profile's base, unchanged
    assert job["sdkBaseUrl"] == "https://tfy.test"         # TrueFoundry: no /v1
    assert job["headers"] == {"x-tfy-metadata": "{}"}


def test_with_no_headers_the_probe_job_says_so_with_an_empty_object(monkeypatch):
    job = captured_job(monkeypatch)
    assert job["headers"] == {} and "sdkBaseUrl" not in job
    assert set(job) == {"mode", "surfaceId", "baseUrl", "secret", "body", "maxRetries",
                        "timeoutMs", "headers"}


def test_bad_probe_headers_are_refused_before_the_probe_runs(monkeypatch):
    def boom(*_a, **_k):
        raise AssertionError("the probe ran")
    monkeypatch.setattr(probe.subprocess, "run", boom)
    with pytest.raises(ValueError):
        run_probe("openai-sdk", "chat.completions", CHAT, "https://gw.test", KEY,
                  headers={"x-a": "1\n2"})


# ── turning attempts into exchanges ────────────────────────────────────────


def test_a_key_header_a_runner_did_not_mask_is_masked_here():
    attempt = {"surface": "chat.completions", "mode": "openai-sdk", "method": "POST",
               "url": "https://pk.test/v1/chat/completions",
               "requestHeaders": {"authorization": "Bearer ****", "x-portkey-api-key": KEY,
                                  "x-other": "kept"},
               "status": 446, "responseHeaders": {"x-portkey-trace-id": "t-1"},
               "responseBodyText": '{"error":{"message":"denied"}}',
               "startedAt": "2026-12-31T00:00:00.000Z", "ttfbMs": 1, "totalMs": 2}
    ex = exchange_from_attempt(attempt, PROFILE, "A", KEY, kind="portkey")
    assert KEY not in json.dumps(ex)
    assert ex["request"]["headers"]["x-other"] == "kept"
    assert ex["authScheme"] == "bearer"
    assert ex["verdict"]["kind"] == "guardrail" and ex["verdict"]["gatewayKind"] == "portkey"
    assert ex["gatewayFacts"] == [{"name": "x-portkey-trace-id", "value": "t-1"}]
    plain = exchange_from_attempt(attempt, PROFILE, "A", KEY)
    assert "gatewayFacts" not in plain and "gatewayKind" not in plain["verdict"]
