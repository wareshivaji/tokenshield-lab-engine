"""curl and the Go OpenAI SDK, driven by engine/cliclients.py.

Real curl and the real Go probe binary talk to a real HTTP server on
127.0.0.1 that answers like the gateway does (bodies from _fakes.py). No real
gateway and no real key. A test that needs curl or go skips when it is not on
PATH. Each run also goes through `outcome_from_probe`, so the records are
proven to fit the engine's converter unchanged.
"""
import json
import os
import shutil
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from engine import cliclients
from engine.mask import mask_secret
from engine.probe import ProbeUnavailable, outcome_from_probe
from engine.tests._fakes import CHAT_OK, KEY, MISSING_KEY_401, OK_HEADERS, RESPONSES_OK, sse

MASKED = "Bearer " + mask_secret(KEY)
CHAT_BODY = {"model": "bedrock-nova-lite", "messages": [{"role": "user", "content": "Hello"}]}
RESPONSES_BODY = {"model": "bedrock-nova-lite", "input": "Hello"}

CHAT_STREAM = sse(
    {"id": "c1", "object": "chat.completion.chunk", "model": "bedrock-nova-lite",
     "choices": [{"index": 0, "delta": {"role": "assistant", "content": "po"}}]},
    {"id": "c1", "object": "chat.completion.chunk", "model": "bedrock-nova-lite",
     "choices": [{"index": 0, "delta": {"content": "ng"}, "finish_reason": "stop"}]},
    "[DONE]",
)
#: A rate limit in the OpenAI error envelope, with a short wait so the SDK
#: retries quickly (openai-go honours Retry-After-Ms under a minute).
RATE_LIMITED = (429, {"Content-Type": "application/json", "Retry-After-Ms": "10"},
                {"error": {"message": "rate limit exceeded", "type": "rate_limit_error",
                           "param": None, "code": "rate_limit_exceeded"}})


# ── a local gateway ────────────────────────────────────────────────────────

class FakeGateway:
    """Answers queued responses in order and remembers every request."""

    def __init__(self):
        self.requests = []
        self.replies = []
        self.delay_s = 0
        gateway = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self):  # noqa: N802 - http.server's name
                length = int(self.headers.get("Content-Length") or 0)
                gateway.requests.append({
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": self.rfile.read(length).decode("utf-8"),
                })
                if gateway.delay_s:
                    time.sleep(gateway.delay_s)
                status, headers, body = (gateway.replies.pop(0) if gateway.replies
                                         else (200, OK_HEADERS, CHAT_OK))
                raw = (body if isinstance(body, str) else json.dumps(body)).encode("utf-8")
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                if headers.get("Content-Type") == "text/event-stream":
                    # Chunked, as a streaming gateway sends it.
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    for i in range(0, len(raw), 40):
                        piece = raw[i:i + 40]
                        self.wfile.write(b"%x\r\n%s\r\n" % (len(piece), piece))
                        self.wfile.flush()
                    self.wfile.write(b"0\r\n\r\n")
                else:
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        # A client that timed out leaves a broken pipe behind: expected here.
        self.server.handle_error = lambda request, address: None
        self.base = "http://127.0.0.1:%d" % self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def gateway():
    fake = FakeGateway()
    yield fake
    fake.close()


@pytest.fixture
def curl():
    if not shutil.which("curl"):
        pytest.skip("curl is not on PATH")


@pytest.fixture
def go():
    if not shutil.which("go"):
        pytest.skip("go is not on PATH")


@pytest.fixture
def spawned(monkeypatch):
    """Every subprocess cliclients starts: its argv and its stdin."""
    calls = []
    real_run = cliclients.subprocess.run

    def spy(cmd, *args, **kwargs):
        calls.append({"argv": list(cmd), "input": kwargs.get("input")})
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(cliclients.subprocess, "run", spy)
    return calls


def closed_port_base():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    return "http://127.0.0.1:%d" % port


def converted(outcome):
    """Through the engine's own converter, as app.py will use it."""
    profile = {"id": "t", "label": "Test", "baseUrl": "http://127.0.0.1"}
    return outcome_from_probe(outcome, profile, "test-key", KEY)


def assert_no_secret(outcome, calls=()):
    assert KEY not in json.dumps(outcome, ensure_ascii=False)
    assert KEY not in json.dumps(converted(outcome), ensure_ascii=False)
    for attempt in outcome["attempts"]:
        assert KEY not in json.dumps(attempt["requestHeaders"])
    for call in calls:
        assert not any(KEY in str(arg) for arg in call["argv"])


# ── contract ───────────────────────────────────────────────────────────────

def test_contract_names():
    assert cliclients.CLI_MODES == ("curl", "go-openai")
    assert cliclients.NO_STREAM_MODES == frozenset({"go-openai"})
    assert cliclients.CLI_SURFACES == {"curl": ("chat.completions", "responses"),
                                       "go-openai": ("chat.completions",)}


@pytest.mark.parametrize("mode, surface, body", [
    ("wget", "chat.completions", CHAT_BODY),
    ("curl", "messages", CHAT_BODY),
    ("go-openai", "responses", RESPONSES_BODY),
    ("curl", "chat.completions", [CHAT_BODY]),
    ("go-openai", "chat.completions", "not an object"),
])
def test_caller_errors_are_value_errors(mode, surface, body):
    with pytest.raises(ValueError):
        cliclients.run_cli(mode, surface, "http://127.0.0.1:1", KEY, body)


def test_missing_tools_are_unavailable(monkeypatch):
    monkeypatch.setattr(cliclients.shutil, "which", lambda name: None)
    assert cliclients.cli_versions() == {"curl": None, "go-openai": None}
    for mode in cliclients.CLI_MODES:
        with pytest.raises(ProbeUnavailable, match="not on PATH"):
            cliclients.run_cli(mode, "chat.completions", "http://127.0.0.1:1", KEY, CHAT_BODY)


def test_versions_when_installed():
    versions = cliclients.cli_versions()
    if shutil.which("curl"):
        assert versions["curl"] and versions["curl"][0].isdigit()
    if shutil.which("go"):
        assert versions["go-openai"] == "v1.12.0"


# ── curl ───────────────────────────────────────────────────────────────────

def test_curl_chat_completion(curl, gateway, spawned):
    out = cliclients.run_cli("curl", "chat.completions", gateway.base, KEY, CHAT_BODY)

    assert out["mode"] == "curl" and out["ok"] is True
    assert out["result"] == CHAT_OK
    assert out["sdkHeaders"] == []
    [attempt] = out["attempts"]
    assert attempt["mode"] == "curl" and attempt["surface"] == "chat.completions"
    assert attempt["method"] == "POST"
    assert attempt["url"] == gateway.base + "/v1/chat/completions"
    assert attempt["requestHeaders"]["authorization"] == MASKED
    assert attempt["requestHeaders"]["content-type"] == "application/json"
    assert attempt["requestHeaders"]["user-agent"].startswith("curl/")
    assert attempt["status"] == 200 and attempt["statusText"] == "OK"
    assert attempt["responseHeaders"]["x-request-id"] == "req-123"
    assert json.loads(attempt["responseBodyText"]) == CHAT_OK
    assert attempt["body"] == CHAT_BODY
    assert attempt["totalMs"] >= attempt["ttfbMs"] > 0
    assert "transportError" not in attempt

    # The sample's request, as the gateway received it.
    [seen] = gateway.requests
    assert seen["path"] == "/v1/chat/completions"
    assert seen["headers"]["authorization"] == "Bearer " + KEY
    assert seen["headers"]["content-type"] == "application/json"
    assert seen["body"] == json.dumps(CHAT_BODY)
    assert seen["body"] == attempt["bodyText"]

    # No retry flags and no --fail; no -N without stream.
    [call] = spawned
    assert "--fail" not in call["argv"] and "-f" not in call["argv"]
    assert "-N" not in call["argv"]
    assert_no_secret(out, spawned)
    assert converted(out)["attempts"][0]["authScheme"] == "bearer"


def test_curl_responses(curl, gateway):
    gateway.replies.append((200, OK_HEADERS, RESPONSES_OK))
    out = cliclients.run_cli("curl", "responses", gateway.base, KEY, RESPONSES_BODY)

    assert out["ok"] is True and out["result"] == RESPONSES_OK
    assert gateway.requests[0]["path"] == "/v1/responses"
    assert out["attempts"][0]["url"].endswith("/v1/responses")
    assert_no_secret(out)


def test_curl_stream_keeps_the_raw_frames(curl, gateway, spawned):
    gateway.replies.append((200, {"Content-Type": "text/event-stream"}, CHAT_STREAM))
    body = dict(CHAT_BODY, stream=True)
    out = cliclients.run_cli("curl", "chat.completions", gateway.base, KEY, body)

    assert out["ok"] is True
    assert out["result"] == CHAT_STREAM
    attempt = out["attempts"][0]
    assert attempt["responseBodyText"] == CHAT_STREAM
    assert attempt["responseHeaders"]["content-type"] == "text/event-stream"
    assert json.loads(gateway.requests[0]["body"])["stream"] is True
    assert "-N" in spawned[0]["argv"]
    assert_no_secret(out, spawned)


def test_curl_http_error_is_typed(curl, gateway):
    gateway.replies.append((401, {"Content-Type": "application/json"}, MISSING_KEY_401))
    out = cliclients.run_cli("curl", "chat.completions", gateway.base, KEY, CHAT_BODY)

    assert out["ok"] is False and "result" not in out
    failure = out["failure"]
    assert failure["name"] == "HTTPError" and failure["typed"] is True
    assert failure["status"] == 401
    assert failure["type"] == "authentication_error"
    assert failure["code"] == "missing_api_key"
    assert "missing api key" in failure["message"]
    assert failure["body"] == MISSING_KEY_401
    assert len(gateway.requests) == 1  # one attempt, no retry
    assert out["attempts"][0]["status"] == 401
    assert_no_secret(out)


def test_curl_without_a_secret_sends_missing_key(curl, gateway):
    out = cliclients.run_cli("curl", "chat.completions", gateway.base, None, CHAT_BODY)
    assert gateway.requests[0]["headers"]["authorization"] == "Bearer missing-key"
    assert out["attempts"][0]["requestHeaders"]["authorization"] == "Bearer " + "*" * 11


def test_curl_connect_refused_is_a_transport_error(curl):
    out = cliclients.run_cli("curl", "chat.completions", closed_port_base(), KEY, CHAT_BODY)

    assert out["ok"] is False
    failure = out["failure"]
    assert failure["name"] == "CurlError" and failure["typed"] is False
    assert failure["message"].startswith("curl: (7) ")
    [attempt] = out["attempts"]
    assert attempt["transportError"] and "status" not in attempt
    assert_no_secret(out)
    assert converted(out)["attempts"][0]["transportError"]


def test_curl_timeout(curl, gateway):
    gateway.delay_s = 2
    out = cliclients.run_cli("curl", "chat.completions", gateway.base, KEY, CHAT_BODY,
                             timeout_ms=500)
    assert out["attempts"][0]["transportError"] == "Timed out after 500ms"
    assert out["failure"]["message"].startswith("curl: (28) ")


def test_curl_keeps_the_secret_off_argv_and_disk(curl, gateway, spawned):
    cliclients.run_cli("curl", "chat.completions", gateway.base, KEY, CHAT_BODY)
    [call] = spawned
    assert not any(KEY in arg for arg in call["argv"])
    # The key goes in on stdin, as a curl config.
    assert KEY in call["input"].decode("utf-8")
    assert call["argv"][1:4] == ["-q", "-K", "-"]
    # The body's temp file is gone.
    data_file = call["argv"][call["argv"].index("--data-binary") + 1][1:]
    assert not os.path.exists(data_file)


# ── Go ─────────────────────────────────────────────────────────────────────

def test_go_chat_completion(go, gateway, spawned):
    body = dict(CHAT_BODY, stream=True, temperature=0.2, max_tokens=5, not_a_field=1)
    out = cliclients.run_cli("go-openai", "chat.completions", gateway.base, KEY, body)

    assert out["mode"] == "go-openai" and out["ok"] is True
    assert out["result"] == CHAT_OK
    [attempt] = out["attempts"]
    assert attempt["mode"] == "go-openai" and attempt["surface"] == "chat.completions"
    assert attempt["method"] == "POST"
    assert attempt["url"] == gateway.base + "/v1/chat/completions"
    headers = attempt["requestHeaders"]
    assert headers["authorization"] == MASKED
    assert headers["user-agent"] == "OpenAI/Go 1.12.0"
    assert headers["x-stainless-retry-count"] == "0"
    assert "x-stainless-lang" in out["sdkHeaders"]
    assert "authorization" not in out["sdkHeaders"]
    assert attempt["status"] == 200
    assert attempt["responseHeaders"]["x-request-id"] == "req-123"
    assert attempt["totalMs"] >= attempt["ttfbMs"] > 0

    # What the struct takes reaches the wire; stream and unknown fields do not.
    [seen] = gateway.requests
    assert seen["headers"]["authorization"] == "Bearer " + KEY
    sent = json.loads(seen["body"])
    assert sent == {"model": "bedrock-nova-lite", "temperature": 0.2, "max_tokens": 5,
                    "messages": [{"role": "user", "content": "Hello"}]}
    assert attempt["body"] == sent and attempt["bodyText"] == seen["body"]

    assert_no_secret(out, spawned)
    assert converted(out)["attempts"][0]["authScheme"] == "bearer"


def test_go_records_every_retry(go, gateway):
    gateway.replies.extend([RATE_LIMITED, (200, OK_HEADERS, CHAT_OK)])
    out = cliclients.run_cli("go-openai", "chat.completions", gateway.base, KEY, CHAT_BODY)

    assert out["ok"] is True and out["result"] == CHAT_OK
    assert [a["status"] for a in out["attempts"]] == [429, 200]
    assert [a["requestHeaders"]["x-stainless-retry-count"] for a in out["attempts"]] == ["0", "1"]
    assert json.loads(out["attempts"][0]["responseBodyText"]) == RATE_LIMITED[2]
    assert len(gateway.requests) == 2
    assert len(converted(out)["attempts"]) == 2
    assert_no_secret(out)


def test_go_api_error_carries_status_type_code(go, gateway):
    gateway.replies.append((401, {"Content-Type": "application/json"}, MISSING_KEY_401))
    out = cliclients.run_cli("go-openai", "chat.completions", gateway.base, KEY, CHAT_BODY)

    assert out["ok"] is False
    failure = out["failure"]
    assert failure["name"] == "*openai.Error" and failure["typed"] is True
    assert failure["status"] == 401
    assert failure["type"] == "authentication_error"
    assert failure["code"] == "missing_api_key"
    assert "401" in failure["message"]
    assert failure["body"] == MISSING_KEY_401["error"]
    assert len(out["attempts"]) == 1  # a 401 is not retried
    assert_no_secret(out)


def test_go_connect_refused_retries_then_fails(go):
    out = cliclients.run_cli("go-openai", "chat.completions", closed_port_base(), KEY, CHAT_BODY)

    assert out["ok"] is False and out["failure"]["typed"] is False
    # The SDK's default: the first try and two retries.
    assert len(out["attempts"]) == 3
    assert all(a["transportError"] and "status" not in a for a in out["attempts"])
    assert_no_secret(out)


def test_go_timeout(go, gateway):
    gateway.delay_s = 2
    out = cliclients.run_cli("go-openai", "chat.completions", gateway.base, KEY, CHAT_BODY,
                             timeout_ms=500)
    assert out["ok"] is False
    assert out["attempts"][0]["transportError"] == "Timed out after 500ms"


# ── the Go build ───────────────────────────────────────────────────────────

def _copy_probe(tmp_path, monkeypatch):
    source = tmp_path / "goprobe"
    shutil.copytree(cliclients.GOPROBE_DIR, source)
    binary = tmp_path / "bin" / os.path.basename(cliclients.GO_BINARY)
    monkeypatch.setattr(cliclients, "GOPROBE_DIR", str(source))
    monkeypatch.setattr(cliclients, "GO_BUILD_DIR", str(binary.parent))
    monkeypatch.setattr(cliclients, "GO_BINARY", str(binary))
    return source, binary


def test_go_rebuilds_only_when_the_source_is_newer(go, tmp_path, monkeypatch):
    source, binary = _copy_probe(tmp_path, monkeypatch)

    assert cliclients.go_binary() == str(binary) and binary.exists()
    built = binary.stat().st_mtime
    assert cliclients.go_binary() == str(binary)
    assert binary.stat().st_mtime == built  # fresh: not rebuilt

    future = built + 60
    os.utime(source / "main.go", (future, future))
    cliclients.go_binary()
    assert binary.stat().st_mtime > built


def test_go_build_failure_is_unavailable(go, tmp_path, monkeypatch):
    source, _binary = _copy_probe(tmp_path, monkeypatch)
    (source / "main.go").write_text("package main\n\nfunc main() {\n", encoding="utf-8")
    with pytest.raises(ProbeUnavailable, match="Building the Go probe failed"):
        cliclients.run_cli("go-openai", "chat.completions", "http://127.0.0.1:1", KEY, CHAT_BODY)
