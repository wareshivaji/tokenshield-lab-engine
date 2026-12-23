"""A recorded gateway, for tests that must not reach a real one.

`requests.request` is replaced with `FakeGateway`, which records exactly what
the transport sent and answers with a canned response. The canned bodies and
headers are the gateway's own shapes, copied from cloudgov-ai-gateway source on
2026-12-23 - the file and line is named beside each one - so a test passing
here means the lab reads what that gateway writes.

No credential here is real. `KEY` has the `cg-ak-` prefix only so the
redaction paths treat it as a key.
"""
import json

import engine.transport as transport_module

KEY = "cg-ak-FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEABCD"
PROFILE = {"id": "t", "label": "Test", "baseUrl": "http://gateway.test"}


class FakeResponse:
    """The parts of `requests.Response` the transport reads."""

    def __init__(self, status, body=None, headers=None, text=None, reads=None, reason=None):
        self.status_code = status
        self.reason = reason if reason is not None else ("OK" if status < 400 else "Error")
        self.headers = dict(headers or {})
        if text is None:
            text = json.dumps(body) if body is not None else ""
        self.text = text
        self.ok = status < 400
        # For a stream: the network reads, as bytes, in arrival order.
        self._reads = reads

    def iter_content(self, chunk_size=None):  # noqa: ARG002 - mirrors requests
        for read in self._reads if self._reads is not None else [self.text.encode("utf-8")]:
            yield read


class FakeGateway:
    """Stands in for `requests.request`; remembers every call it was given."""

    def __init__(self, response):
        self.response = response
        self.calls = []

    def __call__(self, method, url, headers=None, data=None, **kwargs):
        self.calls.append({"method": method, "url": url, "headers": dict(headers or {}),
                           "data": data, "kwargs": kwargs})
        return self.response


def install(monkeypatch, response):
    """Point the transport at a recorded response and return the recorder."""
    gateway = FakeGateway(response)
    monkeypatch.setattr(transport_module.requests, "request", gateway)
    return gateway


def sse(*frames):
    """Frames as the wire carries them: `event:` (optional) and `data:` lines."""
    out = []
    for frame in frames:
        event, data = frame if isinstance(frame, tuple) else (None, frame)
        text = data if isinstance(data, str) else json.dumps(data, separators=(",", ":"))
        out.append(("event: %s\n" % event if event else "") + "data: %s\n\n" % text)
    return "".join(out)


def split_reads(text, size=37):
    """Cut a stream into reads that do not line up with frame boundaries."""
    raw = text.encode("utf-8")
    return [raw[i:i + size] for i in range(0, len(raw), size)]


# ── recorded gateway answers ───────────────────────────────────────────────

#: A successful chat completion, with the headers the gateway sets on one.
CHAT_OK = {
    "id": "chatcmpl-bedrock-1788942498277342916", "object": "chat.completion",
    "created": 1788942498, "model": "bedrock-nova-micro",
    "choices": [{"index": 0, "message": {"role": "assistant", "content": "pong"},
                 "finish_reason": "stop"}],
    "usage": {"prompt_tokens": 9, "completion_tokens": 2, "total_tokens": 11},
}
RESPONSES_OK = {
    "id": "resp_1", "object": "response", "status": "completed", "model": "bedrock-nova-micro",
    "output": [{"type": "message", "role": "assistant",
                "content": [{"type": "output_text", "text": "pong"}]}],
    "usage": {"input_tokens": 9, "output_tokens": 2, "total_tokens": 11},
}
#: internal/proxy/messages.go relays Anthropic's body untouched.
MESSAGES_OK = {
    "id": "msg_01", "type": "message", "role": "assistant", "model": "claude-haiku-4-5",
    "content": [{"type": "text", "text": "pong"}],
    "stop_reason": "end_turn", "stop_sequence": None,
    "usage": {"input_tokens": 12, "output_tokens": 4},
}
OK_HEADERS = {
    "Content-Type": "application/json",
    "X-Request-ID": "req-123",
    "X-Organization-ID": "org-1",
}

#: internal/auth/middleware.go:250 - on EVERY /v1 path, /v1/messages included.
MISSING_KEY_401 = {"error": {"message": "missing api key", "type": "authentication_error",
                             "param": None, "code": "missing_api_key"}}
#: internal/proxy/messages.go:146 - ResolveModel failed on the Messages route.
MESSAGES_UNKNOWN_MODEL_400 = {"type": "error", "error": {
    "type": "invalid_request_error",
    "message": "model is not available: no-such-model-in-any-catalogue"}}
#: internal/proxy/messages.go:142 - the key's allowlist, checked before resolution.
MESSAGES_KEY_GATE_403 = {"type": "error", "error": {
    "type": "permission_error",
    "message": "Model not allowed for this API key: no-such-model-in-any-catalogue"}}
#: internal/proxy/handler_responses.go:77 - Responses never routes the sentinel.
RESPONSES_ROUTER_404 = {"error": {"message": "model is not available: smart-router",
                                  "type": "not_found_error", "param": "model",
                                  "code": "model_not_found"}}

#: An Anthropic stream, as relaySSE passes it through (internal/proxy/messages.go).
MESSAGES_STREAM = sse(
    ("message_start", {"type": "message_start", "message": {
        "id": "msg_01", "type": "message", "role": "assistant", "model": "claude-haiku-4-5",
        "content": [], "stop_reason": None,
        "usage": {"input_tokens": 12, "output_tokens": 1}}}),
    ("content_block_start", {"type": "content_block_start", "index": 0,
                             "content_block": {"type": "text", "text": ""}}),
    ("ping", {"type": "ping"}),
    ("content_block_delta", {"type": "content_block_delta", "index": 0,
                             "delta": {"type": "text_delta", "text": "po"}}),
    ("content_block_delta", {"type": "content_block_delta", "index": 0,
                             "delta": {"type": "text_delta", "text": "ng"}}),
    ("content_block_stop", {"type": "content_block_stop", "index": 0}),
    ("message_delta", {"type": "message_delta",
                       "delta": {"stop_reason": "end_turn", "stop_sequence": None},
                       "usage": {"output_tokens": 4}}),
    ("message_stop", {"type": "message_stop"}),
)
