"""The Python frameworks the docs tell customers they can use, as SDK compare clients.

Each runner makes the call the docs' How to use sample makes (cloudgov-ui,
src/features/ai-governance/redesign/models/model-samples.ts), through the real
package, and records every HTTP attempt the way engine/pysdk.py does.

## Contract

    FRAMEWORK_MODES = ("langchain", "langgraph", "llamaindex", "litellm",
                       "crewai", "openai-agents", "requests")
    NO_STREAM_MODES = {"crewai", "openai-agents"}  # their samples never stream
    FRAMEWORK_SURFACES = {"requests": ("chat.completions", "responses"),
                          every other mode: ("chat.completions",)}

    run_framework(mode, surface_id, base_url, secret, body,
                  timeout_ms=60000, max_retries=None,
                  headers=None, sdk_base_url=None) -> outcome
    framework_versions() -> {mode: installed version, or None}

The outcome has exactly the shape `pysdk.run_sdk` returns (mode, ok, result?,
failure?, attempts, sdkHeaders), so `outcome_from_probe` takes it unchanged.
Each attempt's `mode` is the mode id. `base_url` is the gateway origin without
/v1. Every client sends the key as `Authorization: Bearer`, as the samples do;
with no secret, "missing-key" is sent. `max_retries=None` keeps each
framework's own default.

`sdk_base_url`, when given, replaces `<base_url>/v1` as the OpenAI base every
client is pointed at (a gateway kind's chat path minus /chat/completions, see
engine/gateways.py). `headers` are default headers each client adds to every
request (a gateway's key header, a profile's extra headers, a session id),
passed the framework's own way: `default_headers` on ChatOpenAI, OpenAILike
and the OpenAI clients litellm and the Agents SDK use, `client_params` on
CrewAI (not verified: CrewAI cannot be installed on Python 3.14), and the
request headers for requests. With none, nothing extra is passed, so the call
is exactly as before. Their names are left out of `sdkHeaders`.

`result` is what the framework returned, as JSON; for a stream, the list of
chunks it yielded (kept next to `failure` when the stream breaks part way).
`failure` is the framework's own exception, in pysdk's shape.

Errors: SdkUnavailable (a ProbeUnavailable, so a 503) when a package is
missing, and always for CrewAI on Python 3.14; ValueError (a 400) for an
unknown mode, a surface that mode does not support, or a body that is not a
JSON object.

## What each one sends

The frameworks build their own request, so the body is taken apart: `model`
and `messages` go where the sample puts them, `stream` only when the body says
`"stream": true` and the mode can stream, and every other field goes through
the framework's own pass-through:

  * langchain - ChatOpenAI(model, base_url, api_key, extra_body=<other
    fields>); `invoke(messages)`, or `stream(messages)`.
  * langgraph - the same ChatOpenAI inside create_react_agent(llm, tools=[]);
    `invoke({"messages": ...})`, or `stream(..., stream_mode="messages")`.
  * llamaindex - OpenAILike(model, api_base, api_key, is_chat_model=True,
    additional_kwargs=<other fields>); `chat(messages)`, or `stream_chat`.
    A field the OpenAI SDK's create() does not name goes in
    additional_kwargs["extra_body"], since create() refuses it otherwise.
    The sample's `complete("Hello")` is this same chat call for a chat model.
    Only each message's role and content are passed.
  * litellm - completion(model="openai/<model>", api_base, api_key, messages,
    stream, extra_body=<other fields>).
  * crewai - LLM(model="openai/<model>", base_url, api_key).call(messages).
    Other fields are dropped: the sample has no pass-through.
  * openai-agents - system messages become the agent's instructions and the
    rest is the input; other fields go in ModelSettings(extra_body=...).
    Tracing is disabled, as in the sample, so nothing goes to OpenAI.
  * requests - the body exactly as given, POSTed to /v1/chat/completions or
    /v1/responses, with `stream=True` when the body streams.

## How attempts are captured

Each framework is handed an httpx client built on pysdk's recording transport:
ChatOpenAI and OpenAILike take `http_client`, litellm takes an OpenAI `client`
(and sets that client's retries from its own `max_retries`, so the runner passes
max_retries to completion()),
CrewAI takes `client_params={"http_client": ...}` (not verified: CrewAI
cannot be installed on Python 3.14), and the Agents SDK takes an AsyncOpenAI
on the async recorder. requests is recorded from its own request and response
objects; it does not retry. requests never raises on an HTTP error by itself,
so the runner calls `raise_for_status()`, the usual check, and a 4xx or 5xx is
a failure named HTTPError.

litellm is imported with LITELLM_LOCAL_MODEL_COST_MAP=True, so it reads its
bundled price list instead of downloading one from GitHub. The Agents SDK runs
with `Runner.run` on its own event loop in a worker thread, which is what
`Runner.run_sync` does, so it also works when the caller is inside an event
loop.
"""
import asyncio
import concurrent.futures
import importlib
import json
import os
import sys
import time
from importlib import metadata

from .probe import check_headers
from .pysdk import (
    MISSING_KEY, OUR_HEADERS, SdkUnavailable, _async_recording_transport, _call_kwargs,
    _failure, _ms_since, _recording_transport, _scrub, ours)
from .redact import redact_headers
from .transport import _now_iso, _try_parse_json, round2

FRAMEWORK_MODES = ("langchain", "langgraph", "llamaindex", "litellm",
                   "crewai", "openai-agents", "requests")
NO_STREAM_MODES = frozenset({"crewai", "openai-agents"})
FRAMEWORK_SURFACES = {mode: ("chat.completions",) for mode in FRAMEWORK_MODES}
FRAMEWORK_SURFACES["requests"] = ("chat.completions", "responses")

#: mode -> the modules it imports, each with the package that provides it.
#: The last package is the one whose version is reported.
_PACKAGES = {
    "langchain": (("langchain_openai", "langchain-openai"),),
    "langgraph": (("langchain_openai", "langchain-openai"),
                  ("langgraph.prebuilt", "langgraph")),
    "llamaindex": (("llama_index.core.llms", "llama-index-core"),
                   ("llama_index.llms.openai_like", "llama-index-llms-openai-like")),
    "litellm": (("litellm", "litellm"),),
    "crewai": (("crewai", "crewai"),),
    "openai-agents": (("agents", "openai-agents"),),
    "requests": (("requests", "requests"),),
}


def framework_versions():
    """The installed version of each framework's package, or None when missing."""
    out = {}
    for mode, packages in _PACKAGES.items():
        try:
            out[mode] = metadata.version(packages[-1][1])
        except metadata.PackageNotFoundError:
            out[mode] = None
    return out


def _import(mode):
    if mode == "litellm":
        # Before the import: otherwise litellm downloads its price list.
        os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")
    modules = {}
    for name, package in _PACKAGES[mode]:
        try:
            modules[name] = importlib.import_module(name)
        except ImportError:
            if mode == "crewai" and sys.version_info >= (3, 14):
                raise SdkUnavailable(package, (
                    "CrewAI is not installed. It needs Python 3.13 or older, "
                    "and this engine runs Python %d.%d." % sys.version_info[:2]))
            raise SdkUnavailable(package)
    return modules


def _plain(value):
    """A framework's return value as JSON."""
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if hasattr(value, "model_dump"):
        try:
            return json.loads(json.dumps(value.model_dump(mode="json"), default=str))
        except Exception:
            return str(value)
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


class _Call:
    """One run: its inputs, and where its attempts are recorded."""

    def __init__(self, mode, surface_id, base_url, secret, body, timeout_ms,
                 max_retries, transport, headers=None, sdk_base_url=None):
        self.mode = mode
        self.surface_id = surface_id
        self.v1 = sdk_base_url.rstrip("/") if sdk_base_url else base_url.rstrip("/") + "/v1"
        #: Default headers, or {} - and then no framework is given any.
        self.headers = dict(headers or {})
        #: `default_headers=...` for a client, only when there are some.
        self.header_options = {"default_headers": self.headers} if self.headers else {}
        self.key = secret or MISSING_KEY
        self.body = body
        self.model = body.get("model")
        self.messages = body.get("messages")
        self.stream = body.get("stream") is True and mode not in NO_STREAM_MODES
        self.extra = {k: v for k, v in body.items() if k not in ("model", "messages", "stream")}
        self.timeout_ms = timeout_ms
        self.timeout = timeout_ms / 1000.0
        self.retries = {} if max_retries is None else {"max_retries": max_retries}
        self.transport = transport
        self.attempts = []
        self.sdk_headers = set()
        self.chunks = []

    def http_client(self):
        import httpx
        import openai
        return openai.DefaultHttpxClient(transport=_recording_transport(
            httpx, self.transport or httpx.HTTPTransport(), self.mode, self.surface_id,
            self.timeout_ms, self.attempts, self.sdk_headers))

    def async_http_client(self):
        import httpx
        import openai
        return openai.DefaultAsyncHttpxClient(transport=_async_recording_transport(
            httpx, self.transport or httpx.AsyncHTTPTransport(), self.mode, self.surface_id,
            self.timeout_ms, self.attempts, self.sdk_headers))

    def streamed(self, iterator):
        for chunk in iterator:
            self.chunks.append(chunk)
        return self.chunks


def _chat_openai(call, modules):
    return modules["langchain_openai"].ChatOpenAI(
        model=call.model, base_url=call.v1, api_key=call.key, timeout=call.timeout,
        http_client=call.http_client(), extra_body=call.extra or None, **call.retries,
        **call.header_options)


def _langchain(call, modules):
    llm = _chat_openai(call, modules)
    if call.stream:
        return call.streamed(llm.stream(call.messages))
    return llm.invoke(call.messages)


def _langgraph(call, modules):
    agent = modules["langgraph.prebuilt"].create_react_agent(_chat_openai(call, modules), tools=[])
    state = {"messages": call.messages}
    if call.stream:
        # The sample's stream yields (token, metadata); the token is what it prints.
        return call.streamed(token for token, _metadata
                             in agent.stream(state, stream_mode="messages"))
    return agent.invoke(state)


def _llamaindex(call, modules):
    import openai
    # additional_kwargs go straight into create(), which refuses a field it
    # does not name, so those travel in its extra_body.
    extra = _call_kwargs(openai.resources.chat.Completions.create, call.extra, False)
    extra.pop("self", None)
    llm = modules["llama_index.llms.openai_like"].OpenAILike(
        model=call.model, api_base=call.v1, api_key=call.key, is_chat_model=True,
        timeout=call.timeout, http_client=call.http_client(),
        additional_kwargs=extra, **call.retries, **call.header_options)
    chat_message = modules["llama_index.core.llms"].ChatMessage
    messages = [chat_message(role=m.get("role"), content=m.get("content"))
                for m in call.messages or []]
    if call.stream:
        return call.streamed(llm.stream_chat(messages))
    return llm.chat(messages)


def _litellm(call, modules):
    import openai
    client = openai.OpenAI(base_url=call.v1, api_key=call.key, timeout=call.timeout,
                           http_client=call.http_client(), **call.header_options)
    # litellm sets the client's retries from its own max_retries (default 2).
    options = dict(call.retries, stream=True) if call.stream else dict(call.retries)
    if call.extra:
        options["extra_body"] = call.extra
    response = modules["litellm"].completion(
        model="openai/%s" % call.model, api_base=call.v1, api_key=call.key,
        messages=call.messages, client=client, timeout=call.timeout, **options)
    if call.stream:
        return call.streamed(response)
    return response


def _crewai(call, modules):
    client_params = {"http_client": call.http_client()}
    client_params.update(call.header_options)
    llm = modules["crewai"].LLM(
        model="openai/%s" % call.model, base_url=call.v1, api_key=call.key,
        timeout=call.timeout, client_params=client_params,
        **call.retries)
    return llm.call(call.messages)


def _openai_agents(call, modules):
    import openai
    agents = modules["agents"]
    agents.set_tracing_disabled(True)  # traces would go to OpenAI, not the gateway
    messages = call.messages or []
    system = [str(m.get("content")) for m in messages if m.get("role") == "system"]
    client = openai.AsyncOpenAI(base_url=call.v1, api_key=call.key, timeout=call.timeout,
                                http_client=call.async_http_client(), **call.retries,
                                **call.header_options)
    agent = agents.Agent(
        name="Assistant", instructions="\n\n".join(system) or None,
        model=agents.OpenAIChatCompletionsModel(model=call.model, openai_client=client),
        model_settings=agents.ModelSettings(extra_body=call.extra or None))

    async def run():
        try:
            return await agents.Runner.run(
                agent, [m for m in messages if m.get("role") != "system"])
        finally:
            await client.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        result = pool.submit(asyncio.run, run()).result()
    return result.final_output


def _requests(call, modules):
    """requests.post, recorded from its own request and response objects."""
    requests = modules["requests"]
    path = "/chat/completions" if call.surface_id == "chat.completions" else "/responses"
    with requests.Session() as session:
        if call.transport is not None:
            session.mount("http://", call.transport)
            session.mount("https://", call.transport)
        prepared = session.prepare_request(requests.Request(
            "POST", call.v1 + path,
            headers=dict(call.headers, Authorization="Bearer " + call.key),
            json=call.body))
        attempt = _requests_attempt(call, prepared)
        # What requests.post does after preparing: proxies and certificates
        # from the environment, then send.
        settings = session.merge_environment_settings(prepared.url, {}, call.stream, None, None)
        t0 = time.perf_counter()
        try:
            response = session.send(prepared, timeout=call.timeout, **settings)
            attempt["ttfbMs"] = round2(response.elapsed.total_seconds() * 1000)
            content = response.content
        except requests.RequestException as error:
            attempt["totalMs"] = _ms_since(t0)
            attempt["transportError"] = (
                "Timed out after %dms" % call.timeout_ms
                if isinstance(error, requests.Timeout) else str(error) or type(error).__name__)
            call.attempts.append(attempt)
            raise
        attempt["totalMs"] = _ms_since(t0)
        attempt["status"] = response.status_code
        attempt["statusText"] = response.reason or ""
        attempt["responseHeaders"] = {k.lower(): v for k, v in response.headers.items()}
        text = content.decode("utf-8", "replace")
        if text:
            attempt["responseBodyText"] = text
        call.attempts.append(attempt)

        response.raise_for_status()
        if call.stream:
            # What the sample's iter_lines() loop prints.
            return call.streamed(line.decode("utf-8", "replace")
                                 for line in content.splitlines() if line)
        return response.json()


def _requests_attempt(call, prepared):
    sent = {k.lower(): v for k, v in prepared.headers.items()}
    call.sdk_headers.update(name for name in sent if name not in OUR_HEADERS)
    attempt = {
        "surface": call.surface_id,
        "mode": call.mode,
        "method": prepared.method,
        "url": prepared.url,
        "requestHeaders": redact_headers(sent),
    }
    raw = prepared.body
    if raw:
        attempt["bodyText"] = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
        parsed = _try_parse_json(attempt["bodyText"])
        if parsed is not None:
            attempt["body"] = parsed
    attempt.update(startedAt=_now_iso(), ttfbMs=0, totalMs=0)
    return attempt


def _http_error_failure(failure, error, secret):
    """requests' HTTPError carries its status on `.response`, not on the error."""
    response = getattr(error, "response", None)
    status = getattr(response, "status_code", None)
    if "status" in failure or not isinstance(status, int):
        return failure
    failure.update(status=status, typed=True)
    body = _try_parse_json(response.text)
    failure["body"] = _scrub(body if body is not None else response.text, secret)
    return failure


_RUNNERS = {
    "langchain": _langchain,
    "langgraph": _langgraph,
    "llamaindex": _llamaindex,
    "litellm": _litellm,
    "crewai": _crewai,
    "openai-agents": _openai_agents,
    "requests": _requests,
}


def run_framework(mode, surface_id, base_url, secret, body, timeout_ms=60000,
                  max_retries=None, transport=None, headers=None, sdk_base_url=None):
    """Run one call through a framework. See the module docstring.

    `transport` is for tests: an `httpx.MockTransport` under the recorder, or a
    requests adapter for the requests mode.
    """
    if mode not in FRAMEWORK_SURFACES:
        raise ValueError("mode must be one of: %s" % ", ".join(FRAMEWORK_MODES))
    if surface_id not in FRAMEWORK_SURFACES[mode]:
        raise ValueError('%s has no sample for surface "%s"' % (mode, surface_id))
    if not isinstance(body, dict):
        raise ValueError("body must be a JSON object")
    check_headers(headers)

    modules = _import(mode)
    call = _Call(mode, surface_id, base_url, secret, body, timeout_ms, max_retries, transport,
                 headers=headers, sdk_base_url=sdk_base_url)
    outcome = {"mode": mode}
    try:
        outcome.update(ok=True, result=_plain(_RUNNERS[mode](call, modules)))
    except Exception as error:
        # The framework's own error is the observation, not a broken lab.
        outcome.update(ok=False, failure=_http_error_failure(_failure(error, secret), error, secret))
        if call.chunks:
            outcome["result"] = _plain(call.chunks)
    outcome["attempts"] = call.attempts
    outcome["sdkHeaders"] = sorted(call.sdk_headers - ours(headers))
    return outcome
