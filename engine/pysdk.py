"""Driving the official Python SDKs, `openai` and `anthropic`, for SDK compare.

The Python half of what engine/probe.py does with the Node probe: one call
through a customer's real SDK, recorded one HTTP attempt at a time. No
subprocess is needed, because these SDKs are Python packages.

## Contract

    run_sdk(sdk, surface_id, base_url, secret, scheme, body,
            stream=False, timeout_ms=60000, max_retries=None,
            headers=None, sdk_base_url=None) -> outcome
    sdk_versions() -> {"openai-python": "2.30.0", "anthropic-python": "2.25.0"}
                      (None for a package that is not installed)

`sdk` is "openai-python" (surfaces "chat.completions" and "responses") or
"anthropic-python" ("messages"). `scheme` is "bearer", "x-api-key" or "none".
`max_retries=None` keeps the SDK's own default (2 for both), which is what
customers get. `base_url` is the gateway origin, without /v1.

`sdk_base_url`, when given, is the exact base the client is built with, from
the gateway kind's paths (engine/gateways.py): https://gw/v1 for OpenAI on
most gateways, the bare origin on TrueFoundry, https://gw/anthropic for
Bifrost's Anthropic drop-in. Without it the base is built as before: base +
/v1 for openai, the base alone for anthropic. `headers` are default headers
added to the client (a gateway's key header when it is not Bearer or
x-api-key, a profile's extra headers, a session id); the credential headers
below still win, and these names are left out of `sdkHeaders`, since the SDK
did not add them.

The outcome has the shape the Node probe prints, so it goes straight into
`outcome_from_probe(outcome, profile, key_alias, secret)`, and each attempt
into `exchange_from_attempt`, unchanged:

    {"mode": sdk, "ok": bool, "result"?: ..., "failure"?: {...},
     "attempts": [attempt, ...], "sdkHeaders": [sorted header names]}

One attempt per HTTP attempt, retries included, with the Node fields:

    surface, mode, method, url, requestHeaders (credentials masked),
    bodyText?, body?, status?, statusText?, responseHeaders?,
    responseBodyText? (for a stream: the raw SSE frames), transportError?,
    startedAt, ttfbMs, totalMs

`mode` is the `sdk` value, so the web needs "openai-python" and
"anthropic-python" as modes.

`result` is the SDK's return value as JSON; for a stream, the list of events
the SDK yielded. A stream that fails part way keeps the events that arrived
before the error, next to `failure`.

`failure` is what the customer's `except` block receives:

    {"name": exception class, "message": str, "typed": bool,
     "status"?: int, "type"?: str, "code"?: str, "body"?: what the SDK parsed}

`typed` is true when the exception carries an HTTP status, as in Node. `code`
is `.code` (openai) or `.error_code` (anthropic). The secret is scrubbed from
`message` and `body`.

Errors:
  * SdkUnavailable, a ProbeUnavailable: the package is not installed.
    `.package` names it, and the existing 503 handler for ProbeUnavailable
    covers it.
  * ValueError: unknown sdk, a surface that SDK does not have, an unknown
    scheme, or a body that is not a JSON object. A caller error, so a 400.

The call blocks, including the SDK's own sleeps between retries.

## Credentials

  * "bearer": openai `api_key`, anthropic `auth_token`. Both send
    `Authorization: Bearer`.
  * "x-api-key": a default `x-api-key` header, plus a dummy `api_key` whose
    `Authorization` header is omitted through the SDK's own `Omit`, so exactly
    one credential is sent. The same for both SDKs: anthropic 2.x sends
    `api_key` as `Authorization: Bearer`, not as `x-api-key`. (The Node probe
    has no scheme option: openai always sends Bearer and the Anthropic JS SDK
    always sends `x-api-key`.)
  * "none": the dummy `api_key` and the omitted `Authorization`, nothing else.

With no secret, "missing-key" is sent, as the Node probe does. A credential is
always passed explicitly, so neither SDK falls back to a key in the engine's
environment. Other SDK environment settings still apply (OPENAI_ORG_ID,
OPENAI_PROJECT_ID, ANTHROPIC_CUSTOM_HEADERS) and show up in `requestHeaders`.

## How attempts are captured

A transport wrapped around the SDK's own HTTP client sees every request the
SDK sends. It reads the whole response before handing a copy back to the SDK,
as the Node probe does, so a stream is timed to its last byte and its frames
are recorded. Classification, gateway signal and deep redaction still happen
once, in exchange_from_attempt.
"""
import importlib
import inspect
import json
import time
from importlib import metadata

from .probe import ProbeUnavailable, check_headers
from .redact import redact_headers, scrub_text
from .transport import _now_iso, _try_parse_json, round2

#: sdk -> (Python package, surfaces it can run)
SDKS = {
    "openai-python": ("openai", ("chat.completions", "responses")),
    "anthropic-python": ("anthropic", ("messages",)),
}

SCHEMES = ("bearer", "x-api-key", "none")

#: What the Node probe sends when no secret is configured.
MISSING_KEY = "missing-key"

#: Headers any client sends; anything else is the SDK's own. The Node list,
#: plus `host` and `connection`: httpx adds those where this transport sees
#: them, while Node's fetch adds them below where the probe can look.
OUR_HEADERS = frozenset([
    "accept", "authorization", "content-type", "user-agent", "x-api-key",
    "content-length", "accept-encoding", "host", "connection",
])

#: SDK call options that are not body fields.
_CALL_OPTIONS = frozenset(["extra_headers", "extra_query", "extra_body", "timeout"])


class SdkUnavailable(ProbeUnavailable):
    """The SDK package is not installed: a broken lab, not a finding."""

    def __init__(self, package, message=None):
        super().__init__(message or "The %s Python package is not installed. "
                         "Install it with: py -3 -m pip install %s" % (package, package))
        self.package = package


def ours(headers):
    """The lowercased names of the default headers the lab added."""
    return {str(name).lower() for name in (headers or {})}


def sdk_versions():
    """The installed version of each SDK, or None when it is missing."""
    out = {}
    for sdk, (package, _surfaces) in SDKS.items():
        try:
            out[sdk] = metadata.version(package)
        except metadata.PackageNotFoundError:
            out[sdk] = None
    return out


def _http_package(sdk_module):
    """httpx for openai, httpx2 for anthropic 2.x: whichever one the SDK's own
    client class is built on, since a transport from the other one is refused."""
    for cls in sdk_module.DefaultHttpxClient.__mro__:
        if cls.__name__ == "Client" and cls.__module__.startswith("httpx"):
            return importlib.import_module(cls.__module__.partition(".")[0])
    raise ProbeUnavailable("Cannot tell which httpx package %s uses" % sdk_module.__name__)


def _ms_since(t0):
    return round2((time.perf_counter() - t0) * 1000)


def _open_attempt(request, mode, surface_id, sdk_headers):
    """The request half of an attempt record, taken before anything is sent."""
    sent = dict(request.headers.items())
    sdk_headers.update(name for name in sent if name not in OUR_HEADERS)
    # Masked before the record exists, so no later path can leak it.
    attempt = {
        "surface": surface_id,
        "mode": mode,
        "method": request.method,
        "url": str(request.url),
        "requestHeaders": redact_headers(sent),
    }
    raw = request.read()
    if raw:
        attempt["bodyText"] = raw.decode("utf-8", "replace")
        parsed = _try_parse_json(attempt["bodyText"])
        if parsed is not None:
            attempt["body"] = parsed
    attempt.update(startedAt=_now_iso(), ttfbMs=0, totalMs=0)
    return attempt


def _close_on_error(http, attempt, error, t0, timeout_ms, attempts):
    attempt["totalMs"] = _ms_since(t0)
    attempt["transportError"] = (
        "Timed out after %dms" % timeout_ms
        if isinstance(error, http.TimeoutException)
        else str(error) or type(error).__name__)
    attempts.append(attempt)


def _close_with_response(http, attempt, response, content, t0, attempts):
    """Record the response and return the copy the SDK reads instead."""
    attempt["totalMs"] = _ms_since(t0)
    attempt["status"] = response.status_code
    attempt["statusText"] = response.reason_phrase
    attempt["responseHeaders"] = {k.lower(): v for k, v in response.headers.items()}
    text = content.decode("utf-8", "replace")
    if text:
        attempt["responseBodyText"] = text
    attempts.append(attempt)

    # The body is already read and decoded, so the copy drops the
    # headers that would make the SDK decode it again.
    replay = [(k, v) for k, v in response.headers.multi_items()
              if k.lower() not in ("content-encoding", "content-length")]
    return http.Response(response.status_code, headers=replay, content=content,
                         extensions=response.extensions)


def _recording_transport(http, inner, sdk, surface_id, timeout_ms, attempts, sdk_headers):
    """A transport that records each attempt, then hands the SDK a replay."""

    class Recording(http.BaseTransport):
        def handle_request(self, request):
            attempt = _open_attempt(request, sdk, surface_id, sdk_headers)
            t0 = time.perf_counter()
            try:
                response = inner.handle_request(request)
                attempt["ttfbMs"] = _ms_since(t0)
                content = response.read()
            except Exception as error:
                _close_on_error(http, attempt, error, t0, timeout_ms, attempts)
                # Re-raised so the SDK's own retry and error handling run.
                raise
            return _close_with_response(http, attempt, response, content, t0, attempts)

        def close(self):
            inner.close()

    return Recording()


def _async_recording_transport(http, inner, mode, surface_id, timeout_ms, attempts, sdk_headers):
    """The same recorder for an async client (the OpenAI Agents SDK uses AsyncOpenAI)."""

    class AsyncRecording(http.AsyncBaseTransport):
        async def handle_async_request(self, request):
            await request.aread()
            attempt = _open_attempt(request, mode, surface_id, sdk_headers)
            t0 = time.perf_counter()
            try:
                response = await inner.handle_async_request(request)
                attempt["ttfbMs"] = _ms_since(t0)
                content = await response.aread()
            except Exception as error:
                _close_on_error(http, attempt, error, t0, timeout_ms, attempts)
                raise
            return _close_with_response(http, attempt, response, content, t0, attempts)

        async def aclose(self):
            await inner.aclose()

    return AsyncRecording()


def _client(sdk_module, package, base_url, key, scheme, timeout_ms, max_retries, transport,
            extra_headers=None, sdk_base_url=None):
    base = base_url.rstrip("/")
    if sdk_base_url:
        base = sdk_base_url.rstrip("/")
    elif package == "openai":
        # The OpenAI SDK appends paths to a base that already ends /v1; the
        # Anthropic SDK adds /v1 itself.
        base += "/v1"

    if scheme == "bearer":
        options = {"api_key": key} if package == "openai" else {"auth_token": key}
        headers = {}
    else:
        # A dummy credential so neither SDK reads one from the environment;
        # its Authorization header is omitted, so it is never sent.
        options = {"api_key": "unused"}
        headers = {"Authorization": sdk_module.Omit()}
        if scheme == "x-api-key":
            headers["x-api-key"] = key
    if extra_headers:
        # Under the credential headers, which win.
        headers = dict(extra_headers, **headers)

    options.update(base_url=base, default_headers=headers, timeout=timeout_ms / 1000.0,
                   http_client=sdk_module.DefaultHttpxClient(transport=transport))
    if max_retries is not None:
        options["max_retries"] = max_retries
    return (sdk_module.OpenAI if package == "openai" else sdk_module.Anthropic)(**options)


def _method(client, surface_id):
    if surface_id == "chat.completions":
        return client.chat.completions.create
    if surface_id == "responses":
        return client.responses.create
    return client.messages.create


def _call_kwargs(method, body, stream):
    """The body as keyword arguments, the way a Python customer passes it.

    Fields the SDK method does not name go in `extra_body`, which is how a
    customer sends them, so an unknown field reaches the wire instead of
    failing as a TypeError before any request.
    """
    params = inspect.signature(method).parameters
    known = {name for name, p in params.items()
             if p.kind in (p.POSITIONAL_OR_KEYWORD, p.KEYWORD_ONLY)} - _CALL_OPTIONS
    kwargs = {k: v for k, v in body.items() if k in known}
    extra = {k: v for k, v in body.items() if k not in known}
    if extra:
        kwargs["extra_body"] = extra
    if stream:
        kwargs["stream"] = True
    return kwargs


def _jsonable(value):
    return value.to_dict(mode="json") if hasattr(value, "to_dict") else value


def _scrub(value, secret):
    """The secret, and any token by shape, masked in a string or JSON value."""
    if isinstance(value, str):
        return scrub_text(value, [secret])
    return json.loads(scrub_text(json.dumps(value, default=str), [secret]))


def _failure(error, secret):
    """What the customer's `except` block receives, mirroring Node's SdkFailure."""
    message = getattr(error, "message", None)
    if not isinstance(message, str):
        message = str(error)
    status = getattr(error, "status_code", None)
    failure = {
        "name": type(error).__name__,
        "message": _scrub(message, secret),
        "typed": isinstance(status, int),
    }
    if isinstance(status, int):
        failure["status"] = status
    kind = getattr(error, "type", None)
    if isinstance(kind, str):
        failure["type"] = kind
    code = getattr(error, "code", None)
    if code is None:
        code = getattr(error, "error_code", None)
    if isinstance(code, str):
        failure["code"] = code
    body = getattr(error, "body", None)
    if body is not None:
        failure["body"] = _scrub(body, secret)
    return failure


def run_sdk(sdk, surface_id, base_url, secret, scheme, body,
            stream=False, timeout_ms=60000, max_retries=None, transport=None,
            headers=None, sdk_base_url=None):
    """Run one call through the official Python SDK. See the module docstring.

    `transport` is the HTTP transport under the recorder, for tests: an
    `httpx.MockTransport` for openai, an `httpx2.MockTransport` for anthropic.
    """
    if sdk not in SDKS:
        raise ValueError("sdk must be one of: %s" % ", ".join(SDKS))
    package, surfaces = SDKS[sdk]
    if surface_id not in surfaces:
        raise ValueError('%s has no method for surface "%s"' % (sdk, surface_id))
    if scheme not in SCHEMES:
        raise ValueError("scheme must be one of: %s" % ", ".join(SCHEMES))
    if not isinstance(body, dict):
        raise ValueError("body must be a JSON object for the Python SDKs")
    check_headers(headers)

    try:
        sdk_module = importlib.import_module(package)
    except ImportError:
        raise SdkUnavailable(package)
    http = _http_package(sdk_module)

    attempts, sdk_headers, events = [], set(), []
    recorder = _recording_transport(http, transport or http.HTTPTransport(), sdk, surface_id,
                                    timeout_ms, attempts, sdk_headers)
    client = _client(sdk_module, package, base_url, secret or MISSING_KEY, scheme,
                     timeout_ms, max_retries, recorder, extra_headers=headers,
                     sdk_base_url=sdk_base_url)
    outcome = {"mode": sdk}
    try:
        method = _method(client, surface_id)
        result = method(**_call_kwargs(method, body, stream))
        if isinstance(result, sdk_module.Stream):
            for event in result:
                events.append(_jsonable(event))
            result = events
        outcome.update(ok=True, result=_jsonable(result))
    except Exception as error:
        # An SDK error is the observation, not a broken lab.
        outcome.update(ok=False, failure=_failure(error, secret))
        if events:
            outcome["result"] = events
    finally:
        client.close()
    outcome["attempts"] = attempts
    outcome["sdkHeaders"] = sorted(sdk_headers - ours(headers))
    return outcome
