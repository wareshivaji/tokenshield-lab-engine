"""One HTTP call to a gateway, recorded as an `Exchange`.

A faithful port of the buffered path in `packages/client/src/transport.ts`. The
streaming path is Phase 5.

The `Exchange` is the contract: the UI renders it, the history endpoint serves
it, and reports are built from it. Two invariants hold it together.

1. **No raw credential enters an Exchange.** Request headers and body are
   redacted before recording, and the response text is scrubbed for the literal
   secret. A frame or an error message echoing the request would otherwise put
   a live key into the exchange log and every export of it.

2. **The recorded request is the request that was sent.** Redaction produces a
   copy; the bytes on the wire are untouched. A lab that records something it
   did not send is worse than one that records nothing.
"""
import json
import math
import time
import uuid
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests

from .classify import classify
from .gateways import gateway_facts, is_tokenshield, kind_of, plan_request, stream_fact_body
from .redact import redact_body, redact_headers, scrub_text
from .signal import parse_gateway_signal
from .sse import SSEParser
from .wif import API_KEY_CREDENTIAL

#: How the credential is presented. `none` means none was carried, which is a
#: different thing from "the key was empty" and is recorded as such.
#: `x-portkey-api-key` and `x-bf-vk` are other gateways' key headers (Portkey,
#: Bifrost's virtual key), for profiles of those kinds.
VALID_SCHEMES = ("bearer", "x-api-key", "x-management-key", "x-admin-key", "none",
                 "x-portkey-api-key", "x-bf-vk")

#: Schemes sent as `<header>: <secret>`.
_HEADER_SCHEMES = ("x-api-key", "x-management-key", "x-admin-key", "x-portkey-api-key",
                   "x-bf-vk")

#: How the request was constructed, NOT whether it was streamed. The three
#: values distinguish a request this lab built from one a vendor SDK built, which
#: is the whole point of the SDK-compare surface - `buffered` was a guess and the
#: gate caught it. Streaming is recorded in `response.chunks`, not here.
EXCHANGE_MODES = ("raw", "openai-sdk", "anthropic-sdk")

_LAB_USER_AGENT = "tokenshield-lab/0.1.0"

#: What every Claude client sends on /v1/messages. A raw call that leaves it out
#: is not what a customer sends, so the transport adds it - but only on that
#: surface, and only when the caller did not choose a version of its own.
ANTHROPIC_VERSION = "2023-06-01"


def _surface_headers(surface_id, headers):
    """The caller's extra headers, plus `anthropic-version` on `messages`.

    Every other surface gets exactly what the caller passed, which by default
    is nothing: the chat and responses requests are pinned byte for byte.
    """
    out = dict(headers or {})
    if surface_id == "messages" and not any(k.lower() == "anthropic-version" for k in out):
        out["anthropic-version"] = ANTHROPIC_VERSION
    return out


def _now_iso():
    """ISO-8601 with a trailing Z, matching JavaScript's toISOString()."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + (
        "%03dZ" % (datetime.now(timezone.utc).microsecond // 1000)
    )


def round2(value):
    """Two decimal places, the way JavaScript's Math.round does it.

    NOT Python's round(), which is banker's rounding: round(2.675, 2) gives
    2.67 where JavaScript gives 2.68, and round(0.5) gives 0 where JavaScript
    gives 1. This exact mismatch produced a divergence when the same function
    was ported to Go earlier, and it only showed up on a golden comparison.
    Math.round is half-up toward positive infinity, which is floor(v + 0.5).
    """
    return math.floor(value * 100 + 0.5) / 100


def _new_id():
    return str(uuid.uuid4())


def _path_of(url):
    try:
        return urlsplit(url).path or "/"
    except ValueError:
        return url


def _try_parse_json(text):
    if not text:
        return None
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return None


def _auth_header_for(scheme, secret):
    if scheme == "none" or not secret:
        return {}
    if scheme == "bearer":
        return {"Authorization": "Bearer " + secret}
    if scheme in _HEADER_SCHEMES:
        return {scheme: secret}
    return {}


def _scheme_from_headers(headers):
    """Which scheme a set of headers actually presents.

    Observed rather than assumed: `send` knows what it attached, but a record
    built from headers someone else constructed must read them.
    """
    lower = {k.lower(): v for k, v in headers.items()}
    if lower.get("authorization"):
        return "bearer"
    for name in _HEADER_SCHEMES:
        if lower.get(name):
            return name
    return "none"


def _describe_transport_error(error, url):
    """A message that names the cause rather than the symptom.

    "answered nothing" was the old wording and it hid three different failures
    behind one sentence; a reader could not tell a refused connection from a
    DNS failure from a timeout, and the same mistake was made three times in
    this project before the wording was fixed.
    """
    text = str(error) or error.__class__.__name__
    if isinstance(error, requests.exceptions.ConnectTimeout):
        return "Connection to %s timed out" % url
    if isinstance(error, requests.exceptions.ReadTimeout):
        return "%s accepted the connection but sent no response in time" % url
    if isinstance(error, requests.exceptions.SSLError):
        return "TLS failure talking to %s: %s" % (url, text)
    if isinstance(error, requests.exceptions.ConnectionError):
        if "refused" in text.lower():
            return "Connection refused — nothing is listening at %s" % url
        if "name or service" in text.lower() or "nodename" in text.lower():
            return "Cannot resolve the host in %s" % url
        return "Cannot reach %s: %s" % (url, text)
    return text



class _ClientStop(Exception):
    """The console's Stop button. Not an error - a deliberate early end."""


def _scrub_chunk(chunk, secret):
    """Frames are model output, so a credential should never appear in one.

    But "should never" is not "cannot", and a frame echoing the request would
    put a live key into the exchange log and every export of it.
    """
    if not secret or secret not in chunk.get("raw", ""):
        return chunk
    raw = scrub_text(chunk["raw"], [secret])
    out = dict(chunk)
    out["raw"] = raw
    if "parsed" in out:
        reparsed = _try_parse_json(raw)
        if reparsed is not None:
            out["parsed"] = reparsed
        else:
            out.pop("parsed")
    return out

class Transport:
    """Sends and records. One instance per resolved target."""

    def __init__(self, profile, key_alias=None, secret=None, scheme="bearer", timeout_ms=60000,
                 credential=None, profile_headers=None):
        self.profile = profile
        self.key_alias = key_alias
        self.secret = secret
        #: The gateway kind (engine/gateways.py), from the profile: TokenShield
        #: when it names none, and then nothing below behaves differently.
        self.kind = kind_of(profile)
        # None means the request named no scheme, and the request plan picks the
        # kind's key header for each surface: Bearer on TokenShield, as always.
        self.scheme = scheme if scheme is None or scheme in VALID_SCHEMES else "bearer"
        #: The profile's non-secret extra headers, sent on every call. Headers
        #: the caller passes win over these.
        self.profile_headers = dict(profile_headers or {})
        self.timeout_ms = timeout_ms
        #: What `secret` is (contract C2). None means an API key. For a workload
        #: identity alias, `secret` is the token the engine built and this says
        #: which cloud built it. Recorded only; it changes nothing on the wire.
        self.credential = credential

    def _plan(self, surface_id, path, auth, headers, session_id):
        """The request plan (engine/gateways.py) for one call: URL, scheme and
        extra headers. `auth="none"` sends no credential; an explicit `auth`
        overrides the transport's scheme for this call."""
        scheme = "none" if auth == "none" else (auth or self.scheme)
        return plan_request(self.profile, surface_id, path, scheme=scheme,
                            profile_headers=self.profile_headers, session_id=session_id,
                            headers=headers)

    def _stamp_kind(self, out, headers, body):
        """Another kind's exchange names it on the verdict and carries its
        gateway facts. A TokenShield exchange is left exactly as it was."""
        if is_tokenshield(self.kind):
            return out
        out["verdict"]["gatewayKind"] = self.kind["id"]
        out["gatewayFacts"] = gateway_facts(self.kind, headers or {}, body)
        return out

    def _classify(self, status, headers, body, transport_error=None):
        return classify(status, headers, body, transport_error=transport_error,
                        kind=self.kind["id"])

    def _stamp_credential(self, base, credential_sent, per_call_secret=None):
        """Add the exchange's `credential` block - only when one was presented,
        so an unauthenticated probe does not claim one.

        A per-call secret is always a key (minting presents the management key),
        whatever the transport's own credential is.
        """
        if not credential_sent:
            return base
        base["credential"] = (dict(API_KEY_CREDENTIAL)
                              if per_call_secret is not None or self.credential is None
                              else dict(self.credential))
        return base

    def call(self, surface, body=None, mode="raw", headers=None, session_id=None):
        """Send one request to a surface SPEC and return the Exchange.

        A thin wrapper over `send`, which is the primitive. The two exist
        because most callers have a spec while the client's own methods know
        their path directly and use surface names that are not specs at all -
        `mcp.tools`, `mcp.servers.test`, `mcp.tools.call`.
        """
        return self.send(
            surface["id"], surface["method"], surface["path"], body=body, mode=mode,
            headers=headers, session_id=session_id,
        )

    def send(self, surface_id, method, path, body=None, accept="application/json",
             mode="raw", timeout_ms=None, auth=None, secret=None, headers=None,
             session_id=None):
        """Send one request and return the Exchange.

        `headers` are extra request headers - not credentials, which come from
        the scheme - recorded like the rest. `session_id`, already checked, goes
        in the gateway kind's session header (X-Session-Id on TokenShield).

        `auth="none"` sends no credential regardless of how this transport was
        configured. The unauthenticated probes - /health, HEAD /, metrics - run
        on the same transport as authenticated calls, and attaching a key to
        them would both be wrong and make the exchange log claim a credential
        was used where none was.
        """
        plan = self._plan(surface_id, path, auth, headers, session_id)
        scheme = plan.scheme
        # A per-call secret, for the one call that presents a DIFFERENT credential
        # from the transport's own: minting needs the management key while the
        # target still carries the api key. Passing it here rather than building a
        # second transport keeps the exchange attributed to the same target.
        effective_secret = self.secret if secret is None else secret
        url = plan.url

        body_text = None
        if body is not None and method != "GET":
            body_text = json.dumps(body, ensure_ascii=False, separators=(",", ":"))

        outgoing = {"Accept": accept, "User-Agent": _LAB_USER_AGENT}
        if body_text is not None:
            outgoing["Content-Type"] = "application/json"
        outgoing.update(_surface_headers(surface_id, plan.headers))
        outgoing.update(_auth_header_for(scheme, effective_secret))

        # A credential was only actually presented if a scheme carried it. The
        # unauthenticated probes run on the same transport as authenticated
        # ones, and recording them as "used key X" would be a lie the exchange
        # log then repeats.
        credential_sent = scheme != "none" and bool(effective_secret)

        recorded_request = {
            "method": method,
            "url": url,
            "path": _path_of(url),
            "headers": redact_headers(outgoing),
        }
        if body is not None:
            recorded_request["body"] = redact_body(body)
        if body_text is not None:
            recorded_request["bodyText"] = json.dumps(
                redact_body(body), ensure_ascii=False, separators=(",", ":")
            )

        base = {
            "id": _new_id(),
            "profileId": self.profile["id"],
            "profileLabel": self.profile["label"],
            "baseUrl": self.profile["baseUrl"],
            "keyAlias": self.key_alias if credential_sent else None,
            "authScheme": scheme if credential_sent else "none",
            "surface": surface_id,
            "mode": mode,
            "request": recorded_request,
        }

        self._stamp_credential(base, credential_sent, secret)
        return self._perform(base, url, method, outgoing, body_text,
                             timeout_ms if timeout_ms is not None else self.timeout_ms)

    def _perform(self, base, url, method, outgoing, body_text, timeout_ms):
        started_at = _now_iso()
        t0 = time.perf_counter()
        timeout_s = timeout_ms / 1000.0

        try:
            # stream=True so the header arrival can be timed separately from the
            # body: ttfb and total are different numbers and conflating them
            # hides a gateway that answers fast and then stalls.
            res = requests.request(
                method,
                url,
                headers=outgoing,
                data=body_text.encode("utf-8") if body_text is not None else None,
                timeout=timeout_s,
                stream=True,
                allow_redirects=False,
            )
            ttfb_ms = (time.perf_counter() - t0) * 1000.0

            raw_text = "" if method == "HEAD" else res.text
            total_ms = (time.perf_counter() - t0) * 1000.0

            text = scrub_text(raw_text, [self.secret]) if self.secret else raw_text
            headers = {k.lower(): v for k, v in res.headers.items()}
            parsed = _try_parse_json(text)

            response = {
                "status": res.status_code,
                "statusText": res.reason or "",
                "headers": headers,
            }
            if parsed is not None:
                response["body"] = parsed
            if text:
                response["bodyText"] = text

            gateway = parse_gateway_signal(headers)
            verdict = self._classify(res.status_code, headers, parsed)

            timings = {
                "startedAt": started_at,
                "ttfbMs": round2(ttfb_ms),
                "totalMs": round2(total_ms),
            }
            if "guardrailMs" in gateway:
                timings["guardrailMs"] = gateway["guardrailMs"]

            out = dict(base)
            out.update({"response": response, "timings": timings, "gateway": gateway,
                        "verdict": verdict})
            return self._stamp_kind(out, headers, parsed)

        except requests.exceptions.RequestException as error:
            total_ms = (time.perf_counter() - t0) * 1000.0
            if isinstance(error, requests.exceptions.Timeout):
                message = "Timed out after %dms" % timeout_ms
            else:
                message = _describe_transport_error(error, url)
            out = dict(base)
            out.update(
                {
                    "timings": {"startedAt": started_at, "ttfbMs": 0, "totalMs": round2(total_ms)},
                    "gateway": {},
                    "verdict": self._classify(0, {}, None, transport_error=message),
                    "transportError": message,
                }
            )
            return self._stamp_kind(out, {}, None)


    # ── streaming ─────────────────────────────────────────────────────────

    def stream(self, surface_id, method, path, body=None, mode="raw",
               timeout_ms=None, auth=None, on_chunk=None, should_stop=None, headers=None,
               session_id=None):
        """Send one request and read the answer as a stream.

        `on_chunk` is called for every frame as it arrives, which is what lets
        the relay forward frames to the browser live rather than after the fact.
        `should_stop` is polled between reads: the console's Stop button closes
        its request, and that has to propagate upstream or the gateway keeps
        generating tokens nobody is reading.
        """
        plan = self._plan(surface_id, path, auth, headers, session_id)
        scheme = plan.scheme
        effective_secret = self.secret
        url = plan.url
        effective_timeout = timeout_ms if timeout_ms is not None else self.timeout_ms

        body_text = None
        if body is not None and method != "GET":
            body_text = json.dumps(body, ensure_ascii=False, separators=(",", ":"))

        outgoing = {"Accept": "text/event-stream", "User-Agent": _LAB_USER_AGENT}
        if body_text is not None:
            outgoing["Content-Type"] = "application/json"
        outgoing.update(_surface_headers(surface_id, plan.headers))
        outgoing.update(_auth_header_for(scheme, effective_secret))

        credential_sent = scheme != "none" and bool(effective_secret)
        recorded_request = {
            "method": method,
            "url": url,
            "path": _path_of(url),
            "headers": redact_headers(outgoing),
        }
        if body is not None:
            recorded_request["body"] = redact_body(body)
        if body_text is not None:
            recorded_request["bodyText"] = json.dumps(
                redact_body(body), ensure_ascii=False, separators=(",", ":")
            )

        base = {
            "id": _new_id(),
            "profileId": self.profile["id"],
            "profileLabel": self.profile["label"],
            "baseUrl": self.profile["baseUrl"],
            "keyAlias": self.key_alias if credential_sent else None,
            "authScheme": scheme if credential_sent else "none",
            "surface": surface_id,
            "mode": mode,
            "request": recorded_request,
        }

        self._stamp_credential(base, credential_sent)

        started_at = _now_iso()
        t0 = time.perf_counter()
        chunks = []
        # Captured as soon as headers arrive, so an abort or a mid-stream failure
        # still reports the gateway's X-Request-ID - the only handle on "did that
        # aborted stream get billed?".
        captured_headers = {}
        captured_gateway = {}
        stopped = False

        def elapsed_ms():
            return round2((time.perf_counter() - t0) * 1000.0)

        try:
            res = requests.request(
                method, url, headers=outgoing,
                data=body_text.encode("utf-8") if body_text is not None else None,
                timeout=effective_timeout / 1000.0, stream=True, allow_redirects=False,
            )
            ttfb_ms = (time.perf_counter() - t0) * 1000.0
            headers = {k.lower(): v for k, v in res.headers.items()}
            gateway = parse_gateway_signal(headers)
            captured_headers = headers
            captured_gateway = gateway

            # NOT every answer to a streaming request is a stream. A rejection
            # comes back as ordinary JSON, and so does a request the gateway
            # decided not to stream. Reading either with an SSE parser finds no
            # `data:` field and throws the whole body away - so switch on what
            # actually ARRIVED, not on what was asked for.
            is_event_stream = "text/event-stream" in (headers.get("content-type") or "")
            if not res.ok or not is_event_stream:
                raw_text = res.text
                total_ms = (time.perf_counter() - t0) * 1000.0
                text = scrub_text(raw_text, [self.secret]) if self.secret else raw_text
                parsed = _try_parse_json(text)
                response = {"status": res.status_code, "statusText": res.reason or "",
                            "headers": headers}
                if parsed is not None:
                    response["body"] = parsed
                if text:
                    response["bodyText"] = text
                timings = {"startedAt": started_at, "ttfbMs": round2(ttfb_ms),
                           "totalMs": round2(total_ms)}
                if "guardrailMs" in gateway:
                    timings["guardrailMs"] = gateway["guardrailMs"]
                out = dict(base)
                out.update({"response": response, "timings": timings, "gateway": gateway,
                            "verdict": self._classify(res.status_code, headers, parsed)})
                return self._stamp_kind(out, headers, parsed)

            parser = SSEParser()

            def take(frames):
                for chunk in frames:
                    scrubbed = _scrub_chunk(chunk, self.secret) if self.secret else chunk
                    chunks.append(scrubbed)
                    if on_chunk is not None:
                        on_chunk(scrubbed)

            for raw_bytes in res.iter_content(chunk_size=None):
                if should_stop is not None and should_stop():
                    stopped = True
                    break
                if not raw_bytes:
                    continue
                take(parser.push(raw_bytes, elapsed_ms()))
            take(parser.flush(elapsed_ms()))

            if stopped:
                raise _ClientStop()

            total_ms = (time.perf_counter() - t0) * 1000.0
            timings = {"startedAt": started_at, "ttfbMs": round2(ttfb_ms),
                       "totalMs": round2(total_ms)}
            if "guardrailMs" in gateway:
                timings["guardrailMs"] = gateway["guardrailMs"]
            out = dict(base)
            out.update({
                "response": {"status": res.status_code, "statusText": res.reason or "",
                             "headers": headers, "chunks": chunks},
                "timings": timings,
                "gateway": gateway,
                # `body` is undefined on the streaming path: the answer is the
                # frames, and classifying against a body that does not exist
                # would report `none` for an envelope nobody sent.
                "verdict": self._classify(res.status_code, headers, None),
            })
            return self._stamp_kind(out, headers, stream_fact_body(self.kind, chunks))

        except (_ClientStop, requests.exceptions.RequestException) as error:
            total_ms = (time.perf_counter() - t0) * 1000.0
            if isinstance(error, _ClientStop):
                message = "Stopped by the client after %sms and %d frame(s)" % (
                    round2(total_ms), len(chunks))
            elif isinstance(error, requests.exceptions.Timeout):
                message = "Timed out after %dms" % effective_timeout
            else:
                message = _describe_transport_error(error, url)

            # Whatever arrived before the break is KEPT - a partial stream is the
            # whole point of an abort test - along with the response headers, so
            # the request id survives to answer the billing question later.
            out = dict(base)
            if chunks or captured_headers:
                out["response"] = {"status": 0, "statusText": "incomplete",
                                   "headers": captured_headers, "chunks": chunks}
            out.update({
                "timings": {"startedAt": started_at, "ttfbMs": 0, "totalMs": round2(total_ms)},
                "gateway": captured_gateway,
                "verdict": self._classify(0, {}, None, transport_error=message),
                "transportError": message,
            })
            return self._stamp_kind(out, captured_headers, stream_fact_body(self.kind, chunks))
