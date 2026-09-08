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
from .redact import redact_body, redact_headers, scrub_text
from .signal import parse_gateway_signal

#: How the credential is presented. `none` means none was carried, which is a
#: different thing from "the key was empty" and is recorded as such.
VALID_SCHEMES = ("bearer", "x-api-key", "x-management-key", "x-admin-key", "none")

#: How the request was constructed, NOT whether it was streamed. The three
#: values distinguish a request this lab built from one a vendor SDK built, which
#: is the whole point of the SDK-compare surface - `buffered` was a guess and the
#: gate caught it. Streaming is recorded in `response.chunks`, not here.
EXCHANGE_MODES = ("raw", "openai-sdk", "anthropic-sdk")

_LAB_USER_AGENT = "tokenshield-lab/0.1.0"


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


def _join_url(base_url, path):
    base = base_url.rstrip("/")
    suffix = path if path.startswith("/") else "/" + path
    return base + suffix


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
    if scheme in ("x-api-key", "x-management-key", "x-admin-key"):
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
    for name in ("x-api-key", "x-management-key", "x-admin-key"):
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


class Transport:
    """Sends and records. One instance per resolved target."""

    def __init__(self, profile, key_alias=None, secret=None, scheme="bearer", timeout_ms=60000):
        self.profile = profile
        self.key_alias = key_alias
        self.secret = secret
        self.scheme = scheme if scheme in VALID_SCHEMES else "bearer"
        self.timeout_ms = timeout_ms

    def call(self, surface, body=None, mode="raw"):
        """Send one request to a surface SPEC and return the Exchange.

        A thin wrapper over `send`, which is the primitive. The two exist
        because most callers have a spec while the client's own methods know
        their path directly and use surface names that are not specs at all -
        `mcp.tools`, `mcp.servers.test`, `mcp.tools.call`.
        """
        return self.send(
            surface["id"], surface["method"], surface["path"], body=body, mode=mode
        )

    def send(self, surface_id, method, path, body=None, accept="application/json",
             mode="raw", timeout_ms=None, auth=None):
        """Send one request and return the Exchange.

        `auth="none"` sends no credential regardless of how this transport was
        configured. The unauthenticated probes - /health, HEAD /, metrics - run
        on the same transport as authenticated calls, and attaching a key to
        them would both be wrong and make the exchange log claim a credential
        was used where none was.
        """
        scheme = "none" if auth == "none" else self.scheme
        url = _join_url(self.profile["baseUrl"], path)

        body_text = None
        if body is not None and method != "GET":
            body_text = json.dumps(body, ensure_ascii=False, separators=(",", ":"))

        outgoing = {"Accept": accept, "User-Agent": _LAB_USER_AGENT}
        if body_text is not None:
            outgoing["Content-Type"] = "application/json"
        outgoing.update(_auth_header_for(scheme, self.secret))

        # A credential was only actually presented if a scheme carried it. The
        # unauthenticated probes run on the same transport as authenticated
        # ones, and recording them as "used key X" would be a lie the exchange
        # log then repeats.
        credential_sent = scheme != "none" and bool(self.secret)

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
            verdict = classify(res.status_code, headers, parsed)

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
            return out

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
                    "verdict": classify(0, {}, None, transport_error=message),
                    "transportError": message,
                }
            )
            return out
