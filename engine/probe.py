"""Driving the Node JS-SDK probe, and turning what it reports into Exchanges.

Convergence Phase 8.1b, and the Python half of D-6/D-7.

## Why a subprocess at all

`openai` and `@anthropic-ai/sdk` are npm packages. The question the SDK-compare
surface answers is "what does a customer's SDK do when it talks to TokenShield"
- what their `catch` block receives, which headers their SDK adds, how it
retries. A Python reimplementation of the OpenAI SDK's retry schedule and error
classification would answer a different question: what OUR reimplementation
does. So the real packages run, in the runtime they were written for, and this
module drives them.

## The division of labour

The probe does HTTP and nothing else. It reports a `ProbeAttempt` per HTTP
attempt - what was sent, what came back, how long it took - with credential
headers already masked on its side of the pipe. This module turns each one into
an Exchange, which means it does the three derived things:

  * `classify()`  - the verdict
  * `parse_gateway_signal()` - the gateway's own headers
  * `redact_body()` / `scrub_text()` - deep redaction

Those exist ONCE, here. The alternative - a Node implementation of each,
compared against this one by golden file - is the mistake that cost 1,826 lines
in the aborted Go migration. See docs/CONVERGENCE.md, D-7 and AD-32.

## What crosses the pipe

The job goes in on **stdin**, never argv: a credential in argv is visible to
every process on the machine. The record comes back on stdout with credential
headers already masked, so no plaintext key crosses in either direction beyond
the one field that has to carry it.

`redact_body` still runs on this side, because the probe does not do deep
redaction and an MCP tool block can carry a third-party credential in the
request BODY, where a header masker never looks.
"""
import json
import os
import subprocess
import sys

from .classify import classify
from .gateways import gateway_facts, kind_by_id
from .redact import redact_body, scrub_text
from .signal import parse_gateway_signal
from .transport import _new_id, _path_of, _try_parse_json, round2

#: Where the built probe lives, relative to this repo.
#:
#: Two repos, side by side. Overridable because a checkout may not use the
#: sibling layout - and because pointing this at `tsx` instead is how the probe
#: gets driven from source during development.
DEFAULT_PROBE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "..", "tokenshield-client-sdk", "packages", "probe", "dist", "probe.js",
)


def probe_command():
    """The argv that runs the probe.

    `TSLAB_PROBE_CMD` takes a full command line, so a developer can point it at
    `npx tsx .../probe.ts` and skip the build. Split on whitespace rather than
    shell-parsed: a path with a space in it goes in TSLAB_PROBE_JS instead, and
    no shell is involved anywhere in this module.
    """
    raw = os.environ.get("TSLAB_PROBE_CMD")
    if raw:
        return raw.split()
    return [os.environ.get("TSLAB_NODE", "node"),
            os.path.normpath(os.environ.get("TSLAB_PROBE_JS") or DEFAULT_PROBE)]


def check_headers(headers):
    """ValueError for default headers that are not an object of one-line text
    values: refused before any client runs (docs/GATEWAYS.md, "Send with")."""
    if headers is not None and not isinstance(headers, dict):
        raise ValueError("headers must be an object of header name to text value")
    for name, value in (headers or {}).items():
        if not isinstance(name, str) or not isinstance(value, str) or not name:
            raise ValueError("headers must be an object of header name to text value")
        if any(c in name + value for c in "\r\n"):
            raise ValueError('header "%s" has a line break in it' % name)


class ProbeUnavailable(Exception):
    """The probe could not be run at all.

    Distinct from "the probe ran and the SDK failed", which is a finding. This
    is a broken lab, and conflating the two reports our own misconfiguration as
    a gateway defect - the failure mode that made a whole `declared`-mode group
    measure an AWS load balancer for four days.
    """


def run_probe(mode, surface_id, body, base_url, secret,
              max_retries=0, timeout_ms=60000, headers=None, sdk_base_url=None):
    """Run one SDK call in the Node probe and return its raw outcome dict.

    `baseUrl` stays the profile's base. `sdkBaseUrl` is the exact base the SDK
    client is built with, from the gateway kind's paths (the request plan in
    engine/gateways.py): it reaches gateways the probe's own rule - base + /v1
    for OpenAI, the base for Anthropic - cannot, such as TrueFoundry, whose
    OpenAI paths have no /v1. `headers` are the client's default headers (a
    gateway's key header when it is not Bearer or x-api-key, a profile's extra
    headers, a session id); {} when there are none.
    """
    check_headers(headers)
    job = {
        "mode": mode,
        "surfaceId": surface_id,
        "baseUrl": base_url,
        "secret": secret,
        "body": body,
        "maxRetries": max_retries,
        "timeoutMs": timeout_ms,
        "headers": dict(headers or {}),
    }
    if sdk_base_url:
        job["sdkBaseUrl"] = sdk_base_url
    cmd = probe_command()

    try:
        proc = subprocess.run(
            cmd,
            input=json.dumps(job),
            capture_output=True,
            text=True,
            # Longer than the job's own timeout: the probe is expected to
            # enforce that and report a transport error, which is a RESULT. Only
            # a probe that has hung past its own deadline should be killed here.
            timeout=(timeout_ms / 1000.0) + 30,
        )
    except FileNotFoundError:
        raise ProbeUnavailable(
            "Probe not found: %s. Build it with `npm run build:probe` "
            "in the client-sdk repo, or set TSLAB_PROBE_CMD." % " ".join(cmd))
    except subprocess.TimeoutExpired:
        raise ProbeUnavailable(
            "Probe did not exit within %ds of its own %dms timeout"
            % (int(timeout_ms / 1000) + 30, timeout_ms))

    text = (proc.stdout or "").strip()
    if not text:
        raise ProbeUnavailable(
            "Probe wrote nothing to stdout (exit %d). stderr: %s"
            % (proc.returncode, (proc.stderr or "").strip()[:500] or "(empty)"))

    # The probe writes exactly one JSON line. Take the last, so anything a
    # dependency logged to stdout ahead of it cannot break parsing.
    try:
        out = json.loads(text.splitlines()[-1])
    except ValueError:
        raise ProbeUnavailable(
            "Probe stdout was not JSON (exit %d): %s" % (proc.returncode, text[:500]))

    if isinstance(out, dict) and "probeError" in out:
        raise ProbeUnavailable(out["probeError"])
    if proc.returncode != 0:
        raise ProbeUnavailable(
            "Probe exited %d without reporting an error" % proc.returncode)
    return out


def _scheme_sent(headers):
    """How the SDK presented the credential, read off what it actually sent.

    Not assumed. The OpenAI SDK sends `Authorization: Bearer`; the Anthropic
    SDK sends `x-api-key`. Recording every SDK call as `bearer` was true only
    while the Anthropic adapter had no surface to run on.
    """
    names = {str(k).lower() for k in (headers or {})}
    if "authorization" in names:
        return "bearer"
    for name in ("x-api-key", "x-portkey-api-key", "x-bf-vk"):
        if name in names:
            return name
    return "none"


def _scrub_headers(headers, secret):
    """The literal secret, should any header still hold it, masked.

    A backstop for key headers a runner may not know yet (a gateway's own, such
    as x-portkey-api-key): a value the runner already masked does not hold the
    secret, so every header it masked is passed through unchanged.
    """
    if not secret:
        return headers
    return {name: scrub_text(value, [secret]) if isinstance(value, str) and secret in value
            else value for name, value in headers.items()}


def exchange_from_attempt(attempt, profile, key_alias, secret, kind=None):
    """Build one Exchange from one ProbeAttempt.

    Everything DERIVED happens here, which is the whole point of the split.
    The attempt carries only what could not be recomputed afterwards.

    `kind` is the gateway kind id for a profile that is not TokenShield: the
    verdict then reads that gateway's shapes and names it, and the exchange
    carries its `gatewayFacts`. None leaves everything exactly as before.
    """
    url = attempt.get("url") or ""
    body = attempt.get("body")

    recorded_request = {
        "method": attempt.get("method") or "GET",
        "url": url,
        "path": _path_of(url),
        # Already masked by the probe. Passed through rather than re-masked:
        # masking a masked value is harmless, but it would hide the fact that
        # the probe is the thing responsible for it.
        "headers": _scrub_headers(attempt.get("requestHeaders") or {}, secret),
    }
    if body is not None:
        recorded_request["body"] = redact_body(body)
    if attempt.get("bodyText") is not None:
        if body is not None:
            # Re-serialised from the REDACTED body rather than passed through,
            # so a credential inside an MCP tool block cannot survive in the
            # text copy. `bodyText` and `body` are different evidence and both
            # are recorded, so both have to be clean.
            recorded_request["bodyText"] = json.dumps(
                redact_body(body), ensure_ascii=False, separators=(",", ":"))
        else:
            # An UNPARSEABLE body has no structure to walk, so redact_body
            # cannot help and the text is all there is. Scrub the known secret
            # at least, rather than recording it verbatim.
            #
            # RESIDUAL LIMIT, stated rather than papered over: this catches the
            # credential this call was made with. A THIRD-PARTY token in an
            # unparseable body would survive, because recognising it needs the
            # key name and there is no parsed key name here. In practice both
            # SDKs serialise valid JSON so this branch should be unreachable -
            # which is exactly why it is scrubbed anyway. "Should be
            # unreachable" is how leaks happen.
            recorded_request["bodyText"] = (
                scrub_text(attempt["bodyText"], [secret]) if secret
                else attempt["bodyText"])

    # A credential was only actually presented if one was configured. The probe
    # sends `missing-key` when it has none, and recording that as "used key X"
    # would be a lie the exchange log then repeats.
    credential_sent = bool(secret)

    out = {
        "id": _new_id(),
        "profileId": profile["id"],
        "profileLabel": profile["label"],
        "baseUrl": profile["baseUrl"],
        "keyAlias": key_alias if credential_sent else None,
        "authScheme": _scheme_sent(recorded_request["headers"]) if credential_sent else "none",
        "surface": attempt.get("surface") or "",
        "mode": attempt.get("mode") or "raw",
        "request": recorded_request,
    }

    timings = {
        "startedAt": attempt.get("startedAt"),
        "ttfbMs": round2(attempt.get("ttfbMs") or 0),
        "totalMs": round2(attempt.get("totalMs") or 0),
    }

    gateway_kind = kind_by_id(kind) if kind not in (None, "tokenshield") else None

    def judged(status, headers, parsed, transport_error=None):
        return classify(status, headers, parsed, transport_error=transport_error, kind=kind)

    def stamped(record, headers, parsed):
        if gateway_kind is not None:
            record["gatewayFacts"] = gateway_facts(gateway_kind, headers, parsed)
        return record

    if attempt.get("transportError") is not None:
        out.update({
            "timings": timings,
            "gateway": {},
            "verdict": judged(0, {}, None, transport_error=attempt["transportError"]),
            "transportError": attempt["transportError"],
        })
        return stamped(out, {}, None)

    headers = {k.lower(): v for k, v in (attempt.get("responseHeaders") or {}).items()}
    raw_text = attempt.get("responseBodyText") or ""
    text = scrub_text(raw_text, [secret]) if secret else raw_text
    parsed = _try_parse_json(text)

    response = {
        "status": attempt.get("status") or 0,
        "statusText": attempt.get("statusText") or "",
        "headers": headers,
    }
    if parsed is not None:
        response["body"] = parsed
    if text:
        response["bodyText"] = text

    gateway = parse_gateway_signal(headers)
    if "guardrailMs" in gateway:
        timings["guardrailMs"] = gateway["guardrailMs"]

    out.update({
        "response": response,
        "timings": timings,
        "gateway": gateway,
        "verdict": judged(response["status"], headers, parsed),
    })
    return stamped(out, headers, parsed)


def outcome_from_probe(raw, profile, key_alias, secret, kind=None):
    """Turn a ProbeOutcome into the wire shape the UI already renders.

    The `SdkOutcome` type in packages/client is that contract and the web reads
    it directly, so this must not drift from it: `mode`, `ok`, optional `result`
    and `failure`, `attempts` as full Exchanges, `sdkHeaders`.
    """
    attempts = [exchange_from_attempt(a, profile, key_alias, secret, kind=kind)
                for a in (raw.get("attempts") or [])]
    out = {"mode": raw.get("mode"), "ok": bool(raw.get("ok"))}
    if "result" in raw and raw["result"] is not None:
        # The SDK's own parsed result, which can echo a prompt back. Redacted
        # for the same reason the request body is.
        out["result"] = redact_body(raw["result"])
    if raw.get("failure") is not None:
        out["failure"] = raw["failure"]
    out["attempts"] = attempts
    out["sdkHeaders"] = raw.get("sdkHeaders") or []
    return out


if __name__ == "__main__":
    # A dry check that the probe is reachable, without needing a gateway or a
    # credential: an unroutable port produces a transport error, which is a
    # successful round trip through the pipe.
    print("probe command: %s" % " ".join(probe_command()))
    try:
        raw = run_probe("openai-sdk", "chat.completions",
                        {"model": "m", "messages": [{"role": "user", "content": "hi"}]},
                        "http://127.0.0.1:59999", None, timeout_ms=3000)
    except ProbeUnavailable as error:
        print("UNAVAILABLE: %s" % error)
        sys.exit(1)
    profile = {"id": "local", "label": "Local gateway", "baseUrl": "http://127.0.0.1:59999"}
    outcome = outcome_from_probe(raw, profile, None, None)
    print("ok=%s failure=%s attempts=%d"
          % (outcome["ok"], (outcome.get("failure") or {}).get("name"), len(outcome["attempts"])))
    print("verdict: %s" % outcome["attempts"][0]["verdict"])
    print("sdkHeaders: %s" % ", ".join(outcome["sdkHeaders"]))
