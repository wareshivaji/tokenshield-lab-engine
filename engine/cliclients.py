"""Driving curl and the Go OpenAI SDK for SDK compare.

The docs' "How to use" samples (cloudgov-ui model-samples.ts) tell customers
they can call the gateway with plain curl or with github.com/openai/openai-go.
This module makes those two calls the way the samples write them and records
every HTTP attempt, so SDK compare can put them next to the Node and Python
SDKs.

## Contract

    CLI_MODES = ("curl", "go-openai")
    NO_STREAM_MODES = frozenset({"go-openai"})
    CLI_SURFACES = {"curl": ("chat.completions", "responses"),
                    "go-openai": ("chat.completions",)}
    run_cli(mode, surface_id, base_url, secret, body, timeout_ms=60000,
            headers=None, sdk_base_url=None) -> outcome
    cli_versions() -> {"curl": "8.17.0", "go-openai": "v1.12.0"}
                      (None when curl or go is not on PATH)

`base_url` is the gateway origin, without /v1. Both send
`Authorization: Bearer <secret>`, as the samples do; with no secret,
"missing-key" is sent, as run_sdk does.

`sdk_base_url`, when given, replaces `<base_url>/v1` (a gateway kind's chat
path minus /chat/completions, see engine/gateways.py): curl posts to it plus
/chat/completions or /responses, and Go uses it as the client's base.
`headers` are extra request headers (a gateway's key header, a profile's
extra headers, a session id): more `header =` lines in curl's stdin config,
and `option.WithHeader` in Go. Their names are left out of `sdkHeaders`.

The outcome has run_sdk's shape (see engine/pysdk.py), so it goes straight
into `outcome_from_probe`, and each attempt's `mode` is the mode id:

    {"mode": mode, "ok": bool, "result"?: ..., "failure"?: {...},
     "attempts": [attempt, ...], "sdkHeaders": [sorted header names]}

Errors:
  * ProbeUnavailable: curl or go is not on PATH, the Go build failed, or a
    client produced no outcome. A broken lab, not a finding.
  * ValueError: an unknown mode, a surface that mode does not have, a body
    that is not a JSON object, or a secret with a line break in it.

## curl

The sample's call: POST `<base>/v1/chat/completions` or `/v1/responses`, the
Bearer and Content-Type headers, the body as data, `-N` when `body.stream` is
true. One attempt, no retries and no `--fail`, because the sample has none.
The secret never reaches the command line, where any process could read it:
the headers go in as a curl config on stdin (`-K -`), and the body through a
temp file that is deleted afterwards. `-q` keeps a user's .curlrc out of it,
and `--max-time` is the lab's timeout (the sample has none).

What curl sent comes from its `-v` lines, masked as soon as they are read;
status, response headers and timings from `-w`. ok is a 2xx status. Another
status is a typed `HTTPError` failure; a curl error (connect refused, timeout,
a cut stream) is the attempt's `transportError` and an untyped `CurlError`.
`result` is what curl prints: the parsed JSON body, or the raw text (for a
stream, the SSE frames).

## Go

`goprobe/` (next to `engine/`) is a small program on openai-go v1.12.0 that
makes the sample's `client.Chat.Completions.New` call with the SDK's default
retries and records every attempt through `option.WithMiddleware`. The body
is decoded into `ChatCompletionNewParams`; goprobe/main.go lists the fields
that struct keeps. `stream` is dropped here, since the sample never streams.

The binary is built on first use into the OS temp folder, outside git, and
rebuilt when main.go, go.mod or go.sum is newer than it. The first build
downloads openai-go from the Go module proxy.
"""
import functools
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading

from .probe import ProbeUnavailable, check_headers
from .pysdk import MISSING_KEY, OUR_HEADERS, ours
from .redact import redact_headers, scrub_text
from .transport import _now_iso, _try_parse_json, round2

CLI_MODES = ("curl", "go-openai")

#: Modes whose sample never streams: `stream` is dropped from the body.
NO_STREAM_MODES = frozenset({"go-openai"})

CLI_SURFACES = {
    "curl": ("chat.completions", "responses"),
    "go-openai": ("chat.completions",),
}

#: surface -> the path the curl sample posts to, after the OpenAI base (…/v1)
_CURL_PATHS = {"chat.completions": "/chat/completions", "responses": "/responses"}

#: curl's exit code for --max-time running out.
_CURL_TIMED_OUT = 28

GOPROBE_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "goprobe")

#: A change to any of these rebuilds the binary.
GO_SOURCES = ("main.go", "go.mod", "go.sum")

GO_BUILD_DIR = os.path.join(tempfile.gettempdir(), "tokenshield-lab", "goprobe")
GO_BINARY = os.path.join(GO_BUILD_DIR, "goprobe.exe" if os.name == "nt" else "goprobe")

#: The first build downloads openai-go, so it gets far longer than a call.
_GO_BUILD_TIMEOUT_S = 600

_build_lock = threading.Lock()


# ── versions ───────────────────────────────────────────────────────────────

@functools.lru_cache(maxsize=None)
def _curl_version(curl):
    try:
        proc = subprocess.run([curl, "--version"], capture_output=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    first = proc.stdout.decode("utf-8", "replace").split("\n", 1)[0].split()
    return first[1] if len(first) > 1 and first[0] == "curl" else None


def _go_sdk_version():
    """The openai-go version goprobe/go.mod pins: what the probe runs."""
    try:
        with open(os.path.join(GOPROBE_DIR, "go.mod"), encoding="utf-8") as f:
            match = re.search(r"github\.com/openai/openai-go\s+(v\S+)", f.read())
    except OSError:
        return None
    return match.group(1) if match else None


def cli_versions():
    """The curl version and the openai-go version, or None when the tool is missing."""
    curl = shutil.which("curl")
    return {
        "curl": _curl_version(curl) if curl else None,
        "go-openai": _go_sdk_version() if shutil.which("go") else None,
    }


# ── shared ─────────────────────────────────────────────────────────────────

def _ms(seconds):
    return round2(float(seconds or 0) * 1000)


def _sdk_headers(attempts):
    names = set()
    for attempt in attempts:
        names.update(n for n in attempt.get("requestHeaders") or {} if n not in OUR_HEADERS)
    return sorted(names)


def _scrubbed(value, secret):
    """The value with the secret masked wherever it turned up (it should not)."""
    if not secret:
        return value
    text = json.dumps(value, ensure_ascii=False)
    if secret not in text:
        return value
    return json.loads(scrub_text(text, [secret]))


def _readable(stderr, key):
    """A tool's stderr, safe to put in an error message."""
    lines = [ln for ln in stderr.decode("utf-8", "replace").splitlines()
             if not ln.startswith((">", "<"))]
    return scrub_text("\n".join(lines).strip()[-500:], [key]) or "(empty)"


# ── curl ───────────────────────────────────────────────────────────────────

def _curl_config(key, headers=None):
    """The headers as a curl config, read from stdin with `-K -`: the sample's
    two, then any extra ones."""
    def quoted(value):
        return '"%s"' % value.replace("\\", "\\\\").replace('"', '\\"')
    lines = ["header = %s" % quoted("Authorization: Bearer " + key),
             "header = %s" % quoted("Content-Type: application/json")]
    lines += ["header = %s" % quoted("%s: %s" % (name, value))
              for name, value in (headers or {}).items()]
    return "\n".join(lines) + "\n"


def _verbose_lines(stderr):
    """What curl sent and the status line it got, from its `-v` output.

    The request headers are masked here, before anything else sees them.
    """
    method, sent, status_text, in_request = None, {}, "", False
    for line in stderr.decode("utf-8", "replace").splitlines():
        if line.rstrip() == ">":
            # The blank line that ends the request headers.
            in_request = False
        elif line.startswith("> ") and method is None:
            method, in_request = line[2:].split(" ", 1)[0], True
        elif line.startswith("> ") and in_request:
            name, _, value = line[2:].partition(":")
            sent[name.strip().lower()] = value.strip()
        elif line.startswith("< HTTP/"):
            # The last one wins, past any 100 Continue.
            parts = line[2:].strip().split(" ", 2)
            status_text = parts[2] if len(parts) > 2 else ""
    return method, redact_headers(sent), status_text


def _write_out(stdout):
    """The two JSON objects `-w "%{json}\\n%{header_json}"` printed."""
    text = stdout.decode("utf-8", "replace")
    decoder = json.JSONDecoder()
    try:
        info, end = decoder.raw_decode(text.lstrip())
        rest = text.lstrip()[end:].lstrip()
        headers = decoder.raw_decode(rest)[0] if rest else {}
    except ValueError:
        return None, None
    return info, headers


def _http_failure(status, status_text, parsed, text):
    envelope = parsed.get("error") if isinstance(parsed, dict) else None
    detail = envelope.get("message") if isinstance(envelope, dict) else None
    message = "HTTP %d%s" % (status, " " + status_text if status_text else "")
    failure = {"name": "HTTPError",
               "message": message + (": %s" % detail if isinstance(detail, str) else ""),
               "typed": True, "status": status}
    for field in ("type", "code"):
        value = envelope.get(field) if isinstance(envelope, dict) else None
        if isinstance(value, str):
            failure[field] = value
    if parsed is not None or text:
        failure["body"] = parsed if parsed is not None else text
    return failure


def _run_curl(surface_id, openai_base, key, body, timeout_ms, headers=None):
    curl = shutil.which("curl")
    if not curl:
        raise ProbeUnavailable("curl is not on PATH, so the curl client cannot run.")

    url = openai_base + _CURL_PATHS[surface_id]
    body_text = json.dumps(body, ensure_ascii=False)
    stream = body.get("stream") is True

    with tempfile.TemporaryDirectory(prefix="tslab-curl-") as work:
        request_path = os.path.join(work, "request.json")
        response_path = os.path.join(work, "response.body")
        with open(request_path, "wb") as f:
            f.write(body_text.encode("utf-8"))

        cmd = [curl, "-q", "-K", "-", "-v", "--no-progress-meter"]
        if stream:
            cmd.append("-N")
        cmd += [url, "--data-binary", "@" + request_path, "-o", response_path,
                "--max-time", "%g" % (timeout_ms / 1000.0),
                "-w", "%{json}\n%{header_json}"]

        started_at = _now_iso()
        try:
            proc = subprocess.run(cmd, input=_curl_config(key, headers).encode("utf-8"),
                                  capture_output=True, timeout=timeout_ms / 1000.0 + 30)
        except FileNotFoundError:
            raise ProbeUnavailable("curl is not on PATH, so the curl client cannot run.")
        except subprocess.TimeoutExpired:
            raise ProbeUnavailable("curl did not exit within 30s of its own %dms timeout"
                                   % timeout_ms)

        response_text = ""
        if os.path.exists(response_path):
            with open(response_path, "rb") as f:
                response_text = f.read().decode("utf-8", "replace")

    info, response_headers = _write_out(proc.stdout)
    if info is None:
        raise ProbeUnavailable("curl printed no timings (exit %d). stderr: %s"
                               % (proc.returncode, _readable(proc.stderr, key)))
    method, sent, status_text = _verbose_lines(proc.stderr)

    attempt = {
        "surface": surface_id,
        "mode": "curl",
        "method": method or "POST",
        "url": url,
        "requestHeaders": sent,
        "bodyText": body_text,
        "body": body,
        "startedAt": started_at,
        "ttfbMs": _ms(info.get("time_starttransfer")),
        "totalMs": _ms(info.get("time_total")),
    }
    status = int(info.get("http_code") or 0)
    if status:
        attempt.update(status=status, statusText=status_text, responseHeaders={
            str(k).lower(): ", ".join(v) if isinstance(v, list) else str(v)
            for k, v in (response_headers or {}).items()})
        if response_text:
            attempt["responseBodyText"] = response_text

    exit_code = int(info.get("exitcode", proc.returncode) or 0)
    parsed = _try_parse_json(response_text)
    outcome = {"mode": "curl"}
    if exit_code:
        error = info.get("errormsg") or "curl exited %d" % exit_code
        attempt["transportError"] = ("Timed out after %dms" % timeout_ms
                                     if exit_code == _CURL_TIMED_OUT else error)
        outcome.update(ok=False, failure={"name": "CurlError", "typed": False,
                                          "message": "curl: (%d) %s" % (exit_code, error)})
        if 200 <= status < 300 and response_text:
            # A stream cut part way: what arrived before the error.
            outcome["result"] = parsed if parsed is not None else response_text
    elif 200 <= status < 300:
        outcome.update(ok=True, result=parsed if parsed is not None else response_text)
    else:
        outcome.update(ok=False, failure=_http_failure(status, status_text, parsed,
                                                       response_text))
    outcome["attempts"] = [attempt]
    outcome["sdkHeaders"] = _sdk_headers(outcome["attempts"])
    return outcome


# ── Go ─────────────────────────────────────────────────────────────────────

def _newest_source():
    return max(os.path.getmtime(os.path.join(GOPROBE_DIR, name))
               for name in GO_SOURCES if os.path.exists(os.path.join(GOPROBE_DIR, name)))


def go_binary():
    """The built probe, built or rebuilt first when it is missing or stale."""
    go = shutil.which("go")
    if not go:
        raise ProbeUnavailable("go is not on PATH, so the Go OpenAI client cannot be built.")
    if not os.path.exists(os.path.join(GOPROBE_DIR, "main.go")):
        raise ProbeUnavailable("The Go probe source is missing: %s" % GOPROBE_DIR)

    with _build_lock:
        if os.path.exists(GO_BINARY) and os.path.getmtime(GO_BINARY) >= _newest_source():
            return GO_BINARY
        os.makedirs(GO_BUILD_DIR, exist_ok=True)
        staging = "%s.%d.tmp" % (GO_BINARY, os.getpid())
        try:
            proc = subprocess.run([go, "build", "-o", staging, "."], cwd=GOPROBE_DIR,
                                  capture_output=True, timeout=_GO_BUILD_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            raise ProbeUnavailable("Building the Go probe took longer than %ds"
                                   % _GO_BUILD_TIMEOUT_S)
        if proc.returncode != 0:
            raise ProbeUnavailable("Building the Go probe failed (go build exit %d): %s"
                                   % (proc.returncode, _readable(proc.stderr, "")))
        try:
            os.replace(staging, GO_BINARY)
        except OSError as error:
            raise ProbeUnavailable("Could not put the built Go probe in place (%s); "
                                   "another run may be using it, try again." % error)
        return GO_BINARY


def _run_go(surface_id, openai_base, key, body, timeout_ms, headers=None):
    binary = go_binary()
    job = {"surface": surface_id, "baseUrl": openai_base,
           "secret": key, "body": body, "timeoutMs": timeout_ms}
    if headers:
        job["headers"] = dict(headers)
    try:
        # Retries run inside the probe's own deadline, so this is only a backstop.
        proc = subprocess.run([binary], input=json.dumps(job).encode("utf-8"),
                              capture_output=True, timeout=timeout_ms / 1000.0 + 30)
    except FileNotFoundError:
        raise ProbeUnavailable("The built Go probe is missing: %s" % binary)
    except subprocess.TimeoutExpired:
        raise ProbeUnavailable("The Go probe did not exit within 30s of its own %dms timeout"
                               % timeout_ms)

    text = proc.stdout.decode("utf-8", "replace").strip()
    if not text:
        raise ProbeUnavailable("The Go probe wrote nothing (exit %d). stderr: %s"
                               % (proc.returncode, _readable(proc.stderr, key)))
    try:
        out = json.loads(text.splitlines()[-1])
    except ValueError:
        raise ProbeUnavailable("The Go probe's output was not JSON (exit %d)" % proc.returncode)
    if isinstance(out, dict) and "probeError" in out:
        raise ProbeUnavailable(scrub_text(str(out["probeError"]), [key]))
    if proc.returncode != 0 or not isinstance(out, dict):
        raise ProbeUnavailable("The Go probe exited %d without an outcome" % proc.returncode)
    return out


# ── entry point ────────────────────────────────────────────────────────────

def run_cli(mode, surface_id, base_url, secret, body, timeout_ms=60000,
            headers=None, sdk_base_url=None):
    """Run one call through curl or the Go OpenAI SDK. See the module docstring."""
    if mode not in CLI_SURFACES:
        raise ValueError("mode must be one of: %s" % ", ".join(CLI_MODES))
    if surface_id not in CLI_SURFACES[mode]:
        raise ValueError('%s has no call for surface "%s"' % (mode, surface_id))
    if not isinstance(body, dict):
        raise ValueError("body must be a JSON object for %s" % mode)
    key = secret or MISSING_KEY
    if "\n" in key or "\r" in key:
        raise ValueError("the secret has a line break in it")
    check_headers(headers)
    openai_base = (sdk_base_url.rstrip("/") if sdk_base_url
                   else base_url.rstrip("/") + "/v1")

    if mode in NO_STREAM_MODES:
        body = {k: v for k, v in body.items() if k != "stream"}
    if mode == "curl":
        outcome = _run_curl(surface_id, openai_base, key, body, timeout_ms, headers)
    else:
        outcome = _run_go(surface_id, openai_base, key, body, timeout_ms, headers)
    if headers and isinstance(outcome.get("sdkHeaders"), list):
        outcome["sdkHeaders"] = [n for n in outcome["sdkHeaders"] if n not in ours(headers)]
    return _scrubbed(outcome, secret)
