"""Did the gateway write this request's OTEL usage record? A read-only check.

The gateway writes one row per request to ClickHouse's `ai_gateway_otel_spans`
(internal/billing/collector.go, otelSpanFromEvent): the usage record in
OpenTelemetry span format, every usage field a key in `SpanAttributes`. This
module finds that row for one exchange and says whether it matches what the lab
saw on the wire.

STRICTLY READ-ONLY, and in three ways at once: every query is a SELECT, every
request carries `readonly=1`, and every value travels as a ClickHouse query
parameter (`{rid:String}`), never formatted into the SQL. The settings live in
.env.local only (`TSLAB_CLICKHOUSE_<PROFILE_ID>`), and /api/config says only
whether they exist.

ONLY THE COLUMNS THE GATEWAY'S INSERT NAMES ARE READ. There is no CREATE TABLE
for this table in the gateway repo, so the table's quick-access columns
(CostUsd, InputTokens, ...) are not known to exist; everything else is derived
from SpanAttributes, under the keys collector.go writes.

What the gateway does NOT record, answered without a query:

  * any endpoint but POST /v1/chat/completions and /v1/responses (otelEndpoints;
    /v1/messages has not moved yet),
  * a request refused at sign-in - every 401, and the auth middleware's other
    refusals (ambiguous_credentials, jwt_key_mapping_required, ...),
  * a request the rate limiter refused (429 "rate limit exceeded"). A BUDGET 429
    is recorded, so it is looked up like any other.
"""
import time
from datetime import datetime, timedelta, timezone

import requests

from .transport import round2

TABLE = "ai_gateway_otel_spans"
USAGE_TABLE = "ai_gateway_usage"

#: The gateway flushes usage every BILLING_BATCH_TIMEOUT_SECONDS, 5 by default,
#: so a row lands within about five seconds. Twelve allows for one slow flush.
POLL_EVERY_S = 1.0
POLL_FOR_S = 12.0
#: How far from the exchange's start a row may be. The OTEL row's Timestamp is
#: when the request STARTED; the old usage row's is when it finished.
WINDOW = timedelta(minutes=15)
QUERY_TIMEOUT_S = 10

OTEL_ENDPOINTS = ("/v1/chat/completions", "/v1/responses")

#: Codes only the gateway's auth middleware answers with. A request refused
#: there never reaches the code that records usage.
AUTH_REFUSAL_CODES = frozenset([
    "missing_api_key", "invalid_api_key", "api_key_expired",
    "invalid_identity_token", "expired_key", "federated_access_disabled",
    "ambiguous_credentials", "jwt_key_mapping_required", "ambiguous_jwt_key_mapping",
    "key_owner_inactive", "auth_provider_unavailable",
])
#: The rate limiter's flat body, and the workload resolver's failed-proof limit.
RATE_LIMIT_CODES = frozenset(["rate limit exceeded", "rate_limit_exceeded"])

#: The root row of the request: no parent, not the smart-routing classifier
#: call that shares its request id (internal/proxy/smartroute.go). Timestamp is
#: rendered in UTC at millisecond precision so the answer does not depend on
#: the server's time zone or the column's precision.
SPAN_SQL = """SELECT
    toString(toDateTime64(Timestamp, 3, 'UTC')) AS ts,
    TraceId, SpanId, SpanName, SpanKind, ServiceName,
    ResourceAttributes, SpanAttributes, Duration, StatusCode, StatusMessage,
    length(RequestBody) AS RequestBodyLength,
    length(ResponseBody) AS ResponseBodyLength,
    length(ToolCalls) AS ToolCallsLength
FROM ai_gateway_otel_spans
WHERE SpanAttributes['tokenshield.request_id'] = {rid:String}
  AND ParentSpanId = ''
  AND SpanAttributes['tokenshield.request.type'] != 'classifier'
  AND Timestamp BETWEEN {from:DateTime64(3, 'UTC')} AND {to:DateTime64(3, 'UTC')}
ORDER BY Timestamp DESC
LIMIT 5"""

USAGE_SQL = """SELECT count() AS n
FROM ai_gateway_usage
WHERE request_id = {rid:String}
  AND request_type != 'classifier'
  AND timestamp BETWEEN {from:DateTime64(3, 'UTC')} AND {to:DateTime64(3, 'UTC')}"""


class ClickHouseError(Exception):
    """A query failed. `str()` is a plain sentence, never a credential."""


def clickhouse_variable(profile_id):
    """`prod-us` -> `TSLAB_CLICKHOUSE_PROD_US`."""
    return "TSLAB_CLICKHOUSE_" + (profile_id or "").upper().replace("-", "_")


class ClickHouse:
    """ClickHouse's HTTP interface, SELECT only. `post` is the test seam."""

    def __init__(self, settings, post=None, timeout_s=QUERY_TIMEOUT_S):
        self._settings = settings
        self._post = post or requests.post
        self._timeout_s = timeout_s

    def select(self, sql, params, table):
        if not sql.lstrip().upper().startswith("SELECT"):
            raise ValueError("only SELECT is ever sent")
        s = self._settings
        query = {"database": s["database"], "readonly": "1"}
        for name, value in params.items():
            query["param_" + name] = value
        try:
            # The credentials travel in headers, not in the URL, so they are in
            # no access log between here and ClickHouse.
            res = self._post(
                s["url"], params=query, data=(sql + "\nFORMAT JSON").encode("utf-8"),
                headers={"X-ClickHouse-User": s["user"], "X-ClickHouse-Key": s["password"],
                         "Content-Type": "text/plain; charset=utf-8"},
                timeout=self._timeout_s,
            )
        except requests.exceptions.RequestException as error:
            raise ClickHouseError("Cannot reach the ClickHouse server in %s (%s)."
                                  % (s["variable"], error.__class__.__name__))
        if res.status_code != 200:
            raise ClickHouseError(_describe_error(res.status_code, res.text or "", s, table))
        try:
            payload = res.json()
        except ValueError:
            raise ClickHouseError("ClickHouse answered with something that is not JSON.")
        rows = payload.get("data") if isinstance(payload, dict) else None
        return rows if isinstance(rows, list) else []


def _first_line(text, limit=240):
    line = next((ln.strip() for ln in text.splitlines() if ln.strip()), "no error text")
    return line if len(line) <= limit else line[:limit] + "…"


def _describe_error(status, text, settings, table):
    upper = text.upper()
    if "UNKNOWN_TABLE" in upper or "CODE: 60." in upper:
        return ("The table %s does not exist in database %s. The gateway's table has not been "
                "created there yet, or %s names the wrong database."
                % (table, settings["database"], settings["variable"]))
    if ("AUTHENTICATION_FAILED" in upper or "CODE: 516." in upper or "CODE: 192." in upper
            or status in (401, 403)):
        return "ClickHouse refused the user or password in %s." % settings["variable"]
    if "UNKNOWN_IDENTIFIER" in upper or "CODE: 47." in upper:
        return ("The table %s does not have the columns the gateway writes: %s"
                % (table, _first_line(text)))
    return "ClickHouse answered %d: %s" % (status, _first_line(text))


# ── reading the exchange ──────────────────────────────────────────────────


def _endpoint_of(exchange):
    request = exchange.get("request") or {}
    if request.get("method") != "POST":
        return None
    path = request.get("path") or ""
    # endswith, not ==: a gateway can sit behind a path prefix on a proxy, and
    # the gateway records its own path either way.
    return next((ep for ep in OTEL_ENDPOINTS if path == ep or path.endswith(ep)), None)


def _error_code(response):
    body = response.get("body")
    if not isinstance(body, dict):
        return None
    error = body.get("error")
    if isinstance(error, dict):
        code = error.get("code")
        return code if isinstance(code, str) else None
    # The flat `{"error": "..."}` envelope of the older handlers.
    return error.strip().lower() if isinstance(error, str) else None


def why_not_recorded(exchange, request_id):
    """The reason the gateway wrote no OTEL row for this exchange, or None."""
    endpoint = _endpoint_of(exchange)
    if endpoint is None:
        request = exchange.get("request") or {}
        return ("The gateway writes OTEL usage only for POST /v1/chat/completions and "
                "/v1/responses, so there is none for %s %s."
                % (request.get("method") or "", request.get("path") or "this request"))
    response = exchange.get("response") or {}
    status = response.get("status") or 0
    if not status and not request_id:
        return "The request got no answer from the gateway, so there is nothing to look up."
    code = _error_code(response) if status else None
    if status == 401 or code in AUTH_REFUSAL_CODES:
        return ("The gateway refused this request at sign-in (%s), and it records no usage "
                "for those." % (code or status))
    if status == 429 and code in RATE_LIMIT_CODES:
        return ("The gateway's rate limiter refused this request (429), and it records no "
                "usage for those.")
    if not request_id:
        return ("The answer carried no X-Request-ID, so it did not come from the gateway "
                "itself - something in front of it answered.")
    return None


def _window(exchange):
    """(from, to) as ClickHouse DateTime64(3) text, around the exchange start."""
    raw = (exchange.get("timings") or {}).get("startedAt") or ""
    try:
        started = datetime.strptime(raw, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except ValueError:
        started = datetime.now(timezone.utc)

    def fmt(t):
        return t.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    return fmt(started - WINDOW), fmt(started + WINDOW)


def _usage_of(exchange):
    """(input, output) tokens the gateway reported to the caller, or Nones.

    Chat says prompt/completion, Responses says input/output. A stream carries
    them on its last usage frame: a chat chunk's `usage`, or Responses'
    `response.completed` event.
    """
    response = exchange.get("response") or {}
    candidates = []
    body = response.get("body")
    if isinstance(body, dict):
        candidates.append(body.get("usage"))
    for chunk in reversed(response.get("chunks") or []):
        parsed = chunk.get("parsed") if isinstance(chunk, dict) else None
        if isinstance(parsed, dict):
            candidates.append(parsed.get("usage"))
            inner = parsed.get("response")
            if isinstance(inner, dict):
                candidates.append(inner.get("usage"))
    for usage in candidates:
        if not isinstance(usage, dict):
            continue
        tokens_in = usage.get("prompt_tokens", usage.get("input_tokens"))
        tokens_out = usage.get("completion_tokens", usage.get("output_tokens"))
        if isinstance(tokens_in, int) and isinstance(tokens_out, int):
            return tokens_in, tokens_out
    return None, None


# ── reading the row ───────────────────────────────────────────────────────


def _number(attrs, key, cast=int):
    try:
        return cast(attrs[key])
    except (KeyError, TypeError, ValueError):
        return None


def _length(row, key):
    try:
        return int(row.get(key) or 0)
    except (TypeError, ValueError):
        return None


def span_from_row(row):
    """The C4 `span` object from one result row."""
    attrs = row.get("SpanAttributes") if isinstance(row.get("SpanAttributes"), dict) else {}
    ts = row.get("ts") or ""
    try:
        # UInt64 arrives quoted in ClickHouse's JSON, hence int(str).
        duration_ms = round2(int(row.get("Duration") or 0) / 1_000_000)
    except (TypeError, ValueError):
        duration_ms = None
    return {
        "timestamp": ts.replace(" ", "T") + "Z" if ts else None,
        "durationMs": duration_ms,
        "statusCode": row.get("StatusCode"),
        "statusMessage": row.get("StatusMessage") or "",
        "spanName": row.get("SpanName"),
        "endpoint": attrs.get("http.route"),
        "provider": attrs.get("gen_ai.provider.name"),
        "requestModel": attrs.get("gen_ai.request.model"),
        "responseModel": attrs.get("gen_ai.response.model"),
        "httpStatus": _number(attrs, "http.response.status_code"),
        "inputTokens": _number(attrs, "gen_ai.usage.input_tokens"),
        "outputTokens": _number(attrs, "gen_ai.usage.output_tokens"),
        "cacheReadTokens": _number(attrs, "gen_ai.usage.cache_read.input_tokens"),
        "costUsd": _number(attrs, "tokenshield.cost_usd", float),
        "authMethod": attrs.get("tokenshield.auth.method"),
        "attributes": attrs,
        # Beyond the contract's list, and cheap: the ids join the row to its
        # child spans, and the lengths say whether payload capture is on
        # without reading a payload.
        "traceId": row.get("TraceId"),
        "spanId": row.get("SpanId"),
        "bodies": {"requestBody": _length(row, "RequestBodyLength"),
                   "responseBody": _length(row, "ResponseBodyLength"),
                   "toolCalls": _length(row, "ToolCallsLength")},
    }


def _check(name, expected, actual, ok):
    """One check. `expected` and `actual` are text or None, so the UI renders
    every check the same way whatever was compared."""
    def text(value):
        return None if value is None else str(value)
    return {"name": name, "ok": ok, "expected": text(expected), "actual": text(actual)}


def checks_for(exchange, span):
    """What the row says against what the lab saw. `ok` is None where there
    is nothing to compare, which is different from a mismatch."""
    response = exchange.get("response") or {}
    request = exchange.get("request") or {}
    status = response.get("status") or 0
    out = []

    out.append(_check("HTTP status matches", status or None, span["httpStatus"],
                      span["httpStatus"] == status if status else None))

    endpoint = _endpoint_of(exchange)
    out.append(_check("Endpoint matches", endpoint, span["endpoint"],
                      span["endpoint"] == endpoint))

    body = request.get("body")
    model = body.get("model") if isinstance(body, dict) else None
    model = model if isinstance(model, str) and model else None
    out.append(_check("Requested model matches", model, span["requestModel"],
                      span["requestModel"] == model if model else None))

    tokens_in, tokens_out = _usage_of(exchange)
    out.append(_check("Input tokens match", tokens_in, span["inputTokens"],
                      span["inputTokens"] == tokens_in if tokens_in is not None else None))
    out.append(_check("Output tokens match", tokens_out, span["outputTokens"],
                      span["outputTokens"] == tokens_out if tokens_out is not None else None))

    credential = exchange.get("credential") or {}
    method = credential.get("authMethod") or "api_key"
    out.append(_check("Sign-in method matches", method, span["authMethod"],
                      span["authMethod"] == method))

    # The gateway's rule (collector.go, otelStatusCode), which is OTEL's for the
    # server side of an HTTP call: only a 5xx is Error. A 4xx stays Unset, and
    # http.response.status_code and error.type say what happened.
    want = ("Error" if status >= 500 else "Unset") if status else None
    out.append(_check("Span status follows OTEL (Error only on 5xx)", want, span["statusCode"],
                      span["statusCode"] == want if want else None))

    cost = span["costUsd"]
    success = 200 <= status < 300
    # Shown as the gateway wrote it (plain decimal), not as a float would print.
    shown = (span.get("attributes") or {}).get("tokenshield.cost_usd")
    out.append(_check("Cost recorded on success", "more than 0" if success else None, shown,
                      (cost is not None and cost > 0) if success else None))
    return out


# ── the lookup ────────────────────────────────────────────────────────────


def _old_row_check(ch, params):
    try:
        rows = ch.select(USAGE_SQL, params, USAGE_TABLE)
        count = int((rows[0] if rows else {}).get("n") or 0)
    except (ClickHouseError, TypeError, ValueError) as error:
        return _check("Old usage row present", "a row in %s" % USAGE_TABLE, str(error), None)
    return _check("Old usage row present", "a row in %s" % USAGE_TABLE,
                  "%d row%s" % (count, "" if count == 1 else "s"), count > 0)


def lookup_usage(exchange, settings, profile_id=None, clickhouse=None,
                 sleep=time.sleep, clock=time.monotonic):
    """The C4 answer for one exchange. Polls for up to POLL_FOR_S seconds.

    `clickhouse`, `sleep` and `clock` are the test seams.
    """
    headers = (exchange.get("response") or {}).get("headers") or {}
    request_id = headers.get("x-request-id") or None
    result = {"status": None, "message": "", "requestId": request_id, "table": TABLE,
              "waitedMs": 0, "span": None, "checks": []}

    def answer(status, message, **extra):
        result.update(extra)
        result["status"], result["message"] = status, message
        return result

    reason = why_not_recorded(exchange, request_id)
    if reason is not None:
        return answer("not_recorded", reason)
    if settings is None:
        return answer("not_configured",
                      "No ClickHouse is set up for this gateway. Add %s=<https url with port>|"
                      "<database>|<user>|<password> to .env.local, ideally a read-only user."
                      % clickhouse_variable(profile_id or exchange.get("profileId")))

    ch = clickhouse or ClickHouse(settings)
    window_from, window_to = _window(exchange)
    params = {"rid": request_id, "from": window_from, "to": window_to}

    started = clock()
    while True:
        try:
            rows = ch.select(SPAN_SQL, params, TABLE)
        except ClickHouseError as error:
            return answer("error", str(error), waitedMs=int((clock() - started) * 1000))
        # Again here, not only in the SQL: a classifier row must never be the
        # one compared, whatever the query returned.
        row = next((r for r in rows if isinstance(r, dict)
                    and (r.get("SpanAttributes") or {}).get("tokenshield.request.type")
                    != "classifier"), None)
        waited = clock() - started
        if row is not None:
            break
        if waited + POLL_EVERY_S > POLL_FOR_S:
            old = _old_row_check(ch, params)
            hint = (" The old usage row IS there, so the OTEL write itself may have failed."
                    if old["ok"] else
                    " The old usage row is not there either: the gateway may not have flushed "
                    "yet. Try again in a few seconds." if old["ok"] is False else "")
            return answer("pending", "No OTEL record yet after %d seconds.%s"
                          % (int(round(waited)), hint),
                          waitedMs=int(waited * 1000), checks=[old])
        sleep(POLL_EVERY_S)

    span = span_from_row(row)
    checks = checks_for(exchange, span) + [_old_row_check(ch, params)]
    failed = [c["name"] for c in checks if c["ok"] is False]
    message = ("Found the OTEL record; every check passed." if not failed
               else "Found the OTEL record, but %d check%s did not match: %s."
               % (len(failed), "" if len(failed) == 1 else "s", ", ".join(failed)))
    return answer("found", message, waitedMs=int(waited * 1000), span=span, checks=checks)
