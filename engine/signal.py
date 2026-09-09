"""Lifts the gateway's own telemetry out of the response headers.

This is the reason the lab has a backend at all. The gateway sets
`AllowOrigins: "*"` but never `ExposeHeaders`, so a browser can read only the
six CORS-safelisted response headers. `X-Request-ID`, every `X-*-Budget-*`,
`x-should-retry`, `Retry-After` and `x-tokenshield-guardrail-ms` are invisible
to page JavaScript - and they are half the signal we came for.

A faithful port of `packages/client/src/signal.py`'s TypeScript original.
Header names must already be lowercased by the caller.
"""


def _num(value):
    if value is None or str(value).strip() == "":
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return None
    # Match JavaScript's Number(): an integral value renders without a decimal
    # point, so 5.0 must serialise as 5 or the diff gate sees a difference.
    return int(parsed) if parsed == int(parsed) else parsed


def _scope(headers, prefix):
    """One budget scope's trio, or None when none of the three is present."""
    limit = _num(headers.get(prefix + "-limit"))
    spend = _num(headers.get(prefix + "-spend"))
    warning = headers.get(prefix + "-warning")
    if limit is None and spend is None and warning is None:
        return None
    out = {}
    if limit is not None:
        out["limit"] = limit
    if spend is not None:
        out["spend"] = spend
    if warning is not None:
        out["warning"] = warning
    return out


def parse_budget(headers):
    snapshot = {}
    for key, prefix in (
        ("request", "x-budget"),
        ("key", "x-key-budget"),
        ("user", "x-user-budget"),
        ("group", "x-group-budget"),
    ):
        scope = _scope(headers, prefix)
        if scope is not None:
            snapshot[key] = scope
    return snapshot or None


def parse_gateway_signal(headers):
    signal = {}
    for field, header in (
        ("requestId", "x-request-id"),
        ("organizationId", "x-organization-id"),
        ("shouldRetry", "x-should-retry"),
        ("mcpSessionId", "mcp-session-id"),
    ):
        value = headers.get(header)
        if value is not None:
            signal[field] = value
    retry = _num(headers.get("retry-after"))
    if retry is not None:
        signal["retryAfterSeconds"] = retry
    guardrail = _num(headers.get("x-tokenshield-guardrail-ms"))
    if guardrail is not None:
        signal["guardrailMs"] = guardrail
    budget = parse_budget(headers)
    if budget is not None:
        signal["budget"] = budget
    return signal
