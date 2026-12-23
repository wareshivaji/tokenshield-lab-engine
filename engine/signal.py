"""Lifts the gateway's own telemetry out of the response headers.

This is the reason the lab has a backend at all. The gateway sets
`AllowOrigins: "*"`, and since 2026-12 it also sets `ExposeHeaders` - but that
list names only the opt-in `x-mcp-debug-*` headers and the three
`X-TokenShield-*` retrieval headers (internal/server/server.go). `X-Request-ID`,
every `X-*-Budget-*`, the MCP tool counts, `x-should-retry`, `Retry-After` and
`x-tokenshield-guardrail-ms` are still invisible to page JavaScript - and they
are half the signal we came for.

Originally a port of the TypeScript `signal.ts`, which was deleted on
2026-09-08; this is now the only implementation. Header names must already be
lowercased by the caller.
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


#: Budget scopes, in the order the gateway checks them
#: (internal/budget/middleware.go). `X-Budget-*` is the ORGANIZATION budget:
#: until 2026-12-23 this file called it the "request" scope, which sent a
#: reader looking for a per-request cap that does not exist.
_BUDGET_SCOPES = (
    ("org", "x-budget"),
    ("team", "x-team-budget"),
    ("group", "x-group-budget"),
    ("user", "x-user-budget"),
    ("key", "x-key-budget"),
)


def parse_budget(headers):
    snapshot = {}
    for key, prefix in _BUDGET_SCOPES:
        scope = _scope(headers, prefix)
        if scope is not None:
            snapshot[key] = scope
    user = snapshot.get("user")
    if user is not None:
        # The breakdown behind a person's limit: their base budget plus what a
        # manager granted on top, and when the soonest grant runs out. Sent
        # only when a grant exists, so absent means "no grant", not "unknown".
        base = _num(headers.get("x-user-budget-base"))
        granted = _num(headers.get("x-user-budget-granted"))
        expires = headers.get("x-user-budget-grant-expires")
        if base is not None:
            user["base"] = base
        if granted is not None:
            user["granted"] = granted
        if expires:
            user["grantExpires"] = expires
    return snapshot or None


def _id_list(value):
    if value is None:
        return None
    ids = [part.strip() for part in str(value).split(",") if part.strip()]
    return ids or None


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

    # How the gateway's own tool loop went, on a non-streaming chat answer
    # (internal/proxy/handler_mcp.go). Absent when no tool ran - a plain answer
    # is unchanged - so absence is not "zero calls failed".
    for field, header in (
        ("mcpToolCalls", "x-mcp-tool-calls"),
        ("mcpToolErrors", "x-mcp-tool-errors"),
    ):
        value = _num(headers.get(header))
        if value is not None:
            signal[field] = value

    # What grounded a retrieval answer (internal/proxy/vectorstore.go). The
    # only three gateway headers a browser CAN read, which is why they exist.
    stores = _id_list(headers.get("x-tokenshield-vector-stores"))
    if stores is not None:
        signal["vectorStores"] = stores
    for field, header in (
        ("retrievedChunks", "x-tokenshield-retrieved-chunks"),
        ("retrievalErrors", "x-tokenshield-retrieval-errors"),
    ):
        value = _num(headers.get(header))
        if value is not None:
            signal[field] = value
    return signal
