"""Readers for the gateway's two MCP listings.

A port of the parsing half of `packages/client/src/mcp.ts`. Tolerant by design:
a malformed listing yields an empty list rather than an exception, because the
UI must still render and the exchange record still holds the raw body for
anyone who wants to see why the parse came back empty.

The two listings disagree about field names, and that disagreement is the whole
reason both readers exist:

  * `GET /v1/mcp/servers` nests tools under a server, naming each tool `name`.
  * `GET /v1/mcp/tools` flattens them, naming each tool `tool`.

A client written against one reads nothing from the other. Recorded as a
divergence from the MCP specification, which uses `name`.
"""

#: The policies the gateway reports. Anything else becomes `unknown` rather
#: than being passed through: a policy the lab does not recognise must not
#: render as though it were understood.
KNOWN_POLICIES = ("allow", "ask", "block")


def _str(value, fallback=""):
    return value if isinstance(value, str) else fallback


def read_policy(raw):
    value = _str(raw).lower()
    return value if value in KNOWN_POLICIES else "unknown"


def read_mcp_servers(body):
    """`{servers: [...]}` with tools nested under each server."""
    if not isinstance(body, dict):
        return []
    servers = body.get("servers")
    if not isinstance(servers, list):
        return []
    out = []
    for raw in servers:
        if not isinstance(raw, dict):
            continue
        tools = []
        for t in raw.get("tools") or []:
            if not isinstance(t, dict):
                continue
            tool = {"name": _str(t.get("name")), "policy": read_policy(t.get("policy"))}
            description = _str(t.get("description"))
            if description:
                tool["description"] = description
            tools.append(tool)
        out.append(
            {
                "id": _str(raw.get("id")),
                "name": _str(raw.get("name")),
                "transport": _str(raw.get("transport")),
                "tools": tools,
            }
        )
    return out


def read_mcp_tools(body):
    """`{tools: [...]}`, flattened across servers."""
    if not isinstance(body, dict):
        return []
    tools = body.get("tools")
    if not isinstance(tools, list):
        return []
    out = []
    for raw in tools:
        if not isinstance(raw, dict):
            continue
        tool = {
            # The flat listing names the field `tool`, the nested one `name`.
            # Falling back rather than picking one means a change of shape on
            # either endpoint does not silently empty this list.
            "name": _str(raw.get("tool"), _str(raw.get("name"))),
            "policy": read_policy(raw.get("policy")),
        }
        description = _str(raw.get("description"))
        if description:
            tool["description"] = description
        server = _str(raw.get("server"))
        if server:
            tool["server"] = server
        server_id = _str(raw.get("server_id"))
        if server_id:
            tool["serverId"] = server_id
        out.append(tool)
    return out


# ── policy tally ───────────────────────────────────────────────────────────


def tally_policies(tools):
    """Count tools by policy. `total` is included so a caller does not have to
    re-derive it and risk disagreeing with the parts."""
    tally = {"allow": 0, "ask": 0, "block": 0, "unknown": 0, "total": len(tools)}
    for t in tools:
        tally[t["policy"]] += 1
    return tally


# ── wire names ─────────────────────────────────────────────────────────────
#
# The wire name is the only name the model sees and the only one a forced-call
# test can use - and the gateway returns it in no listing, so it is DERIVED
# here. That derivation is verified against gateway source by `lab check`: the
# separator, the length cap and the sanitiser character class are all
# transcribed facts, and a change to any of them silently breaks every name
# shown on Connect.
#
# It does reach clients on the tool-call path, though: a mixed turn returned
# `huggingface__hub_repo_search` in `tool_calls`. See FINDINGS.md F-8.

#: Past this the gateway truncates and appends a digest that cannot be derived.
MAX_WIRE_NAME = 64

#: The separator. Two underscores, verified against internal/mcp/loop.go.
WIRE_SEPARATOR = "__"


def server_slug(server_name):
    """`MS Learn` -> `ms_learn`. Runs of non-alphanumerics collapse to one `_`."""
    out = []
    prev_sep = False
    for ch in server_name.strip().lower():
        if ("a" <= ch <= "z") or ("0" <= ch <= "9"):
            out.append(ch)
            prev_sep = False
        elif out and not prev_sep:
            out.append("_")
            prev_sep = True
    return "".join(out).strip("_")


def wire_name_for(server_name, tool_name, slug_is_ambiguous=False):
    """Derive one tool's wire name, or explain why it cannot be derived.

    Returns a note instead of a name whenever the gateway would append a digest
    we cannot compute. A plausible-looking wrong name is worse than an honest
    gap: it would be pasted into a forced-call test and fail for the wrong
    reason, and the reader would blame the policy rather than the name.
    """
    slug = server_slug(server_name)
    if not slug:
        return {
            "slug": slug,
            "note": "server name has no usable characters; the gateway falls back to its id",
        }
    if slug_is_ambiguous:
        return {
            "slug": slug,
            "note": 'another server shares the slug "%s", so the gateway appends a digest '
                    "that cannot be derived here" % slug,
        }
    sanitised = "".join(
        ch if (ch.isascii() and (ch.isalnum() or ch in "_-")) else "_" for ch in tool_name
    )
    name = slug + WIRE_SEPARATOR + sanitised
    if len(name) > MAX_WIRE_NAME:
        return {
            "slug": slug,
            "note": "over %d characters, so the gateway truncates and appends a digest"
                    % MAX_WIRE_NAME,
        }
    return {"name": name, "slug": slug}


def with_wire_names(servers):
    """Annotate a server listing with each tool's wire name.

    Slug collisions are counted across the WHOLE listing first, because the
    gateway's disambiguating digest only appears when two servers actually
    clash - so whether a name is derivable depends on which other servers are
    present, not on the server alone.
    """
    slug_counts = {}
    for server in servers:
        slug = server_slug(server["name"])
        slug_counts[slug] = slug_counts.get(slug, 0) + 1
    out = []
    for server in servers:
        ambiguous = slug_counts.get(server_slug(server["name"]), 0) > 1
        annotated = dict(server)
        annotated["tools"] = [
            dict(tool, wire=wire_name_for(server["name"], tool["name"], ambiguous))
            for tool in server["tools"]
        ]
        out.append(annotated)
    return out
