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
import json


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


# ── the transparency items on a Responses payload ──────────────────────────
#
# `mcp_call` and `mcp_list_tools` items exist only on Responses. On chat they
# come back empty, which is the honest answer rather than a gap in the reader:
# the chat path emits no transparency items at all, which is itself a finding.

#: How the gateway marks a truncated tool result. Measured at ~4,032 characters
#: against a documented 120,000 - FINDINGS F-6.
TRUNCATION_MARKER = "truncated by the gateway"


def read_mcp_brokered_calls(body):
    """`output[]` items of type `mcp_call` - tools the GATEWAY ran, not the client."""
    if not isinstance(body, dict):
        return []
    output = body.get("output")
    if not isinstance(output, list):
        return []
    out = []
    for raw in output:
        if not isinstance(raw, dict) or raw.get("type") != "mcp_call":
            continue
        args_text = _str(raw.get("arguments"))
        output_text = raw.get("output") if isinstance(raw.get("output"), str) else None
        call = {
            "id": _str(raw.get("id")),
            "name": _str(raw.get("name")),
            "argumentsText": args_text,
            "serverLabel": _str(raw.get("server_label")),
            "truncated": output_text is not None and TRUNCATION_MARKER in output_text,
        }
        if args_text:
            try:
                call["argumentsParsed"] = json.loads(args_text)
            except (ValueError, TypeError):
                pass  # Malformed arguments are the finding, not a crash.
        if output_text is not None:
            call["output"] = output_text
        error = raw.get("error")
        if isinstance(error, str) and error:
            call["error"] = error
        status = _str(raw.get("status"))
        if status:
            call["status"] = status
        out.append(call)
    return out


def read_mcp_listings(body):
    """`output[]` items of type `mcp_list_tools` - what the model was offered."""
    if not isinstance(body, dict):
        return []
    output = body.get("output")
    if not isinstance(output, list):
        return []
    out = []
    for raw in output:
        if not isinstance(raw, dict) or raw.get("type") != "mcp_list_tools":
            continue
        label = _str(raw.get("server_label"))
        tools = []
        for t in raw.get("tools") or []:
            if not isinstance(t, dict):
                continue
            tool = {
                "name": _str(t.get("name"), _str(t.get("tool"))),
                # Both spellings, because the two MCP endpoints disagree already.
                "hasInputSchema": t.get("input_schema") is not None
                or t.get("inputSchema") is not None,
            }
            description = _str(t.get("description"))
            if description:
                tool["description"] = description
            server_label = _str(t.get("server_label"))
            if server_label:
                tool["serverLabel"] = server_label
            tools.append(tool)
        listing = {
            "id": _str(raw.get("id")),
            "serverLabel": label,
            # Split because the gateway comma-joins every server into one label.
            # Keeping the raw value AND the split list is what lets the check
            # below say how many were joined.
            "serverLabels": [x.strip() for x in label.split(",") if x.strip()],
            "tools": tools,
        }
        error = raw.get("error")
        if isinstance(error, str) and error:
            listing["error"] = error
        status = _str(raw.get("status"))
        if status:
            listing["status"] = status
        out.append(listing)
    return out


def offered_tool_names(body):
    """Every tool name the model was offered, deduplicated and sorted."""
    names = set()
    for listing in read_mcp_listings(body):
        for tool in listing["tools"]:
            if tool["name"]:
                names.add(tool["name"])
    return sorted(names)


def check_mcp_items(body):
    """Divergences from the OpenAI item contract, stated in client terms."""
    issues = []
    listings = read_mcp_listings(body)
    calls = read_mcp_brokered_calls(body)

    for listing in listings:
        # OpenAI server_label names ONE server, and it emits one item per
        # server. A comma-joined value matches no server a client can look up.
        if len(listing["serverLabels"]) > 1:
            issues.append({
                "kind": "server-label-is-a-list",
                "detail": 'server_label carries %d server names joined by commas ("%s"). '
                          "OpenAI emits one mcp_list_tools item per server with a "
                          "single-server label, so a client resolving this value finds nothing."
                          % (len(listing["serverLabels"]), listing["serverLabel"]),
            })

        no_schema = [t["name"] for t in listing["tools"] if not t["hasInputSchema"]]
        if no_schema:
            issues.append({
                "kind": "missing-input-schema",
                "detail": "%d of %d offered tools carry no input_schema, which OpenAI declares "
                          "required: %s%s. The schemas do exist on /v1/mcp/tools, so a client "
                          "rendering this listing cannot show argument shapes it could have "
                          "been given." % (len(no_schema), len(listing["tools"]),
                                           ", ".join(no_schema[:4]),
                                           " and more" if len(no_schema) > 4 else ""),
            })

        # Duplicate names, from LiteLLM own regression test
        # test_no_duplicate_mcp_tools_in_streaming_e2e. They had exactly this
        # bug: the parent handler processed MCP tools once and the streaming
        # iterator processed them again, so the model was offered the same tool
        # twice. It is a brokering bug by nature - anything that assembles a
        # tool list from more than one place can double it.
        counts = {}
        for tool in listing["tools"]:
            counts[tool["name"]] = counts.get(tool["name"], 0) + 1
        dupes = [name for name, n in counts.items() if n > 1]
        if dupes:
            issues.append({
                "kind": "duplicate-tool-name",
                "detail": "The model was offered the same tool more than once: %s. A duplicated "
                          "name makes the model choice ambiguous and cannot be routed back to "
                          "one server." % ", ".join(dupes),
            })

        # LiteLLM asserts name, description AND parameters on every tool handed
        # to the model. The schema was already flagged; description was not.
        no_desc = [t["name"] for t in listing["tools"] if not t.get("description")]
        if no_desc:
            issues.append({
                "kind": "missing-description",
                "detail": "%d offered tools carry no description: %s%s. The description is how "
                          "the model decides whether a tool applies, so an empty one makes the "
                          "tool near-unusable." % (len(no_desc), ", ".join(no_desc[:4]),
                                                   " and more" if len(no_desc) > 4 else ""),
            })

        if "status" in listing:
            issues.append({
                "kind": "nonstandard-status",
                "detail": 'mcp_list_tools carries status="%s"; the OpenAI item has no status '
                          "field." % listing["status"],
            })

    for call in calls:
        if call["truncated"]:
            issues.append({
                "kind": "output-truncated",
                "detail": 'mcp_call "%s" output was truncated by the gateway at %d characters. '
                          "The MODEL saw the truncated result, so the answer is built on less "
                          "than the tool actually returned."
                          % (call["name"], len(call.get("output") or "")),
            })
        if "status" in call:
            issues.append({
                "kind": "nonstandard-status",
                "detail": 'mcp_call carries status="%s"; the OpenAI item has no status field.'
                          % call["status"],
            })

    # Measured on a live org: a request where no tool ran carried no listing at
    # all, though the model demonstrably had the tools. So a client cannot tell
    # "nothing was offered" from "something was offered and not used".
    if calls and not listings:
        issues.append({
            "kind": "listing-absent-though-tool-ran",
            "detail": "A tool ran but no mcp_list_tools item was emitted, so there is no record "
                      "of what was offered.",
        })

    return issues


# ── per-server credential headers ──────────────────────────────────────────
#
# Ported from packages/client/src/mcp.ts in Phase 8.1, because the mock MCP
# server needs them and the mock had to move here before the Node backend could
# be retired. LiteLLM addresses a per-server credential as
# `x-mcp-{alias}-{header}`, which is ambiguous by construction: the separator
# between alias and header is the same character that may appear inside either.

MCP_AUTH_PREFIX = "x-mcp-"


def _title_case_header(name):
    return "-".join(
        p[0].upper() + p[1:].lower() if p else p for p in name.split("-")
    )


def parse_mcp_auth_header(name):
    """Split an `x-mcp-{alias}-{header}` name, or return None.

    None for anything that is not one - including the bare legacy `x-mcp-auth`
    and the scoping header `x-mcp-servers`, neither of which names a server.
    Treating those as aliases would invent a server called "auth".
    """
    lower = name.lower()
    if not lower.startswith(MCP_AUTH_PREFIX):
        return None

    rest = lower[len(MCP_AUTH_PREFIX):]
    cut = rest.find("-")
    # No separator means no header part, so no alias either.
    if cut <= 0 or cut == len(rest) - 1:
        return None

    alias, header = rest[:cut], rest[cut + 1:]
    return {
        "alias": alias,
        "header": _title_case_header(header),
        # A hyphen in the header part is normal (`content-type`), but it also
        # means we cannot tell whether a hyphenated ALIAS got split here.
        # Flagged rather than guessed at.
        "ambiguous": "-" in header,
    }


def group_mcp_auth_headers(headers):
    """Group inbound headers into LiteLLM's per-server shape."""
    out = {}
    for name, value in headers.items():
        parsed = parse_mcp_auth_header(name)
        if parsed is None:
            continue
        out.setdefault(parsed["alias"], {})[parsed["header"]] = value
    return out
