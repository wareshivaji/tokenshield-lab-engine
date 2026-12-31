"""Preflight — "can I actually use this gateway with this key, right now?"

Six checks, none of which call a provider, so preflight is free to run as often
as you like: liveness, the Claude connectivity probe, auth plus the key's model
catalogue, the gateway's metrics snapshot, and what MCP the key may reach.

If the gateway is unreachable the remaining checks are SKIPPED rather than left
to time out one by one. A wrong base URL should fail in a second, not in a
minute.

A port of `packages/client/src/preflight.ts`. Every detail string matters: the
migration gate compares this payload, and these strings are what a person reads
when something is wrong.
"""
import time
from datetime import datetime, timezone

from .client import extract_models
from .gateways import is_tokenshield
from .mcp import read_mcp_servers, tally_policies, with_wire_names
from .surfaces import surface_by_id
from .transport import round2

#: Short on purpose. Preflight is the "is this thing on?" check, so a hung
#: gateway must not make it feel broken.
PREFLIGHT_TIMEOUT_MS = 10_000

_NO_GATEWAY = "the gateway did not answer /health"
_NO_KEY = "no key selected"


def _to_check(seed):
    """A seed becomes the wire form: exchange -> exchangeId + latencyMs.

    The exchange itself is not inlined - it goes to the store, and the check
    carries only its id. A preflight response with six full exchanges in it
    would be most of a megabyte.
    """
    check = {
        "id": seed["id"],
        "label": seed["label"],
        "status": seed["status"],
        "detail": seed["detail"],
    }
    exchange = seed.get("exchange")
    if exchange is not None:
        check["exchangeId"] = exchange["id"]
        check["latencyMs"] = exchange["timings"]["totalMs"]
    return check


def _skip(check_id, label, reason):
    return {"id": check_id, "label": label, "status": "skip", "detail": "Skipped — " + reason}


def _health_detail(exchange):
    if exchange.get("transportError") is not None:
        return {"id": "reachable", "label": "Gateway reachable", "status": "fail",
                "detail": exchange["transportError"], "exchange": exchange}
    response = exchange.get("response") or {}
    status = response.get("status") or 0
    body = response.get("body") if isinstance(response.get("body"), dict) else {}
    if status == 200 and body.get("status") == "healthy":
        return {
            "id": "reachable", "label": "Gateway reachable", "status": "pass",
            "detail": "%s reported healthy in %sms"
                      % (body.get("service") or "gateway", exchange["timings"]["totalMs"]),
            "exchange": exchange,
        }
    if status == 200:
        return {"id": "reachable", "label": "Gateway reachable", "status": "warn",
                "detail": 'Answered 200 but not the expected {status:"healthy"} body',
                "exchange": exchange}
    return {"id": "reachable", "label": "Gateway reachable", "status": "fail",
            "detail": "/health answered %s" % status, "exchange": exchange}


def _started_at():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + (
        "%03dZ" % (datetime.now(timezone.utc).microsecond // 1000)
    )


#: TokenShield-only checks, listed for another gateway as "not checked".
_TOKENSHIELD_ONLY = (
    ("probe", "Connectivity probe (HEAD /)",
     "it is the startup probe Claude clients send to TokenShield"),
    ("metrics", "Gateway metrics", "the metrics page is TokenShield's own"),
    ("mcp", "MCP servers and tools for this key", "the lab tests TokenShield's MCP endpoints only"),
)


def _run_other_kind(client, has_key, timeout, kind):
    """Preflight for a gateway that is not TokenShield: one GET of the kind's
    models path answers reachable, key accepted and models listed. Free, like
    the rest of preflight: no provider is called."""
    started_at = _started_at()
    t0 = time.perf_counter()
    label = kind["label"]
    exchanges, seeds, models = [], [], []

    if has_key:
        listing = client.list_models(timeout)
    else:
        # No key to present: still worth knowing whether anything answers.
        listing = client.transport.send("models", "GET", "/v1/models", auth="none",
                                        timeout_ms=timeout)
    exchanges.append(listing)
    status = (listing.get("response") or {}).get("status")
    path = listing["request"]["path"]

    if listing.get("transportError") is not None:
        seeds.append({"id": "reachable", "label": "Gateway reachable", "status": "fail",
                      "detail": listing["transportError"], "exchange": listing})
        seeds.append(_skip("auth", "Key accepted", "%s did not answer" % label))
        seeds.append(_skip("catalog", "Models available to this key", "%s did not answer" % label))
    else:
        seeds.append({"id": "reachable", "label": "Gateway reachable", "status": "pass",
                      "detail": "%s answered %s on %s in %sms"
                                % (label, status, path, listing["timings"]["totalMs"]),
                      "exchange": listing})
        if not has_key:
            seeds.append({"id": "auth", "label": "Key accepted", "status": "skip",
                          "detail": "Skipped — no key selected. Pick one to test authentication."})
            seeds.append(_skip("catalog", "Models available to this key", _NO_KEY))
        else:
            ok = listing["verdict"]["kind"] == "ok"
            models = extract_models((listing.get("response") or {}).get("body")) if ok else []
            seeds.append({
                "id": "auth", "label": "Key accepted", "status": "pass" if ok else "fail",
                "detail": "%s accepted the key on %s via %s" % (label, path, listing["authScheme"])
                          if ok else "%s: %s" % (listing["verdict"]["kind"],
                                                 listing["verdict"]["detail"]),
                "exchange": listing,
            })
            catalog = {
                "id": "catalog", "label": "Models available to this key",
                "status": "skip" if not ok else ("pass" if models else "warn"),
                "detail": "Skipped — the key was not accepted" if not ok else (
                    "%d model%s listed on %s" % (len(models), "" if len(models) == 1 else "s",
                                                 path)
                    if models else "%s answered %s with no models in the OpenAI list shape"
                                   % (path, status)),
            }
            if ok:
                catalog["exchange"] = listing
            seeds.append(catalog)

    for check_id, check_label, why in _TOKENSHIELD_ONLY:
        seeds.append({"id": check_id, "label": check_label, "status": "skip",
                      "detail": "Not checked for %s — %s." % (label, why)})

    result = _result(client, has_key, started_at, t0, seeds, exchanges, models)
    result["gatewayKind"] = kind["id"]
    result["exchanges"] = exchanges
    return result


def _result(client, has_key, started_at, t0, seeds, exchanges, models):
    """The response's common part, in the order the UI has always received it."""
    checks = [_to_check(s) for s in seeds]
    return {
        "profile": client.transport.profile,
        "keyAlias": client.transport.key_alias if has_key else None,
        "authScheme": next((e["authScheme"] for e in exchanges if e.get("keyAlias") is not None),
                           "none"),
        "startedAt": started_at,
        "durationMs": round2((time.perf_counter() - t0) * 1000.0),
        # `ok` tolerates a warn: a warn means "worth knowing", a fail means
        # "this will not work". Collapsing them would make preflight red for
        # things that are merely notable.
        "ok": all(c["status"] != "fail" for c in checks),
        "checks": checks,
        "models": models,
    }


def run_preflight(client, has_key, timeout_ms=None):
    """Run the checks and return the response the UI renders."""
    timeout = timeout_ms if timeout_ms is not None else PREFLIGHT_TIMEOUT_MS
    # A fake or older transport has no kind: TokenShield, as before.
    kind = getattr(client.transport, "kind", None)
    if not is_tokenshield(kind):
        return _run_other_kind(client, has_key, timeout, kind)
    started_at = _started_at()
    t0 = time.perf_counter()

    exchanges = []
    seeds = []
    models = []
    metrics = None
    mcp = None

    health = client.health(timeout)
    exchanges.append(health)
    seeds.append(_health_detail(health))

    if health.get("transportError") is not None:
        for check_id, label in (
            ("probe", "Connectivity probe (HEAD /)"),
            ("auth", "Key accepted"),
            ("catalog", "Models available to this key"),
            ("metrics", "Gateway metrics"),
            ("mcp", "MCP servers and tools for this key"),
        ):
            seeds.append(_skip(check_id, label, _NO_GATEWAY))
    else:
        # Sequential, not concurrent. The TypeScript runs these in parallel;
        # here they are ordered, which costs a little wall-clock and buys a
        # deterministic exchange order in the store - and the migration gate
        # compares that order.
        probe = client.probe_root(timeout)
        exchanges.append(probe)
        probe_status = (probe.get("response") or {}).get("status")
        seeds.append({
            "id": "probe", "label": "Connectivity probe (HEAD /)",
            "status": "pass" if probe_status == 200 else "warn",
            "detail": "Answers the startup probe Claude clients send" if probe_status == 200
                      else "Answered %s — clients tolerate this, it only shows up in gateway logs"
                           % (probe_status if probe_status is not None else "nothing"),
            "exchange": probe,
        })

        models_exchange = client.list_models(timeout) if has_key else None

        if models_exchange is None:
            seeds.append({
                "id": "auth", "label": "Key accepted", "status": "skip",
                "detail": "Skipped — no key selected. Pick one to test authentication.",
            })
            seeds.append(_skip("catalog", "Models available to this key", _NO_KEY))
        else:
            exchanges.append(models_exchange)
            ok = models_exchange["verdict"]["kind"] == "ok"
            models = extract_models((models_exchange.get("response") or {}).get("body")) if ok else []
            seeds.append({
                "id": "auth", "label": "Key accepted",
                "status": "pass" if ok else "fail",
                "detail": "Authenticated as %s via %s"
                          % (models_exchange["gateway"].get("organizationId") or "this org",
                             models_exchange["authScheme"])
                          if ok else
                          "%s: %s" % (models_exchange["verdict"]["kind"],
                                      models_exchange["verdict"]["detail"]),
                "exchange": models_exchange,
            })
            catalog = {
                "id": "catalog", "label": "Models available to this key",
                "status": "skip" if not ok else ("pass" if models else "warn"),
                "detail": "Skipped — the key was not accepted" if not ok else (
                    # NOT "allowed for this key". Whether /v1/models filters by
                    # the key is unverified - 53 models came back for a $2 test
                    # key. See FINDINGS.md F-11.
                    "%d model%s returned (key-filtered or org catalogue: unverified)"
                    % (len(models), "" if len(models) == 1 else "s")
                    if models else "Key authenticated but no models are allowed for it"
                ),
            }
            if ok:
                catalog["exchange"] = models_exchange
            seeds.append(catalog)

        metrics_exchange = client.metrics(timeout)
        exchanges.append(metrics_exchange)
        metrics_status = (metrics_exchange.get("response") or {}).get("status")
        metrics_ok = metrics_status == 200
        if metrics_ok:
            metrics = (metrics_exchange.get("response") or {}).get("body")
        seeds.append({
            "id": "metrics", "label": "Gateway metrics",
            "status": "pass" if metrics_ok else "warn",
            "detail": "Snapshot readable — RPM and counters available" if metrics_ok
                      else "/api/v1/metrics answered %s"
                           % (metrics_status if metrics_status is not None else "nothing"),
            "exchange": metrics_exchange,
        })

        # ── 6. MCP entitlement ────────────────────────────────────────────
        # Free: GET /v1/mcp/servers generates nothing. It belongs here because
        # "can I use this key" includes what tools it may reach, and this
        # endpoint goes LIVE on every call rather than reading the 60s cache -
        # so it is the authoritative view, unlike the brokered mcp_list_tools
        # item, which appears only when a tool actually runs.
        if not has_key:
            seeds.append(_skip("mcp", "MCP servers and tools for this key", _NO_KEY))
        else:
            surface = surface_by_id("mcp.servers")
            if surface is None:
                seeds.append(_skip("mcp", "MCP servers and tools for this key",
                                   "Surface not registered"))
            else:
                mcp_exchange = client.call(surface)
                exchanges.append(mcp_exchange)
                mcp_status = (mcp_exchange.get("response") or {}).get("status")
                mcp_ok = mcp_status == 200
                servers = read_mcp_servers((mcp_exchange.get("response") or {}).get("body")) \
                    if mcp_ok else []
                with_wire = with_wire_names(servers)
                all_tools = [t for sv in servers for t in sv["tools"]]
                tally = tally_policies(all_tools)

                if mcp_ok:
                    mcp = {
                        "servers": with_wire,
                        "totals": tally,
                        # A key with entitlement but zero usable tools is worth
                        # calling out on its own: the integration looks broken
                        # to whoever configured it, and nothing else says why.
                        "usable": tally["allow"],
                    }

                if not mcp_ok:
                    # The CAUSE first, not the absence. "answered nothing" hid a
                    # transport error behind a phrase that reads like the gateway
                    # replied emptily - the third time that same mistake was
                    # made here, so the transport error now comes first.
                    detail = mcp_exchange.get("transportError") or (
                        "/v1/mcp/servers answered %s"
                        % (mcp_status if mcp_status is not None else "no response")
                    )
                    status = "warn"
                elif not servers:
                    detail = ('No MCP servers for this key. Note this endpoint cannot '
                              'distinguish "none configured" from "discovery failed"')
                    status = "warn"
                elif tally["allow"] == 0:
                    detail = ("%d server(s) reachable but every tool is blocked — "
                              "the integration will look broken" % len(servers))
                    status = "warn"
                else:
                    detail = "%d tool%s usable across %d server%s" % (
                        tally["allow"], "" if tally["allow"] == 1 else "s",
                        len(servers), "" if len(servers) == 1 else "s",
                    )
                    if tally["block"] > 0:
                        detail += ", %d blocked" % tally["block"]
                    if tally["ask"] > 0:
                        detail += ', %d marked "ask" (unenforceable)' % tally["ask"]
                    status = "pass"

                seeds.append({
                    "id": "mcp", "label": "MCP servers and tools for this key",
                    "status": status, "detail": detail, "exchange": mcp_exchange,
                })

    result = _result(client, has_key, started_at, t0, seeds, exchanges, models)
    if metrics is not None:
        result["metrics"] = metrics
    if mcp is not None:
        result["mcp"] = mcp
    result["exchanges"] = exchanges
    return result
