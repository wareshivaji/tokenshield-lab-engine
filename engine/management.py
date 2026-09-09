"""Minting API keys with a management key.

A port of `packages/client/src/management.ts`.

A `cg-mk-` management key can create `cg-ak-` keys without going near the admin
console, which is what makes governance testable at all: a budget cap cannot be
exercised on a key whose budget is $100 and whose spend is shared with real
traffic. The answer is a disposable key with a two-cent cap.

**This is the one response in the whole tool that contains a live credential.**
`POST /api/v1/management/api-keys` returns the raw new key in its body - shown
once, never again. Recorded naively it would sit in the exchange log, in the
inspector, and in every export of them. So the caller must run the Exchange
through `redact_minted_key` before storing it, and the only place the raw value
survives is the engine's in-memory registry.
"""
import json
import re

from .mask import mask_secret
from .redact import scrub_text

BUDGET_PERIODS = ("daily", "weekly", "monthly", "quarterly", "yearly")


def read_created_key(body):
    """Read the mint response defensively - a shape change must not lose the key.

    Returns None when there is no `api_key`, which is how the caller
    distinguishes a refusal from a success without trusting the status alone.
    """
    if not isinstance(body, dict):
        return None
    api_key = body.get("api_key")
    if not isinstance(api_key, str) or not api_key:
        return None
    created = {"id": body["id"] if isinstance(body.get("id"), str) else "", "api_key": api_key}
    if isinstance(body.get("api_key_prefix"), str):
        created["api_key_prefix"] = body["api_key_prefix"]
    if isinstance(body.get("name"), str):
        created["name"] = body["name"]
    return created


def redact_minted_key(exchange, minted_key):
    """Replace the minted key everywhere it appears in a recorded exchange.

    Called immediately after minting and BEFORE the exchange reaches the store.
    The body is re-parsed from the scrubbed text so the structured copy cannot
    disagree with the raw one - a mismatch there would leave the key visible in
    the inspector while the raw text looked clean.
    """
    response = exchange.get("response")
    if response is None or not minted_key:
        return exchange

    body_text = response.get("bodyText")
    if body_text is None or minted_key not in body_text:
        return exchange

    scrubbed = scrub_text(body_text, [minted_key])
    new_response = dict(response)
    new_response["bodyText"] = scrubbed
    try:
        new_response["body"] = json.loads(scrubbed)
    except (ValueError, TypeError):
        new_response.pop("body", None)
    out = dict(exchange)
    out["response"] = new_response
    return out


def summarise_minted_key(alias, created, name):
    """Everything the browser may know about a freshly minted key."""
    return {"alias": alias, "masked": mask_secret(created["api_key"]),
            "id": created["id"], "name": name}


def alias_for(name, taken):
    """A unique alias derived from the name the operator chose.

    Uppercased and underscored so it reads like the `.env.local` aliases beside
    it, and suffixed rather than overwriting - an alias collision must never
    silently replace an existing key.
    """
    base = re.sub(r"[^A-Z0-9]+", "_", name.strip().upper()).strip("_")[:48] or "MINTED"
    alias = base
    n = 2
    while alias in taken:
        alias = "%s_%d" % (base, n)
        n += 1
    return alias
