"""FastAPI app serving the endpoints migrated so far.

The payloads are byte-identical to the Node backend's on purpose. `lab diff`
compares them, and a difference introduced for cosmetic reasons - a nicer
`service` name, a version bump - makes the gate meaningless. Where the
implementation genuinely needs to be visible, it goes in a header:
`X-Lab-Impl: python` is set on every response, which the differ records but
does not compare.
"""
import time

from fastapi import FastAPI
from fastapi import Request, Response
from fastapi.responses import JSONResponse

from .cases import PROMPT_CASES, PROMPT_SURFACES, SUITES
from .config import LabConfig
from .store import ExchangeStore
from .surfaces import surface_by_id
from .transport import VALID_SCHEMES, Transport

#: Matches the Node backend's reported version. Bump both together or the gate
#: fails for no reason.
VERSION = "0.1.0"

#: The service name the Node backend reports. Identical here so the migration
#: gate stays meaningful - this names the API contract, not the process.
SERVICE = "tokenshield-lab-server"

_started = time.monotonic()
_config = LabConfig()
_store = ExchangeStore(capacity=_config.history_limit)

app = FastAPI(title="tokenshield lab engine", docs_url=None, redoc_url=None)


@app.middleware("http")
async def stamp_impl(request, call_next):
    """Say which backend answered, without changing the compared body."""
    response = await call_next(request)
    response.headers["X-Lab-Impl"] = "python"
    return response


class LabJSON(JSONResponse):
    """JSON with the charset Node sends.

    Starlette omits `; charset=utf-8`; Fastify includes it. JSON is always UTF-8
    so the two are functionally identical, but the UI and any strict client see
    a different header, and `lab diff` did NOT catch this - it compares body and
    status, not headers. Found by hand on 2026-09-07 and matched here rather
    than left to be discovered by a client.
    """

    media_type = "application/json; charset=utf-8"


@app.get("/api/health")
def health():
    return LabJSON(
        {
            "service": SERVICE,
            "status": "healthy",
            "version": VERSION,
            # int() not round(): the Node side uses process.uptime() truncated,
            # and this field is on the differ's volatile list anyway.
            "uptimeSeconds": int(time.monotonic() - _started),
            "history": {
                "size": _store.size,
                "capacity": _store.capacity,
                "persistence": "none (in-memory only)",
            },
            # Zero until Phase 6 brings the session registry across. Reported
            # rather than omitted, because the UI reads these keys.
            "sessionTargets": {"profiles": 0, "keys": 0},
        }
    )


@app.get("/api/config")
def config():
    return LabJSON(_config.public_view())


#: Same values as the Node backend. A request for more than MAX is clamped, not
#: refused - the UI's "show everything" control sends a large number on purpose.
DEFAULT_RUN_PAGE = 50
MAX_RUN_PAGE = 200


@app.get("/api/scenarios/suites")
def scenario_suites():
    return LabJSON(SUITES)


@app.get("/api/prompts/cases")
def prompt_cases():
    return LabJSON(
        {
            "mcpServerUrl": _config.mock_mcp_origin + "/mock-mcp",
            "surfaces": PROMPT_SURFACES,
            "cases": PROMPT_CASES,
        }
    )


@app.get("/api/runs")
def runs(limit: str = None):
    """History, newest first.

    `limit` is parsed leniently on purpose, matching the TypeScript: anything
    unparseable or non-positive falls back to the default rather than 400ing.
    A malformed paging parameter should not cost someone their run history.
    """
    parsed = None
    if limit is not None:
        try:
            parsed = int(limit, 10)
        except (TypeError, ValueError):
            parsed = None
    effective = min(parsed, MAX_RUN_PAGE) if parsed is not None and parsed > 0 else DEFAULT_RUN_PAGE
    return LabJSON(
        {
            "total": _store.size,
            "capacity": _store.capacity,
            "limit": effective,
            "exchanges": _store.list(effective),
        }
    )


@app.get("/api/runs/{exchange_id}")
def run_by_id(exchange_id: str):
    exchange = _store.get(exchange_id)
    if exchange is None:
        # The apostrophe is U+2019, matching the TypeScript byte for byte. The
        # differ compares error bodies, so a straight quote here would read as
        # a migration failure.
        return LabJSON(
            {"error": "No such exchange in this session’s history"}, status_code=404
        )
    return LabJSON(exchange)


@app.delete("/api/runs", status_code=204)
def clear_runs():
    _store.clear()
    return Response(status_code=204)


#: Field names a caller might send instead of the right ones. Rejected rather
#: than ignored: a caller sending {profile, key} once had both silently dropped,
#: so the run went out with NO credential, came back 401, and the whole suite
#: reported "inconclusive" - which reads as "the gateway is down". A lab that
#: quietly discards your credential and then blames the target is worse than one
#: that crashes.
MISNAMED_TARGET_FIELDS = ("profile", "key", "keyName", "alias", "apiKey")


def _resolve_target(body):
    """(target, error). Never guesses at a credential."""
    misnamed = [f for f in MISNAMED_TARGET_FIELDS if body.get(f) is not None]
    if misnamed:
        return None, (
            "Unrecognised target field(s): %s. "
            'Use "profileId" and "keyAlias" — a dropped credential would run '
            "unauthenticated and look like an outage." % ", ".join(misnamed)
        )

    profile_id = body["profileId"] if isinstance(body.get("profileId"), str) else _config.default_profile_id
    profile = _config.profile(profile_id)
    if profile is None:
        return None, 'Unknown profile "%s"' % profile_id

    raw_alias = body.get("keyAlias")
    key_alias = raw_alias if isinstance(raw_alias, str) and raw_alias else None
    secret = None
    if key_alias is not None:
        secret = _config.secret_for(key_alias)
        if secret is None:
            return None, 'Unknown key alias "%s"' % key_alias

    requested = body.get("scheme")
    scheme = requested if isinstance(requested, str) and requested in VALID_SCHEMES else "bearer"
    return (
        {
            "profile": profile,
            "keyAlias": key_alias,
            "secret": secret,
            "scheme": scheme if secret is not None else "none",
        },
        None,
    )


@app.post("/api/exchange")
async def exchange(request: Request):
    raw = await request.json() if await request.body() else {}
    if not isinstance(raw, dict):
        raw = {}

    surface_id = raw.get("surfaceId") if isinstance(raw.get("surfaceId"), str) else ""
    surface = surface_by_id(surface_id)
    if surface is None:
        return LabJSON({"error": 'Unknown surface "%s"' % surface_id}, status_code=400)

    target, error = _resolve_target(raw)
    if error is not None:
        return LabJSON({"error": error}, status_code=400)

    transport = Transport(
        profile=target["profile"],
        key_alias=target["keyAlias"],
        secret=target["secret"],
        scheme=target["scheme"],
        timeout_ms=_config.timeout_ms,
    )
    result = transport.call(surface, raw.get("body"))
    _store.add(result)
    return LabJSON(result)
