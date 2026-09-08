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
from fastapi.responses import JSONResponse

from .config import LabConfig

#: Matches the Node backend's reported version. Bump both together or the gate
#: fails for no reason.
VERSION = "0.1.0"

#: The service name the Node backend reports. Identical here so the migration
#: gate stays meaningful - this names the API contract, not the process.
SERVICE = "tokenshield-lab-server"

_started = time.monotonic()
_config = LabConfig()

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
                "size": 0,
                "capacity": _config.history_limit,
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
