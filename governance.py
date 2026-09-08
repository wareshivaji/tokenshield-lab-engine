"""Governance probes.

A port of the constants in `packages/client/src/governance.ts` that the migrated
endpoints need. The gates themselves are UI-side.
"""

#: Models to probe when the caller names none.
#:
#: Deliberately spread across providers: the question is which ones this key is
#: refused and HOW, so the list has to include models the gateway routes and
#: models it has never heard of. A 404 and a 403 mean different things, and only
#: the 403 exercises the allowedModels gate.
CROSS_PROVIDER_PROBES = (
    "gpt-4o",
    "gpt-4o-mini",
    "azure-gpt-4o",
    "gemini-2.0-flash",
    "gemini-embedding-001",
    "vertex-gemini-2.0-flash",
    "claude-sonnet-4",
    "text-embedding-3-small",
)
