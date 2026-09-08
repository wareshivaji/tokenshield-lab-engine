"""Credential masking. The only deep implementation, per convergence D-7.

Ported from `packages/client/src/redact.ts` in the client-sdk repo, and it must
stay byte-identical to it: `/api/config` returns masked values, and the
migration gate (`lab diff`) compares that payload between the Node and Python
backends. A masking difference of one character reads as a failed migration.

Why this module is tiny and has its own tests: masking is the last thing between
a credential and a log, a report, an xlsx, or a browser. The TypeScript original
had a bug where a "masked" value kept 10 characters of a 12-character secret,
and it was caught by a test rather than by review.
"""

#: U+2026, the same character the TypeScript uses. Not three dots - a different
#: separator produces a different string and fails the parity gate.
ELLIPSIS = "…"

#: Below this length a secret is replaced entirely rather than partially. A short
#: string masked as prefix+suffix would reveal most of itself.
FULL_MASK_MAX = 12


def mask_secret(raw):
    """Mask a credential for display: first 10, ellipsis, last 4.

    Mirrors `maskSecret` exactly, including the empty-string returns and the
    all-asterisks branch for short values.
    """
    if raw is None:
        return ""
    s = str(raw).strip()
    if not s:
        return ""
    if len(s) <= FULL_MASK_MAX:
        return "*" * len(s)
    return s[:10] + ELLIPSIS + s[-4:]
