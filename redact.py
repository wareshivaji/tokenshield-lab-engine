"""Deep redaction. The only implementation, per convergence D-7.

A faithful port of `packages/client/src/redact.ts`. Nothing raw ever enters an
`Exchange`: the record is what the UI renders, what the history endpoint serves,
and what a report is built from, so a credential that reaches it reaches all
three.

Two different maskers, and the difference is the whole point:

  * `mask_secret` keeps the first ten characters, so you can tell WHICH gateway
    key was used. Safe only because `cg-ak-`/`cg-mk-` carry a public prefix.
  * `mask_body_secret` reveals nothing. A body credential is arbitrary - a
    third-party token, a password - and keeping ten characters of a
    14-character password returned `hunter2hun…ter2`, which is the whole thing.
    That was found by a test in the TypeScript original, not by review, which is
    why both maskers exist and why this file has its own tests.
"""
import re

from .mask import mask_secret

#: Headers whose value is a credential.
SECRET_HEADERS = frozenset(
    [
        "authorization",
        "x-api-key",
        "x-management-key",
        "x-admin-key",
        "x-goog-api-key",
        "api-key",
        "proxy-authorization",
        "cookie",
        "set-cookie",
    ]
)

#: Any header starting with this carries a per-server MCP credential.
SECRET_HEADER_PREFIX = "x-mcp-"

#: Body keys whose string value must never be recorded.
SECRET_BODY_KEYS = frozenset(
    [
        "authorization",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "client_secret",
        "secret",
        "password",
        "passwd",
        "bearer_token",
        "private_key",
        "token",
    ]
)

_HEADER_SCHEME = re.compile(r"^(Bearer|Basic|Token)\s+(.+)$", re.IGNORECASE)
_BODY_SCHEME = re.compile(r"^(Bearer|Basic|Token|ApiKey)\s+(.*)$", re.IGNORECASE)

#: Fixed width, not the value's length: a short credential must not disclose how
#: short it is. Makes the invariant one sentence - a masked body credential is
#: always `[scheme ]************`.
_BODY_MASK = "*" * 12


def is_secret_header(name):
    lower = name.lower()
    return lower in SECRET_HEADERS or lower.startswith(SECRET_HEADER_PREFIX)


def is_secret_body_key(name):
    lower = name.lower()
    return is_secret_header(lower) or lower in SECRET_BODY_KEYS


def _mask_header_value(name, value):
    if not is_secret_header(name):
        return value
    m = _HEADER_SCHEME.match(value)
    if m:
        # The scheme word is kept: Bearer vs Basic is a real debugging signal
        # and is not itself secret.
        return "%s %s" % (m.group(1), mask_secret(m.group(2)))
    return mask_secret(value)


def redact_headers(headers):
    """A copy with every credential header masked. Never mutates the input."""
    return {name: _mask_header_value(name, value) for name, value in headers.items()}


def mask_body_secret(raw):
    """Mask a credential found in a request BODY. Reveals nothing of it."""
    s = str(raw).strip()
    if not s:
        return ""
    m = _BODY_SCHEME.match(s)
    rest = m.group(2) if m else s
    prefix = (m.group(1) + " ") if m else ""
    return prefix.strip() if not rest else prefix + _BODY_MASK


def redact_body(value):
    """A deep copy with credential-bearing values masked.

    Never mutates the input: the body that goes on the wire must stay intact, or
    the lab would be recording a request it did not send.

    Only STRING values are masked. A JSON Schema can legitimately have a
    property called `token` whose value is an object describing a token, and
    masking that would corrupt the schema rather than protect anything.
    """
    if isinstance(value, dict):
        out = {}
        for key, v in value.items():
            if isinstance(v, str) and is_secret_body_key(key):
                out[key] = mask_body_secret(v)
            else:
                out[key] = redact_body(v)
        return out
    if isinstance(value, list):
        return [redact_body(v) for v in value]
    return value


def scrub_text(text, secrets):
    """Replace any literal secret appearing in free text.

    The backstop for everything the structured maskers cannot see: an error
    message that echoes the request, a provider reply quoting a header, a curl
    line. Longest first, so a secret containing another does not leave a tail.
    """
    if not text:
        return text
    out = text
    for secret in sorted((s for s in secrets if s), key=len, reverse=True):
        out = out.replace(secret, mask_secret(secret))
    return out


def summarise_credential_exposure(headers):
    """Which credential headers were sent, and whether they look right.

    Reports NAMES and a verdict, never values - the point is to answer "did this
    request carry the credential I meant?" without printing it.
    """
    # Lowercase ONCE and look up in the lowered map. Looking up a lowered name
    # in the original dict returns nothing for `Authorization`, which is what
    # every real client actually sends - so the summary reported "no credential
    # kinds" for the commonest case. Caught by the test below.
    lowered = {n.lower(): v for n, v in headers.items()}
    present = sorted(n for n in lowered if is_secret_header(n))
    shapes = []
    for name in present:
        raw = lowered.get(name) or ""
        m = _HEADER_SCHEME.match(raw)
        value = m.group(2) if m else raw
        if value.startswith("cg-ak-"):
            shapes.append("api")
        elif value.startswith("cg-mk-"):
            shapes.append("management")
        elif value:
            shapes.append("other")
    return {
        "headers": present,
        "kinds": sorted(set(shapes)),
        "count": len(present),
    }
