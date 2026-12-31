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
        # Other gateways' key headers (engine/gateways.py): Portkey's API key,
        # its legacy virtual key and its config (an inline config can carry
        # provider keys), and Bifrost's virtual key. The client's redact.ts
        # lists the same four.
        "x-portkey-api-key",
        "x-portkey-virtual-key",
        "x-portkey-config",
        "x-bf-vk",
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

    Then any workload identity token or JWT by SHAPE, known or not: a signed
    AWS proof is a live credential for fifteen minutes, and a token the lab did
    not send is still somebody's.
    """
    if not text:
        return text
    out = text
    for secret in sorted((s for s in secrets if s), key=len, reverse=True):
        out = out.replace(secret, mask_secret(secret))
    return mask_token_shapes(out)


#: A workload identity token or a JWT, anywhere in free text. The JWT branch
#: wants `eyJ` on the first TWO segments (a JSON header and a JSON payload), so
#: ordinary base64 that happens to start `eyJ` is left alone.
_TOKEN_SHAPE = re.compile(
    r"ts-(?:aws|azure)-v1\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+"
    r"|eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*"
)


def mask_token_shapes(text):
    """Mask every workload identity token and JWT in a string, by shape."""
    if not text:
        return text
    return _TOKEN_SHAPE.sub(lambda m: mask_secret(m.group(0)), text)


#: A gateway credential by SHAPE, anywhere in a header value.
#:
#: Deliberately unanchored and deliberately not compared against a known
#: secret: any `cg-ak-`/`cg-mk-` value reaching a third party is wrong
#: regardless of WHICH key it is, and matching on shape catches a key this lab
#: has never seen. A workload identity token counts too: the gateway promises
#: it is "never forwarded upstream", and this is where that is checked.
_GATEWAY_KEY_SHAPE = re.compile(r"cg-(ak|mk)-|ts-(aws|azure)-v1\.")


def summarise_credential_exposure(headers):
    """Which credential headers arrived, and whether a gateway key leaked.

    Built for the lab's own MCP server, to answer the leak LiteLLM's
    troubleshooting guide warns about: a proxy forwarding its own API key to a
    third-party MCP server instead of a scoped token.

    Reports NAMES and a verdict, never a value. "A gateway key arrived, in the
    authorization header" is fully actionable; handing back the key is not a
    requirement of saying so.

    TWO HEADER SETS, NOT ONE, and that is the whole point. `credentialHeaders`
    is the headers that are credential headers BY NAME. `leakedVia` is every
    header whose VALUE looks like a gateway key - including ones no credential
    should ever be in. An earlier Python version only classified values inside
    headers already known to be credential headers, so a key arriving in
    `x-forwarded-anything` was invisible; the Phase 8.1 gate caught it when both
    implementations were finally asked the same question.

    Note that a request carrying its own `cg-ak-` key in `authorization`
    reports `gatewayKeyLeaked: True`. That is correct here rather than a false
    positive: the mock is a THIRD PARTY, and a gateway key reaching it is the
    leak, whichever header carried it.
    """
    credential_headers = set()
    leaked_via = set()

    # Lower each name as it is read. An earlier version built a lowered map and
    # then looked names up in the ORIGINAL dict, which returned nothing for
    # `Authorization` - what every real client actually sends - so the summary
    # reported no credentials for the commonest case. Iterating and lowering in
    # one pass makes that class of bug unrepresentable.
    for name, value in headers.items():
        lower = name.lower()
        if is_secret_header(lower):
            credential_headers.add(lower)
        if _GATEWAY_KEY_SHAPE.search(value or ""):
            leaked_via.add(lower)

    return {
        "credentialHeaders": sorted(credential_headers),
        "gatewayKeyLeaked": len(leaked_via) > 0,
        "leakedVia": sorted(leaked_via),
    }
