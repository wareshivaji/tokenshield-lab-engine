"""Target registry — file-declared targets plus whatever was typed this session.

A port of `packages/server/src/registry.ts`.

Session entries exist so that pointing the lab at a different gateway, or
trying a different key, does not mean editing a file and restarting a server.
They are held in memory only: never written to `.env.local`, never returned to
the browser in raw form, and gone when the engine restarts.

The one rule enforced without exception: **an alias may never be shadowed.**
Adding a session key whose alias already exists is REJECTED, not silently
preferred. Silent credential precedence is exactly the failure that made a whole
test run authenticate as the wrong key in this repo's pytest suite - a stale
`TS_KEY` outranking `TOKENSHIELD_API_KEY` - and reintroducing it behind a
friendlier form would be worse, not better. Convergence D-2 removed the bare
defaults for the same reason.
"""
import re
from urllib.parse import urlsplit

from .gateways import KIND_IDS, headers_error, kind_by_id, kind_of
from .mask import mask_secret
from .wif import looks_like_workload_token, masked_for, parse_spec, public_wif, JWT_SHAPE

ALIAS_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")
MAX_ALIAS = 64
MAX_LABEL = 60
#: Below this a value cannot be a gateway key, so it is a paste error rather
#: than a credential.
MIN_SECRET = 12
KEY_KINDS = ("api", "management", "admin")
#: A pasted workload identity token (or SSO JWT). Held apart from the keys:
#: it resolves through `wif_for`, so it can never be sent as an API key.
WIF_KIND = "wif"


def _slug(text):
    """`Prod EU (staging)` -> `prod-eu-staging`."""
    out = re.sub(r"[^a-z0-9]+", "-", text.strip().lower())
    return out.strip("-")


def _fail(error):
    return {"ok": False, "error": error}


def _trimmed(value):
    return value.strip() if isinstance(value, str) else ""


class TargetRegistry:
    """One lookup over the file config and the session additions."""

    def __init__(self, config):
        self._config = config
        self._session_profiles = {}
        #: A session gateway's extra headers, by profile id. Apart from the
        #: profile so nothing that echoes a profile carries a value.
        self._session_headers = {}
        self._session_keys = {}
        self._session_wif = {}

    # ── reads ─────────────────────────────────────────────────────────────

    def profiles(self):
        # `usageLookup` says only whether a read-only ClickHouse is configured
        # for that gateway, never where it is or how to sign in to it.
        # `kind` is always given (TokenShield when the profile names none), and
        # `headerNames` are names only: header values are never sent back.
        lookup = self._config.has_usage_lookup
        return (
            [dict(p, source="file", usageLookup=lookup(p["id"]), kind=kind_of(p)["id"],
                  headerNames=self.header_names(p["id"])) for p in self._config.profiles]
            + [dict(p, source="session", usageLookup=lookup(p["id"]), kind=kind_of(p)["id"],
                    headerNames=self.header_names(p["id"]))
               for p in self._session_profiles.values()]
        )

    def key_refs(self):
        return (
            [dict(k, source="file") for k in self._config.key_refs]
            + [
                {"alias": k["alias"], "kind": k["kind"],
                 "masked": mask_secret(k["secret"]), "source": "session"}
                for k in self._session_keys.values()
            ]
            + [
                {"alias": w["alias"], "kind": WIF_KIND, "masked": masked_for(w, mask_secret),
                 "source": "session", "wif": public_wif(w)}
                for w in self._session_wif.values()
            ]
        )

    def profile(self, profile_id):
        return self._config.profile(profile_id) or self._session_profiles.get(profile_id)

    def headers_for(self, profile_id):
        """A gateway's extra headers, name -> value, file first ({} when none)."""
        if self._config.profile(profile_id) is not None:
            return self._config.headers_for(profile_id)
        return dict(self._session_headers.get(profile_id) or {})

    def header_names(self, profile_id):
        return list(self.headers_for(profile_id).keys())

    def secret_for(self, alias):
        found = self._config.secret_for(alias)
        if found is not None:
            return found
        session = self._session_keys.get(alias)
        return session["secret"] if session is not None else None

    def wif_for(self, alias):
        """The workload identity spec for an alias, file first, or None."""
        found = self._config.wif_for(alias)
        return found if found is not None else self._session_wif.get(alias)

    def key_ref(self, alias):
        return next((k for k in self.key_refs() if k["alias"] == alias), None)

    def _alias_source(self, alias):
        """Which side an alias lives on, or None if it does not exist."""
        if self._config.key_ref(alias) is not None:
            return "file"
        if alias in self._session_keys or alias in self._session_wif:
            return "session"
        return None

    @property
    def session_counts(self):
        return {"profiles": len(self._session_profiles),
                "keys": len(self._session_keys) + len(self._session_wif)}

    # ── writes ────────────────────────────────────────────────────────────

    def add_profile(self, label=None, base_url=None, kind=None, headers=None):
        label = _trimmed(label)
        raw_url = _trimmed(base_url)
        kind_id = _trimmed(kind)

        if not raw_url:
            return _fail("Base URL is required.")
        if len(label) > MAX_LABEL:
            return _fail("Label must be %d characters or fewer." % MAX_LABEL)

        parts = urlsplit(raw_url)
        if not parts.scheme or not parts.netloc:
            return _fail("Base URL must be a full URL, for example https://gateway.example.com")
        if parts.scheme not in ("http", "https"):
            return _fail('Unsupported scheme "%s" — use http or https.' % parts.scheme)
        if "@" in parts.netloc:
            return _fail("Do not put credentials in the URL. Add the key as a separate entry.")
        if parts.query or parts.fragment:
            return _fail("Base URL must not contain a query string or fragment.")

        # The gateway kind: absent means TokenShield. Checked before anything
        # is stored, like the headers below.
        if kind is not None and (not isinstance(kind, str)
                                 or (kind_id and kind_by_id(kind_id) is None)):
            return _fail('Unknown gateway kind "%s". Use one of: %s.'
                         % (kind, ", ".join(KIND_IDS)))
        gateway_kind = kind_of({"kind": kind_id})
        if headers is not None and not isinstance(headers, dict):
            return _fail("headers must be an object of header name to value.")
        extra = dict(headers or {})
        error = headers_error(gateway_kind, extra)
        if error is not None:
            return _fail(error)

        # Keep any path prefix (a gateway can sit behind /gateway on a proxy) but
        # drop the trailing slash so path joining stays predictable.
        origin = "%s://%s" % (parts.scheme, parts.netloc)
        final_base = origin + parts.path.rstrip("/")
        host = parts.netloc
        final_label = label or host
        profile_id = _slug(final_label) or _slug(host)

        if not profile_id:
            return _fail("Could not derive an id from that label — try a simpler one.")
        if self.profile(profile_id) is not None:
            existing = ".env.local" if self._config.profile(profile_id) is not None \
                else "this session"
            return _fail('A gateway with id "%s" already exists (from %s). Use a different label.'
                         % (profile_id, existing))

        profile = {"id": profile_id, "label": final_label, "baseUrl": final_base}
        if kind_id:
            profile["kind"] = kind_id
        self._session_profiles[profile_id] = profile
        if extra:
            self._session_headers[profile_id] = extra
        return {"ok": True, "value": dict(profile, source="session", kind=gateway_kind["id"],
                                          headerNames=list(extra.keys()))}

    def add_key(self, alias=None, secret=None, kind=None):
        alias = _trimmed(alias)
        secret = _trimmed(secret)
        requested_kind = _trimmed(kind)

        error = self._alias_format_error(alias)
        if error is not None:
            return _fail(error)
        if not secret:
            return _fail("Key value is required.")
        if len(secret) < MIN_SECRET:
            return _fail("That is too short to be a gateway key.")
        error = self._alias_taken_error(alias)
        if error is not None:
            return _fail(error)

        if requested_kind == WIF_KIND:
            return self._add_wif(alias, secret)

        resolved_kind = requested_kind if requested_kind in KEY_KINDS else "api"
        self._session_keys[alias] = {"alias": alias, "kind": resolved_kind, "secret": secret}

        value = {"alias": alias, "kind": resolved_kind, "masked": mask_secret(secret),
                 "source": "session"}
        expected = {"api": "cg-ak-", "management": "cg-mk-"}.get(resolved_kind, "")
        if expected and not secret.startswith(expected):
            # Added, not rejected: a wrong `kind` is a likely mistake and saying
            # so beats refusing a key that may be perfectly valid.
            return {"ok": True, "value": value,
                    "warning": 'Added, but this does not start with "%s" — check the kind.'
                               % expected}
        return {"ok": True, "value": value}

    def _alias_format_error(self, alias):
        if not alias:
            return "Alias is required — it is how the key is labelled in the UI."
        if len(alias) > MAX_ALIAS:
            return "Alias must be %d characters or fewer." % MAX_ALIAS
        if not ALIAS_PATTERN.match(alias):
            return ("Alias may contain letters, numbers, hyphens and underscores, and must "
                    "start with a letter or number.")
        return None

    def _alias_taken_error(self, alias):
        existing = self._alias_source(alias)
        if existing is None:
            return None
        return ('An entry named "%s" already exists (from %s). Aliases are never shadowed — pick '
                "a different name or remove the existing one first."
                % (alias, ".env.local" if existing == "file" else "this session"))

    def add_wif_identity(self, alias=None, provider=None, audience=None, subject=None,
                         region=None, build=None):
        """A workload identity the engine signs in as - a `TSLAB_WIF_<ALIAS>`
        line entered in the console. The engine makes a new token whenever the
        last one is about to expire, exactly as for the line.

        `build(spec)` makes the first token BEFORE anything is stored, so a
        sign-in problem is answered now rather than on the first call. It raises
        WifTokenUnavailable, which leaves the registry unchanged.
        """
        alias = _trimmed(alias)
        error = self._alias_format_error(alias) or self._alias_taken_error(alias)
        if error is not None:
            return _fail(error)
        provider = _trimmed(provider).lower()
        if provider not in ("aws", "gcp", "azure"):
            return _fail("Pick AWS, Google Cloud or Azure.")
        fields = [_trimmed(audience), _trimmed(subject)]
        if provider == "aws":
            fields.append(_trimmed(region))
        if any("|" in f for f in fields):
            return _fail("A value contains |, which no audience, profile, email or app id has.")
        spec, error = parse_spec(alias, "|".join([provider] + fields))
        if error is not None:
            return _fail("Check the fields: %s." % error)
        token = build(spec) if build is not None else None
        self._session_wif[alias] = spec
        value = {"alias": alias, "kind": WIF_KIND, "masked": masked_for(spec, mask_secret),
                 "source": "session", "wif": public_wif(spec)}
        return {"ok": True, "value": value, "token": token}

    def _add_wif(self, alias, token):
        """A pasted token, sent exactly as pasted. Validated by shape only:
        a malformed or expired token is a legitimate thing to send the gateway."""
        spec, error = parse_spec(alias, "token|" + token)
        if error is not None:
            return _fail("Paste the raw token.")
        self._session_wif[alias] = spec
        value = {"alias": alias, "kind": WIF_KIND, "masked": masked_for(spec, mask_secret),
                 "source": "session", "wif": public_wif(spec)}
        if token.startswith(("cg-ak-", "cg-mk-")):
            return {"ok": True, "value": value,
                    "warning": "Added, but this is a gateway key, not a token — add it as an "
                               "api key instead."}
        if not looks_like_workload_token(token) and not JWT_SHAPE.match(token):
            return {"ok": True, "value": value,
                    "warning": "Added, but this looks like neither a workload identity token "
                               "nor a JWT. It will be sent as-is."}
        return {"ok": True, "value": value}

    def remove_profile(self, profile_id):
        if self._config.profile(profile_id) is not None:
            return _fail("That gateway comes from .env.local — remove it there and restart.")
        if profile_id not in self._session_profiles:
            return _fail('No session gateway with id "%s".' % profile_id)
        del self._session_profiles[profile_id]
        self._session_headers.pop(profile_id, None)
        return {"ok": True, "value": None}

    def remove_key(self, alias):
        if self._config.key_ref(alias) is not None:
            return _fail("That key comes from .env.local — remove it there and restart.")
        if alias in self._session_wif:
            del self._session_wif[alias]
            return {"ok": True, "value": None}
        if alias not in self._session_keys:
            return _fail('No session key named "%s".' % alias)
        del self._session_keys[alias]
        return {"ok": True, "value": None}
