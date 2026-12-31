"""Lab configuration: profiles, credentials, defaults, warnings.

A faithful port of `packages/server/src/config.ts`. The migration gate compares
`/api/config` between the two backends, so every field, every warning string and
every default-resolution rule has to match - including the order warnings are
appended in, since they are compared as a list.

CREDENTIAL RULE (convergence D-2). Credentials come from named alias slots, and
there is no bare default. Resolution order:

    1. an alias named explicitly by the caller
    2. `TSLAB_KEY_<ALIAS>` (or `TSLAB_MGMT_`/`TSLAB_ADMIN_`) in .env.local
    3. the same slot name in the ambient environment
    4. fail, naming the alias that was wanted

Step 3 is the reconciliation between the two repos: the compat suite reads the
environment and the lab reads a file, and the danger was never the environment
but the UNNAMED DEFAULT. A bare `TOKENSHIELD_API_KEY` is implicit,
unattributable and single-valued, and was the only reason a stale `TS_KEY` could
silently shadow it. A named slot has none of those properties. See `_creds.py`
for the same rule stated from the pytest side.

WHICH .env.local. The engine reads the *client-sdk* repo's file by default,
because that is where the lab's credentials already live and one store is the
point. Override with `TSLAB_ENV_FILE`.
"""
import os
from pathlib import Path
from urllib.parse import urlsplit

from .gateways import KIND_IDS, headers_error, kind_by_id, kind_of, parse_header_line
from .mask import mask_secret
from .wif import GATEWAY_AUDIENCE, masked_for, parse_spec, public_wif

#: Built-in profiles, used only when the file declares none. Same three, same
#: order, same ids as the TypeScript `FALLBACK_PROFILES`.
FALLBACK_PROFILES = [
    {"id": "local", "label": "Local gateway", "baseUrl": "http://localhost:4000"},
    {"id": "prod-us", "label": "Prod US", "baseUrl": "https://gateway.cloudgov.ai"},
    {"id": "prod-mumbai", "label": "Prod Mumbai", "baseUrl": "https://gateway-mumbai.cloudgov.ai"},
]

#: (prefix, kind, expected secret prefix). Order matters: the first match wins.
KEY_PREFIXES = [
    ("TSLAB_KEY_", "api", "cg-ak-"),
    ("TSLAB_MGMT_", "management", "cg-mk-"),
    ("TSLAB_ADMIN_", "admin", ""),
]


def default_env_file():
    """The client-sdk repo's .env.local, resolved relative to this repo."""
    override = os.environ.get("TSLAB_ENV_FILE", "").strip()
    if override:
        return str(Path(override))
    here = Path(__file__).resolve().parent.parent  # tokenshield-compat-tests/
    return str(here.parent / "tokenshield-client-sdk" / ".env.local")


def parse_env_file(text):
    """Parse a dotenv-style file. Mirrors `parseEnvFile`, quote handling included."""
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if len(value) > 1 and (
            (value.startswith('"') and value.endswith('"'))
            or (value.startswith("'") and value.endswith("'"))
        ):
            value = value[1:-1]
        if key:
            out[key] = value
    return out


def _id_from_var(name, prefix):
    """`TSLAB_PROFILE_PROD_US` -> `prod-us`."""
    return name[len(prefix):].lower().replace("_", "-")


def _int_or(raw, fallback):
    if raw is None:
        return fallback
    try:
        parsed = int(str(raw).strip(), 10)
    except (TypeError, ValueError):
        return fallback
    return parsed if parsed > 0 else fallback


class LabConfig:
    """The loaded configuration. `secret_for` is the only accessor that returns
    a live credential, and nothing else in the engine may read `_secrets`."""

    def __init__(self, env_file=None):
        self.env_file = env_file or default_env_file()
        self.warnings = []
        self.env_file_found = False

        raw = {}
        try:
            raw = parse_env_file(Path(self.env_file).read_text(encoding="utf-8"))
            self.env_file_found = True
        except OSError:
            self.warnings.append(
                "No .env.local found. Copy .env.example to .env.local and add at least "
                "one TSLAB_KEY_<ALIAS> to run authenticated checks."
            )

        self.profiles = self._load_profiles(raw)
        # Non-secret headers per profile id, from TSLAB_HEADERS_<ID>. Held apart
        # from the profile so no payload that echoes a profile carries a value;
        # /api/config shows only the names.
        self._profile_headers = self._load_headers(raw)
        self._secrets, self.key_refs = self._load_keys(raw)
        # Workload identity sign-ins, by alias. Listed beside the keys so the UI
        # picks them the same way; resolved by `wif_for`, never `secret_for`.
        self._wif = self._load_wif(raw)
        # Read-only ClickHouse settings per profile id, for the usage check.
        # Never part of any payload: /api/config says only whether one exists.
        self._clickhouse = self._load_clickhouse(raw)

        requested_profile = raw.get("TSLAB_DEFAULT_PROFILE")
        self.default_profile_id = (
            requested_profile
            if requested_profile is not None and any(p["id"] == requested_profile for p in self.profiles)
            else (self.profiles[0]["id"] if self.profiles else "local")
        )

        requested_key = raw.get("TSLAB_DEFAULT_KEY")
        api_aliases = [k for k in self.key_refs if k["kind"] == "api"]
        # An api key first, as before; a WIF alias only when there is no key at
        # all, so a WIF-only lab still has a default.
        wif_aliases = [k for k in self.key_refs if k["kind"] == "wif"]
        fallback = api_aliases or wif_aliases
        self.default_key_alias = (
            requested_key
            if requested_key is not None
            and (requested_key in self._secrets or requested_key in self._wif)
            else (fallback[0]["alias"] if fallback else None)
        )

        self.history_limit = _int_or(raw.get("TSLAB_HISTORY_LIMIT"), 200)
        self.timeout_ms = _int_or(raw.get("TSLAB_TIMEOUT_MS"), 60_000)
        # The one ambient value read, and deliberately not a credential: a port
        # cannot authenticate as anything. Do not extend this to a second value
        # without a reason at least this specific.
        self.port = _int_or(os.environ.get("TSLAB_ENGINE_PORT") or raw.get("TSLAB_ENGINE_PORT"), 8801)

        # Where the mock MCP server actually lives.
        #
        # THIS engine, as of Phase 8.1 (engine/mock_mcp.py). It used to be the
        # Node backend, and the note here used to say so with an instruction
        # attached: "update it - or delete it - when the mock moves, and the
        # constant stops being a lie at the same moment it stops being needed."
        # The mock has moved, so this is that update.
        #
        # Still overridable, because the useful case survives the move: pointing
        # a `declared` case at a mock in ANOTHER process - the Node one while it
        # still exists, or a real MCP server - without editing code.
        #
        # Derived from self.port rather than written out, so the two cannot
        # disagree. The first Phase 3 gate run caught the mirror-image bug of
        # this one: the engine advertising its own port for a server it did not
        # host. Both failures are the same failure, which is a constant that
        # names a process it does not control.
        self.mock_mcp_origin = (
            os.environ.get("TSLAB_MOCK_MCP_ORIGIN")
            or raw.get("TSLAB_MOCK_MCP_ORIGIN")
            or "http://127.0.0.1:%d" % self.port
        ).rstrip("/")

        self._raw_keys = raw

    def _load_profiles(self, raw):
        profiles = []
        for name, value in raw.items():
            if not name.startswith("TSLAB_PROFILE_"):
                continue
            parts = value.split("|")
            base = parts[1] if len(parts) > 1 else None
            if base is None or not base.strip():
                self.warnings.append(
                    '%s is malformed — expected "Label|https://host". Ignored.' % name
                )
                continue
            label = (parts[0] or "").strip() or _id_from_var(name, "TSLAB_PROFILE_")
            # The optional third part is the gateway kind. Absent means
            # TokenShield, so every line written before kinds still works -
            # and gets no `kind` key, so its profile is exactly as before.
            kind = parts[2].strip() if len(parts) > 2 else ""
            if kind and kind_by_id(kind) is None:
                self.warnings.append(
                    '%s names an unknown gateway kind "%s" — use one of: %s. Ignored.'
                    % (name, kind, ", ".join(KIND_IDS)))
                continue
            profile = {
                "id": _id_from_var(name, "TSLAB_PROFILE_"),
                "label": label,
                "baseUrl": base.strip().rstrip("/"),
            }
            if kind:
                profile["kind"] = kind
            profiles.append(profile)
        if not profiles:
            profiles = [dict(p) for p in FALLBACK_PROFILES]
            if self.env_file_found:
                self.warnings.append(
                    "No TSLAB_PROFILE_* entries found — using built-in defaults."
                )
        return profiles

    def _load_headers(self, raw):
        """TSLAB_HEADERS_<ID>=Name: value; Name2: value, checked against the
        profile's kind. A value is never echoed in a warning."""
        out = {}
        for name, value in raw.items():
            if not name.startswith("TSLAB_HEADERS_"):
                continue
            profile_id = _id_from_var(name, "TSLAB_HEADERS_")
            profile = self.profile(profile_id)
            if profile is None:
                self.warnings.append('%s names no gateway in .env.local ("%s"). Ignored.'
                                     % (name, profile_id))
                continue
            headers, problems = parse_header_line(value)
            problem = problems[0] if problems else headers_error(kind_of(profile), headers)
            if problem:
                self.warnings.append("%s is malformed — %s Ignored."
                                     % (name, problem.rstrip(".") + "."))
                continue
            if headers:
                out[profile_id] = headers
        return out

    def _load_keys(self, raw):
        secrets = {}
        refs = []
        for name, value in raw.items():
            match = next((m for m in KEY_PREFIXES if name.startswith(m[0])), None)
            if match is None:
                continue
            prefix, kind, expects = match
            alias = name[len(prefix):]
            secret = value.strip()
            if not alias or not secret:
                continue
            if expects and not secret.startswith(expects):
                self.warnings.append(
                    '%s does not start with "%s" — check you pasted the right key.'
                    % (name, expects)
                )
            if alias in secrets:
                self.warnings.append(
                    'Duplicate credential alias "%s" — the last one wins.' % alias
                )
            secrets[alias] = {"alias": alias, "kind": kind, "secret": secret}
        if not secrets and self.env_file_found \
                and not any(n.startswith("TSLAB_WIF_") for n in raw):
            self.warnings.append(
                "No TSLAB_KEY_* entries found — the auth and catalogue checks will be skipped."
            )
        refs = [
            {"alias": k["alias"], "kind": k["kind"], "masked": mask_secret(k["secret"])}
            for k in secrets.values()
        ]
        return secrets, refs

    def _load_wif(self, raw):
        specs = {}
        for name, value in raw.items():
            if not name.startswith("TSLAB_WIF_"):
                continue
            alias = name[len("TSLAB_WIF_"):]
            if not alias or not value.strip():
                continue
            if alias in self._secrets:
                self.warnings.append(
                    '%s uses alias "%s", which a key already has. Ignored — aliases are '
                    "never shadowed." % (name, alias)
                )
                continue
            spec, error = parse_spec(alias, value)
            if error is not None:
                # The value is NOT echoed: a `token|...` line carries a live token.
                self.warnings.append("%s is malformed — %s. Ignored." % (name, error))
                continue
            if spec["provider"] != "token" and not GATEWAY_AUDIENCE.match(spec["audience"]):
                self.warnings.append(
                    '%s: the audience does not look like "tokenshield:org:ts_…", so the gateway '
                    "will refuse it. Copy it from TokenShield > Workload Identity." % name
                )
            specs[alias] = spec
            self.key_refs.append({
                "alias": alias, "kind": "wif", "masked": masked_for(spec, mask_secret),
                "wif": public_wif(spec),
            })
        return specs

    def _load_clickhouse(self, raw):
        settings = {}
        profile_ids = {p["id"] for p in self.profiles}
        for name, value in raw.items():
            if not name.startswith("TSLAB_CLICKHOUSE_"):
                continue
            profile_id = _id_from_var(name, "TSLAB_CLICKHOUSE_")
            # Split at most three times: the password is last and may hold a |.
            parts = value.split("|", 3)
            url = parts[0].strip() if parts else ""
            split = urlsplit(url)
            if len(parts) < 4 or split.scheme not in ("http", "https") or not split.netloc \
                    or not parts[1].strip() or not parts[2].strip():
                # Never echo the value: it ends in a password.
                self.warnings.append(
                    '%s is malformed — expected "<https url with port>|<database>|<user>|'
                    '<password>". Ignored.' % name
                )
                continue
            if profile_id not in profile_ids:
                self.warnings.append(
                    '%s names no gateway in .env.local ("%s"). It is used only if a gateway '
                    "with that id is added." % (name, profile_id)
                )
            settings[profile_id] = {
                "url": url.rstrip("/"), "database": parts[1].strip(),
                "user": parts[2].strip(), "password": parts[3],
                "variable": name,
            }
        return settings

    # -- accessors ---------------------------------------------------------

    def secret_for(self, alias):
        """Resolve a credential by ALIAS. Never a bare default (D-2).

        File first, then the same slot name in the ambient environment, then
        None - and a caller that gets None must fail loudly rather than
        continue, because a probe made with the wrong key produces findings
        attributed to the wrong entitlement.
        """
        if alias in self._secrets:
            return self._secrets[alias]["secret"]
        for prefix, _kind, _expects in KEY_PREFIXES:
            value = os.environ.get(prefix + alias, "").strip()
            if value:
                return value
        return None

    def wif_for(self, alias):
        """The workload identity spec for an alias, or None. Holds what is
        needed to BUILD a token, so like `secret_for` it never leaves the
        engine; /api/config shows only the public `wif` block."""
        return self._wif.get(alias)

    def clickhouse_for(self, profile_id):
        """Read-only ClickHouse settings for a profile, or None. Holds a
        password: nothing outside engine/usage.py may read it."""
        return self._clickhouse.get(profile_id)

    def has_usage_lookup(self, profile_id):
        return profile_id in self._clickhouse

    def headers_for(self, profile_id):
        """The profile's extra headers, name -> value ({} when none). Values
        go on the wire only; payloads carry `header_names`."""
        return dict(self._profile_headers.get(profile_id) or {})

    def header_names(self, profile_id):
        return list((self._profile_headers.get(profile_id) or {}).keys())

    def profile(self, profile_id):
        return next((p for p in self.profiles if p["id"] == profile_id), None)

    def key_ref(self, alias):
        return next((k for k in self.key_refs if k["alias"] == alias), None)

    def public_view(self):
        """Exactly the `/api/config` payload the Node backend sends.

        `source` is always "file" here: session-added targets are Phase 6, and
        until then the engine has no in-memory registry to report.
        """
        return {
            "profiles": [dict(p, source="file", usageLookup=self.has_usage_lookup(p["id"]),
                              kind=kind_of(p)["id"], headerNames=self.header_names(p["id"]))
                         for p in self.profiles],
            "keys": [dict(k, source="file") for k in self.key_refs],
            "defaults": {
                "profileId": self.default_profile_id,
                "keyAlias": self.default_key_alias,
            },
            "warnings": list(self.warnings),
            "envFile": self.env_file,
            "envFileFound": self.env_file_found,
            "historyLimit": self.history_limit,
        }
