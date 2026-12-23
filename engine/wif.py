"""Workload identity sign-in: the token a WIF alias presents instead of a key.

The gateway accepts a workload identity token in place of a `cg-ak-` key, on
every /v1 route, through the same auth middleware. There is no exchange
endpoint: the token itself goes on every call, in `Authorization: Bearer` or in
`x-api-key`, never both with different values (that is 400
`ambiguous_credentials`). The contract is the gateway's
docs/WORKLOAD_IDENTITY.md; the formats are its internal/auth/workload.go.

Four ways to get one, one per `TSLAB_WIF_<ALIAS>` line in .env.local:

    aws|<audience>|<aws profile, blank = default chain>|<region, default us-east-1>
    gcp|<audience>|<service account email>
    azure|<audience>|<azure app id>
    token|<raw token>

AWS is signed here, with the standard library: a SigV4 query-presigned
`GET sts:GetCallerIdentity` that signs `x-tokenshield-server-id: <audience>`,
wrapped as `ts-aws-v1.<b64url(audience)>.<b64url(url)>`. The credentials come
from `aws configure export-credentials`, so an SSO profile works and boto3 is
not needed. Google and Azure tokens come from their own CLIs.

THE CLIS ARE RUN WITH AN ARGV LIST, NO SHELL, AND A TIMEOUT, and only
non-secret values go in argv: a profile name, an audience, an email, an app id.
Every one of them is checked against a narrow pattern first, because on Windows
`gcloud` and `az` are .cmd files, and a .cmd file re-parses its arguments.

A token is never logged and never put in an error message. A failure becomes
`WifTokenUnavailable` with one sentence saying what to do, which the engine
answers as 400 `wif_token_unavailable` without sending anything.
"""
import base64
import hashlib
import hmac
import json
import re
import shutil
import subprocess
import threading
import time
from datetime import datetime, timezone
from urllib.parse import quote

from .redact import mask_token_shapes

PROVIDERS = ("aws", "gcp", "azure", "token")

AWS_TOKEN_PREFIX = "ts-aws-v1."
AZURE_TOKEN_PREFIX = "ts-azure-v1."
#: The signed header that binds an AWS token to one audience.
SERVER_ID_HEADER = "x-tokenshield-server-id"
#: The gateway accepts 1 to 900 seconds and treats absent as 900.
AWS_EXPIRES_S = 900
DEFAULT_AWS_REGION = "us-east-1"
#: sha256 of an empty body: a presigned GET carries none.
_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()

#: A token is rebuilt this long before it expires, so a call never leaves with
#: one the gateway will refuse as `expired_key` on arrival.
REFRESH_BEFORE_S = 60
#: How long a CLI may take. An SSO profile can open a browser; that is the
#: user's cue to run the login command, not something to wait minutes for.
CLI_TIMEOUT_S = 30

#: What the gateway accepts as an audience. Anything else is still sent - a
#: wrong audience is a legitimate thing to test - but the config warns.
GATEWAY_AUDIENCE = re.compile(r"^tokenshield:org:ts_[a-z2-7]{26}$")

# Patterns for the values that go into argv. Deliberately narrow: they are
# names, not free text, and narrow is what keeps a .cmd shim from re-parsing
# one into something else.
_SAFE_AUDIENCE = re.compile(r"^[A-Za-z0-9:._-]{1,200}$")
_SAFE_PROFILE = re.compile(r"^[A-Za-z0-9._+@-]{1,128}$")
_SAFE_REGION = re.compile(r"^[a-z]{2}(-[a-z]+)+-[0-9]+$")
_SAFE_EMAIL = re.compile(r"^[A-Za-z0-9._-]{1,100}@[A-Za-z0-9.-]{1,200}$")
_SAFE_APP_ID = re.compile(r"^(api://)?[A-Za-z0-9._-]{1,200}$")

#: A JWT by shape: base64url JSON header (`eyJ` is `{"`), three segments.
JWT_SHAPE = re.compile(r"^eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$")


class WifTokenUnavailable(Exception):
    """The token could not be built. `str()` is the sentence shown to the user,
    and it never contains a token."""


def _fail(error):
    return None, error


# ── config lines ──────────────────────────────────────────────────────────


def parse_spec(alias, value):
    """(spec, error) for one `TSLAB_WIF_<ALIAS>` value.

    The spec carries what is needed to build the token, plus the three public
    fields /api/config shows: provider, audience, subject. `subject` is what
    the lab signs in as - an AWS profile, a service account, an app id, or the
    pasted token's own email or sub - never a secret.
    """
    raw = (value or "").strip()
    provider, _, rest = raw.partition("|")
    provider = provider.strip().lower()

    if provider == "token":
        token = rest.strip()
        if not token:
            return _fail("expected \"token|<raw token>\"")
        audience, subject = describe_token(token)
        return {"alias": alias, "provider": "token", "token": token,
                "audience": audience, "subject": subject}, None

    parts = [p.strip() for p in rest.split("|")] if rest else []
    audience = parts[0] if parts else ""
    if provider not in PROVIDERS:
        return _fail("expected one of aws, gcp, azure or token before the first |")
    if not audience or not _SAFE_AUDIENCE.match(audience):
        return _fail("the audience is missing or has characters an audience never has "
                     "(copy it from TokenShield > Workload Identity)")

    if provider == "aws":
        profile = parts[1] if len(parts) > 1 else ""
        region = (parts[2] if len(parts) > 2 else "") or DEFAULT_AWS_REGION
        if profile and not _SAFE_PROFILE.match(profile):
            return _fail("the AWS profile name has characters a profile name never has")
        if not _SAFE_REGION.match(region):
            return _fail('"%s" is not an AWS region' % region)
        return {"alias": alias, "provider": "aws", "audience": audience,
                "subject": profile or None, "profile": profile, "region": region}, None

    if provider == "gcp":
        email = parts[1] if len(parts) > 1 else ""
        if not _SAFE_EMAIL.match(email):
            return _fail("expected \"gcp|<audience>|<service account email>\"")
        return {"alias": alias, "provider": "gcp", "audience": audience,
                "subject": email, "serviceAccount": email}, None

    # azure
    app_id = parts[1] if len(parts) > 1 else ""
    if not _SAFE_APP_ID.match(app_id):
        return _fail("expected \"azure|<audience>|<azure app id>\"")
    return {"alias": alias, "provider": "azure", "audience": audience,
            "subject": app_id, "appId": app_id}, None


def public_wif(spec):
    """The `wif` block of a /api/config key entry (contract C1)."""
    return {"provider": spec["provider"], "audience": spec.get("audience"),
            "subject": spec.get("subject")}


def masked_for(spec, mask_secret):
    """The `masked` value of a WIF key entry.

    A CLI-built token does not exist until the first call, so there is nothing
    to mask: the entry shows the shape it will send. A pasted token is masked
    like any credential.
    """
    if spec["provider"] == "token":
        return mask_secret(spec["token"])
    return {"aws": AWS_TOKEN_PREFIX + "…", "azure": AZURE_TOKEN_PREFIX + "…",
            "gcp": "eyJ…"}[spec["provider"]]


# ── token shapes ──────────────────────────────────────────────────────────


def _b64url(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def jwt_claims(token):
    """The UNVERIFIED payload of a JWT, or None. For routing and display only:
    nothing here trusts what it reads."""
    if not isinstance(token, str) or not JWT_SHAPE.match(token):
        return None
    try:
        claims = json.loads(_b64url_decode(token.split(".")[1]))
    except (ValueError, TypeError):
        return None
    return claims if isinstance(claims, dict) else None


def looks_like_google_workload_token(token):
    """Mirrors the gateway's LooksLikeGoogleWorkloadToken: a Google-issued JWT
    whose audience starts with tokenshield:org:. Any other JWT goes to the
    gateway's developer federation instead."""
    if len(token) > 8 * 1024:
        return False
    claims = jwt_claims(token)
    if claims is None or claims.get("iss") not in ("https://accounts.google.com",
                                                    "accounts.google.com"):
        return False
    aud = claims.get("aud")
    auds = [aud] if isinstance(aud, str) else (aud if isinstance(aud, list) else [])
    return any(isinstance(a, str) and a.startswith("tokenshield:org:") for a in auds)


def looks_like_workload_token(token):
    """Mirrors the gateway's LooksLikeWorkloadToken."""
    return (token.startswith(AWS_TOKEN_PREFIX) or token.startswith(AZURE_TOKEN_PREFIX)
            or looks_like_google_workload_token(token))


def expected_auth_method(token):
    """What the gateway writes as the usage row's auth method for this token:
    `workload_identity` for a workload token, `federated` for any other JWT
    (an SSO person's token), `api_key` otherwise."""
    if looks_like_workload_token(token):
        return "workload_identity"
    if JWT_SHAPE.match(token):
        return "federated"
    return "api_key"


def describe_token(token):
    """(audience, subject) read from a pasted token, unverified, or Nones."""
    for prefix in (AWS_TOKEN_PREFIX, AZURE_TOKEN_PREFIX):
        if token.startswith(prefix):
            audience = None
            try:
                audience = _b64url_decode(token[len(prefix):].split(".")[0]).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                pass
            subject = None
            if prefix == AZURE_TOKEN_PREFIX:
                inner = jwt_claims(token[len(prefix):].split(".", 1)[-1])
                subject = (inner or {}).get("oid") if inner else None
            return audience, subject
    claims = jwt_claims(token)
    if claims is None:
        return None, None
    aud = claims.get("aud")
    audience = aud if isinstance(aud, str) else (
        ",".join(a for a in aud if isinstance(a, str)) if isinstance(aud, list) else None)
    subject = claims.get("email") or claims.get("sub")
    return audience, subject if isinstance(subject, str) else None


def credential_for(spec, token):
    """The `credential` block stamped on an exchange (contract C2), plus the
    auth method the gateway should record for it."""
    method = "workload_identity" if spec["provider"] != "token" else expected_auth_method(token)
    return {"kind": "wif", "provider": spec["provider"], "authMethod": method}


#: An API key's credential block. One constant, so the API-key path never
#: builds anything.
API_KEY_CREDENTIAL = {"kind": "api_key", "authMethod": "api_key"}


# ── AWS: SigV4 query presigning ───────────────────────────────────────────


def _hmac(key, text):
    return hmac.new(key, text.encode("utf-8"), hashlib.sha256).digest()


def _aws_quote(text):
    """RFC 3986 encoding, as SigV4 wants it: only A-Z a-z 0-9 - _ . ~ kept."""
    return quote(text, safe="-_.~")


def signing_key(secret_access_key, date, region, service):
    """The SigV4 signing key: HMAC chained over date, region, service."""
    key = _hmac(("AWS4" + secret_access_key).encode("utf-8"), date)
    for part in (region, service, "aws4_request"):
        key = _hmac(key, part)
    return key


def aws_presigned_url(audience, region, access_key_id, secret_access_key,
                      session_token=None, when=None, expires=AWS_EXPIRES_S):
    """A SigV4 query-presigned `GET sts:GetCallerIdentity` that signs the
    `x-tokenshield-server-id` header. `when` is a UTC datetime; tests pin it.

    The same request botocore's SigV4QueryAuth builds (the gateway docs' own
    Python helper uses that), done with hmac/hashlib so the lab needs no boto3.
    """
    when = when or datetime.now(timezone.utc)
    amz_date = when.strftime("%Y%m%dT%H%M%SZ")
    date = amz_date[:8]
    host = "sts.%s.amazonaws.com" % region
    scope = "%s/%s/sts/aws4_request" % (date, region)
    signed_headers = "host;" + SERVER_ID_HEADER

    params = {
        "Action": "GetCallerIdentity",
        "Version": "2011-06-15",
        "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
        "X-Amz-Credential": "%s/%s" % (access_key_id, scope),
        "X-Amz-Date": amz_date,
        "X-Amz-Expires": str(expires),
        "X-Amz-SignedHeaders": signed_headers,
    }
    if session_token:
        params["X-Amz-Security-Token"] = session_token
    query = "&".join("%s=%s" % (_aws_quote(k), _aws_quote(v)) for k, v in sorted(params.items()))

    canonical_request = "\n".join([
        "GET", "/", query,
        "host:%s\n%s:%s\n" % (host, SERVER_ID_HEADER, audience.strip()),
        signed_headers, _EMPTY_SHA256,
    ])
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256", amz_date, scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])
    key = signing_key(secret_access_key, date, region, "sts")
    signature = hmac.new(key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    return "https://%s/?%s&X-Amz-Signature=%s" % (host, query, signature)


def aws_token(audience, url):
    return AWS_TOKEN_PREFIX + _b64url(audience) + "." + _b64url(url)


def azure_token(audience, entra_token):
    return AZURE_TOKEN_PREFIX + _b64url(audience) + "." + entra_token


# ── running the CLIs ──────────────────────────────────────────────────────


def _run_cli(argv, timeout_s):
    """(returncode, stdout, stderr). No shell, no stdin, a timeout."""
    proc = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=timeout_s, shell=False,
                          stdin=subprocess.DEVNULL)
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def _first_line(text, limit=240):
    """One line of a CLI's stderr, for an error message. Token shapes are
    masked first, in case a CLI ever echoes one."""
    for line in (text or "").splitlines():
        line = line.strip()
        if line:
            line = mask_token_shapes(line)
            return line if len(line) <= limit else line[:limit] + "…"
    return "no error text"


def _parse_expiry(text):
    """An ISO-8601 time from a CLI, as epoch seconds, or None."""
    if not isinstance(text, str) or not text.strip():
        return None
    try:
        parsed = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


class WifTokens:
    """Builds and caches the token for each WIF alias.

    `run` and `which` are the seams tests replace: no test here starts a real
    CLI. `clock` is epoch seconds.
    """

    def __init__(self, run=None, which=None, clock=None, timeout_s=CLI_TIMEOUT_S):
        self._run = run or _run_cli
        self._which = which or shutil.which
        self._clock = clock or time.time
        self._timeout_s = timeout_s
        self._cache = {}
        self._lock = threading.Lock()

    def token_for(self, spec):
        """The token for one spec. Raises WifTokenUnavailable."""
        if spec["provider"] == "token":
            # Sent exactly as pasted, expired or not: how the gateway answers an
            # expired token is one of the things worth seeing.
            return spec["token"]
        key = (spec["alias"], spec["provider"], spec["audience"], spec.get("subject"),
               spec.get("region"))
        with self._lock:
            cached = self._cache.get(key)
            now = self._clock()
            if cached is not None and now < cached[1] - REFRESH_BEFORE_S:
                return cached[0]
            build = {"aws": self._aws, "gcp": self._gcp, "azure": self._azure}[spec["provider"]]
            token, expires_at = build(spec, now)
            self._cache[key] = (token, expires_at)
            return token

    def forget(self):
        with self._lock:
            self._cache.clear()

    def _cli(self, name, args, what, install_hint):
        exe = self._which(name)
        if exe is None:
            raise WifTokenUnavailable(
                "The %s CLI (%s) is not installed or not on PATH. %s" % (what, name, install_hint))
        try:
            return self._run([exe] + args, self._timeout_s)
        except FileNotFoundError:
            raise WifTokenUnavailable(
                "The %s CLI (%s) is not installed or not on PATH. %s" % (what, name, install_hint))
        except subprocess.TimeoutExpired:
            raise WifTokenUnavailable(
                "%s did not answer within %d seconds. If it is waiting for a browser sign-in, "
                "finish that in a terminal first." % (name, self._timeout_s))
        except OSError as error:
            raise WifTokenUnavailable("Could not run %s: %s" % (name, error.__class__.__name__))

    # -- AWS ---------------------------------------------------------------

    def _aws(self, spec, now):
        profile = spec["profile"]
        who = "profile %s" % profile if profile else "the default AWS credential chain"
        args = ["configure", "export-credentials", "--format", "process"]
        if profile:
            args += ["--profile", profile]
        code, out, err = self._cli("aws", args, "AWS", "Install AWS CLI v2.")
        if code != 0:
            raise WifTokenUnavailable(_aws_failure(err, profile, who))
        try:
            creds = json.loads(out)
            key_id, secret = creds["AccessKeyId"], creds["SecretAccessKey"]
        except (ValueError, TypeError, KeyError):
            raise WifTokenUnavailable(
                "aws configure export-credentials answered for %s, but not with credentials." % who)
        when = datetime.fromtimestamp(now, timezone.utc).replace(microsecond=0)
        url = aws_presigned_url(spec["audience"], spec["region"], key_id, secret,
                                creds.get("SessionToken"), when)
        expires_at = now + AWS_EXPIRES_S
        creds_expire = _parse_expiry(creds.get("Expiration"))
        if creds_expire is not None:
            # A presigned URL dies with the credentials that signed it.
            expires_at = min(expires_at, creds_expire)
        return aws_token(spec["audience"], url), expires_at

    # -- Google Cloud ------------------------------------------------------

    def _gcp(self, spec, now):
        sa = spec["serviceAccount"]
        code, out, err = self._cli(
            "gcloud",
            ["auth", "print-identity-token", "--impersonate-service-account=" + sa,
             "--audiences=" + spec["audience"], "--include-email"],
            "Google Cloud", "Install the Google Cloud SDK, then run gcloud auth login.")
        if code != 0:
            raise WifTokenUnavailable(_gcp_failure(err, sa))
        token = next((line.strip() for line in reversed(out.splitlines())
                      if JWT_SHAPE.match(line.strip())), None)
        if token is None:
            raise WifTokenUnavailable("gcloud answered, but not with an ID token.")
        claims = jwt_claims(token) or {}
        exp = claims.get("exp")
        return token, float(exp) if isinstance(exp, (int, float)) else now + 3600

    # -- Azure -------------------------------------------------------------

    def _azure(self, spec, now):
        app_id = spec["appId"]
        code, out, err = self._cli(
            "az",
            ["account", "get-access-token", "--resource", app_id,
             "--query", "accessToken", "-o", "tsv"],
            "Azure", "Install the Azure CLI, then sign in as the service principal.")
        if code != 0:
            raise WifTokenUnavailable(_azure_failure(err, app_id))
        entra = out.strip()
        claims = jwt_claims(entra)
        if claims is None:
            raise WifTokenUnavailable("az answered, but not with an access token.")
        if "scp" in claims:
            # The gateway refuses it with a bare 401 and never says why, so say
            # it here, where the cause is still known.
            raise WifTokenUnavailable(
                "az is signed in as a person, and the gateway accepts only application tokens "
                "(this one has an scp claim). Sign in as the workload's service principal: "
                "az login --service-principal --username <client id> --tenant <tenant id> "
                "with its secret or certificate, or run on a managed identity.")
        exp = claims.get("exp")
        return (azure_token(spec["audience"], entra),
                float(exp) if isinstance(exp, (int, float)) else now + 3600)


def _aws_failure(stderr, profile, who):
    text = (stderr or "").lower()
    login = "aws sso login --profile %s" % profile if profile else "aws sso login"
    if "sso" in text and ("expired" in text or "token" in text or "login" in text):
        return "The AWS SSO session for %s has expired or was never started. Run: %s" % (who, login)
    if "could not be found" in text and "profile" in text:
        return ("AWS profile %s is not in ~/.aws/config. Check TSLAB_WIF_ for this alias, "
                "or run aws configure sso." % (profile or "default"))
    if "unable to locate credentials" in text:
        return "No AWS credentials were found for %s. Run: %s" % (who, login)
    if "invalid choice" in text or ("export-credentials" in text and "usage" in text):
        return ("This AWS CLI is too old: export-credentials needs AWS CLI v2.9 or later. "
                "Update it, then try again.")
    return "aws configure export-credentials failed for %s: %s" % (who, _first_line(stderr))


def _gcp_failure(stderr, sa):
    text = (stderr or "").lower()
    if ("gcloud auth login" in text or "reauthentication" in text
            or "no active account" in text or "do not currently have an active account" in text):
        return "gcloud is not signed in, or the sign-in expired. Run: gcloud auth login"
    if "getaccesstoken" in text or "permission_denied" in text or "permission denied" in text:
        return ("Your gcloud account may not act as %s. It needs "
                "roles/iam.serviceAccountTokenCreator on that service account." % sa)
    return "gcloud auth print-identity-token failed for %s: %s" % (sa, _first_line(stderr))


def _azure_failure(stderr, app_id):
    text = (stderr or "").lower()
    if "az login" in text:
        return ("The Azure CLI is not signed in. Sign in as the workload's service principal: "
                "az login --service-principal --username <client id> --tenant <tenant id>")
    if "aadsts500011" in text:
        return ("Entra has no service principal for app %s in this tenant. Create one for the "
                "TokenShield app registration, then try again." % app_id)
    return "az account get-access-token failed for %s: %s" % (app_id, _first_line(stderr))
