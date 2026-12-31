"""Workload identity sign-in, without a cloud.

Every CLI here is a fake: `WifTokens` takes `run` and `which` seams, and no
test starts aws, gcloud or az. The AWS signer is pinned two ways - against AWS's
own published signing-key vector, and against a fixed-time presigned URL that
botocore 1.43.8 produced byte for byte when this was written - and its output is
run through a port of the gateway's own local checks (internal/workload/
awsproof.go, ParseToken), so "the gateway would parse this" is tested, not
assumed.
"""
import base64
import json
import re
import subprocess
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlsplit

import pytest

from engine import wif
from engine.config import LabConfig
from engine.registry import TargetRegistry
from engine.store import ExchangeStore
from engine.wif import (WifTokenUnavailable, WifTokens, aws_presigned_url, aws_token,
                        credential_for, expected_auth_method, parse_spec, signing_key)

AUD = "tokenshield:org:ts_abcdefghijklmnopqrstuv2345"
KEY = "cg-ak-FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEABCD"
# AWS's documentation example credentials - not real, and published as such.
AK = "AKIDEXAMPLE"
SK = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
SESSION = "FwoGZXIvYXdzEXAMPLE/session+token=="
WHEN = datetime(2026, 12, 23, 10, 0, 0, tzinfo=timezone.utc)
NOW = WHEN.timestamp()


def b64(obj):
    raw = json.dumps(obj).encode() if not isinstance(obj, bytes) else obj
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def fake_jwt(claims, header=None):
    """A JWT-shaped string. The signature is not a signature: nothing here
    verifies one, and neither does the gateway's router."""
    return "%s.%s.%s" % (b64(header or {"alg": "RS256", "kid": "k1"}), b64(claims),
                         "c2lnbmF0dXJlLW5vdC1yZWFs")


def b64decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)).decode()


# ── a port of the gateway's local checks ──────────────────────────────────


_STS_HOST = re.compile(r"^sts(-fips)?(\.([a-z]{2}(-[a-z]+)+-[0-9]+))?\.amazonaws\.com(\.cn)?$")
_REGION = re.compile(r"^[a-z]{2}(-[a-z]+)+-[0-9]+$")
_AUDIENCE = re.compile(r"^tokenshield:org:(ts_[a-z2-7]{26})$")
_ALLOWED = {"Action", "Version", "X-Amz-Algorithm", "X-Amz-Credential", "X-Amz-Date",
            "X-Amz-Expires", "X-Amz-SignedHeaders", "X-Amz-Signature", "X-Amz-Security-Token"}


def gateway_parse_token(token, now, leeway=60):
    """internal/workload/awsproof.go ParseToken, check for check. Returns the
    expiry or raises ValueError naming the check that failed."""
    if len(token) > 8 * 1024:
        raise ValueError("implausibly large")
    if not token.startswith("ts-aws-v1."):
        raise ValueError("prefix")
    aud_part, _, url_part = token[len("ts-aws-v1."):].partition(".")
    aud, url = b64decode(aud_part), b64decode(url_part)
    if not _AUDIENCE.match(aud):
        raise ValueError("audience")
    u = urlsplit(url)
    if u.scheme != "https" or u.username or u.port or u.fragment or u.path not in ("", "/"):
        raise ValueError("not an STS endpoint")
    host = _STS_HOST.match(u.hostname or "")
    if host is None or (host.group(1) and not host.group(3)):
        raise ValueError("host")
    q = parse_qs(u.query, keep_blank_values=True)
    for k, v in q.items():
        if k not in _ALLOWED or len(v) != 1:
            raise ValueError("query parameter %s" % k)
    q = {k: v[0] for k, v in q.items()}
    if q.get("Action") != "GetCallerIdentity" or q.get("Version") != "2011-06-15":
        raise ValueError("not GetCallerIdentity")
    if q.get("X-Amz-Algorithm") != "AWS4-HMAC-SHA256" or not q.get("X-Amz-Signature"):
        raise ValueError("not SigV4 presigned")
    signed = q.get("X-Amz-SignedHeaders", "").lower().split(";")
    if "host" not in signed or "x-tokenshield-server-id" not in signed:
        raise ValueError("signed headers")
    scope = q.get("X-Amz-Credential", "").split("/")
    if len(scope) != 5 or scope[3] != "sts" or scope[4] != "aws4_request" \
            or not _REGION.match(scope[2]):
        raise ValueError("credential scope")
    if host.group(3) and host.group(3) != scope[2]:
        raise ValueError("scope region")
    date = datetime.strptime(q["X-Amz-Date"], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    secs = int(q.get("X-Amz-Expires") or 900)
    if secs <= 0 or secs > 900:
        raise ValueError("expires")
    if date > now + timedelta(seconds=leeway):
        raise ValueError("future")
    expires = date + timedelta(seconds=secs)
    if now > expires + timedelta(seconds=leeway):
        raise ValueError("Token Expired")
    return expires


# ── the AWS signer ────────────────────────────────────────────────────────


def test_signing_key_matches_the_aws_documentation_vector():
    """AWS's own published example (Signature Version 4, "deriving the signing
    key"): this exact secret, date, region and service give this exact key."""
    assert signing_key(SK, "20120215", "us-east-1", "iam").hex() == \
        "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d"


#: botocore 1.43.8's SigV4QueryAuth, same inputs, same frozen clock - checked
#: byte for byte on 2026-12-23. If this changes, the signer changed.
PINNED_US_EAST_1 = (
    "https://sts.us-east-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15"
    "&X-Amz-Algorithm=AWS4-HMAC-SHA256"
    "&X-Amz-Credential=AKIDEXAMPLE%2F20261223%2Fus-east-1%2Fsts%2Faws4_request"
    "&X-Amz-Date=20261223T100000Z&X-Amz-Expires=900"
    "&X-Amz-Security-Token=FwoGZXIvYXdzEXAMPLE%2Fsession%2Btoken%3D%3D"
    "&X-Amz-SignedHeaders=host%3Bx-tokenshield-server-id"
    "&X-Amz-Signature=1b864ea17fe84444b564c70cfcd2e4f42f13a49f22214790dd74f39fa7a5032f"
)
PINNED_AP_SOUTH_1_SIGNATURE = "a67f6198492ce63e7dc57c38b28b619afe226ab075ee0e75ae64385f12c3240a"


def test_the_presigned_url_is_pinned_at_a_fixed_time():
    assert aws_presigned_url(AUD, "us-east-1", AK, SK, SESSION, WHEN) == PINNED_US_EAST_1


def test_without_a_session_token_the_parameter_is_absent_and_the_signature_pinned():
    url = aws_presigned_url(AUD, "ap-south-1", AK, SK, None, WHEN)
    q = parse_qs(urlsplit(url).query)
    assert "X-Amz-Security-Token" not in q
    assert urlsplit(url).hostname == "sts.ap-south-1.amazonaws.com"
    assert q["X-Amz-Signature"] == [PINNED_AP_SOUTH_1_SIGNATURE]


def test_the_signer_agrees_with_botocore_when_it_is_installed():
    """Not a dependency - skipped where botocore is absent. Where it is, the
    two must agree on every input, not only the pinned one."""
    from unittest import mock
    auth = pytest.importorskip("botocore.auth")
    awsrequest = pytest.importorskip("botocore.awsrequest")
    credentials = pytest.importorskip("botocore.credentials")
    for region, token in (("eu-west-2", SESSION), ("us-west-2", None)):
        req = awsrequest.AWSRequest(
            method="GET",
            url="https://sts.%s.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15"
                % region,
            headers={"x-tokenshield-server-id": AUD})
        fixed = WHEN.replace(tzinfo=None)
        with mock.patch.object(auth, "get_current_datetime", return_value=fixed, create=True), \
                mock.patch("botocore.auth.datetime") as clock:
            clock.datetime.utcnow.return_value = fixed
            auth.SigV4QueryAuth(credentials.Credentials(AK, SK, token), "sts", region,
                                expires=900).add_auth(req)
        ours = aws_presigned_url(AUD, region, AK, SK, token, WHEN)
        assert parse_qs(urlsplit(req.url).query) == parse_qs(urlsplit(ours).query)


def test_the_token_passes_the_gateways_own_local_checks():
    token = aws_token(AUD, aws_presigned_url(AUD, "us-east-1", AK, SK, SESSION, WHEN))
    assert token.startswith("ts-aws-v1.")
    assert gateway_parse_token(token, WHEN) == WHEN + timedelta(seconds=900)
    # And it dies when the gateway says it does: 900 s plus its 60 s leeway.
    with pytest.raises(ValueError, match="Token Expired"):
        gateway_parse_token(token, WHEN + timedelta(seconds=961))


def test_the_token_carries_the_audience_and_signs_the_server_id_header():
    token = aws_token(AUD, aws_presigned_url(AUD, "us-east-1", AK, SK, None, WHEN))
    aud_part, url_part = token[len("ts-aws-v1."):].split(".")
    assert b64decode(aud_part) == AUD
    q = parse_qs(urlsplit(b64decode(url_part)).query)
    assert q["X-Amz-SignedHeaders"] == ["host;x-tokenshield-server-id"]
    assert q["X-Amz-Expires"] == ["900"]


# ── config lines ──────────────────────────────────────────────────────────


def test_aws_spec_defaults_to_the_default_chain_and_us_east_1():
    spec, error = parse_spec("BOT", "aws|%s" % AUD)
    assert error is None
    assert (spec["profile"], spec["region"], spec["subject"]) == ("", "us-east-1", None)


def test_aws_spec_with_profile_and_region():
    spec, _ = parse_spec("BOT", "aws|%s|dev-sso|ap-south-1" % AUD)
    assert (spec["profile"], spec["region"], spec["subject"]) == ("dev-sso", "ap-south-1",
                                                                  "dev-sso")


@pytest.mark.parametrize("value", [
    "ftp|%s" % AUD,                                 # unknown way
    "aws|",                                         # no audience
    "aws|tokenshield:org:x y",                      # a space is never in an audience
    "aws|%s|dev&calc" % AUD,                        # would be re-parsed by a .cmd shim
    "aws|%s|dev|mars-1" % AUD,                      # not a region
    "gcp|%s|not-an-email" % AUD,
    "azure|%s|app id with spaces" % AUD,
    "token|",
])
def test_malformed_specs_are_refused(value):
    spec, error = parse_spec("X", value)
    assert spec is None and error


def test_a_pasted_token_describes_itself_without_being_trusted():
    google = fake_jwt({"iss": "https://accounts.google.com", "aud": AUD,
                       "email": "bot@proj-123456.iam.gserviceaccount.com", "exp": 1})
    spec, _ = parse_spec("PASTED", "token|" + google)
    assert spec["audience"] == AUD
    assert spec["subject"] == "bot@proj-123456.iam.gserviceaccount.com"


# ── which auth method the gateway should record ───────────────────────────


def test_expected_auth_methods_follow_the_gateways_router():
    google_wif = fake_jwt({"iss": "accounts.google.com", "aud": AUD})
    sso_person = fake_jwt({"iss": "https://login.example.com", "aud": "my-app"})
    assert expected_auth_method("ts-aws-v1.abc.def") == "workload_identity"
    assert expected_auth_method("ts-azure-v1.abc." + sso_person) == "workload_identity"
    assert expected_auth_method(google_wif) == "workload_identity"
    # Any other JWT goes to developer federation.
    assert expected_auth_method(sso_person) == "federated"
    assert credential_for({"provider": "aws"}, "x") == {
        "kind": "wif", "provider": "aws", "authMethod": "workload_identity"}
    assert credential_for({"provider": "token"}, sso_person)["authMethod"] == "federated"


# ── the CLIs, faked ───────────────────────────────────────────────────────


class FakeCli:
    """Records every argv and answers from a script. `which` finds only the
    names in `installed`."""

    def __init__(self, answers, installed=("aws", "gcloud", "az")):
        self.answers = list(answers)
        self.calls = []
        self.installed = installed

    def which(self, name):
        return "/fake/bin/" + name if name in self.installed else None

    def run(self, argv, timeout_s):
        self.calls.append(list(argv))
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


def aws_spec(profile="dev-sso", region="ap-south-1"):
    spec, _ = parse_spec("BOT", "aws|%s|%s|%s" % (AUD, profile, region))
    return spec


def creds_json(expiration=None):
    out = {"Version": 1, "AccessKeyId": AK, "SecretAccessKey": SK, "SessionToken": SESSION}
    if expiration:
        out["Expiration"] = expiration
    return json.dumps(out)


def test_aws_success_runs_one_safe_argv_and_signs_for_the_region():
    cli = FakeCli([(0, creds_json(), "")])
    tokens = WifTokens(run=cli.run, which=cli.which, clock=Clock(NOW))
    token = tokens.token_for(aws_spec())

    assert cli.calls == [["/fake/bin/aws", "configure", "export-credentials",
                          "--format", "process", "--profile", "dev-sso"]]
    # Only names in argv: no secret, no token.
    assert SK not in json.dumps(cli.calls) and SESSION not in json.dumps(cli.calls)
    assert gateway_parse_token(token, WHEN) == WHEN + timedelta(seconds=900)
    url = b64decode(token[len("ts-aws-v1."):].split(".")[1])
    assert urlsplit(url).hostname == "sts.ap-south-1.amazonaws.com"


def test_the_default_chain_passes_no_profile():
    cli = FakeCli([(0, creds_json(), "")])
    spec, _ = parse_spec("BOT", "aws|" + AUD)
    WifTokens(run=cli.run, which=cli.which, clock=Clock(NOW)).token_for(spec)
    assert "--profile" not in cli.calls[0]


def test_a_token_is_reused_until_a_minute_before_it_expires():
    cli = FakeCli([(0, creds_json(), ""), (0, creds_json(), "")])
    clock = Clock(NOW)
    tokens = WifTokens(run=cli.run, which=cli.which, clock=clock)
    first = tokens.token_for(aws_spec())
    clock.t = NOW + 900 - 61
    assert tokens.token_for(aws_spec()) == first and len(cli.calls) == 1
    clock.t = NOW + 900 - 59
    tokens.token_for(aws_spec())
    assert len(cli.calls) == 2


def test_a_token_dies_with_the_credentials_that_signed_it():
    """SSO role credentials can outlive less than the 900 s the URL claims."""
    soon = (WHEN + timedelta(seconds=120)).strftime("%Y-%m-%dT%H:%M:%SZ")
    cli = FakeCli([(0, creds_json(soon), ""), (0, creds_json(), "")])
    clock = Clock(NOW)
    tokens = WifTokens(run=cli.run, which=cli.which, clock=clock)
    tokens.token_for(aws_spec())
    clock.t = NOW + 61
    tokens.token_for(aws_spec())
    assert len(cli.calls) == 2


def test_aws_not_logged_in_says_which_login_to_run():
    stderr = "\nError loading SSO Token: Token for dev-sso does not exist\n"
    cli = FakeCli([(255, "", stderr)])
    with pytest.raises(WifTokenUnavailable, match="aws sso login --profile dev-sso"):
        WifTokens(run=cli.run, which=cli.which, clock=Clock(NOW)).token_for(aws_spec())


def test_aws_missing_profile_and_old_cli_are_named():
    cli = FakeCli([(255, "", "The config profile (dev-sso) could not be found"),
                   (2, "", "aws: error: argument operation: Invalid choice")])
    tokens = WifTokens(run=cli.run, which=cli.which, clock=Clock(NOW))
    with pytest.raises(WifTokenUnavailable, match="not in ~/.aws/config"):
        tokens.token_for(aws_spec())
    with pytest.raises(WifTokenUnavailable, match="AWS CLI v2.9"):
        tokens.token_for(aws_spec())


@pytest.mark.parametrize("cli", [
    FakeCli([], installed=()),                       # not on PATH
    FakeCli([FileNotFoundError("aws")]),             # vanished between which and run
])
def test_aws_missing_cli(cli):
    with pytest.raises(WifTokenUnavailable, match="not installed or not on PATH"):
        WifTokens(run=cli.run, which=cli.which, clock=Clock(NOW)).token_for(aws_spec())


def test_a_cli_that_hangs_is_cut_off():
    cli = FakeCli([subprocess.TimeoutExpired("aws", 30)])
    with pytest.raises(WifTokenUnavailable, match="did not answer within"):
        WifTokens(run=cli.run, which=cli.which, clock=Clock(NOW)).token_for(aws_spec())


def gcp_spec():
    spec, _ = parse_spec("GBOT", "gcp|%s|bot@proj-123456.iam.gserviceaccount.com" % AUD)
    return spec


def test_gcp_success_impersonates_and_reads_the_expiry_from_the_token():
    google = fake_jwt({"iss": "https://accounts.google.com", "aud": AUD, "exp": NOW + 3600})
    cli = FakeCli([(0, google + "\n", "WARNING: This command is using service account "
                                      "impersonation.")])
    clock = Clock(NOW)
    tokens = WifTokens(run=cli.run, which=cli.which, clock=clock)
    assert tokens.token_for(gcp_spec()) == google
    assert cli.calls == [["/fake/bin/gcloud", "auth", "print-identity-token",
                          "--impersonate-service-account=bot@proj-123456.iam.gserviceaccount.com",
                          "--audiences=" + AUD, "--include-email"]]
    clock.t = NOW + 3600 - 61
    tokens.token_for(gcp_spec())
    assert len(cli.calls) == 1


def test_gcp_not_logged_in_and_not_allowed():
    cli = FakeCli([
        (1, "", "ERROR: (gcloud.auth.print-identity-token) You do not currently have an "
                "active account selected."),
        (1, "", "ERROR: Permission 'iam.serviceAccounts.getAccessToken' denied"),
    ])
    tokens = WifTokens(run=cli.run, which=cli.which, clock=Clock(NOW))
    with pytest.raises(WifTokenUnavailable, match="gcloud auth login"):
        tokens.token_for(gcp_spec())
    with pytest.raises(WifTokenUnavailable, match="serviceAccountTokenCreator"):
        tokens.token_for(gcp_spec())


def test_gcp_missing_cli():
    cli = FakeCli([], installed=("aws",))
    with pytest.raises(WifTokenUnavailable, match="gcloud"):
        WifTokens(run=cli.run, which=cli.which, clock=Clock(NOW)).token_for(gcp_spec())


APP_ID = "11111111-2222-3333-4444-555555555555"


def azure_spec():
    spec, _ = parse_spec("ABOT", "azure|%s|%s" % (AUD, APP_ID))
    return spec


def test_azure_success_wraps_the_entra_token_with_the_audience():
    entra = fake_jwt({"iss": "https://sts.windows.net/t/", "aud": APP_ID, "oid": "o",
                      "sub": "o", "idtyp": "app", "exp": NOW + 3600})
    cli = FakeCli([(0, entra + "\n", "")])
    token = WifTokens(run=cli.run, which=cli.which, clock=Clock(NOW)).token_for(azure_spec())
    assert token == "ts-azure-v1." + b64(AUD.encode()) + "." + entra
    assert cli.calls == [["/fake/bin/az", "account", "get-access-token", "--resource", APP_ID,
                          "--query", "accessToken", "-o", "tsv"]]


def test_azure_refuses_a_persons_token_here_where_the_reason_is_known():
    """The gateway answers a bare 401 and never says why."""
    person = fake_jwt({"aud": APP_ID, "scp": "user_impersonation", "exp": NOW + 3600})
    cli = FakeCli([(0, person, "")])
    with pytest.raises(WifTokenUnavailable, match="service principal"):
        WifTokens(run=cli.run, which=cli.which, clock=Clock(NOW)).token_for(azure_spec())


def test_azure_not_logged_in_and_missing_cli():
    cli = FakeCli([(1, "", "ERROR: Please run 'az login' to setup account.")])
    with pytest.raises(WifTokenUnavailable, match="az login --service-principal"):
        WifTokens(run=cli.run, which=cli.which, clock=Clock(NOW)).token_for(azure_spec())
    cli = FakeCli([], installed=())
    with pytest.raises(WifTokenUnavailable, match="Azure CLI"):
        WifTokens(run=cli.run, which=cli.which, clock=Clock(NOW)).token_for(azure_spec())


def test_a_cli_error_never_carries_a_token():
    leaked = fake_jwt({"iss": "x", "aud": "y"})
    cli = FakeCli([(1, "", "ERROR: something odd happened with " + leaked)])
    with pytest.raises(WifTokenUnavailable) as caught:
        WifTokens(run=cli.run, which=cli.which, clock=Clock(NOW)).token_for(gcp_spec())
    assert leaked not in str(caught.value)
    assert "eyJ…" in str(caught.value)


def test_a_pasted_token_is_sent_as_is_and_runs_nothing():
    cli = FakeCli([])
    spec, _ = parse_spec("P", "token|ts-aws-v1.anything.goes")
    assert WifTokens(run=cli.run, which=cli.which).token_for(spec) == "ts-aws-v1.anything.goes"
    assert cli.calls == []


# ── the engine, end to end with a fake gateway ───────────────────────────


class FakeResponse:
    def __init__(self, status=200, body=None, headers=None):
        self.status_code = status
        self.reason = "OK" if status < 400 else "Error"
        self.headers = {"Content-Type": "application/json", "X-Request-ID": "req-1"}
        self.headers.update(headers or {})
        self.text = json.dumps(body if body is not None else {"ok": True})
        self.ok = status < 400


@pytest.fixture
def lab(tmp_path, monkeypatch):
    """engine.app with a fake .env.local, a fake gateway and fake CLIs.

    The import itself is pointed at a file that does not exist, so it never
    reads the real .env.local.
    """
    monkeypatch.setenv("TSLAB_ENV_FILE", str(tmp_path / "absent.env.local"))
    import engine.app as app
    from fastapi.testclient import TestClient

    env = tmp_path / ".env.local"
    env.write_text(
        "TSLAB_PROFILE_LOCAL=Local|http://gateway.test\n"
        "TSLAB_KEY_PRIMARY=%s\n"
        "TSLAB_WIF_BOT=aws|%s|dev-sso|us-east-1\n" % (KEY, AUD), encoding="utf-8")
    cfg = LabConfig(env_file=str(env))
    cli = FakeCli([])
    sent = []

    def fake_request(method, url, headers=None, data=None, **_kw):
        sent.append({"method": method, "url": url, "headers": dict(headers), "data": data})
        return FakeResponse()

    monkeypatch.setattr(app, "_config", cfg)
    monkeypatch.setattr(app, "_registry", TargetRegistry(cfg))
    monkeypatch.setattr(app, "_store", ExchangeStore(50))
    monkeypatch.setattr(app, "_wif_tokens", WifTokens(run=cli.run, which=cli.which))
    monkeypatch.setattr("engine.transport.requests.request", fake_request)

    class Lab:
        pass
    out = Lab()
    out.app, out.client, out.cli, out.sent = app, TestClient(app.app), cli, sent
    return out


CHAT = {"surfaceId": "chat.completions", "profileId": "local",
        "body": {"model": "m", "messages": [{"role": "user", "content": "hi"}]}}


def test_a_wif_alias_sends_the_token_as_bearer_and_records_how(lab):
    lab.cli.answers.append((0, creds_json(), ""))
    res = lab.client.post("/api/exchange", json=dict(CHAT, keyAlias="BOT"))
    assert res.status_code == 200
    headers = lab.sent[0]["headers"]
    assert headers["Authorization"].startswith("Bearer ts-aws-v1.")
    assert "x-api-key" not in {k.lower() for k in headers}
    record = res.json()
    assert record["credential"] == {"kind": "wif", "provider": "aws",
                                    "authMethod": "workload_identity"}
    token = headers["Authorization"][len("Bearer "):]
    assert token not in res.text                       # masked in the record
    assert "Bearer ts-aws-v1.…" in res.text


def test_a_wif_alias_on_x_api_key_sends_only_that_header(lab):
    """A token next to a different credential is 400 ambiguous_credentials."""
    lab.cli.answers.append((0, creds_json(), ""))
    lab.client.post("/api/exchange", json=dict(CHAT, keyAlias="BOT", scheme="x-api-key"))
    names = {k.lower() for k in lab.sent[0]["headers"]}
    assert "x-api-key" in names and "authorization" not in names


def test_an_unbuildable_token_is_a_400_and_nothing_is_sent_or_recorded(lab):
    lab.cli.answers.append((255, "", "Error loading SSO Token: Token for dev-sso is expired"))
    res = lab.client.post("/api/exchange", json=dict(CHAT, keyAlias="BOT"))
    assert res.status_code == 400
    assert res.json()["error"] == "wif_token_unavailable"
    assert "aws sso login --profile dev-sso" in res.json()["message"]
    assert lab.sent == [] and lab.app._store.size == 0


def test_an_api_key_never_reaches_any_wif_code(lab, monkeypatch):
    """The API-key path is resolved first and must not even look up WIF."""
    def boom(*_a, **_k):
        raise AssertionError("WIF code ran for an API key")
    monkeypatch.setattr(lab.app._wif_tokens, "token_for", boom)
    monkeypatch.setattr(lab.app._registry, "wif_for", boom)
    monkeypatch.setattr(wif.subprocess, "run", boom)
    res = lab.client.post("/api/exchange", json=dict(CHAT, keyAlias="PRIMARY"))
    assert res.status_code == 200
    assert lab.sent[0]["headers"]["Authorization"] == "Bearer " + KEY
    assert res.json()["credential"] == {"kind": "api_key", "authMethod": "api_key"}


def test_config_lists_the_wif_alias_and_never_the_settings_behind_it(lab):
    body = lab.client.get("/api/config").json()
    entry = next(k for k in body["keys"] if k["alias"] == "BOT")
    assert entry == {"alias": "BOT", "kind": "wif", "masked": "ts-aws-v1.…",
                     "wif": {"provider": "aws", "audience": AUD, "subject": "dev-sso"},
                     "source": "file"}
    assert body["profiles"][0]["usageLookup"] is False


def test_a_pasted_token_can_be_added_as_a_session_wif_key(lab):
    google = fake_jwt({"iss": "https://accounts.google.com", "aud": AUD,
                       "email": "bot@proj-123456.iam.gserviceaccount.com"})
    res = lab.client.post("/api/targets/keys",
                          json={"alias": "PASTED", "kind": "wif", "secret": google})
    assert res.status_code == 201
    assert res.json()["wif"]["provider"] == "token"
    assert google not in res.text
    sent = lab.client.post("/api/exchange", json=dict(CHAT, keyAlias="PASTED"))
    assert lab.sent[0]["headers"]["Authorization"] == "Bearer " + google
    assert sent.json()["credential"]["authMethod"] == "workload_identity"


# ── making a token in the console: POST /api/targets/wif ──────────────────

MAKE = {"alias": "MADE", "provider": "aws", "audience": AUD, "subject": "dev-sso",
        "region": "us-east-1"}


def test_make_token_signs_in_once_adds_the_identity_and_returns_the_token_once(lab):
    lab.cli.answers.append((0, creds_json(), ""))
    res = lab.client.post("/api/targets/wif", json=MAKE)
    assert res.status_code == 201
    body = res.json()
    token = body["token"]
    assert token.startswith("ts-aws-v1.") and body["tokenMasked"] != token
    assert body["alias"] == "MADE" and body["kind"] == "wif" and body["source"] == "session"
    assert body["wif"] == {"provider": "aws", "audience": AUD, "subject": "dev-sso"}
    assert lab.cli.calls == [["/fake/bin/aws", "configure", "export-credentials",
                              "--format", "process", "--profile", "dev-sso"]]
    url = base64.urlsafe_b64decode(token.split(".", 2)[2] + "==").decode()
    assert urlsplit(url).netloc == "sts.us-east-1.amazonaws.com"

    listed = next(k for k in lab.client.get("/api/config").json()["keys"] if k["alias"] == "MADE")
    assert listed["source"] == "session" and token not in json.dumps(listed)

    # The first call reuses the token just made: no second sign-in.
    sent = lab.client.post("/api/exchange", json=dict(CHAT, keyAlias="MADE"))
    assert lab.sent[0]["headers"]["Authorization"] == "Bearer " + token
    assert sent.json()["credential"] == {"kind": "wif", "provider": "aws",
                                         "authMethod": "workload_identity"}
    assert len(lab.cli.calls) == 1 and token not in sent.text

    assert lab.client.delete("/api/targets/keys/MADE").status_code == 204
    assert all(k["alias"] != "MADE" for k in lab.client.get("/api/config").json()["keys"])


def test_make_token_with_an_expired_login_says_what_to_run_and_adds_nothing(lab):
    lab.cli.answers.append((255, "", "Error loading SSO Token: Token for dev-sso is expired"))
    res = lab.client.post("/api/targets/wif", json=MAKE)
    assert res.status_code == 400
    assert res.json()["error"] == "wif_token_unavailable"
    assert "aws sso login --profile dev-sso" in res.json()["message"]
    assert all(k["alias"] != "MADE" for k in lab.client.get("/api/config").json()["keys"])


@pytest.mark.parametrize("change, says", [
    ({"alias": "BOT"}, "already exists"),
    ({"alias": ""}, "Alias is required"),
    ({"provider": "oracle"}, "Pick AWS, Google Cloud or Azure"),
    ({"audience": ""}, "Check the fields"),
    ({"region": "mars-1"}, "is not an AWS region"),
    ({"subject": "dev|us-west-2"}, "contains |"),
    ({"provider": "gcp", "subject": "not-an-email"}, "Check the fields"),
])
def test_make_token_refuses_bad_fields_before_running_any_cli(lab, change, says):
    res = lab.client.post("/api/targets/wif", json=dict(MAKE, **change))
    assert res.status_code == 400 and says in res.json()["error"]
    assert lab.cli.calls == []


# ── Playground conversation: sessionId -> X-Session-Id ────────────────────

@pytest.mark.parametrize("session_id, sent", [
    ("lab-3f2a9c1e-0b7d-4e8a-9c1f-2d3e4f5a6b7c", True),
    ("a.b_c:d-1", True),
    (None, False),
    ("", False),
    ("has space", False),
    ("x" * 129, False),
    ("semi;colon", False),
    (42, False),
])
def test_session_id_is_sent_as_x_session_id_only_when_valid(lab, session_id, sent):
    body = dict(CHAT, keyAlias="PRIMARY")
    if session_id is not None:
        body["sessionId"] = session_id
    res = lab.client.post("/api/exchange", json=body)
    assert res.status_code == 200
    headers = {k.lower(): v for k, v in lab.sent[0]["headers"].items()}
    if sent:
        assert headers["x-session-id"] == session_id
    else:
        assert "x-session-id" not in headers
