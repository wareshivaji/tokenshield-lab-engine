"""Config loading, and the one property that must never regress.

The leak test is the important one here. Everything else is parity with the
TypeScript loader; `test_public_view_contains_no_secret` is what stops a
credential reaching the browser, a log or an xlsx.
"""
import json

from engine.config import LabConfig, parse_env_file

FAKE = "cg-ak-FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEABCD"
FAKE_MK = "cg-mk-FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEWXYZ"


def write_env(tmp_path, body):
    p = tmp_path / ".env.local"
    p.write_text(body, encoding="utf-8")
    return str(p)


# ── the leak test ──────────────────────────────────────────────────────────


def test_public_view_contains_no_secret(tmp_path):
    """No part of a credential may appear in what the UI is handed.

    Serialised and searched rather than field-by-field, because a leak is just
    as bad in a warning string or a profile label as in the keys array - and a
    future field would not be covered by a field-by-field check.
    """
    env = write_env(
        tmp_path,
        "TSLAB_KEY_PRIMARY=%s\nTSLAB_MGMT_ADMIN=%s\n" % (FAKE, FAKE_MK),
    )
    cfg = LabConfig(env_file=env)
    # ensure_ascii=False so the ellipsis stays literal. With the default,
    # U+2026 becomes \u2026 and a search for the masked form misses it -
    # which is a property of json.dumps, not of the masking.
    blob = json.dumps(cfg.public_view(), ensure_ascii=False)

    assert FAKE not in blob
    assert FAKE_MK not in blob
    # Not even the middle. The prefix is public for cg-ak-*; the body is not.
    assert FAKE[10:-4] not in blob
    assert FAKE_MK[10:-4] not in blob
    # And the masked form IS present, so the test would fail if the key simply
    # went missing rather than being masked.
    assert "cg-ak-FAKE…ABCD" in blob


def test_secret_for_returns_the_live_value(tmp_path):
    cfg = LabConfig(env_file=write_env(tmp_path, "TSLAB_KEY_PRIMARY=%s\n" % FAKE))
    assert cfg.secret_for("PRIMARY") == FAKE


def test_secret_for_an_unknown_alias_is_none_not_a_fallback(tmp_path):
    """No bare default (D-2). An unknown alias must not resolve to whatever
    key happens to be lying around, because a probe made with the wrong key
    produces findings attributed to the wrong entitlement."""
    cfg = LabConfig(env_file=write_env(tmp_path, "TSLAB_KEY_PRIMARY=%s\n" % FAKE))
    assert cfg.secret_for("NOT_A_REAL_ALIAS") is None


def test_an_ambient_alias_slot_resolves(tmp_path, monkeypatch):
    """The reconciliation with the pytest side: a named slot in the ambient
    environment is fine. A bare default would not be."""
    cfg = LabConfig(env_file=write_env(tmp_path, "TSLAB_KEY_PRIMARY=%s\n" % FAKE))
    monkeypatch.setenv("TSLAB_KEY_FROM_ENV", FAKE)
    assert cfg.secret_for("FROM_ENV") == FAKE


# ── parity with the TypeScript loader ──────────────────────────────────────


def test_profiles_are_parsed_and_trailing_slashes_stripped(tmp_path):
    cfg = LabConfig(
        env_file=write_env(tmp_path, "TSLAB_PROFILE_PROD_US=Prod US|https://gw.example.com///\n")
    )
    assert cfg.profiles == [
        {"id": "prod-us", "label": "Prod US", "baseUrl": "https://gw.example.com"}
    ]


def test_a_malformed_profile_warns_and_is_ignored(tmp_path):
    cfg = LabConfig(env_file=write_env(tmp_path, "TSLAB_PROFILE_BROKEN=no-pipe-here\n"))
    assert any("is malformed" in w for w in cfg.warnings)
    # Falls back rather than serving an empty list, so the UI still works.
    assert [p["id"] for p in cfg.profiles] == ["local", "prod-us", "prod-mumbai"]


def test_a_wrong_prefix_warns_but_still_loads(tmp_path):
    """A pasted-wrong key should be flagged, not silently dropped - otherwise
    the user sees "no keys" and looks in the wrong place."""
    cfg = LabConfig(env_file=write_env(tmp_path, "TSLAB_KEY_ODD=sk-not-a-cloudgov-key-000000\n"))
    assert any('does not start with "cg-ak-"' in w for w in cfg.warnings)
    assert cfg.secret_for("ODD") == "sk-not-a-cloudgov-key-000000"


def test_default_key_prefers_an_api_key_over_a_management_key(tmp_path):
    cfg = LabConfig(
        env_file=write_env(tmp_path, "TSLAB_MGMT_ADMIN=%s\nTSLAB_KEY_PRIMARY=%s\n" % (FAKE_MK, FAKE))
    )
    assert cfg.default_key_alias == "PRIMARY"


def test_an_explicit_default_that_does_not_exist_is_ignored(tmp_path):
    cfg = LabConfig(
        env_file=write_env(tmp_path, "TSLAB_KEY_PRIMARY=%s\nTSLAB_DEFAULT_KEY=GHOST\n" % FAKE)
    )
    assert cfg.default_key_alias == "PRIMARY"


def test_missing_file_warns_and_still_yields_a_usable_config(tmp_path):
    cfg = LabConfig(env_file=str(tmp_path / "nope.local"))
    assert cfg.env_file_found is False
    assert any("No .env.local found" in w for w in cfg.warnings)
    assert len(cfg.profiles) == 3
    assert cfg.default_key_alias is None


def test_quotes_are_stripped_and_comments_skipped():
    parsed = parse_env_file('# a comment\nA="quoted"\nB=\'single\'\nC=bare\n\nD\n')
    assert parsed == {"A": "quoted", "B": "single", "C": "bare"}


# ── workload identity and the usage check ─────────────────────────────────

AUD = "tokenshield:org:ts_abcdefghijklmnopqrstuv2345"
PASTED = "ts-aws-v1.dG9rZW5zaGllbGQ6b3JnOnRzX2FiYw.aHR0cHM6Ly9zdHMuYW1hem9uYXdzLmNvbS9XYZ1"
CH_PASSWORD = "not-a-real-password-9q8w"


def test_wif_lines_are_listed_beside_the_keys_with_their_public_half(tmp_path):
    cfg = LabConfig(env_file=write_env(tmp_path, (
        "TSLAB_KEY_PRIMARY=%s\n"
        "TSLAB_WIF_AWS_BOT=aws|%s|dev-sso|ap-south-1\n"
        "TSLAB_WIF_GCP_BOT=gcp|%s|bot@proj-123456.iam.gserviceaccount.com\n"
        "TSLAB_WIF_AZ_BOT=azure|%s|11111111-2222-3333-4444-555555555555\n"
        "TSLAB_WIF_PASTED=token|%s\n") % (FAKE, AUD, AUD, AUD, PASTED)))
    refs = {k["alias"]: k for k in cfg.public_view()["keys"]}
    assert refs["AWS_BOT"] == {"alias": "AWS_BOT", "kind": "wif", "masked": "ts-aws-v1.…",
                               "wif": {"provider": "aws", "audience": AUD,
                                       "subject": "dev-sso"}, "source": "file"}
    assert refs["GCP_BOT"]["wif"]["subject"] == "bot@proj-123456.iam.gserviceaccount.com"
    assert refs["AZ_BOT"]["masked"] == "ts-azure-v1.…"
    assert refs["PASTED"]["masked"] == "ts-aws-v1.…XYZ1"
    # The key path is unchanged: a WIF alias is no secret, and the default is the key.
    assert cfg.secret_for("AWS_BOT") is None
    assert cfg.wif_for("AWS_BOT")["region"] == "ap-south-1"
    assert cfg.default_key_alias == "PRIMARY"
    assert not any("TSLAB_WIF" in w for w in cfg.warnings)


def test_a_pasted_token_never_reaches_the_public_view(tmp_path):
    cfg = LabConfig(env_file=write_env(tmp_path, "TSLAB_WIF_PASTED=token|%s\n" % PASTED))
    blob = json.dumps(cfg.public_view(), ensure_ascii=False)
    assert PASTED not in blob and PASTED[10:-4] not in blob


def test_a_wif_alias_may_not_shadow_a_key(tmp_path):
    cfg = LabConfig(env_file=write_env(tmp_path, (
        "TSLAB_KEY_SAME=%s\nTSLAB_WIF_SAME=aws|%s\n") % (FAKE, AUD)))
    assert cfg.wif_for("SAME") is None
    assert any("never shadowed" in w for w in cfg.warnings)


def test_a_malformed_wif_line_warns_without_echoing_it(tmp_path):
    cfg = LabConfig(env_file=write_env(tmp_path, "TSLAB_WIF_BAD=aws|%s|dev|mars-1\n" % AUD))
    assert cfg.wif_for("BAD") is None
    assert any("TSLAB_WIF_BAD is malformed" in w for w in cfg.warnings)
    assert not any("mars-1" in w and AUD in w for w in cfg.warnings)


def test_an_audience_the_gateway_would_refuse_is_flagged(tmp_path):
    cfg = LabConfig(env_file=write_env(tmp_path, "TSLAB_WIF_BOT=aws|tokenshield:org:typo\n"))
    assert cfg.wif_for("BOT") is not None
    assert any("tokenshield:org:ts_" in w for w in cfg.warnings)


def test_a_wif_only_lab_still_has_a_default_and_no_missing_key_warning(tmp_path):
    cfg = LabConfig(env_file=write_env(tmp_path, "TSLAB_WIF_BOT=aws|%s\n" % AUD))
    assert cfg.default_key_alias == "BOT"
    assert not any("No TSLAB_KEY_" in w for w in cfg.warnings)


def test_clickhouse_settings_show_only_as_a_flag(tmp_path):
    cfg = LabConfig(env_file=write_env(tmp_path, (
        "TSLAB_PROFILE_PROD_US=Prod US|https://gw.example.com\n"
        "TSLAB_PROFILE_LOCAL=Local|http://localhost:4000\n"
        "TSLAB_CLICKHOUSE_PROD_US=https://ch.example.com:8443|cloudgov|reader|%s\n")
        % CH_PASSWORD))
    view = cfg.public_view()
    assert {p["id"]: p["usageLookup"] for p in view["profiles"]} == {"prod-us": True,
                                                                     "local": False}
    blob = json.dumps(view)
    for secret_part in (CH_PASSWORD, "ch.example.com", "reader"):
        assert secret_part not in blob
    assert cfg.clickhouse_for("prod-us")["password"] == CH_PASSWORD


def test_a_password_containing_a_pipe_survives(tmp_path):
    cfg = LabConfig(env_file=write_env(
        tmp_path, "TSLAB_CLICKHOUSE_LOCAL=https://ch.example.com:8443|db|u|pa|ss\n"))
    assert cfg.clickhouse_for("local")["password"] == "pa|ss"


def test_a_malformed_clickhouse_line_warns_without_echoing_the_password(tmp_path):
    cfg = LabConfig(env_file=write_env(
        tmp_path, "TSLAB_CLICKHOUSE_LOCAL=ch.example.com|db|%s\n" % CH_PASSWORD))
    assert cfg.clickhouse_for("local") is None
    assert any("TSLAB_CLICKHOUSE_LOCAL is malformed" in w for w in cfg.warnings)
    assert CH_PASSWORD not in json.dumps(cfg.warnings)
