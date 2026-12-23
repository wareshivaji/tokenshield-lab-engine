"""The registry's one absolute rule, and the validation around it.

The rule: an alias may never be shadowed. Silent credential precedence is
exactly the failure that made a whole run in this repo's pytest suite
authenticate as the wrong key - a stale TS_KEY outranking TOKENSHIELD_API_KEY -
so a friendlier form of the same thing would be worse, not better.
"""
import pytest

from engine.config import LabConfig
from engine.management import alias_for, read_created_key, redact_minted_key
from engine.registry import TargetRegistry

FAKE = "cg-ak-FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEABCD"
FAKE_MK = "cg-mk-FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEWXYZ"


@pytest.fixture
def registry(tmp_path):
    env = tmp_path / ".env.local"
    env.write_text(
        "TSLAB_PROFILE_PROD_US=Prod US|https://gw.example.com\n"
        "TSLAB_KEY_FILE_KEY=%s\n" % FAKE,
        encoding="utf-8",
    )
    return TargetRegistry(LabConfig(env_file=str(env)))


# ── the rule ───────────────────────────────────────────────────────────────


def test_a_session_alias_cannot_shadow_a_file_alias(registry):
    out = registry.add_key(alias="FILE_KEY", secret=FAKE)
    assert out["ok"] is False
    assert "never shadowed" in out["error"]
    assert ".env.local" in out["error"]


def test_a_session_alias_cannot_shadow_another_session_alias(registry):
    assert registry.add_key(alias="SESSION", secret=FAKE)["ok"] is True
    out = registry.add_key(alias="SESSION", secret=FAKE_MK)
    assert out["ok"] is False
    assert "this session" in out["error"]


def test_the_file_key_still_resolves_after_a_rejected_shadow(registry):
    """The rejection must not have half-written anything."""
    registry.add_key(alias="FILE_KEY", secret="cg-ak-DIFFERENT-000000000")
    assert registry.secret_for("FILE_KEY") == FAKE


def test_a_file_entry_cannot_be_removed_through_the_api(registry):
    assert "remove it there and restart" in registry.remove_key("FILE_KEY")["error"]
    assert "remove it there and restart" in registry.remove_profile("prod-us")["error"]


# ── profiles ───────────────────────────────────────────────────────────────


def test_a_path_prefix_is_kept_but_the_trailing_slash_is_dropped(registry):
    """A gateway can sit behind /gateway on a proxy, so the prefix matters; the
    trailing slash goes so path joining stays predictable."""
    out = registry.add_profile(label="Behind Proxy", base_url="https://host/gw/")
    assert out["value"]["baseUrl"] == "https://host/gw"


def test_credentials_in_the_url_are_refused(registry):
    out = registry.add_profile(label="X", base_url="https://user:pass@host")
    assert out["ok"] is False
    assert "Do not put credentials in the URL" in out["error"]


def test_a_query_string_or_fragment_is_refused(registry):
    assert registry.add_profile(label="X", base_url="https://host?a=1")["ok"] is False
    assert registry.add_profile(label="X", base_url="https://host#f")["ok"] is False


def test_a_non_http_scheme_is_refused(registry):
    out = registry.add_profile(label="X", base_url="ftp://host")
    assert out["ok"] is False
    assert "use http or https" in out["error"]


def test_the_id_is_slugged_from_the_label(registry):
    out = registry.add_profile(label="Prod EU (staging)", base_url="https://eu.example.com")
    assert out["value"]["id"] == "prod-eu-staging"


def test_a_colliding_id_names_where_the_existing_one_came_from(registry):
    out = registry.add_profile(label="Prod US", base_url="https://other.example.com")
    assert out["ok"] is False
    assert ".env.local" in out["error"]


# ── keys ───────────────────────────────────────────────────────────────────


def test_a_wrong_prefix_warns_rather_than_refusing(registry):
    """A wrong `kind` is a likely mistake, and saying so beats refusing a key
    that may be perfectly valid."""
    out = registry.add_key(alias="ODD", secret="sk-not-a-cloudgov-key")
    assert out["ok"] is True
    assert 'does not start with "cg-ak-"' in out["warning"]


def test_a_short_secret_is_refused_as_a_paste_error(registry):
    assert "too short to be a gateway key" in registry.add_key(alias="X", secret="abc")["error"]


def test_an_alias_must_start_with_a_letter_or_number(registry):
    assert registry.add_key(alias="-nope", secret=FAKE)["ok"] is False
    assert registry.add_key(alias="ok_1-2", secret=FAKE)["ok"] is True


def test_session_entries_are_reported_with_their_source(registry):
    registry.add_key(alias="SESSION", secret=FAKE)
    registry.add_profile(label="Staging", base_url="https://staging.example.com")
    sources = {k["alias"]: k["source"] for k in registry.key_refs()}
    assert sources == {"FILE_KEY": "file", "SESSION": "session"}
    assert registry.session_counts == {"profiles": 1, "keys": 1}


def test_no_session_secret_appears_in_the_public_view(registry):
    import json
    registry.add_key(alias="SESSION", secret=FAKE)
    blob = json.dumps(registry.key_refs(), ensure_ascii=False)
    assert FAKE not in blob
    assert FAKE[10:-4] not in blob


# ── minting ────────────────────────────────────────────────────────────────


def test_read_created_key_needs_an_api_key_to_call_it_a_success():
    """Returns None rather than a half-built record, which is how the caller
    tells a refusal from a success without trusting the status alone."""
    assert read_created_key({"id": "k1"}) is None
    assert read_created_key({"api_key": ""}) is None
    assert read_created_key("nope") is None
    assert read_created_key({"api_key": FAKE, "id": "k1"})["api_key"] == FAKE


def test_the_minted_key_is_scrubbed_from_both_text_and_parsed_body():
    """The structured copy must not disagree with the raw one - a mismatch would
    leave the key visible in the inspector while the text looked clean."""
    ex = {
        "id": "e1",
        "response": {"status": 201, "headers": {},
                     "bodyText": '{"api_key":"%s","id":"k1"}' % FAKE,
                     "body": {"api_key": FAKE, "id": "k1"}},
    }
    safe = redact_minted_key(ex, FAKE)
    assert FAKE not in safe["response"]["bodyText"]
    assert FAKE not in str(safe["response"]["body"])
    assert safe["response"]["body"]["id"] == "k1"
    # The original is untouched.
    assert ex["response"]["body"]["api_key"] == FAKE


def test_redaction_is_a_no_op_when_the_key_is_not_in_the_body():
    ex = {"id": "e", "response": {"bodyText": "{}", "body": {}}}
    assert redact_minted_key(ex, FAKE) is ex


def test_an_alias_collision_suffixes_rather_than_overwriting():
    assert alias_for("Budget Test", set()) == "BUDGET_TEST"
    assert alias_for("Budget Test", {"BUDGET_TEST"}) == "BUDGET_TEST_2"
    assert alias_for("Budget Test", {"BUDGET_TEST", "BUDGET_TEST_2"}) == "BUDGET_TEST_3"


def test_an_unusable_name_still_yields_an_alias():
    assert alias_for("!!!", set()) == "MINTED"


# ── workload identity ──────────────────────────────────────────────────────

WIF_TOKEN = "ts-aws-v1.dG9rZW5zaGllbGQ6b3JnOnRzX2FiYw.aHR0cHM6Ly9zdHMuYW1hem9uYXdzLmNvbS9XYZ1"


def test_a_pasted_token_is_a_session_wif_key_never_a_secret(registry):
    added = registry.add_key(alias="PASTED", secret=WIF_TOKEN, kind="wif")
    assert added["ok"] and "warning" not in added
    assert added["value"] == {"alias": "PASTED", "kind": "wif", "masked": "ts-aws-v1.…XYZ1",
                              "source": "session",
                              "wif": {"provider": "token", "audience": "tokenshield:org:ts_abc",
                                      "subject": None}}
    # Resolved through wif_for only: it can never be sent as an API key.
    assert registry.secret_for("PASTED") is None
    assert registry.wif_for("PASTED")["token"] == WIF_TOKEN
    assert WIF_TOKEN not in str(registry.key_refs())
    assert registry.session_counts["keys"] == 1


def test_a_wif_alias_is_never_shadowed_either(registry):
    assert not registry.add_key(alias="FILE_KEY", secret=WIF_TOKEN, kind="wif")["ok"]
    registry.add_key(alias="PASTED", secret=WIF_TOKEN, kind="wif")
    assert not registry.add_key(alias="PASTED", secret=FAKE, kind="api")["ok"]


def test_a_gateway_key_pasted_as_a_token_is_added_with_a_warning(registry):
    added = registry.add_key(alias="ODD", secret=FAKE, kind="wif")
    assert added["ok"] and "gateway key" in added["warning"]


def test_a_session_wif_key_can_be_removed(registry):
    registry.add_key(alias="PASTED", secret=WIF_TOKEN, kind="wif")
    assert registry.remove_key("PASTED")["ok"]
    assert registry.wif_for("PASTED") is None


def test_profiles_say_whether_usage_lookup_is_set_up(tmp_path):
    env = tmp_path / ".env.local"
    env.write_text("TSLAB_PROFILE_PROD_US=Prod US|https://gw.example.com\n"
                   "TSLAB_PROFILE_LOCAL=Local|http://localhost:4000\n"
                   "TSLAB_CLICKHOUSE_PROD_US=https://ch.example.com:8443|db|reader|pw\n",
                   encoding="utf-8")
    reg = TargetRegistry(LabConfig(env_file=str(env)))
    assert {p["id"]: p["usageLookup"] for p in reg.profiles()} == {"prod-us": True,
                                                                   "local": False}
