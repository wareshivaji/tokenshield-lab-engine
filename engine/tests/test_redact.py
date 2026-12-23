"""Redaction, including the case that was a real leak in the original.

The fixture is an obviously-fake key. A real key must never be a committed test
fixture; this repo had 23 of them until 2026-09-07.
"""
from engine.redact import (
    is_secret_body_key,
    is_secret_header,
    mask_body_secret,
    redact_body,
    redact_headers,
    scrub_text,
    summarise_credential_exposure,
)

KEY = "cg-ak-FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEABCD"


# ── which names carry a credential ────────────────────────────────────────


def test_the_obvious_headers_case_insensitively():
    assert is_secret_header("Authorization")
    assert is_secret_header("X-API-Key")
    assert is_secret_header("x-management-key")
    assert is_secret_header("cookie")
    assert not is_secret_header("content-type")


def test_every_x_mcp_header_carries_a_per_server_credential():
    """Matched by prefix rather than by name: the header carries the SERVER's
    name, so the full set is not knowable in advance."""
    assert is_secret_header("x-mcp-github-authorization")
    assert is_secret_header("x-mcp-anything-at-all")


def test_body_keys_include_the_header_names_too():
    assert is_secret_body_key("password")
    assert is_secret_body_key("api_key")
    assert is_secret_body_key("Authorization")
    assert not is_secret_body_key("model")


# ── headers ────────────────────────────────────────────────────────────────


def test_the_scheme_word_survives_but_the_credential_does_not():
    """Bearer vs Basic is a real debugging signal and is not itself secret."""
    out = redact_headers({"Authorization": "Bearer " + KEY})
    assert out["Authorization"] == "Bearer cg-ak-FAKE…ABCD"


def test_a_bare_credential_header_is_masked():
    assert redact_headers({"x-api-key": KEY})["x-api-key"] == "cg-ak-FAKE…ABCD"


def test_non_secret_headers_pass_through_untouched():
    assert redact_headers({"content-type": "application/json"})["content-type"] == "application/json"


def test_redaction_never_mutates_its_input():
    original = {"Authorization": "Bearer " + KEY}
    redact_headers(original)
    assert original["Authorization"] == "Bearer " + KEY


# ── bodies: harsher, and here is why ───────────────────────────────────────


def test_a_body_credential_reveals_nothing_of_itself():
    """The leak that was real. `mask_secret` keeps ten characters, which is safe
    for cg-ak-* where the prefix is public and a disclosure for anything else: a
    14-character password came back as `hunter2hun…ter2`, which is the whole
    password. Found by a test in the original, not by review."""
    assert mask_body_secret("hunter2hunter2") == "*" * 12
    assert "hunter" not in mask_body_secret("hunter2hunter2")


def test_the_asterisk_run_is_a_fixed_width():
    """Not the value's length, so a short credential does not disclose how
    short it is."""
    assert mask_body_secret("a") == "*" * 12
    assert mask_body_secret("a" * 200) == "*" * 12


def test_a_scheme_prefix_is_kept_in_bodies_too():
    assert mask_body_secret("Bearer " + KEY) == "Bearer " + "*" * 12


def test_nested_body_credentials_are_found():
    """The gap that shipped once: MCP headers nested inside the request body
    were recorded verbatim because only top-level keys were checked."""
    body = {
        "model": "m",
        "tools": [
            {"type": "mcp", "server_url": "https://x", "headers": {"Authorization": "Bearer " + KEY}}
        ],
    }
    out = redact_body(body)
    assert KEY not in repr(out)
    assert out["tools"][0]["headers"]["Authorization"] == "Bearer " + "*" * 12
    # And the non-secret parts survive, or the record stops being evidence.
    assert out["model"] == "m"
    assert out["tools"][0]["server_url"] == "https://x"


def test_only_string_values_are_masked_so_schemas_survive():
    """A JSON Schema can legitimately have a property called `token` whose value
    is an object describing a token. Masking that would corrupt the schema
    rather than protect anything."""
    body = {"parameters": {"properties": {"token": {"type": "string", "description": "a token"}}}}
    out = redact_body(body)
    assert out["parameters"]["properties"]["token"]["type"] == "string"


def test_body_redaction_never_mutates_its_input():
    body = {"password": "hunter2hunter2"}
    redact_body(body)
    assert body["password"] == "hunter2hunter2"


# ── the backstop ───────────────────────────────────────────────────────────


def test_scrub_text_catches_a_secret_echoed_in_free_text():
    """For everything the structured maskers cannot see: an error message
    quoting the request, a provider reply, a curl line."""
    text = "the gateway rejected key %s at 12:00" % KEY
    assert KEY not in scrub_text(text, [KEY])
    assert "cg-ak-FAKE…ABCD" in scrub_text(text, [KEY])


def test_scrub_text_handles_empty_and_missing_secrets():
    assert scrub_text("", [KEY]) == ""
    assert scrub_text("nothing here", [None, ""]) == "nothing here"


# ── exposure summary: names and a verdict, never values ────────────────────


def test_the_exposure_summary_reports_names_not_values():
    out = summarise_credential_exposure({"Authorization": "Bearer " + KEY, "content-type": "x"})
    assert out["credentialHeaders"] == ["authorization"]
    assert out["gatewayKeyLeaked"] is True
    assert out["leakedVia"] == ["authorization"]
    assert KEY not in repr(out)


def test_a_gateway_key_in_a_non_credential_header_is_still_a_leak():
    """The case the earlier Python shape could not see.

    `x-forwarded-for` is not a credential header, so a summary that only
    classifies values inside KNOWN credential headers reports nothing here -
    which is the exact scenario the mock MCP server exists to detect.
    """
    out = summarise_credential_exposure({"x-forwarded-for": KEY, "content-type": "x"})
    assert out["credentialHeaders"] == []
    assert out["gatewayKeyLeaked"] is True
    assert out["leakedVia"] == ["x-forwarded-for"]


def test_a_credential_header_with_no_gateway_key_is_not_a_leak():
    """A third-party token in `authorization` is the CORRECT thing to send an
    MCP server. Flagging it would make the leak signal useless."""
    out = summarise_credential_exposure({"authorization": "Bearer ghp_sometoken"})
    assert out["credentialHeaders"] == ["authorization"]
    assert out["gatewayKeyLeaked"] is False
    assert out["leakedVia"] == []


# ── workload identity tokens, by shape ─────────────────────────────────────

from engine.redact import mask_token_shapes  # noqa: E402

WIF_TOKEN = "ts-aws-v1.dG9rZW5zaGllbGQ6b3JnOnRzX2FiYw.aHR0cHM6Ly9zdHMuYW1hem9uYXdzLmNvbS9XYZ1"
JWT = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJodHRwczovL2FjY291bnRzLmdvb2dsZS5jb20ifQ.c2lnWXYZ"


def test_a_token_in_a_header_keeps_its_kind_and_scheme():
    out = redact_headers({"Authorization": "Bearer " + WIF_TOKEN, "x-api-key": JWT})
    assert out == {"Authorization": "Bearer ts-aws-v1.…XYZ1", "x-api-key": "eyJ…" + JWT[-4:]}


def test_scrub_text_masks_tokens_it_was_never_told_about():
    """A signed AWS proof is a live credential for fifteen minutes, whoever's."""
    text = 'error: token %s rejected; id token %s' % (WIF_TOKEN, JWT)
    out = scrub_text(text, [KEY])
    assert WIF_TOKEN not in out and JWT not in out
    assert "ts-aws-v1.…XYZ1" in out and "eyJ…" + JWT[-4:] in out


def test_ordinary_base64_starting_eyJ_is_left_alone():
    assert mask_token_shapes("eyJhIjoxfQ== is just JSON") == "eyJhIjoxfQ== is just JSON"


def test_scrub_text_on_the_api_key_path_is_unchanged():
    assert scrub_text("echo " + KEY, [KEY]) == "echo cg-ak-FAKE…ABCD"


def test_a_workload_token_reaching_a_third_party_is_a_leak():
    """The gateway says a token is never forwarded upstream; this checks it."""
    summary = summarise_credential_exposure({"x-forwarded-auth": "Bearer " + WIF_TOKEN})
    assert summary["gatewayKeyLeaked"] is True
    assert summary["leakedVia"] == ["x-forwarded-auth"]
