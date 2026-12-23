"""Masking parity with the TypeScript implementation.

These cases are ported one for one from `packages/client/test/redact.test.mjs`
in the client-sdk repo. Both implementations must agree, because `/api/config`
returns masked values and the migration gate compares that payload - and more
importantly because masking is the last thing between a credential and a log.

The fixture is an obviously-fake key of the right shape. A real key must never
be a committed test fixture; this repo had 23 of them until 2026-09-07.
"""
from engine.mask import mask_secret

KEY = "cg-ak-FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEABCD"


def test_recognisable_but_unusable():
    assert mask_secret(KEY) == "cg-ak-FAKE…ABCD"


def test_a_short_value_collapses_entirely():
    assert mask_secret("abc") == "***"


def test_a_12_char_value_still_collapses_no_usable_fragment():
    # The boundary. At 13 characters the prefix+suffix form begins, and a
    # 14-character password once came back as `hunter2hun...ter2` in the
    # TypeScript original - a disclosure, not a mask.
    assert mask_secret("123456789012") == "*" * 12


def test_13_chars_is_the_first_partial_mask():
    got = mask_secret("1234567890123")
    assert got == "1234567890…" + "0123"[-4:] or got == "1234567890…0123"


def test_none_is_empty_not_the_word_none():
    assert mask_secret(None) == ""


def test_empty_is_empty():
    assert mask_secret("") == ""


def test_whitespace_is_trimmed_before_masking():
    assert mask_secret("  " + KEY + "  ") == "cg-ak-FAKE…ABCD"


def test_the_separator_is_u2026_not_three_dots():
    # A different separator produces a different string and fails the parity
    # gate for a reason nobody would look for.
    assert "…" in mask_secret(KEY)
    assert "..." not in mask_secret(KEY)


def test_no_masked_value_contains_the_middle_of_the_secret():
    middle = KEY[10:-4]
    assert middle not in mask_secret(KEY)


# ── workload identity tokens and JWTs ──────────────────────────────────────
#
# Same cases as redact.test.mjs, so the two maskers stay byte-identical.

AWS_TOKEN = "ts-aws-v1.dG9rZW5zaGllbGQ6b3JnOnRzX2FiYw.aHR0cHM6Ly9zdHMuYW1hem9uYXdzLmNvbS9XYZ1"
AZURE_TOKEN = "ts-azure-v1.dG9rZW5zaGllbGQ6b3Jn.eyJhbGciOiJSUzI1NiJ9.eyJvaWQiOiJvIn0.c2lnQ9z"
JWT = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJodHRwczovL2FjY291bnRzLmdvb2dsZS5jb20ifQ.c2lnWXYZ"


def test_a_workload_token_keeps_its_kind_and_nothing_else():
    assert mask_secret(AWS_TOKEN) == "ts-aws-v1.…XYZ1"
    # The first-ten rule would have cut this mid-word: `ts-azure-v`.
    assert mask_secret(AZURE_TOKEN) == "ts-azure-v1.…nQ9z"


def test_a_jwt_keeps_only_its_shape():
    assert mask_secret(JWT) == "eyJ…" + JWT[-4:]


def test_a_gateway_key_is_masked_exactly_as_before():
    """The API-key path must not change by one byte."""
    assert mask_secret(KEY) == "cg-ak-FAKE…ABCD"
    assert mask_secret("Bearer-ish.not.a.jwt.value") == "Bearer-ish…alue"
