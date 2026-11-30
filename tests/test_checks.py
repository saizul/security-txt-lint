from __future__ import annotations

from datetime import UTC, datetime

import pytest

from security_txt_lint import parse_rfc3339
from security_txt_lint.checks import normalise_url

from .conftest import NOW, VALID, lint, rules_of


def replace_expires(value: str) -> str:
    return VALID.replace("2027-03-01T00:00:00Z", value)


def test_missing_contact() -> None:
    text = "\n".join(line for line in VALID.splitlines() if not line.startswith("Contact")) + "\n"
    assert "missing-contact" in rules_of(lint(text))


def test_missing_expires() -> None:
    text = "\n".join(line for line in VALID.splitlines() if not line.startswith("Expires")) + "\n"
    result = lint(text)
    assert "missing-expires" in rules_of(result)
    assert result.expires is None


def test_duplicate_expires_is_an_error() -> None:
    result = lint(VALID + "Expires: 2027-02-01T00:00:00Z\n")
    finding = next(f for f in result.findings if f.rule == "duplicate-field")
    assert finding.line == 9
    assert "first on line 4" in finding.message


def test_duplicate_preferred_languages_is_an_error() -> None:
    assert "duplicate-field" in rules_of(lint(VALID + "Preferred-Languages: fr\n"))


def test_repeatable_fields_may_repeat() -> None:
    text = (
        VALID
        + "Policy: https://example.com/p2\nHiring: https://a.example/j\nHiring: https://b.example/j\n"
    )
    assert lint(text).errors == 0


def test_repeated_bug_bounty_warns() -> None:
    result = lint(VALID + "Bug-Bounty: True\nBug-Bounty: False\n")
    assert "repeated-single-field" in rules_of(result)


@pytest.mark.parametrize(
    "value",
    [
        "2027-03-01T00:00:00Z",
        "2027-03-01T00:00:00.000Z",
        "2027-03-01t00:00:00z",
        "2027-03-01T06:00:00+06:00",
        "2027-02-28T23:59:60Z",
    ],
)
def test_valid_expires_formats(value: str) -> None:
    result = lint(replace_expires(value))
    assert "invalid-expires" not in rules_of(result)
    assert result.expires is not None


@pytest.mark.parametrize(
    ("value", "hint"),
    [
        ("2027-03-01", "date alone"),
        ("2027-03-01 00:00:00Z", "'T'"),
        ("2027-03-01T00:00:00", "time zone"),
        ("Mon, 01 Mar 2027 00:00:00 GMT", "RFC 3339"),
        ("2027-02-30T00:00:00Z", "not a real date"),
    ],
)
def test_invalid_expires_formats(value: str, hint: str) -> None:
    finding = next(f for f in lint(replace_expires(value)).findings if f.rule == "invalid-expires")
    assert hint in finding.message


def test_expired_file() -> None:
    assert "expired" in rules_of(lint(replace_expires("2026-01-01T00:00:00Z")))


def test_expires_soon_uses_window() -> None:
    text = replace_expires("2026-12-10T00:00:00Z")
    assert "expires-soon" in rules_of(lint(text))
    assert "expires-soon" not in rules_of(lint(text, warn_expiry_days=5))
    assert "expires-soon" not in rules_of(lint(text, warn_expiry_days=0))


def test_expires_more_than_a_year_ahead_warns() -> None:
    assert "expires-too-far" in rules_of(lint(replace_expires("2028-01-01T00:00:00Z")))
    assert "expires-too-far" not in rules_of(lint(replace_expires("2027-11-29T00:00:00Z")))


def test_naive_now_is_treated_as_utc() -> None:
    result = lint(VALID, now=datetime(2026, 11, 30))
    assert result.errors == 0


def test_parse_rfc3339_returns_aware_datetime() -> None:
    parsed = parse_rfc3339("2027-03-01T06:00:00+06:00")
    assert parsed == datetime(2027, 3, 1, 0, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("security@example.com", "mailto:security@example.com"),
        ("+880 1700-000000", "tel:+8801700000000"),
    ],
)
def test_bare_contact_suggests_uri(value: str, expected: str) -> None:
    result = lint(VALID.replace("mailto:security@example.com", value))
    finding = next(f for f in result.findings if f.rule == "contact-not-uri")
    assert expected in finding.message


@pytest.mark.parametrize(
    "contact", ["tel:+1-201-555-0123", "https://hackerone.com/example", "mailto:a@b.example"]
)
def test_valid_contact_schemes(contact: str) -> None:
    result = lint(VALID.replace("https://example.com/report", contact))
    assert result.errors == 0 and result.warnings == 0


def test_unusual_contact_scheme_warns() -> None:
    result = lint(VALID.replace("https://example.com/report", "xmpp:security@example.com"))
    assert "unusual-contact-scheme" in rules_of(result)


def test_mailto_without_address() -> None:
    result = lint(VALID.replace("https://example.com/report", "mailto:"))
    assert "invalid-uri" in rules_of(result)


@pytest.mark.parametrize(
    "name", ["Contact", "Policy", "Acknowledgments", "Hiring", "Encryption", "Canonical", "CSAF"]
)
def test_http_web_uris_are_insecure(name: str) -> None:
    result = lint(VALID + f"{name}: http://example.com/x\n")
    assert "insecure-uri" in rules_of(result)


def test_value_with_spaces_is_not_a_uri() -> None:
    assert "invalid-uri" in rules_of(lint(VALID + "Policy: see our website\n"))


def test_https_uri_without_host() -> None:
    assert "invalid-uri" in rules_of(lint(VALID + "Hiring: https:///jobs\n"))


def test_encryption_may_use_other_schemes() -> None:
    text = VALID.replace(
        "https://example.com/pgp-key.txt", "openpgp4fpr:5f2de5521c63a801ab59ccb603d49de44b29100f"
    )
    assert lint(text).errors == 0


def test_key_pasted_into_encryption() -> None:
    result = lint(VALID + "Encryption: -----BEGIN PGP PUBLIC KEY BLOCK-----\n")
    assert "key-in-encryption" in rules_of(result)
    assert "invalid-uri" not in rules_of(result)


def test_canonical_must_be_https() -> None:
    assert "invalid-uri" in rules_of(lint(VALID + "Canonical: ftp://example.com/security.txt\n"))


def test_csaf_must_point_to_provider_metadata() -> None:
    good = VALID + "CSAF: https://example.com/.well-known/csaf/provider-metadata.json\n"
    bad = VALID + "CSAF: https://example.com/csaf/\n"
    assert "csaf-not-provider-metadata" not in rules_of(lint(good))
    assert "csaf-not-provider-metadata" in rules_of(lint(bad))


@pytest.mark.parametrize("value", ["en", "en, bn", "en,bn-BD", "zh-Hant-TW", "x-klingon"])
def test_valid_language_tags(value: str) -> None:
    assert "invalid-language-tag" not in rules_of(lint(VALID.replace("en, bn", value)))


@pytest.mark.parametrize("value", ["English", "en bn", "en,,bn", "e1"])
def test_invalid_language_tags(value: str) -> None:
    assert "invalid-language-tag" in rules_of(lint(VALID.replace("en, bn", value)))


def test_recommendation_notes() -> None:
    text = "Contact: mailto:security@example.com\nExpires: 2027-03-01T00:00:00Z\n"
    rules = rules_of(lint(text))
    assert {"missing-canonical", "missing-policy", "email-without-encryption", "not-signed"} <= set(
        rules
    )
    assert lint(text).passed(strict=True)


def test_canonical_match_and_mismatch() -> None:
    ok = lint(VALID, retrieved_from=["https://EXAMPLE.com:443/.well-known/security.txt"])
    assert "canonical-mismatch" not in rules_of(ok)
    bad = lint(VALID, retrieved_from=["https://cdn.example.net/.well-known/security.txt"])
    assert "canonical-mismatch" in rules_of(bad)


def test_canonical_not_checked_without_source() -> None:
    assert "canonical-mismatch" not in rules_of(lint(VALID))


def test_normalise_url() -> None:
    assert normalise_url("HTTPS://Example.COM.:443/a") == "https://example.com/a"
    assert normalise_url("https://example.com:8443") == "https://example.com:8443/"


def test_findings_are_sorted_by_line() -> None:
    result = lint(VALID + "Bad line\nExpires: 2027-01-01T00:00:00Z\n")
    lines = [f.line for f in result.findings if f.line is not None]
    assert lines == sorted(lines)
    assert NOW.year == 2026
