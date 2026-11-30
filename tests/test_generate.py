from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest

from security_txt_lint import GenerateError, SecurityTxtSpec, generate, render
from security_txt_lint.generate import default_expires, format_expires, normalise_contact

from .conftest import NOW, lint


def spec(**kwargs: object) -> SecurityTxtSpec:
    base: dict[str, object] = {
        "contact": ["security@example.com"],
        "expires": datetime(2027, 5, 1, tzinfo=UTC),
    }
    base.update(kwargs)
    return SecurityTxtSpec(**base)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("security@example.com", "mailto:security@example.com"),
        ("mailto:security@example.com", "mailto:security@example.com"),
        ("+880 (17) 0000-0000", "tel:+8801700000000"),
        ("https://example.com/report", "https://example.com/report"),
        ("  tel:+15550100  ", "tel:+15550100"),
    ],
)
def test_normalise_contact(value: str, expected: str) -> None:
    assert normalise_contact(value) == expected


def test_format_expires_converts_to_utc() -> None:
    dhaka = timezone(timedelta(hours=6))
    assert (
        format_expires(datetime(2027, 1, 1, 6, 0, 30, 999, tzinfo=dhaka)) == "2027-01-01T00:00:30Z"
    )
    assert format_expires(datetime(2027, 1, 1)) == "2027-01-01T00:00:00Z"


def test_default_expires_is_midnight_n_days_ahead() -> None:
    assert default_expires(NOW, 10) == datetime(2026, 12, 10, tzinfo=UTC)


def test_minimal_generate_is_valid() -> None:
    text = generate(spec(), now=NOW)
    assert text == "Contact: mailto:security@example.com\nExpires: 2027-05-01T00:00:00Z\n"
    assert lint(text).errors == 0


def test_full_generate_round_trips() -> None:
    full = spec(
        contact=["security@example.com", "https://example.com/report"],
        encryption=["https://example.com/pgp.asc"],
        acknowledgments=["https://example.com/thanks"],
        policy=["https://example.com/policy"],
        hiring=["https://example.com/jobs"],
        csaf=["https://example.com/.well-known/csaf/provider-metadata.json"],
        canonical=["https://example.com/.well-known/security.txt"],
        preferred_languages=["en, bn", "fr"],
        comments=["Security contact for example.com", ""],
    )
    text = generate(full, now=NOW)
    result = lint(text, retrieved_from=["https://example.com/.well-known/security.txt"])
    assert result.errors == 0 and result.warnings == 0
    assert "Preferred-Languages: en, bn, fr\n" in text
    assert text.startswith("# Security contact for example.com\n#\n")
    assert result.document is not None
    assert result.document.values("Contact")[0] == "mailto:security@example.com"


def test_crlf_output() -> None:
    text = generate(spec(), line_ending="\r\n", now=NOW)
    assert text.count("\r\n") == 2
    assert lint(text).errors == 0


def test_bad_line_ending_rejected() -> None:
    with pytest.raises(ValueError):
        render(spec(), line_ending="\r")


def test_generate_rejects_past_expiry() -> None:
    with pytest.raises(GenerateError) as info:
        generate(spec(expires=datetime(2020, 1, 1, tzinfo=UTC)), now=NOW)
    assert info.value.findings[0].rule == "expired"


def test_generate_rejects_http_uri() -> None:
    with pytest.raises(GenerateError, match="insecure-uri"):
        generate(spec(policy=["http://example.com/policy"]), now=NOW)
