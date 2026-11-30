from __future__ import annotations

from security_txt_lint import KNOWN_FIELDS, parse

from .conftest import VALID, lint, rules_of


def test_valid_file_has_no_errors_or_warnings() -> None:
    result = lint(VALID)
    assert result.errors == 0
    assert result.warnings == 0
    assert result.passed(strict=True)


def test_fields_are_parsed_in_order_with_line_numbers() -> None:
    doc = parse(VALID).document
    assert [f.name for f in doc.fields][:3] == ["Contact", "Contact", "Expires"]
    assert doc.fields[0].line == 2
    assert doc.values("Contact") == ["mailto:security@example.com", "https://example.com/report"]


def test_comments_are_collected() -> None:
    doc = parse(VALID).document
    assert doc.comments == ["Example security.txt"]


def test_blank_lines_are_allowed() -> None:
    assert lint(VALID.replace("\nExpires", "\n\n\nExpires")).errors == 0


def test_crlf_line_endings_are_valid() -> None:
    result = lint(VALID.replace("\n", "\r\n"))
    assert result.errors == 0 and result.warnings == 0


def test_mixed_line_endings_warn() -> None:
    text = VALID.replace("\n", "\r\n", 2)
    assert "mixed-line-endings" in rules_of(lint(text))


def test_bare_cr_is_an_error() -> None:
    text = VALID.replace("\n", "\r", 1)
    assert "invalid-line-ending" in rules_of(lint(text))


def test_missing_final_newline_is_an_error() -> None:
    result = lint(VALID.rstrip("\n"))
    assert "missing-final-newline" in rules_of(result)
    assert result.document is not None
    assert result.document.first("Preferred-Languages") == "en, bn"


def test_utf8_bom_warns_but_parses() -> None:
    result = lint(b"\xef\xbb\xbf" + VALID.encode())
    assert "utf8-bom" in rules_of(result)
    assert result.errors == 0


def test_invalid_utf8_is_an_error() -> None:
    result = lint(VALID.encode() + b"# caf\xe9\n")
    found = [f for f in result.findings if f.rule == "invalid-utf8"]
    assert found and found[0].line == 9


def test_trailing_whitespace_is_ignored() -> None:
    result = lint(
        VALID.replace(
            "Policy: https://example.com/disclosure", "Policy: https://example.com/disclosure  \t"
        )
    )
    assert result.errors == 0
    assert result.document is not None
    assert result.document.first("Policy") == "https://example.com/disclosure"


def test_field_names_are_case_insensitive_with_info() -> None:
    result = lint(VALID.replace("Expires:", "EXPIRES:"))
    assert result.errors == 0
    assert "field-name-case" in rules_of(result)
    assert result.document is not None and result.document.first("Expires")


def test_unknown_field_warns_with_suggestion() -> None:
    result = lint(VALID + "Acknowledgements: https://example.com/thanks\n")
    msg = next(f.message for f in result.findings if f.rule == "unknown-field")
    assert "did you mean Acknowledgments" in msg


def test_unknown_extension_field_is_only_a_warning() -> None:
    result = lint(VALID + "X-Team: red\n")
    assert result.errors == 0
    assert "unknown-field" in rules_of(result)


def test_line_without_colon_is_invalid() -> None:
    result = lint(VALID + "just some text\n")
    finding = next(f for f in result.findings if f.rule == "invalid-line")
    assert finding.line == 9
    assert "comment" in finding.message


def test_space_before_colon_is_invalid() -> None:
    result = lint(VALID + "Hiring : https://example.com/jobs\n")
    finding = next(f for f in result.findings if f.rule == "invalid-line")
    assert "whitespace before the colon" in finding.message


def test_missing_space_after_colon_warns() -> None:
    result = lint(VALID.replace("Policy: ", "Policy:"))
    assert "missing-space-after-colon" in rules_of(result)
    assert result.errors == 0


def test_empty_value_is_an_error() -> None:
    assert "empty-value" in rules_of(lint(VALID + "Hiring:\n"))


def test_known_fields_match_iana_registry() -> None:
    assert set(KNOWN_FIELDS) == {
        "Acknowledgments",
        "Bug-Bounty",
        "Canonical",
        "Contact",
        "CSAF",
        "Encryption",
        "Expires",
        "Hiring",
        "Policy",
        "Preferred-Languages",
    }


def test_empty_file_reports_required_fields() -> None:
    rules = rules_of(lint(""))
    assert "missing-contact" in rules and "missing-expires" in rules


def test_str_and_bytes_input_are_equivalent() -> None:
    assert rules_of(lint(VALID)) == rules_of(lint(VALID.encode()))
