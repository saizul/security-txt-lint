from __future__ import annotations

from security_txt_lint import parse

from .conftest import VALID, lint, rules_of

SIG = (
    "-----BEGIN PGP SIGNATURE-----\n"
    "\n"
    "iQIzBAEBCgAdFiEEexampleexampleexampleexampleAAAA=\n"
    "=abcd\n"
    "-----END PGP SIGNATURE-----\n"
)


def signed(body: str = VALID, header: str = "Hash: SHA512\n") -> str:
    return "-----BEGIN PGP SIGNED MESSAGE-----\n" + header + "\n" + body + SIG


def test_signed_file_is_unwrapped() -> None:
    result = lint(signed())
    assert result.errors == 0
    assert result.document is not None and result.document.signed
    assert result.document.hash_algorithms == ["SHA512"]
    assert "signature-not-verified" in rules_of(result)
    assert "not-signed" not in rules_of(result)


def test_signed_fields_keep_original_line_numbers() -> None:
    doc = parse(signed()).document
    assert doc.get_all("Contact")[0].line == 5


def test_dash_escaped_lines_are_unescaped() -> None:
    body = VALID + "- # a comment that was dash-escaped\n"
    result = lint(signed(body))
    assert result.errors == 0
    assert result.document is not None
    assert "a comment that was dash-escaped" in result.document.comments


def test_unescaped_dash_line_is_an_error() -> None:
    result = lint(signed(VALID + "-not escaped\n"))
    assert "invalid-dash-escape" in rules_of(result)


def test_missing_hash_header_is_malformed() -> None:
    assert "malformed-signature" in rules_of(lint(signed(header="")))


def test_garbage_header_is_malformed() -> None:
    result = lint(signed(header="this is not a header\n"))
    assert "malformed-signature" in rules_of(result)


def test_missing_signature_block_is_malformed() -> None:
    text = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n" + VALID
    result = lint(text)
    assert "malformed-signature" in rules_of(result)
    assert result.document is not None and result.document.first("Expires")


def test_missing_end_line_is_malformed() -> None:
    text = signed().replace("-----END PGP SIGNATURE-----\n", "")
    assert "malformed-signature" in rules_of(lint(text))


def test_text_after_signature_is_an_error() -> None:
    result = lint(signed() + "Contact: mailto:evil@example.net\n")
    assert "content-outside-signature" in rules_of(result)
    assert result.document is not None
    assert "mailto:evil@example.net" not in result.document.values("Contact")


def test_signature_block_without_signed_header_is_malformed() -> None:
    assert "malformed-signature" in rules_of(lint(VALID + SIG))


def test_unsigned_file_gets_not_signed_note() -> None:
    assert "not-signed" in rules_of(lint(VALID))


def test_signed_crlf_file() -> None:
    result = lint(signed().replace("\n", "\r\n"))
    assert result.errors == 0
