"""Turn the bytes of a security.txt file into fields, reporting format problems.

The parser is deliberately lenient: it keeps going after errors so that one run reports
as many problems as possible. Semantic checks (required fields, dates, URIs) live in
:mod:`security_txt_lint.checks`.
"""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field

from .models import Field, Finding, SecurityTxt
from .rules import finding

#: Fields registered in the IANA "security.txt Fields" registry, in their registered case.
KNOWN_FIELDS: tuple[str, ...] = (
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
)
_KNOWN_LOWER = {name.lower(): name for name in KNOWN_FIELDS}

# RFC 5322 field-name: printable US-ASCII except ":" and space.
_FIELD_RE = re.compile(r"^([\x21-\x39\x3b-\x7e]+):(.*)$")
_LOOSE_FIELD_RE = re.compile(r"^([A-Za-z0-9-]+)\s+:")
_ARMOR_HEADER_RE = re.compile(r"^([A-Za-z][A-Za-z0-9-]*): ?(.*)$")

BEGIN_SIGNED = "-----BEGIN PGP SIGNED MESSAGE-----"
BEGIN_SIGNATURE = "-----BEGIN PGP SIGNATURE-----"
END_SIGNATURE = "-----END PGP SIGNATURE-----"

Line = tuple[int, str]


@dataclass
class ParseResult:
    document: SecurityTxt
    findings: list[Finding] = field(default_factory=list)


def decode(data: bytes, findings: list[Finding]) -> str:
    """Decode UTF-8, reporting a BOM or invalid bytes."""
    if data.startswith(b"\xef\xbb\xbf"):
        findings.append(finding("utf8-bom", "file starts with a UTF-8 byte order mark", 1))
        data = data[3:]
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        line = data[: exc.start].count(b"\n") + 1
        findings.append(finding("invalid-utf8", f"invalid UTF-8 byte at offset {exc.start}", line))
        return data.decode("utf-8", errors="replace")


def split_lines(text: str, findings: list[Finding]) -> list[Line]:
    """Split into numbered lines and check line endings (CRLF or LF only)."""
    if text == "":
        return []
    pieces = text.split("\n")
    has_final_newline = pieces[-1] == ""
    if has_final_newline:
        pieces.pop()
    crlf = lf = 0
    lines: list[Line] = []
    for number, piece in enumerate(pieces, start=1):
        is_last_unterminated = number == len(pieces) and not has_final_newline
        if piece.endswith("\r") and not is_last_unterminated:
            piece = piece[:-1]
            crlf += 1
        elif not is_last_unterminated:
            lf += 1
        if "\r" in piece:
            findings.append(
                finding("invalid-line-ending", "bare carriage return (CR) inside line", number)
            )
            piece = piece.replace("\r", "")
        lines.append((number, piece))
    if not has_final_newline:
        findings.append(
            finding(
                "missing-final-newline",
                "every line must end with CRLF or LF, including the last one",
                len(pieces),
            )
        )
    if crlf and lf:
        findings.append(
            finding("mixed-line-endings", f"{crlf} lines end with CRLF and {lf} with LF")
        )
    return lines


def _is_blank(text: str) -> bool:
    return text.strip(" \t") == ""


def unwrap_signature(
    lines: list[Line], findings: list[Finding]
) -> tuple[list[Line], bool, list[str]]:
    """Strip an OpenPGP cleartext signature (RFC 4880 section 7) if present.

    Returns the signed body lines (dash-unescaped), whether the file is signed and the
    hash algorithms named in ``Hash:`` armor headers. The signature itself is not
    verified.
    """
    start = next((i for i, (_, t) in enumerate(lines) if not _is_blank(t)), None)
    if start is None or lines[start][1].rstrip(" \t") != BEGIN_SIGNED:
        for number, text in lines:
            stripped = text.rstrip(" \t")
            if stripped in (BEGIN_SIGNED, BEGIN_SIGNATURE, END_SIGNATURE):
                findings.append(
                    finding(
                        "malformed-signature",
                        f"unexpected '{stripped}' (a signed file must start with '{BEGIN_SIGNED}')",
                        number,
                    )
                )
                break
        return lines, False, []

    i = start + 1
    hashes: list[str] = []
    # Armor headers up to the first blank line.
    while i < len(lines) and not _is_blank(lines[i][1]):
        number, text = lines[i]
        match = _ARMOR_HEADER_RE.match(text.rstrip(" \t"))
        if not match:
            findings.append(
                finding(
                    "malformed-signature",
                    "expected 'Hash: <algorithm>' header or a blank line after "
                    "the BEGIN PGP SIGNED MESSAGE line",
                    number,
                )
            )
            break
        if match.group(1) == "Hash":
            hashes.extend(h.strip() for h in match.group(2).split(",") if h.strip())
        i += 1
    if not hashes:
        findings.append(
            finding("malformed-signature", "signed message has no 'Hash:' header", lines[start][0])
        )
    if i < len(lines) and _is_blank(lines[i][1]):
        i += 1

    body: list[Line] = []
    while i < len(lines) and lines[i][1].rstrip(" \t") != BEGIN_SIGNATURE:
        number, text = lines[i]
        if text.startswith("- "):
            text = text[2:]
        elif text.startswith("-"):
            findings.append(
                finding(
                    "invalid-dash-escape",
                    "line in signed text starts with '-' but is not dash-escaped ('- ')",
                    number,
                )
            )
        body.append((number, text))
        i += 1

    if i >= len(lines):
        findings.append(
            finding("malformed-signature", f"missing '{BEGIN_SIGNATURE}' block", lines[start][0])
        )
        return body, True, hashes

    begin_number = lines[i][0]
    i += 1
    while i < len(lines) and lines[i][1].rstrip(" \t") != END_SIGNATURE:
        i += 1
    if i >= len(lines):
        findings.append(finding("malformed-signature", f"missing '{END_SIGNATURE}'", begin_number))
        return body, True, hashes
    i += 1

    for number, text in lines[i:]:
        if not _is_blank(text):
            findings.append(
                finding("content-outside-signature", "text after the signature block", number)
            )
            break
    return body, True, hashes


def parse_fields(lines: list[Line], findings: list[Finding]) -> tuple[list[Field], list[str]]:
    """Parse ``Name: value`` lines, comments and blank lines."""
    fields: list[Field] = []
    comments: list[str] = []
    for number, raw in lines:
        text = raw.rstrip(" \t")
        if text == "":
            continue
        if text.startswith("#"):
            comments.append(text[1:].strip())
            continue
        match = _FIELD_RE.match(text)
        if not match:
            if _LOOSE_FIELD_RE.match(text):
                hint = "remove the whitespace before the colon"
            elif ":" not in text:
                hint = "expected 'Field-Name: value' or a '#' comment"
            else:
                hint = "field names may not contain spaces"
            findings.append(finding("invalid-line", f"cannot parse line: {hint}", number))
            continue
        raw_name, rest = match.group(1), match.group(2)
        value = rest.strip(" \t")
        if value == "":
            findings.append(finding("empty-value", f"{raw_name} has no value", number))
            continue
        if not rest.startswith((" ", "\t")):
            findings.append(
                finding("missing-space-after-colon", f"add a space after '{raw_name}:'", number)
            )
        canonical = _KNOWN_LOWER.get(raw_name.lower())
        if canonical is None:
            suggestion = difflib.get_close_matches(raw_name, KNOWN_FIELDS, n=1, cutoff=0.8)
            hint = f" (did you mean {suggestion[0]}?)" if suggestion else ""
            findings.append(
                finding("unknown-field", f"unknown field '{raw_name}' is ignored{hint}", number)
            )
            name = raw_name
        else:
            name = canonical
            if raw_name != canonical:
                findings.append(
                    finding(
                        "field-name-case",
                        f"'{raw_name}' works (names are case-insensitive) but the registered "
                        f"spelling is '{canonical}'",
                        number,
                    )
                )
        fields.append(Field(name=name, value=value, line=number, raw_name=raw_name))
    return fields, comments


def parse(data: bytes | str) -> ParseResult:
    """Parse a security.txt file. ``str`` input is encoded as UTF-8 first."""
    findings: list[Finding] = []
    raw = data.encode("utf-8") if isinstance(data, str) else data
    text = decode(raw, findings)
    lines = split_lines(text, findings)
    body, signed, hashes = unwrap_signature(lines, findings)
    fields, comments = parse_fields(body, findings)
    doc = SecurityTxt(fields=fields, signed=signed, hash_algorithms=hashes, comments=comments)
    return ParseResult(document=doc, findings=findings)
