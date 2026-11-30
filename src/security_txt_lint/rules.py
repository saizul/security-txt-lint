"""Catalogue of every check, with a stable code, a rule name and a default severity."""

from __future__ import annotations

from dataclasses import dataclass

from .models import Finding, Severity

E = Severity.ERROR
W = Severity.WARNING
I = Severity.INFO  # noqa: E741


@dataclass(frozen=True)
class Rule:
    code: str
    name: str
    severity: Severity
    summary: str
    reference: str


_RULES = [
    # File format
    Rule("SEC001", "invalid-utf8", E, "File is not valid UTF-8", "RFC 9116 s4"),
    Rule("SEC002", "utf8-bom", W, "File starts with a UTF-8 byte order mark", "RFC 9116 s4"),
    Rule("SEC003", "invalid-line-ending", E, "Line ends with a bare CR", "RFC 9116 s4"),
    Rule("SEC004", "missing-final-newline", E, "Last line has no line ending", "RFC 9116 s4"),
    Rule("SEC005", "mixed-line-endings", W, "File mixes CRLF and LF", "RFC 9116 s4"),
    Rule("SEC006", "invalid-line", E, "Line is not a field, comment or blank", "RFC 9116 s4"),
    Rule("SEC007", "empty-value", E, "Field has no value", "RFC 9116 s2"),
    Rule("SEC008", "missing-space-after-colon", W, "No space after the colon", "RFC 9116 s4"),
    Rule("SEC009", "unknown-field", W, "Field is not in the IANA registry", "RFC 9116 s2.4"),
    Rule("SEC010", "field-name-case", I, "Field name differs from registered case", "RFC 9116 s2"),
    # Required and single fields
    Rule("SEC011", "missing-contact", E, "No Contact field", "RFC 9116 s2.5.3"),
    Rule("SEC012", "missing-expires", E, "No Expires field", "RFC 9116 s2.5.5"),
    Rule("SEC013", "duplicate-field", E, "Field that MUST appear once is repeated", "RFC 9116"),
    Rule("SEC014", "repeated-single-field", W, "Field registered as single is repeated", "IANA"),
    # Expires
    Rule("SEC015", "invalid-expires", E, "Expires is not an RFC 3339 date-time", "RFC 9116 s2.5.5"),
    Rule("SEC016", "expired", E, "Expires is in the past", "RFC 9116 s2.5.5"),
    Rule("SEC017", "expires-soon", W, "Expires is within the warning window", "RFC 9116 s2.5.5"),
    Rule("SEC018", "expires-too-far", W, "Expires is more than a year ahead", "RFC 9116 s2.5.5"),
    # Values
    Rule("SEC019", "invalid-uri", E, "Value is not a valid URI", "RFC 9116 s2.5"),
    Rule("SEC020", "insecure-uri", E, "Web URI does not use https://", "RFC 9116 s2.5"),
    Rule("SEC021", "contact-not-uri", E, "Contact is a bare email or phone", "RFC 9116 s2.5.3"),
    Rule("SEC022", "unusual-contact-scheme", W, "Contact is not mailto/tel/https", "RFC 9116"),
    Rule("SEC023", "key-in-encryption", E, "Encryption contains a key itself", "RFC 9116 s2.5.4"),
    Rule("SEC024", "invalid-language-tag", W, "Not a valid language tag", "RFC 9116 s2.5.8"),
    Rule("SEC025", "csaf-not-provider-metadata", W, "CSAF not a provider-metadata", "CSAF 2.0"),
    # Recommendations
    Rule("SEC026", "not-signed", I, "File is not OpenPGP signed", "RFC 9116 s2.3"),
    Rule("SEC027", "signature-not-verified", I, "Signature is not verified", "RFC 9116 s2.3"),
    Rule("SEC028", "missing-canonical", I, "No Canonical field", "RFC 9116 s2.5.2"),
    Rule("SEC029", "missing-policy", I, "No Policy field", "RFC 9116 s3.1"),
    Rule("SEC030", "email-without-encryption", I, "Email contact but no key", "RFC 9116 s2.5.3"),
    # Signature structure
    Rule("SEC031", "malformed-signature", E, "OpenPGP cleartext framing broken", "RFC 4880 s7"),
    Rule("SEC032", "content-outside-signature", E, "Text outside the signed block", "RFC 9116 s4"),
    Rule("SEC033", "invalid-dash-escape", E, "Signed line starts with '-'", "RFC 4880 s7.1"),
    # Retrieval
    Rule("SEC034", "canonical-mismatch", W, "Retrieved URL not listed in Canonical", "RFC 9116"),
    Rule("SEC035", "fetch-failed", E, "File could not be retrieved", "RFC 9116 s3"),
    Rule("SEC036", "insecure-transport", E, "File served over plain HTTP", "RFC 9116 s3"),
    Rule("SEC037", "not-in-well-known", E, "File not under /.well-known/", "RFC 9116 s3"),
    Rule("SEC038", "redirect", I, "Request was redirected", "RFC 9116 s5.2"),
    Rule("SEC039", "cross-host-redirect", W, "Redirected to another host", "RFC 9116 s5.2"),
    Rule("SEC040", "insecure-redirect", E, "Redirect goes through plain HTTP", "RFC 9116 s3"),
    Rule("SEC041", "invalid-content-type", E, "Content-Type is not text/plain", "RFC 9116 s3"),
    Rule("SEC042", "missing-charset", W, "Content-Type has no charset", "RFC 9116 s3"),
    Rule("SEC043", "invalid-charset", E, "Content-Type charset is not utf-8", "RFC 9116 s3"),
    Rule("SEC044", "file-too-large", E, "Response is larger than --max-bytes", "tool limit"),
]

RULES: dict[str, Rule] = {r.code: r for r in _RULES}
RULES_BY_NAME: dict[str, Rule] = {r.name: r for r in _RULES}


def rule(name: str) -> Rule:
    return RULES_BY_NAME[name]


def finding(name: str, message: str, line: int | None = None) -> Finding:
    """Create a finding for the rule called ``name``."""
    r = RULES_BY_NAME[name]
    return Finding(code=r.code, rule=r.name, severity=r.severity, message=message, line=line)


def normalise_ignore(values: list[str]) -> set[str]:
    """Turn ``--ignore`` arguments (codes or names, comma separated) into a set.

    Raises ``ValueError`` for unknown entries so typos do not silently pass.
    """
    out: set[str] = set()
    for value in values:
        for item in value.split(","):
            item = item.strip()
            if not item:
                continue
            upper = item.upper()
            if upper in RULES:
                out.add(upper)
            elif item.lower() in RULES_BY_NAME:
                out.add(item.lower())
            else:
                raise ValueError(f"unknown rule: {item}")
    return out
