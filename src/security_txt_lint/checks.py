"""Semantic checks on a parsed security.txt (RFC 9116 sections 2.5 and 3)."""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit, urlunsplit

from .models import Field, Finding, LintResult, SecurityTxt
from .parser import parse
from .rules import finding

DEFAULT_WARN_EXPIRY_DAYS = 30

#: Fields whose value is a URI (RFC 9116 s2.5, CSAF 2.0 requirement 8).
URI_FIELDS = ("Acknowledgments", "Canonical", "Contact", "CSAF", "Encryption", "Hiring", "Policy")
#: Fields that MUST NOT appear more than once (RFC 9116 s2.5.5, s2.5.8).
SINGLE_FIELDS = ("Expires", "Preferred-Languages")
#: Fields the IANA registry marks as not repeatable, without an RFC MUST.
REGISTRY_SINGLE_FIELDS = ("Bug-Bounty",)

_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):(.*)$")
_EMAIL_RE = re.compile(r"^[^@\s:/]+@[^@\s:/]+\.[^@\s:/]+$")
_PHONE_RE = re.compile(r"^\+?[0-9][0-9 ()./-]{5,}$")
_RFC3339_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$"
)
# RFC 5646 language tag, simplified: a 2-3 letter ISO 639 primary subtag followed by
# subtags, or a private-use tag. (5-8 letter primary subtags are reserved for future
# registration and none exist, so "English" is reported.)
_LANG_RE = re.compile(r"^(?:[A-Za-z]{2,3}(?:-[A-Za-z0-9]{1,8})*|[xX](?:-[A-Za-z0-9]{1,8})+)$")


def parse_rfc3339(value: str) -> datetime:
    """Parse an RFC 3339 ``date-time`` such as ``2027-01-31T23:00:00.000Z``.

    Raises ``ValueError`` with a hint when the value is not valid.
    """
    match = _RFC3339_RE.match(value)
    if not match:
        if re.match(r"^\d{4}-\d{2}-\d{2}$", value):
            raise ValueError("a date alone is not enough, add a time and zone: T00:00:00Z")
        if re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}", value):
            raise ValueError("use 'T' between the date and the time")
        if re.match(r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}(:\d{2}(\.\d+)?)?$", value):
            raise ValueError("a time zone is required, for example 'Z' or '+06:00'")
        raise ValueError("expected an RFC 3339 date-time like 2027-01-31T23:00:00Z")
    normalised = value.replace("t", "T").replace("z", "Z")
    if match.group(6) == "60":  # leap second; datetime cannot represent it
        normalised = normalised[:17] + "59" + normalised[19:]
    if match.group(8) in ("Z", "z"):
        normalised = normalised[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(normalised)
    except ValueError as exc:
        raise ValueError(f"not a real date or time ({exc})") from None


def _one_year_after(moment: datetime) -> datetime:
    try:
        return moment.replace(year=moment.year + 1)
    except ValueError:  # 29 February
        return moment.replace(year=moment.year + 1, day=28)


def normalise_url(url: str) -> str:
    """Normalise a URL for comparison: lower-case scheme and host, drop default port."""
    parts = urlsplit(url.strip())
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower().rstrip(".")
    port = parts.port
    if port and not ((scheme == "https" and port == 443) or (scheme == "http" and port == 80)):
        host = f"{host}:{port}"
    return urlunsplit((scheme, host, parts.path or "/", parts.query, ""))


def _check_uri(f: Field) -> list[Finding]:
    out: list[Finding] = []
    value = f.value
    if f.name == "Contact" and not _SCHEME_RE.match(value):
        if _EMAIL_RE.match(value):
            return [finding("contact-not-uri", f"write 'mailto:{value}'", f.line)]
        if _PHONE_RE.match(value):
            compact = re.sub(r"[ ()./-]", "", value)
            return [finding("contact-not-uri", f"write 'tel:{compact}'", f.line)]
    if f.name == "Encryption" and "BEGIN PGP PUBLIC KEY" in value.upper():
        return [finding("key-in-encryption", "link to the key instead of pasting it", f.line)]
    if any(c.isspace() for c in value) or not _SCHEME_RE.match(value):
        return [finding("invalid-uri", f"{f.name} value '{value}' is not a URI", f.line)]
    scheme = value.split(":", 1)[0].lower()
    if scheme == "http":
        out.append(
            finding("insecure-uri", f"{f.name} must use https:// for web URIs: {value}", f.line)
        )
    elif scheme == "https":
        if not urlsplit(value).hostname:
            out.append(finding("invalid-uri", f"{f.name} URL has no host: {value}", f.line))
    elif f.name in ("Canonical", "CSAF"):
        out.append(finding("invalid-uri", f"{f.name} must be an https:// URL", f.line))
    if f.name == "Contact":
        if scheme == "mailto" and "@" not in value:
            out.append(finding("invalid-uri", f"mailto: URI without an address: {value}", f.line))
        elif scheme not in ("mailto", "tel", "https", "http"):
            out.append(
                finding(
                    "unusual-contact-scheme",
                    f"'{scheme}:' contact may not be usable by researchers; "
                    "prefer mailto:, tel: or https:",
                    f.line,
                )
            )
    if f.name == "CSAF" and scheme == "https":
        path = urlsplit(value).path
        if not path.endswith("/provider-metadata.json") and path != "provider-metadata.json":
            out.append(
                finding(
                    "csaf-not-provider-metadata",
                    "CSAF must point to a provider-metadata.json file",
                    f.line,
                )
            )
    return out


def check_expires(
    doc: SecurityTxt, now: datetime, warn_expiry_days: int
) -> tuple[list[Finding], datetime | None]:
    fields = doc.get_all("Expires")
    if not fields:
        return [finding("missing-expires", "Expires is required")], None
    f = fields[0]
    try:
        expires = parse_rfc3339(f.value)
    except ValueError as exc:
        return [finding("invalid-expires", f"'{f.value}': {exc}", f.line)], None
    out: list[Finding] = []
    if expires <= now:
        out.append(finding("expired", f"expired on {expires.isoformat()}", f.line))
    elif warn_expiry_days > 0 and expires - now <= timedelta(days=warn_expiry_days):
        days = (expires - now).days
        out.append(
            finding(
                "expires-soon",
                f"expires in {days} day{'s' if days != 1 else ''} ({expires.isoformat()})",
                f.line,
            )
        )
    if expires > _one_year_after(now):
        out.append(
            finding(
                "expires-too-far",
                "Expires should be less than a year ahead so stale data ages out",
                f.line,
            )
        )
    return out, expires


def check_document(
    doc: SecurityTxt,
    *,
    now: datetime | None = None,
    warn_expiry_days: int = DEFAULT_WARN_EXPIRY_DAYS,
    retrieved_from: Iterable[str] = (),
) -> tuple[list[Finding], datetime | None]:
    """Run the semantic checks. ``retrieved_from`` enables the Canonical comparison."""
    now = now or datetime.now(UTC)
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    out: list[Finding] = []

    if not doc.get_all("Contact"):
        out.append(finding("missing-contact", "at least one Contact field is required"))

    for name in SINGLE_FIELDS:
        found = doc.get_all(name)
        for extra in found[1:]:
            out.append(
                finding(
                    "duplicate-field",
                    f"{name} must not appear more than once (first on line {found[0].line})",
                    extra.line,
                )
            )
    for name in REGISTRY_SINGLE_FIELDS:
        found = doc.get_all(name)
        for extra in found[1:]:
            out.append(finding("repeated-single-field", f"{name} is repeated", extra.line))

    expiry_findings, expires = check_expires(doc, now, warn_expiry_days)
    out.extend(expiry_findings)

    for f in doc.fields:
        if f.name in URI_FIELDS:
            out.extend(_check_uri(f))

    for f in doc.get_all("Preferred-Languages")[:1]:
        tags = [t.strip(" \t") for t in f.value.split(",")]
        for tag in tags:
            if not _LANG_RE.match(tag):
                shown = tag or "(empty)"
                out.append(
                    finding(
                        "invalid-language-tag",
                        f"'{shown}' is not a language tag such as 'en' or 'bn-BD'",
                        f.line,
                    )
                )

    if doc.signed:
        out.append(
            finding(
                "signature-not-verified",
                "OpenPGP signature found but not verified; check it with 'gpg --verify'",
            )
        )
    else:
        out.append(finding("not-signed", "signing with an OpenPGP cleartext signature is advised"))

    canonical = doc.get_all("Canonical")
    if not canonical:
        out.append(finding("missing-canonical", "a Canonical field is recommended"))
    if not doc.get_all("Policy"):
        out.append(finding("missing-policy", "a Policy link tells researchers the rules"))

    contacts = doc.values("Contact")
    if any(c.lower().startswith("mailto:") for c in contacts) and not doc.get_all("Encryption"):
        out.append(
            finding(
                "email-without-encryption",
                "an Encryption key link is recommended for email contacts",
            )
        )

    sources = [s for s in retrieved_from if s]
    if canonical and sources:
        listed = {normalise_url(f.value) for f in canonical}
        if not any(normalise_url(s) in listed for s in sources):
            out.append(
                finding(
                    "canonical-mismatch",
                    f"file was retrieved from {sources[-1]}, which is not a Canonical URL; "
                    "its content should not be trusted",
                    canonical[0].line,
                )
            )
    return out, expires


def lint_bytes(
    data: bytes | str,
    *,
    target: str = "<input>",
    source: str | None = None,
    now: datetime | None = None,
    warn_expiry_days: int = DEFAULT_WARN_EXPIRY_DAYS,
    retrieved_from: Iterable[str] = (),
) -> LintResult:
    """Parse and check the content of a security.txt file."""
    parsed = parse(data)
    semantic, expires = check_document(
        parsed.document,
        now=now,
        warn_expiry_days=warn_expiry_days,
        retrieved_from=retrieved_from,
    )
    findings = sorted(
        parsed.findings + semantic,
        key=lambda f: (f.line if f.line is not None else 10**9, f.code),
    )
    return LintResult(
        target=target,
        source=source,
        document=parsed.document,
        findings=findings,
        expires=expires,
    )
