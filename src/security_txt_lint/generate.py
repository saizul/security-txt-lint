"""Build a valid security.txt from options."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from .checks import _EMAIL_RE, _PHONE_RE, lint_bytes
from .models import Finding, Severity

DEFAULT_EXPIRES_DAYS = 180


def normalise_contact(value: str) -> str:
    """Turn ``security@example.com`` into ``mailto:...`` and ``+880 ...`` into ``tel:...``."""
    value = value.strip()
    if ":" in value.split("@", 1)[0]:
        return value
    if _EMAIL_RE.match(value):
        return f"mailto:{value}"
    if _PHONE_RE.match(value):
        return "tel:" + re.sub(r"[ ()./-]", "", value)
    return value


def format_expires(moment: datetime) -> str:
    """Format as RFC 3339 in UTC without fractional seconds, e.g. ``2027-05-01T00:00:00Z``."""
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def default_expires(now: datetime | None = None, days: int = DEFAULT_EXPIRES_DAYS) -> datetime:
    base = (now or datetime.now(UTC)).astimezone(UTC)
    return base.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=days)


@dataclass
class SecurityTxtSpec:
    """Values for a new security.txt. Every list field may hold several values."""

    contact: Sequence[str]
    expires: datetime
    encryption: Sequence[str] = ()
    acknowledgments: Sequence[str] = ()
    preferred_languages: Sequence[str] = ()
    canonical: Sequence[str] = ()
    policy: Sequence[str] = ()
    hiring: Sequence[str] = ()
    csaf: Sequence[str] = ()
    comments: Sequence[str] = field(default_factory=list)


class GenerateError(ValueError):
    """The requested file would not be valid. ``findings`` holds the errors."""

    def __init__(self, findings: list[Finding]) -> None:
        self.findings = findings
        super().__init__("; ".join(f"{f.rule}: {f.message}" for f in findings))


def render(spec: SecurityTxtSpec, line_ending: str = "\n") -> str:
    """Render a spec to text. Contacts keep their order (it signals preference)."""
    if line_ending not in ("\n", "\r\n"):
        raise ValueError("line_ending must be LF or CRLF")
    lines: list[str] = [f"# {c}" if c else "#" for c in spec.comments]
    lines += [f"Contact: {normalise_contact(c)}" for c in spec.contact]
    lines.append(f"Expires: {format_expires(spec.expires)}")
    groups: list[tuple[str, Sequence[str]]] = [
        ("Encryption", spec.encryption),
        ("Acknowledgments", spec.acknowledgments),
        ("Policy", spec.policy),
        ("Hiring", spec.hiring),
        ("CSAF", spec.csaf),
        ("Canonical", spec.canonical),
    ]
    for name, values in groups:
        lines += [f"{name}: {v.strip()}" for v in values]
    if spec.preferred_languages:
        tags = [t.strip() for value in spec.preferred_languages for t in value.split(",")]
        lines.append("Preferred-Languages: " + ", ".join(t for t in tags if t))
    return line_ending.join(lines) + line_ending


def generate(spec: SecurityTxtSpec, *, line_ending: str = "\n", now: datetime | None = None) -> str:
    """Render and lint a spec. Raises :class:`GenerateError` if the result has errors."""
    text = render(spec, line_ending)
    result = lint_bytes(text, target="<generated>", now=now)
    errors = [f for f in result.findings if f.severity is Severity.ERROR]
    if errors:
        raise GenerateError(errors)
    return text
