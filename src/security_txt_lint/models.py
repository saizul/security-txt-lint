"""Data types shared by the parser, the checks and the reporters."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    """How serious a finding is.

    ``error`` breaks an RFC 9116 MUST, ``warning`` breaks a SHOULD/RECOMMENDED or is
    likely a mistake, ``info`` is advice.
    """

    ERROR = "error"
    WARNING = "warning"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"error": 2, "warning": 1, "info": 0}[self.value]


@dataclass(frozen=True)
class Finding:
    """One problem or note about a security.txt file."""

    code: str
    rule: str
    severity: Severity
    message: str
    line: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "rule": self.rule,
            "severity": self.severity.value,
            "message": self.message,
            "line": self.line,
        }


@dataclass(frozen=True)
class Field:
    """A ``Name: value`` line. ``name`` is the canonical spelling when the field is known."""

    name: str
    value: str
    line: int
    raw_name: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "value": self.value, "line": self.line}


@dataclass
class SecurityTxt:
    """The parsed content of a security.txt file."""

    fields: list[Field] = field(default_factory=list)
    signed: bool = False
    hash_algorithms: list[str] = field(default_factory=list)
    comments: list[str] = field(default_factory=list)

    def get_all(self, name: str) -> list[Field]:
        wanted = name.lower()
        return [f for f in self.fields if f.name.lower() == wanted]

    def values(self, name: str) -> list[str]:
        return [f.value for f in self.get_all(name)]

    def first(self, name: str) -> str | None:
        found = self.values(name)
        return found[0] if found else None


@dataclass
class LintResult:
    """Everything known about one target after linting it."""

    target: str
    source: str | None = None
    retrieved: bool = True
    document: SecurityTxt | None = None
    findings: list[Finding] = field(default_factory=list)
    final_url: str | None = None
    redirects: list[str] = field(default_factory=list)
    expires: datetime | None = None

    def count(self, severity: Severity) -> int:
        return sum(1 for f in self.findings if f.severity is severity)

    @property
    def errors(self) -> int:
        return self.count(Severity.ERROR)

    @property
    def warnings(self) -> int:
        return self.count(Severity.WARNING)

    @property
    def infos(self) -> int:
        return self.count(Severity.INFO)

    def passed(self, strict: bool = False) -> bool:
        if not self.retrieved or self.errors:
            return False
        return not (strict and self.warnings)

    def without(self, ignored: set[str]) -> LintResult:
        """Return a copy without findings whose code or rule name is in ``ignored``."""
        keep = [f for f in self.findings if f.code not in ignored and f.rule not in ignored]
        return LintResult(
            target=self.target,
            source=self.source,
            retrieved=self.retrieved,
            document=self.document,
            findings=keep,
            final_url=self.final_url,
            redirects=list(self.redirects),
            expires=self.expires,
        )

    def to_dict(self, strict: bool = False) -> dict[str, Any]:
        doc = self.document
        return {
            "target": self.target,
            "source": self.source,
            "retrieved": self.retrieved,
            "final_url": self.final_url,
            "redirects": list(self.redirects),
            "signed": doc.signed if doc else None,
            "expires": self.expires.isoformat() if self.expires else None,
            "fields": [f.to_dict() for f in doc.fields] if doc else [],
            "findings": [f.to_dict() for f in self.findings],
            "counts": {"error": self.errors, "warning": self.warnings, "info": self.infos},
            "passed": self.passed(strict),
        }
