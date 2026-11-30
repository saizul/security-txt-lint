from __future__ import annotations

import pytest

from security_txt_lint import RULES, Severity
from security_txt_lint.models import LintResult
from security_txt_lint.rules import RULES_BY_NAME, finding, normalise_ignore

from .conftest import VALID, lint


def test_codes_and_names_are_unique() -> None:
    assert len(RULES) == len(RULES_BY_NAME) == 44
    assert list(RULES) == sorted(RULES)


def test_finding_uses_rule_severity() -> None:
    f = finding("expired", "x", 3)
    assert f.code == "SEC016" and f.severity is Severity.ERROR and f.line == 3


def test_normalise_ignore() -> None:
    assert normalise_ignore(["sec001, expired", ""]) == {"SEC001", "expired"}
    with pytest.raises(ValueError, match="unknown rule"):
        normalise_ignore(["nope"])


def test_without_filters_findings() -> None:
    result = lint(VALID + "X-Thing: 1\n")
    filtered = result.without({"unknown-field", "SEC026"})
    assert all(f.rule not in ("unknown-field", "not-signed") for f in filtered.findings)
    assert len(result.findings) > len(filtered.findings)


def test_unretrieved_never_passes() -> None:
    assert not LintResult(target="x", retrieved=False).passed()
