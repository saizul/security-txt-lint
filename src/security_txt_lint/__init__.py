"""Lint and generate RFC 9116 security.txt files.

Quick use::

    from security_txt_lint import lint_bytes, check_url

    result = lint_bytes(open("security.txt", "rb").read())
    for f in result.findings:
        print(f.severity.value, f.code, f.message)
"""

from ._version import __version__
from .checks import check_document, lint_bytes, parse_rfc3339
from .fetch import FetchError, HttpResponse, UrllibFetcher, candidate_urls, check_url
from .generate import GenerateError, SecurityTxtSpec, generate, render
from .models import Field, Finding, LintResult, SecurityTxt, Severity
from .parser import KNOWN_FIELDS, parse
from .rules import RULES, Rule

__all__ = [
    "KNOWN_FIELDS",
    "RULES",
    "FetchError",
    "Field",
    "Finding",
    "GenerateError",
    "HttpResponse",
    "LintResult",
    "Rule",
    "SecurityTxt",
    "SecurityTxtSpec",
    "Severity",
    "UrllibFetcher",
    "__version__",
    "candidate_urls",
    "check_document",
    "check_url",
    "generate",
    "lint_bytes",
    "parse",
    "parse_rfc3339",
    "render",
]
