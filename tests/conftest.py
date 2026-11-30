from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

import pytest

from security_txt_lint import FetchError, HttpResponse, LintResult, lint_bytes

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)

VALID = (
    "# Example security.txt\n"
    "Contact: mailto:security@example.com\n"
    "Contact: https://example.com/report\n"
    "Expires: 2027-03-01T00:00:00Z\n"
    "Encryption: https://example.com/pgp-key.txt\n"
    "Policy: https://example.com/disclosure\n"
    "Canonical: https://example.com/.well-known/security.txt\n"
    "Preferred-Languages: en, bn\n"
)


def lint(text: str | bytes, **kwargs: object) -> LintResult:
    kwargs.setdefault("now", NOW)
    return lint_bytes(text, **kwargs)  # type: ignore[arg-type]


def rules_of(result: LintResult) -> list[str]:
    return [f.rule for f in result.findings]


def plain(body: bytes, url: str, **extra: object) -> HttpResponse:
    headers = extra.pop("headers", {"Content-Type": "text/plain; charset=utf-8"})
    return HttpResponse(
        url=url,
        final_url=str(extra.pop("final_url", url)),
        status=int(extra.pop("status", 200)),  # type: ignore[call-overload]
        headers=headers,  # type: ignore[arg-type]
        body=body,
        redirects=tuple(extra.pop("redirects", ())),  # type: ignore[arg-type]
        truncated=bool(extra.pop("truncated", False)),
    )


class FakeFetcher:
    """Maps URLs to responses (or exceptions). Unknown URLs return 404."""

    def __init__(self, routes: dict[str, HttpResponse | Exception] | None = None) -> None:
        self.routes = routes or {}
        self.calls: list[str] = []

    def __call__(self, url: str) -> HttpResponse:
        self.calls.append(url)
        found = self.routes.get(url)
        if isinstance(found, Exception):
            raise found
        if found is None:
            return plain(b"not found", url, status=404, headers={"Content-Type": "text/html"})
        return found


@pytest.fixture
def fake() -> Callable[..., FakeFetcher]:
    return FakeFetcher


__all__ = ["NOW", "VALID", "FakeFetcher", "FetchError", "lint", "plain", "rules_of"]
