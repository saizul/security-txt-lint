"""Retrieve security.txt over HTTPS and check how it is served (RFC 9116 section 3)."""

from __future__ import annotations

import re
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from email.message import Message
from http.client import HTTPMessage
from typing import IO, Protocol
from urllib.parse import urlsplit, urlunsplit

from ._version import __version__
from .checks import DEFAULT_WARN_EXPIRY_DAYS, lint_bytes
from .models import Finding, LintResult
from .rules import finding

WELL_KNOWN_PATH = "/.well-known/security.txt"
LEGACY_PATH = "/security.txt"
DEFAULT_TIMEOUT = 10.0
DEFAULT_MAX_BYTES = 256 * 1024
DEFAULT_MAX_REDIRECTS = 5
USER_AGENT = f"security-txt-lint/{__version__} (+https://github.com/saizul/security-txt-lint)"

_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?(?::\d{1,5})?$"
)


class FetchError(Exception):
    """The file could not be retrieved at all (DNS, TLS, timeout, refused redirect...)."""


@dataclass(frozen=True)
class HttpResponse:
    url: str
    final_url: str
    status: int
    headers: Mapping[str, str]
    body: bytes
    redirects: tuple[str, ...] = ()
    truncated: bool = False

    def header(self, name: str) -> str | None:
        wanted = name.lower()
        for key, value in self.headers.items():
            if key.lower() == wanted:
                return value
        return None


class Fetcher(Protocol):
    def __call__(self, url: str) -> HttpResponse: ...


class _RecordingRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self) -> None:
        super().__init__()
        self.chain: list[str] = []

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        scheme = urlsplit(newurl).scheme.lower()
        if scheme not in ("http", "https"):
            raise FetchError(f"refusing redirect to a {scheme or 'relative'} URL: {newurl}")
        self.chain.append(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


@dataclass
class UrllibFetcher:
    """Standard-library HTTP client. TLS certificates are verified."""

    timeout: float = DEFAULT_TIMEOUT
    max_bytes: int = DEFAULT_MAX_BYTES
    max_redirects: int = DEFAULT_MAX_REDIRECTS
    user_agent: str = USER_AGENT
    opener_factory: Callable[..., urllib.request.OpenerDirector] = field(
        default=urllib.request.build_opener, repr=False
    )

    def __call__(self, url: str) -> HttpResponse:
        if urlsplit(url).scheme.lower() not in ("http", "https"):
            raise FetchError(f"only http and https URLs can be fetched: {url}")
        handler_class = type(
            "_LimitedRedirectHandler",
            (_RecordingRedirectHandler,),
            {"max_redirections": self.max_redirects},
        )
        redirects: _RecordingRedirectHandler = handler_class()
        opener = self.opener_factory(redirects)
        request = urllib.request.Request(  # noqa: S310 - scheme checked above
            url, headers={"User-Agent": self.user_agent, "Accept": "text/plain"}
        )
        try:
            with opener.open(request, timeout=self.timeout) as resp:
                body = resp.read(self.max_bytes + 1)
                return HttpResponse(
                    url=url,
                    final_url=resp.geturl(),
                    status=resp.status,
                    headers=dict(resp.headers.items()),
                    body=body[: self.max_bytes],
                    redirects=tuple(redirects.chain),
                    truncated=len(body) > self.max_bytes,
                )
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read(self.max_bytes)
            except OSError:
                body = b""
            return HttpResponse(
                url=url,
                final_url=exc.geturl() or url,
                status=exc.code,
                headers=dict(exc.headers.items()) if exc.headers else {},
                body=body,
                redirects=tuple(redirects.chain),
            )
        except FetchError:
            raise
        except urllib.error.URLError as exc:
            raise FetchError(f"{url}: {exc.reason}") from None
        except (OSError, ValueError) as exc:
            raise FetchError(f"{url}: {exc}") from None


def is_domain(value: str) -> bool:
    return bool(_HOST_RE.match(value))


def candidate_urls(target: str) -> list[str]:
    """URLs to try for a domain or URL target, in order.

    ``example.com`` and ``https://example.com/`` try ``/.well-known/security.txt`` and then
    the legacy ``/security.txt``. A URL with any other path is fetched as given.
    """
    if "://" not in target:
        host = target.strip().rstrip("/")
        if not is_domain(host):
            raise ValueError(f"not a domain, URL or existing file: {target}")
        return [f"https://{host}{WELL_KNOWN_PATH}", f"https://{host}{LEGACY_PATH}"]
    parts = urlsplit(target)
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        raise ValueError(f"unsupported URL: {target}")
    if parts.path in ("", "/") and not parts.query:
        base = (parts.scheme.lower(), parts.netloc)
        return [
            urlunsplit((*base, WELL_KNOWN_PATH, "", "")),
            urlunsplit((*base, LEGACY_PATH, "", "")),
        ]
    return [target]


def _bare_host(url: str) -> str:
    """Host name in lower case without a leading ``www.``, for redirect comparison."""
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    return host[4:] if host.startswith("www.") else host


def check_transport(response: HttpResponse) -> tuple[list[Finding], bool]:
    """Check scheme, redirects and Content-Type. Returns findings and whether to parse."""
    out: list[Finding] = []
    original_host = _bare_host(response.url)
    for hop in response.redirects:
        parts = urlsplit(hop)
        if parts.scheme.lower() == "http":
            out.append(finding("insecure-redirect", f"redirect through plain HTTP: {hop}"))
        elif _bare_host(hop) != original_host:
            out.append(
                finding(
                    "cross-host-redirect",
                    f"redirected to another host: {hop}; check that it is trusted",
                )
            )
        else:
            out.append(finding("redirect", f"redirected to {hop}"))
    if urlsplit(response.final_url).scheme.lower() != "https":
        out.append(
            finding("insecure-transport", f"served over {urlsplit(response.final_url).scheme}://")
        )
    if response.truncated:
        out.append(finding("file-too-large", "response is larger than the size limit"))

    content_type = response.header("Content-Type")
    if not content_type:
        out.append(finding("invalid-content-type", "no Content-Type header; use text/plain"))
        return out, True
    msg = Message()
    msg["Content-Type"] = content_type
    media = msg.get_content_type()
    if media != "text/plain":
        out.append(finding("invalid-content-type", f"Content-Type is {media}, expected text/plain"))
        if media in ("text/html", "application/xhtml+xml"):
            return out, False
    charset = msg.get_param("charset")
    if charset is None:
        out.append(finding("missing-charset", "add '; charset=utf-8' to the Content-Type"))
    elif isinstance(charset, str) and charset.strip().lower() not in ("utf-8", "utf8"):
        out.append(finding("invalid-charset", f"charset is {charset}, expected utf-8"))
    return out, True


def check_url(
    target: str,
    *,
    fetcher: Fetcher | None = None,
    now: datetime | None = None,
    warn_expiry_days: int = DEFAULT_WARN_EXPIRY_DAYS,
) -> LintResult:
    """Fetch and lint the security.txt for a domain or URL."""
    fetch = fetcher or UrllibFetcher()
    try:
        candidates = candidate_urls(target)
    except ValueError as exc:
        return LintResult(
            target=target, retrieved=False, findings=[finding("fetch-failed", str(exc))]
        )

    problems: list[str] = []
    for index, url in enumerate(candidates):
        try:
            response = fetch(url)
        except FetchError as exc:
            problems.append(str(exc))
            continue
        if response.status != 200:
            problems.append(f"{url}: HTTP {response.status}")
            continue
        transport, parse_body = check_transport(response)
        if index > 0 and url.endswith(LEGACY_PATH):
            transport.insert(
                0,
                finding(
                    "not-in-well-known",
                    f"found only at {url}; it must also be served at {candidates[0]}",
                ),
            )
        if parse_body:
            result = lint_bytes(
                response.body,
                target=target,
                source=url,
                now=now,
                warn_expiry_days=warn_expiry_days,
                retrieved_from=[url, response.final_url],
            )
            result.findings = transport + result.findings
        else:
            result = LintResult(target=target, source=url, findings=transport)
        result.final_url = response.final_url
        result.redirects = list(response.redirects)
        return result

    return LintResult(
        target=target,
        source=candidates[0],
        retrieved=False,
        findings=[finding("fetch-failed", "; ".join(problems) or "no response")],
    )
