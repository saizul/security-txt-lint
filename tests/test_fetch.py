from __future__ import annotations

import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from security_txt_lint import FetchError, UrllibFetcher, candidate_urls, check_url

from .conftest import NOW, VALID, FakeFetcher, plain, rules_of

WK = "https://example.com/.well-known/security.txt"
LEGACY = "https://example.com/security.txt"


def run(fetcher: FakeFetcher, target: str = "example.com"):  # type: ignore[no-untyped-def]
    return check_url(target, fetcher=fetcher, now=NOW)


def test_candidate_urls_for_domain() -> None:
    assert candidate_urls("example.com") == [WK, LEGACY]
    assert candidate_urls("https://example.com/") == [WK, LEGACY]
    assert candidate_urls("http://example.com") == [
        "http://example.com/.well-known/security.txt",
        "http://example.com/security.txt",
    ]


def test_candidate_urls_for_full_url() -> None:
    url = "https://example.com/custom/security.txt"
    assert candidate_urls(url) == [url]


@pytest.mark.parametrize("bad", ["not a domain", "ftp://example.com/", "-bad-.com"])
def test_candidate_urls_rejects_garbage(bad: str) -> None:
    with pytest.raises(ValueError):
        candidate_urls(bad)


def test_well_known_success() -> None:
    fetcher = FakeFetcher({WK: plain(VALID.encode(), WK)})
    result = run(fetcher)
    assert result.retrieved and result.errors == 0 and result.warnings == 0
    assert fetcher.calls == [WK]
    assert result.source == WK


def test_legacy_fallback_is_an_error() -> None:
    fetcher = FakeFetcher({LEGACY: plain(VALID.encode(), LEGACY)})
    result = run(fetcher)
    assert fetcher.calls == [WK, LEGACY]
    assert "not-in-well-known" in rules_of(result)
    assert "canonical-mismatch" in rules_of(result)


def test_nothing_found() -> None:
    result = run(FakeFetcher())
    assert not result.retrieved
    assert "fetch-failed" in rules_of(result)
    assert "HTTP 404" in result.findings[0].message


def test_network_error_falls_through() -> None:
    fetcher = FakeFetcher({WK: FetchError("timed out"), LEGACY: FetchError("timed out")})
    result = run(fetcher)
    assert not result.retrieved
    assert "timed out" in result.findings[0].message


def test_invalid_target_is_reported() -> None:
    result = run(FakeFetcher(), "not a domain")
    assert not result.retrieved and "fetch-failed" in rules_of(result)


def test_plain_http_is_insecure() -> None:
    url = "http://example.com/.well-known/security.txt"
    result = run(FakeFetcher({url: plain(VALID.encode(), url)}), "http://example.com")
    assert "insecure-transport" in rules_of(result)


def test_same_host_redirect_is_info() -> None:
    final = "https://example.com/security/security.txt"
    resp = plain(VALID.encode(), WK, final_url=final, redirects=(final,))
    result = run(FakeFetcher({WK: resp}))
    assert "redirect" in rules_of(result)
    assert result.redirects == [final] and result.final_url == final
    assert result.errors == 0


def test_www_redirect_is_not_cross_host() -> None:
    final = "https://www.example.com/.well-known/security.txt"
    resp = plain(VALID.encode(), WK, final_url=final, redirects=(final,))
    rules = rules_of(run(FakeFetcher({WK: resp})))
    assert "redirect" in rules and "cross-host-redirect" not in rules


def test_cross_host_redirect_warns() -> None:
    final = "https://cdn.example.net/security.txt"
    resp = plain(VALID.encode(), WK, final_url=final, redirects=(final,))
    assert "cross-host-redirect" in rules_of(run(FakeFetcher({WK: resp})))


def test_redirect_through_http_is_an_error() -> None:
    hop = "http://example.com/x"
    resp = plain(VALID.encode(), WK, final_url=WK, redirects=(hop, WK))
    assert "insecure-redirect" in rules_of(run(FakeFetcher({WK: resp})))


def test_wrong_content_type() -> None:
    resp = plain(VALID.encode(), WK, headers={"Content-Type": "application/octet-stream"})
    result = run(FakeFetcher({WK: resp}))
    assert "invalid-content-type" in rules_of(result)
    assert result.document is not None


def test_html_soft_404_is_not_parsed() -> None:
    resp = plain(b"<html><body>Home</body></html>", WK, headers={"Content-Type": "text/html"})
    result = run(FakeFetcher({WK: resp}))
    assert "invalid-content-type" in rules_of(result)
    assert result.document is None
    assert not result.passed()


def test_missing_content_type() -> None:
    result = run(FakeFetcher({WK: plain(VALID.encode(), WK, headers={})}))
    assert "invalid-content-type" in rules_of(result)


def test_missing_charset_warns() -> None:
    resp = plain(VALID.encode(), WK, headers={"content-type": "text/plain"})
    result = run(FakeFetcher({WK: resp}))
    assert "missing-charset" in rules_of(result)
    assert result.errors == 0


def test_wrong_charset_is_an_error() -> None:
    resp = plain(VALID.encode(), WK, headers={"Content-Type": "text/plain; charset=iso-8859-1"})
    assert "invalid-charset" in rules_of(run(FakeFetcher({WK: resp})))


def test_charset_case_and_quotes_accepted() -> None:
    resp = plain(VALID.encode(), WK, headers={"Content-Type": 'text/plain; charset="UTF-8"'})
    assert run(FakeFetcher({WK: resp})).errors == 0


def test_truncated_body() -> None:
    resp = plain(VALID.encode(), WK, truncated=True)
    assert "file-too-large" in rules_of(run(FakeFetcher({WK: resp})))


def test_fetcher_rejects_non_http_scheme() -> None:
    with pytest.raises(FetchError):
        UrllibFetcher()("file:///etc/passwd")


# --- UrllibFetcher against a local server on 127.0.0.1 (no external network) ---


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        pass

    def do_GET(self) -> None:
        if self.path == "/.well-known/security.txt":
            body = VALID.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/moved":
            self.send_response(301)
            self.send_header("Location", "/.well-known/security.txt")
            self.end_headers()
        elif self.path == "/to-file":
            self.send_response(302)
            self.send_header("Location", "file:///etc/passwd")
            self.end_headers()
        elif self.path == "/to-ftp":
            self.send_response(302)
            self.send_header("Location", "ftp://127.0.0.1/security.txt")
            self.end_headers()
        elif self.path == "/loop":
            self.send_response(302)
            self.send_header("Location", "/loop")
            self.end_headers()
        elif self.path == "/big":
            body = b"#" * 5000 + b"\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<h1>nope</h1>")


@pytest.fixture(scope="module")
def server() -> Iterator[str]:
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


def test_urllib_fetcher_ok(server: str) -> None:
    resp = UrllibFetcher(timeout=5)(server + "/.well-known/security.txt")
    assert resp.status == 200 and resp.body == VALID.encode()
    assert resp.header("content-type") == "text/plain; charset=utf-8"


def test_urllib_fetcher_404(server: str) -> None:
    resp = UrllibFetcher(timeout=5)(server + "/missing")
    assert resp.status == 404


def test_urllib_fetcher_records_redirects(server: str) -> None:
    resp = UrllibFetcher(timeout=5)(server + "/moved")
    assert resp.status == 200
    assert resp.redirects == (server + "/.well-known/security.txt",)
    assert resp.final_url.endswith("/.well-known/security.txt")


def test_urllib_fetcher_does_not_follow_file_redirect(server: str) -> None:
    resp = UrllibFetcher(timeout=5)(server + "/to-file")
    assert resp.status == 302 and resp.redirects == ()


def test_urllib_fetcher_refuses_ftp_redirect(server: str) -> None:
    with pytest.raises(FetchError, match="refusing redirect"):
        UrllibFetcher(timeout=5)(server + "/to-ftp")


def test_urllib_fetcher_redirect_loop(server: str) -> None:
    resp = UrllibFetcher(timeout=5, max_redirects=3)(server + "/loop")
    assert resp.status == 302


def test_urllib_fetcher_size_limit(server: str) -> None:
    resp = UrllibFetcher(timeout=5, max_bytes=100)(server + "/big")
    assert resp.truncated and len(resp.body) == 100


def test_urllib_fetcher_connection_refused() -> None:
    with pytest.raises(FetchError):
        UrllibFetcher(timeout=2)("http://127.0.0.1:9/.well-known/security.txt")


def test_check_url_end_to_end_over_local_http(server: str) -> None:
    result = check_url(server, fetcher=UrllibFetcher(timeout=5), now=NOW)
    assert result.retrieved
    assert "insecure-transport" in rules_of(result)
    assert "canonical-mismatch" in rules_of(result)
