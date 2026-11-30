from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from security_txt_lint import __version__
from security_txt_lint.cli import (
    EXIT_LINT_FAILED,
    EXIT_OK,
    EXIT_UNREACHABLE,
    EXIT_USAGE,
    lint_target,
    looks_like_path,
    main,
)

from .conftest import NOW, VALID, FakeFetcher, plain

WK = "https://example.com/.well-known/security.txt"
NOW_ARG = ["--now", "2026-11-30T12:00:00Z"]


@pytest.fixture
def valid_file(tmp_path: Path) -> Path:
    path = tmp_path / "security.txt"
    path.write_text(VALID)
    return path


def cli(*argv: str, fetcher: FakeFetcher | None = None) -> tuple[int, str]:
    out = io.StringIO()
    code = main(list(argv), out=out, fetcher=fetcher or FakeFetcher())
    return code, out.getvalue()


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--version"]) == 0
    assert __version__ in capsys.readouterr().out


def test_no_command_is_usage_error() -> None:
    assert main([]) == EXIT_USAGE


def test_check_valid_file(valid_file: Path) -> None:
    code, out = cli("check", str(valid_file), *NOW_ARG)
    assert code == EXIT_OK
    assert out.startswith("PASS")
    assert "expires 2027-03-01" in out


def test_lint_alias(valid_file: Path) -> None:
    assert cli("lint", str(valid_file), *NOW_ARG)[0] == EXIT_OK


def test_check_invalid_file(tmp_path: Path) -> None:
    path = tmp_path / "security.txt"
    path.write_text("Contact: security@example.com\n")
    code, out = cli("check", str(path), *NOW_ARG)
    assert code == EXIT_LINT_FAILED
    assert "SEC021" in out and "SEC012" in out


def test_info_hidden_unless_verbose(valid_file: Path) -> None:
    assert "not-signed" not in cli("check", str(valid_file), *NOW_ARG)[1]
    assert "not-signed" in cli("check", "-v", str(valid_file), *NOW_ARG)[1]


def test_strict_fails_on_warnings(tmp_path: Path) -> None:
    path = tmp_path / "security.txt"
    path.write_text(VALID + "X-Custom: 1\n")
    assert cli("check", str(path), *NOW_ARG)[0] == EXIT_OK
    assert cli("check", "--strict", str(path), *NOW_ARG)[0] == EXIT_LINT_FAILED


def test_ignore_by_code_and_name(tmp_path: Path) -> None:
    path = tmp_path / "security.txt"
    path.write_text(VALID.replace("2027-03-01", "2026-01-01"))
    assert cli("check", str(path), *NOW_ARG)[0] == EXIT_LINT_FAILED
    assert cli("check", "--ignore", "SEC016", str(path), *NOW_ARG)[0] == EXIT_OK
    assert cli("check", "--ignore", "expired,unknown-field", str(path), *NOW_ARG)[0] == EXIT_OK


def test_unknown_ignore_is_usage_error(valid_file: Path) -> None:
    assert cli("check", "--ignore", "SEC999", str(valid_file))[0] == EXIT_USAGE


def test_warn_expiry_days(valid_file: Path) -> None:
    code, out = cli("check", "--warn-expiry-days", "120", "--strict", str(valid_file), *NOW_ARG)
    assert code == EXIT_LINT_FAILED and "expires-soon" in out


def test_negative_warn_days_rejected(valid_file: Path) -> None:
    assert cli("check", "--warn-expiry-days", "-1", str(valid_file))[0] == EXIT_USAGE


def test_bad_now_rejected(valid_file: Path) -> None:
    assert cli("check", "--now", "yesterday", str(valid_file))[0] == EXIT_USAGE


def test_json_output(valid_file: Path) -> None:
    code, out = cli("check", "--format", "json", str(valid_file), *NOW_ARG)
    data = json.loads(out)
    assert code == EXIT_OK and data["passed"] is True
    res = data["results"][0]
    assert res["expires"] == "2027-03-01T00:00:00+00:00"
    assert res["fields"][0] == {
        "name": "Contact",
        "value": "mailto:security@example.com",
        "line": 2,
    }
    assert {f["rule"] for f in res["findings"]} >= {"not-signed"}
    assert res["counts"]["error"] == 0


def test_multiple_domains_mixed_results() -> None:
    bad = "https://bad.example/.well-known/security.txt"
    fetcher = FakeFetcher(
        {WK: plain(VALID.encode(), WK), bad: plain(b"Contact: mailto:a@bad.example\n", bad)}
    )
    code, out = cli("check", "example.com", "bad.example", *NOW_ARG, fetcher=fetcher)
    assert code == EXIT_LINT_FAILED
    assert "PASS  example.com" in out and "FAIL  bad.example" in out
    assert "1/2 targets passed" in out


def test_unreachable_domain_exit_code() -> None:
    code, out = cli("check", "example.com", "--format", "json", *NOW_ARG)
    assert code == EXIT_UNREACHABLE
    assert json.loads(out)["results"][0]["retrieved"] is False


def test_missing_file_is_unreachable(tmp_path: Path) -> None:
    code, out = cli("check", str(tmp_path / "nope.txt"))
    assert code == EXIT_UNREACHABLE and "no such file" in out


def test_url_option_checks_canonical(valid_file: Path) -> None:
    code, out = cli(
        "check",
        "--strict",
        "--url",
        "https://other.example/.well-known/security.txt",
        str(valid_file),
        *NOW_ARG,
    )
    assert code == EXIT_LINT_FAILED and "canonical-mismatch" in out


def test_stdin_target() -> None:
    stdin = io.TextIOWrapper(io.BytesIO(VALID.encode()), encoding="utf-8")
    result = lint_target("-", fetcher=FakeFetcher(), now=NOW, warn_expiry_days=30, stdin=stdin)
    assert result.target == "<stdin>" and result.errors == 0


def test_stdin_twice_is_usage_error() -> None:
    assert cli("check", "-", "-")[0] == EXIT_USAGE


@pytest.mark.parametrize(
    ("value", "expected"),
    [("./a", True), ("security.txt", True), ("example.com", False), ("https://x.example/a", False)],
)
def test_looks_like_path(value: str, expected: bool) -> None:
    assert looks_like_path(value) is expected


def test_generate_to_stdout() -> None:
    code, out = cli(
        "generate",
        "--contact",
        "security@example.com",
        "--expires",
        "2027-05-01T00:00:00Z",
        "--policy",
        "https://example.com/policy",
    )
    assert code == EXIT_OK
    assert out == (
        "Contact: mailto:security@example.com\n"
        "Expires: 2027-05-01T00:00:00Z\n"
        "Policy: https://example.com/policy\n"
    )


def test_generate_default_expiry_is_valid() -> None:
    code, out = cli(
        "generate", "--contact", "https://example.com/report", "--expires-in-days", "90"
    )
    assert code == EXIT_OK and "Expires: " in out


def test_generate_writes_file_and_refuses_overwrite(tmp_path: Path) -> None:
    target = tmp_path / ".well-known" / "security.txt"
    args = ["generate", "--contact", "security@example.com", "--crlf", "-o", str(target)]
    assert cli(*args)[0] == EXIT_OK
    assert target.read_bytes().count(b"\r\n") == 2
    assert cli(*args)[0] == EXIT_USAGE
    assert cli(*args, "--force")[0] == EXIT_OK
    assert cli("check", str(target))[0] == EXIT_OK


def test_generate_invalid_input_fails(capsys: pytest.CaptureFixture[str]) -> None:
    code, _ = cli("generate", "--contact", "http://example.com/report")
    assert code == EXIT_LINT_FAILED
    assert "insecure-uri" in capsys.readouterr().err


def test_generate_requires_contact() -> None:
    assert cli("generate")[0] == EXIT_USAGE


def test_rules_text_and_json() -> None:
    code, out = cli("rules")
    assert code == EXIT_OK and "SEC001" in out and "SEC044" in out
    data = json.loads(cli("rules", "--format", "json")[1])
    assert len(data) == 44 and data[0]["code"] == "SEC001"
