"""Command line interface: ``security-txt-lint check|generate|rules``."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TextIO

from ._version import __version__
from .checks import DEFAULT_WARN_EXPIRY_DAYS, lint_bytes, parse_rfc3339
from .fetch import DEFAULT_MAX_BYTES, DEFAULT_TIMEOUT, Fetcher, UrllibFetcher, check_url
from .generate import DEFAULT_EXPIRES_DAYS, GenerateError, SecurityTxtSpec, default_expires
from .generate import generate as generate_text
from .models import LintResult
from .report import format_json, format_text
from .rules import RULES, finding, normalise_ignore

EXIT_OK = 0
EXIT_LINT_FAILED = 1
EXIT_USAGE = 2
EXIT_UNREACHABLE = 3


def _parse_moment(value: str) -> datetime:
    try:
        return parse_rfc3339(value)
    except ValueError:
        pass
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"invalid date-time {value!r}, use e.g. 2027-01-31T00:00:00Z"
        ) from None
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def _non_negative_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected a whole number, got {value!r}") from None
    if number < 0:
        raise argparse.ArgumentTypeError("must be 0 or more")
    return number


def _positive_int(value: str) -> int:
    number = _non_negative_int(value)
    if number == 0:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="security-txt-lint",
        description="Validate and generate RFC 9116 security.txt files.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    check = sub.add_parser(
        "check",
        aliases=["lint"],
        help="lint files, URLs or domains",
        description="Lint security.txt files. TARGET is a file path, '-' for stdin, a domain "
        "(example.com) or a URL. Domains are fetched over HTTPS from "
        "/.well-known/security.txt, falling back to /security.txt.",
    )
    check.add_argument("targets", nargs="+", metavar="TARGET")
    check.add_argument("--format", choices=["text", "json"], default="text")
    check.add_argument("--strict", action="store_true", help="fail on warnings too")
    check.add_argument("-v", "--verbose", action="store_true", help="also show info notes")
    check.add_argument(
        "--warn-expiry-days",
        type=_non_negative_int,
        default=DEFAULT_WARN_EXPIRY_DAYS,
        metavar="N",
        help=f"warn when Expires is within N days (default {DEFAULT_WARN_EXPIRY_DAYS}, 0 = off)",
    )
    check.add_argument(
        "--ignore",
        action="append",
        default=[],
        metavar="RULE",
        help="skip a rule by code or name (repeatable, comma separated)",
    )
    check.add_argument(
        "--url",
        metavar="URL",
        help="for a local file: the URL it will be served from, to check Canonical",
    )
    check.add_argument("--now", type=_parse_moment, help="pretend the current time is this")
    check.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, metavar="SECONDS")
    check.add_argument(
        "--max-bytes", type=_positive_int, default=DEFAULT_MAX_BYTES, metavar="BYTES"
    )
    check.add_argument("--jobs", type=_positive_int, default=4, metavar="N")

    gen = sub.add_parser(
        "generate",
        help="write a new security.txt",
        description="Write a valid security.txt. Bare emails become mailto: and phone "
        "numbers become tel:. The result is linted before it is written.",
    )
    gen.add_argument("--contact", action="append", required=True, metavar="URI")
    when = gen.add_mutually_exclusive_group()
    when.add_argument("--expires", type=_parse_moment, metavar="DATETIME")
    when.add_argument(
        "--expires-in-days",
        type=_positive_int,
        default=DEFAULT_EXPIRES_DAYS,
        metavar="N",
        help=f"default {DEFAULT_EXPIRES_DAYS}",
    )
    for name in ("encryption", "acknowledgments", "canonical", "policy", "hiring", "csaf"):
        gen.add_argument(f"--{name}", action="append", default=[], metavar="URI")
    gen.add_argument(
        "--preferred-languages", action="append", default=[], metavar="TAGS", help="e.g. en,bn"
    )
    gen.add_argument("--comment", action="append", default=[], metavar="TEXT")
    gen.add_argument("--crlf", action="store_true", help="use CRLF line endings")
    gen.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")
    gen.add_argument("--force", action="store_true", help="overwrite an existing file")

    rules = sub.add_parser("rules", help="list every rule")
    rules.add_argument("--format", choices=["text", "json"], default="text")
    return parser


def looks_like_path(target: str) -> bool:
    return (
        ("/" in target and "://" not in target)
        or target.endswith((".txt", ".asc", ".sig"))
        or "\\" in target
    )


def lint_target(
    target: str,
    *,
    fetcher: Fetcher,
    now: datetime | None,
    warn_expiry_days: int,
    expected_url: str | None = None,
    stdin: TextIO | None = None,
) -> LintResult:
    """Lint one target from the command line."""
    if target == "-":
        stream = stdin or sys.stdin
        data = stream.buffer.read() if hasattr(stream, "buffer") else stream.read().encode()
        return lint_bytes(
            data,
            target="<stdin>",
            now=now,
            warn_expiry_days=warn_expiry_days,
            retrieved_from=[expected_url] if expected_url else [],
        )
    path = Path(target)
    if path.is_file():
        try:
            data = path.read_bytes()
        except OSError as exc:
            return LintResult(
                target=target, retrieved=False, findings=[finding("fetch-failed", str(exc))]
            )
        return lint_bytes(
            data,
            target=target,
            source=str(path),
            now=now,
            warn_expiry_days=warn_expiry_days,
            retrieved_from=[expected_url] if expected_url else [],
        )
    if looks_like_path(target):
        return LintResult(
            target=target,
            retrieved=False,
            findings=[finding("fetch-failed", f"no such file: {target}")],
        )
    return check_url(target, fetcher=fetcher, now=now, warn_expiry_days=warn_expiry_days)


def run_check(args: argparse.Namespace, out: TextIO, fetcher: Fetcher | None) -> int:
    try:
        ignored = normalise_ignore(args.ignore)
    except ValueError as exc:
        print(f"security-txt-lint: error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if args.targets.count("-") > 1:
        print("security-txt-lint: error: '-' can be given only once", file=sys.stderr)
        return EXIT_USAGE
    fetch = fetcher or UrllibFetcher(timeout=args.timeout, max_bytes=args.max_bytes)

    def one(target: str) -> LintResult:
        result = lint_target(
            target,
            fetcher=fetch,
            now=args.now,
            warn_expiry_days=args.warn_expiry_days,
            expected_url=args.url,
        )
        return result.without(ignored)

    with ThreadPoolExecutor(max_workers=min(args.jobs, len(args.targets))) as pool:
        results = list(pool.map(one, args.targets))

    if args.format == "json":
        out.write(format_json(results, strict=args.strict))
    else:
        out.write(format_text(results, strict=args.strict, verbose=args.verbose))
    if any(not r.retrieved for r in results):
        return EXIT_UNREACHABLE
    if any(not r.passed(args.strict) for r in results):
        return EXIT_LINT_FAILED
    return EXIT_OK


def run_generate(args: argparse.Namespace, out: TextIO, now: datetime | None = None) -> int:
    current = now or datetime.now(UTC)
    expires = args.expires or default_expires(current, args.expires_in_days)
    spec = SecurityTxtSpec(
        contact=args.contact,
        expires=expires,
        encryption=args.encryption,
        acknowledgments=args.acknowledgments,
        preferred_languages=args.preferred_languages,
        canonical=args.canonical,
        policy=args.policy,
        hiring=args.hiring,
        csaf=args.csaf,
        comments=args.comment,
    )
    try:
        text = generate_text(spec, line_ending="\r\n" if args.crlf else "\n", now=current)
    except GenerateError as exc:
        for f in exc.findings:
            print(f"security-txt-lint: error: {f.code} {f.rule}: {f.message}", file=sys.stderr)
        return EXIT_LINT_FAILED
    if expires - current > timedelta(days=366):
        print("security-txt-lint: warning: Expires is more than a year ahead", file=sys.stderr)
    if not args.output or args.output == "-":
        out.write(text)
        return EXIT_OK
    path = Path(args.output)
    if path.exists() and not args.force:
        print(f"security-txt-lint: error: {path} exists, use --force", file=sys.stderr)
        return EXIT_USAGE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))
    print(f"wrote {path}", file=sys.stderr)
    return EXIT_OK


def run_rules(args: argparse.Namespace, out: TextIO) -> int:
    if args.format == "json":
        payload = [
            {
                "code": r.code,
                "name": r.name,
                "severity": r.severity.value,
                "summary": r.summary,
                "reference": r.reference,
            }
            for r in RULES.values()
        ]
        out.write(json.dumps(payload, indent=2) + "\n")
    else:
        for r in RULES.values():
            out.write(f"{r.code}  {r.severity.value:<7} {r.name:<27} {r.summary}\n")
    return EXIT_OK


def main(
    argv: Sequence[str] | None = None,
    *,
    out: TextIO | None = None,
    fetcher: Fetcher | None = None,
) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_USAGE
    stream = out or sys.stdout
    if args.command in ("check", "lint"):
        return run_check(args, stream, fetcher)
    if args.command == "generate":
        return run_generate(args, stream)
    return run_rules(args, stream)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
