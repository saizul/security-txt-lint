# Contributing to security-txt-lint

Thanks for helping. This guide gets you from clone to pull request.

## Dev setup

You need Python 3.11 or newer.

```bash
git clone https://github.com/saizul/security-txt-lint
cd security-txt-lint
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
security-txt-lint check examples/broken-security.txt
```

## Checks to run before a pull request

These are exactly what CI runs:

```bash
ruff check .
ruff format --check .     # or `ruff format .` to fix
mypy                      # strict mode, configured in pyproject.toml
pytest
```

## Ground rules

- **No runtime dependencies.** The package uses only the standard library. Dev tools are fine.
- **No real network calls in tests.** Pass a `FakeFetcher` (see `tests/conftest.py`) to
  `check_url`, or use the local `127.0.0.1` server fixture in `tests/test_fetch.py`.
- **Every rule cites its source.** A new check needs a reference to RFC 9116, the IANA
  registry or another standard, and the severity must match the wording: MUST is an error,
  SHOULD/RECOMMENDED is a warning, advice is info. Do not invent requirements.
- **Rule codes are stable.** Never renumber or reuse a code; add new ones at the end.
- **Type everything.** `mypy --strict` must pass.
- Keep pull requests focused: one feature or fix each, with tests and a CHANGELOG entry
  under "Unreleased".

## Project layout

```text
src/security_txt_lint/
  rules.py      rule catalogue: code, name, severity, summary, reference
  models.py     Finding, Field, SecurityTxt, LintResult
  parser.py     decoding, line endings, OpenPGP cleartext unwrapping, field lines
  checks.py     semantic checks: required fields, Expires, URIs, Canonical...
  fetch.py      HTTPS retrieval, redirects, Content-Type checks
  generate.py   build and validate new files
  report.py     text and JSON output
  cli.py        argparse CLI and exit codes
tests/          pytest suite (helpers in conftest.py)
examples/       sample files and CI workflows
```

## Adding a rule

1. Add a `Rule(...)` at the end of `_RULES` in `rules.py` with the next free code.
2. Emit it with `finding("your-rule-name", message, line)` in `parser.py`, `checks.py` or
   `fetch.py`.
3. Add tests for the failing and the passing case.
4. Add a row to the rules table in `README.md` and a CHANGELOG entry.

## Good first issues

Pick one, comment on the issue (or open one) so nobody duplicates work, and ask questions
freely.

1. **`--from-file FILE`** for `check`: read targets, one per line, ignoring `#` comments.
2. **SARIF output** (`--format sarif`) so findings show up in GitHub code scanning for local files.
3. **Markdown output** (`--format markdown`) for pull request comments.
4. **Pre-commit hook**: add `.pre-commit-hooks.yaml` that runs `check` on `security.txt` files.
5. **`--no-legacy-fallback`**: only try `/.well-known/security.txt` for domains.
6. **`generate --from FILE --renew`**: read an existing file and write it back with a new Expires.
7. **Duplicate value note**: an info finding when the same Contact or Policy value appears twice.
8. **Contact order hint**: in `-v` output, show that Contact order means preference
   (RFC 9116 section 2.5.3) by numbering contacts.
9. **Colour in text output** when stdout is a TTY, with `--no-color` and `NO_COLOR` support.
10. **Docs**: a short guide for serving security.txt correctly from nginx, Apache, Caddy and
    Cloudflare Pages (correct Content-Type and charset).

## Releasing (maintainers)

1. Update the version in `pyproject.toml` and `src/security_txt_lint/_version.py`.
2. Move CHANGELOG entries from "Unreleased" to the new version.
3. Tag `vX.Y.Z` and publish a GitHub release. The release workflow builds the sdist and
   wheel and attaches them to the release.
