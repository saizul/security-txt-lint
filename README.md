# security-txt-lint

[![CI](https://github.com/saizul/security-txt-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/saizul/security-txt-lint/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/saizul/security-txt-lint)](https://github.com/saizul/security-txt-lint/releases)
[![License: MIT](https://img.shields.io/github/license/saizul/security-txt-lint)](LICENSE)
[![Stars](https://img.shields.io/github/stars/saizul/security-txt-lint?style=social)](https://github.com/saizul/security-txt-lint/stargazers)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)

**Catch a broken or expired security.txt before a security researcher does.**

security-txt-lint checks [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116) `security.txt`
files, either a local file or the live file of any number of domains, and tells you exactly
which line breaks which rule. It also writes new, valid files for you. Exit codes and JSON
output make it easy to run in CI or on a weekly schedule, so an `Expires` date never slips
by unnoticed.

Standard library only: **no runtime dependencies**.

```console
$ security-txt-lint check example.com
FAIL  example.com  (https://example.com/.well-known/security.txt)
      expires 2026-01-01T00:00:00+00:00
  error   SEC021 contact-not-uri            line 1    write 'mailto:security@example.com'
  error   SEC016 expired                    line 2    expired on 2026-01-01T00:00:00+00:00
  warning SEC042 missing-charset                      add '; charset=utf-8' to the Content-Type
      2 errors, 1 warning, 3 notes
```

## Contents

- [Features](#features)
- [Install](#install)
- [Quick start](#quick-start)
- [CLI reference](#cli-reference)
- [Rules](#rules)
- [Python API](#python-api)
- [Examples](#examples)
- [FAQ](#faq)
- [Roadmap](#roadmap)
- [Contributing](#contributing)

## Features

- **Lint local files, stdin, URLs or domains**, many in one run (fetched in parallel).
- **Fetches the way RFC 9116 says**: HTTPS only, `/.well-known/security.txt` first, then the
  legacy `/security.txt` (reported as an error, because the well-known location is required).
  Redirects are recorded and reported; redirects through plain HTTP or to another host are flagged.
- **Checks how it is served**: `Content-Type` must be `text/plain`, with `charset=utf-8`.
  HTML "soft 404" pages are detected and not parsed.
- **Parses every registered field**: Contact, Expires, Encryption, Acknowledgments,
  Preferred-Languages, Canonical, Policy, Hiring, plus CSAF and Bug-Bounty from the
  [IANA registry](https://www.iana.org/assignments/security-txt-fields/). Unknown fields are
  warnings (with "did you mean?" for typos like `Acknowledgements`).
- **Required fields and duplicates**: Contact and Expires are required; Expires and
  Preferred-Languages must not repeat.
- **Expires**: RFC 3339 format with helpful hints (`2027-01-01` gets "add a time and zone"),
  in the past, within `--warn-expiry-days` (default 30), or more than a year ahead.
- **URIs**: Contact must be a URI (`security@x` suggests `mailto:security@x`), schemes other
  than `mailto:`, `tel:` and `https:` are warned about, `http://` web URIs are errors, a
  pasted PGP key in Encryption is an error, CSAF must point to `provider-metadata.json`.
- **Canonical**: compares the URL the file was actually retrieved from with the Canonical
  values (also for local files with `--url`).
- **Format**: CRLF or LF line endings, missing final newline, bare CR, mixed endings, BOM,
  invalid UTF-8, unparsable lines, missing space after the colon.
- **OpenPGP cleartext signatures**: detects signed files, unwraps the signed text,
  dash-unescapes it, and reports broken framing or text outside the signature.
  **Signatures are not verified** (see [FAQ](#faq)).
- **`generate`** writes a valid file from flags, lints it first, and refuses to write an
  invalid one.
- **CI friendly**: stable rule codes, `--strict`, `--ignore`, JSON output, distinct exit codes.

## Install

Python 3.11 or newer.

```bash
pip install "security-txt-lint @ git+https://github.com/saizul/security-txt-lint"
# or from a release: download the wheel from the Releases page
pip install security_txt_lint-0.1.0-py3-none-any.whl
# or with pipx, to keep it isolated
pipx install "git+https://github.com/saizul/security-txt-lint"
```

You can also run it as a module: `python -m security_txt_lint check example.com`.

## Quick start

```bash
# Lint live domains (HTTPS, /.well-known/ first)
security-txt-lint check example.com github.com

# Lint a file in your repository, and check Canonical against where it will be served
security-txt-lint check public/.well-known/security.txt \
  --url https://example.com/.well-known/security.txt

# Fail CI on warnings too, and warn 45 days before expiry
security-txt-lint check example.com --strict --warn-expiry-days 45

# Machine-readable output
security-txt-lint check example.com --format json | jq '.results[0].findings'

# Write a new file (expires in 180 days by default)
security-txt-lint generate \
  --contact security@example.com \
  --contact https://example.com/security/report \
  --encryption https://example.com/pgp-key.txt \
  --policy https://example.com/security/policy \
  --canonical https://example.com/.well-known/security.txt \
  --preferred-languages en,bn \
  -o public/.well-known/security.txt
```

Generated output:

```text
Contact: mailto:security@example.com
Contact: https://example.com/security/report
Expires: 2027-05-29T00:00:00Z
Encryption: https://example.com/pgp-key.txt
Policy: https://example.com/security/policy
Canonical: https://example.com/.well-known/security.txt
Preferred-Languages: en, bn
```

To sign it (recommended by RFC 9116 section 2.3), use your own key:
`gpg --clearsign --output security.txt.signed security.txt`.

## CLI reference

### `security-txt-lint check TARGET... [options]` (alias `lint`)

`TARGET` is a file path, `-` for stdin, a domain (`example.com`), a base URL
(`https://example.com/`, tries both locations) or the full URL of a file (fetched as given).

| Option | Default | Meaning |
| --- | --- | --- |
| `--format text\|json` | `text` | Output format |
| `--strict` | off | Warnings also fail the run |
| `-v`, `--verbose` | off | Show info notes in text output (JSON always includes them) |
| `--warn-expiry-days N` | `30` | Warn when Expires is within N days; `0` disables |
| `--ignore RULE` | | Skip a rule by code (`SEC026`) or name (`not-signed`). Repeatable, comma separated |
| `--url URL` | | For files and stdin: the URL the file will be served from, for the Canonical check |
| `--now DATETIME` | current time | Evaluate Expires as if it were this time (reproducible CI) |
| `--timeout SECONDS` | `10` | Per-request timeout |
| `--max-bytes BYTES` | `262144` | Larger responses are truncated and reported |
| `--jobs N` | `4` | Targets checked in parallel |

**Exit codes**

| Code | Meaning |
| --- | --- |
| `0` | Every target passed (no errors; no warnings either with `--strict`) |
| `1` | At least one target has errors (or warnings with `--strict`) |
| `2` | Usage error (bad option, unknown rule in `--ignore`, file exists for `generate`) |
| `3` | At least one target could not be retrieved (missing file, DNS, TLS, HTTP 404...) |

### `security-txt-lint generate [options]`

| Option | Meaning |
| --- | --- |
| `--contact URI` | Required, repeatable, in order of preference. Bare emails become `mailto:`, phone numbers `tel:` |
| `--expires DATETIME` | RFC 3339 or ISO 8601 date-time (UTC assumed without an offset) |
| `--expires-in-days N` | Alternative to `--expires`, default `180` |
| `--encryption`, `--acknowledgments`, `--policy`, `--hiring`, `--csaf`, `--canonical` | Repeatable URIs |
| `--preferred-languages TAGS` | e.g. `en,bn` (repeatable, merged into one field) |
| `--comment TEXT` | `# ` comment lines at the top |
| `--crlf` | CRLF line endings instead of LF |
| `-o FILE` | Write to a file (parent directories are created). Default: stdout |
| `--force` | Overwrite an existing output file |

### `security-txt-lint rules [--format json]`

Lists every rule with its code, severity and summary.

### JSON output

```json
{
  "tool": "security-txt-lint",
  "version": "0.1.0",
  "strict": false,
  "passed": false,
  "results": [
    {
      "target": "example.com",
      "source": "https://example.com/.well-known/security.txt",
      "retrieved": true,
      "final_url": "https://example.com/.well-known/security.txt",
      "redirects": [],
      "signed": false,
      "expires": "2026-01-01T00:00:00+00:00",
      "fields": [{ "name": "Contact", "value": "security@example.com", "line": 1 }],
      "findings": [
        {
          "code": "SEC021",
          "rule": "contact-not-uri",
          "severity": "error",
          "message": "write 'mailto:security@example.com'",
          "line": 1
        }
      ],
      "counts": { "error": 2, "warning": 1, "info": 3 },
      "passed": false
    }
  ]
}
```

## Rules

Severity follows the RFC wording: **error** for a MUST, **warning** for a SHOULD /
RECOMMENDED or a probable mistake, **info** for advice. Codes are stable; use them in
`--ignore`.

| Code | Name | Severity | Checks | Source |
| --- | --- | --- | --- | --- |
| SEC001 | `invalid-utf8` | error | File is not valid UTF-8 | RFC 9116 s4 |
| SEC002 | `utf8-bom` | warning | File starts with a UTF-8 byte order mark | RFC 9116 s4 |
| SEC003 | `invalid-line-ending` | error | Line ends with a bare CR | RFC 9116 s4 |
| SEC004 | `missing-final-newline` | error | Last line has no line ending | RFC 9116 s4 |
| SEC005 | `mixed-line-endings` | warning | File mixes CRLF and LF | RFC 9116 s4 |
| SEC006 | `invalid-line` | error | Line is not a field, comment or blank | RFC 9116 s4 |
| SEC007 | `empty-value` | error | Field has no value | RFC 9116 s2 |
| SEC008 | `missing-space-after-colon` | warning | No space after the colon | RFC 9116 s4 |
| SEC009 | `unknown-field` | warning | Field is not in the IANA registry | RFC 9116 s2.4 |
| SEC010 | `field-name-case` | info | Field name differs from registered case | RFC 9116 s2 |
| SEC011 | `missing-contact` | error | No Contact field | RFC 9116 s2.5.3 |
| SEC012 | `missing-expires` | error | No Expires field | RFC 9116 s2.5.5 |
| SEC013 | `duplicate-field` | error | Expires or Preferred-Languages repeated | RFC 9116 s2.5.5, s2.5.8 |
| SEC014 | `repeated-single-field` | warning | Bug-Bounty repeated (registry says single) | IANA registry |
| SEC015 | `invalid-expires` | error | Expires is not an RFC 3339 date-time | RFC 9116 s2.5.5 |
| SEC016 | `expired` | error | Expires is in the past | RFC 9116 s2.5.5 |
| SEC017 | `expires-soon` | warning | Expires is within `--warn-expiry-days` | tool option |
| SEC018 | `expires-too-far` | warning | Expires is more than a year ahead | RFC 9116 s2.5.5 |
| SEC019 | `invalid-uri` | error | Value is not a valid URI | RFC 9116 s2.5 |
| SEC020 | `insecure-uri` | error | Web URI does not use https:// | RFC 9116 s2.5 |
| SEC021 | `contact-not-uri` | error | Contact is a bare email or phone | RFC 9116 s2.5.3 |
| SEC022 | `unusual-contact-scheme` | warning | Contact is not mailto/tel/https | RFC 9116 s2.5.3 |
| SEC023 | `key-in-encryption` | error | Encryption contains a key itself | RFC 9116 s2.5.4 |
| SEC024 | `invalid-language-tag` | warning | Not a language tag like `en` or `bn-BD` | RFC 9116 s2.5.8 |
| SEC025 | `csaf-not-provider-metadata` | warning | CSAF is not a provider-metadata.json URL | CSAF 2.0 7.1.8 |
| SEC026 | `not-signed` | info | File is not OpenPGP signed | RFC 9116 s2.3 |
| SEC027 | `signature-not-verified` | info | Signature found but not verified | RFC 9116 s2.3 |
| SEC028 | `missing-canonical` | info | No Canonical field | RFC 9116 s2.5.2 |
| SEC029 | `missing-policy` | info | No Policy field | RFC 9116 s3.1 |
| SEC030 | `email-without-encryption` | info | Email contact but no Encryption link | RFC 9116 s2.5.3 |
| SEC031 | `malformed-signature` | error | OpenPGP cleartext framing broken | RFC 4880 s7 |
| SEC032 | `content-outside-signature` | error | Text outside the signed block | RFC 9116 s4 |
| SEC033 | `invalid-dash-escape` | error | Signed line starts with `-` but is not dash-escaped | RFC 4880 s7.1 |
| SEC034 | `canonical-mismatch` | warning | Retrieved URL is not listed in Canonical | RFC 9116 s2.5.2 |
| SEC035 | `fetch-failed` | error | File could not be retrieved | RFC 9116 s3 |
| SEC036 | `insecure-transport` | error | File served over plain HTTP | RFC 9116 s3 |
| SEC037 | `not-in-well-known` | error | Found only at `/security.txt` | RFC 9116 s3 |
| SEC038 | `redirect` | info | Request was redirected (same host) | RFC 9116 s5.2 |
| SEC039 | `cross-host-redirect` | warning | Redirected to another host (`www.` is ignored) | RFC 9116 s5.2 |
| SEC040 | `insecure-redirect` | error | Redirect goes through plain HTTP | RFC 9116 s3 |
| SEC041 | `invalid-content-type` | error | Content-Type is not text/plain | RFC 9116 s3 |
| SEC042 | `missing-charset` | warning | Content-Type has no charset | RFC 9116 s3 |
| SEC043 | `invalid-charset` | error | Content-Type charset is not utf-8 | RFC 9116 s3 |
| SEC044 | `file-too-large` | error | Response is larger than `--max-bytes` | tool limit |

Notes on interpretation:

- RFC 9116 says the file "MUST have a Content-Type of text/plain" with the charset set to
  utf-8. A **missing** charset is a warning (many servers omit it and clients usually cope),
  a **different** charset is an error.
- Field names are case-insensitive (RFC 9116 section 2), so `contact:` is accepted with an
  info note.
- The language tag check is a simplified RFC 5646 syntax check (2-3 letter primary subtag,
  then subtags), not a lookup in the language subtag registry.
- RFC 9116 does not cover CSAF. The CSAF rule follows CSAF 2.0 requirement 8 (section 7.1.8):
  the field points to a `provider-metadata.json` over HTTPS.

## Python API

```python
from security_txt_lint import check_url, lint_bytes, generate, SecurityTxtSpec, Severity

result = lint_bytes(open("security.txt", "rb").read(), warn_expiry_days=45)
result.passed(strict=True)  # bool
result.expires  # aware datetime or None
result.document.values("Contact")  # ["mailto:security@example.com", ...]
for f in result.findings:  # Finding(code, rule, severity, message, line)
    print(f.severity.value, f.code, f.message)

live = check_url("example.com")  # uses UrllibFetcher (HTTPS, cert verification)
live.final_url, live.redirects
```

`check_url(..., fetcher=...)` accepts any callable that takes a URL and returns an
`HttpResponse`, which is how the tests run without network access. `parse()` gives the raw
`SecurityTxt` and format findings; `check_document()` runs the semantic checks;
`generate(SecurityTxtSpec(...))` returns text or raises `GenerateError`.

## Examples

See [`examples/`](examples):

- [`security.txt`](examples/security.txt): a complete valid file.
- [`broken-security.txt`](examples/broken-security.txt): one file, many mistakes. Run
  `security-txt-lint check examples/broken-security.txt` to see the output.
- [`monitor-security-txt.yml`](examples/monitor-security-txt.yml): a weekly GitHub Actions
  job that fails when your live files break or are about to expire.
- [`check_in_ci.yml`](examples/check_in_ci.yml): lint the file committed in your repository on
  every pull request.
- [`library_usage.py`](examples/library_usage.py): the Python API.

## FAQ

**Does it verify the PGP signature?**
No. It detects OpenPGP cleartext-signed files (RFC 4880 section 7), checks the framing and
dash escaping, and lints the signed text. Verifying needs the right public key, and RFC 9116
says deciding whether that key is trusted is the researcher's job. Use
`gpg --verify security.txt` with a key you trust. Note: text outside the signed block is
reported and ignored, because an attacker could append it.

**Why is `/security.txt` without `/.well-known/` an error?**
RFC 9116 section 3: organizations MUST place the file under `/.well-known/`. The top-level
path is only allowed in addition, for backwards compatibility.

**Why a warning when Expires is more than a year away?**
Section 2.5.5 recommends less than a year, so stale contact data ages out. Use
`--ignore expires-too-far` if you disagree.

**The site redirects `example.com` to `www.example.com`. Is that bad?**
It is reported as info (`redirect`). Redirects to an unrelated host get a warning, and any
hop through plain HTTP is an error.

**Does it follow redirects to other schemes?**
No. Only `http` and `https` are followed (at most 5 hops), and TLS certificates are always
verified.

**Can I lint without network access?**
Yes, local files and stdin never touch the network. Use `--now` to make Expires checks
reproducible.

## Roadmap

Ideas, many of them good first issues (see [CONTRIBUTING.md](CONTRIBUTING.md)):

- SARIF output for GitHub code scanning.
- A reusable GitHub Action (`uses: saizul/security-txt-lint@v1`).
- Optional signature verification with a given key file (`--verify-with key.asc`) via `gpg`.
- `--ca-bundle` / `--insecure-skip-verify` style TLS options for internal sites.
- `check --from-file domains.txt` for large lists.
- `generate --from existing.txt --renew` to bump Expires on an existing file.
- Pre-commit hook definition.
- Markdown report output for pull request comments.

## Contributing

Bug reports with a sample file and the RFC section you think applies are very welcome.
Read [CONTRIBUTING.md](CONTRIBUTING.md) for setup and the list of starter issues, and
follow the [code of conduct](CODE_OF_CONDUCT.md). Security issues: see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © Saizul Amin
