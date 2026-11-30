# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-11-30

### Added

- `check` command (alias `lint`) for local files, stdin, URLs and domains, several per run, checked in parallel.
- HTTPS retrieval from `/.well-known/security.txt` with fallback to `/security.txt`, redirect recording, Content-Type and charset checks, size limit.
- Parsing of all IANA-registered fields (Acknowledgments, Bug-Bounty, Canonical, Contact, CSAF, Encryption, Expires, Hiring, Policy, Preferred-Languages) with line numbers.
- 44 rules with stable codes (`SEC001`-`SEC044`): required fields, duplicates, Expires format and age, URI schemes, HTTPS web URIs, Canonical mismatch, line endings, encoding, unknown fields, CSAF provider metadata.
- OpenPGP cleartext signature detection, unwrapping and dash-unescaping (no signature verification).
- `--warn-expiry-days`, `--strict`, `--ignore`, `--url`, `--now`, text and JSON output, exit codes 0/1/2/3.
- `generate` command that writes a linted, valid file from flags.
- `rules` command listing every rule.
- Typed Python API: `lint_bytes`, `check_url`, `parse`, `check_document`, `generate`.

[Unreleased]: https://github.com/saizul/security-txt-lint/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/saizul/security-txt-lint/releases/tag/v0.1.0
