# Security policy

## Supported versions

Security fixes are released for the latest minor version.

| Version | Supported |
| ------- | --------- |
| 0.1.x   | yes       |

## Reporting a vulnerability

Please do not open a public issue for security problems.

Use GitHub private vulnerability reporting instead: open the repository's
**Security** tab and choose **Report a vulnerability**
(https://github.com/saizul/security-txt-lint/security/advisories/new).

Include the version, the command you ran, a sample file or URL and the impact you
expect. You can expect an initial reply within 5 working days. Once a fix is ready it
is released and credited in the changelog unless you prefer to stay anonymous.

## Security model in short

- The tool only sends `GET` requests to the targets you name. It follows at most 5
  redirects, only to `http` and `https` URLs, and always verifies TLS certificates.
- Responses are read up to `--max-bytes` (256 KiB by default); larger files are
  truncated and reported.
- Fetched content is parsed as text and never executed.
- OpenPGP signatures are **not** verified. A file that "looks signed" is not proof of
  authenticity; verify it with `gpg` and a key you trust.
- `generate` never overwrites a file unless you pass `--force`.
