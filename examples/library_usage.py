"""Use security-txt-lint from Python."""

from datetime import UTC, datetime, timedelta

from security_txt_lint import SecurityTxtSpec, Severity, check_url, generate, lint_bytes

# 1. Lint text you already have.
with open("examples/security.txt", "rb") as fh:
    result = lint_bytes(fh.read(), target="examples/security.txt")
for finding in result.findings:
    if finding.severity is not Severity.INFO:
        print(finding.severity.value, finding.code, finding.rule, finding.line, finding.message)
print("passed:", result.passed(strict=True))

# 2. Fetch and lint a live domain (HTTPS, /.well-known/ first, then /security.txt).
live = check_url("example.com", warn_expiry_days=45)
print(live.final_url, live.errors, "errors")

# 3. Generate a new file. Raises GenerateError if the result would be invalid.
text = generate(
    SecurityTxtSpec(
        contact=["security@example.com"],
        expires=datetime.now(UTC) + timedelta(days=180),
        policy=["https://example.com/security/policy"],
        canonical=["https://example.com/.well-known/security.txt"],
        preferred_languages=["en", "bn"],
    )
)
print(text)
