## What does this change?

<!-- A short description and the issue it closes, e.g. "Closes #12". -->

## How was it tested?

<!-- New or updated tests, manual steps. -->

## Checklist

- [ ] `ruff check .` and `ruff format --check .` pass
- [ ] `mypy` passes
- [ ] `pytest` passes and new behaviour has tests
- [ ] No real network calls in tests (use `FakeFetcher` or the local test server)
- [ ] New checks cite the RFC 9116 / registry text they enforce
- [ ] README / CHANGELOG updated if user-facing
