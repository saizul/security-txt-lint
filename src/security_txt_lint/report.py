"""Text and JSON output."""

from __future__ import annotations

import json
from collections.abc import Sequence

from ._version import __version__
from .models import LintResult, Severity


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def format_text(
    results: Sequence[LintResult], *, strict: bool = False, verbose: bool = False
) -> str:
    """Human-readable report. Info findings are shown only with ``verbose``."""
    out: list[str] = []
    for result in results:
        status = "PASS" if result.passed(strict) else "FAIL"
        header = f"{status}  {result.target}"
        if result.source and result.source != result.target:
            header += f"  ({result.final_url or result.source})"
        out.append(header)
        if result.expires:
            out.append(f"      expires {result.expires.isoformat()}")
        shown = [f for f in result.findings if verbose or f.severity is not Severity.INFO]
        for f in shown:
            where = f"line {f.line}" if f.line is not None else ""
            out.append(f"  {f.severity.value:<7} {f.code} {f.rule:<26} {where:<9} {f.message}")
        counts = [
            _plural(result.errors, "error"),
            _plural(result.warnings, "warning"),
            _plural(result.infos, "note"),
        ]
        out.append("      " + ", ".join(counts))
        out.append("")
    if len(results) > 1:
        passed = sum(1 for r in results if r.passed(strict))
        out.append(f"{passed}/{len(results)} targets passed")
    return "\n".join(out).rstrip("\n") + "\n"


def format_json(results: Sequence[LintResult], *, strict: bool = False) -> str:
    payload = {
        "tool": "security-txt-lint",
        "version": __version__,
        "strict": strict,
        "passed": all(r.passed(strict) for r in results),
        "results": [r.to_dict(strict) for r in results],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
