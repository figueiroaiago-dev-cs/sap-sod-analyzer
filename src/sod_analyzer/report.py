"""Terminal summary and CSV export of findings."""

import csv
import unicodedata
from collections import Counter
from dataclasses import fields, replace
from pathlib import Path

from sod_analyzer.models import RISK_ORDER, Finding

CSV_COLUMNS: tuple[str, ...] = tuple(f.name for f in fields(Finding))

TOP_USERS_LIMIT = 10
_FORMULA_TRIGGERS = ("=", "+", "-", "@", "\t", "\r")


def _function_label(function: str, tcodes: tuple[str, ...]) -> str:
    return f"{function} ({', '.join(tcodes)})"


def _critical_line(finding: Finding) -> str:
    label = _function_label(finding.function_a, finding.tcodes_a)
    if finding.function_b:
        label += " x " + _function_label(finding.function_b, finding.tcodes_b)
    return f"  [{finding.rule_id}] {finding.user_id} ({finding.department}): {label}"


def _printable(value: str) -> str:
    """Replace control characters with ``?`` so values cannot drive the terminal (CWE-150)."""
    return "".join("?" if unicodedata.category(c) == "Cc" else c for c in value)


def _printable_finding(finding: Finding) -> Finding:
    changes = {}
    for field in fields(finding):
        value = getattr(finding, field.name)
        if isinstance(value, str):
            changes[field.name] = _printable(value)
        elif isinstance(value, tuple):
            changes[field.name] = tuple(_printable(item) for item in value)
    return replace(finding, **changes)


def summarize(findings: list[Finding], users_analyzed: int) -> str:
    """Build the terminal summary for ``findings``; control characters become ``?``."""
    findings = [_printable_finding(f) for f in findings]
    by_risk = Counter(f.risk for f in findings)
    lines = [
        f"Users analyzed: {users_analyzed}",
        f"Total findings: {len(findings)}",
        *(f"  {risk}: {by_risk[risk]}" for risk in RISK_ORDER),
    ]
    if not findings:
        return "\n".join(lines) + "\n"

    by_process = Counter(f.process for f in findings)
    lines += ["", "By process:"]
    lines += [
        f"  {process}: {count}"
        for process, count in sorted(by_process.items(), key=lambda i: (-i[1], i[0]))
    ]

    by_user = Counter(f.user_id for f in findings)
    department = {}
    for finding in findings:
        department.setdefault(finding.user_id, finding.department)
    top_users = sorted(by_user.items(), key=lambda i: (-i[1], i[0]))[:TOP_USERS_LIMIT]
    lines.append("Top users:")
    for user_id, count in top_users:
        noun = "finding" if count == 1 else "findings"
        lines.append(f"  {user_id}  {department[user_id]}  {count} {noun}")

    critical = [f for f in findings if f.risk == "critical"]
    if critical:
        lines.append("Critical findings:")
        lines += [_critical_line(f) for f in critical]
    return "\n".join(lines) + "\n"


def _neutralise(value: str) -> str:
    """Prefix ``'`` when a spreadsheet could read ``value`` as a formula (CWE-1236)."""
    stripped = value.lstrip(" \n")
    if stripped.startswith(_FORMULA_TRIGGERS):
        return "'" + value
    return value


def _cell(value: object) -> str:
    if isinstance(value, tuple):
        value = ";".join(value)
    return _neutralise(str(value))


def write_csv(findings: list[Finding], path: Path) -> None:
    """Write ``findings`` to ``path`` as UTF-8 CSV; ``OSError`` propagates."""
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(CSV_COLUMNS)
        for finding in findings:
            writer.writerow(_cell(getattr(finding, name)) for name in CSV_COLUMNS)
