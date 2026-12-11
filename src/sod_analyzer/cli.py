"""Command-line interface: ``sod-analyzer analyze`` and ``validate-ruleset``."""

import argparse
import os
import sys
from pathlib import Path

from sod_analyzer.engine import analyze
from sod_analyzer.loader import (
    ROLE_TCODES_FILE,
    USER_ROLES_FILE,
    USERS_FILE,
    load_access,
)
from sod_analyzer.models import RISK_ORDER, InputError
from sod_analyzer.report import summarize, write_csv
from sod_analyzer.ruleset import load_ruleset


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sod-analyzer",
        description="Detect segregation-of-duties conflicts in SAP access extracts.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    run = commands.add_parser("analyze", help="analyze access extracts against a ruleset")
    run.add_argument("--data", type=Path, required=True, help="directory with the CSV extracts")
    run.add_argument("--ruleset", type=Path, required=True, help="ruleset YAML file")
    run.add_argument("--out", type=Path, help="write findings to this CSV file")
    run.add_argument(
        "--fail-on",
        choices=[*RISK_ORDER, "none"],
        default="critical",
        help="exit 1 when a finding is at or above this risk (default: critical)",
    )
    run.add_argument("--include-inactive", action="store_true", help="also analyze inactive users")

    check = commands.add_parser("validate-ruleset", help="check that a ruleset file is valid")
    check.add_argument("file", type=Path, help="ruleset YAML file")
    return parser


def _same_file(first: Path, second: Path) -> bool:
    if first.resolve() == second.resolve():
        return True
    return first.exists() and second.exists() and os.path.samefile(first, second)


def _clobbers_input(out: Path, data_dir: Path, ruleset: Path) -> bool:
    inputs = [
        ruleset,
        *(data_dir / name for name in (USERS_FILE, USER_ROLES_FILE, ROLE_TCODES_FILE)),
    ]
    return any(_same_file(out, path) for path in inputs)


def _analyze(args: argparse.Namespace) -> int:
    if args.out is not None and _clobbers_input(args.out, args.data, args.ruleset):
        print(f"error: --out {args.out} would overwrite an input file", file=sys.stderr)
        return 2
    ruleset = load_ruleset(args.ruleset)
    data = load_access(args.data, include_inactive=args.include_inactive)
    for warning in data.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    findings = analyze(data, ruleset)
    print(summarize(findings, users_analyzed=len(data.users)), end="")
    if args.out is not None:
        write_csv(findings, args.out)
    if args.fail_on != "none":
        limit = RISK_ORDER[args.fail_on]
        if any(RISK_ORDER[finding.risk] <= limit for finding in findings):
            return 1
    return 0


def _validate(args: argparse.Namespace) -> int:
    ruleset = load_ruleset(args.file)
    print(
        f"OK: {len(ruleset.functions)} functions, {len(ruleset.rules)} rules, "
        f"{len(ruleset.critical_access)} critical access entries"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    handler = _analyze if args.command == "analyze" else _validate
    try:
        return handler(args)
    except (InputError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
    except Exception as exc:  # noqa: BLE001 - last-resort guard: never show a traceback
        print(f"error: unexpected failure: {type(exc).__name__}: {exc}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
