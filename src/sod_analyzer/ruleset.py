"""Load and validate the SoD ruleset from a YAML file."""

from pathlib import Path
from typing import Any

import yaml

from sod_analyzer.models import (
    RISK_ORDER,
    CriticalAccess,
    Function,
    InputError,
    Rule,
    Ruleset,
)


def load_ruleset(path: Path) -> Ruleset:
    """Parse ``path`` into a validated Ruleset; raise InputError on any defect."""
    name = str(path)
    data = _read_yaml(path, name)

    def fail(reason: str) -> InputError:
        return InputError(f"{name}: {reason}")

    if not isinstance(data, dict):
        raise fail("top level must be a mapping")
    for key in ("functions", "rules"):
        if not isinstance(data.get(key), list):
            raise fail(f"'{key}' is required and must be a list")
    critical_raw = data.get("critical_access", [])
    if critical_raw is None:
        critical_raw = []
    if not isinstance(critical_raw, list):
        raise fail("'critical_access' must be a list")

    functions: dict[str, Function] = {}
    for item in data["functions"]:
        entry = _mapping(item, "function", fail)
        fid = _text(entry, "id", "function", fail)
        if fid in functions:
            raise fail(f"duplicate function id '{fid}'")
        tcodes = _tcodes(entry, f"function '{fid}'", fail)
        if not tcodes:
            raise fail(f"function '{fid}' has no tcodes")
        functions[fid] = Function(
            id=fid,
            name=_text(entry, "name", f"function '{fid}'", fail),
            process=_text(entry, "process", f"function '{fid}'", fail),
            tcodes=tcodes,
        )

    rules: list[Rule] = []
    seen_rules: set[str] = set()
    for item in data["rules"]:
        entry = _mapping(item, "rule", fail)
        rid = _text(entry, "id", "rule", fail)
        if rid in seen_rules:
            raise fail(f"duplicate rule id '{rid}'")
        seen_rules.add(rid)
        ctx = f"rule '{rid}'"
        func_a = _text(entry, "function_a", ctx, fail)
        func_b = _text(entry, "function_b", ctx, fail)
        for ref in (func_a, func_b):
            if ref not in functions:
                raise fail(f"{ctx} references unknown function '{ref}'")
        if functions[func_a].tcodes & functions[func_b].tcodes:
            raise fail(f"{ctx}: functions '{func_a}' and '{func_b}' share a tcode")
        rules.append(
            Rule(
                id=rid,
                function_a=func_a,
                function_b=func_b,
                risk=_risk(entry, ctx, fail),
                description=_text(entry, "description", ctx, fail),
            )
        )

    critical: list[CriticalAccess] = []
    seen_critical: set[str] = set()
    for item in critical_raw:
        entry = _mapping(item, "critical_access entry", fail)
        cid = _text(entry, "id", "critical_access entry", fail)
        if cid in seen_critical:
            raise fail(f"duplicate critical_access id '{cid}'")
        seen_critical.add(cid)
        ctx = f"critical_access '{cid}'"
        tcodes = _tcodes(entry, ctx, fail)
        if not tcodes:
            raise fail(f"{ctx} has no tcodes")
        critical.append(
            CriticalAccess(
                id=cid,
                name=_text(entry, "name", ctx, fail),
                tcodes=tcodes,
                risk=_risk(entry, ctx, fail),
                allowed_departments=_tcodes(
                    entry, ctx, fail, key="allowed_departments", required=False
                ),
            )
        )

    return Ruleset(functions=functions, rules=tuple(rules), critical_access=tuple(critical))


def _read_yaml(path: Path, name: str) -> Any:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise InputError(f"{name}: cannot read file ({exc.__class__.__name__}: {exc})") from exc
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f"{mark.line + 1}: " if mark is not None else ""
        problem = getattr(exc, "problem", None) or str(exc)
        raise InputError(f"{name}:{where or ' '}invalid YAML ({problem})") from exc
    except (ValueError, RecursionError) as exc:
        reason = str(exc) if isinstance(exc, ValueError) else "maximum recursion depth exceeded"
        raise InputError(
            f"{name}: invalid YAML ({exc.__class__.__name__}: {reason})"
        ) from exc


def _mapping(item: Any, what: str, fail) -> dict:
    if not isinstance(item, dict):
        raise fail(f"each {what} must be a mapping")
    return item


def _text(entry: dict, key: str, ctx: str, fail) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value.strip():
        raise fail(f"{ctx}: '{key}' is required and must be a non-empty string")
    return value.strip()


def _risk(entry: dict, ctx: str, fail) -> str:
    risk = _text(entry, "risk", ctx, fail)
    if risk not in RISK_ORDER:
        raise fail(f"{ctx}: invalid risk '{risk}' (expected one of {', '.join(RISK_ORDER)})")
    return risk


def _tcodes(
    entry: dict, ctx: str, fail, key: str | None = None, required: bool = True
) -> frozenset[str]:
    key = key or "tcodes"
    value = entry.get(key)
    if value is None and not required:
        return frozenset()
    if not isinstance(value, list):
        raise fail(f"{ctx}: '{key}' must be a list")
    out = set()
    for code in value:
        if not isinstance(code, str) or not code.strip():
            raise fail(f"{ctx}: '{key}' must contain only non-empty strings")
        out.add(code.strip().upper())
    return frozenset(out)
