"""Detection engine: SoD conflicts and critical access from access data."""

from sod_analyzer.models import (
    RISK_ORDER,
    AccessData,
    Finding,
    Ruleset,
)

CRITICAL_ACCESS_PROCESS = "CRITICAL_ACCESS"


def _held(
    user_access: dict[str, frozenset[str]], tcodes: frozenset[str]
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return the user's sorted tcodes within ``tcodes`` and the roles granting them."""
    held = sorted(tcodes & user_access.keys())
    roles = sorted({role for tcode in held for role in user_access[tcode]})
    return tuple(held), tuple(roles)


def analyze(data: AccessData, ruleset: Ruleset) -> list[Finding]:
    """Detect SoD conflicts and critical access, sorted by risk, user and rule."""
    findings: list[Finding] = []
    for user_id, user in data.users.items():
        user_access = data.access.get(user_id, {})
        if not user_access:
            continue

        for rule in ruleset.rules:
            func_a = ruleset.functions[rule.function_a]
            func_b = ruleset.functions[rule.function_b]
            tcodes_a, roles_a = _held(user_access, func_a.tcodes)
            tcodes_b, roles_b = _held(user_access, func_b.tcodes)
            if tcodes_a and tcodes_b:
                findings.append(
                    Finding(
                        finding_type="sod",
                        user_id=user_id,
                        department=user.department,
                        rule_id=rule.id,
                        process=func_a.process,
                        risk=rule.risk,
                        function_a=func_a.name,
                        tcodes_a=tcodes_a,
                        roles_a=roles_a,
                        function_b=func_b.name,
                        tcodes_b=tcodes_b,
                        roles_b=roles_b,
                        description=rule.description,
                    )
                )

        department = user.department.strip().upper()
        for access in ruleset.critical_access:
            if department in access.allowed_departments:
                continue
            tcodes, roles = _held(user_access, access.tcodes)
            if tcodes:
                findings.append(
                    Finding(
                        finding_type="critical_access",
                        user_id=user_id,
                        department=user.department,
                        rule_id=access.id,
                        process=CRITICAL_ACCESS_PROCESS,
                        risk=access.risk,
                        function_a=access.name,
                        tcodes_a=tcodes,
                        roles_a=roles,
                        function_b="",
                        tcodes_b=(),
                        roles_b=(),
                        description=access.name,
                    )
                )

    findings.sort(key=lambda f: (RISK_ORDER[f.risk], f.user_id, f.rule_id))
    return findings
