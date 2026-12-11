"""Domain models shared across the analyzer."""

from dataclasses import dataclass

RISK_ORDER: dict[str, int] = {"critical": 0, "high": 1, "medium": 2}


class InputError(Exception):
    """Raised for any invalid input file; message is '<file>:<line>: <reason>'."""


@dataclass(frozen=True)
class User:
    user_id: str
    name: str
    department: str
    job_title: str
    status: str


@dataclass(frozen=True)
class Function:
    id: str
    name: str
    process: str
    tcodes: frozenset[str]


@dataclass(frozen=True)
class Rule:
    id: str
    function_a: str  # Function id
    function_b: str  # Function id
    risk: str
    description: str


@dataclass(frozen=True)
class CriticalAccess:
    id: str
    name: str
    tcodes: frozenset[str]
    risk: str
    allowed_departments: frozenset[str]


@dataclass(frozen=True)
class Ruleset:
    functions: dict[str, Function]
    rules: tuple[Rule, ...]
    critical_access: tuple[CriticalAccess, ...]


@dataclass(frozen=True)
class AccessData:
    users: dict[str, User]
    access: dict[str, dict[str, frozenset[str]]]  # user_id -> tcode -> role_ids
    warnings: tuple[str, ...]


@dataclass(frozen=True)
class Finding:
    finding_type: str  # "sod" | "critical_access"
    user_id: str
    department: str
    rule_id: str
    process: str
    risk: str
    function_a: str
    tcodes_a: tuple[str, ...]
    roles_a: tuple[str, ...]
    function_b: str
    tcodes_b: tuple[str, ...]
    roles_b: tuple[str, ...]
    description: str
