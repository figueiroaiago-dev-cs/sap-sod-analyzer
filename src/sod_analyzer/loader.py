"""Load and validate the three access CSV extracts (users, user roles, role tcodes)."""

import csv
from pathlib import Path

from sod_analyzer.models import AccessData, InputError, User

USERS_FILE = "users.csv"
USER_ROLES_FILE = "user_roles.csv"
ROLE_TCODES_FILE = "role_tcodes.csv"

_USER_COLUMNS = ("user_id", "name", "department", "job_title", "status")
_USER_ROLE_COLUMNS = ("user_id", "role_id")
_ROLE_TCODE_COLUMNS = ("role_id", "tcode")
_STATUSES = ("active", "inactive")

Row = tuple[int, dict[str, str]]


def load_access(data_dir: Path, include_inactive: bool = False) -> AccessData:
    """Read the extracts in ``data_dir``; raise InputError on any defect."""
    warnings: list[str] = []

    all_users: dict[str, User] = {}
    for line, row in _read_rows(data_dir / USERS_FILE, USERS_FILE, _USER_COLUMNS):
        user_id = _required(row, "user_id", USERS_FILE, line)
        if user_id in all_users:
            raise _error(USERS_FILE, line, f"duplicate user_id '{user_id}'")
        status = row["status"].lower()
        if status not in _STATUSES:
            raise _error(
                USERS_FILE,
                line,
                f"invalid status '{row['status']}' (expected one of {', '.join(_STATUSES)})",
            )
        all_users[user_id] = User(
            user_id=user_id,
            name=row["name"],
            department=row["department"].upper(),
            job_title=row["job_title"],
            status=status,
        )
    users = {
        uid: user for uid, user in all_users.items() if include_inactive or user.status == "active"
    }
    if not users:
        if all_users:
            warnings.append(
                "no users loaded: every user in users.csv is inactive "
                "(use --include-inactive to analyze them)"
            )
        else:
            warnings.append("no users loaded: users.csv has no data rows")

    assigned: dict[str, list[str]] = {uid: [] for uid in users}
    seen_assignments: set[tuple[str, str]] = set()
    duplicate_assignments = 0
    for line, row in _read_rows(data_dir / USER_ROLES_FILE, USER_ROLES_FILE, _USER_ROLE_COLUMNS):
        user_id = _required(row, "user_id", USER_ROLES_FILE, line)
        role_id = _required(row, "role_id", USER_ROLES_FILE, line)
        if user_id not in all_users:
            raise _error(USER_ROLES_FILE, line, f"unknown user '{user_id}'")
        if (user_id, role_id) in seen_assignments:
            duplicate_assignments += 1
            continue
        seen_assignments.add((user_id, role_id))
        if user_id in assigned:
            assigned[user_id].append(role_id)
    if duplicate_assignments:
        warnings.append(f"{USER_ROLES_FILE}: {duplicate_assignments} duplicate row(s) ignored")

    role_tcodes: dict[str, set[str]] = {}
    seen_pairs: set[tuple[str, str]] = set()
    duplicate_pairs = 0
    for line, row in _read_rows(data_dir / ROLE_TCODES_FILE, ROLE_TCODES_FILE, _ROLE_TCODE_COLUMNS):
        tcode = row["tcode"].upper()
        if not tcode:
            continue
        role_id = _required(row, "role_id", ROLE_TCODES_FILE, line)
        if (role_id, tcode) in seen_pairs:
            duplicate_pairs += 1
            continue
        seen_pairs.add((role_id, tcode))
        role_tcodes.setdefault(role_id, set()).add(tcode)
    if duplicate_pairs:
        warnings.append(f"{ROLE_TCODES_FILE}: {duplicate_pairs} duplicate row(s) ignored")
    if not seen_pairs:
        warnings.append(f"{ROLE_TCODES_FILE} has no valid rows: no tcodes could be resolved")

    access: dict[str, dict[str, frozenset[str]]] = {}
    roles_without_tcodes: set[str] = set()
    for user_id, roles in assigned.items():
        by_tcode: dict[str, set[str]] = {}
        for role_id in roles:
            if role_id not in role_tcodes:
                roles_without_tcodes.add(role_id)
                continue
            for tcode in role_tcodes[role_id]:
                by_tcode.setdefault(tcode, set()).add(role_id)
        access[user_id] = {tcode: frozenset(ids) for tcode, ids in by_tcode.items()}
    if users and not any(access.values()):
        warnings.append(
            "no analyzed user holds any transaction; "
            f"check {USER_ROLES_FILE} and {ROLE_TCODES_FILE}"
        )
    if roles_without_tcodes:
        warnings.append(
            f"roles assigned to users but absent from {ROLE_TCODES_FILE}: "
            + ", ".join(sorted(roles_without_tcodes))
        )

    return AccessData(users=users, access=access, warnings=tuple(warnings))


def _error(name: str, line: int | None, reason: str) -> InputError:
    where = f"{name}:{line}" if line is not None else name
    return InputError(f"{where}: {reason}")


def _required(row: dict[str, str], column: str, name: str, line: int) -> str:
    value = row[column]
    if not value:
        raise _error(name, line, f"'{column}' must not be empty")
    return value


def _read_rows(path: Path, name: str, columns: tuple[str, ...]) -> list[Row]:
    """Return (line, stripped row) pairs; blank lines are skipped, the header is line 1."""
    rows: list[Row] = []
    try:
        with path.open(encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle, strict=True)
            header = [field.strip() for field in reader.fieldnames or []]
            missing = [column for column in columns if column not in header]
            if missing:
                found = ",".join(reader.fieldnames or [])
                raise _error(
                    name,
                    1,
                    f"missing columns {', '.join(missing)} (found header '{found}'; "
                    "expected comma-separated)",
                )
            for position, column in enumerate(header):
                if column in header[:position]:
                    raise _error(name, 1, f"duplicate column '{column}'")
            reader.fieldnames = header
            for raw in reader:
                if None in raw:
                    raise _error(name, reader.line_num, "unexpected extra fields in row")
                present = [value for value in raw.values() if value is not None]
                row = {column: (raw[column] or "").strip() for column in columns}
                if len(present) < len(header) and any(value.strip() for value in present):
                    raise _error(
                        name,
                        reader.line_num,
                        f"missing fields (expected {len(header)}, got {len(present)})",
                    )
                if any(row.values()):
                    rows.append((reader.line_num, row))
    except (OSError, UnicodeDecodeError) as exc:
        raise _error(name, None, f"cannot read file ({exc.__class__.__name__}: {exc})") from exc
    except csv.Error as exc:
        raise _error(name, None, f"invalid CSV ({exc})") from exc
    return rows
