"""Shared test fixtures."""

import csv
from pathlib import Path

import pytest

MINI_RULESET_YAML = """\
version: 1
functions:
  - {id: PO_CREATE, name: Create purchase order, process: P2P, tcodes: [ME21N, ME22N]}
  - {id: INVOICE_POST, name: Post vendor invoice, process: P2P, tcodes: [MIRO, FB60]}
  - {id: PAYMENT_RUN, name: Execute payment, process: P2P, tcodes: [F110]}
rules:
  - {id: P2P-06, function_a: PO_CREATE, function_b: INVOICE_POST, risk: critical, description: Purchase and billing without review}
  - {id: P2P-08, function_a: INVOICE_POST, function_b: PAYMENT_RUN, risk: high, description: End-to-end improper payment}
critical_access:
  - {id: CA-01, name: Direct table maintenance, tcodes: [SE16N, SM30], risk: critical, allowed_departments: []}
  - {id: CA-05, name: User maintenance, tcodes: [SU01], risk: high, allowed_departments: [it_access]}
"""


@pytest.fixture
def mini_ruleset_path(tmp_path: Path) -> Path:
    path = tmp_path / "ruleset.yaml"
    path.write_text(MINI_RULESET_YAML, encoding="utf-8")
    return path


def write_access_csvs(
    dir: Path,
    users: list[tuple],
    user_roles: list[tuple],
    role_tcodes: list[tuple],
) -> Path:
    """Write users.csv, user_roles.csv and role_tcodes.csv into ``dir`` and return it."""
    files = {
        "users.csv": (("user_id", "name", "department", "job_title", "status"), users),
        "user_roles.csv": (("user_id", "role_id"), user_roles),
        "role_tcodes.csv": (("role_id", "tcode"), role_tcodes),
    }
    for filename, (header, rows) in files.items():
        with (dir / filename).open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle, lineterminator="\n")
            writer.writerow(header)
            writer.writerows(rows)
    return dir
