"""Shared test fixtures."""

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
