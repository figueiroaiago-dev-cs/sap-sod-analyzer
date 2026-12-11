"""End-to-end golden tests on the synthetic sample dataset."""

import csv
import subprocess
import sys
from collections import Counter
from pathlib import Path

from sod_analyzer.cli import main
from sod_analyzer.engine import analyze
from sod_analyzer.loader import load_access
from sod_analyzer.ruleset import load_ruleset

ROOT = Path(__file__).parents[1]
SAMPLE = ROOT / "data" / "sample"
RULES = ROOT / "rules" / "sap_ruleset.yaml"
GENERATOR = ROOT / "scripts" / "generate_sample_data.py"
GENERATED_FILES = ("users.csv", "user_roles.csv", "role_tcodes.csv", "expected_findings.csv")


def expected(include_inactive):
    with (SAMPLE / "expected_findings.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    return {
        (r["user_id"], r["rule_id"])
        for r in rows
        if include_inactive or r["include_inactive_only"] != "true"
    }


def test_sample_produces_exactly_expected_findings():
    found = analyze(load_access(SAMPLE), load_ruleset(RULES))
    assert {(f.user_id, f.rule_id) for f in found} == expected(False)
    assert Counter(f.risk for f in found) == {"critical": 11, "high": 5, "medium": 1}


def test_sample_with_inactive_users():
    found = analyze(load_access(SAMPLE, include_inactive=True), load_ruleset(RULES))
    assert {(f.user_id, f.rule_id) for f in found} == expected(True)
    assert len(found) == 19


def test_sample_counts_and_warning():
    data = load_access(SAMPLE)
    assert len(data.users) == 43
    assert any("Z_LEGACY_EMPTY" in w for w in data.warnings)


def test_cli_end_to_end(capsys):
    assert main(["analyze", "--data", str(SAMPLE), "--ruleset", str(RULES)]) == 1
    out = capsys.readouterr().out
    assert "Users analyzed: 43" in out and "Total findings: 17" in out


def test_generator_is_deterministic(tmp_path):
    subprocess.run([sys.executable, str(GENERATOR), "--out", str(tmp_path)], check=True)
    for name in GENERATED_FILES:
        assert (tmp_path / name).read_bytes() == (SAMPLE / name).read_bytes(), name
