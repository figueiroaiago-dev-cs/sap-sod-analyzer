"""The shipped SAP ruleset must load and match the documented matrix."""

from collections import Counter
from pathlib import Path

from sod_analyzer.ruleset import load_ruleset

RULESET = Path(__file__).parents[1] / "rules" / "sap_ruleset.yaml"


def test_sap_ruleset_is_valid_and_complete():
    rs = load_ruleset(RULESET)
    assert len(rs.functions) == 51
    assert len(rs.rules) == 46
    assert len(rs.critical_access) == 7


def test_rule_counts_per_process():
    rs = load_ruleset(RULESET)
    counts = Counter(r.id.split("-")[0] for r in rs.rules)
    assert counts == {"P2P": 11, "O2C": 9, "INV": 5, "PP": 7, "FI": 5, "AA": 3, "HR": 2, "IT": 4}


def test_critical_access_allowed_departments():
    ca = {c.id: c for c in load_ruleset(RULESET).critical_access}
    assert ca["CA-01"].allowed_departments == frozenset()
    assert ca["CA-05"].allowed_departments == frozenset({"IT_ACCESS"})
    assert ca["CA-07"].allowed_departments == frozenset({"FINANCE"})
