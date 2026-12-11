"""Tests for the detection engine."""

import pytest

from sod_analyzer.engine import analyze
from sod_analyzer.models import AccessData, Ruleset, User
from sod_analyzer.ruleset import load_ruleset


@pytest.fixture
def rs(mini_ruleset_path) -> Ruleset:
    return load_ruleset(mini_ruleset_path)


def make(spec: dict[str, tuple[str, dict[str, set[str]]]]) -> AccessData:
    """Build AccessData in memory: user_id -> (department, {tcode: {role_ids}})."""
    users = {
        uid: User(uid, f"User {uid}", dept, "Analyst", "active")
        for uid, (dept, _) in spec.items()
    }
    access = {
        uid: {tcode: frozenset(roles) for tcode, roles in tcodes.items()}
        for uid, (_, tcodes) in spec.items()
    }
    return AccessData(users=users, access=access, warnings=())


def test_no_conflict_returns_empty(rs):
    data = make({"U1": ("PURCHASING", {"ME21N": {"R_BUY"}})})
    assert analyze(data, rs) == []


def test_single_sod_conflict(rs):
    data = make({"U1": ("PURCHASING", {"ME21N": {"R_BUY"}, "MIRO": {"R_AP"}})})
    [f] = analyze(data, rs)
    assert (f.finding_type, f.user_id, f.rule_id, f.risk, f.process) == (
        "sod", "U1", "P2P-06", "critical", "P2P",
    )
    assert f.department == "PURCHASING"
    assert f.description == "Purchase and billing without review"
    assert (f.function_a, f.tcodes_a, f.roles_a) == (
        "Create purchase order", ("ME21N",), ("R_BUY",),
    )
    assert (f.function_b, f.tcodes_b, f.roles_b) == (
        "Post vendor invoice", ("MIRO",), ("R_AP",),
    )


def test_conflict_inside_single_role(rs):
    data = make({"U1": ("PURCHASING", {"ME21N": {"R_ALL"}, "MIRO": {"R_ALL"}})})
    [f] = analyze(data, rs)
    assert f.rule_id == "P2P-06"
    assert f.roles_a == f.roles_b == ("R_ALL",)


def test_one_finding_per_user_and_rule(rs):
    data = make(
        {
            "U1": (
                "PURCHASING",
                {
                    "ME21N": {"R_BUY"},
                    "ME22N": {"R_BUY2"},
                    "MIRO": {"R_AP"},
                    "FB60": {"R_AP"},
                },
            )
        }
    )
    [f] = analyze(data, rs)
    assert f.rule_id == "P2P-06"
    assert f.tcodes_a == ("ME21N", "ME22N")
    assert f.roles_a == ("R_BUY", "R_BUY2")
    assert f.tcodes_b == ("FB60", "MIRO")
    assert f.roles_b == ("R_AP",)


def test_multiple_rules_same_user(rs):
    data = make(
        {"U1": ("FINANCE", {"ME21N": {"R1"}, "MIRO": {"R2"}, "F110": {"R3"}})}
    )
    assert {f.rule_id for f in analyze(data, rs)} == {"P2P-06", "P2P-08"}


def test_critical_access_without_allowed_department(rs):
    [f] = analyze(make({"U1": ("SALES", {"SE16N": {"R_TAB"}})}), rs)
    assert (f.finding_type, f.rule_id, f.process, f.function_b, f.tcodes_b) == (
        "critical_access", "CA-01", "CRITICAL_ACCESS", "", (),
    )
    assert f.risk == "critical"
    assert f.function_a == f.description == "Direct table maintenance"
    assert (f.tcodes_a, f.roles_a, f.roles_b) == (("SE16N",), ("R_TAB",), ())


def test_critical_access_allowed_department_is_not_flagged(rs):
    data = make({"U1": ("IT_ACCESS", {"SU01": {"R_USR"}})})
    assert analyze(data, rs) == []


def test_critical_access_other_department_is_flagged(rs):
    [f] = analyze(make({"U1": ("SALES", {"SU01": {"R_USR"}})}), rs)
    assert (f.finding_type, f.rule_id, f.risk) == ("critical_access", "CA-05", "high")


def test_user_without_access_yields_nothing(rs):
    data = make({"U1": ("SALES", {})})
    assert analyze(AccessData(data.users, {}, ()), rs) == []
    assert analyze(data, rs) == []


def test_sorted_by_risk_then_user_then_rule(rs):
    # U1 sorts before U2 by user_id, but U2 holds the critical finding.
    data = make(
        {
            "U1": ("FINANCE", {"MIRO": {"R1"}, "F110": {"R2"}}),
            "U2": ("PURCHASING", {"ME21N": {"R3"}, "MIRO": {"R4"}}),
        }
    )
    got = [(f.user_id, f.rule_id) for f in analyze(data, rs)]
    assert got == [("U2", "P2P-06"), ("U1", "P2P-08")]


def test_same_risk_ties_break_on_rule_id(rs):
    data = make(
        {"U1": ("PURCHASING", {"ME21N": {"R1"}, "MIRO": {"R2"}, "SE16N": {"R3"}})}
    )
    assert [f.rule_id for f in analyze(data, rs)] == ["CA-01", "P2P-06"]
