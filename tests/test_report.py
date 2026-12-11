"""Tests for the terminal summary and CSV export."""

import csv
import unicodedata
from dataclasses import fields, replace
from pathlib import Path

import pytest

from sod_analyzer.models import Finding
from sod_analyzer.report import CSV_COLUMNS, summarize, write_csv


def make_finding(**overrides) -> Finding:
    base = Finding(
        finding_type="sod",
        user_id="U001",
        department="PURCHASING",
        rule_id="P2P-06",
        process="P2P",
        risk="critical",
        function_a="Create purchase order",
        tcodes_a=("ME21N", "ME22N"),
        roles_a=("R_BUY",),
        function_b="Post vendor invoice",
        tcodes_b=("FB60", "MIRO"),
        roles_b=("R_AP",),
        description="Purchase and billing without review",
    )
    return replace(base, **overrides)


@pytest.fixture
def findings() -> list[Finding]:
    return [
        make_finding(user_id="U901"),
        make_finding(
            user_id="U902",
            department="FINANCE",
            rule_id="P2P-07",
            process="P2P",
            description="Another critical conflict",
        ),
        make_finding(
            user_id="U903",
            department="SALES",
            finding_type="critical_access",
            rule_id="CA-01",
            process="CRITICAL_ACCESS",
            risk="high",
            function_a="Direct table maintenance",
            tcodes_a=("SE16N", "SM30"),
            roles_a=("R_BASIS",),
            function_b="",
            tcodes_b=(),
            roles_b=(),
            description="Direct table maintenance",
        ),
    ]


def read_rows(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def test_csv_columns_follow_finding_field_order():
    assert CSV_COLUMNS == tuple(f.name for f in fields(Finding))
    assert len(CSV_COLUMNS) == 13


def test_summary_totals(findings):
    out = summarize(findings, users_analyzed=43)
    assert "Users analyzed: 43" in out
    assert "Total findings: 3" in out
    assert "  critical: 2" in out
    assert "  high: 1" in out
    assert "  medium: 0" in out


def test_summary_by_process_sorted_by_count_then_name(findings):
    extra = make_finding(user_id="U904", process="AAA")
    out = summarize([*findings, extra], users_analyzed=4)
    section = out.split("By process:\n")[1].split("Top users:")[0]
    assert section.splitlines() == [
        "  P2P: 2",
        "  AAA: 1",
        "  CRITICAL_ACCESS: 1",
    ]


def test_summary_top_users_count_singular_plural_and_tiebreak():
    findings = [
        make_finding(user_id="U904", department="FINANCE", rule_id="R1"),
        make_finding(user_id="U904", department="FINANCE", rule_id="R2"),
        make_finding(user_id="U902", department="SALES", rule_id="R3"),
        make_finding(user_id="U901", department="PURCHASING", rule_id="R4"),
    ]
    out = summarize(findings, users_analyzed=9)
    section = out.split("Top users:\n")[1].split("Critical findings:")[0]
    assert section.splitlines() == [
        "  U904  FINANCE  2 findings",
        "  U901  PURCHASING  1 finding",
        "  U902  SALES  1 finding",
    ]


def test_summary_top_users_capped_at_ten():
    findings = [make_finding(user_id=f"U{i:03d}") for i in range(12)]
    out = summarize(findings, users_analyzed=12)
    section = out.split("Top users:\n")[1].split("Critical findings:")[0]
    assert len(section.splitlines()) == 10


def test_summary_lists_critical_findings_only(findings):
    out = summarize(findings, users_analyzed=3)
    section = out.split("Critical findings:\n")[1]
    assert (
        "  [P2P-06] U901 (PURCHASING): Create purchase order (ME21N, ME22N)"
        " x Post vendor invoice (FB60, MIRO)"
    ) in section
    assert "U902" in section
    assert "U903" not in section


def test_summary_critical_access_line_has_no_second_function():
    ca = make_finding(
        user_id="U903",
        department="SALES",
        finding_type="critical_access",
        rule_id="CA-01",
        process="CRITICAL_ACCESS",
        function_a="Direct table maintenance",
        tcodes_a=("SE16N", "SM30"),
        function_b="",
        tcodes_b=(),
        roles_b=(),
    )
    out = summarize([ca], users_analyzed=1)
    assert out.rstrip("\n").splitlines()[-1] == (
        "  [CA-01] U903 (SALES): Direct table maintenance (SE16N, SM30)"
    )


def test_summary_with_no_findings():
    out = summarize([], users_analyzed=5)
    assert out.splitlines() == [
        "Users analyzed: 5",
        "Total findings: 0",
        "  critical: 0",
        "  high: 0",
        "  medium: 0",
    ]
    assert "Critical findings" not in out
    assert "By process" not in out
    assert "Top users" not in out


def test_summary_omits_critical_section_without_critical_findings():
    out = summarize([make_finding(risk="high")], users_analyzed=1)
    assert "Critical findings" not in out
    assert "Top users:" in out


def test_csv_header_and_rows(tmp_path, findings):
    write_csv(findings, tmp_path / "out.csv")
    rows = read_rows(tmp_path / "out.csv")
    assert tuple(rows[0].keys()) == CSV_COLUMNS
    assert rows[0]["tcodes_a"] == "ME21N;ME22N"
    assert rows[0]["roles_b"] == "R_AP"
    assert rows[-1]["tcodes_b"] == ""
    assert len(rows) == 3


def test_csv_neutralises_formula_cells(tmp_path):
    finding = make_finding(
        user_id='=HYPERLINK("http://x")',
        department="=1+1",
        roles_a=("@SUM(1)",),
    )
    write_csv([finding], tmp_path / "out.csv")
    row = read_rows(tmp_path / "out.csv")[0]
    assert row["user_id"] == "'" + '=HYPERLINK("http://x")'
    assert row["department"] == "'=1+1"
    assert row["roles_a"] == "'@SUM(1)"


@pytest.mark.parametrize(
    "value", ["=1", "+1", "-1", "@x", "\t=1", "\r=1", " =1", "\n=1", " \n =1"]
)
def test_csv_neutralises_each_trigger(tmp_path, value):
    write_csv([make_finding(description=value)], tmp_path / "out.csv")
    assert read_rows(tmp_path / "out.csv")[0]["description"] == "'" + value


def test_csv_neutralises_joined_list_cells(tmp_path):
    write_csv([make_finding(tcodes_a=("-1", "ME21N"))], tmp_path / "out.csv")
    assert read_rows(tmp_path / "out.csv")[0]["tcodes_a"] == "'-1;ME21N"


def test_csv_leaves_normal_values_untouched(tmp_path):
    finding = make_finding(user_id="U001", tcodes_a=("F-53", "ME21N"), description="a = b")
    write_csv([finding], tmp_path / "out.csv")
    row = read_rows(tmp_path / "out.csv")[0]
    assert row["user_id"] == "U001"
    assert row["tcodes_a"] == "F-53;ME21N"
    assert row["description"] == "a = b"


def test_summary_replaces_control_characters_from_extract_values():
    hostile = make_finding(
        user_id="U\x1b[2J1",
        department="SALES\x1b]0;PWN\x07",
        function_a="Create\rorder",
        tcodes_a=("ME2\x001N",),
    )
    text = summarize([hostile], users_analyzed=1)
    assert "SALES?]0;PWN?" in text
    assert [c for c in text if c != "\n" and unicodedata.category(c) == "Cc"] == []


def test_csv_export_keeps_control_characters_unchanged(tmp_path):
    path = tmp_path / "out.csv"
    write_csv([make_finding(department="SALES\x07")], path)
    assert "SALES\x07" in path.read_text(encoding="utf-8")
