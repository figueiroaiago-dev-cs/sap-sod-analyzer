"""Tests for the command-line interface."""

import os
from pathlib import Path

import pytest

from conftest import write_access_csvs
from sod_analyzer import cli
from sod_analyzer.cli import main

ROLES = [("R_BUY", "ME21N"), ("R_AP", "MIRO"), ("R_PAY", "F110")]


def run(capsys, *args):
    code = main(list(args))
    return code, capsys.readouterr()


def make_data(tmp_path: Path, users, user_roles, role_tcodes=ROLES) -> Path:
    data = tmp_path / "data"
    data.mkdir()
    return write_access_csvs(data, users, user_roles, role_tcodes)


def active(uid="U001", status="active"):
    return (uid, "Test User", "PURCHASING", "Buyer", status)


def analyze_args(data, ruleset, *extra):
    return ("analyze", "--data", str(data), "--ruleset", str(ruleset), *extra)


def test_exit_0_when_clean(capsys, tmp_path, mini_ruleset_path):
    data = make_data(tmp_path, [active()], [("U001", "R_BUY")])
    code, cap = run(capsys, *analyze_args(data, mini_ruleset_path))
    assert code == 0
    assert cap.err == ""


def test_exit_1_on_critical_finding(capsys, tmp_path, mini_ruleset_path):
    data = make_data(tmp_path, [active()], [("U001", "R_BUY"), ("U001", "R_AP")])
    code, cap = run(capsys, *analyze_args(data, mini_ruleset_path))
    assert code == 1
    assert "[P2P-06]" in cap.out


def test_fail_on_high_catches_high(capsys, tmp_path, mini_ruleset_path):
    data = make_data(tmp_path, [active()], [("U001", "R_AP"), ("U001", "R_PAY")])
    code, _ = run(capsys, *analyze_args(data, mini_ruleset_path))
    assert code == 0
    code, _ = run(capsys, *analyze_args(data, mini_ruleset_path, "--fail-on", "high"))
    assert code == 1


def test_fail_on_none_always_0(capsys, tmp_path, mini_ruleset_path):
    data = make_data(tmp_path, [active()], [("U001", "R_BUY"), ("U001", "R_AP")])
    code, _ = run(capsys, *analyze_args(data, mini_ruleset_path, "--fail-on", "none"))
    assert code == 0


def test_include_inactive_flag(capsys, tmp_path, mini_ruleset_path):
    data = make_data(tmp_path, [active(status="inactive")], [("U001", "R_BUY"), ("U001", "R_AP")])
    code, _ = run(capsys, *analyze_args(data, mini_ruleset_path))
    assert code == 0
    code, _ = run(capsys, *analyze_args(data, mini_ruleset_path, "--include-inactive"))
    assert code == 1


def test_out_writes_csv(capsys, tmp_path, mini_ruleset_path):
    data = make_data(tmp_path, [active()], [("U001", "R_BUY"), ("U001", "R_AP")])
    out = tmp_path / "findings.csv"
    code, _ = run(capsys, *analyze_args(data, mini_ruleset_path, "--out", str(out)))
    assert code == 1
    lines = out.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert "P2P-06" in lines[1]


def test_failed_out_write_prints_only_the_error(capsys, tmp_path, mini_ruleset_path):
    data = make_data(tmp_path, [active()], [("U001", "R_BUY"), ("U001", "R_AP")])
    out = tmp_path / "missing-dir" / "findings.csv"
    code, cap = run(capsys, *analyze_args(data, mini_ruleset_path, "--out", str(out)))
    assert code == 2
    assert cap.out == ""
    assert cap.err.count("error:") == 1


def test_warnings_go_to_stderr(capsys, tmp_path, mini_ruleset_path):
    data = make_data(tmp_path, [active()], [("U001", "R_BUY"), ("U001", "R_BUY")])
    code, cap = run(capsys, *analyze_args(data, mini_ruleset_path))
    assert code == 0
    assert "warning:" in cap.err
    assert "warning:" not in cap.out


def test_exit_2_on_missing_data_dir(capsys, tmp_path, mini_ruleset_path):
    code, cap = run(capsys, *analyze_args(tmp_path / "absent", mini_ruleset_path))
    assert code == 2
    assert cap.err.startswith("error:")
    assert "Traceback" not in cap.err


def test_exit_2_on_missing_ruleset_file(capsys, tmp_path):
    data = make_data(tmp_path, [active()], [("U001", "R_BUY")])
    code, cap = run(capsys, *analyze_args(data, tmp_path / "absent.yaml"))
    assert code == 2
    assert cap.err.startswith("error:")
    assert "Traceback" not in cap.err


def test_exit_2_on_invalid_ruleset(capsys, tmp_path):
    data = make_data(tmp_path, [active()], [("U001", "R_BUY")])
    bad = tmp_path / "bad.yaml"
    bad.write_text("version: 1\nfunctions: nope\n", encoding="utf-8")
    code, cap = run(capsys, *analyze_args(data, bad))
    assert code == 2
    assert cap.err.startswith("error:")


def test_exit_2_when_out_dir_missing(capsys, tmp_path, mini_ruleset_path):
    data = make_data(tmp_path, [active()], [("U001", "R_BUY"), ("U001", "R_AP")])
    out = tmp_path / "nope" / "f.csv"
    code, cap = run(capsys, *analyze_args(data, mini_ruleset_path, "--out", str(out)))
    assert code == 2
    assert cap.err.startswith("error:")
    assert "Traceback" not in cap.err


@pytest.mark.parametrize("target", ["users.csv", "user_roles.csv", "role_tcodes.csv", "ruleset"])
def test_refuses_out_that_overwrites_an_input(capsys, tmp_path, mini_ruleset_path, target):
    data = make_data(tmp_path, [active()], [("U001", "R_BUY"), ("U001", "R_AP")])
    path = mini_ruleset_path if target == "ruleset" else data / target
    before = path.read_bytes()
    code, cap = run(capsys, *analyze_args(data, mini_ruleset_path, "--out", str(path)))
    assert code == 2
    assert "error:" in cap.err
    assert "would overwrite an input file" in cap.err
    assert path.read_bytes() == before


@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_refuses_out_via_symlink_or_hardlink(capsys, tmp_path, mini_ruleset_path, kind):
    data = make_data(tmp_path, [active()], [("U001", "R_BUY"), ("U001", "R_AP")])
    users = data / "users.csv"
    alias = tmp_path / f"alias_{kind}.csv"
    try:
        if kind == "symlink":
            os.symlink(users, alias)
        else:
            os.link(users, alias)
    except OSError as exc:
        pytest.skip(f"filesystem refuses {kind}: {exc}")
    before = users.read_bytes()
    code, cap = run(capsys, *analyze_args(data, mini_ruleset_path, "--out", str(alias)))
    assert code == 2
    assert "would overwrite an input file" in cap.err
    assert users.read_bytes() == before


def test_unexpected_exception_exits_2(capsys, monkeypatch, tmp_path, mini_ruleset_path):
    data = make_data(tmp_path, [active()], [("U001", "R_BUY")])

    def boom(*_args, **_kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(cli, "analyze", boom)
    code, cap = run(capsys, *analyze_args(data, mini_ruleset_path))
    assert code == 2
    assert "error: unexpected failure: RuntimeError: boom" in cap.err


def test_missing_subcommand_exits_2(capsys):
    with pytest.raises(SystemExit) as info:
        main([])
    assert info.value.code == 2


def test_validate_ruleset_ok(capsys, mini_ruleset_path):
    code, cap = run(capsys, "validate-ruleset", str(mini_ruleset_path))
    assert code == 0
    assert cap.out == "OK: 3 functions, 2 rules, 2 critical access entries\n"


def test_validate_ruleset_invalid_returns_2(capsys, tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("version: 1\nfunctions: nope\n", encoding="utf-8")
    code, cap = run(capsys, "validate-ruleset", str(bad))
    assert code == 2
    assert cap.err.startswith("error:")


def test_validate_ruleset_missing_file_returns_2(capsys, tmp_path):
    code, cap = run(capsys, "validate-ruleset", str(tmp_path / "absent.yaml"))
    assert code == 2
    assert cap.err.startswith("error:")
