from pathlib import Path

import pytest

from conftest import MINI_RULESET_YAML
from sod_analyzer.models import InputError
from sod_analyzer.ruleset import load_ruleset


def write(tmp_path: Path, content: str) -> Path:
    path = tmp_path / "ruleset.yaml"
    path.write_text(content, encoding="utf-8")
    return path


def test_loads_valid_ruleset(mini_ruleset_path):
    rs = load_ruleset(mini_ruleset_path)
    assert set(rs.functions) == {"PO_CREATE", "INVOICE_POST", "PAYMENT_RUN"}
    assert rs.functions["PO_CREATE"].tcodes == frozenset({"ME21N", "ME22N"})
    assert [r.id for r in rs.rules] == ["P2P-06", "P2P-08"]
    assert rs.critical_access[1].allowed_departments == frozenset({"IT_ACCESS"})


def test_normalizes_tcodes(tmp_path):
    content = MINI_RULESET_YAML.replace("[ME21N, ME22N]", '[" me21n ", me22n]')
    rs = load_ruleset(write(tmp_path, content))
    assert rs.functions["PO_CREATE"].tcodes == frozenset({"ME21N", "ME22N"})


def test_critical_access_is_optional(tmp_path):
    content = MINI_RULESET_YAML.split("critical_access:")[0]
    assert load_ruleset(write(tmp_path, content)).critical_access == ()


def _mutate(mutation: str) -> str:
    y = MINI_RULESET_YAML
    if mutation == "duplicate function id":
        return y.replace("id: INVOICE_POST,", "id: PO_CREATE,")
    if mutation == "duplicate rule id":
        return y.replace("id: P2P-08,", "id: P2P-06,")
    if mutation == "rule references unknown function":
        return y.replace("function_b: PAYMENT_RUN", "function_b: NOPE")
    if mutation == "duplicate critical_access id":
        return y.replace("id: CA-05,", "id: CA-01,")
    if mutation == "risk: severe":
        return y.replace("risk: high, description: End", "risk: severe, description: End")
    if mutation == "function with tcodes: []":
        return y.replace("tcodes: [F110]", "tcodes: []")
    if mutation == "rule whose functions share a tcode":
        return y.replace("tcodes: [MIRO, FB60]", "tcodes: [MIRO, me21n]")
    raise AssertionError(mutation)


@pytest.mark.parametrize(
    "mutation, fragment",
    [
        ("duplicate function id", "duplicate"),
        ("duplicate rule id", "duplicate"),
        ("duplicate critical_access id", "duplicate"),
        ("rule references unknown function", "unknown function"),
        ("risk: severe", "risk"),
        ("function with tcodes: []", "no tcodes"),
        ("rule whose functions share a tcode", "share"),
    ],
)
def test_rejects_invalid_ruleset(tmp_path, mutation, fragment):
    path = write(tmp_path, _mutate(mutation))
    with pytest.raises(InputError, match=fragment):
        load_ruleset(path)


@pytest.mark.parametrize(
    "content",
    ["", "- a\n- b\n", "version: 1\nrules: []\n", "functions: {a: 1}\n"],
)
def test_rejects_wrong_shape(tmp_path, content):
    with pytest.raises(InputError):
        load_ruleset(write(tmp_path, content))


@pytest.mark.parametrize(
    "old, new",
    [
        ("id: PO_CREATE, name", "id: 123, name"),
        ("tcodes: [F110]", "tcodes: [110]"),
        ("process: P2P, tcodes: [F110]", "process: [P2P], tcodes: [F110]"),
        ("allowed_departments: [it_access]", "allowed_departments: [7]"),
    ],
)
def test_rejects_non_string_values(tmp_path, old, new):
    assert old in MINI_RULESET_YAML
    with pytest.raises(InputError):
        load_ruleset(write(tmp_path, MINI_RULESET_YAML.replace(old, new)))


@pytest.mark.parametrize(
    "content",
    [
        "version: 1\nfunctions:\n  - {id: 2026-13-01, name: x, process: P2P, tcodes: [A]}\nrules: []\n",
        "version: 1\nfunctions: !!int abc\nrules: []\n",
    ],
)
def test_yaml_constructor_errors_become_input_error(tmp_path, content):
    with pytest.raises(InputError):
        load_ruleset(write(tmp_path, content))


def test_yaml_value_error_message_includes_the_reason(tmp_path):
    content = "version: 1\nfunctions:\n  - {id: 2026-13-01, name: x, process: P2P, tcodes: [A]}\nrules: []\n"
    with pytest.raises(InputError, match=r"invalid YAML \(ValueError: .*month"):
        load_ruleset(write(tmp_path, content))


def test_deeply_nested_yaml_reports_recursion_failure(tmp_path):
    content = "functions: " + "[" * 1000 + "]" * 1000 + "\n"
    with pytest.raises(InputError, match="(?i)recursion"):
        load_ruleset(write(tmp_path, content))


def test_rejects_invalid_yaml_syntax(tmp_path):
    with pytest.raises(InputError, match=r"ruleset\.yaml:\d+:"):
        load_ruleset(write(tmp_path, "functions: [\n"))


def test_rejects_non_utf8_file(tmp_path):
    path = tmp_path / "ruleset.yaml"
    path.write_bytes(b"version: 1\nfunctions: \xff\xfe\n")
    with pytest.raises(InputError):
        load_ruleset(path)


def test_missing_file_raises_input_error(tmp_path):
    with pytest.raises(InputError, match="missing.yaml"):
        load_ruleset(tmp_path / "missing.yaml")
