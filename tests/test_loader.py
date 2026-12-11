import pytest

from conftest import write_access_csvs
from sod_analyzer.loader import load_access
from sod_analyzer.models import InputError

USERS = [
    ("U1", "Ana", "Purchasing", "Buyer", "active"),
    ("U2", "Bia", "FINANCE", "AP", "inactive"),
]
UR = [("U1", "R_BUY"), ("U1", "R_AP"), ("U2", "R_AP")]
RT = [("R_BUY", "me21n "), ("R_AP", "MIRO"), ("R_BUY", "MIRO")]


def _write(tmp_path, users=USERS, ur=UR, rt=RT):
    return write_access_csvs(tmp_path, users, ur, rt)


def test_builds_access_map_with_role_provenance(tmp_path):
    data = load_access(_write(tmp_path))
    assert data.users["U1"].department == "PURCHASING"
    assert data.access["U1"] == {
        "ME21N": frozenset({"R_BUY"}),
        "MIRO": frozenset({"R_BUY", "R_AP"}),
    }
    assert data.warnings == ()


def test_skips_inactive_by_default(tmp_path):
    data = load_access(_write(tmp_path))
    assert "U2" not in data.users
    assert "U2" not in data.access


def test_include_inactive(tmp_path):
    data = load_access(_write(tmp_path), include_inactive=True)
    assert data.users["U2"].status == "inactive"
    assert data.access["U2"] == {"MIRO": frozenset({"R_AP"})}


def test_status_is_compared_case_insensitively(tmp_path):
    users = [("U1", "Ana", "Purchasing", "Buyer", " ACTIVE ")]
    data = load_access(_write(tmp_path, users=users, ur=[("U1", "R_BUY")]))
    assert data.users["U1"].status == "active"


def test_active_user_without_roles_has_empty_access(tmp_path):
    data = load_access(_write(tmp_path, ur=[]))
    assert data.users["U1"].user_id == "U1"
    assert data.access["U1"] == {}


def test_duplicate_rows_warn_once(tmp_path):
    ur = UR + [("U1", "R_BUY")]
    data = load_access(_write(tmp_path, ur=ur))
    duplicates = [w for w in data.warnings if "duplicate" in w]
    assert len(duplicates) == 1
    assert "user_roles.csv" in duplicates[0]
    assert data.access["U1"]["ME21N"] == frozenset({"R_BUY"})


def test_duplicate_role_tcode_rows_warn_once(tmp_path):
    rt = RT + [("R_AP", "miro")]
    data = load_access(_write(tmp_path, rt=rt))
    duplicates = [w for w in data.warnings if "duplicate" in w]
    assert len(duplicates) == 1
    assert "role_tcodes.csv" in duplicates[0]


def test_role_without_tcodes_warns(tmp_path):
    rt = [("R_BUY", "ME21N")]
    data = load_access(_write(tmp_path, rt=rt))
    assert len(data.warnings) == 1
    assert "R_AP" in data.warnings[0]
    assert "R_BUY" not in data.warnings[0]


def test_reads_utf8_bom(tmp_path):
    _write(tmp_path, ur=[("U1", "R_BUY")])
    (tmp_path / "users.csv").write_text(
        "user_id,name,department,job_title,status\nU1,Ana,Purchasing,Buyer,active\n",
        encoding="utf-8-sig",
    )
    assert load_access(tmp_path).users["U1"].name == "Ana"


def test_blank_lines_and_empty_tcode_ignored(tmp_path):
    _write(tmp_path)
    (tmp_path / "role_tcodes.csv").write_text(
        "role_id,tcode\n\nR_BUY,ME21N\nR_BUY,\n,\n\nR_AP,MIRO\n", encoding="utf-8"
    )
    (tmp_path / "user_roles.csv").write_text(
        "user_id,role_id\n\nU1,R_BUY\n\nU1,R_AP\n", encoding="utf-8"
    )
    data = load_access(tmp_path)
    assert data.access["U1"] == {
        "ME21N": frozenset({"R_BUY"}),
        "MIRO": frozenset({"R_AP"}),
    }
    assert data.warnings == ()


def test_warns_when_no_users_loaded(tmp_path):
    data = load_access(_write(tmp_path, users=[], ur=[]))
    assert any("no users" in w for w in data.warnings)


def test_warns_when_all_users_inactive(tmp_path):
    users = [("U2", "Bia", "FINANCE", "AP", "inactive")]
    data = load_access(_write(tmp_path, users=users, ur=[("U2", "R_AP")]))
    assert any("no users" in w for w in data.warnings)
    assert data.users == {}


def test_warns_when_no_role_tcodes_loaded(tmp_path):
    data = load_access(_write(tmp_path, rt=[]))
    assert any("role_tcodes.csv" in w and "no valid rows" in w for w in data.warnings)


def test_no_empty_extract_warning_on_normal_data(tmp_path):
    data = load_access(_write(tmp_path))
    assert not any("no users" in w or "no valid rows" in w for w in data.warnings)


def test_semicolon_delimited_file_is_rejected(tmp_path):
    _write(tmp_path)
    (tmp_path / "users.csv").write_text(
        "user_id;name;department;job_title;status\nU1;Ana;Purchasing;Buyer;active\n",
        encoding="utf-8",
    )
    with pytest.raises(InputError) as exc:
        load_access(tmp_path)
    assert "missing columns" in str(exc.value) and "user_id;name" in str(exc.value)


def _drop_users_file(tmp_path):
    (tmp_path / "users.csv").unlink()


def _no_status_column(tmp_path):
    (tmp_path / "users.csv").write_text(
        "user_id,name,department,job_title\nU1,Ana,Purchasing,Buyer\n", encoding="utf-8"
    )


def _duplicate_user(tmp_path):
    write_access_csvs(tmp_path, USERS + [USERS[0]], UR, RT)


def _blocked_status(tmp_path):
    write_access_csvs(tmp_path, [("U1", "Ana", "Purchasing", "Buyer", "blocked")], UR, RT)


def _unknown_user_in_roles(tmp_path):
    write_access_csvs(tmp_path, USERS, UR + [("U9", "R_BUY")], RT)


def _empty_role_id(tmp_path):
    write_access_csvs(tmp_path, USERS, [("U1", "")], RT)


def _tcode_without_role(tmp_path):
    write_access_csvs(tmp_path, USERS, UR, [("", "ME21N")])


def _empty_user_id(tmp_path):
    write_access_csvs(tmp_path, [("", "Ana", "Purchasing", "Buyer", "active")], UR, RT)


def _non_utf8(tmp_path):
    (tmp_path / "users.csv").write_bytes(
        "user_id,name,department,job_title,status\nU1,João,X,Y,active\n".encode("latin-1")
    )


def _unterminated_quote(tmp_path):
    (tmp_path / "users.csv").write_text(
        'user_id,name,department,job_title,status\nU1,"Ana,Purchasing,Buyer,active\n',
        encoding="utf-8",
    )


def _extra_field(tmp_path):
    (tmp_path / "user_roles.csv").write_text("user_id,role_id\nU1,R_BUY,oops\n", encoding="utf-8")


def _short_row(tmp_path):
    (tmp_path / "users.csv").write_text(
        "user_id,name,department,job_title,status\nU1,Ana\n", encoding="utf-8"
    )


def _file_is_a_directory(tmp_path):
    (tmp_path / "role_tcodes.csv").unlink()
    (tmp_path / "role_tcodes.csv").mkdir()


@pytest.mark.parametrize(
    "defect, fragment",
    [
        (_drop_users_file, "users.csv"),
        (_no_status_column, "missing columns"),
        (_duplicate_user, "duplicate user_id"),
        (_blocked_status, "status"),
        (_unknown_user_in_roles, "unknown user"),
        (_empty_role_id, "role_id"),
        (_tcode_without_role, "role_id"),
        (_empty_user_id, "user_id"),
        (_non_utf8, "cannot read"),
        (_unterminated_quote, "invalid CSV"),
        (_extra_field, "unexpected extra"),
        (_short_row, "missing fields"),
        (_file_is_a_directory, "role_tcodes.csv"),
    ],
)
def test_input_errors(tmp_path, defect, fragment):
    _write(tmp_path)
    defect(tmp_path)
    with pytest.raises(InputError) as exc:
        load_access(tmp_path)
    assert fragment in str(exc.value)


def test_error_message_carries_file_and_line(tmp_path):
    users = [
        ("U1", "Ana", "Purchasing", "Buyer", "active"),
        ("U2", "Bia", "FINANCE", "AP", "blocked"),
    ]
    _write(tmp_path, users=users)
    with pytest.raises(InputError) as exc:
        load_access(tmp_path)
    assert str(exc.value).startswith("users.csv:3:")


def test_line_numbers_skip_blank_lines(tmp_path):
    _write(tmp_path)
    (tmp_path / "user_roles.csv").write_text("user_id,role_id\n\n\nU9,R_BUY\n", encoding="utf-8")
    with pytest.raises(InputError) as exc:
        load_access(tmp_path)
    assert str(exc.value).startswith("user_roles.csv:4:")


NO_ACCESS_WARNING = "no analyzed user holds any transaction; check user_roles.csv and role_tcodes.csv"


def test_warns_when_user_roles_is_header_only(tmp_path):
    data = load_access(_write(tmp_path, ur=[]))
    assert NO_ACCESS_WARNING in data.warnings


def test_warns_when_all_assignments_belong_to_inactive_users(tmp_path):
    data = load_access(_write(tmp_path, ur=[("U2", "R_AP")]))
    assert NO_ACCESS_WARNING in data.warnings


def test_no_access_warning_absent_for_normal_data(tmp_path):
    data = load_access(_write(tmp_path))
    assert NO_ACCESS_WARNING not in data.warnings


def test_duplicate_header_column_is_an_error(tmp_path):
    data = _write(tmp_path)
    (data / "users.csv").write_text(
        "user_id,name,department,job_title,status, status\nU1,Ana,X,Y,active,inactive\n",
        encoding="utf-8",
    )
    with pytest.raises(InputError, match=r"^users\.csv:1: duplicate column 'status'$"):
        load_access(data)


def test_short_row_is_reported_as_missing_fields(tmp_path):
    data = _write(tmp_path)
    (data / "users.csv").write_text(
        "user_id,name,department,job_title,status\nU780,X\n", encoding="utf-8"
    )
    with pytest.raises(
        InputError, match=r"^users\.csv:2: missing fields \(expected 5, got 2\)$"
    ):
        load_access(data)
