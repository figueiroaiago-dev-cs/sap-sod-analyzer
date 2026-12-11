"""Generate the synthetic SAP access extracts for "Indústria Capibaribe S.A." (fictional).

Deterministic: person names are drawn with ``random.Random(42)`` from fixed lists.
``expected_findings.csv`` is written from the planted-users table, never from the engine.

Usage: python scripts/generate_sample_data.py [--out data/sample]
"""

import argparse
import csv
import random
from pathlib import Path

DEFAULT_OUT = Path(__file__).resolve().parents[1] / "data" / "sample"

FIRST_NAMES = [
    "Ana", "Bruno", "Camila", "Daniel", "Eduarda", "Felipe", "Gabriela", "Henrique",
    "Isabela", "João", "Karina", "Lucas", "Mariana", "Natália", "Otávio", "Paula",
    "Rafael", "Sofia", "Thiago", "Valéria", "Wesley", "Beatriz", "Caio", "Fernanda",
    "Gustavo", "Helena", "Igor", "Juliana", "Leandro", "Marcos", "Patrícia", "Ricardo",
]
LAST_NAMES = [
    "Albuquerque", "Barros", "Cavalcanti", "Duarte", "Esteves", "Farias", "Guimarães",
    "Holanda", "Lacerda", "Medeiros", "Nogueira", "Oliveira", "Pacheco", "Queiroz",
    "Ramos", "Siqueira", "Tavares", "Vasconcelos", "Xavier", "Bezerra", "Carvalho",
    "Dantas", "Freitas", "Gouveia", "Lins", "Monteiro", "Neves", "Peixoto", "Rangel",
    "Teixeira", "Veloso", "Amorim",
]

ROLES: dict[str, list[str]] = {
    "Z_MM_VENDOR_MAINT": ["XK01", "XK02", "XK03"],
    "Z_MM_REQUISITIONER": ["ME51N", "ME52N", "ME53N"],
    "Z_MM_REQ_APPROVER": ["ME54N", "ME53N"],
    "Z_MM_BUYER": ["ME21N", "ME22N", "ME23N"],
    "Z_MM_PO_APPROVER": ["ME28", "ME29N", "ME23N"],
    "Z_MM_GOODS_RECEIPT": ["MIGO", "MB51"],
    "Z_MM_MATERIAL_MASTER": ["MM01", "MM02", "MM03"],
    "Z_WM_COUNT": ["MI01", "MI04", "MI24"],
    "Z_WM_INV_ADJUST": ["MI07", "MI20"],
    "Z_PP_MASTER_DATA": ["CS01", "CS02", "CS03", "CA01", "CA02", "CA03"],
    "Z_PP_PLANNER": ["MD01", "MD02", "MD04", "CO01", "CO02", "CO03"],
    "Z_PP_CONFIRMATION": ["CO11N", "CO15", "CO14"],
    "Z_CO_COSTING": ["CK11N", "CK24", "KO88", "CO88", "MR21"],
    "Z_SD_CUSTOMER_MAINT": ["XD01", "XD02", "XD03"],
    "Z_SD_SALES_ORDER": ["VA01", "VA02", "VA03"],
    "Z_SD_PRICING": ["VK11", "VK12", "VK13"],
    "Z_SD_SHIPPING": ["VL01N", "VL02N", "VL03N"],
    "Z_SD_BILLING": ["VF01", "VF02", "VF03"],
    "Z_FI_AR_CREDIT": ["FD32", "VKM1", "VKM3"],
    "Z_FI_AR_RECEIPTS": ["F-28", "F-32", "FBL5N"],
    "Z_FI_AP_INVOICE": ["MIRO", "FB60", "FBL1N"],
    "Z_FI_AP_PAYMENT": ["F110", "F-53", "FBL1N"],
    "Z_FI_GL_POSTING": ["FB50", "F-02", "FB03"],
    "Z_FI_GL_MASTER": ["FS00", "OB52"],
    "Z_AA_ASSET_MASTER": ["AS01", "AS02", "AS03"],
    "Z_AA_ASSET_POSTING": ["F-90", "ABZON", "ABAVN", "AFAB"],
    "Z_HR_ADMIN": ["PA40", "PA30", "PA20"],
    "Z_HR_PAYROLL": ["PC00_M99_CALC"],
    "Z_BC_USER_ADMIN": ["SU01", "SU10", "SUIM"],
    "Z_BC_ROLE_ADMIN": ["PFCG", "SUIM"],
    "Z_BC_BASIS": ["SA38", "SM49", "SCC4", "STMS", "SM19"],
    "Z_BC_DEVELOPER": ["SE38", "SE80"],
    "Z_BC_TABLE_MAINT": ["SE16N", "SM30"],
    "Z_DISPLAY_ALL": ["ME23N", "VA03", "MB51", "FB03", "MM03"],
}

# (department, job title, roles, headcount)
CLEAN_PROFILES: list[tuple[str, str, list[str], int]] = [
    ("PURCHASING", "Buyer", ["Z_MM_BUYER", "Z_DISPLAY_ALL"], 2),
    ("PURCHASING", "Purchasing Manager", ["Z_MM_PO_APPROVER", "Z_MM_REQ_APPROVER"], 1),
    ("PURCHASING", "Vendor Master Analyst", ["Z_MM_VENDOR_MAINT"], 1),
    ("WAREHOUSE", "Warehouse Clerk", ["Z_MM_GOODS_RECEIPT"], 2),
    ("WAREHOUSE", "Inventory Counter", ["Z_WM_COUNT"], 1),
    ("WAREHOUSE", "Inventory Controller", ["Z_WM_INV_ADJUST"], 1),
    ("WAREHOUSE", "Shipping Clerk", ["Z_SD_SHIPPING"], 1),
    ("PRODUCTION", "Production Planner", ["Z_PP_PLANNER", "Z_MM_REQUISITIONER"], 2),
    ("PRODUCTION", "Shop Floor Operator", ["Z_PP_CONFIRMATION"], 2),
    ("PRODUCTION", "Process Engineer", ["Z_PP_MASTER_DATA", "Z_MM_MATERIAL_MASTER"], 1),
    ("SALES", "Sales Representative", ["Z_SD_SALES_ORDER", "Z_DISPLAY_ALL"], 2),
    ("SALES", "Pricing Analyst", ["Z_SD_PRICING"], 1),
    ("SALES", "Customer Master Analyst", ["Z_SD_CUSTOMER_MAINT"], 1),
    ("FINANCE", "Billing Analyst", ["Z_SD_BILLING"], 1),
    ("FINANCE", "AP Analyst", ["Z_FI_AP_INVOICE"], 1),
    ("FINANCE", "Treasury Analyst", ["Z_FI_AP_PAYMENT"], 1),
    ("FINANCE", "AR Analyst", ["Z_FI_AR_RECEIPTS"], 1),
    ("FINANCE", "Credit Analyst", ["Z_FI_AR_CREDIT"], 1),
    ("FINANCE", "GL Accountant", ["Z_FI_GL_POSTING"], 1),
    ("FINANCE", "Accounting Manager", ["Z_FI_GL_MASTER"], 1),
    ("FINANCE", "Fixed Asset Analyst", ["Z_AA_ASSET_POSTING"], 1),
    ("CONTROLLING", "Cost Analyst", ["Z_CO_COSTING"], 1),
    ("CONTROLLING", "Asset Master Analyst", ["Z_AA_ASSET_MASTER"], 1),
    ("HR", "HR Analyst", ["Z_HR_ADMIN"], 1),
    ("HR", "Payroll Analyst", ["Z_HR_PAYROLL"], 1),
    ("IT_ACCESS", "Access Analyst", ["Z_BC_USER_ADMIN"], 1),
    ("IT_ACCESS", "Role Designer", ["Z_BC_ROLE_ADMIN"], 1),
    ("IT_BASIS", "Basis Administrator", ["Z_BC_BASIS"], 1),
    ("IT_BASIS", "ABAP Developer", ["Z_BC_DEVELOPER"], 1),
]

# (user_id, department, job title, status, roles, expected rule ids, rules only when inactive included)
PLANTED: list[tuple[str, str, str, str, list[str], list[str], list[str]]] = [
    ("U901", "PURCHASING", "Senior Buyer", "active",
     ["Z_MM_BUYER", "Z_FI_AP_INVOICE"], ["P2P-06"], []),
    ("U902", "PRODUCTION", "PCP Analyst", "active",
     ["Z_PP_PLANNER", "Z_PP_CONFIRMATION", "Z_WM_INV_ADJUST"], ["PP-03", "PP-04"], []),
    ("U903", "SALES", "Sales Representative", "active",
     ["Z_SD_SALES_ORDER", "Z_BC_TABLE_MAINT"], ["CA-01"], []),
    ("U904", "FINANCE", "AP Supervisor", "active",
     ["Z_MM_VENDOR_MAINT", "Z_FI_AP_INVOICE", "Z_FI_AP_PAYMENT"],
     ["P2P-01", "P2P-02", "P2P-08"], []),
    ("U905", "WAREHOUSE", "Warehouse Supervisor", "active",
     ["Z_MM_GOODS_RECEIPT", "Z_WM_COUNT", "Z_WM_INV_ADJUST"], ["INV-01", "INV-02"], []),
    ("U906", "SALES", "Sales Manager", "active",
     ["Z_SD_SALES_ORDER", "Z_FI_AR_CREDIT", "Z_SD_PRICING"],
     ["O2C-02", "O2C-03", "O2C-04"], []),
    ("U907", "IT_ACCESS", "Access Lead", "active",
     ["Z_BC_USER_ADMIN", "Z_BC_ROLE_ADMIN"], ["IT-01"], []),
    ("U908", "HR", "HR Manager", "active",
     ["Z_HR_ADMIN", "Z_HR_PAYROLL"], ["HR-01", "HR-02"], []),
    ("U909", "FINANCE", "Senior Accountant", "active",
     ["Z_FI_GL_POSTING", "Z_FI_GL_MASTER"], ["FI-01", "FI-02"], []),
    ("U910", "FINANCE", "Former AP Analyst", "inactive",
     ["Z_MM_BUYER", "Z_FI_AP_INVOICE", "Z_FI_AP_PAYMENT"], [], ["P2P-06", "P2P-08"]),
]

LEGACY_ROLE = "Z_LEGACY_EMPTY"  # assigned to U001, deliberately absent from role_tcodes.csv


def _draw_names(count: int) -> list[str]:
    rng = random.Random(42)
    names: list[str] = []
    seen: set[str] = set()
    while len(names) < count:
        name = f"{rng.choice(FIRST_NAMES)} {rng.choice(LAST_NAMES)}"
        if name not in seen:
            seen.add(name)
            names.append(name)
    return names


def build() -> dict[str, list[list[str]]]:
    """Return the rows of each CSV file keyed by file name (header included)."""
    clean_count = sum(count for *_, count in CLEAN_PROFILES)
    names = iter(_draw_names(clean_count + len(PLANTED)))

    users = [["user_id", "name", "department", "job_title", "status"]]
    user_roles = [["user_id", "role_id"]]
    number = 0
    for department, title, roles, count in CLEAN_PROFILES:
        for _ in range(count):
            number += 1
            user_id = f"U{number:03d}"
            users.append([user_id, next(names), department, title, "active"])
            user_roles.extend([user_id, role] for role in roles)
            if number == 1:
                user_roles.append([user_id, LEGACY_ROLE])
    for user_id, department, title, status, roles, _, _ in PLANTED:
        users.append([user_id, next(names), department, title, status])
        user_roles.extend([user_id, role] for role in roles)

    role_tcodes = [["role_id", "tcode"]]
    for role, tcodes in ROLES.items():
        role_tcodes.extend([role, tcode] for tcode in tcodes)

    expected = [["user_id", "rule_id", "include_inactive_only"]]
    for user_id, *_, rules, inactive_rules in PLANTED:
        expected.extend([user_id, rule, "false"] for rule in rules)
        expected.extend([user_id, rule, "true"] for rule in inactive_rules)

    return {
        "users.csv": users,
        "user_roles.csv": user_roles,
        "role_tcodes.csv": role_tcodes,
        "expected_findings.csv": expected,
    }


def write(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    for name, rows in build().items():
        with (out / name).open("w", encoding="utf-8", newline="") as handle:
            csv.writer(handle, lineterminator="\n").writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    write(parser.parse_args().out)


if __name__ == "__main__":
    main()
