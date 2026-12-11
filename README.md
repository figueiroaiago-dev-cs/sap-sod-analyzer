# SAP SoD Analyzer

A command-line tool that detects segregation-of-duties (SoD) conflicts and critical access in SAP access extracts, using a YAML rule matrix.

[![CI](https://github.com/figueiroaiago-dev-cs/sap-sod-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/figueiroaiago-dev-cs/sap-sod-analyzer/actions/workflows/ci.yml)

## Why this exists

When one person can both create a vendor and pay that vendor, or both hire an employee and run payroll, nobody else has to be involved for a fraudulent transaction to go through. Auditors test for this combination of access, and it is a standard finding in SAP access reviews. This tool automates that check on exported data, so the conflicts, the users who hold them and the roles that cause them can be listed in one run.

## Quick start

Requires Python 3.11 or later.

```
git clone https://github.com/figueiroaiago-dev-cs/sap-sod-analyzer.git
cd sap-sod-analyzer
python -m venv .venv
source .venv/bin/activate
pip install -e .
sod-analyzer analyze --data data/sample --ruleset rules/sap_ruleset.yaml
```

The sample run prints this warning on stderr (the sample data includes one role with no transactions on purpose):

```
warning: roles assigned to users but absent from role_tcodes.csv: Z_LEGACY_EMPTY
```

and this summary on stdout:

```
Users analyzed: 43
Total findings: 17
  critical: 11
  high: 5
  medium: 1

By process:
  P2P: 4
  O2C: 3
  FI: 2
  HR: 2
  INV: 2
  PP: 2
  CRITICAL_ACCESS: 1
  IT: 1
Top users:
  U904  FINANCE  3 findings
  U906  SALES  3 findings
  U902  PRODUCTION  2 findings
  U905  WAREHOUSE  2 findings
  U908  HR  2 findings
  U909  FINANCE  2 findings
  U901  PURCHASING  1 finding
  U903  SALES  1 finding
  U907  IT_ACCESS  1 finding
Critical findings:
  [P2P-06] U901 (PURCHASING): Create purchase order (ME21N, ME22N) x Post vendor invoice (FB60, MIRO)
  [CA-01] U903 (SALES): Direct table maintenance (SE16N, SM30)
  [P2P-01] U904 (FINANCE): Maintain vendor (XK01, XK02) x Execute payment (F-53, F110)
  [P2P-02] U904 (FINANCE): Maintain vendor (XK01, XK02) x Post vendor invoice (FB60, MIRO)
  [P2P-08] U904 (FINANCE): Post vendor invoice (FB60, MIRO) x Execute payment (F-53, F110)
  [O2C-02] U906 (SALES): Maintain credit limit (FD32) x Create sales order (VA01, VA02)
  [O2C-03] U906 (SALES): Create sales order (VA01, VA02) x Release credit block (VKM1, VKM3)
  [IT-01] U907 (IT_ACCESS): Maintain users (SU01, SU10) x Maintain roles (PFCG)
  [HR-01] U908 (HR): Hire employee (PA40) x Run payroll (PC00_M99_CALC)
  [HR-02] U908 (HR): Maintain personal and bank data (PA30) x Run payroll (PC00_M99_CALC)
  [FI-02] U909 (FINANCE): Open and close posting periods (OB52) x Post general ledger entry (F-02, FB50)
```

The command exits with code 1 because there are critical findings (see [Exit codes](#exit-codes)).

Options:

| Option | Meaning |
|---|---|
| `--out FILE` | Also write every finding to a CSV file |
| `--fail-on {critical,high,medium,none}` | Lowest risk level that makes the command exit with 1 (default: `critical`) |
| `--include-inactive` | Also analyze users whose status is `inactive` (ignored by default) |

To check a ruleset file without running an analysis:

```
sod-analyzer validate-ruleset rules/sap_ruleset.yaml
```

## Input files

The tool reads three CSV files from the directory given in `--data`. All are UTF-8, comma-separated, with a header row. It reads files only and does not connect to SAP.

`users.csv`

| Column | Description |
|---|---|
| `user_id` | Unique user identifier |
| `name` | User name |
| `department` | Department code, for example `PURCHASING`, `FINANCE`, `IT_ACCESS` |
| `job_title` | Job title |
| `status` | `active` or `inactive` |

`user_roles.csv`

| Column | Description |
|---|---|
| `user_id` | A user from `users.csv` |
| `role_id` | A role assigned to that user |

`role_tcodes.csv`

| Column | Description |
|---|---|
| `role_id` | A role |
| `tcode` | A transaction code contained in that role |

Transaction codes and department codes are compared with surrounding spaces removed and in upper case. Duplicate rows in `user_roles.csv` and `role_tcodes.csv` are ignored with a warning, while a duplicate `user_id` in `users.csv` is an error. A missing required column, a duplicate header column, a row with fewer fields than the header, an invalid `status` or a `user_roles.csv` row for an unknown user is also an input error. A role assigned to users but with no transactions, and an extract that yields no users or no role-to-transaction rows, and a run where no analyzed user holds any transaction (for example a header-only `user_roles.csv`), produce a warning on stderr rather than an error.

## Ruleset

Rules live in a YAML file (`rules/sap_ruleset.yaml`). It has three lists: business functions (a set of transactions), SoD rules (a pair of functions that one user must not hold together) and critical access entries (transactions that only listed departments should have).

```yaml
version: 1

functions:
  - id: VENDOR_MAINT
    name: Maintain vendor
    process: P2P
    tcodes: [XK01, XK02, FK01, FK02, BP]

rules:
  - id: P2P-01
    function_a: VENDOR_MAINT
    function_b: PAYMENT_RUN
    risk: critical          # critical | high | medium
    description: Ghost vendor gets paid

critical_access:
  - id: CA-01
    name: Direct table maintenance
    tcodes: [SE16N, SM30]
    risk: critical
    allowed_departments: []   # departments where this access is expected
```

A user holds a function when they have at least one of its transactions. A rule produces one finding per user when the user holds both functions. A critical access entry produces a finding when the user has any of its transactions and their department is not in `allowed_departments`.

The ruleset is rejected as an input error when ids are repeated, a rule names an unknown function, `risk` is not one of the three levels, a function has no transactions, the two functions of a rule share a transaction, or the YAML is invalid.

The bundled ruleset has 8 processes, 46 SoD rules and 7 critical access entries:

| Process | SoD rules |
|---|---|
| P2P (procure to pay) | 11 |
| O2C (order to cash) | 9 |
| PP (production) | 7 |
| INV (inventory) | 5 |
| FI (finance and treasury) | 5 |
| IT (access and system administration) | 4 |
| AA (fixed assets) | 3 |
| HR (payroll) | 2 |
| Total | 46 |

## Output

The terminal summary has totals by risk level, totals by process, the ten users with the most findings and the list of critical findings. Warnings about the input go to stderr, so stdout holds only the summary.

With `--out findings.csv`, the tool writes one row per finding with these columns: `finding_type`, `user_id`, `department`, `rule_id`, `process`, `risk`, `function_a`, `tcodes_a`, `roles_a`, `function_b`, `tcodes_b`, `roles_b`, `description`. List values (transactions and roles) are separated by `;`. For critical access findings the function B columns are empty.

- Spreadsheet formula neutralization: a cell whose text starts with `=`, `+`, `-`, `@`, a tab or a carriage return (ignoring leading spaces and line breaks) gets a leading apostrophe, so opening the file in a spreadsheet cannot run a formula (CWE-1236). Real transaction codes such as `F-53` are not changed.
- Terminal output: control characters in values taken from the extracts (user IDs, departments, transaction codes, roles, names) are replaced with `?` in the summary, so a crafted value cannot send escape sequences to the terminal (CWE-150). The CSV export keeps the original values.
- Input files are never overwritten: if `--out` points to the same file as the ruleset or any of the three CSV inputs (same resolved path, symbolic link or hard link), the tool writes nothing and exits with code 2.

Findings are sorted by risk (critical first), then `user_id`, then `rule_id`, so the output is the same on every run.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Analysis finished with no finding at or above the `--fail-on` level |
| 1 | At least one finding at or above the `--fail-on` level (default `critical`). Used only for this. |
| 2 | Input error (missing file, invalid CSV or YAML, invalid `--out`) or unexpected failure |

Errors are printed as one line with file, line and reason, without a stack trace.

## Sample dataset

`data/sample/` holds a synthetic extract for the fictional company Indústria Capibaribe S.A., a consumer goods manufacturer: 44 users (43 active, 1 inactive) and a set of roles, with conflicts planted on purpose. The data is generated by `scripts/generate_sample_data.py` with a fixed seed, and no real person or company data is used. `data/sample/EXPECTED.md` describes each planted conflict, and `data/sample/expected_findings.csv` has the same list in machine-readable form, which the integration test checks against.

## Known limitations

1. **Transaction level only.** Having a transaction in a role does not mean the user can execute it. SAP decides that through authorization objects and field values, which this tool does not read. It can report false positives.
2. **Conflicts inside a single transaction are not detected**, for example creating and releasing an order in CO02, goods receipt and scrapping in MIGO (movement type), or creating and approving in the same document.
3. **Transaction BP in S/4HANA** maintains both vendors and customers. A user with BP appears in both functions, because the distinction is in the business partner role, not in the transaction.
4. **Custom (Z) transactions and Fiori apps** are not in the default ruleset. Each company has to add its own.
5. **The ruleset is a starting point for learning and review.** It does not replace the rule set of a GRC product or the assessment of the process owner.

## Development

```
pip install -e ".[dev]"
pytest
ruff check .
```

CI (`.github/workflows/ci.yml`) runs the same checks on every push.

## Roadmap

| Cycle | Planned |
|---|---|
| 2 | HTML report with an executive summary and detail per user |
| 3 | Register of compensating controls and approved exceptions with an expiry date |
| 4 | Conflicts inside a single role and simulation of granting a role |
| 5 | Streamlit dashboard |
| 6 | Authorization objects and movement types |

## Resumo em português

O SAP SoD Analyzer é uma ferramenta de linha de comando em Python que lê três extrações em CSV (usuários, perfis atribuídos e transações por perfil) e uma matriz de regras em YAML, e aponta conflitos de segregação de funções e acessos críticos, indicando o usuário, a regra, o risco, as transações e os perfis que causaram cada achado. A matriz inclusa cobre 8 processos, com 46 regras de SoD e 7 acessos críticos, e a base de exemplo é sintética, da empresa fictícia Indústria Capibaribe S.A. A análise é feita no nível da transação, sem avaliar objetos de autorização, e por isso pode apontar falsos positivos. A ferramenta não se conecta ao SAP, apenas lê arquivos.

## License

MIT. See [LICENSE](LICENSE).
