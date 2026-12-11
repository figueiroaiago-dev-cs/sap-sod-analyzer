# Expected findings for the sample dataset

The data in this folder is entirely synthetic: it models the SAP access extract of the fictional company Indústria Capibaribe S.A., and every person name is invented.
It has 43 active users (U001-U034 are clean, U901-U909 carry planted conflicts) plus one inactive user (U910).
By default the analyzer reports 17 findings (11 critical, 5 high, 1 medium); with `--include-inactive` it reports 19.
`expected_findings.csv` is written by `scripts/generate_sample_data.py` from the planted-users table, never from the analyzer's output.

## Planted conflicts

- **U901 (Senior Buyer, PURCHASING):** holds `Z_MM_BUYER` and `Z_FI_AP_INVOICE`, so one person creates purchase orders and posts the vendor invoice (P2P-06, critical): purchases can be billed with no independent review.
- **U902 (PCP Analyst, PRODUCTION):** holds `Z_PP_PLANNER`, `Z_PP_CONFIRMATION` and `Z_WM_INV_ADJUST`, so one person creates production orders, confirms them and posts inventory differences (PP-03 medium: fictitious production; PP-04 high: hiding process loss).
- **U903 (Sales Representative, SALES):** holds `Z_SD_SALES_ORDER` and `Z_BC_TABLE_MAINT`, giving a sales user direct table maintenance (SE16N, SM30) outside IT, which bypasses application controls (CA-01, critical).
- **U904 (AP Supervisor, FINANCE):** holds `Z_MM_VENDOR_MAINT`, `Z_FI_AP_INVOICE` and `Z_FI_AP_PAYMENT`, so one person can create a vendor, invoice it and pay it (P2P-01 and P2P-02 critical: ghost vendor; P2P-08 critical: end-to-end improper payment).
- **U905 (Warehouse Supervisor, WAREHOUSE):** holds `Z_MM_GOODS_RECEIPT`, `Z_WM_COUNT` and `Z_WM_INV_ADJUST`, so one person moves stock, counts it and posts the differences (INV-01 and INV-02, high: adjusting one's own count and covering up a diversion).
- **U906 (Sales Manager, SALES):** holds `Z_SD_SALES_ORDER`, `Z_FI_AR_CREDIT` and `Z_SD_PRICING`, so one person sets credit limits, releases blocked sales, creates orders and controls prices (O2C-02 and O2C-03 critical: selling above the limit and self-release; O2C-04 high: improper discount).
- **U907 (Access Lead, IT_ACCESS):** holds `Z_BC_USER_ADMIN` and `Z_BC_ROLE_ADMIN`, so one person can create users and design the roles granted to them, i.e. grant any access (IT-01, critical).
- **U908 (HR Manager, HR):** holds `Z_HR_ADMIN` and `Z_HR_PAYROLL`, so one person can hire or change an employee's pay and bank data and then run payroll (HR-01 and HR-02, critical: ghost employee and payroll tampering).
- **U909 (Senior Accountant, FINANCE):** holds `Z_FI_GL_POSTING` and `Z_FI_GL_MASTER`; the latter also contains OB52 (open and close posting periods), and that is what triggers the critical FI-02 (backdated posting into a closed period), alongside FI-01 (high: account created to hide a posting).
- **U910 (Former AP Analyst, FINANCE, inactive):** holds `Z_MM_BUYER`, `Z_FI_AP_INVOICE` and `Z_FI_AP_PAYMENT` but is inactive, so no finding appears by default; with `--include-inactive` it reports P2P-06 and P2P-08, showing why leaver accounts must be locked and stripped of roles.

## Other deliberate detail

`U001` is also assigned `Z_LEGACY_EMPTY`, a role that has no transactions in `role_tcodes.csv`, so the loader emits a warning about a role without transactions.
