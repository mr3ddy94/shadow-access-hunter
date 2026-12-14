# Shadow Access Hunter

[![CI](https://github.com/mr3ddy94/shadow-access-hunter/actions/workflows/ci.yml/badge.svg)](https://github.com/mr3ddy94/shadow-access-hunter/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Microsoft Graph](https://img.shields.io/badge/Microsoft%20Graph-read--only-0078D4)

A **read-only identity-risk review for Microsoft Entra ID**. It pulls users, sign-in activity, directory role assignments and MFA registration from Microsoft Graph, then flags **dormant, over-privileged and risky accounts**. The output is a prioritised access-review pack: HTML for people, plus CSV and JSON for evidence and tracking.

It includes a **synthetic tenant**, so anyone can run it in seconds without Azure access:

```
$ shadowhunter --mock
Contoso Demo Ltd (synthetic): 48 identities scanned, 13 flagged
  critical=4  high=2  medium=6  low=1  none=35
  [critical 100] consultant_partnerco.example#EXT#@...: External guest holds Security Administrator
  [critical  85] svc-backup@contoso-demo.example: Holds Exchange Administrator, SharePoint Administrator with no MFA method registered
  [critical  70] old.admin@contoso-demo.example: No sign-in for 160 days (threshold 90)
  [critical  50] m.harris@contoso-demo.example: Holds Exchange Administrator, User Administrator with no MFA method registered
  ...
```

![Access review report](docs/report-screenshot.png)

## The problem

Identity is now the main perimeter. Accounts nobody is watching cause real breaches: leavers who were never disabled, contractors who kept access, guests who were given admin "temporarily", and service accounts with Global Admin and no MFA. Periodic access reviews are required by **ISO 27001 (A.5.18, A.8.2)**, **Cyber Essentials (User access control)**, SOC 2 and most audit regimes. In practice, though, they are often a spreadsheet exported by hand and eyeballed.

This tool automates the first pass. It finds the accounts that matter, explains why each one was flagged, maps it to a control, and gives the reviewer a CSV with blank `reviewer_decision` and `reviewer_notes` columns ready to sign off.

## Detections

| Rule | Severity | What it catches | Control mapping |
|---|---|---|---|
| `privileged_no_mfa` | critical | Admin role holder with no MFA registered | ISO 27001 A.8.5 |
| `privileged_guest` | critical | External guest holding a privileged role | ISO 27001 A.8.2 |
| `standing_unused_privilege` | high | Privileged role but no sign-in for 30+ days | ISO 27001 A.8.2 |
| `excessive_privilege` | high | More than 2 privileged roles on one account | ISO 27001 A.8.2 |
| `privileged_service_account` | high | `svc-`/`app-` style account holding admin roles | ISO 27001 A.8.2 |
| `dormant_account` | medium/high | Enabled, no sign-in for 90 days (60 for guests) | ISO 27001 A.5.18 |
| `never_signed_in` | medium | Enabled 30+ days, never used (orphaned joiner/invite) | ISO 27001 A.5.18 |
| `disabled_retains_roles` | medium | Leaver disabled, but role assignments left in place | ISO 27001 A.5.18 |
| `no_mfa` | medium | Standard user with no MFA method | ISO 27001 A.8.5 |
| `admin_password_never_expires` | medium | Privileged account exempt from password expiry | ISO 27001 A.8.5 |
| `disabled_licensed` | low | Disabled account still consuming a licence (cost) | ISO 27001 A.5.18 |

Tenant-level checks: more than 4 Global Administrators, fewer than 2 (no break-glass account), and missing sign-in/MFA data.

**Scoring:** finding weights add up to a 0–100 score per identity. An identity's risk level is the **higher** of its score band and its single worst finding, so one critical misconfiguration (for example an admin with no MFA) is never diluted by a low total. Thresholds are configurable (`--dormant-days`, `--guest-dormant-days`, or the `Policy` class).

## Quick start (no Azure needed)

```bash
git clone https://github.com/mr3ddy94/shadow-access-hunter.git
cd shadow-access-hunter
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

shadowhunter --mock --out reports/        # reports/access_review.html | .csv | .json
pytest -q
```

## Running against a real tenant

> Only run this against a tenant you are authorised to assess. The tool makes **GET requests only** and changes nothing.

1. **Register an app** in Entra admin centre → *App registrations* → *New registration*.
2. Under *API permissions*, add these **Application** permissions to Microsoft Graph and **grant admin consent**:

   | Permission | Used for |
   |---|---|
   | `User.Read.All` | Users, account state, licences |
   | `AuditLog.Read.All` | `signInActivity` (needs **Entra ID P1/P2**) |
   | `RoleManagement.Read.Directory` | Active directory role assignments |
   | `UserAuthenticationMethod.Read.All` | MFA registration report |
3. Create a client secret, or better a certificate. Keep secrets out of the command line:

```bash
export SHADOWHUNTER_CLIENT_SECRET='...'            # PowerShell: $env:SHADOWHUNTER_CLIENT_SECRET='...'
shadowhunter --tenant-id <TENANT_GUID> --client-id <APP_GUID> --out reports/
```

If the MFA report or sign-in data isn't available (licensing or permissions), the tool reports the state as **unknown** and says so in the tenant observations instead of raising false positives.

## How it works

```
Microsoft Graph (read-only)                        shadowhunter
┌──────────────────────────────────────┐   ┌──────────────────────────────────────────┐
│ /users  (+signInActivity)            │──►│ graph.py   collect & normalise ─► Identity │
│ /roleManagement/directory/           │   │ rules.py   11 detections + tenant checks   │
│   roleAssignments?$expand=roleDef    │   │ report.py  HTML • CSV (review pack) • JSON │
│ /reports/authenticationMethods/      │   └──────────────────────────────────────────┘
│   userRegistrationDetails            │          ▲
└──────────────────────────────────────┘          │ same mapping
                                    data/mock_tenant.json (synthetic, Graph-shaped)
```

- **Standard library only.** It uses no SDK dependencies and runs on locked-down admin workstations or in a pipeline.
- **Role detection uses role template IDs** (identical in every tenant), not display names, so it can't be fooled by renamed custom roles.
- **Mock data goes through the same code path** as live Graph responses (`from_graph_user`), so the demo actually exercises the real logic.

## Using the output in an access review

1. Run monthly or quarterly. The JSON output can be diffed between runs to show trends.
2. Send `access_review.csv` to the relevant managers or system owners. They fill in `reviewer_decision` (Keep / Remove / Modify) and `reviewer_notes`.
3. Keep the completed CSV and the HTML report as **audit evidence** for ISO 27001 / Cyber Essentials.

## Roadmap

- [ ] Service principals and app registrations: expiring or long-lived secrets, high-risk API permissions (`Directory.ReadWrite.All`, `RoleManagement.ReadWrite.Directory`)
- [ ] PIM awareness: distinguish *eligible* from *active* assignments (`roleEligibilitySchedules`)
- [ ] Certificate-based auth for the collector
- [ ] Group-based role assignment expansion
- [ ] Optional Sentinel/Log Analytics output

## Licence

MIT. All data in `data/` is synthetic (`contoso-demo.example`).
