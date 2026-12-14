"""Synthetic tenant for demos and tests.

The mock data is shaped exactly like Microsoft Graph responses (users with
``signInActivity``, role assignments, MFA registration details) so it runs
through the same ``from_graph_user`` mapping as live data. All names and the
``contoso-demo.example`` domain are fictional.
"""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .graph import from_graph_user
from .models import PRIVILEGED_ROLES, Identity

DEFAULT_PATH = Path(__file__).resolve().parent.parent / "data" / "mock_tenant.json"
AS_OF = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
DOMAIN = "contoso-demo.example"
ROLE_IDS = {name: tid for tid, name in PRIVILEGED_ROLES.items()}

FIRST = ["Amelia", "Oliver", "Isla", "George", "Ava", "Noah", "Freya", "Leo", "Grace", "Arthur", "Lily", "Oscar",
         "Kwame", "Ama", "Priya", "Tomasz", "Chloe", "Ravi", "Sophie", "Daniel", "Hannah", "Yusuf", "Ella", "Jack"]
LAST = ["Smith", "Jones", "Taylor", "Brown", "Williams", "Wilson", "Mensah", "Patel", "Nowak", "Evans", "Thomas", "Owusu"]
DEPTS = ["Finance", "Sales", "Operations", "HR", "IT", "Marketing", "Legal"]


def _ts(days_ago: float | None) -> str | None:
    return None if days_ago is None else (AS_OF - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_mock_tenant(seed: int = 7) -> dict:
    rnd = random.Random(seed)
    users, assignments, mfa = [], [], []

    def add(upn, name, *, dept="", guest=False, enabled=True, created=400, signin=2, mfa_ok=True,
            roles=(), licensed=True, never_expires=False):
        uid = f"00000000-0000-4000-8000-{len(users):012d}"
        users.append({
            "id": uid, "userPrincipalName": upn, "displayName": name,
            "userType": "Guest" if guest else "Member", "accountEnabled": enabled,
            "createdDateTime": _ts(created),
            "signInActivity": {"lastSignInDateTime": _ts(signin), "lastNonInteractiveSignInDateTime": _ts(signin)},
            "assignedLicenses": [{"skuId": "05e9a617-0261-4cee-bb44-138d3ef5d965"}] if licensed else [],
            "passwordPolicies": "DisablePasswordExpiration" if never_expires else "None",
            "onPremisesSyncEnabled": False, "department": dept,
        })
        for role in roles:
            assignments.append({"principalId": uid, "roleDefinition": {"templateId": ROLE_IDS[role], "displayName": role}})
        mfa.append({"id": uid, "isMfaRegistered": mfa_ok, "isAdmin": bool(roles)})

    # Healthy baseline workforce
    for n in range(32):
        first, last = rnd.choice(FIRST), rnd.choice(LAST)
        add(f"{first.lower()}.{last.lower()}{n}@{DOMAIN}", f"{first} {last}", dept=rnd.choice(DEPTS),
            created=rnd.randint(60, 1500), signin=rnd.uniform(0, 14))

    # Healthy admins (2 Global Admins incl. break-glass, plus scoped admins)
    add(f"it.lead@{DOMAIN}", "IT Lead", dept="IT", roles=["Global Administrator"], signin=1)
    add(f"breakglass01@{DOMAIN}", "Break Glass 01", dept="IT", roles=["Global Administrator"], signin=20, licensed=False, never_expires=True)
    add(f"helpdesk.1@{DOMAIN}", "Helpdesk Analyst", dept="IT", roles=["Helpdesk Administrator"], signin=0.5)

    # --- Planted risks -------------------------------------------------------
    add(f"former.contractor@{DOMAIN}", "Former Contractor", dept="Operations", created=700, signin=210)          # dormant
    add(f"j.okafor@{DOMAIN}", "Joseph Okafor", dept="Finance", created=500, signin=133, mfa_ok=False)             # dormant + no MFA
    add(f"new.starter@{DOMAIN}", "New Starter (Cancelled)", dept="Sales", created=95, signin=None)                # never signed in
    add(f"m.harris@{DOMAIN}", "Mark Harris", dept="IT", roles=["Exchange Administrator", "User Administrator"],
        signin=3, mfa_ok=False)                                                                                    # admin, no MFA
    add(f"consultant_partnerco.example#EXT#@{DOMAIN}", "Consultant (PartnerCo)", guest=True, created=300,
        signin=75, roles=["Security Administrator"], licensed=False)                                               # privileged guest, dormant
    add(f"vendor_supportfirm.example#EXT#@{DOMAIN}", "Vendor Support", guest=True, created=200, signin=5,
        licensed=False)                                                                                            # healthy guest
    add(f"old.guest_agency.example#EXT#@{DOMAIN}", "Agency Guest", guest=True, created=420, signin=181, licensed=False)
    add(f"r.adeyemi@{DOMAIN}", "Rachel Adeyemi", dept="IT", roles=["Global Administrator", "Security Administrator",
        "Conditional Access Administrator", "Intune Administrator"], signin=1)                                     # excessive roles
    add(f"svc-backup@{DOMAIN}", "Backup Service", dept="IT", roles=["Exchange Administrator", "SharePoint Administrator"],
        signin=0.1, mfa_ok=False, never_expires=True, licensed=False)                                              # privileged svc acct
    add(f"old.admin@{DOMAIN}", "Old Admin Account", dept="IT", roles=["Global Administrator"], created=1100, signin=160,
        never_expires=True)                                                                                        # dormant GA
    add(f"leaver.finance@{DOMAIN}", "Leaver (Finance)", dept="Finance", enabled=False, created=900, signin=45,
        roles=["Compliance Administrator"])                                                                        # disabled w/ role
    add(f"leaver.sales@{DOMAIN}", "Leaver (Sales)", dept="Sales", enabled=False, created=800, signin=70)          # disabled, licensed
    add(f"s.kowalski@{DOMAIN}", "Sam Kowalski", dept="Marketing", signin=4, mfa_ok=False)                          # user no MFA

    return {
        "as_of": AS_OF.isoformat(),
        "tenant": "Contoso Demo Ltd (synthetic)",
        "users": users,
        "roleAssignments": assignments,
        "userRegistrationDetails": mfa,
    }


def load_mock(path: Path | str = DEFAULT_PATH) -> tuple[list[Identity], datetime, str]:
    data = json.loads(Path(path).read_text())
    roles: dict[str, list[str]] = {}
    for a in data["roleAssignments"]:
        d = a["roleDefinition"]
        roles.setdefault(a["principalId"], []).append(PRIVILEGED_ROLES.get(d["templateId"], d["displayName"]))
    mfa = {r["id"]: r["isMfaRegistered"] for r in data["userRegistrationDetails"]}
    identities = [from_graph_user(u, roles.get(u["id"], []), mfa.get(u["id"])) for u in data["users"]]
    return identities, datetime.fromisoformat(data["as_of"]), data.get("tenant", "mock")


if __name__ == "__main__":
    DEFAULT_PATH.parent.mkdir(exist_ok=True)
    DEFAULT_PATH.write_text(json.dumps(build_mock_tenant(), indent=2))
    print(f"wrote {DEFAULT_PATH}")
