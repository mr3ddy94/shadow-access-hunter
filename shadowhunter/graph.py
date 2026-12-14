"""Read-only Microsoft Graph collector.

Uses the OAuth 2.0 client-credentials flow with an app registration.
Only standard-library HTTP is used so the tool runs on locked-down hosts.

Required **application** permissions (admin consent), all read-only:

* ``User.Read.All``                     - users, account state, licences
* ``AuditLog.Read.All``                 - ``signInActivity`` (requires Entra ID P1/P2)
* ``RoleManagement.Read.Directory``     - active directory role assignments
* ``UserAuthenticationMethod.Read.All`` - MFA registration details (reports API)
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Iterator

from .models import PRIVILEGED_ROLES, Identity, parse_ts

GRAPH = "https://graph.microsoft.com/v1.0"
USER_FIELDS = (
    "id,userPrincipalName,displayName,userType,accountEnabled,createdDateTime,"
    "signInActivity,assignedLicenses,passwordPolicies,onPremisesSyncEnabled,department"
)


class GraphError(RuntimeError):
    pass


class GraphClient:
    def __init__(self, tenant_id: str, client_id: str, client_secret: str, timeout: int = 30):
        self.tenant_id, self.client_id, self._secret = tenant_id, client_id, client_secret
        self.timeout = timeout
        self._token: str | None = None

    # -- HTTP --------------------------------------------------------------
    def _authenticate(self) -> str:
        body = urllib.parse.urlencode({
            "client_id": self.client_id,
            "client_secret": self._secret,
            "scope": "https://graph.microsoft.com/.default",
            "grant_type": "client_credentials",
        }).encode()
        url = f"https://login.microsoftonline.com/{self.tenant_id}/oauth2/v2.0/token"
        with urllib.request.urlopen(urllib.request.Request(url, data=body), timeout=self.timeout) as r:
            return json.load(r)["access_token"]

    def _get(self, url: str) -> dict:
        if not self._token:
            self._token = self._authenticate()
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {self._token}", "ConsistencyLevel": "eventual"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.load(r)
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:300]
            raise GraphError(f"GET {url} -> HTTP {exc.code}: {detail}") from exc

    def paged(self, path: str) -> Iterator[dict]:
        url: str | None = path if path.startswith("http") else f"{GRAPH}{path}"
        while url:
            page = self._get(url)
            yield from page.get("value", [])
            url = page.get("@odata.nextLink")

    # -- Collection --------------------------------------------------------
    def collect(self) -> list[Identity]:
        users = list(self.paged(f"/users?$select={USER_FIELDS}&$top=999"))

        roles_by_user: dict[str, list[str]] = {}
        for a in self.paged("/roleManagement/directory/roleAssignments?$expand=roleDefinition"):
            definition = a.get("roleDefinition") or {}
            name = PRIVILEGED_ROLES.get(definition.get("templateId", ""), definition.get("displayName", "Unknown role"))
            roles_by_user.setdefault(a["principalId"], []).append(name)

        mfa: dict[str, bool] = {}
        try:
            for row in self.paged("/reports/authenticationMethods/userRegistrationDetails"):
                mfa[row["id"]] = bool(row.get("isMfaRegistered"))
        except GraphError:
            pass  # report unavailable (licensing/permission) -> MFA state stays unknown

        return [from_graph_user(u, roles_by_user.get(u["id"], []), mfa.get(u["id"])) for u in users]


def from_graph_user(u: dict, roles: list[str], mfa_registered: bool | None) -> Identity:
    activity = u.get("signInActivity") or {}
    stamps = [parse_ts(activity.get(k)) for k in ("lastSignInDateTime", "lastNonInteractiveSignInDateTime", "lastSuccessfulSignInDateTime")]
    stamps = [s for s in stamps if s]
    return Identity(
        id=u["id"],
        upn=u.get("userPrincipalName", ""),
        display_name=u.get("displayName", ""),
        user_type=u.get("userType") or "Member",
        enabled=bool(u.get("accountEnabled", True)),
        created=parse_ts(u.get("createdDateTime")),
        last_sign_in=max(stamps) if stamps else None,
        mfa_registered=mfa_registered,
        roles=sorted(set(roles)),
        licensed=bool(u.get("assignedLicenses")),
        password_never_expires="DisablePasswordExpiration" in (u.get("passwordPolicies") or ""),
        on_premises_synced=bool(u.get("onPremisesSyncEnabled")),
        department=u.get("department") or "",
    )
