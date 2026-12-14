"""Normalised identity model, independent of where the data came from."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

# Role template IDs are identical in every Entra tenant.
# https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference
PRIVILEGED_ROLES = {
    "62e90394-69f5-4237-9190-012177145e10": "Global Administrator",
    "e8611ab8-c189-46e8-94e1-60213ab1f814": "Privileged Role Administrator",
    "7be44c8a-adaf-4e2a-84d6-ab2649e08a13": "Privileged Authentication Administrator",
    "194ae4cb-b126-40b2-bd5b-6091b380977d": "Security Administrator",
    "29232cdf-9323-42fd-ade2-1d097af3e4de": "Exchange Administrator",
    "f28a1f50-f6e7-4571-818b-6a12f2af6b6c": "SharePoint Administrator",
    "fe930be7-5e62-47db-91af-98c3a49a38b1": "User Administrator",
    "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3": "Application Administrator",
    "158c047a-c907-4556-b7ef-446551a6b5f7": "Cloud Application Administrator",
    "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9": "Conditional Access Administrator",
    "c4e39bd9-1100-46d3-8c65-fb160da0071f": "Authentication Administrator",
    "729827e3-9c14-49f7-bb1b-9608f156bbb8": "Helpdesk Administrator",
    "966707d0-3269-4727-9be2-8c3a10f19b9d": "Password Administrator",
    "3a2c62db-5318-420d-8d74-23affee5d9d5": "Intune Administrator",
    "e6d1a23a-da11-4be4-9570-befc86d067a7": "Compliance Administrator",
}
TIER0_ROLES = {
    "Global Administrator",
    "Privileged Role Administrator",
    "Privileged Authentication Administrator",
}


@dataclass
class Identity:
    id: str
    upn: str
    display_name: str
    user_type: str = "Member"          # Member | Guest
    enabled: bool = True
    created: datetime | None = None
    last_sign_in: datetime | None = None   # latest interactive or non-interactive sign-in
    mfa_registered: bool | None = None     # None = unknown (report not available)
    roles: list[str] = field(default_factory=list)
    licensed: bool = False
    password_never_expires: bool = False
    on_premises_synced: bool = False
    department: str = ""

    @property
    def is_guest(self) -> bool:
        return self.user_type.lower() == "guest"

    @property
    def privileged_roles(self) -> list[str]:
        known = set(PRIVILEGED_ROLES.values())
        return [r for r in self.roles if r in known]

    @property
    def tier0_roles(self) -> list[str]:
        return [r for r in self.roles if r in TIER0_ROLES]

    def days_since_sign_in(self, now: datetime | None = None) -> int | None:
        if not self.last_sign_in:
            return None
        return ((now or datetime.now(timezone.utc)) - self.last_sign_in).days

    def account_age_days(self, now: datetime | None = None) -> int | None:
        if not self.created:
            return None
        return ((now or datetime.now(timezone.utc)) - self.created).days


def parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))
