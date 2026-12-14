"""Identity-risk detections.

Each rule looks at one identity and returns zero or more findings. Weights
sum to a per-identity risk score (capped at 100) which drives prioritisation.
Thresholds live in ``Policy`` so they can be tuned to an organisation's own
joiner-mover-leaver and access-review standards.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Iterable

from .models import Identity

SEVERITY_ORDER = ["none", "low", "medium", "high", "critical"]
SERVICE_ACCOUNT_PATTERN =re.compile(r"^(svc|sa|service|app|sync|admin-svc)[-_.]", re.IGNORECASE)


@dataclass
class Policy:
    dormant_days: int = 90           # enabled account, no sign-in for this long
    guest_dormant_days: int = 60     # guests are reviewed more aggressively
    never_used_grace_days: int = 30  # new accounts get this long before "never signed in" fires
    privileged_dormant_days: int = 30
    max_privileged_roles: int = 2


@dataclass
class Finding:
    rule: str
    severity: str  # critical | high | medium | low
    weight: int
    detail: str
    recommendation: str
    control: str = ""  # framework mapping, e.g. ISO 27001 A.5.18


@dataclass
class Assessment:
    identity: Identity
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        return min(sum(f.weight for f in self.findings), 100)

    @property
    def risk(self) -> str:
        """Score band, but never lower than the most severe single finding
        (one critical misconfiguration is critical on its own)."""
        s = self.score
        band = "critical" if s >= 70 else "high" if s >= 40 else "medium" if s >= 20 else "low" if s > 0 else "none"
        worst = max((SEVERITY_ORDER.index(f.severity) for f in self.findings), default=0)
        return SEVERITY_ORDER[max(SEVERITY_ORDER.index(band), worst)]


Rule = Callable[[Identity, Policy, datetime], Iterable[Finding]]
RULES: list[Rule] = []


def rule(fn: Rule) -> Rule:
    RULES.append(fn)
    return fn


ISO_ACCESS_RIGHTS = "ISO 27001 A.5.18 / CE: User access control"
ISO_PRIV = "ISO 27001 A.8.2 / CE: User access control"
ISO_AUTH = "ISO 27001 A.8.5 / CE: User access control (MFA)"


@rule
def dormant_account(i: Identity, p: Policy, now: datetime):
    if not i.enabled:
        return
    days = i.days_since_sign_in(now)
    limit = p.guest_dormant_days if i.is_guest else p.dormant_days
    if days is not None and days >= limit:
        yield Finding(
            "dormant_account", "high" if i.privileged_roles else "medium", 30,
            f"No sign-in for {days} days (threshold {limit})",
            "Confirm with the line manager/sponsor; disable, then delete after the retention period.",
            ISO_ACCESS_RIGHTS,
        )


@rule
def never_signed_in(i: Identity, p: Policy, now: datetime):
    age = i.account_age_days(now)
    if i.enabled and i.last_sign_in is None and age is not None and age >= p.never_used_grace_days:
        yield Finding(
            "never_signed_in", "medium", 25,
            f"Enabled for {age} days but has never signed in",
            "Likely an orphaned joiner or abandoned invite; verify the business need or disable.",
            ISO_ACCESS_RIGHTS,
        )


@rule
def privileged_without_mfa(i: Identity, p: Policy, now: datetime):
    if i.enabled and i.privileged_roles and i.mfa_registered is False:
        yield Finding(
            "privileged_no_mfa", "critical", 50,
            f"Holds {', '.join(i.privileged_roles)} with no MFA method registered",
            "Enforce phishing-resistant MFA via Conditional Access for all admin roles immediately.",
            ISO_AUTH,
        )


@rule
def user_without_mfa(i: Identity, p: Policy, now: datetime):
    if i.enabled and not i.privileged_roles and i.mfa_registered is False:
        yield Finding(
            "no_mfa", "medium", 15, "No MFA method registered",
            "Require MFA registration (registration campaign / Conditional Access).",
            ISO_AUTH,
        )


@rule
def privileged_guest(i: Identity, p: Policy, now: datetime):
    if i.is_guest and i.privileged_roles:
        yield Finding(
            "privileged_guest", "critical", 45,
            f"External guest holds {', '.join(i.privileged_roles)}",
            "Remove the role; if external admin access is required, use a time-bound PIM assignment with access reviews.",
            ISO_PRIV,
        )


@rule
def dormant_privileged(i: Identity, p: Policy, now: datetime):
    days = i.days_since_sign_in(now)
    if i.enabled and i.privileged_roles and (days is None or days >= p.privileged_dormant_days):
        when = "never" if days is None else f"{days} days ago"
        yield Finding(
            "standing_unused_privilege", "high", 30,
            f"Privileged roles ({', '.join(i.privileged_roles)}) but last sign-in {when}",
            "Remove standing assignment; convert to PIM eligible-only if still needed.",
            ISO_PRIV,
        )


@rule
def excessive_roles(i: Identity, p: Policy, now: datetime):
    if len(i.privileged_roles) > p.max_privileged_roles:
        yield Finding(
            "excessive_privilege", "high", 20,
            f"{len(i.privileged_roles)} privileged roles: {', '.join(i.privileged_roles)}",
            "Apply least privilege; split duties across scoped roles.",
            ISO_PRIV,
        )


@rule
def disabled_with_roles(i: Identity, p: Policy, now: datetime):
    if not i.enabled and i.privileged_roles:
        yield Finding(
            "disabled_retains_roles", "medium", 15,
            f"Disabled account still assigned {', '.join(i.privileged_roles)}",
            "Strip role assignments as part of the leaver process so re-enabling cannot restore privilege.",
            ISO_ACCESS_RIGHTS,
        )


@rule
def privileged_service_account(i: Identity, p: Policy, now: datetime):
    if i.enabled and SERVICE_ACCOUNT_PATTERN.match(i.upn) and i.privileged_roles:
        yield Finding(
            "privileged_service_account", "high", 25,
            f"Service-style account with {', '.join(i.privileged_roles)}",
            "Replace with a workload identity (managed identity / service principal) scoped to the minimum API permissions.",
            ISO_PRIV,
        )


@rule
def password_never_expires(i: Identity, p: Policy, now: datetime):
    if i.enabled and i.password_never_expires and i.privileged_roles:
        yield Finding(
            "admin_password_never_expires", "medium", 10,
            "Privileged account exempt from password expiry",
            "Acceptable only with strong MFA/passwordless; otherwise remove the exemption.",
            ISO_AUTH,
        )


@rule
def disabled_but_licensed(i: Identity, p: Policy, now: datetime):
    if not i.enabled and i.licensed:
        yield Finding(
            "disabled_licensed", "low", 5, "Disabled account still consuming a licence",
            "Reclaim the licence (cost saving) once mailbox/data retention is handled.",
            ISO_ACCESS_RIGHTS,
        )


def assess(identities: list[Identity], policy: Policy, now: datetime) -> list[Assessment]:
    results = [
        Assessment(i, sorted((f for r in RULES for f in r(i, policy, now)), key=lambda f: -f.weight))
        for i in identities
    ]
    return sorted(results, key=lambda a: (-SEVERITY_ORDER.index(a.risk), -a.score, a.identity.upn))


def tenant_findings(identities: list[Identity]) -> list[str]:
    """Organisation-level observations that don't belong to one account."""
    notes = []
    gas = [i for i in identities if i.enabled and "Global Administrator" in i.roles]
    if len(gas) > 4:
        notes.append(f"{len(gas)} enabled Global Administrators - Microsoft recommends fewer than 5.")
    if len(gas) < 2:
        notes.append("Fewer than 2 Global Administrators - risk of lock-out; keep a break-glass account.")
    unknown = sum(1 for i in identities if i.mfa_registered is None)
    if unknown:
        notes.append(f"MFA status unknown for {unknown} accounts (registration report unavailable).")
    if all(i.last_sign_in is None for i in identities):
        notes.append("No sign-in data returned - signInActivity requires Entra ID P1/P2 and AuditLog.Read.All.")
    return notes
