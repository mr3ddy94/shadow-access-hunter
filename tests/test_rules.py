from datetime import datetime, timedelta, timezone

from shadowhunter.cli import main
from shadowhunter.graph import from_graph_user
from shadowhunter.mock import load_mock
from shadowhunter.models import Identity
from shadowhunter.rules import Policy, assess, tenant_findings

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def ident(**kw) -> Identity:
    base = dict(id="1", upn="user@x.example", display_name="User", created=NOW - timedelta(days=400),
                last_sign_in=NOW - timedelta(days=1), mfa_registered=True)
    base.update(kw)
    return Identity(**base)


def rules_for(i: Identity, policy: Policy | None = None) -> set[str]:
    return {f.rule for f in assess([i], policy or Policy(), NOW)[0].findings}


def test_healthy_user_has_no_findings():
    a = assess([ident()], Policy(), NOW)[0]
    assert a.findings == [] and a.risk == "none"


def test_dormant_threshold_is_inclusive_and_configurable():
    assert "dormant_account" in rules_for(ident(last_sign_in=NOW - timedelta(days=90)))
    assert "dormant_account" not in rules_for(ident(last_sign_in=NOW - timedelta(days=89)))
    assert "dormant_account" in rules_for(ident(last_sign_in=NOW - timedelta(days=45)), Policy(dormant_days=30))


def test_guests_use_stricter_dormancy():
    assert "dormant_account" in rules_for(ident(user_type="Guest", last_sign_in=NOW - timedelta(days=65)))


def test_never_signed_in_respects_grace_period():
    assert "never_signed_in" in rules_for(ident(last_sign_in=None, created=NOW - timedelta(days=40)))
    assert "never_signed_in" not in rules_for(ident(last_sign_in=None, created=NOW - timedelta(days=5)))


def test_admin_without_mfa_is_critical_even_with_low_score():
    a = assess([ident(roles=["User Administrator"], mfa_registered=False)], Policy(), NOW)[0]
    assert "privileged_no_mfa" in {f.rule for f in a.findings}
    assert a.risk == "critical"


def test_unknown_mfa_does_not_fire():
    assert "no_mfa" not in rules_for(ident(mfa_registered=None))


def test_privileged_guest_and_service_account():
    assert "privileged_guest" in rules_for(ident(user_type="Guest", roles=["Security Administrator"]))
    assert "privileged_service_account" in rules_for(ident(upn="svc-sync@x.example", roles=["Exchange Administrator"]))


def test_non_privileged_roles_are_ignored():
    assert rules_for(ident(roles=["Reports Reader"])) == set()


def test_disabled_account_rules():
    found = rules_for(ident(enabled=False, roles=["Compliance Administrator"], licensed=True,
                            last_sign_in=NOW - timedelta(days=300)))
    assert {"disabled_retains_roles", "disabled_licensed"} <= found
    assert "dormant_account" not in found  # disabled accounts are not "dormant risk"


def test_tenant_findings_global_admin_count():
    gas = [ident(id=str(n), roles=["Global Administrator"]) for n in range(6)]
    assert any("Global Administrators" in n for n in tenant_findings(gas))


def test_graph_mapping_uses_latest_sign_in_and_flags():
    u = {
        "id": "abc", "userPrincipalName": "a@x.example", "displayName": "A", "userType": "Member",
        "accountEnabled": True, "createdDateTime": "2025-01-01T00:00:00Z",
        "signInActivity": {"lastSignInDateTime": "2026-01-01T00:00:00Z", "lastNonInteractiveSignInDateTime": "2026-06-01T00:00:00Z"},
        "assignedLicenses": [{"skuId": "x"}], "passwordPolicies": "DisablePasswordExpiration",
    }
    i = from_graph_user(u, ["Global Administrator"], True)
    assert i.last_sign_in.month == 6 and i.licensed and i.password_never_expires and i.tier0_roles


def test_mock_tenant_end_to_end(tmp_path):
    identities, now, _ = load_mock()
    results = {a.identity.upn.split("@")[0]: a for a in assess(identities, Policy(), now)}
    assert results["m.harris"].risk == "critical"
    assert results["svc-backup"].risk == "critical"
    assert results["new.starter"].findings[0].rule == "never_signed_in"
    assert results["it.lead"].findings == []
    assert main(["--mock", "--out", str(tmp_path), "--fail-on", "critical"]) == 2
    assert (tmp_path / "access_review.html").exists()
    assert (tmp_path / "access_review.csv").read_text().count("\n") == 14  # header + 13 flagged
