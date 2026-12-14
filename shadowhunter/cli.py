"""shadowhunter - Entra ID identity-risk review.

    shadowhunter --mock --out reports/
    shadowhunter --tenant-id <GUID> --client-id <GUID> --out reports/   # secret from $SHADOWHUNTER_CLIENT_SECRET
"""

from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from .mock import DEFAULT_PATH, load_mock
from .report import summary, to_csv, to_html, to_json
from .rules import Policy, assess, tenant_findings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="shadowhunter", description="Flag dormant, over-privileged and risky Entra ID accounts.")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--mock", nargs="?", const=str(DEFAULT_PATH), metavar="FILE", help="use the synthetic tenant (or a Graph-shaped JSON export)")
    src.add_argument("--tenant-id", help="Entra tenant ID for a live, read-only scan")
    ap.add_argument("--client-id", help="app registration (client) ID")
    ap.add_argument("--out", default="reports", help="output directory (default: reports/)")
    ap.add_argument("--dormant-days", type=int, default=Policy.dormant_days)
    ap.add_argument("--guest-dormant-days", type=int, default=Policy.guest_dormant_days)
    ap.add_argument("--fail-on", choices=["critical", "high", "medium"], help="exit 2 if any identity reaches this risk")
    args = ap.parse_args(argv)

    if args.mock:
        identities, now, tenant = load_mock(args.mock)
    else:
        secret = os.environ.get("SHADOWHUNTER_CLIENT_SECRET")
        if not (args.client_id and secret):
            ap.error("--client-id and the SHADOWHUNTER_CLIENT_SECRET environment variable are required for live scans")
        from .graph import GraphClient

        identities = GraphClient(args.tenant_id, args.client_id, secret).collect()
        now, tenant = datetime.now(timezone.utc), args.tenant_id

    policy = Policy(dormant_days=args.dormant_days, guest_dormant_days=args.guest_dormant_days)
    results = assess(identities, policy, now)
    notes = tenant_findings(identities)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "access_review.csv").write_text(to_csv(results, now), encoding="utf-8")
    (out / "access_review.json").write_text(to_json(results, now, tenant, notes), encoding="utf-8")
    (out / "access_review.html").write_text(to_html(results, now, tenant, notes), encoding="utf-8")

    s = summary(results)
    print(f"{tenant}: {s['identities']} identities scanned, {s['flagged']} flagged")
    print("  " + "  ".join(f"{k}={v}" for k, v in s["by_risk"].items()))
    for a in results[:10]:
        if a.findings:
            print(f"  [{a.risk:>8} {a.score:>3}] {a.identity.upn}: {a.findings[0].detail}")
    for n in notes:
        print(f"  ! {n}")
    print(f"Reports: {out}/access_review.(html|csv|json)")

    if args.fail_on:
        order = ["medium", "high", "critical"]
        if any(a.risk in order[order.index(args.fail_on):] for a in results):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
