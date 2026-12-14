"""CSV / JSON / HTML outputs for an access review."""

from __future__ import annotations

import csv
import html
import io
import json
from collections import Counter
from datetime import datetime

from .rules import Assessment

RISK_COLOURS = {"critical": "#b71c1c", "high": "#e65100", "medium": "#f9a825", "low": "#558b2f", "none": "#9e9e9e"}


def summary(assessments: list[Assessment]) -> dict:
    risks = Counter(a.risk for a in assessments)
    rules = Counter(f.rule for a in assessments for f in a.findings)
    return {
        "identities": len(assessments),
        "flagged": sum(1 for a in assessments if a.findings),
        "by_risk": {k: risks.get(k, 0) for k in ["critical", "high", "medium", "low", "none"]},
        "by_rule": dict(rules.most_common()),
        "privileged": sum(1 for a in assessments if a.identity.privileged_roles),
        "guests": sum(1 for a in assessments if a.identity.is_guest),
    }


def to_csv(assessments: list[Assessment], now: datetime) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["risk", "score", "upn", "display_name", "type", "enabled", "days_since_sign_in", "mfa_registered",
                "privileged_roles", "findings", "recommended_actions", "reviewer_decision", "reviewer_notes"])
    for a in assessments:
        if not a.findings:
            continue
        i = a.identity
        days = i.days_since_sign_in(now)
        w.writerow([
            a.risk, a.score, i.upn, i.display_name, i.user_type, i.enabled, "never" if days is None else days,
            {True: "yes", False: "no", None: "unknown"}[i.mfa_registered], "; ".join(i.privileged_roles),
            " | ".join(f.detail for f in a.findings), " | ".join(dict.fromkeys(f.recommendation for f in a.findings)),
            "", "",  # left blank for the access reviewer: Keep / Remove / Modify
        ])
    return buf.getvalue()


def to_json(assessments: list[Assessment], now: datetime, tenant: str, notes: list[str]) -> str:
    return json.dumps({
        "tenant": tenant, "as_of": now.isoformat(), "summary": summary(assessments), "tenant_findings": notes,
        "identities": [{
            "upn": a.identity.upn, "display_name": a.identity.display_name, "risk": a.risk, "score": a.score,
            "roles": a.identity.roles, "findings": [f.__dict__ for f in a.findings],
        } for a in assessments if a.findings],
    }, indent=2)


def to_html(assessments: list[Assessment], now: datetime, tenant: str, notes: list[str]) -> str:
    e = html.escape
    s = summary(assessments)
    tiles = "".join(
        f'<div class=tile style="border-top:4px solid {RISK_COLOURS[k]}"><b>{v}</b><span>{k}</span></div>'
        for k, v in s["by_risk"].items() if k != "none"
    )
    rows = []
    for a in assessments:
        if not a.findings:
            continue
        i = a.identity
        days = i.days_since_sign_in(now)
        items = "".join(
            f"<li><b>{e(f.severity)}</b> {e(f.detail)}<br><small>&rarr; {e(f.recommendation)} <i>({e(f.control)})</i></small></li>"
            for f in a.findings
        )
        rows.append(
            f'<tr><td><span class=pill style="background:{RISK_COLOURS[a.risk]}">{a.risk} {a.score}</span></td>'
            f"<td><b>{e(i.display_name)}</b><br><small>{e(i.upn)}</small></td><td>{e(i.user_type)}{'' if i.enabled else ' (disabled)'}</td>"
            f"<td>{'never' if days is None else days}</td><td>{e(', '.join(i.privileged_roles) or '-')}</td><td><ul>{items}</ul></td></tr>"
        )
    rules = "".join(f"<tr><td><code>{e(k)}</code></td><td class=num>{v}</td></tr>" for k, v in s["by_rule"].items())
    note_html = "".join(f"<li>{e(n)}</li>" for n in notes) or "<li>None</li>"
    return f"""<!doctype html><html lang=en><head><meta charset=utf-8><title>Shadow Access Hunter - {e(tenant)}</title>
<style>body{{font:14px/1.5 system-ui,sans-serif;margin:2rem auto;max-width:1200px;padding:0 1rem;color:#1d1d1f}}
.tiles{{display:flex;gap:1rem;margin:1rem 0}}.tile{{background:#fafafa;padding:.8rem 1.2rem;border-radius:8px;min-width:110px}}
.tile b{{display:block;font-size:1.8rem}}.tile span{{text-transform:capitalize;color:#555}}
table{{border-collapse:collapse;width:100%;margin-bottom:1.5rem}}td,th{{border-bottom:1px solid #e5e5e5;padding:.5rem;text-align:left;vertical-align:top}}
th{{background:#f5f5f7}}.pill{{color:#fff;border-radius:999px;padding:.15rem .6rem;font-weight:600;white-space:nowrap}}
ul{{margin:0;padding-left:1.1rem}}.num{{text-align:right}}</style></head><body>
<h1>Entra ID Identity-Risk Review</h1>
<p>{e(tenant)} &middot; data as of {now:%d %b %Y %H:%M} UTC &middot; {s['identities']} identities, {s['flagged']} flagged, {s['privileged']} privileged, {s['guests']} guests</p>
<div class=tiles>{tiles}</div>
<h2>Tenant-level observations</h2><ul>{note_html}</ul>
<h2>Flagged identities</h2>
<table><tr><th>Risk</th><th>Identity</th><th>Type</th><th>Days since sign-in</th><th>Privileged roles</th><th>Findings &amp; actions</th></tr>{''.join(rows)}</table>
<h2>Findings by rule</h2><table><tr><th>Rule</th><th>Count</th></tr>{rules}</table>
<p><small>Generated by Shadow Access Hunter (read-only). Validate each finding with the account owner before remediation.</small></p>
</body></html>"""
