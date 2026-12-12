# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Change-ticket generator (AI-adversary roadmap R-5).

Turns remediation items into review-only change tickets for Jira, ServiceNow
and TheHive, as CSV (for bulk import) and JSON (for API import by the
operator's own tooling). Axoltek never calls those APIs: the ITSM connectors
are a Wave-4 item and stay off by default.

Every ticket carries: rollback plan, approver fields (requester, technical
approver, change approver, and CISO + change ticket for Tier 3), due date from
the SLA, the catalogue entry and the SHA-256 of the exact argv that the
approval will be bound to, and the REVIEW-BEFORE-RUN banner.

Untrusted text (titles, product names from advisories) is collapsed to one
line and CSV cells are protected against spreadsheet formula injection.
"""
from __future__ import annotations

import csv
import io
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional

from .assets import never_auto_touch_reasons
from .catalogue import CatalogueError, LoadedCatalogue, render_entry, required_tier
from .exporters import BANNER_TEXT, _csv_cell, _iso, _one_line

# Default SLA (hours) when the item carries neither due_by nor sla_hours.
DEFAULT_SLA_HOURS = {"critical": 168, "high": 720, "medium": 2160, "low": 4320, "info": 8760}
KEV_DEFAULT_SLA_HOURS = 72

_JIRA_PRIORITY = {"critical": "Highest", "high": "High", "medium": "Medium", "low": "Low", "info": "Lowest"}
_SNOW_NUM = {"critical": "1", "high": "2", "medium": "3", "low": "4", "info": "4"}
_HIVE_SEV = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 1}


def _parse(s: Any) -> Optional[datetime]:
    if not s:
        return None
    try:
        d = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def due_date(item: Dict[str, Any], now: datetime) -> str:
    """due_by from the item, else now + sla_hours, else the severity / KEV default."""
    d = _parse(item.get("due_by"))
    if d is None:
        hours = item.get("sla_hours")
        if not isinstance(hours, (int, float)) or hours <= 0:
            sev = str(item.get("severity", "medium")).lower()
            hours = KEV_DEFAULT_SLA_HOURS if item.get("kev") else DEFAULT_SLA_HOURS.get(sev, 2160)
        d = now + timedelta(hours=float(hours))
    return d.astimezone(timezone.utc).replace(microsecond=0).isoformat()


def build_change_ticket(
    item: Dict[str, Any],
    catalogue: Optional[LoadedCatalogue] = None,
    *,
    approvers: Optional[Dict[str, str]] = None,
    asset: Optional[Dict[str, Any]] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Canonical (system-neutral) ticket dict."""
    now = now or datetime.now(timezone.utc)
    approvers = approvers or {}
    sev = str(item.get("severity", "medium")).lower()
    if item.get("kev") and sev not in ("critical", "high"):
        sev = "critical"
    rendered, render_err = None, None
    if catalogue is not None and item.get("entry_id"):
        try:
            rendered = render_entry(catalogue, item["entry_id"], item.get("params") or {})
        except CatalogueError as exc:
            render_err = str(exc)
    tier = int(item.get("tier") or 2)
    if rendered is not None:
        tier = max(tier, required_tier(rendered, asset))
    if asset and never_auto_touch_reasons(asset):
        tier = 3
    asset_name = _one_line(item.get("asset") or (asset or {}).get("hostname") or "unknown", 120)
    title = _one_line(item.get("title") or (rendered.title if rendered else "Remediation"), 160)
    impl: List[str] = []
    test: List[str] = []
    rollback = "Restore from the pre-flight snapshot taken before the change."
    if rendered is not None:
        if rendered.precheck:
            impl.append("Pre-check: " + " ".join(rendered.precheck))
        if rendered.dry_run:
            impl.append("Dry-run: " + " ".join(rendered.dry_run))
        impl.append("Command (argv, no shell): " + " ".join(rendered.command))
        if rendered.postcheck:
            test.append("Post-check: " + " ".join(rendered.postcheck))
        rollback = (("Rollback argv: " + " ".join(rendered.rollback) + ". ") if rendered.rollback else "") + \
            ("Method: " + rendered.rollback_method + ". " + rendered.rollback_notes)
    else:
        impl.append("Follow the vendor advisory / Tier-1 guidance (no catalogue command selected).")
        if render_err:
            impl.append("Catalogue entry could not be rendered: " + _one_line(render_err))
    test.append("Re-scan the asset and confirm the finding is closed (retest).")
    ticket = {
        "review_banner": "REVIEW-BEFORE-RUN",
        "id": _one_line(item.get("id") or f"REM-{item.get('entry_id', 'manual')}-{asset_name}", 80),
        "summary": f"[Axoltek] {title} on {asset_name}",
        "severity": sev,
        "kev": bool(item.get("kev")),
        "cve": _one_line(item.get("cve") or "", 40),
        "finding_id": _one_line(item.get("finding_id") or "", 60),
        "asset": asset_name,
        "tier": tier,
        "change_type": "emergency" if item.get("kev") else "normal",
        "due_by": due_date(item, now),
        "created_at": now.astimezone(timezone.utc).replace(microsecond=0).isoformat(),
        "catalogue_entry": item.get("entry_id"),
        "catalogue_version": catalogue.version if catalogue else None,
        "argv_sha256": rendered.argv_sha256 if rendered else None,
        "requires_maintenance_window": bool(rendered.requires_maintenance_window) if rendered else True,
        "implementation_plan": impl,
        "test_plan": test,
        "rollback_plan": rollback,
        "requester": approvers.get("requester", ""),
        "technical_approver": approvers.get("technical_approver", ""),
        "change_approver": approvers.get("change_approver", ""),
    }
    if tier >= 3:
        ticket["ciso_approver"] = approvers.get("ciso_approver", "")
        ticket["change_ticket_ref"] = approvers.get("change_ticket_ref", "")
        ticket["tier3_note"] = "Tier 3: change ticket and CISO sign-off required; never-auto-touch assets are excluded from automation."
    return ticket


def _description(t: Dict[str, Any]) -> str:
    parts = [BANNER_TEXT, "",
             f"Severity: {t['severity']} | KEV: {'yes' if t['kev'] else 'no'} | CVE: {t['cve'] or '-'} | Tier: {t['tier']}",
             f"Asset: {t['asset']} | Due by: {t['due_by']}",
             f"Catalogue entry: {t['catalogue_entry'] or '-'} | argv sha256: {t['argv_sha256'] or '-'}",
             "", "Implementation plan:"] + ["- " + x for x in t["implementation_plan"]] + \
        ["", "Test plan:"] + ["- " + x for x in t["test_plan"]] + ["", "Rollback plan:", t["rollback_plan"]]
    return "\n".join(parts)


# ---- Jira -------------------------------------------------------------------
JIRA_COLUMNS = ["Review", "Summary", "Issue Type", "Priority", "Due Date", "Labels", "Description",
                "Rollback Plan", "Requester", "Technical Approver", "Change Approver", "CISO Approver",
                "Change Ticket", "Tier", "Argv SHA256"]


def to_jira(tickets: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    rows, issues = [], []
    for t in tickets:
        labels = ["axoltek", "review-before-run", f"tier{t['tier']}"] + (["kev"] if t["kev"] else [])
        rows.append({"Review": "REVIEW-BEFORE-RUN", "Summary": t["summary"], "Issue Type": "Change",
                     "Priority": _JIRA_PRIORITY.get(t["severity"], "Medium"), "Due Date": t["due_by"][:10],
                     "Labels": " ".join(labels), "Description": _description(t), "Rollback Plan": t["rollback_plan"],
                     "Requester": t["requester"], "Technical Approver": t["technical_approver"],
                     "Change Approver": t["change_approver"], "CISO Approver": t.get("ciso_approver", ""),
                     "Change Ticket": t.get("change_ticket_ref", ""), "Tier": t["tier"],
                     "Argv SHA256": t["argv_sha256"] or ""})
        issues.append({"fields": {"summary": t["summary"], "issuetype": {"name": "Change"},
                                  "priority": {"name": _JIRA_PRIORITY.get(t["severity"], "Medium")},
                                  "duedate": t["due_by"][:10], "labels": labels, "description": _description(t)},
                       "axoltek": t})
    return {"csv": _csv(JIRA_COLUMNS, rows), "json": {"_banner": BANNER_TEXT, "issueUpdates": issues}}


# ---- ServiceNow --------------------------------------------------------------
SNOW_COLUMNS = ["review", "short_description", "type", "priority", "risk", "impact", "end_date", "description",
                "implementation_plan", "test_plan", "backout_plan", "requested_by", "u_technical_approver",
                "u_change_approver", "u_ciso_approver", "u_tier", "u_argv_sha256"]


def to_servicenow(tickets: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    rows = []
    for t in tickets:
        n = _SNOW_NUM.get(t["severity"], "3")
        rows.append({"review": "REVIEW-BEFORE-RUN", "short_description": t["summary"], "type": t["change_type"],
                     "priority": n, "risk": "2" if t["tier"] >= 3 else "3", "impact": n,
                     "end_date": t["due_by"], "description": _description(t),
                     "implementation_plan": "\n".join(t["implementation_plan"]),
                     "test_plan": "\n".join(t["test_plan"]), "backout_plan": t["rollback_plan"],
                     "requested_by": t["requester"], "u_technical_approver": t["technical_approver"],
                     "u_change_approver": t["change_approver"], "u_ciso_approver": t.get("ciso_approver", ""),
                     "u_tier": t["tier"], "u_argv_sha256": t["argv_sha256"] or ""})
    return {"csv": _csv(SNOW_COLUMNS, rows), "json": {"_banner": BANNER_TEXT, "records": rows}}


# ---- TheHive -----------------------------------------------------------------
HIVE_COLUMNS = ["review", "title", "severity", "tlp", "pap", "tags", "description", "dueDate", "rollback"]


def to_thehive(tickets: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    cases, rows = [], []
    for t in tickets:
        tags = ["axoltek", "remediation", f"tier:{t['tier']}"] + (["kev"] if t["kev"] else []) + \
            ([f"cve:{t['cve']}"] if t["cve"] else [])
        case = {"title": t["summary"], "severity": _HIVE_SEV.get(t["severity"], 2), "tlp": 2, "pap": 2,
                "tags": tags, "description": _description(t), "flag": bool(t["kev"]),
                "tasks": [{"title": "Approve (named approver" + (" + CISO" if t["tier"] >= 3 else "") + ")"},
                          {"title": "Pre-flight snapshot"}, {"title": "Implement in maintenance window"},
                          {"title": "Post-check / retest"}, {"title": "Rollback if post-check fails"}],
                "customFields": {"dueBy": t["due_by"], "argvSha256": t["argv_sha256"] or "",
                                 "rollbackPlan": t["rollback_plan"]}}
        cases.append(case)
        rows.append({"review": "REVIEW-BEFORE-RUN", "title": t["summary"], "severity": case["severity"], "tlp": 2,
                     "pap": 2, "tags": ";".join(tags), "description": _description(t), "dueDate": t["due_by"],
                     "rollback": t["rollback_plan"]})
    return {"csv": _csv(HIVE_COLUMNS, rows), "json": {"_banner": BANNER_TEXT, "cases": cases}}


def _csv(columns: List[str], rows: List[Dict[str, Any]]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=columns, lineterminator="\n")
    w.writeheader()
    for r in rows:
        w.writerow({k: _csv_cell_multiline(r.get(k, "")) for k in columns})
    return buf.getvalue()


def _csv_cell_multiline(v: Any) -> str:
    """Like exporters._csv_cell but keeps newlines in long text fields."""
    s = str(v if v is not None else "")
    if "\n" in s:
        s = "\n".join(_csv_cell(x) if i == 0 else x.replace("\r", " ") for i, x in enumerate(s.split("\n")))
        return s
    return _csv_cell(s)


def export_tickets(items: Iterable[Dict[str, Any]], catalogue: Optional[LoadedCatalogue] = None, *,
                   system: str = "jira", approvers: Optional[Dict[str, str]] = None,
                   assets: Optional[Dict[str, Dict[str, Any]]] = None,
                   now: Optional[datetime] = None) -> Dict[str, Any]:
    """items -> {"csv": str, "json": dict} for system in jira | servicenow | thehive."""
    now = now or datetime.now(timezone.utc)
    tickets = [build_change_ticket(it, catalogue, approvers=approvers,
                                   asset=(assets or {}).get(str(it.get("asset", ""))), now=now) for it in items]
    fmt = {"jira": to_jira, "servicenow": to_servicenow, "thehive": to_thehive}.get(system)
    if fmt is None:
        raise ValueError("system must be jira, servicenow or thehive")
    out = fmt(tickets)
    out["json"]["generated_at"] = _iso(now)
    return out
