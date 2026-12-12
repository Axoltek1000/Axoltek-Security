# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""IR-3 breach-notification timers (NZ Privacy Act 2020, AU NDB scheme, EU/UK GDPR).

VERIFY WITH LEGAL COUNSEL. This module computes planning clocks from facts the operator
supplies; it is not legal advice and it does not decide whether a breach is notifiable.

Regimes (statutory basis summarised; see docs/templates/*_breach_*.md):
  - NZ Privacy Act 2020 s 114: notify the Privacy Commissioner "as soon as practicable" after
    becoming aware of a notifiable privacy breach (no fixed hours). An internal target clock
    (default 72 h, configurable) is shown as guidance only.
  - AU Privacy Act 1988 Part IIIC (NDB): s 26WH - where there are reasonable grounds to SUSPECT
    an eligible data breach, complete a reasonable and expeditious assessment within 30 days;
    s 26WK - once there are reasonable grounds to BELIEVE, notify the OAIC (and individuals)
    as soon as practicable.
  - GDPR Art. 33: notify the supervisory authority without undue delay and, where feasible, not
    later than 72 hours after becoming aware; Art. 34: individuals without undue delay when high risk.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Dict, List, Mapping, Optional, Sequence

from axoltek.response import governance as gov

LEGAL_LABEL = "verify with legal counsel"
REGIMES = ("nz", "au", "gdpr")
DEFAULT_INTERNAL_TARGET_HOURS = 72
AT_RISK_FRACTION = 0.75


def _status(due: Optional[datetime], start: Optional[datetime], now: datetime, done: bool) -> str:
    if done:
        return "done"
    if due is None:
        return "no_fixed_deadline"
    if now >= due:
        return "overdue"
    if start and (now - start) >= (due - start) * AT_RISK_FRACTION:
        return "at_risk"
    return "running"


def _item(regime: str, obligation: str, basis: str, start: Optional[datetime], due: Optional[datetime],
          now: datetime, done: bool, guidance: str = "", template: str = "") -> Dict[str, Any]:
    return {
        "regime": regime,
        "obligation": obligation,
        "basis": basis,
        "clock_start": gov.iso(start) if start else None,
        "due_by": gov.iso(due) if due else None,
        "hours_remaining": round((due - now).total_seconds() / 3600, 1) if due else None,
        "status": _status(due, start, now, done),
        "guidance": guidance,
        "template": template,
        "label": LEGAL_LABEL,
    }


def compute_timers(
    facts: Mapping[str, Any],
    regimes: Sequence[str] = REGIMES,
    now: Optional[datetime] = None,
    internal_target_hours: int = DEFAULT_INTERNAL_TARGET_HOURS,
) -> Dict[str, Any]:
    """facts = {"aware_at": iso, "suspected_at": iso?, "believed_at": iso?,
               "notified": {"nz_opc": bool, "au_assessment": bool, "au_oaic": bool, "gdpr_sa": bool}}"""
    now = now or gov.utcnow()
    aware = gov.parse_instant(facts.get("aware_at"))
    suspected = gov.parse_instant(facts.get("suspected_at")) or aware
    believed = gov.parse_instant(facts.get("believed_at"))
    done = facts.get("notified") if isinstance(facts.get("notified"), Mapping) else {}
    errors: List[str] = []
    if aware is None:
        errors.append("aware_at must be a zone-qualified ISO 8601 timestamp")
    items: List[Dict[str, Any]] = []
    regs = [r.lower() for r in regimes]
    for r in regs:
        if r not in REGIMES:
            errors.append(f"unknown regime '{r}'")
    if aware is not None:
        if "nz" in regs:
            items.append(_item(
                "NZ Privacy Act 2020", "Notify the Office of the Privacy Commissioner (and affected individuals unless an exception applies)",
                "s 114: as soon as practicable after becoming aware", aware, None, now, bool(done.get("nz_opc")),
                guidance=f"No statutory hours. Internal target: {internal_target_hours} h from awareness "
                         f"({gov.iso(aware + timedelta(hours=internal_target_hours))}).",
                template="docs/templates/nz_privacy_act_breach_procedure.md"))
        if "au" in regs:
            start = suspected or aware
            items.append(_item(
                "AU NDB (Privacy Act 1988 Pt IIIC)", "Complete the eligible-data-breach assessment",
                "s 26WH: reasonable and expeditious, within 30 days of reasonable grounds to suspect",
                start, start + timedelta(days=30), now, bool(done.get("au_assessment")),
                template="docs/templates/au_ndb_breach_notification.md"))
            items.append(_item(
                "AU NDB (Privacy Act 1988 Pt IIIC)", "Notify the OAIC and affected individuals",
                "s 26WK / 26WL: as soon as practicable after reasonable grounds to believe", believed, None, now,
                bool(done.get("au_oaic")),
                guidance="Clock starts when the assessment concludes an eligible data breach occurred (set believed_at)."
                         if believed is None else f"Believed at {gov.iso(believed)}; notify as soon as practicable.",
                template="docs/templates/au_ndb_breach_notification.md"))
        if "gdpr" in regs:
            items.append(_item(
                "GDPR", "Notify the lead supervisory authority",
                "Art. 33(1): without undue delay and, where feasible, within 72 hours of awareness (give reasons if later)",
                aware, aware + timedelta(hours=72), now, bool(done.get("gdpr_sa")),
                template="docs/templates/gdpr_breach_notification.md"))
            items.append(_item(
                "GDPR", "Communicate to data subjects when high risk",
                "Art. 34: without undue delay", aware, None, now, bool(done.get("gdpr_subjects")),
                template="docs/templates/gdpr_breach_notification.md"))
    return {
        "schema": "axoltek.breach-timers/1",
        "roadmap_id": "IR-3",
        "computed_at": gov.iso(now),
        "label": LEGAL_LABEL,
        "disclaimer": "Planning aid only, not legal advice. Whether a breach is notifiable, and the exact deadline, must be confirmed with legal counsel per jurisdiction.",
        "errors": errors,
        "items": items,
        "overdue": [i["obligation"] for i in items if i["status"] == "overdue"],
    }
