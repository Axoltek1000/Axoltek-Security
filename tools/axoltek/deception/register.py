# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Deception register and lifecycle (DC-1): plan -> deploy -> verify -> retire, with code-enforced expiry.

Register file: ``<engagement>/deception/deception-register.json`` (engagement/ is gitignored and
excluded by Export-PublicRelease.ps1)::

    {"schema": "axoltek.deception-register/1",
     "entries": [{"id", "type", "title", "owner", "approver", "created", "expires", "alert_route",
                  "location", "status", "params", "plan_path", "counter_ids", "history": [...],
                  "verification": {...} | null, "retirement": {...} | null}]}

Status vocabulary: planned | deployed | verified | verification_failed | expired | retire_pending | retired.

Expiry rules (enforced here, not just documented):
  - default lifetime 90 days, hard cap 180 days; ``expires`` can never be extended in place;
  - ``sweep`` flips every non-retired entry past ``expires`` to ``expired`` and returns loud warnings;
  - expired entries cannot be marked deployed or verified; the only path is retire -> confirm_retired,
    and ``confirm_retired`` needs post-check evidence that the object no longer exists.
Deployment requires Tier 3: scope.tier3Governance enabled and a valid dual-signed approval.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Union

from axoltek.deception.tokens import (
    TASK_TOKEN_TYPES,
    TOKEN_TYPES,
    PlanError,
    generate_plan,
    refuse_public_location,
    render_markdown,
)
from axoltek.response import governance as gov
from axoltek.safety.never_touch import classify_location

PathLike = Union[str, Path]

DEFAULT_LIFETIME_DAYS = 90
MAX_LIFETIME_DAYS = 180
EXPIRING_SOON_DAYS = 7
ACTIVE_STATES = ("planned", "deployed", "verified", "verification_failed")
REGISTER_SCHEMA = "axoltek.deception-register/1"
CANARY_SCHEMA = "axoltek.engagement-canary/1"
# Plan parameters whose host part is checked against the never-auto-touch class.
_LOCATION_PARAM_KEYS = ("base_url", "path", "location", "host", "server", "share", "unc", "target", "target_host")


class DeceptionError(ValueError):
    """A lifecycle action was refused (the register is left unchanged)."""


def _dir(eng: PathLike) -> Path:
    return Path(eng) / "deception"


def register_path(eng: PathLike) -> Path:
    return _dir(eng) / "deception-register.json"


def load_register(eng: PathLike) -> Dict[str, Any]:
    data = gov.load_json(register_path(eng), default=None)
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        data = {"schema": REGISTER_SCHEMA, "entries": []}
    return data


def save_register(eng: PathLike, reg: Dict[str, Any]) -> Path:
    reg["schema"] = REGISTER_SCHEMA
    return gov.write_json(register_path(eng), reg)


def _find(reg: Mapping[str, Any], entry_id: str) -> Dict[str, Any]:
    for e in reg.get("entries", []):
        if e.get("id") == entry_id:
            return e
    raise DeceptionError(f"no register entry '{entry_id}'")


def _history(entry: Dict[str, Any], action: str, by: str, now: datetime, note: str = "") -> None:
    entry.setdefault("history", []).append({"at": gov.iso(now), "action": action, "by": by, "note": note})


def is_expired(entry: Mapping[str, Any], now: Optional[datetime] = None) -> bool:
    exp = gov.parse_instant(str(entry.get("expires_at") or ""))
    if exp is None:
        d = str(entry.get("expires") or "")
        exp = gov.parse_instant(d + "T00:00:00Z") if d else None
    return bool(exp and (now or gov.utcnow()) >= exp)


# ---------------------------------------------------------------------------
# Per-engagement decoy URL token (replaces the fixed purple_team_canary literal)
# ---------------------------------------------------------------------------

def engagement_canary(eng: PathLike, create: bool = True, now: Optional[datetime] = None) -> Optional[Dict[str, str]]:
    """Read or create ``<eng>/deception/engagement-canary.json`` = {"param","value"}.

    The PowerShell task writes the same file with the same shape when Python is unavailable.
    """
    path = _dir(eng) / "engagement-canary.json"
    data = gov.load_json(path, default=None)
    if isinstance(data, dict) and data.get("param") and data.get("value"):
        return {"param": str(data["param"]), "value": str(data["value"])}
    if not create:
        return None
    doc = {
        "schema": CANARY_SCHEMA,
        "param": "q" + secrets.token_hex(4),
        "value": secrets.token_urlsafe(24),
        "created": gov.iso(now or gov.utcnow()),
    }
    gov.write_json(path, doc)
    return {"param": doc["param"], "value": doc["value"]}


# ---------------------------------------------------------------------------
# Lifecycle
# ---------------------------------------------------------------------------

def plan_token(
    eng: PathLike,
    token_type: str,
    params: Mapping[str, Any],
    *,
    owner: str,
    approver: str,
    alert_route: str,
    location: str = "",
    lifetime_days: int = DEFAULT_LIFETIME_DAYS,
    now: Optional[datetime] = None,
    write: bool = True,
) -> Dict[str, Any]:
    """Create a ``planned`` register entry and its plan documents. Creates nothing in production."""
    now = now or gov.utcnow()
    if token_type not in TOKEN_TYPES:
        raise DeceptionError(f"unknown honeytoken type '{token_type}'")
    if gov.is_placeholder(owner):
        raise DeceptionError("owner must be a real, named person")
    if gov.is_placeholder(approver):
        raise DeceptionError("approver must be a real, named person")
    if " ".join(owner.split()).lower() == " ".join(approver.split()).lower():
        raise DeceptionError("owner and approver must be different people")
    if gov.is_placeholder(alert_route):
        raise DeceptionError("alert_route must name where the alert goes (e.g. 'Sentinel rule X -> SOC on-call')")
    if not isinstance(lifetime_days, int) or lifetime_days < 1:
        raise DeceptionError("lifetime_days must be a positive integer")
    if lifetime_days > MAX_LIFETIME_DAYS:
        raise DeceptionError(f"lifetime_days {lifetime_days} exceeds the hard cap of {MAX_LIFETIME_DAYS} days")
    # Never-auto-touch class (DC, backup, hypervisor, OT/ICS): no decoy is ever planted on these
    # hosts by an automated plan. Checked on the host part of every location-like value.
    for candidate in [location] + [str(v) for k, v in params.items() if k in _LOCATION_PARAM_KEYS]:
        nat = classify_location(candidate)
        if nat:
            raise DeceptionError(
                f"location '{candidate}' points at a never-auto-touch host ({', '.join(nat)}: domain "
                "controllers, backup servers, hypervisors, OT); decoys are never planned there, place it manually "
                "under a separate Tier-3 change if truly required")
    for candidate in [location] + [str(v) for k, v in params.items() if k in ("base_url", "path", "location")]:
        why = refuse_public_location(candidate)
        if why:
            raise DeceptionError(why)
    expires_dt = now + timedelta(days=lifetime_days)
    expires = expires_dt.strftime("%Y-%m-%d")
    token_id = "DC-" + secrets.token_hex(4).upper()
    try:
        plan = generate_plan(token_type, token_id, params, expires)
    except PlanError as exc:
        raise DeceptionError(str(exc)) from exc
    entry: Dict[str, Any] = {
        "id": token_id,
        "type": token_type,
        "title": plan["title"],
        "owner": owner.strip(),
        "approver": approver.strip(),
        "created": gov.iso(now),
        "expires": expires,
        "expires_at": gov.iso(expires_dt),
        "alert_route": alert_route.strip(),
        "location": location.strip(),
        "status": "planned",
        "params": plan["params"],
        "counter_ids": plan["counter_ids"],
        "plan_path": f"deception/plans/{token_id}.md",
        "verification": None,
        "retirement": None,
        "history": [],
    }
    _history(entry, "planned", owner.strip(), now)
    if write:
        plans = _dir(eng) / "plans"
        gov.write_json(plans / f"{token_id}.json", {"entry_id": token_id, "plan": plan})
        (plans / f"{token_id}.md").write_text(render_markdown(entry, plan), encoding="utf-8")
        reg = load_register(eng)
        reg["entries"].append(entry)
        save_register(eng, reg)
    entry["_plan"] = plan
    return entry


def mark_deployed(
    eng: PathLike,
    entry_id: str,
    *,
    deployed_by: str,
    task_id: str = "",
    scope: Optional[Mapping[str, Any]] = None,
    approvals: Optional[Sequence[Mapping[str, Any]]] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Record that the operator deployed the token. Tier-3 gated (scope + dual-signed approval)."""
    now = now or gov.utcnow()
    scope = scope if scope is not None else gov.load_scope(eng)
    approvals = approvals if approvals is not None else gov.load_approvals(eng)
    reg = load_register(eng)
    entry = _find(reg, entry_id)
    if is_expired(entry, now):
        raise DeceptionError(f"{entry_id} expired on {entry.get('expires')}; it cannot be deployed - retire it")
    if entry.get("status") != "planned":
        raise DeceptionError(f"{entry_id} is '{entry.get('status')}', only a planned entry can be marked deployed")
    ok, reasons = gov.check_tier3_governance(scope)
    task = task_id or _task_for_type(entry.get("type", ""), entry.get("params", {}).get("provider"))
    ok2, reasons2 = gov.check_approval(gov.find_approval(approvals, task) if task else None, tier=3, now=now)
    if not (ok and ok2):
        raise DeceptionError(f"Tier-3 gate refused deployment of {entry_id} (task {task or 'none'}): " + "; ".join(reasons + reasons2))
    if gov.is_placeholder(deployed_by):
        raise DeceptionError("deployed_by must be a real, named person")
    entry["status"] = "deployed"
    entry["deployed_task"] = task
    _history(entry, "deployed", deployed_by.strip(), now)
    save_register(eng, reg)
    return entry


def _task_for_type(token_type: str, provider: Optional[str] = None) -> str:
    for task, (ttype, base) in TASK_TOKEN_TYPES.items():
        if ttype == token_type and (not base.get("provider") or base.get("provider") == provider):
            return task
    return "T3-DECEPTION-01"


def _verify_evidence(entry: Mapping[str, Any], ev: Mapping[str, Any]) -> List[str]:
    """Return failures for the post-deploy evidence (empty list = verified)."""
    t = entry.get("type")
    fails: List[str] = []
    if t == "canary_cloud_key":
        for key in ("attachedPolicies", "inlinePolicies", "groups", "roleAssignments", "apiPermissions", "roleBindings"):
            if key in ev and ev[key]:
                fails.append(f"{key} is not empty: the canary identity must have zero permissions")
        provider = entry.get("params", {}).get("provider")
        if provider == "aws" and "AWSDenyAll" not in str(ev.get("permissionsBoundary", "")):
            fails.append("permissions boundary AWSDenyAll is not attached")
        if not any(k in ev for k in ("attachedPolicies", "inlinePolicies", "roleAssignments", "apiPermissions", "roleBindings")):
            fails.append("no permission evidence supplied")
    elif t in ("honey_spn", "decoy_tier0_account"):
        if "memberOf" not in ev:
            fails.append("memberOf evidence missing")
        elif ev.get("memberOf"):
            fails.append("account has group memberships; it must have none")
        if not ev.get("accountExpirationDate") and not ev.get("AccountExpirationDate"):
            fails.append("AccountExpirationDate is not set")
        if not ev.get("logonWorkstations") and not ev.get("LogonWorkstations"):
            fails.append("LogonWorkstations restriction is not set")
        if t == "honey_spn":
            spns = ev.get("servicePrincipalNames") or []
            want = entry.get("params", {}).get("spn")
            if want and want not in spns:
                fails.append(f"SPN {want} not registered")
    elif t == "canary_file":
        if ev.get("auditRulePresent") is not True:
            fails.append("read-audit rule not present")
    elif t == "canary_db_row":
        if ev.get("rowCount") != 1:
            fails.append("expected exactly one canary row")
    elif t == "decoy_url":
        if not ev.get("ruleId"):
            fails.append("WAF / web-log rule id missing")
    if ev.get("alertRouteTested") is False:
        fails.append("alert route was not tested")
    return fails


def verify_token(eng: PathLike, entry_id: str, evidence: Mapping[str, Any], *, verified_by: str,
                 now: Optional[datetime] = None) -> Dict[str, Any]:
    now = now or gov.utcnow()
    reg = load_register(eng)
    entry = _find(reg, entry_id)
    if is_expired(entry, now):
        entry["status"] = "expired"
        save_register(eng, reg)
        raise DeceptionError(f"{entry_id} EXPIRED on {entry.get('expires')}; verification refused - retire it now")
    if entry.get("status") not in ("deployed", "verified", "verification_failed"):
        raise DeceptionError(f"{entry_id} is '{entry.get('status')}'; deploy it before verifying")
    fails = _verify_evidence(entry, evidence or {})
    entry["verification"] = {"at": gov.iso(now), "by": verified_by, "passed": not fails, "failures": fails}
    entry["status"] = "verified" if not fails else "verification_failed"
    _history(entry, "verified" if not fails else "verification_failed", verified_by, now, "; ".join(fails))
    save_register(eng, reg)
    return entry


def sweep(eng: PathLike, now: Optional[datetime] = None, write: bool = True) -> Dict[str, Any]:
    """Flag expired entries (status -> expired) and list ones expiring within 7 days."""
    now = now or gov.utcnow()
    reg = load_register(eng)
    expired, soon, warnings = [], [], []
    changed = False
    for e in reg["entries"]:
        if e.get("status") in ("retired",):
            continue
        if is_expired(e, now):
            if e.get("status") != "retire_pending" and e.get("status") != "expired":
                e["status"] = "expired"
                _history(e, "expired", "axoltek-sweep", now)
                changed = True
            expired.append(e["id"])
            warnings.append(f"!!! HONEYTOKEN {e['id']} ({e.get('type')}) EXPIRED {e.get('expires')} and is still "
                            f"'{e.get('status')}': RETIRE IT NOW (owner {e.get('owner')}) !!!")
        else:
            exp = gov.parse_instant(str(e.get("expires_at") or ""))
            if exp and exp - now <= timedelta(days=EXPIRING_SOON_DAYS):
                soon.append(e["id"])
                warnings.append(f"honeytoken {e['id']} expires {e.get('expires')}: schedule retirement")
    if changed and write:
        save_register(eng, reg)
    return {"expired": expired, "expiring_soon": soon, "warnings": warnings, "count": len(reg["entries"])}


def retire_token(eng: PathLike, entry_id: str, *, requested_by: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Move an entry to retire_pending and return the retirement steps + post-check."""
    now = now or gov.utcnow()
    reg = load_register(eng)
    entry = _find(reg, entry_id)
    if entry.get("status") == "retired":
        raise DeceptionError(f"{entry_id} is already retired")
    plan_doc = gov.load_json(_dir(eng) / "plans" / f"{entry_id}.json", default={}) or {}
    plan = plan_doc.get("plan") or {}
    if not plan:
        try:
            plan = generate_plan(entry["type"], entry_id, {**entry.get("params", {}), **_regen_params(eng, entry)}, entry["expires"])
        except (PlanError, KeyError):
            plan = {"retire": [], "retire_verify": []}
    entry["status"] = "retire_pending"
    entry["retirement"] = {"requested_at": gov.iso(now), "requested_by": requested_by, "confirmed": False,
                           "steps": plan.get("retire", []), "post_check": plan.get("retire_verify", [])}
    _history(entry, "retire_requested", requested_by, now)
    save_register(eng, reg)
    return entry


def _regen_params(eng: PathLike, entry: Mapping[str, Any]) -> Dict[str, Any]:
    if entry.get("type") == "decoy_url":
        c = engagement_canary(eng, create=False) or {}
        return {"param": c.get("param", ""), "value": c.get("value", "")}
    return {}


def confirm_retired(eng: PathLike, entry_id: str, evidence: Mapping[str, Any], *, confirmed_by: str,
                    now: Optional[datetime] = None) -> Dict[str, Any]:
    """Close retirement only with post-check evidence that the object no longer exists."""
    now = now or gov.utcnow()
    reg = load_register(eng)
    entry = _find(reg, entry_id)
    if entry.get("status") != "retire_pending":
        raise DeceptionError(f"{entry_id} is '{entry.get('status')}'; request retirement first")
    if evidence.get("exists") is not False:
        entry.setdefault("retirement", {})["last_check"] = {"at": gov.iso(now), "by": confirmed_by, "passed": False}
        _history(entry, "retire_check_failed", confirmed_by, now, "post-check did not prove deletion")
        save_register(eng, reg)
        raise DeceptionError(f"{entry_id}: post-check does not prove the object was deleted (evidence.exists must be false)")
    entry["status"] = "retired"
    entry["retirement"].update({"confirmed": True, "confirmed_at": gov.iso(now), "confirmed_by": confirmed_by,
                                "evidence": {k: v for k, v in evidence.items() if k in ("exists", "checked_with", "output")}})
    _history(entry, "retired", confirmed_by, now)
    save_register(eng, reg)
    return entry


# ---------------------------------------------------------------------------
# Hook used by the T3 canary tasks in Invoke-Tier2And3Validation.ps1
# ---------------------------------------------------------------------------

def _default_params(eng: PathLike, token_type: str, base: Mapping[str, Any], scope: Mapping[str, Any]) -> Dict[str, Any]:
    cfg = gov.load_json(_dir(eng) / "deception-config.json", default={}) or {}
    params: Dict[str, Any] = dict(base)
    params.update(cfg.get(token_type, {}) if isinstance(cfg.get(token_type), dict) else {})
    domains = gov.in_scope_domains(scope)
    suffix = secrets.token_hex(2)
    if token_type == "honey_spn":
        params.setdefault("sam", f"svc_sqlrpt{suffix}")
        if "spn" not in params and domains:
            params["spn"] = f"MSSQLSvc/sqlrpt{suffix}.{domains[0]}:1433"
    elif token_type == "decoy_tier0_account":
        params.setdefault("sam", f"adm_bkp{suffix}")
    elif token_type == "decoy_url":
        c = engagement_canary(eng)
        params.setdefault("param", c["param"])
        params.setdefault("value", c["value"])
        if "base_url" not in params and domains:
            params["base_url"] = f"https://{domains[0]}"
        params.setdefault("path", "/admin-legacy/export")
    return params


def task_hook(eng: PathLike, task_id: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Summarise (and if needed, plan) the honeytoken behind a T3 canary task.

    Never deploys anything. A plan is created only when an approval record exists for the task
    (owner = approvedBy, approver = cisoSignoffBy) and no active entry of that type exists.
    """
    now = now or gov.utcnow()
    out: Dict[str, Any] = {"task": task_id, "type": None, "entries": [], "expired": [], "warnings": [],
                           "planned_now": None, "plan_error": None, "canary": None}
    if task_id not in TASK_TOKEN_TYPES:
        out["plan_error"] = "task has no honeytoken mapping"
        return out
    token_type, base = TASK_TOKEN_TYPES[task_id]
    out["type"] = token_type
    sw = sweep(eng, now)
    out["warnings"] = sw["warnings"]
    out["expired"] = sw["expired"]
    if token_type == "decoy_url":
        out["canary"] = engagement_canary(eng, now=now)
    reg = load_register(eng)
    active = [e for e in reg["entries"] if e.get("type") == token_type and e.get("status") in ACTIVE_STATES
              and (token_type != "canary_cloud_key" or e.get("params", {}).get("provider") == base.get("provider"))]
    if not active:
        scope = gov.load_scope(eng)
        appr = gov.find_approval(gov.load_approvals(eng), task_id) or {}
        owner, approver = str(appr.get("approvedBy", "") or ""), str(appr.get("cisoSignoffBy", "") or "")
        gov_cfg = scope.get("tier3Governance") if isinstance(scope.get("tier3Governance"), dict) else {}
        dec_cfg = scope.get("deception") if isinstance(scope.get("deception"), dict) else {}
        route = str(dec_cfg.get("alertRoute") or gov_cfg.get("alertRoute") or "")
        if gov.is_placeholder(owner) or gov.is_placeholder(approver):
            out["plan_error"] = "no dual-signed approval record for this task yet; no plan generated"
        elif gov.is_placeholder(route):
            out["plan_error"] = "set scope.deception.alertRoute (where honeytoken alerts go) to generate a plan"
        else:
            try:
                e = plan_token(eng, token_type, _default_params(eng, token_type, base, scope), owner=owner,
                               approver=approver, alert_route=route, now=now)
                e.pop("_plan", None)
                out["planned_now"] = e["id"]
                active = [e]
            except DeceptionError as exc:
                out["plan_error"] = str(exc)
    out["entries"] = [{k: e.get(k) for k in ("id", "status", "expires", "plan_path", "owner")} for e in active]
    return out
