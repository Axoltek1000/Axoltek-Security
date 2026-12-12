# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Decoy keeper: suggests where a decoy would catch an attacker early, and keeps placed decoys fresh
(docs/dev/SWARM-WAVE5-CONTRACT.md 2.3 / 3.4).

* :func:`propose` (Tier 1, files only): at most 3 open proposals, placed near the devices on the likeliest attack
  routes (``swarm/routes.json``) or, without routes, on in-scope inventory devices. Device names come only from the
  inventory and scope, never from a model. Each proposal gets a two-person ``DECOY-DEPLOY`` card.
* When two people approve, the consumer calls :func:`release`: the decoy is planned in the existing deception
  register (``deception/register.plan_token``: plan documents, owner, approver, alert route, 90-day expiry).
* :func:`mark_placed`: a person confirms in the app that they placed it (the register entry becomes ``deployed``).
  Deviation (contract 8.1): the two signed tickets replace the ``approvals.json`` gate of
  ``register.mark_deployed``, so the entry is updated directly with a history line.
* :func:`sweep`: expiring / expired decoys (``register.sweep``). :func:`retire`: retire a proposal or decoy.

Nothing here places anything on a device: a person does that.
"""

from __future__ import annotations

import ipaddress
import re
import secrets
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from axoltek.swarm import SWARM_DIRNAME
from axoltek.swarm.stateio import iso, now_utc, parse_ts, read_json

NAME = "decoys.json"
SCHEMA = "axoltek.swarm.decoys/1"
MAX_OPEN = 3
OPEN_STATES = ("proposed", "waiting_two_people", "released")
STATES = ("proposed", "waiting_two_people", "released", "placed", "expired", "retired")
_DP = re.compile(r"^DP-[0-9a-f]{8}$")
#: Days a declined decoy is not suggested again for the same device.
DECLINE_QUIET_DAYS = 30
#: Final card status -> proposal state, for proposals still waiting for two people.
_CARD_CLOSED = {"REJECTED": "retired", "REFUSED": "retired", "FAILED": "retired", "APPROVED_LATER": "retired",
                "EXPIRED": "expired", "SKIPPED": "expired"}
#: Port -> decoy type (the closest fit for what an attacker would look for on that device).
PORT_TYPES = ((445, "canary_file"), (139, "canary_file"), (1433, "canary_db_row"), (3306, "canary_db_row"),
              (5432, "canary_db_row"), (88, "honey_spn"), (389, "honey_spn"), (636, "honey_spn"))


def path(eng: Union[str, Path]) -> Path:
    return Path(eng) / SWARM_DIRNAME / NAME


def load(eng: Union[str, Path]) -> Dict[str, Any]:
    doc = read_json(path(eng))
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA or not isinstance(doc.get("proposals"), list):
        return {"schema": SCHEMA, "generated_at": None, "proposals": [], "sweep": {"at": None, "active": 0,
                                                                                   "expiring_soon": 0, "expired": 0}}
    doc["proposals"] = [p for p in doc["proposals"] if isinstance(p, dict) and _DP.fullmatch(str(p.get("proposal_id")))
                        and p.get("state") in STATES]
    return doc


def _save(eng: Union[str, Path], doc: Dict[str, Any]) -> None:
    from axoltek.swarm.stateio import drop_temp, replace_retry, write_temp
    from axoltek.trust.sandbox import guarded_writer
    p = path(eng)
    doc["schema"] = SCHEMA
    doc["proposals"] = list(doc.get("proposals") or [])[-200:]
    tmp = write_temp(p, doc)
    try:
        with guarded_writer(p, writer="decoy-keeper"):
            replace_retry(tmp, p)
    finally:
        drop_temp(tmp)


def _candidates(e: Path) -> List[Dict[str, Any]]:
    """In-scope, not-never-touch devices, ordered by how many likely attack routes pass through them."""
    from axoltek.swarm import hitl_queue
    from axoltek.swarm.triggers import _inventory
    inv = _inventory(e)
    score: Dict[str, float] = {}
    route_of: Dict[str, str] = {}
    routes = read_json(e / SWARM_DIRNAME / "routes.json") or {}
    for r in routes.get("routes") or []:
        if not isinstance(r, dict) or r.get("state") == "closed":
            continue
        for st in r.get("steps") or []:
            a = st.get("asset") if isinstance(st, dict) else None
            if a in inv:
                score[a] = score.get(a, 0.0) + float(r.get("score") or 1)
                route_of.setdefault(a, str(r.get("route_id") or ""))
    out = []
    for ip in sorted(inv, key=lambda x: (-score.get(x, 0.0), tuple(int(p) for p in x.split(".")))):
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        if hitl_queue.asset_never_touch(e, ip):
            continue
        try:
            from axoltek.safety.never_touch import classify
            if classify(hitl_queue.inventory_host(e, ip) or {"ip": ip}):
                continue
        except Exception:
            continue
        ttype = next((t for p, t in PORT_TYPES if p in inv[ip]), "canary_file")
        out.append({"asset": ip, "route_id": route_of.get(ip), "choke_score": round(score.get(ip, 0.0), 2),
                    "token_type": ttype})
    return out


def _propose(eng: Union[str, Path], *, run_id: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    """``{"ok", "proposals": int}`` (new ones). At most 3 open proposals. Never raises."""
    try:
        e = Path(eng)
        n = now_utc(now)
        doc = load(e)
        open_ = [p for p in doc["proposals"] if p.get("state") in OPEN_STATES]
        have = {(p.get("near") or {}).get("asset") for p in doc["proposals"] if p.get("state") not in ("retired",
                                                                                                      "expired")}
        # A decoy that people declined on a card is not suggested again for that device for DECLINE_QUIET_DAYS.
        for p in doc["proposals"]:
            d = parse_ts(p.get("declined_at")) if p.get("declined_at") else None
            if d and n - d < timedelta(days=DECLINE_QUIET_DAYS):
                have.add((p.get("near") or {}).get("asset"))
        made = 0
        items: List[Dict[str, Any]] = []
        from axoltek.deception.register import DEFAULT_LIFETIME_DAYS
        for cand in _candidates(e):
            if len(open_) >= MAX_OPEN:
                break
            if cand["asset"] in have:
                continue
            pid = "DP-" + secrets.token_hex(4)
            prop = {"proposal_id": pid, "token_type": cand["token_type"],
                    "near": {"asset": cand["asset"], "route_id": cand["route_id"], "choke_score": cand["choke_score"]},
                    "expires": (n + timedelta(days=DEFAULT_LIFETIME_DAYS)).strftime("%Y-%m-%d"),
                    "state": "proposed", "card_id": None, "register_entry_id": None, "created_at": iso(n)}
            prop["card_id"] = _queue_card(e, prop, run_id, n)
            if prop["card_id"]:
                prop["state"] = "waiting_two_people"
            doc["proposals"].append(prop)
            open_.append(prop)
            have.add(cand["asset"])
            made += 1
            items.append({"proposal_id": pid, "type": cand["token_type"], "asset": cand["asset"],
                          "card_id": prop["card_id"]})
        doc["generated_at"] = iso(n)
        if made or not path(e).exists():
            _save(e, doc)
        return {"ok": True, "proposals": made, "items": items}
    except Exception:
        return {"ok": False, "error": "io_error"}


def _queue_card(e: Path, prop: Dict[str, Any], run_id: str, n: datetime) -> Optional[str]:
    from axoltek.swarm import hitl_queue
    asset = prop["near"]["asset"]
    cls = hitl_queue.classify("DECOY-DEPLOY", 3, None, asset)
    card = hitl_queue.build_card("DECOY-DEPLOY", asset, why="agent_proposal", approval_path=cls["approval_path"])
    res = hitl_queue.propose(e, run_id=str(run_id or "decoy"), source="swarm", action_id="DECOY-DEPLOY", asset=asset,
                             args={"proposal_id": prop["proposal_id"], "token_type": prop["token_type"]}, tier=3,
                             risk="R3", card=card, now=n,
                             detail={"kind": "decoy", "proposal_id": prop["proposal_id"],
                                     "token_type": prop["token_type"], "expires": prop["expires"]}, **cls)
    return res.get("card_id") if res.get("ok") else None


def _default_params(token_type: str) -> Dict[str, Any]:
    suffix = secrets.token_hex(2)
    if token_type == "canary_file":
        return {"path": f"C:\\Shares\\Finance\\salary-review-{suffix}.xlsx"}
    if token_type == "canary_db_row":
        return {"table": "customers", "column": "email"}
    if token_type == "honey_spn":
        return {"sam": f"svc_rpt{suffix}", "spn": f"HTTP/reporting-{suffix}"}
    if token_type == "decoy_tier0_account":
        return {"sam": f"adm_bkp{suffix}"}
    return {}


def _release(eng: Union[str, Path], proposal_id: str, *, names: List[str], now: Optional[datetime] = None
            ) -> Dict[str, Any]:
    """Two people approved: plan the decoy in the deception register. Never raises."""
    try:
        e = Path(eng)
        n = now_utc(now)
        from axoltek.trust.tickets import is_real_name, name_key
        clean = [" ".join(str(x).split())[:120] for x in names if str(x).strip()]
        if len({name_key(x) for x in clean}) < 2 or not all(is_real_name(x) for x in clean[:2]):
            return {"ok": False, "error": "two_people"}
        doc = load(e)
        prop = next((p for p in doc["proposals"] if p.get("proposal_id") == proposal_id), None)
        if prop is None or prop.get("state") != "waiting_two_people":
            return {"ok": False, "error": "not_found"}
        from axoltek.deception import register
        entry = register.plan_token(e, str(prop["token_type"]), _default_params(str(prop["token_type"])),
                                    owner=clean[0], approver=clean[1],
                                    alert_route="Axoltek alert service (decoy touched) -> the people named on the card",
                                    # "device://<address>": a label, never resolved as a local path or opened
                                    location="device://" + str((prop.get("near") or {}).get("asset") or "unknown"),
                                    now=n)
        prop["state"] = "released"
        prop["register_entry_id"] = entry.get("id")
        prop["expires"] = entry.get("expires") or prop.get("expires")
        _save(e, doc)
        return {"ok": True, "state": "released", "register_entry_id": entry.get("id")}
    except Exception as exc:
        # The deception register refused the plan (register.DeceptionError / tokens.PlanError): reported as a
        # refusal with its reason, never disguised as a file error.
        try:
            from axoltek.deception.register import DeceptionError
            from axoltek.deception.tokens import PlanError
            if isinstance(exc, (DeceptionError, PlanError)):
                return {"ok": False, "error": "refused", "reason": str(exc)[:300]}
        except Exception:
            pass
        return {"ok": False, "error": "io_error"}


def _mark_placed(eng: Union[str, Path], proposal_id: str, *, by: str, now: Optional[datetime] = None
                ) -> Dict[str, Any]:
    try:
        e = Path(eng)
        n = now_utc(now)
        from axoltek.trust.tickets import is_real_name
        name = " ".join(str(by or "").split())[:120]
        if not is_real_name(name):
            return {"ok": False, "error": "not_real_name"}
        doc = load(e)
        prop = next((p for p in doc["proposals"] if p.get("proposal_id") == proposal_id), None)
        if prop is None:
            return {"ok": False, "error": "not_found"}
        if prop.get("state") != "released" or not prop.get("register_entry_id"):
            return {"ok": False, "error": "not_released"}
        from axoltek.deception import register
        reg = register.load_register(e)
        entry = register._find(reg, str(prop["register_entry_id"]))
        if register.is_expired(entry, n):
            prop["state"] = "expired"
            _save(e, doc)
            return {"ok": False, "error": "expired"}
        if entry.get("status") != "planned":
            return {"ok": False, "error": "not_released"}
        entry["status"] = "deployed"
        entry["deployed_task"] = "swarm-two-person-card"
        register._history(entry, "deployed", name, n, f"two-person card {prop.get('card_id')}")
        register.save_register(e, reg)
        prop["state"] = "placed"
        prop["placed_by"] = name
        prop["placed_at"] = iso(n)
        _save(e, doc)
        return {"ok": True, "state": "placed"}
    except Exception:
        return {"ok": False, "error": "io_error"}


def _retire(eng: Union[str, Path], proposal_id: str, *, by: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    try:
        e = Path(eng)
        n = now_utc(now)
        from axoltek.trust.tickets import is_real_name
        name = " ".join(str(by or "").split())[:120]
        if not is_real_name(name):
            return {"ok": False, "error": "not_real_name"}
        doc = load(e)
        prop = next((p for p in doc["proposals"] if p.get("proposal_id") == proposal_id), None)
        if prop is None:
            return {"ok": False, "error": "not_found"}
        if prop.get("register_entry_id"):
            from axoltek.deception import register
            try:
                register.retire_token(e, str(prop["register_entry_id"]), requested_by=name, now=n)
            except Exception:
                pass
        prop["state"] = "retired"
        prop["retired_by"] = name
        prop["retired_at"] = iso(n)
        _save(e, doc)
        return {"ok": True, "state": "retired"}
    except Exception:
        return {"ok": False, "error": "io_error"}


def _sweep(eng: Union[str, Path], now: Optional[datetime] = None, *, write: bool = True) -> Dict[str, Any]:
    """``{"ok", "active", "expiring_soon", "expired"}`` from the deception register; expired proposals follow.
    ``write=False`` (views) only counts."""
    try:
        e = Path(eng)
        n = now_utc(now)
        from axoltek.deception import register
        res = register.sweep(e, now=n, write=False)
        reg = register.load_register(e)
        active = sum(1 for x in reg["entries"] if x.get("status") in ("deployed", "verified")
                     and x.get("id") not in res["expired"])
        doc = load(e)
        changed = False
        for p in doc["proposals"]:
            exp = parse_ts(str(p.get("expires") or "") + "T00:00:00Z")
            if p.get("state") in ("proposed", "waiting_two_people", "released", "placed") and exp and n >= exp:
                p["state"] = "expired"
                changed = True
        sw = {"at": iso(n), "active": active, "expiring_soon": len(res["expiring_soon"]),
              "expired": len(res["expired"])}
        if write and (path(e).exists() or changed):
            doc["sweep"] = sw
            _save(e, doc)
        return {"ok": True, "active": sw["active"], "expiring_soon": sw["expiring_soon"], "expired": sw["expired"]}
    except Exception:
        return {"ok": False, "error": "io_error"}


def _lock(e: Path):
    """One lock for ``decoys.json`` (GUI, watch child and apply child all write it)."""
    from axoltek.guard.lock import FileLock
    p = path(e)
    p.parent.mkdir(parents=True, exist_ok=True)
    return FileLock(p.with_name(NAME + ".lock"), timeout=10.0)


def _locked(fn, eng: Union[str, Path], *a: Any, **kw: Any) -> Dict[str, Any]:
    try:
        with _lock(Path(eng)):
            return fn(eng, *a, **kw)
    except Exception:
        return {"ok": False, "error": "io_error"}


def propose(eng: Union[str, Path], *, run_id: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    """``{"ok", "proposals": int}`` (new ones). At most 3 open proposals. Never raises."""
    return _locked(_propose, eng, run_id=run_id, now=now)


def release(eng: Union[str, Path], proposal_id: str, *, names: List[str], now: Optional[datetime] = None
            ) -> Dict[str, Any]:
    """Two people approved: plan the decoy in the deception register. Never raises."""
    return _locked(_release, eng, proposal_id, names=names, now=now)


def mark_placed(eng: Union[str, Path], proposal_id: str, *, by: str, now: Optional[datetime] = None
                ) -> Dict[str, Any]:
    return _locked(_mark_placed, eng, proposal_id, by=by, now=now)


def retire(eng: Union[str, Path], proposal_id: str, *, by: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    return _locked(_retire, eng, proposal_id, by=by, now=now)


def sweep(eng: Union[str, Path], now: Optional[datetime] = None, *, write: bool = True) -> Dict[str, Any]:
    """``{"ok", "active", "expiring_soon", "expired"}``; ``write=False`` (views) only counts, without the lock."""
    if not write:
        return _sweep(eng, now, write=False)
    return _locked(_sweep, eng, now, write=True)


def apply_card_states(eng: Union[str, Path], proposals: List[Dict[str, Any]], now: Optional[datetime] = None) -> int:
    """In memory: a proposal waiting for two people whose card was declined (rejected / refused / failed) becomes
    ``retired`` with ``declined_at``; a card that expired or was skipped makes it ``expired``. Returns how many
    changed. Used by the watch pass (then saved) and read-only by views."""
    waiting = [p for p in proposals if p.get("state") == "waiting_two_people" and p.get("card_id")]
    if not waiting:
        return 0
    from axoltek.swarm import hitl_queue
    closed = hitl_queue.closed_cards(eng)
    n = now_utc(now)
    k = 0
    for p in waiting:
        st = _CARD_CLOSED.get(closed.get(str(p.get("card_id"))) or "")
        if st:
            p["state"] = st
            if st == "retired":
                p["declined_at"] = iso(n)
            k += 1
    return k


def sync_cards(eng: Union[str, Path], now: Optional[datetime] = None) -> int:
    """Save :func:`apply_card_states` (watch pass). Never raises."""
    try:
        e = Path(eng)
        if not path(e).exists():
            return 0
        with _lock(e):
            doc = load(e)
            k = apply_card_states(e, doc["proposals"], now)
            if k:
                _save(e, doc)
            return k
    except Exception:
        return 0
