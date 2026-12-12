# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Responder: drafts a response package when an attack is seen (docs/dev/SWARM-WAVE5-CONTRACT.md 2.2 / 3.4).

The Conductor calls :func:`draft` for watch triggers ``alert`` / ``decoy_trip`` / ``agent_tempo`` / ``llm_spend``.
A draft is files only (``swarm/response/RSP-<8hex>/``: ``package.json``, ``containment.md``, ``dfir-pack.json``,
``breach-timers.json``) plus one line in ``swarm/response-index.json``. Nothing on the network changes.

A two-person ``CONTAINMENT`` card ("release the package") is queued ONLY when there are at least two independent
detector signals (distinct detector classes, the same rule as ``response/containment.py``) and the device is not on
the never-isolate list (domain controllers, backup servers, hypervisors, industrial devices). A model or an AI
agent can never be the origin: signals come from detectors, the recorded origin is the first human approver at
release time. The containment steps keep their ``{placeholders}`` for the person to fill in; the package is carried
out by a person, never by this app.
"""

from __future__ import annotations

import json
import re
import secrets
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from axoltek.swarm import SWARM_DIRNAME
from axoltek.swarm.stateio import atomic_write, iso, now_utc, parse_ts, read_json

INDEX_NAME = "response-index.json"
SCHEMA = "axoltek.swarm.response/1"
TRIGGERS = ("alert", "decoy_trip", "agent_tempo", "llm_spend")
#: Trigger kind -> detector class (``response.governance.DEFAULT_DETECTOR_SOURCES``): one class = one signal.
SIGNAL_SOURCES = {"alert": "siem", "decoy_trip": "honeytoken", "agent_tempo": "ueba", "llm_spend": "casb",
                  "agentic_pack": "ids", "decoy": "honeytoken", "tempo": "ueba"}
SIGNAL_KINDS = ("alert", "decoy", "tempo", "llm_spend", "agentic_pack")
FILES = ("package.json", "containment.md", "dfir-pack.json", "breach-timers.json")
DEFAULT_RUNBOOK = "edr-isolate-defender"
DRAFT_EXPIRY_H = 72
MAX_ITEMS = 500
_RSP = re.compile(r"^RSP-[0-9a-f]{8}$")


def index_path(eng: Union[str, Path]) -> Path:
    return Path(eng) / SWARM_DIRNAME / INDEX_NAME


def package_dir(eng: Union[str, Path], response_id: str) -> Optional[Path]:
    if not isinstance(response_id, str) or not _RSP.fullmatch(response_id):
        return None
    return Path(eng) / SWARM_DIRNAME / "response" / response_id


def load_index(eng: Union[str, Path]) -> Dict[str, Any]:
    doc = read_json(index_path(eng))
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA or not isinstance(doc.get("items"), list):
        return {"schema": SCHEMA, "items": []}
    doc["items"] = [i for i in doc["items"] if isinstance(i, dict) and _RSP.fullmatch(str(i.get("response_id")))]
    return doc


def _save_index(eng: Union[str, Path], doc: Dict[str, Any]) -> None:
    from axoltek.swarm.stateio import drop_temp, replace_retry, write_temp
    from axoltek.trust.sandbox import guarded_writer
    p = index_path(eng)
    doc["schema"] = SCHEMA
    doc["items"] = list(doc.get("items") or [])[-MAX_ITEMS:]
    tmp = write_temp(p, doc)
    try:
        with guarded_writer(p, writer="responder"):
            replace_retry(tmp, p)
    finally:
        drop_temp(tmp)


def _signals(trigger: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for s in trigger.get("signals") or []:
        if isinstance(s, dict) and s.get("source") in SIGNAL_KINDS:
            ev = s.get("evidence_id")
            out.append({"source": s["source"], "evidence_id": ev if isinstance(ev, str) else None})
    if not out:
        kind = str(trigger.get("kind"))
        src = {"alert": "alert", "decoy_trip": "decoy", "agent_tempo": "tempo", "llm_spend": "llm_spend"}.get(kind)
        if src:
            out.append({"source": src, "evidence_id": None})
    return out[:20]


def independent_count(signals: List[Dict[str, Any]]) -> int:
    """Distinct detector classes (the same allowlist + de-duplication as response/containment.py)."""
    from axoltek.response import containment
    sig = [{"id": f"S{i}", "source": SIGNAL_SOURCES.get(str(s.get("source")), ""), "kind": "detector",
            "origin": None} for i, s in enumerate(signals)]
    sources, problems = containment._independent_sources(sig, None, [])
    return 0 if problems else len(sources)


def _never_isolate(eng: Path, asset: Optional[str]) -> bool:
    if not asset:
        return True                                   # no device named: never offer to isolate anything
    try:
        from axoltek.response import governance as gov
        from axoltek.swarm import hitl_queue
        host = hitl_queue.inventory_host(eng, asset) or {"ip": asset}
        scope = gov.load_scope(eng)
        if gov.never_touch_class(host, scope):
            return True
        return bool(hitl_queue.asset_never_touch(eng, asset))
    except Exception:
        return True                                   # any doubt: never isolate


def _runbook_spec(runbook_id: str) -> Dict[str, Any]:
    """The runbook with its ``{placeholders}`` kept (a person fills in the device id when carrying it out)."""
    from axoltek.response import containment
    books = containment.load_runbooks()
    book = dict(books.get(runbook_id) or {})
    if not book:
        raise ValueError("runbook missing")
    params = sorted((book.get("params") or {}).keys())
    book["params"] = {}
    spec = containment.render_runbook(runbook_id, {}, runbooks={runbook_id: book})
    spec["fill_in"] = params
    return spec


def _timers(detected_at: datetime) -> Dict[str, Any]:
    """Planning reminders only. The real deadlines depend on the organisation's law and contracts."""
    return {"schema": "axoltek.swarm.breach-timers/1", "detected_at": iso(detected_at),
            "note": "Reminders for planning only. Check the deadlines that apply to you (law, contracts, insurer).",
            "reminders": [{"id": "decide_if_incident", "due": iso(detected_at + timedelta(hours=24))},
                          {"id": "notify_if_required", "due": iso(detected_at + timedelta(hours=72))},
                          {"id": "lessons_learned", "due": iso(detected_at + timedelta(days=14))}]}


def _lock(e: Path):
    """One lock for ``response-index.json`` and the package folders (GUI, watch child and apply child)."""
    from axoltek.guard.lock import FileLock
    p = index_path(e)
    p.parent.mkdir(parents=True, exist_ok=True)
    return FileLock(p.with_name(INDEX_NAME + ".lock"), timeout=10.0)


def _in_scope(e: Path, asset: Optional[str]) -> bool:
    """The address is inside the signed scope and not excluded (the same scope file every gate reads). An alert
    naming someone else's address never becomes a package or a card. Fails closed."""
    if not asset:
        return False
    try:
        from axoltek.safety.cred_gate import ip_in_scope
        from axoltek.swarm.scope_gate import load_scope, split_exclusions
        scope = load_scope(e)
        if not scope or not ip_in_scope(asset, scope):
            return False
        return not split_exclusions(scope)[3]
    except Exception:
        return False


def _context(trigger: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Signals that name no device (``agent_tempo`` / ``llm_spend``): shown as context, never counted."""
    out: List[Dict[str, Any]] = []
    for s in trigger.get("context") or []:
        if isinstance(s, dict) and s.get("source") in SIGNAL_KINDS:
            ev = s.get("evidence_id")
            out.append({"source": s["source"], "evidence_id": ev if isinstance(ev, str) else None})
    return out[:10]


def _merge(old: List[Dict[str, Any]], new: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen = set()
    for s in list(old or []) + list(new or []):
        if not isinstance(s, dict):
            continue
        k = (s.get("source"), s.get("evidence_id"))
        if k in seen:
            continue
        seen.add(k)
        out.append({"source": s.get("source"), "evidence_id": s.get("evidence_id")})
    return out[:20]


def _prune(e: Path, idx: Dict[str, Any]) -> None:
    """Package folders whose index entry was dropped (index cap) or that expired are removed."""
    import shutil
    keep = {str(i.get("response_id")) for i in idx.get("items") or [] if i.get("state") != "expired"}
    root = Path(e) / SWARM_DIRNAME / "response"
    try:
        for d in root.iterdir():
            if d.is_dir() and _RSP.fullmatch(d.name) and d.name not in keep:
                shutil.rmtree(d, ignore_errors=True)
    except Exception:
        pass
    for i in idx.get("items") or []:
        if i.get("state") == "expired":
            i["files"] = []


def _open_for(items: List[Dict[str, Any]], asset: str, n: datetime) -> Optional[Dict[str, Any]]:
    """The newest open draft / waiting package (or a recent refusal) for the same device."""
    for it in reversed(items):
        if asset not in (it.get("assets") or []):
            continue
        at = parse_ts(it.get("created_at"))
        if at is None or n - at > timedelta(hours=DRAFT_EXPIRY_H):
            continue
        if it.get("state") in ("draft", "waiting_two_people", "refused"):
            return it
    return None


def draft(eng: Union[str, Path], *, trigger: Dict[str, Any], run_id: str, now: Optional[datetime] = None
          ) -> Dict[str, Any]:
    """``{"ok", "response_id", "card_id"|None, "signals": int, "state", "refuse_key"[, "reused"]}``. Never raises.

    Only ``trigger["signals"]`` (signals about this device) count toward the two independent signals; signals in
    ``trigger["context"]`` (no device named) are kept as context. A device outside the signed scope gets no
    package and no card (``swarm.refuse.out_of_scope``). An open draft for the same device is updated."""
    try:
        e = Path(eng)
        if not isinstance(trigger, dict) or trigger.get("kind") not in TRIGGERS:
            return {"ok": False, "error": "bad_value"}
        n = now_utc(now)
        assets = [a for a in (trigger.get("assets") or []) if isinstance(a, str)]
        try:
            import ipaddress
            asset = str(ipaddress.IPv4Address(assets[0])) if assets else None
        except ValueError:
            asset = None
        signals = _signals(trigger)
        context = _context(trigger)
        trig_at = parse_ts(trigger.get("at")) or n
        with _lock(e):
            idx = load_index(e)
            apply_card_states(e, idx["items"])
            if asset:
                old = _open_for(idx["items"], asset, n)
                if old is not None:
                    return _update_open(e, idx, old, signals, context, run_id, n)
            rid = "RSP-" + secrets.token_hex(4)
            indep = independent_count(signals)
            never = _never_isolate(e, asset)
            state, refuse = "draft", None
            if asset and not _in_scope(e, asset):
                state, refuse = "refused", "swarm.refuse.out_of_scope"
            elif never:
                state, refuse = "refused", "swarm.respond.never_isolate"
            elif indep < 2:
                refuse = "swarm.respond.one_signal"
            files: List[str] = []
            if refuse != "swarm.refuse.out_of_scope":
                _write_package(e, rid, asset, signals, context, indep, never, trigger, trig_at, run_id, n)
                files = ["containment.md", "dfir-pack.json", "breach-timers.json"]
            card_id = None
            if state == "draft" and indep >= 2:
                card_id = _queue_card(e, rid, asset, indep, run_id, n)
                state = "waiting_two_people" if card_id else "draft"
            item = {"response_id": rid, "created_at": iso(n),
                    "trigger": {"kind": trigger["kind"], "at": iso(trig_at)},
                    "assets": [asset] if asset else [], "signals": signals, "context_signals": context,
                    "independent_signals": indep, "runbook_id": DEFAULT_RUNBOOK, "never_isolate": never,
                    "state": state, "card_id": card_id, "refuse_key": refuse, "files": files,
                    "trip_to_draft_s": max(0, int((n - trig_at).total_seconds()))}
            idx["items"].append(item)
            idx["items"] = idx["items"][-MAX_ITEMS:]
            _prune(e, idx)
            _save_index(e, idx)
            return {"ok": True, "response_id": rid, "card_id": card_id, "signals": indep, "state": state,
                    "refuse_key": refuse}
    except Exception:
        return {"ok": False, "error": "io_error"}


def _write_package(e: Path, rid: str, asset: Optional[str], signals: List[Dict[str, Any]],
                   context: List[Dict[str, Any]], indep: int, never: bool, trigger: Dict[str, Any],
                   trig_at: datetime, run_id: str, n: datetime) -> None:
    d = package_dir(e, rid)
    assert d is not None
    spec = _runbook_spec(DEFAULT_RUNBOOK)
    from axoltek.response import containment
    pkg = {"schema": "axoltek.swarm.response-package/1", "response_id": rid, "created_at": iso(n),
           "run_id": str(run_id or ""), "trigger": {"kind": trigger["kind"], "at": iso(trig_at)},
           "asset": asset, "signals": signals, "context_signals": context, "independent_signals": indep,
           "runbook_id": DEFAULT_RUNBOOK, "runbook_sha256": spec.get("sha256"), "fill_in": spec.get("fill_in"),
           "never_isolate": never, "released": None, "carried_out_by_a_person": True}
    atomic_write(d / "package.json", pkg)
    md = containment.runbook_markdown(spec)
    d.mkdir(parents=True, exist_ok=True)
    (d / "containment.md").write_text(md, encoding="utf-8", newline="\n")
    atomic_write(d / "dfir-pack.json", {"schema": "axoltek.swarm.dfir-pack/1", "response_id": rid,
                                        "asset": asset, "evidence_ids": [s["evidence_id"] for s in signals
                                                                         if s.get("evidence_id")],
                                        "collect": ["memory_image", "event_logs", "edr_timeline",
                                                    "network_flows", "list_of_signed_in_accounts"]})
    atomic_write(d / "breach-timers.json", _timers(trig_at))


def _update_open(e: Path, idx: Dict[str, Any], it: Dict[str, Any], signals: List[Dict[str, Any]],
                 context: List[Dict[str, Any]], run_id: str, n: datetime) -> Dict[str, Any]:
    """A new warning about a device that already has an open draft: the draft is updated (one card per device)."""
    rid = str(it.get("response_id"))
    if it.get("state") == "refused":
        return {"ok": True, "response_id": rid, "card_id": it.get("card_id"),
                "signals": int(it.get("independent_signals") or 0), "state": "refused",
                "refuse_key": it.get("refuse_key"), "reused": True}
    merged = _merge(it.get("signals") or [], signals)
    indep = independent_count(merged)
    it["signals"] = merged
    it["context_signals"] = _merge(it.get("context_signals") or [], context)[:10]
    it["independent_signals"] = indep
    it["updated_at"] = iso(n)
    if it.get("state") == "draft" and indep >= 2:
        asset = (it.get("assets") or [None])[0]
        card_id = _queue_card(e, rid, asset, indep, run_id, n)
        if card_id:
            it["state"], it["card_id"], it["refuse_key"] = "waiting_two_people", card_id, None
    d = package_dir(e, rid)
    pkg = read_json(d / "package.json") if d is not None else None
    if d is not None and isinstance(pkg, dict):
        pkg["signals"], pkg["context_signals"], pkg["independent_signals"] = merged, it["context_signals"], indep
        atomic_write(d / "package.json", pkg)
    _save_index(e, idx)
    return {"ok": True, "response_id": rid, "card_id": it.get("card_id"), "signals": indep,
            "state": it.get("state"), "refuse_key": it.get("refuse_key"), "reused": True}


def _queue_card(e: Path, rid: str, asset: Optional[str], indep: int, run_id: str, n: datetime) -> Optional[str]:
    from axoltek.swarm import hitl_queue
    cls = hitl_queue.classify("CONTAINMENT", 3, None, asset)
    card = hitl_queue.build_card("CONTAINMENT", asset, why="agent_proposal", approval_path=cls["approval_path"])
    res = hitl_queue.propose(e, run_id=str(run_id or "respond"), source="swarm", action_id="CONTAINMENT",
                             asset=asset, args={"response_id": rid, "runbook_id": DEFAULT_RUNBOOK}, tier=3,
                             risk="R3", card=card, now=n,
                             detail={"kind": "containment", "response_id": rid, "runbook_id": DEFAULT_RUNBOOK,
                                     "signals": int(indep)}, **cls)
    return res.get("card_id") if res.get("ok") else None


def release(eng: Union[str, Path], response_id: str, *, names: List[str], now: Optional[datetime] = None
            ) -> Dict[str, Any]:
    """Two people approved: mark the package released (the first person is the recorded origin). Never raises."""
    try:
        e = Path(eng)
        n = now_utc(now)
        clean = [" ".join(str(x).split())[:120] for x in names if str(x).strip()]
        from axoltek.trust.tickets import is_real_name, name_key
        if len({name_key(x) for x in clean}) < 2 or not all(is_real_name(x) for x in clean[:2]):
            return {"ok": False, "error": "two_people"}
        with _lock(e):
            idx = load_index(e)
            it = next((i for i in idx["items"] if i.get("response_id") == response_id), None)
            d = package_dir(e, response_id)
            if it is None or d is None or it.get("state") != "waiting_two_people":
                return {"ok": False, "error": "not_found"}
            from axoltek.response import containment
            req = {"runbook_id": DEFAULT_RUNBOOK, "params": {}, "origin": "human",
                   "human_trigger": {"by": clean[0], "at": iso(n), "reason": "two people approved in the app"},
                   "target_asset": (it.get("assets") or [None])[0], "signals": [
                       {"id": f"S{i}", "source": SIGNAL_SOURCES.get(str(s.get("source")), ""), "kind": "detector"}
                       for i, s in enumerate(it.get("signals") or [])],
                   "approvals": [{"name": x, "at": iso(n)} for x in clean[:2]], "ticket": it.get("card_id")}
            book = dict(containment.load_runbooks().get(DEFAULT_RUNBOOK) or {})
            book["params"] = {}
            ev = containment.evaluate_request(req, scope={}, execute=False, now=n,
                                              runbooks={DEFAULT_RUNBOOK: book})
            if ev.get("hard_refusals"):
                it["state"], it["refuse_key"] = "refused", "swarm.respond.never_isolate"
                _save_index(e, idx)
                return {"ok": False, "error": "refused"}
            pkg = read_json(d / "package.json") or {}
            pkg["released"] = {"at": iso(n), "by": clean[:2], "origin": clean[0],
                               "open_points": [str(x)[:300] for x in (ev.get("gate_failures") or [])][:20]}
            atomic_write(d / "package.json", pkg)
            it["state"] = "released"
            _save_index(e, idx)
            return {"ok": True, "state": "released"}
    except Exception:
        return {"ok": False, "error": "io_error"}


#: Queue card outcome -> package state (a card that ended without a release closes the package).
_CARD_CLOSED = {"EXPIRED": "expired", "SKIPPED": "expired", "REJECTED": "refused", "REFUSED": "refused",
                "FAILED": "refused", "APPROVED_LATER": "refused"}


def apply_card_states(eng: Union[str, Path], items: List[Dict[str, Any]]) -> int:
    """In memory: a package waiting for two people whose card was rejected, skipped or expired is closed
    (``refused`` / ``expired``). Returns how many changed. Used by the watch pass (then saved) and by views."""
    waiting = [i for i in items if i.get("state") == "waiting_two_people" and i.get("card_id")]
    if not waiting:
        return 0
    from axoltek.swarm import hitl_queue
    closed = hitl_queue.closed_cards(eng)
    k = 0
    for it in waiting:
        st = _CARD_CLOSED.get(closed.get(str(it.get("card_id"))) or "")
        if st:
            it["state"] = st
            if st == "refused":
                it["refuse_key"] = "swarm.respond.card_declined"
            k += 1
    return k


def sync_cards(eng: Union[str, Path]) -> int:
    """Save :func:`apply_card_states` (watch pass). Never raises."""
    try:
        e = Path(eng)
        if not index_path(e).exists():
            return 0
        with _lock(e):
            idx = load_index(e)
            k = apply_card_states(e, idx["items"])
            if k:
                _prune(e, idx)
                _save_index(e, idx)
            return k
    except Exception:
        return 0


def expire_drafts(eng: Union[str, Path], now: Optional[datetime] = None) -> int:
    """Drafts and waiting packages older than ``DRAFT_EXPIRY_H`` become ``expired`` (their folders are removed).
    Returns how many."""
    try:
        e = Path(eng)
        if not index_path(e).exists():
            return 0
        n = now_utc(now)
        with _lock(e):
            idx = load_index(e)
            k = 0
            for it in idx["items"]:
                at = parse_ts(it.get("created_at"))
                if it.get("state") in ("draft", "waiting_two_people") and at \
                        and n - at > timedelta(hours=DRAFT_EXPIRY_H):
                    it["state"] = "expired"
                    k += 1
            if k:
                _prune(e, idx)
                _save_index(e, idx)
            return k
    except Exception:
        return 0


def summary(eng: Union[str, Path]) -> Dict[str, Any]:
    items = load_index(eng)["items"]
    try:
        apply_card_states(eng, items)          # read-only: a closed card is not "waiting"
    except Exception:
        pass
    trip = [int(i["trip_to_draft_s"]) for i in items if isinstance(i.get("trip_to_draft_s"), int)]
    return {"drafts": sum(1 for i in items if i.get("state") == "draft"),
            "waiting_two_people": sum(1 for i in items if i.get("state") == "waiting_two_people"),
            "released": sum(1 for i in items if i.get("state") == "released"),
            "refused": sum(1 for i in items if i.get("state") == "refused"),
            "trip_to_draft_s": min(trip) if trip else None}


def _dumps(obj: Any) -> str:          # pragma: no cover - debugging helper
    return json.dumps(obj, indent=2, ensure_ascii=False)


# ----------------------------------------------------------------------------- Wave C live plan hook ---
#: The package-drafting function above (kept as is); :func:draft below adds the Wave C live plan.
_draft_package = draft


def draft(eng: Union[str, Path], *, trigger: Dict[str, Any], run_id: str, now: Optional[datetime] = None
          ) -> Dict[str, Any]:
    """:func:_draft_package, then (Wave C, contract 3.7) a live containment PLAN when the drafted response has
    two independent signals, `trigger["detection_class"]` is a known playbook and the scope has an Active Defence
    block. The plan becomes one `LIVE-CONTAINMENT` card that two people approve on two enrolled devices; nothing
    runs from here. Its result is in `result["live_plan"]`. Never raises."""
    result = _draft_package(eng, trigger=trigger, run_id=run_id, now=now)
    try:
        if not isinstance(result, dict) or not result.get("ok") or not isinstance(trigger, dict):
            return result
        if int(result.get("signals") or 0) < 2 or result.get("state") == "refused" or result.get("refuse_key"):
            return result
        from axoltek.swarm import live_executor
        cls = trigger.get("detection_class")
        if not isinstance(cls, str) or cls not in live_executor.PLAYBOOKS:
            return result
        try:
            from axoltek.swarm import session_seal
            if not session_seal.active_defence(eng).get("present"):
                return result
        except Exception:
            return result
        evs = [s.get("evidence_id") for s in (trigger.get("signals") or []) if isinstance(s, dict)]
        targets = trigger.get("targets") if isinstance(trigger.get("targets"), dict) else {}
        result["live_plan"] = live_executor.propose_plan(
            eng, response_id=str(result.get("response_id") or ""), detection_class=cls, targets=targets,
            source_event_ids=[e for e in evs if isinstance(e, str)], run_id=run_id, now=now)
    except Exception:
        pass
    return result