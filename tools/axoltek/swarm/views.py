# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Read-only views of the swarm for the GUI (docs/dev/SWARM-WAVE1-CONTRACT.md section 3.2).

Every function: never raises, bounded reads, no network, no subprocess. Bad input returns
``{"ok": False, "error": <code>}``.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from axoltek.swarm import SWARM_DIRNAME, VIEW_STATES
from axoltek.swarm.blackboard import RECORD_ID_RE, blackboard_path, load_records, verify_blackboard
from axoltek.swarm.explain import clean_text, is_message_key, validate_message

FEED_KINDS = ("fact", "intent", "decision", "outcome", "run", "claim")   # claim: Wave 2 AI notes
MAX_FEED = 500
MAX_JSON_BYTES = 4 * 1024 * 1024
EXCERPT_CHARS = 300
DONE_STATUSES = ("DONE", "VERIFIED_FIXED", "STILL_OPEN", "FAILED")


def _eng(eng: Union[str, Path, None]) -> Optional[Path]:
    try:
        if eng is None or (isinstance(eng, str) and not eng.strip()):
            return None
        p = Path(eng)
        return p if p.is_dir() else None
    except Exception:
        return None


def _read_small_json(path: Path) -> Optional[Dict[str, Any]]:
    try:
        if not path.is_file() or path.stat().st_size > MAX_JSON_BYTES:
            return None
        doc = json.loads(path.read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else None
    except Exception:
        return None


def _parse_ts(ts: Any) -> Optional[datetime]:
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def _decided_by(rec: Dict[str, Any]) -> str:
    return "model" if str(rec.get("producer") or "").startswith("model:") else "rule"


def _msg(obj: Any) -> Optional[Dict[str, Any]]:
    return obj if obj is not None and validate_message(obj) is None else None


def feed_item(rec: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "seq": rec.get("seq"), "id": rec.get("id"), "ts": rec.get("ts"), "cycle": rec.get("cycle"),
        "role": rec.get("role"), "kind": rec.get("kind"), "action_id": rec.get("action_id"),
        "asset": rec.get("asset"), "tier": rec.get("tier"), "status": rec.get("status"),
        "human_action": rec.get("human_action"), "producer": rec.get("producer"),
        "decided_by": _decided_by(rec), "msg": _msg(rec.get("msg")),
        "ai_fallback": rec.get("producer") == "deterministic-fallback",
    }


def model_name(producer: Any) -> str:
    """``example-model:8b`` from ``model:example-model:8b@<digest>`` (no digest), "" for anything else."""
    p = str(producer or "")
    if not p.startswith("model:") or "@" not in p:
        return ""
    return clean_text(p[len("model:"):].rsplit("@", 1)[0], limit=120)


def _ai_explanation(data: Any) -> Optional[str]:
    if not isinstance(data, dict) or data.get("cited_ok") is not True:
        return None
    text = data.get("explanation")
    if not isinstance(text, str) or not text.strip():
        return None
    return clean_text(text, limit=300) or None


def model_block(rec: Dict[str, Any], records: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The Why? "model" block (Wave 2 contract 3.2) for one record, or None when no model was involved."""
    by_id = {r.get("id"): r for r in records if isinstance(r.get("id"), str)}
    rid = rec.get("id")
    data = rec.get("data") if isinstance(rec.get("data"), dict) else {}
    source = None
    if str(rec.get("producer") or "").startswith("model:") or rec.get("producer") == "deterministic-fallback":
        source = rec
    ranked = by_id.get(data.get("ranked_by")) if isinstance(data.get("ranked_by"), str) else None
    if source is not None and ranked is not None and source.get("kind") != "decision":
        source = ranked
    notes = [r for r in records if r.get("kind") == "claim" and isinstance(r.get("data"), dict)
             and r["data"].get("about") == rid]
    if notes:
        source = notes[-1]
    if source is None:
        return None
    sdata = source.get("data") if isinstance(source.get("data"), dict) else {}
    fallback = source.get("producer") == "deterministic-fallback"
    rk = sdata.get("reason_key")
    name = model_name(source.get("producer")) or clean_text(sdata.get("model"), limit=120)
    # Only a Scribe note (a "claim" whose sentences were citation- and quote-checked) carries display text.
    # A ranking decision has no note: the fixed message explains it, and "checked against the evidence"
    # does not apply to it (cited_ok None).
    is_note = source.get("kind") == "claim" and source.get("role") == "scribe"
    explanation = _ai_explanation(sdata) if (is_note and not fallback) else None
    cited_ok: Optional[bool] = (bool(sdata.get("cited_ok")) and not fallback) if is_note else None
    return {"name": name, "explanation": explanation, "language": "en", "fallback": fallback,
            "fallback_reason_key": rk if fallback and is_message_key(rk) else None,
            "cited_ok": cited_ok}


def _interrupted(status: Dict[str, Any]) -> bool:
    from axoltek.swarm.runlock import pid_alive
    try:
        if not pid_alive(status.get("pid")):
            return True
        hb = _parse_ts(status.get("heartbeat_at"))
        if hb is None:
            return True
        budget = status.get("budget") if isinstance(status.get("budget"), dict) else {}
        wall = float(budget.get("wall_clock_max_s") or 600)
        cycles = max(1, int(status.get("cycles_max") or 6))
        cycle_cap = max(10.0, wall / cycles)
        return (datetime.now(timezone.utc) - hb).total_seconds() > 2 * cycle_cap
    except Exception:
        return True


def get_status(eng: Union[str, Path, None]) -> Dict[str, Any]:
    try:
        e = _eng(eng)
        if e is None:
            return {"ok": False, "error": "bad_engagement"}
        from axoltek.swarm.control import is_paused, stop_requested
        status = _read_small_json(e / SWARM_DIRNAME / "status.json")
        summary = _read_small_json(e / SWARM_DIRNAME / "summary.json")
        state = "off"
        run_id = None
        if status is not None:
            st = status.get("state")
            state = st if st in VIEW_STATES else "error"
            rid = status.get("run_id")
            run_id = rid if isinstance(rid, str) else None
            if state in ("working", "paused") and _interrupted(status):
                # The GUI's emergency STOP ends the whole process tree, so the swarm cannot write its
                # own "stopped": a dead run with a STOP flag in place WAS stopped, not interrupted.
                state = "stopped" if stop_requested(e) else "interrupted"
        paused = is_paused(e, run_id=run_id) if run_id else is_paused(e)
        try:
            from axoltek.swarm import hitl_queue
            queue = hitl_queue.counts(e)       # Wave 3: live, also between runs
        except Exception:
            queue = {"pending_cards": 0, "waiting_second": 0, "cap": 10}
        w = get_watch(e)
        watch = {"state": w.get("state", "off"), "stale": bool(w.get("stale"))} if w.get("ok") \
            else {"state": "off", "stale": False}
        return {"ok": True, "state": state, "status": status, "summary": summary, "paused_request": paused,
                "queue": queue, "watch": watch, "ceremony": {"state": ceremony_state()},
                "sandbox": {"state": sandbox_state()}}
    except Exception:
        return {"ok": False, "error": "io_error"}


# ------------------------------------------------------------------------------------------ Wave 4 ----
WATCH_STATES = ("off", "starting", "watching", "working", "stopping", "stopped", "killed", "stale")
_LIVE_WATCH = ("starting", "watching", "working")
ROUTE_STATES = ("open", "being_closed", "closed")
COVERAGE_STATES = ("covered", "partial", "gap")


def _int(v: Any, default: int = 0) -> int:
    return v if isinstance(v, int) and not isinstance(v, bool) else default


def _route_view(r: Any) -> Optional[Dict[str, Any]]:
    """A route from routes.json, re-checked field by field (a damaged file never reaches the browser)."""
    import re as _re
    if not isinstance(r, dict) or not _re.fullmatch(r"RT-[0-9a-f]{8}", str(r.get("route_id") or "")):
        return None
    steps = []
    for s in r.get("steps") or []:
        if not isinstance(s, dict) or _msg(s.get("what")) is None:
            continue
        steps.append({"phase": clean_text(s.get("phase"), 40), "asset": clean_text(s.get("asset"), 64),
                      "what": s["what"], "fact_ids": [f for f in (s.get("fact_ids") or []) if isinstance(f, str)
                                                      and RECORD_ID_RE.match(f)][:6],
                      "is_hypothesis": True})
    target = r.get("target") if isinstance(r.get("target"), dict) else {}
    return {"route_id": r["route_id"], "template_id": clean_text(r.get("template_id"), 60),
            "title": _msg(r.get("title")), "steps": steps,
            "target": {"asset": clean_text(target.get("asset"), 64), "crown_jewel": target.get("crown_jewel") is True},
            "score": max(0, min(100, _int(r.get("score")))),
            "state": r.get("state") if r.get("state") in ROUTE_STATES else "open",
            "counter": _msg(r.get("counter")),
            "counter_action_ids": [clean_text(a, 40) for a in (r.get("counter_action_ids") or [])
                                   if isinstance(a, str)][:6],
            "card_ids": [c for c in (r.get("card_ids") or []) if isinstance(c, str)][:6],
            "evidence_ids": [v for v in (r.get("evidence_ids") or []) if isinstance(v, str)][:6],
            "producer": clean_text(r.get("producer"), 200) or "deterministic", "is_hypothesis": True}


def get_routes(eng: Union[str, Path, None], limit: Any = 3) -> Dict[str, Any]:
    try:
        e = _eng(eng)
        if e is None:
            return {"ok": False, "error": "bad_engagement"}
        try:
            lim = min(20, max(1, int(limit)))
        except (TypeError, ValueError):
            lim = 3
        doc = _read_small_json(e / SWARM_DIRNAME / "routes.json")
        empty = {"open": 0, "being_closed": 0, "closed": 0}
        if doc is None or doc.get("schema") != "axoltek.swarm.routes/1":
            return {"ok": True, "available": False, "run_id": None, "generated_at": None, "routes": [],
                    "choke_points": [], "totals": empty, "previous": {"run_id": None, "open": None}, "error_key": None}
        routes = [v for v in (_route_view(r) for r in doc.get("routes") or []) if v is not None]
        routes.sort(key=lambda r: (-r["score"], r["route_id"]))
        chokes = []
        for c in (doc.get("choke_points") or [])[:5]:
            if isinstance(c, dict):
                chokes.append({"asset": clean_text(c.get("asset"), 64), "port": c.get("port") if
                               isinstance(c.get("port"), int) else None, "service": clean_text(c.get("service"), 40),
                               "route_ids": [x for x in (c.get("route_ids") or []) if isinstance(x, str)][:20],
                               "score": max(0, min(100, _int(c.get("score"))))})
        tot = doc.get("totals") if isinstance(doc.get("totals"), dict) else {}
        prev = doc.get("previous") if isinstance(doc.get("previous"), dict) else {}
        err = doc.get("error") if is_message_key(doc.get("error")) else None
        return {"ok": True, "available": True, "run_id": doc.get("run_id"), "generated_at": doc.get("generated_at"),
                "routes": routes[:lim], "choke_points": chokes,
                "totals": {k: _int(tot.get(k)) for k in empty},
                "previous": {"run_id": prev.get("run_id") if isinstance(prev.get("run_id"), str) else None,
                             "open": prev.get("open") if isinstance(prev.get("open"), int) else None},
                "error_key": err}
    except Exception:
        return {"ok": False, "error": "io_error"}


def get_coverage(eng: Union[str, Path, None]) -> Dict[str, Any]:
    try:
        e = _eng(eng)
        if e is None:
            return {"ok": False, "error": "bad_engagement"}
        from axoltek.swarm.explain import PHASES
        doc = _read_small_json(e / SWARM_DIRNAME / "coverage.json")
        if doc is None or doc.get("schema") != "axoltek.swarm.coverage/1":
            return {"ok": True, "available": False, "phases": [], "gaps": 0}
        phases = []
        for p in doc.get("phases") or []:
            if not isinstance(p, dict) or p.get("phase") not in PHASES:
                continue
            def cells(k: str, keys: tuple) -> List[Dict[str, str]]:
                return [{kk: clean_text(c.get(kk), 80) for kk in keys} for c in (p.get(k) or [])[:20]
                        if isinstance(c, dict)]
            phases.append({"phase": p["phase"], "detections": cells("detections", ("id", "source")),
                           "hardening": cells("hardening", ("id", "action_id")),
                           "deception": cells("deception", ("id", "source")),
                           "state": p.get("state") if p.get("state") in COVERAGE_STATES else "gap"})
        return {"ok": True, "available": True, "phases": phases,
                "gaps": sum(1 for p in phases if p["state"] == "gap")}
    except Exception:
        return {"ok": False, "error": "io_error"}


def get_watch(eng: Union[str, Path, None], now: Optional[datetime] = None) -> Dict[str, Any]:
    try:
        e = _eng(eng)
        if e is None:
            return {"ok": False, "error": "bad_engagement"}
        doc = _read_small_json(e / SWARM_DIRNAME / "watch.json")
        off = {"ok": True, "state": "off", "pid": None, "watch_id": None, "started_at": None, "heartbeat_at": None,
               "heartbeat_age_s": None, "stale": False, "kill_after_s": 1200, "next": {}, "last_trigger": None,
               "counts": {"cycles": 0, "triggers": 0, "skipped_busy": 0, "suppressed": 0, "light_skipped": 0},
               "speed": "gentle", "stop_reason": None, "pass_age_s": None}
        if doc is None or doc.get("schema") != "axoltek.swarm.watch/1":
            return off
        state = doc.get("state") if doc.get("state") in WATCH_STATES else "stopped"
        hb = _parse_ts(doc.get("heartbeat_at"))
        n = now if isinstance(now, datetime) else datetime.now(timezone.utc)
        if n.tzinfo is None:
            n = n.replace(tzinfo=timezone.utc)
        age = int(max(0, (n - hb).total_seconds())) if hb is not None else None
        kill_after = _int(doc.get("kill_after_s"), 1200) or 1200
        stale = state in _LIVE_WATCH and (age is None or age > kill_after)
        # Liveness is progress, not a beating thread: a pass that has been working longer than kill_after_s is
        # hung, however fresh the heartbeat is (contract 4: kill after twice the wall-clock cap).
        cur = doc.get("current") if isinstance(doc.get("current"), dict) else None
        pass_age = None
        if state == "working" and cur is not None:
            ps = _parse_ts(cur.get("started_at"))
            pass_age = int(max(0, (n - ps).total_seconds())) if ps is not None else None
            if pass_age is not None and pass_age > kill_after:
                stale = True
        lt = doc.get("last_trigger") if isinstance(doc.get("last_trigger"), dict) else None
        last = None
        if lt is not None and _msg(lt.get("msg")) is not None:
            last = {"kind": clean_text(lt.get("kind"), 20), "at": lt.get("at"), "msg": lt["msg"]}
        counts = doc.get("counts") if isinstance(doc.get("counts"), dict) else {}
        nxt = doc.get("next") if isinstance(doc.get("next"), dict) else {}
        reason = doc.get("stop_reason") if doc.get("stop_reason") in ("requested", "STOP", "watchdog", "error",
                                                                       "off") else None
        return {"ok": True, "state": "stale" if stale else state, "pass_age_s": pass_age,
                "pid": doc.get("pid") if isinstance(doc.get("pid"), int) else None,
                "watch_id": doc.get("watch_id") if isinstance(doc.get("watch_id"), str) else None,
                "started_at": doc.get("started_at"), "heartbeat_at": doc.get("heartbeat_at"), "heartbeat_age_s": age,
                "stale": stale, "kill_after_s": kill_after,
                "next": {k: nxt.get(k) for k in ("light_at", "sweep_at", "full_at") if isinstance(nxt.get(k), str)},
                "last_trigger": last,
                "counts": {k: _int(counts.get(k)) for k in ("cycles", "triggers", "skipped_busy", "suppressed",
                                                            "light_skipped")},
                "speed": doc.get("speed") if doc.get("speed") in ("gentle", "normal", "fast") else "gentle",
                "stop_reason": reason}
    except Exception:
        return {"ok": False, "error": "io_error"}


def get_watcher(eng: Union[str, Path, None]) -> Dict[str, Any]:
    try:
        e = _eng(eng)
        if e is None:
            return {"ok": False, "error": "bad_engagement"}
        doc = _read_small_json(e / SWARM_DIRNAME / "watcher.json")
        keys = ("agentic_alerts", "scanner_clients", "agent_like_identities", "beacons", "llm_spend_spikes")
        if doc is None or doc.get("schema") != "axoltek.swarm.watcher/1":
            return {"ok": True, "available": False, **{k: 0 for k in keys}, "tarpit_files": [], "imports_used": []}
        files = [clean_text(f, 200) for f in (doc.get("tarpit_files") or []) if isinstance(f, str)
                 and f.startswith(SWARM_DIRNAME + "/tarpit/") and ".." not in f][:20]
        imports = [i for i in (doc.get("imports_used") or []) if isinstance(i, str)][:50]
        return {"ok": True, "available": True, **{k: _int(doc.get(k)) for k in keys}, "tarpit_files": files,
                "imports_used": imports}
    except Exception:
        return {"ok": False, "error": "io_error"}


def route_block(rec: Dict[str, Any], e: Path) -> Optional[Dict[str, Any]]:
    """Why? for a route fact (contract 3.2): the route as predicted, always marked as a hypothesis."""
    data = rec.get("data") if isinstance(rec.get("data"), dict) else {}
    rid = data.get("route_id")
    if rec.get("kind") != "fact" or not isinstance(rid, str):
        return None
    doc = _read_small_json(e / SWARM_DIRNAME / "routes.json") or {}
    for r in doc.get("routes") or []:
        v = _route_view(r)
        if v is not None and v["route_id"] == rid:
            return {"route_id": rid, "template_id": v["template_id"], "steps": v["steps"], "is_hypothesis": True}
    return {"route_id": rid, "template_id": clean_text(data.get("template_id"), 60), "steps": [],
            "is_hypothesis": True}


def _chain(e: Path) -> Dict[str, Any]:
    # A live run may be appending while the console reads: a final line without its newline is a
    # record still being written, not damage (verify_blackboard(partial_tail_ok=True) skips it).
    v = verify_blackboard(e, partial_tail_ok=True)
    if not v.get("ok") and v.get("reason") in ("missing", "empty") and not v.get("anchored"):
        return {"ok": True, "reason": str(v.get("reason"))}       # never run here: nothing to warn about
    return {"ok": bool(v.get("ok")), "reason": str(v.get("reason"))}


def get_feed(eng: Union[str, Path, None], after_seq: Any = 0, limit: Any = 100) -> Dict[str, Any]:
    try:
        e = _eng(eng)
        if e is None:
            return {"ok": False, "error": "bad_engagement"}
        try:
            after = max(0, int(after_seq))
        except (TypeError, ValueError):
            after = 0
        try:
            lim = min(MAX_FEED, max(1, int(limit)))
        except (TypeError, ValueError):
            lim = 100
        recs, _err = load_records(e)
        items: List[Dict[str, Any]] = []
        last = after
        for r in recs:
            seq = r.get("seq")
            if not isinstance(seq, int) or seq <= after:
                continue
            last = max(last, seq)
            if r.get("kind") in FEED_KINDS and _msg(r.get("msg")) is not None:
                items.append(feed_item(r))
                if len(items) >= lim:
                    break
        return {"ok": True, "items": items, "last_seq": last, "chain": _chain(e)}
    except Exception:
        return {"ok": False, "error": "io_error"}


def _excerpt(e: Path, rel: str) -> str:
    try:
        root = e.resolve()
        p = (e / rel).resolve()
        if root not in p.parents:
            return ""
        with open(p, "rb") as fh:
            raw = fh.read(4096)
        return clean_text(raw.decode("utf-8", "replace"), limit=EXCERPT_CHARS)
    except Exception:
        return ""


def get_why(eng: Union[str, Path, None], record_id: Any) -> Dict[str, Any]:
    try:
        e = _eng(eng)
        if e is None:
            return {"ok": False, "error": "bad_engagement"}
        if not isinstance(record_id, str) or not RECORD_ID_RE.match(record_id):
            return {"ok": False, "error": "not_found"}
        recs, _err = load_records(e)
        by_id = {r.get("id"): r for r in recs if isinstance(r.get("id"), str)}
        rec = by_id.get(record_id)
        if rec is None:
            return {"ok": False, "error": "not_found"}
        from axoltek.swarm.evidence import resolve
        evidence = []
        for ev in (rec.get("evidence_ids") or [])[:20]:
            ent = resolve(e, ev)
            if ent is None:
                evidence.append({"id": str(ev), "label": "", "excerpt": ""})
            else:
                evidence.append({"id": str(ev), "label": clean_text(ent["rel_path"], 200),
                                 "excerpt": _excerpt(e, ent["rel_path"])})
        cites = [feed_item(by_id[c]) for c in (rec.get("cites") or [])[:20] if c in by_id]
        try:
            model = model_block(rec, recs)
        except Exception:
            model = None
        out = {"ok": True, "item": feed_item(rec), "why": _msg(rec.get("why")), "role": rec.get("role"),
               "decided_by": _decided_by(rec), "producer": rec.get("producer"), "evidence": evidence,
               "cites": cites, "model": model, "approval": approval_block(rec)}
        try:
            route = route_block(rec, e)
        except Exception:
            route = None
        if route is not None:
            out["route"] = route            # Wave 4: only for route facts (earlier shapes unchanged)
        return out
    except Exception:
        return {"ok": False, "error": "io_error"}


def approval_block(rec: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Wave 3 (contract 3.6): who allowed a Tier-2/3 step: named people (signed ticket) or the signed policy."""
    import json as _json
    ha = str(rec.get("human_action") or "")
    data = rec.get("data") if isinstance(rec.get("data"), dict) else {}
    if ha.startswith("APPROVED_BY:"):
        try:
            names = [clean_text(n, 120) for n in _json.loads(ha[len("APPROVED_BY:"):]) if isinstance(n, str)]
        except ValueError:
            names = []
        path = "two_people" if len(names) >= 2 else "person"
        return {"path": path, "ticket_id": data.get("ticket_id") if isinstance(data.get("ticket_id"), str) else None,
                "approvers": names, "policy_sha": None, "verified": data.get("verified") is True}
    if ha.startswith("AUTO_POLICY:"):
        return {"path": "policy_auto", "ticket_id": None, "approvers": [], "policy_sha": ha[len("AUTO_POLICY:"):],
                "verified": data.get("verified") is True}
    return None


def get_done(eng: Union[str, Path, None], limit: Any = 200) -> Dict[str, Any]:
    try:
        e = _eng(eng)
        if e is None:
            return {"ok": False, "error": "bad_engagement"}
        try:
            lim = min(MAX_FEED, max(1, int(limit)))
        except (TypeError, ValueError):
            lim = 200
        recs, _err = load_records(e)
        by_id = {r.get("id"): r for r in recs if isinstance(r.get("id"), str)}
        exec_by_id = _exec_index(e)
        done: List[Dict[str, Any]] = []
        recommended: List[Dict[str, Any]] = []
        for r in recs:
            if r.get("kind") == "outcome" and r.get("status") in DONE_STATUSES:
                before: List[str] = []
                for c in r.get("cites") or []:
                    cr = by_id.get(c)
                    if cr and cr.get("kind") == "fact":
                        before.extend(cr.get("evidence_ids") or [])
                done.append({"id": r.get("id"), "ts": r.get("ts"), "action_id": r.get("action_id"),
                             "asset": r.get("asset"), "tier": r.get("tier"), "msg": _msg(r.get("msg")),
                             "outcome": r.get("status"), "human_action": r.get("human_action"),
                             "before_evidence": sorted(set(before)), "after_evidence": list(r.get("evidence_ids") or []),
                             "exec": _exec_link(r, exec_by_id)})
            elif r.get("kind") == "decision" and r.get("status") == "RECOMMENDED":
                data = r.get("data") if isinstance(r.get("data"), dict) else {}
                rk = data.get("reason_key")
                if not (is_message_key(rk) and str(rk).startswith("swarm.refuse.")):
                    rk = "swarm.refuse.needs_person"
                recommended.append({"id": r.get("id"), "ts": r.get("ts"), "action_id": r.get("action_id"),
                                    "asset": r.get("asset"), "tier": r.get("tier"), "msg": _msg(r.get("msg")),
                                    "why": _msg(r.get("why")), "reason_key": rk})
        return {"ok": True, "done": done[-lim:], "recommended": recommended[-lim:]}
    except Exception:
        return {"ok": False, "error": "io_error"}


def _audit_shape(res: Dict[str, Any], missing_is_none: bool) -> Dict[str, Any]:
    reason = str(res.get("reason") or "unknown")
    if res.get("ok"):
        state = "intact"
    elif reason in ("missing", "empty") and missing_is_none and not res.get("anchored"):
        state = "none"
    else:
        state = "broken"
    return {"state": state, "entries": int(res.get("entries") or 0), "reason": reason, "head": res.get("head")}


def get_audit(eng: Union[str, Path, None]) -> Dict[str, Any]:
    try:
        e = _eng(eng)
        if e is None:
            return {"ok": False, "error": "bad_engagement"}
        try:
            bb = _audit_shape(verify_blackboard(e), True)
        except Exception:
            bb = {"state": "unknown", "entries": 0, "reason": "unknown", "head": None}
        try:
            from axoltek.agent.audit_chain import chain_head, verify_chain_anchored
            p = e / "ai-decisions.jsonl"
            res = dict(verify_chain_anchored(p))
            if res.get("ok") and not res.get("head"):
                res["head"] = chain_head(p)
            dec = _audit_shape(res, True)
        except Exception:
            dec = {"state": "unknown", "entries": 0, "reason": "unknown", "head": None}
        try:
            from axoltek.swarm import head_anchor
            ha = head_anchor.check_all(e)
            heads = {str(k): str(v) for k, v in (ha.get("chains") or {}).items()}
            heads_intact = bool(ha.get("all_intact"))
        except Exception:
            heads, heads_intact = {}, False
        return {"ok": True, "blackboard": bb, "decisions": dec, "policy": policy_state(e), "heads": heads,
                "heads_intact": heads_intact}
    except Exception:
        return {"ok": False, "error": "io_error"}


def policy_state(eng: Union[str, Path, None]) -> Dict[str, Any]:
    """The signed Tier-2 policy as the console shows it: ``none`` (no policy file), ``valid`` (signature checks
    against the engagement's operator key and it has not expired; ``expires_at`` given) or ``invalid`` (present but
    unsigned, wrongly signed, expired, unreadable or no operator key: it is ignored). Never raises.

    Showing a valid policy changes nothing in Wave 1: adaptive defence still only recommends Tier 2 and above."""
    try:
        e = _eng(eng)
        if e is None:
            return {"state": "invalid", "expires_at": None}
        p = e / "t2-policy.json"
        if not p.exists():
            return {"state": "none", "expires_at": None}
        pub = e / "operator.pub"
        if not pub.is_file() or p.stat().st_size > MAX_JSON_BYTES:
            return {"state": "invalid", "expires_at": None}
        # Wave 3: version 1 and version 2 policies, checked by the same loader the run uses (fail closed).
        from axoltek.trust.t2policy import load_policy
        pol, _why = load_policy(e)
        if pol is None:
            return {"state": "invalid", "expires_at": None}
        exp = _parse_ts(pol.expires_at)
        return {"state": "valid", "expires_at": exp.strftime("%Y-%m-%dT%H:%M:%SZ") if exp else None,
                "sha256": pol.sha256}
    except Exception:
        return {"state": "invalid", "expires_at": None}


# ------------------------------------------------------------------------------------------ Wave 5 ----
#: Test / GUI seams: the owner's catalogue-trust folder and the sandbox-check folder (None = the user's profile).
CEREMONY_ROOT: Optional[Path] = None
SANDBOX_ROOT: Optional[Path] = None
RESPONSE_FILES = {"package.json": "application/json", "containment.md": "text/markdown",
                  "dfir-pack.json": "application/json", "breach-timers.json": "application/json"}


def ceremony_state() -> str:
    try:
        from axoltek.trust import ceremony
        return str(ceremony.status(CEREMONY_ROOT or ceremony.default_root()).get("state") or "not_done")
    except Exception:
        return "damaged"


def sandbox_state() -> str:
    try:
        from axoltek.swarm import os_sandbox
        return str(os_sandbox.status(SANDBOX_ROOT or os_sandbox.default_root()).get("state") or "never")
    except Exception:
        return "never"


def _signed_catalogue_sha() -> Optional[str]:
    """The catalogue the owner's key ceremony signed (None when no ceremony record can be read)."""
    try:
        from axoltek.trust import ceremony
        st = ceremony.status(ceremony.default_root())
        return st.get("catalogue_sha256") if st.get("state") in ("active", "catalogue_changed") else None
    except Exception:
        return None


def _exec_index(e: Path) -> Dict[str, Dict[str, Any]]:
    try:
        from axoltek.swarm import exec_results
        if not exec_results.path(e).exists():
            return {}
        recs, _ok = exec_results.results(e)
        rolled = {r.get("rollback_of") for r in recs if r.get("rollback_of") and r.get("outcome") == "succeeded"}
        signed = _signed_catalogue_sha()
        out = {}
        for r in recs:
            rid = r.get("result_id")
            if isinstance(rid, str):
                # An undo step can be asked for only while the signed list is the one the fix ran from.
                out[rid] = {"result_id": rid, "outcome": r.get("outcome"), "verified": r.get("verified"),
                            "rollback_available": bool(r.get("rollback_sha256")) and r.get("outcome") == "succeeded"
                            and rid not in rolled and not r.get("rollback_of")
                            and (signed is None or r.get("catalogue_sha256") == signed)}
        return out
    except Exception:
        return {}


def _exec_link(rec: Dict[str, Any], exec_by_id: Dict[str, Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    data = rec.get("data") if isinstance(rec.get("data"), dict) else {}
    rid = data.get("result_id")
    return dict(exec_by_id[rid]) if isinstance(rid, str) and rid in exec_by_id else None


def _exec_item(r: Dict[str, Any]) -> Dict[str, Any]:
    keep = ("result_id", "seq", "run_id", "item_id", "card_id", "ticket_ids", "action_id", "entry_id", "asset", "tier",
            "human_action", "argv_sha256", "rollback_sha256", "catalogue_sha256", "ceremony_key", "ring",
            "rollback_of", "outcome", "refuse_key", "verified", "at")
    out = {k: r.get(k) for k in keep}
    out["simulated"] = r.get("simulated") is True
    out["steps"] = [{"step": s.get("step"), "rc": s.get("rc"), "timed_out": bool(s.get("timed_out")),
                     "started_at": s.get("started_at"), "ended_at": s.get("ended_at"),
                     "output_evidence_id": s.get("output_evidence_id")}
                    for s in (r.get("steps") or []) if isinstance(s, dict)][:8]
    return out


def get_exec(eng: Union[str, Path, None], limit: Any = 100) -> Dict[str, Any]:
    """Catalogue fixes that ran on this computer (``exec-results.jsonl``), newest first. Outputs are evidence ids."""
    try:
        e = _eng(eng)
        if e is None:
            return {"ok": False, "error": "bad_engagement"}
        try:
            lim = min(MAX_FEED, max(1, int(limit)))
        except (TypeError, ValueError):
            lim = 100
        from axoltek.swarm import exec_results, head_anchor
        totals = {"succeeded": 0, "rolled_back": 0, "manual_rollback": 0, "refused": 0, "verified_fixed": 0}
        if not exec_results.path(e).exists():
            st = head_anchor.check(e, exec_results.NAME).get("state", "none")
            return {"ok": True, "available": False, "items": [], "totals": totals,
                    "chain": "changed" if st == "changed" else "none"}
        recs, ok = exec_results.results(e)
        st = head_anchor.check(e, exec_results.NAME).get("state", "none")
        for r in recs:
            o = r.get("outcome")
            if o == "succeeded":
                totals["succeeded"] += 1
            elif o == "failed_rolled_back":
                totals["rolled_back"] += 1
            elif o == "failed_manual_rollback":
                totals["manual_rollback"] += 1
            elif o == "refused":
                totals["refused"] += 1
            if r.get("verified") == "VERIFIED_FIXED":
                totals["verified_fixed"] += 1
        items = [_exec_item(r) for r in reversed(recs)][:lim]
        chain = "intact" if ok and st != "changed" else "changed"
        return {"ok": True, "available": True, "items": items, "totals": totals, "chain": chain}
    except Exception:
        return {"ok": False, "error": "io_error"}


def get_response(eng: Union[str, Path, None]) -> Dict[str, Any]:
    try:
        e = _eng(eng)
        if e is None:
            return {"ok": False, "error": "bad_engagement"}
        from axoltek.swarm import responder
        avail = responder.index_path(e).exists()
        items = [dict(i) for i in responder.load_index(e)["items"] if isinstance(i, dict)]
        try:
            responder.apply_card_states(e, items)     # read-only: a rejected / expired card is not "waiting"
        except Exception:
            pass
        items.sort(key=lambda i: str(i.get("created_at") or ""), reverse=True)
        return {"ok": True, "available": avail, "items": items[:MAX_FEED]}
    except Exception:
        return {"ok": False, "error": "io_error"}


def response_file(eng: Union[str, Path, None], response_id: Any, name: Any) -> Dict[str, Any]:
    """The path of one package file for download. ``name`` must be one of :data:`RESPONSE_FILES`."""
    try:
        e = _eng(eng)
        if e is None:
            return {"ok": False, "error": "bad_engagement"}
        if not isinstance(name, str) or name not in RESPONSE_FILES:
            return {"ok": False, "error": "bad_name"}
        from axoltek.swarm import responder
        d = responder.package_dir(e, str(response_id or ""))
        if d is None:
            return {"ok": False, "error": "not_found"}
        p = d / name
        root = (e / SWARM_DIRNAME).resolve()
        rp = p.resolve()
        if root not in rp.parents or not rp.is_file() or p.is_symlink():
            return {"ok": False, "error": "not_found"}
        return {"ok": True, "path": str(rp), "media_type": RESPONSE_FILES[name]}
    except Exception:
        return {"ok": False, "error": "io_error"}


def get_decoys(eng: Union[str, Path, None], now: Optional[datetime] = None) -> Dict[str, Any]:
    try:
        e = _eng(eng)
        if e is None:
            return {"ok": False, "error": "bad_engagement"}
        from axoltek.swarm import decoy_keeper
        avail = decoy_keeper.path(e).exists()
        doc = decoy_keeper.load(e)
        try:
            decoy_keeper.apply_card_states(e, doc["proposals"], now)   # read-only: a closed card is not "waiting"
        except Exception:
            pass
        sw = decoy_keeper.sweep(e, now=now, write=False)      # read-only: counts only
        sweep = {k: int(sw.get(k) or 0) for k in ("active", "expiring_soon", "expired")} if sw.get("ok") else \
            dict(doc.get("sweep") or {})
        return {"ok": True, "available": avail, "proposals": [dict(p) for p in doc["proposals"]][:MAX_FEED],
                "sweep": sweep}
    except Exception:
        return {"ok": False, "error": "io_error"}


def get_replay(eng: Union[str, Path, None]) -> Dict[str, Any]:
    try:
        e = _eng(eng)
        if e is None:
            return {"ok": False, "error": "bad_engagement"}
        from axoltek.swarm import replay
        doc = replay.load(e)
        if doc is None:
            return {"ok": True, "available": False, "items": [], "totals": {"fired": 0, "partial": 0, "missed": 0},
                    "run_at": None}
        items = [i for i in doc["items"] if isinstance(i, dict) and i.get("state") in ("fired", "partial", "missed")]
        totals = {k: sum(1 for i in items if i.get("state") == k) for k in ("fired", "partial", "missed")}
        return {"ok": True, "available": True, "items": items, "totals": totals, "run_at": doc.get("run_at")}
    except Exception:
        return {"ok": False, "error": "io_error"}
