# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""The report's "Adaptive defence" section data (docs/dev/SWARM-WAVE1-CONTRACT.md section 3.4).

Deterministic, no model, never raises. Public report variants never contain blackboard content.
Covers the newest run on the blackboard, and says when it started (``started_at``): the section can be
from an earlier assessment run (the switch was off this time). When the newest attempt could not start
(refused, run lock held, damaged log: ``status.json`` names a run that wrote no records),
``later_attempt`` gives its stop reason so the report says the timeline is from an earlier run.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from axoltek.swarm import REPORT_SCHEMA, STOP_REASONS
from axoltek.swarm.blackboard import blackboard_path, load_records, verify_blackboard
from axoltek.swarm.explain import validate_message

ACTION_KINDS = ("outcome", "decision")


def _ts(ts: Any) -> Optional[datetime]:
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def _m(obj: Any) -> Optional[Dict[str, Any]]:
    return obj if obj is not None and validate_message(obj) is None else None


def _person_run_id(recs: List[Dict[str, Any]]) -> str:
    """The newest run a person started (per run / apply). Watch passes (``mode: watch-*``) and the watch child's
    decision notes are left out: they are summarised by watch mode itself and never replace the person's run here.
    Records without any run_started line (older blackboards) fall back to the newest run id."""
    started: Dict[str, str] = {}
    for r in recs:
        rid = r.get("run_id")
        if not isinstance(rid, str) or r.get("kind") != "run":
            continue
        if (r.get("msg") or {}).get("key") == "swarm.msg.run_started":
            started[rid] = str((r.get("data") or {}).get("mode") or "")
    if started:
        for r in reversed(recs):
            rid = r.get("run_id")
            if isinstance(rid, str) and rid in started and not started[rid].startswith("watch"):
                return rid
        return ""
    run_ids = [r.get("run_id") for r in recs if isinstance(r.get("run_id"), str)]
    return run_ids[-1] if run_ids else ""


def adaptive_section(eng: Union[str, Path, None], public: bool = False) -> Optional[Dict[str, Any]]:
    try:
        if public or eng is None:
            return None
        e = Path(eng)
        if not blackboard_path(e).is_file():
            return None
        recs, _err = load_records(e)
        v = verify_blackboard(e)
        chain = {"ok": bool(v.get("ok")), "entries": int(v.get("entries") or 0), "head": v.get("head"),
                 "reason": str(v.get("reason"))}
        run_id = _person_run_id(recs)
        run = [r for r in recs if r.get("run_id") == run_id]
        started_at = next((r.get("ts") for r in run if isinstance(r.get("ts"), str)), None)
        later_attempt = None
        try:
            import json as _json
            from axoltek.swarm import SWARM_DIRNAME
            sp = e / SWARM_DIRNAME / "status.json"
            if sp.is_file() and sp.stat().st_size < 1024 * 1024:
                st = _json.loads(sp.read_text(encoding="utf-8"))
                if isinstance(st, dict) and st.get("run_id") and st.get("run_id") != run_id \
                        and st.get("stop_reason") in STOP_REASONS:
                    later_attempt = st.get("stop_reason")
        except Exception:
            later_attempt = None
        by_id = {r.get("id"): r for r in recs if isinstance(r.get("id"), str)}
        cycles: Dict[int, Dict[str, Any]] = {}
        totals = {"auto_done": 0, "recommended": 0, "verified_fixed": 0, "still_open": 0, "refused": 0,
                  "injection_contained": 0}
        stop_reason = ""          # "" while the run is still going (no run_finished record yet)
        first_fact_ts: Optional[datetime] = None
        first_action_ts: Optional[datetime] = None
        first_kev_ts: Optional[datetime] = None
        first_kev_prop_ts: Optional[datetime] = None
        # Wave 2: cited AI notes (Scribe) by the record they are about, and what the AI did in this run.
        from axoltek.swarm.views import _ai_explanation, model_name
        notes: Dict[str, str] = {}
        ai_models: List[str] = []
        ai_ranked = fallbacks = dropped = 0
        # Wave 3 (contract 2.5): who allowed the Tier-2/3 steps. Kept apart from ``totals`` (whose keys the
        # Wave 1 report layout fixes); see docs/dev/SWARM-WAVE3-CONTRACT.md section 8.
        approvals = {"approved_by_people": 0, "auto_policy": 0, "waiting": 0, "expired": 0}
        try:
            from axoltek.swarm import hitl_queue
            qc = hitl_queue.counts(e)
            approvals["waiting"] = int(qc.get("pending_cards", 0)) + int(qc.get("waiting_second", 0))
        except Exception:
            pass
        for r in run:
            ha = str(r.get("human_action") or "")
            if r.get("kind") == "outcome" and ha.startswith("APPROVED_BY:"):
                approvals["approved_by_people"] += 1
            elif r.get("kind") == "outcome" and ha.startswith("AUTO_POLICY:"):
                approvals["auto_policy"] += 1
            elif ha == "EXPIRED":
                approvals["expired"] += 1
        for r in run:
            prod = str(r.get("producer") or "")
            data = r.get("data") if isinstance(r.get("data"), dict) else {}
            if prod.startswith("model:"):
                name = model_name(prod)
                if name and name not in ai_models:
                    ai_models.append(name)
            if prod == "deterministic-fallback":
                fallbacks += 1
            if r.get("kind") == "decision" and prod.startswith("model:") and (r.get("msg") or {}).get("key") ==                     "swarm.msg.ai_ranked":
                try:
                    ai_ranked += int((r.get("msg") or {}).get("params", {}).get("count") or 0)
                except (TypeError, ValueError):
                    pass
            if r.get("kind") == "claim":
                try:
                    dropped += max(0, int(data.get("dropped") or 0))
                except (TypeError, ValueError):
                    pass
                note = _ai_explanation(data) if prod.startswith("model:") else None
                if note and isinstance(data.get("about"), str):
                    notes[data["about"]] = note
        for r in run:
            kind, status = r.get("kind"), r.get("status")
            t = _ts(r.get("ts"))
            if kind == "run" and r.get("role") == "conductor" and isinstance(r.get("data"), dict) \
                    and r["data"].get("stop_reason") in STOP_REASONS:
                stop_reason = r["data"]["stop_reason"]
            if kind == "run" and (r.get("msg") or {}).get("key") == "swarm.msg.cycle_started":
                cycles.setdefault(int(r.get("cycle") or 0), {"cycle": int(r.get("cycle") or 0),
                                                             "started_at": r.get("ts"), "items": []})
            if kind == "fact":
                first_fact_ts = first_fact_ts or t
                if str((r.get("data") or {}).get("fact_key", "")).startswith("kev|"):
                    first_kev_ts = first_kev_ts or t
            if kind not in ACTION_KINDS or status in ("INFO",):
                continue
            if kind == "decision" and status not in ("RECOMMENDED", "REFUSED"):
                continue
            if status in ("DONE", "VERIFIED_FIXED", "STILL_OPEN", "QUARANTINED")                     and not str(r.get("human_action") or "").startswith(("APPROVED_BY:", "AUTO_POLICY:")):
                totals["auto_done"] += 1
            if status == "VERIFIED_FIXED":
                totals["verified_fixed"] += 1
            elif status == "STILL_OPEN":
                totals["still_open"] += 1
            elif status == "RECOMMENDED":
                totals["recommended"] += 1
            elif status == "REFUSED":
                totals["refused"] += 1
            elif status == "QUARANTINED":
                totals["injection_contained"] += 1
            if first_action_ts is None and t is not None:
                first_action_ts = t
            if first_kev_prop_ts is None and t is not None and status == "RECOMMENDED" \
                    and r.get("action_id") in ("AUTO-PATCH", "CATALOGUE-T3-COMMAND"):
                first_kev_prop_ts = t
            trigger = None
            observation = None
            for c in r.get("cites") or []:
                cr = by_id.get(c)
                if cr and cr.get("kind") == "fact" and _m(cr.get("msg")):
                    trigger = _m(cr.get("msg"))
                    observation = dict(trigger)
                    observation["evidence_ids"] = list(cr.get("evidence_ids") or [])
                    break
            if observation is None:
                observation = {"key": None, "params": {}, "evidence_ids": list(r.get("evidence_ids") or [])}
            if status in ("VERIFIED_FIXED", "STILL_OPEN"):
                verification = status
            elif status in ("RECOMMENDED",):
                verification = "PENDING"
            else:
                verification = "NOT_APPLICABLE"
            cyc = int(r.get("cycle") or 0)
            cycles.setdefault(cyc, {"cycle": cyc, "started_at": r.get("ts"), "items": []})
            cycles[cyc]["items"].append({
                "ts": r.get("ts"),
                "trigger": trigger or _m(r.get("why")),
                "observation": observation,
                "route": _m(r.get("why")),
                "action": {"action_id": r.get("action_id"), "tier": r.get("tier"), "msg": _m(r.get("msg"))},
                "approved": r.get("human_action") or "NONE",
                "verification": verification,
                "decided_by": "model" if str(r.get("producer") or "").startswith("model:") else "rule",
                "ai_note": notes.get(r.get("id")),
            })

        def _gap(a: Optional[datetime], b: Optional[datetime]) -> Optional[float]:
            if a is None or b is None:
                return None
            return round(max(0.0, (b - a).total_seconds()), 1)

        w4 = wave4_parts(e, recs, public=False)
        tempo = {"evidence_to_action_s": _gap(first_fact_ts, first_action_ts),
                 "kev_to_proposal_s": _gap(first_kev_ts, first_kev_prop_ts)}
        tempo.update(w4["tempo"])               # Wave 4: band_s + items (the Wave 1 keys stay as they were)
        return {
            "schema": REPORT_SCHEMA,
            "run_id": run_id,
            "started_at": started_at,
            "later_attempt": later_attempt,
            "chain": chain,
            "cycles": [c for _k, c in sorted(cycles.items()) if c["items"]],
            "tempo": tempo,
            "totals": totals,
            "approval_totals": approvals,
            "stop_reason": stop_reason,
            "ai": {"used": bool(ai_models), "models": ai_models, "ai_ranked": ai_ranked, "fallbacks": fallbacks,
                   "notes_dropped_uncited": dropped},
            "routes": w4["routes"],
            "coverage": w4["coverage"],
            "watcher": w4["watcher"],
            **wave5_parts(e, public=False),
        }
    except Exception:
        return None


# ------------------------------------------------------------------------------------------ Wave 4 ----
#: The attacker window the defender tempo is compared with: 15 minutes to 4 hours (design section 7.5).
TEMPO_BAND_S = [900, 14400]
TEMPO_KINDS = ("evidence_to_proposal", "proposal_to_approval", "approval_to_verified", "trip_to_draft")


def _median(xs: List[float]) -> Optional[int]:
    if not xs:
        return None
    s = sorted(xs)
    mid = len(s) // 2
    return int(round(s[mid] if len(s) % 2 else (s[mid - 1] + s[mid]) / 2))


def tempo_items(recs: List[Dict[str, Any]], trips: Optional[List[float]] = None) -> List[Dict[str, Any]]:
    """Defender tempo from the blackboard: median seconds per step kind (None when there is nothing to measure).
    ``within_band`` is True when the median is inside the upper end of the attacker window (4 hours)."""
    first_fact: Dict[str, datetime] = {}
    first_rec: Dict[Any, datetime] = {}
    pairs: Dict[str, List[float]] = {k: [] for k in TEMPO_KINDS}
    approved: Dict[Any, datetime] = {}
    for r in recs:
        t = _ts(r.get("ts"))
        if t is None:
            continue
        rid = r.get("run_id")
        kind, status, ha = r.get("kind"), r.get("status"), str(r.get("human_action") or "")
        key = (r.get("action_id"), r.get("asset"))
        if kind == "fact" and rid not in first_fact:
            first_fact[rid] = t
        if kind == "decision" and status == "RECOMMENDED":
            if rid in first_fact:
                pairs["evidence_to_proposal"].append((t - first_fact[rid]).total_seconds())
            first_rec.setdefault(key, t)
        if kind == "outcome" and ha.startswith("APPROVED_BY:"):
            if key in first_rec:
                pairs["proposal_to_approval"].append(max(0.0, (t - first_rec[key]).total_seconds()))
            approved.setdefault(r.get("asset"), t)
        if kind == "outcome" and status == "VERIFIED_FIXED" and r.get("asset") in approved:
            pairs["approval_to_verified"].append(max(0.0, (t - approved.pop(r.get("asset"))).total_seconds()))
    # Wave 5: trip_to_draft = seconds from a watch trigger to its containment draft (response-index.json).
    pairs["trip_to_draft"] = [float(x) for x in (trips or []) if isinstance(x, (int, float)) and x >= 0]
    out = []
    for k in TEMPO_KINDS:
        sec = _median(pairs[k])
        out.append({"kind": k, "seconds": sec, "within_band": None if sec is None else sec <= TEMPO_BAND_S[1],
                    "count": len(pairs[k])})
    return out


def _public_title(title: Any) -> Optional[Dict[str, Any]]:
    m = _m(title)
    return {"key": m["key"], "params": {}} if m else None


def wave4_parts(e: Path, recs: List[Dict[str, Any]], public: bool) -> Dict[str, Any]:
    """routes / coverage / tempo / watcher (contract 3.8). ``public``: phase words only (no devices, ports)."""
    from axoltek.swarm import views
    out: Dict[str, Any] = {"routes": None, "coverage": None, "watcher": None,
                           "tempo": {"band_s": list(TEMPO_BAND_S), "items": tempo_items(recs, _trips(e))}}
    try:
        rv = views.get_routes(e, limit=3)
        if rv.get("ok") and rv.get("available"):
            top = []
            for r in rv["routes"]:
                phases: List[str] = []
                for s in r["steps"]:
                    if s["phase"] not in phases:
                        phases.append(s["phase"])
                top.append({"route_id": r["route_id"],
                            "title": _public_title(r["title"]) if public else r["title"],
                            "phases": phases, "state": r["state"], "score": r["score"]})
            out["routes"] = {"top": top, "totals": rv["totals"], "previous": {"open": rv["previous"]["open"]}
                             if public else rv["previous"]}
    except Exception:
        pass
    try:
        cv = views.get_coverage(e)
        if cv.get("ok") and cv.get("available"):
            out["coverage"] = {"phases": [{"phase": p["phase"], "state": p["state"],
                                           "detections": len(p["detections"]), "hardening": len(p["hardening"]),
                                           "deception": len(p["deception"])} for p in cv["phases"]],
                               "gaps": cv["gaps"]}
    except Exception:
        pass
    try:
        wv = views.get_watcher(e)
        if wv.get("ok") and wv.get("available"):
            out["watcher"] = {k: wv[k] for k in ("agentic_alerts", "scanner_clients", "agent_like_identities",
                                                 "beacons", "llm_spend_spikes")}
            out["watcher"]["tarpit_files"] = len(wv["tarpit_files"])
    except Exception:
        pass
    return out


def adaptive_public_section(eng: Union[str, Path, None]) -> Optional[Dict[str, Any]]:
    """Wave 4 for public report variants: routes (phase words only, no devices, hosts or ports; no choke points),
    coverage counts, defender tempo and Watcher counts. ``adaptive_section(public=True)`` stays None (Wave 1 rule:
    public variants never contain blackboard content); this is the separate, masked summary. Never raises."""
    try:
        if eng is None:
            return None
        e = Path(eng)
        if not e.is_dir():
            return None
        recs, _err = load_records(e) if blackboard_path(e).is_file() else ([], None)
        parts = wave4_parts(e, recs, public=True)
        w5 = wave5_parts(e, public=True)
        if parts["routes"] is None and parts["coverage"] is None and parts["watcher"] is None and not recs \
                and not any(w5[k] for k in ("executions", "respond", "decoys", "replay")):
            return None
        return {"schema": REPORT_SCHEMA, "public": True, **parts, **w5}
    except Exception:
        return None


# ------------------------------------------------------------------------------------------ Wave 5 ----
def _trips(e: Path) -> List[float]:
    try:
        from axoltek.swarm import responder
        return [float(i["trip_to_draft_s"]) for i in responder.load_index(e)["items"]
                if isinstance(i.get("trip_to_draft_s"), int)]
    except Exception:
        return []


def wave5_parts(e: Path, public: bool) -> Dict[str, Any]:
    """executions / respond / decoys / replay / trust (contract 3.9). Counts and phase words only, so the same
    shape is safe for public variants (no devices, commands, names, entry ids or decoy locations). Never raises."""
    from axoltek.swarm import views
    out: Dict[str, Any] = {"executions": None, "respond": None, "decoys": None, "replay": None, "trust": None}
    try:
        ex = views.get_exec(e)
        if ex.get("ok") and ex.get("available"):
            out["executions"] = {k: int(ex["totals"].get(k) or 0)
                                 for k in ("succeeded", "rolled_back", "manual_rollback", "refused", "verified_fixed")}
    except Exception:
        pass
    try:
        rs = views.get_response(e)
        if rs.get("ok") and rs.get("available"):
            items = rs["items"]
            trips = [int(i["trip_to_draft_s"]) for i in items if isinstance(i.get("trip_to_draft_s"), int)]
            out["respond"] = {"drafts": sum(1 for i in items if i.get("state") == "draft"),
                              "waiting_two_people": sum(1 for i in items if i.get("state") == "waiting_two_people"),
                              "released": sum(1 for i in items if i.get("state") == "released"),
                              "refused": sum(1 for i in items if i.get("state") == "refused"),
                              "trip_to_draft_s": _median([float(t) for t in trips])}
    except Exception:
        pass
    try:
        dv = views.get_decoys(e)
        if dv.get("ok") and dv.get("available"):
            out["decoys"] = {k: int((dv.get("sweep") or {}).get(k) or 0) for k in ("active", "expiring_soon", "expired")}
    except Exception:
        pass
    try:
        rv = views.get_replay(e)
        if rv.get("ok") and rv.get("available"):
            phases: Dict[str, Dict[str, int]] = {}
            for i in rv["items"]:
                p = phases.setdefault(str(i.get("phase")), {"fired": 0, "missed": 0})
                if i.get("state") == "fired":
                    p["fired"] += 1
                else:
                    p["missed"] += 1
            out["replay"] = {"phases": [{"phase": k, **v} for k, v in phases.items()], "totals": dict(rv["totals"])}
    except Exception:
        pass
    try:
        au = views.get_audit(e)
        out["trust"] = {"ceremony": views.ceremony_state(), "sandbox": views.sandbox_state(),
                        "heads_intact": bool(au.get("heads_intact")) if au.get("ok") else False}
    except Exception:
        pass
    return out
