# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Pathfinder: likely attacker routes and choke points (Wave 4, docs/dev/SWARM-WAVE4-CONTRACT.md 2.1 / 3.1).

Deterministic, no model, no network. Routes come only from the fixed chain templates in
``data/swarm/attack-chains.json`` (validated against its schema AND against the code's own closed vocabulary in
:mod:`axoltek.swarm.explain`); every device a route names is in the device list (``assets/inventory.json``) AND in
the signed scope (design 7.3 rule 4). A host name or address seen only in evidence text can never appear.

Every route step is a prediction: ``is_hypothesis`` is always True. The score is computed by code; a model may only
re-order code-listed routes (:func:`apply_model_order`), never add a step, a target or an edge, and never change a
score. ``closed`` needs a deterministic VERIFIED_FIXED outcome for every foothold step; ``being_closed`` means a fix
plan, a recommendation or a "Needs your OK" card exists for the entry device.

Writes only ``<eng>/swarm/routes.json`` (through this module's guarded-writer exemption, so it also works inside
the swarm's agent write guard).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

from axoltek.swarm import SWARM_DIRNAME, actions
from axoltek.swarm.explain import PHASES, ROUTE_STEPS, ROUTE_TEMPLATE_KEYS, clean_text, message
from axoltek.swarm.stateio import drop_temp, iso, now_utc, read_json, replace_retry, write_temp

ROUTES_SCHEMA = "axoltek.swarm.routes/1"
ROUTES_NAME = "routes.json"
REPO_ROOT = Path(__file__).resolve().parents[3]
TEMPLATES_PATH = REPO_ROOT / "data" / "swarm" / "attack-chains.json"
TEMPLATES_SCHEMA_PATH = REPO_ROOT / "data" / "swarm" / "attack-chains.schema.json"
MAX_ROUTES = 20
MAX_ENTRIES_PER_TEMPLATE = 3
MAX_CHOKE_POINTS = 10
MAX_FACT_IDS = 6

#: Fixed fact patterns: the ports that show each one. ``kev_match`` = a known-exploited match on the device.
PATTERN_PORTS: Dict[str, Tuple[int, ...]] = {
    "admin_plane": (22, 23, 3389, 5900, 5985, 5986),
    "cleartext_login": (21, 23),
    "web_service": (80, 443, 8000, 8008, 8080, 8443),
    "smb_share": (445, 139),
    "directory": (389, 88, 636),
    "database": (1433, 1521, 3306, 5432, 6379, 27017),
    "file_store": (445, 2049, 5000),
}
PATTERN_PORTS["crown_data"] = tuple(dict.fromkeys(PATTERN_PORTS["directory"] + PATTERN_PORTS["database"]
                                                  + PATTERN_PORTS["file_store"]))
PATTERNS = tuple(sorted(set(PATTERN_PORTS) | {"open_service", "kev_match"}))
_CROWN_RANK = (("directory", 3), ("database", 2), ("file_store", 1))
_ID_RE = re.compile(r"^RT-[0-9a-f]{8}$")
_PRODUCER_RE = re.compile(r"^(deterministic|model:[^\s@]{1,120}@[^\s]{1,160})$")


# ------------------------------------------------------------------------------------------ templates ---
def load_templates(path: Optional[Union[str, Path]] = None) -> Tuple[Optional[List[Dict[str, Any]]], str]:
    """``(templates, "ok")`` or ``(None, reason)``. Invalid anything = no routes (never a crash)."""
    p = Path(path) if path else TEMPLATES_PATH
    doc = read_json(p, limit=1024 * 1024)
    if doc is None:
        return None, "unreadable"
    try:
        import jsonschema
        schema = json.loads(TEMPLATES_SCHEMA_PATH.read_text(encoding="utf-8"))
        jsonschema.validate(doc, schema)
    except ImportError:
        pass                                  # the code checks below still apply
    except Exception:
        return None, "schema"
    if doc.get("schema") != "axoltek.swarm.attack-chains/1" or not isinstance(doc.get("templates"), list):
        return None, "schema"
    seen = set()
    out: List[Dict[str, Any]] = []
    for t in doc["templates"]:
        if not isinstance(t, dict):
            return None, "schema"
        tid, key, steps, weight = t.get("id"), t.get("key"), t.get("steps"), t.get("weight")
        if not isinstance(tid, str) or not re.fullmatch(r"CHAIN-[A-Z0-9-]{3,40}", tid) or tid in seen:
            return None, "template_id"
        seen.add(tid)
        if key not in ROUTE_TEMPLATE_KEYS:
            return None, "template_key"
        if isinstance(weight, bool) or not isinstance(weight, int) or not 1 <= weight <= 70:
            return None, "weight"
        if not isinstance(steps, list) or not 2 <= len(steps) <= 7:
            return None, "steps"
        clean_steps = []
        for s in steps:
            if not isinstance(s, dict):
                return None, "steps"
            phase, pattern, on, counter = s.get("phase"), s.get("pattern"), s.get("on"), s.get("counter")
            if (phase, pattern) not in ROUTE_STEPS or pattern not in PATTERNS or on not in ("entry", "target"):
                return None, "step"
            if not isinstance(counter, list) or any(c not in actions.REGISTRY or actions.REGISTRY[c].tier != 1
                                                    for c in counter):
                return None, "counter"            # only Tier-1 file actions can be a route's counter
            clean_steps.append({"phase": phase, "pattern": pattern, "on": on, "counter": list(counter)})
        ons = {s["on"] for s in clean_steps}
        if ons != {"entry", "target"}:
            return None, "steps"
        order = [PHASES.index(s["phase"]) for s in clean_steps]
        if order != sorted(order):
            return None, "phase_order"
        out.append({"id": tid, "key": key, "weight": weight, "steps": clean_steps})
    return out, "ok"


def templates_sha256(path: Optional[Union[str, Path]] = None) -> str:
    try:
        return hashlib.sha256((Path(path) if path else TEMPLATES_PATH).read_bytes()).hexdigest()
    except OSError:
        return ""


# --------------------------------------------------------------------------------------------- inputs ---
def _ip_key(ip: str) -> Tuple[int, str]:
    try:
        return (int(ipaddress.IPv4Address(ip)), ip)
    except ValueError:
        return (1 << 33, ip)


def _hosts(eng: Path) -> List[Dict[str, Any]]:
    """Inventory hosts that are ALSO in the signed scope (and not excluded). Each: ip, ports, services, raw."""
    from axoltek.agent.loop import normalize_inventory
    from axoltek.safety.cred_gate import ip_in_scope
    from axoltek.swarm.scope_gate import load_scope, name_excluded, split_exclusions
    raw = read_json(eng / "assets" / "inventory.json", limit=32 * 1024 * 1024)
    if raw is None:
        try:
            lst = json.loads((eng / "assets" / "inventory.json").read_text(encoding="utf-8-sig"))
            raw = {"hosts": lst} if isinstance(lst, list) else None
        except Exception:
            raw = None
    if raw is None:
        return []
    raw_list = raw.get("hosts") if isinstance(raw.get("hosts"), list) else []
    by_ip = {}
    for h in raw_list:
        if isinstance(h, dict) and isinstance(h.get("ip") or h.get("target"), str):
            by_ip[str(h.get("ip") or h.get("target")).strip()] = h
    scope = load_scope(eng) or {}
    _nets, names, wild, _bad = split_exclusions(scope) if scope else ([], [], [], False)
    out = []
    for h in normalize_inventory(raw):
        ip = h["ip"]
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        rawh = by_ip.get(ip, {})
        hn = rawh.get("hostname") or rawh.get("name")
        if not scope or not ip_in_scope(ip, scope):
            continue
        if name_excluded(hn if isinstance(hn, str) else None, names, wild):
            continue
        out.append({"ip": ip, "ports": sorted(set(int(p) for p in h["ports"])),
                    "services": [str(s) for s in h.get("services") or []], "raw": rawh})
    out.sort(key=lambda x: _ip_key(x["ip"]))
    return out


def _records(eng: Path) -> List[Dict[str, Any]]:
    try:
        from axoltek.swarm.blackboard import load_records
        recs, _err = load_records(eng)
        return recs
    except Exception:
        return []


def _fact_index(records: List[Dict[str, Any]], run_id: str) -> Dict[str, Dict[str, Any]]:
    """fact_key -> {"id", "evidence_ids", "data"}: this run's facts first, else the newest fact of each key."""
    out: Dict[str, Dict[str, Any]] = {}
    for r in records:
        if r.get("kind") != "fact" or not isinstance(r.get("data"), dict):
            continue
        fk = r["data"].get("fact_key")
        if not isinstance(fk, str):
            continue
        cur = out.get(fk)
        if cur is None or cur.get("run_id") != run_id or r.get("run_id") == run_id:
            out[fk] = {"id": r.get("id"), "evidence_ids": list(r.get("evidence_ids") or []), "data": r["data"],
                       "run_id": r.get("run_id")}
    return out


def _service_name(host: Dict[str, Any], port: Optional[int]) -> str:
    if port is None:
        return ""
    for s in host.get("services") or []:
        if str(s).startswith(f"{port}/"):
            return clean_text(str(s).split(" ", 1)[0], limit=60)
    return str(port)


def _kev_assets(facts: Dict[str, Dict[str, Any]]) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for fk in facts:
        if fk.startswith("kev|"):
            parts = fk.split("|", 2)
            if len(parts) == 3 and parts[2] not in ("", "None"):
                out.setdefault(parts[2], []).append(fk)
    return out


def _match_ports(host: Dict[str, Any], pattern: str) -> List[int]:
    if pattern == "open_service":
        return list(host["ports"])
    want = PATTERN_PORTS.get(pattern, ())
    return [p for p in want if p in host["ports"]]


def _matches(host: Dict[str, Any], pattern: str, kev: Dict[str, List[str]]) -> bool:
    if pattern == "kev_match":
        return host["ip"] in kev
    if pattern == "directory" and str((host.get("raw") or {}).get("class") or "").lower() == "dc":
        return True
    return bool(_match_ports(host, pattern))


def _crown(host: Dict[str, Any]) -> int:
    cls = str((host.get("raw") or {}).get("class") or "").lower()
    if cls == "dc":
        return 3
    for pat, rank in _CROWN_RANK:
        if _match_ports(host, pat):
            return rank
    return 0


def _never_touch(host: Dict[str, Any]) -> bool:
    from axoltek.swarm.warden import never_touch_asset
    return bool(never_touch_asset(host.get("raw") or {"ip": host["ip"]}))


# --------------------------------------------------------------------------------------------- states ---
def _state_inputs(eng: Path, records: List[Dict[str, Any]], now: datetime) -> Dict[str, Any]:
    latest: Dict[Tuple[str, Any], str] = {}
    kev_fixed: Dict[str, str] = {}
    planned = set()
    for r in records:
        if r.get("kind") == "outcome" and r.get("status") in ("VERIFIED_FIXED", "STILL_OPEN"):
            data = r.get("data") if isinstance(r.get("data"), dict) else {}
            asset = r.get("asset")
            if not isinstance(asset, str):
                continue
            if r.get("action_id") == "KEV-FASTLANE":
                kev_fixed[asset] = r["status"]
            port = data.get("port")
            if isinstance(port, int) and not isinstance(port, bool):
                latest[(asset, port)] = r["status"]
        if r.get("kind") == "outcome" and r.get("action_id") == "HARDEN-PLAN-FILE" and r.get("status") == "DONE":
            if isinstance(r.get("asset"), str):
                planned.add(r["asset"])
        if r.get("kind") == "decision" and r.get("status") == "RECOMMENDED" and isinstance(r.get("asset"), str):
            planned.add(r["asset"])
    cards: Dict[str, List[str]] = {}
    try:
        from axoltek.swarm import hitl_queue
        if hitl_queue.queue_path(eng).exists():
            for c in hitl_queue._cards(hitl_queue._State(eng), None, now, False):
                for it in c.get("items") or []:
                    a = it.get("asset") if isinstance(it, dict) else None
                    if isinstance(a, str) and isinstance(c.get("card_id"), str):
                        cards.setdefault(a, [])
                        if c["card_id"] not in cards[a]:
                            cards[a].append(c["card_id"])
    except Exception:
        pass
    return {"latest": latest, "kev_fixed": kev_fixed, "planned": planned, "cards": cards}


def _route_state(steps: List[Dict[str, Any]], entry: str, si: Dict[str, Any]) -> str:
    cut = [s for s in steps if s["phase"] == "foothold"]
    closed = bool(cut)
    for s in cut:
        if s["_pattern"] == "kev_match":
            ok = si["kev_fixed"].get(s["asset"]) == "VERIFIED_FIXED"
        else:
            ports = s["_ports"] or ([s["port"]] if s["port"] is not None else [])
            ok = bool(ports) and all(si["latest"].get((s["asset"], p)) == "VERIFIED_FIXED" for p in ports)
        closed = closed and ok
    if closed:
        return "closed"
    if entry in si["planned"] or si["cards"].get(entry):
        return "being_closed"
    return "open"


# --------------------------------------------------------------------------------------------- build ---
def build_routes(eng: Union[str, Path], *, run_id: str = "", now: Optional[datetime] = None,
                 records: Optional[List[Dict[str, Any]]] = None,
                 templates_path: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """The routes.json document (not written). Never raises: problems give an empty document with ``error``."""
    e = Path(eng)
    n = now_utc(now)
    tpls, why = load_templates(templates_path)
    doc: Dict[str, Any] = {"schema": ROUTES_SCHEMA, "run_id": run_id, "generated_at": iso(n),
                           "templates_sha256": templates_sha256(templates_path), "routes": [], "choke_points": [],
                           "totals": {"open": 0, "being_closed": 0, "closed": 0},
                           "previous": {"run_id": None, "open": None}}
    prev = read_json(e / SWARM_DIRNAME / ROUTES_NAME)
    if isinstance(prev, dict) and prev.get("schema") == ROUTES_SCHEMA:
        if prev.get("run_id") and prev.get("run_id") != run_id:
            po = (prev.get("totals") or {}).get("open")
            doc["previous"] = {"run_id": str(prev.get("run_id")),
                               "open": po if isinstance(po, int) and not isinstance(po, bool) else None}
        elif isinstance(prev.get("previous"), dict):
            doc["previous"] = {"run_id": prev["previous"].get("run_id"), "open": prev["previous"].get("open")}
    if tpls is None:
        doc["error"] = "swarm.route.templates_invalid"
        doc["templates_reason"] = why
        return doc
    recs = records if records is not None else _records(e)
    facts = _fact_index(recs, run_id)
    hosts = _hosts(e)
    kev = _kev_assets(facts)
    si = _state_inputs(e, recs, n)
    routes: List[Dict[str, Any]] = []
    for tpl in tpls:
        entry_steps = [s for s in tpl["steps"] if s["on"] == "entry"]
        target_steps = [s for s in tpl["steps"] if s["on"] == "target"]
        entries = [h for h in hosts if all(_matches(h, s["pattern"], kev) for s in entry_steps)]
        if tpl["key"] == "directory_takeover":
            entries = [h for h in entries if _crown(h) < 3]          # the directory itself is the target
        entries.sort(key=lambda h: (-sum(len(_match_ports(h, s["pattern"])) for s in entry_steps), _ip_key(h["ip"])))
        for entry in entries[:MAX_ENTRIES_PER_TEMPLATE]:
            targets = [h for h in hosts if h["ip"] != entry["ip"]
                       and all(_matches(h, s["pattern"], kev) for s in target_steps)]
            if not targets:
                continue
            targets.sort(key=lambda h: (-_crown(h), _ip_key(h["ip"])))
            target = targets[0]
            route = _route(tpl, entry, target, facts, kev, si)
            routes.append(route)
    routes.sort(key=lambda r: (-r["score"], r["route_id"]))
    routes = routes[:MAX_ROUTES]
    for r in routes:
        doc["totals"][r["state"]] += 1
    doc["routes"] = routes
    doc["choke_points"] = _choke_points(routes, hosts)
    return doc


def _route(tpl: Dict[str, Any], entry: Dict[str, Any], target: Dict[str, Any], facts: Dict[str, Dict[str, Any]],
           kev: Dict[str, List[str]], si: Dict[str, Any]) -> Dict[str, Any]:
    rid = "RT-" + hashlib.sha256(f"{tpl['id']}|{entry['ip']}|{target['ip']}".encode("utf-8")).hexdigest()[:8]
    steps: List[Dict[str, Any]] = []
    evidence: List[str] = []
    counters: List[str] = []
    for s in tpl["steps"]:
        host = entry if s["on"] == "entry" else target
        ports = _match_ports(host, s["pattern"]) if s["pattern"] != "kev_match" else []
        port = ports[0] if ports else None
        fids: List[str] = []
        if s["pattern"] == "kev_match":
            for fk in kev.get(host["ip"], [])[:MAX_FACT_IDS]:
                f = facts.get(fk)
                if f and isinstance(f.get("id"), str):
                    fids.append(f["id"])
                    evidence.extend(f.get("evidence_ids") or [])
        else:
            for p in ports[:MAX_FACT_IDS]:
                f = facts.get(f"svc|{host['ip']}|{p}")
                if f and isinstance(f.get("id"), str):
                    fids.append(f["id"])
                    evidence.extend(f.get("evidence_ids") or [])
        service = _service_name(host, port)
        steps.append({"phase": s["phase"], "asset": host["ip"],
                      "what": message("swarm.route.step." + s["phase"] + "." + s["pattern"], asset=host["ip"],
                                      port=port if port is not None else "", service=service),
                      "fact_ids": fids, "is_hypothesis": True, "port": port,
                      "_pattern": s["pattern"], "_ports": ports[:3] if s["phase"] == "foothold" else []})
        for c in s["counter"]:
            if c not in counters:
                counters.append(c)
    state = _route_state(steps, entry["ip"], si)
    for st in steps:
        st.pop("_pattern", None)
        st.pop("_ports", None)
    crown = _crown(target) > 0
    score = tpl["weight"] + (15 if crown else 0) + (10 if entry["ip"] in kev else 0)
    score += min(10, 2 * len(_match_ports(entry, "admin_plane") + _match_ports(entry, "cleartext_login")))
    score = max(0, min(100, int(score)))
    card_ids = []
    for a in (entry["ip"], target["ip"]):
        for cid in si["cards"].get(a, []):
            if cid not in card_ids:
                card_ids.append(cid)
    return {"route_id": rid, "template_id": tpl["id"],
            "title": message("swarm.route.title." + tpl["key"], asset=entry["ip"]),
            "steps": steps, "target": {"asset": target["ip"], "crown_jewel": crown},
            "score": score, "state": state,
            "counter": message("swarm.route.counter." + tpl["key"]), "counter_action_ids": counters,
            "card_ids": card_ids[:10], "evidence_ids": list(dict.fromkeys(evidence))[:10],
            "producer": "deterministic"}


def _choke_points(routes: List[Dict[str, Any]], hosts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_ip = {h["ip"]: h for h in hosts}
    agg: Dict[Tuple[str, int], Dict[str, Any]] = {}
    for r in routes:
        if r["state"] == "closed":
            continue
        for s in r["steps"]:
            if s["phase"] not in ("foothold", "lateral_movement") or s.get("port") is None:
                continue
            k = (s["asset"], s["port"])
            cp = agg.setdefault(k, {"asset": s["asset"], "port": s["port"],
                                    "service": _service_name(by_ip.get(s["asset"], {"services": []}), s["port"]),
                                    "route_ids": [], "_best": 0})
            if r["route_id"] not in cp["route_ids"]:
                cp["route_ids"].append(r["route_id"])
            cp["_best"] = max(cp["_best"], r["score"])
    out = []
    for cp in agg.values():
        cp["score"] = min(100, cp.pop("_best") + 5 * (len(cp["route_ids"]) - 1))
        out.append(cp)
    out.sort(key=lambda c: (-c["score"], -len(c["route_ids"]), _ip_key(c["asset"]), c["port"]))
    return out[:MAX_CHOKE_POINTS]


# ------------------------------------------------------------------------------------------- model ---
def apply_model_order(doc: Dict[str, Any], ordered_ids: Iterable[Any], producer: str) -> Dict[str, Any]:
    """A copy of ``doc`` whose routes are re-ordered: the code-listed ids the model named come first, in its order.

    Unknown ids, duplicates and anything else are ignored. Steps, targets, scores and states are never changed;
    a re-ordered route records ``producer`` (``model:<name>@<digest>``). The choke points stay as computed."""
    out = json.loads(json.dumps(doc))
    routes = out.get("routes") or []
    if not isinstance(producer, str) or not _PRODUCER_RE.match(producer) or not producer.startswith("model:"):
        return out
    by_id = {r.get("route_id"): r for r in routes}
    picked: List[Dict[str, Any]] = []
    for rid in ordered_ids or []:
        if isinstance(rid, str) and _ID_RE.match(rid) and rid in by_id and by_id[rid] not in picked:
            picked.append(by_id[rid])
    rest = [r for r in routes if r not in picked]
    for r in picked:
        r["producer"] = producer
    out["routes"] = picked + rest
    return out


# ------------------------------------------------------------------------------------------- write ---
def _save(eng: Path, doc: Dict[str, Any]) -> None:
    path = eng / SWARM_DIRNAME / ROUTES_NAME
    tmp = write_temp(path, doc)
    try:
        from axoltek.trust.sandbox import guarded_writer
        with guarded_writer(path, writer="pathfinder"):
            replace_retry(tmp, path)
    finally:
        drop_temp(tmp)


def predict(eng: Union[str, Path], *, run_id: str, now: Optional[datetime] = None,
            records: Optional[List[Dict[str, Any]]] = None,
            templates_path: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """Build and write ``routes.json``. ``{"ok": True, "routes": int, "open": int, "doc": {...}}``; never raises."""
    try:
        e = Path(eng)
        doc = build_routes(e, run_id=run_id, now=now, records=records, templates_path=templates_path)
        _save(e, doc)
        return {"ok": True, "routes": len(doc["routes"]), "open": doc["totals"]["open"], "doc": doc,
                "templates_invalid": bool(doc.get("error"))}
    except Exception:
        return {"ok": False, "error": "io_error"}
