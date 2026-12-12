# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Attacker-phase coverage grid (Wave 4, docs/dev/SWARM-WAVE4-CONTRACT.md 2.2 / 3.1).

For every phase in :data:`axoltek.swarm.explain.PHASES` it lists what is in place, all from local files:

* **detections**: rules of the agentic detection pack (``data/detections/agentic``), mapped to phases by their
  ATT&CK tactic tags (``agentic_pack``), and the detection rule files adaptive defence wrote
  (``<eng>/swarm/detections/*.yml``, ``swarm_rule``);
* **hardening**: fix plans adaptive defence wrote for a device that a predicted route uses in that phase;
* **deception**: deployed or verified decoys in the deception register, mapped by decoy type.

``covered`` = at least one detection AND at least one fix plan or decoy; ``partial`` = only one of the two;
``gap`` = nothing. Deterministic, no model, no network. Writes only ``<eng>/swarm/coverage.json``.
"""

from __future__ import annotations

import hashlib
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from axoltek.swarm import SWARM_DIRNAME
from axoltek.swarm.explain import PHASES
from axoltek.swarm.stateio import drop_temp, iso, now_utc, read_json, replace_retry, write_temp

COVERAGE_SCHEMA = "axoltek.swarm.coverage/1"
COVERAGE_NAME = "coverage.json"
MAX_PER_CELL = 20

#: ATT&CK tactic tag -> attacker phase (our own seven-phase model).
TACTIC_PHASE = {
    "reconnaissance": "recon", "resource_development": "recon",
    "initial_access": "foothold", "execution": "foothold",
    "privilege_escalation": "privilege_escalation", "credential_access": "privilege_escalation",
    "discovery": "internal_recon",
    "lateral_movement": "lateral_movement",
    "persistence": "persistence", "defense_evasion": "persistence",
    "collection": "objectives", "exfiltration": "objectives", "command_and_control": "objectives",
    "impact": "objectives",
}
#: Decoy type (deception/tokens.TOKEN_TYPES) -> the phase in which an attacker would touch it.
DECOY_PHASE = {"decoy_url": "recon", "honey_spn": "privilege_escalation", "decoy_tier0_account": "privilege_escalation",
               "canary_cloud_key": "lateral_movement", "canary_file": "objectives", "canary_db_row": "objectives"}
#: Detection rules adaptive defence writes itself (swarm/detections/<prefix>-*.yml) -> phases.
SWARM_RULE_PHASES = {"tempo": ("recon", "internal_recon")}
LIVE_DECOY_STATES = ("deployed", "verified")


def _pack_detections(pack_dir: Optional[Union[str, Path]] = None) -> Dict[str, List[Dict[str, str]]]:
    out: Dict[str, List[Dict[str, str]]] = {p: [] for p in PHASES}
    try:
        from axoltek.detections.agentic_pack import load_pack
        pack = load_pack(pack_dir)
    except Exception:
        return out
    for r in pack.rules:
        if r.doc.get("level") == "informational" and r.kind != "correlation":
            continue                         # building blocks, they do not alert on their own
        phases = set()
        for tag in r.doc.get("tags") or []:
            t = str(tag)
            if t.startswith("attack.") and t[7:] in TACTIC_PHASE:
                phases.add(TACTIC_PHASE[t[7:]])
        for ph in sorted(phases):
            out[ph].append({"id": str(r.name)[:80], "source": "agentic_pack"})
    return out


def _swarm_rules(eng: Path) -> Dict[str, List[Dict[str, str]]]:
    out: Dict[str, List[Dict[str, str]]] = {p: [] for p in PHASES}
    d = eng / SWARM_DIRNAME / "detections"
    try:
        files = sorted(d.glob("*.yml"))[:200] if d.is_dir() else []
    except OSError:
        files = []
    for f in files:
        prefix = f.name.split("-", 1)[0]
        for ph in SWARM_RULE_PHASES.get(prefix, ()):
            out[ph].append({"id": f.stem[:80], "source": "swarm_rule"})
    return out


def _plans(records: List[Dict[str, Any]]) -> Dict[str, List[str]]:
    """device -> plan file paths written by adaptive defence (HARDEN-PLAN-FILE outcomes)."""
    out: Dict[str, List[str]] = {}
    for r in records:
        if r.get("kind") == "outcome" and r.get("action_id") == "HARDEN-PLAN-FILE" and r.get("status") == "DONE":
            data = r.get("data") if isinstance(r.get("data"), dict) else {}
            f = data.get("file")
            if isinstance(r.get("asset"), str) and isinstance(f, str):
                out.setdefault(r["asset"], [])
                if f not in out[r["asset"]]:
                    out[r["asset"]].append(f)
    return out


def _decoys(eng: Path) -> Dict[str, List[Dict[str, str]]]:
    out: Dict[str, List[Dict[str, str]]] = {p: [] for p in PHASES}
    doc = read_json(eng / "deception" / "deception-register.json")
    for ent in (doc or {}).get("entries") or []:
        if not isinstance(ent, dict) or ent.get("status") not in LIVE_DECOY_STATES:
            continue
        ph = DECOY_PHASE.get(str(ent.get("type") or ""))
        if ph:
            out[ph].append({"id": str(ent.get("id") or "")[:40], "source": "deception_register"})
    return out


def build_coverage(eng: Union[str, Path], *, run_id: str = "", now: Optional[datetime] = None,
                   records: Optional[List[Dict[str, Any]]] = None, routes_doc: Optional[Dict[str, Any]] = None,
                   pack_dir: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    e = Path(eng)
    if records is None:
        try:
            from axoltek.swarm.blackboard import load_records
            records, _err = load_records(e)
        except Exception:
            records = []
    routes = routes_doc if isinstance(routes_doc, dict) else (read_json(e / SWARM_DIRNAME / "routes.json") or {})
    pack = _pack_detections(pack_dir)
    own = _swarm_rules(e)
    plans = _plans(records)
    decoys = _decoys(e)
    hardening: Dict[str, List[Dict[str, str]]] = {p: [] for p in PHASES}
    for r in routes.get("routes") or []:
        if not isinstance(r, dict):
            continue
        for s in r.get("steps") or []:
            if not isinstance(s, dict) or s.get("phase") not in PHASES:
                continue
            for f in plans.get(str(s.get("asset")), []):
                pid = "PLAN-" + hashlib.sha256(f.encode("utf-8")).hexdigest()[:8]
                if all(h["id"] != pid for h in hardening[s["phase"]]):
                    hardening[s["phase"]].append({"id": pid, "action_id": "HARDEN-PLAN-FILE"})
    phases = []
    gaps = 0
    for ph in PHASES:
        det = (pack[ph] + own[ph])[:MAX_PER_CELL]
        hard = hardening[ph][:MAX_PER_CELL]
        dec = decoys[ph][:MAX_PER_CELL]
        if det and (hard or dec):
            state = "covered"
        elif det or hard or dec:
            state = "partial"
        else:
            state = "gap"
            gaps += 1
        phases.append({"phase": ph, "detections": det, "hardening": hard, "deception": dec, "state": state})
    return {"schema": COVERAGE_SCHEMA, "run_id": run_id, "generated_at": iso(now_utc(now)), "phases": phases,
            "gaps": gaps}


def _save(eng: Path, doc: Dict[str, Any]) -> None:
    path = eng / SWARM_DIRNAME / COVERAGE_NAME
    tmp = write_temp(path, doc)
    try:
        from axoltek.trust.sandbox import guarded_writer
        with guarded_writer(path, writer="coverage"):
            replace_retry(tmp, path)
    finally:
        drop_temp(tmp)


def build(eng: Union[str, Path], *, run_id: str, now: Optional[datetime] = None,
          records: Optional[List[Dict[str, Any]]] = None, routes_doc: Optional[Dict[str, Any]] = None,
          pack_dir: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """Build and write ``coverage.json``. ``{"ok": True, "gaps": int, "doc": {...}}``; never raises."""
    try:
        e = Path(eng)
        doc = build_coverage(e, run_id=run_id, now=now, records=records, routes_doc=routes_doc, pack_dir=pack_dir)
        _save(e, doc)
        return {"ok": True, "gaps": doc["gaps"], "doc": doc}
    except Exception:
        return {"ok": False, "error": "io_error"}
