# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Prove the detection rules still fire (docs/dev/SWARM-WAVE5-CONTRACT.md 2.4, Tier 1 ``REPLAY-BENIGN``).

Each scenario in ``data/swarm/replay/*.json`` is a short list of harmless, synthetic sample events (RFC 5737
addresses, example names) and the rule names that should fire on them. :func:`run` replays them in memory
through ``detections/agentic_pack.evaluate_pack``: no process, no network, no change to the computer. The result
(``swarm/replay.json``) says, per scenario, ``fired`` (every expected rule fired), ``partial`` or ``missed``.
It shows that the rules fire on these patterns; it does not prove that every attack is caught.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from axoltek.swarm import SWARM_DIRNAME
from axoltek.swarm.stateio import iso, now_utc, read_json

NAME = "replay.json"
SCHEMA = "axoltek.swarm.replay/1"
SCENARIO_SCHEMA = "axoltek.swarm.replay-scenario/1"
REPO_ROOT = Path(__file__).resolve().parents[3]
SCENARIOS_DIR = REPO_ROOT / "data" / "swarm" / "replay"
MAX_SCENARIOS = 50
MAX_EVENTS = 200
_TECH = re.compile(r"^T[0-9]{4}(\.[0-9]{3})?$")
_RULE = re.compile(r"^[a-z][a-z0-9_]{2,80}$")


def path(eng: Union[str, Path]) -> Path:
    return Path(eng) / SWARM_DIRNAME / NAME


def _validate(doc: Any) -> Optional[str]:
    from axoltek.swarm.explain import PHASES, REPLAY_SCENARIOS
    if not isinstance(doc, dict) or doc.get("schema") != SCENARIO_SCHEMA:
        return "schema"
    if doc.get("scenario_id") not in REPLAY_SCENARIOS:
        return "scenario_id"
    tech = doc.get("techniques")
    if not isinstance(tech, list) or not tech or not all(isinstance(t, str) and _TECH.fullmatch(t) for t in tech):
        return "techniques"
    if doc.get("phase") not in PHASES:
        return "phase"
    exp = doc.get("expected")
    if not isinstance(exp, list) or not exp or not all(isinstance(r, str) and _RULE.fullmatch(r) for r in exp):
        return "expected"
    evs = doc.get("events")
    if not isinstance(evs, list) or not evs or len(evs) > MAX_EVENTS or not all(isinstance(e, dict) for e in evs):
        return "events"
    return None


def load_scenarios(scenarios_dir: Optional[Union[str, Path]] = None) -> Tuple[List[Dict[str, Any]], List[str], str]:
    """(valid scenarios, problems, sha256 over the files). Any problem = the caller refuses the whole set."""
    d = Path(scenarios_dir) if scenarios_dir else SCENARIOS_DIR
    out: List[Dict[str, Any]] = []
    problems: List[str] = []
    h = hashlib.sha256()
    try:
        files = sorted(d.glob("*.json"))[:MAX_SCENARIOS] if d.is_dir() else []
    except OSError:
        files = []
    if not files:
        problems.append("no_scenarios")
    seen = set()
    for f in files:
        try:
            raw = f.read_bytes()
            h.update(f.name.encode("utf-8") + b"\0" + raw)
            doc = json.loads(raw.decode("utf-8-sig"))
        except (OSError, ValueError):
            problems.append(f"{f.name}: unreadable")
            continue
        why = _validate(doc)
        if why:
            problems.append(f"{f.name}: {why}")
            continue
        if doc["scenario_id"] in seen:
            problems.append(f"{f.name}: duplicate")
            continue
        seen.add(doc["scenario_id"])
        out.append(doc)
    return out, problems, h.hexdigest()


def evaluate(scenarios: List[Dict[str, Any]], pack: Any = None) -> List[Dict[str, Any]]:
    from axoltek.detections import agentic_pack
    pk = pack if pack is not None else agentic_pack.load_pack(include_hunting=False)
    known = {r.name for r in pk.rules}
    items = []
    for sc in scenarios:
        try:
            alerts = agentic_pack.evaluate_pack(pk, [dict(e) for e in sc["events"]])
        except Exception:
            alerts = []
        fired_all = {str(a.get("rule_name")) for a in alerts}
        expected = [r for r in sc["expected"]]
        fired = [r for r in expected if r in fired_all and r in known]
        state = "fired" if len(fired) == len(expected) else ("partial" if fired else "missed")
        items.append({"scenario_id": "RPL-" + sc["scenario_id"], "techniques": list(sc["techniques"]),
                      "phase": sc["phase"],
                      "title": {"key": "swarm.replay.title." + sc["scenario_id"], "params": {}},
                      "expected": expected, "fired": fired, "state": state})
    return items


def run(eng: Union[str, Path], *, now: Optional[datetime] = None,
        scenarios_dir: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """``{"ok", "scenarios", "fired", "partial", "missed"}`` | errors ``scenarios_invalid``, ``io_error``."""
    try:
        scenarios, problems, sha = load_scenarios(scenarios_dir)
        if problems:
            return {"ok": False, "error": "scenarios_invalid", "problems": problems[:20]}
        items = evaluate(scenarios)
        totals = {k: sum(1 for i in items if i["state"] == k) for k in ("fired", "partial", "missed")}
        doc = {"schema": SCHEMA, "run_at": iso(now_utc(now)), "scenarios_sha256": sha, "items": items,
               "totals": totals}
        _save(eng, doc)
        return {"ok": True, "scenarios": len(items), **totals}
    except Exception:
        return {"ok": False, "error": "io_error"}


def _save(eng: Union[str, Path], doc: Dict[str, Any]) -> None:
    from axoltek.swarm.stateio import drop_temp, replace_retry, write_temp
    from axoltek.trust.sandbox import guarded_writer
    p = path(eng)
    tmp = write_temp(p, doc)
    try:
        with guarded_writer(p, writer="replay"):
            replace_retry(tmp, p)
    finally:
        drop_temp(tmp)


def load(eng: Union[str, Path]) -> Optional[Dict[str, Any]]:
    doc = read_json(path(eng))
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA or not isinstance(doc.get("items"), list):
        return None
    return doc
