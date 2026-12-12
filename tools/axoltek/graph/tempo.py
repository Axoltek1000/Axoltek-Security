# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Sequence and tempo correlator (roadmap D-4).

Offline correlation over the normalised events produced by the D-2 importers
(:mod:`axoltek.compromise.event_importers`). For every identity it measures:

  * events per minute (peak over a sliding 60 s window, and the mean over the active span);
  * the peak burst in any 30 s window (GTIG reported "27 events in 23 s");
  * the number of control planes touched (identity, cloud, host, db, network, web);
  * time from the first anomaly (failure, AccessDenied, recon call, optional D-1 alert) to the
    first privilege or persistence change (group/role add, role assignment, IAM policy attach,
    access-key creation, account creation).

These combine into an **agent-tempo score** (0-100) and a label (``human-like``,
``suspicious-tempo``, ``agent-like``). The result is written to ``findings/tempo.json`` for the
report lane (Rep-1 gap metric: measured agent tempo versus the organisation's time to
contain). The result is always labelled ``"basis": "measured"`` because it is computed from
imported logs, never estimated. The organisation's own MTTD / MTTC cannot be derived from these
attacker-side events, so ``summary.mttd_minutes`` / ``summary.mttc_minutes`` are always ``None``
and ``organisation_response.basis`` is ``"not_measured"``.

Read-only analytics: no network access, no actions, no LLM involvement.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Union

from axoltek.graph.models import AttackGraph, EdgeRelation, GraphEdge, GraphNode, NodeType

AGENT_LIKE_SCORE = 70
SUSPICIOUS_SCORE = 40
TIMELINE_CAP = 500

RECON_ACTIONS = {
    "getcalleridentity", "listusers", "listroles", "listpolicies", "listattachedrolepolicies",
    "getaccountauthorizationdetails", "listbuckets", "describeinstances", "listaccesskeys",
    "getsecretvalue", "listsecrets", "microsoft.resources/deployments/validate/action",
    "directory_object_access", "kerberos_service_ticket",
}
PRIVILEGE_ACTIONS = {
    "group_member_added", "account_created", "add member to role.", "add member to group.",
    "add user.", "add service principal credentials.", "add app role assignment to service principal.",
    "microsoft.authorization/roleassignments/write", "attachuserpolicy", "attachrolepolicy",
    "attachgrouppolicy", "putuserpolicy", "putrolepolicy", "putgrouppolicy", "createaccesskey",
    "addusertogroup", "createloginprofile", "updateassumerolepolicy", "createuser", "createrole",
}
FAILURE_CODES = re.compile(r"accessdenied|unauthorized|forbidden|authorizationfailed|dryrun", re.I)


def _epoch(ts: Any) -> Optional[float]:
    if ts in (None, ""):
        return None
    if isinstance(ts, (int, float)) and not isinstance(ts, bool):
        return float(ts) / (1000.0 if ts > 1e11 else 1.0)
    s = str(ts).strip().replace("Z", "+00:00")
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _iso(epoch: Optional[float]) -> Optional[str]:
    if epoch is None:
        return None
    try:
        return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def identity_key(raw: Any, aliases: Optional[Dict[str, str]] = None) -> str:
    """Normalise identities across planes: ``EXAMPLE\\alice``, ``alice@example.test`` and
    ``arn:aws:iam::1:user/alice`` all become ``alice``. *aliases* maps normalised keys to a
    canonical name (e.g. a cloud role session to its human owner)."""
    s = str(raw or "").strip()
    if not s:
        return ""
    low = s.lower()
    if low.startswith("arn:"):
        tail = low.split(":", 5)[-1]
        parts = tail.split("/")
        low = parts[-1] if parts else tail
    if "\\" in low:
        low = low.rsplit("\\", 1)[-1]
    if "@" in low:
        low = low.split("@", 1)[0]
    if aliases:
        low = aliases.get(low, low)
    return low


def _as_dict(ev: Any) -> Dict[str, Any]:
    if hasattr(ev, "to_dict"):
        return ev.to_dict()
    return dict(ev)


def default_is_anomaly(ev: Dict[str, Any]) -> bool:
    if str(ev.get("outcome", "")).lower() == "failure":
        return True
    action = str(ev.get("action", "")).lower()
    if action in RECON_ACTIONS:
        return True
    fields = ev.get("fields") or {}
    err = str(fields.get("errorCode", "") or "")
    return bool(err and FAILURE_CODES.search(err))


def default_is_privilege_change(ev: Dict[str, Any]) -> bool:
    if str(ev.get("outcome", "")).lower() == "failure":
        return False
    return str(ev.get("action", "")).lower() in PRIVILEGE_ACTIONS


def _max_in_window(times: List[float], window: float) -> int:
    best = 0
    start = 0
    for end in range(len(times)):
        while times[end] - times[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def score_identity(max_epm: float, planes: int, seconds_to_priv: Optional[float]) -> int:
    rate = min(max_epm / 30.0, 1.0) * 40.0
    plane = min(max(planes - 1, 0) / 3.0, 1.0) * 30.0
    speed = 0.0
    if seconds_to_priv is not None:
        if seconds_to_priv <= 300:
            speed = 30.0
        elif seconds_to_priv <= 900:
            speed = 20.0
        elif seconds_to_priv <= 3600:
            speed = 10.0
        elif seconds_to_priv <= 14400:
            speed = 5.0
    return int(round(rate + plane + speed))


def label_for(score: int) -> str:
    if score >= AGENT_LIKE_SCORE:
        return "agent-like"
    if score >= SUSPICIOUS_SCORE:
        return "suspicious-tempo"
    return "human-like"


def correlate_tempo(
    events: Iterable[Any],
    aliases: Optional[Dict[str, str]] = None,
    is_anomaly: Optional[Callable[[Dict[str, Any]], bool]] = None,
    is_privilege_change: Optional[Callable[[Dict[str, Any]], bool]] = None,
    timeline_min_score: int = SUSPICIOUS_SCORE,
) -> Dict[str, Any]:
    """Compute the agent-tempo result (the ``findings/tempo.json`` document)."""
    anomaly_fn = is_anomaly or default_is_anomaly
    priv_fn = is_privilege_change or default_is_privilege_change
    per_id: Dict[str, List[Dict[str, Any]]] = {}
    all_epochs: List[float] = []
    skipped = 0
    for raw in events:
        ev = _as_dict(raw)
        ts = _epoch(ev.get("timestamp"))
        ident = identity_key(ev.get("identity"), aliases)
        if ts is None or not ident:
            skipped += 1
            continue
        ev["_epoch"] = ts
        per_id.setdefault(ident, []).append(ev)
        all_epochs.append(ts)

    identities: List[Dict[str, Any]] = []
    for ident, evs in per_id.items():
        evs.sort(key=lambda e: e["_epoch"])
        times = [e["_epoch"] for e in evs]
        span = times[-1] - times[0]
        planes = sorted({str(e.get("control_plane") or "unknown") for e in evs})
        first_anom = next((e["_epoch"] for e in evs if anomaly_fn(e)), None)
        priv_after = [e["_epoch"] for e in evs if priv_fn(e) and (first_anom is None or e["_epoch"] >= first_anom)]
        first_priv = priv_after[0] if priv_after else next((e["_epoch"] for e in evs if priv_fn(e)), None)
        to_priv = (first_priv - first_anom) if (first_anom is not None and first_priv is not None
                                                and first_priv >= first_anom) else None
        max_epm = _max_in_window(times, 60.0)
        score = score_identity(max_epm, len(planes), to_priv)
        identities.append({
            "identity": ident,
            "events": len(evs),
            "first_event": _iso(times[0]),
            "last_event": _iso(times[-1]),
            "active_seconds": round(span, 1),
            "max_events_per_minute": max_epm,
            "mean_events_per_minute": round(len(evs) / max(span / 60.0, 1.0), 2),
            "peak_events_30s": _max_in_window(times, 30.0),
            "control_planes": planes,
            "control_plane_count": len(planes),
            "first_anomaly": _iso(first_anom),
            "first_privilege_change": _iso(first_priv),
            "seconds_anomaly_to_privilege": None if to_priv is None else round(to_priv, 1),
            "agent_tempo_score": score,
            "label": label_for(score),
            "counter_ids": ["C16"],
            "mandiant_layer": 3,
        })
    identities.sort(key=lambda i: (-i["agent_tempo_score"], i["identity"]))

    flagged = {i["identity"] for i in identities if i["agent_tempo_score"] >= timeline_min_score}
    timeline: List[Dict[str, Any]] = []
    for ident in flagged:
        for e in per_id[ident]:
            marker = "privilege_change" if priv_fn(e) else ("anomaly" if anomaly_fn(e) else None)
            timeline.append({"timestamp": _iso(e["_epoch"]), "identity": ident,
                             "control_plane": e.get("control_plane"), "source": e.get("source"),
                             "action": e.get("action"), "outcome": e.get("outcome"), "marker": marker})
    timeline.sort(key=lambda t: (t["timestamp"] or "", t["identity"]))
    truncated = len(timeline) > TIMELINE_CAP
    timeline = timeline[:TIMELINE_CAP]

    fastest = [i["seconds_anomaly_to_privilege"] for i in identities if i["seconds_anomaly_to_privilege"] is not None]
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "basis": "measured",
        "window": {"start": _iso(min(all_epochs)) if all_epochs else None,
                   "end": _iso(max(all_epochs)) if all_epochs else None},
        "summary": {
            "identities": len(identities),
            "events": sum(i["events"] for i in identities),
            "events_without_identity_or_time": skipped,
            "max_agent_tempo_score": identities[0]["agent_tempo_score"] if identities else 0,
            "agent_like_identities": sum(1 for i in identities if i["label"] == "agent-like"),
            "suspicious_identities": sum(1 for i in identities if i["label"] == "suspicious-tempo"),
            "fastest_anomaly_to_privilege_seconds": min(fastest) if fastest else None,
            # Organisation response times are NOT derivable from imported attacker-side events: the
            # logs carry no detection (alert raised) or containment (action taken) timestamps. They
            # stay None so the report says "not measured" rather than guessing (Rep-1 contract).
            "mttd_minutes": None,
            "mttc_minutes": None,
        },
        "organisation_response": {
            "basis": "not_measured",
            "reason": "imported logs measure attacker tempo only; time to detect / contain needs a "
                      "timed detection exercise or incident record",
        },
        "identities": identities,
        "timeline": timeline,
        "timeline_truncated": truncated,
        "counter_ids": ["C16"],
        "mandiant_layer": 3,
    }


def write_tempo(result: Dict[str, Any], engagement_dir: Union[str, Path]) -> Path:
    """Write ``<engagement>/findings/tempo.json``."""
    out = Path(engagement_dir) / "findings" / "tempo.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return out


def load_tempo(engagement_dir: Union[str, Path]) -> Optional[Dict[str, Any]]:
    """Read ``findings/tempo.json``; ``None`` when absent or unreadable ("Not assessed")."""
    p = Path(engagement_dir) / "findings" / "tempo.json"
    try:
        return json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None


def add_tempo_to_graph(graph: AttackGraph, result: Dict[str, Any], min_score: int = SUSPICIOUS_SCORE) -> int:
    """Chain flagged identities onto the attack graph as IDENTITY nodes (deterministic
    observations, not hypotheses). Returns the number of nodes added or updated."""
    count = 0
    for ident in result.get("identities", []):
        if ident.get("agent_tempo_score", 0) < min_score:
            continue
        node_id = f"identity:{ident['identity']}"
        props = {"agent_tempo_score": ident["agent_tempo_score"], "tempo_label": ident["label"],
                 "control_planes": ident["control_planes"],
                 "seconds_anomaly_to_privilege": ident["seconds_anomaly_to_privilege"],
                 "source": "D-4 tempo correlator"}
        existing = graph.get_node(node_id)
        if existing:
            existing.properties.update(props)
        else:
            graph.add_node(GraphNode(id=node_id, type=NodeType.IDENTITY, label=ident["identity"], properties=props))
        count += 1
        for plane in ident["control_planes"]:
            plane_id = f"control_plane:{plane}"
            if not graph.get_node(plane_id):
                graph.add_node(GraphNode(id=plane_id, type=NodeType.ASSET, label=f"{plane} control plane",
                                         properties={"kind": "control_plane"}))
            graph.add_edge(GraphEdge(source=node_id, target=plane_id, relation=EdgeRelation.AUTHENTICATES,
                                     is_hypothesis=False, evidence="imported audit/event logs",
                                     label="touched"))
    return count
