# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 5: the Hardener's fix proposals become catalogue cards, and patch steps pass the update-ring gate.

docs/dev/SWARM-WAVE5-CONTRACT.md 8.1 (closed after review):

* :func:`select_entry` picks the catalogue entry for a Hardener proposal deterministically: an entry named by the
  proposal itself, then the operator's mapping (``<engagement>/patch/remediation-map.json``, ``"<cve>|<asset>"``
  or ``"<cve>"`` -> ``{"entry_id", "params"}``), then the first catalogue entry that matches the finding and needs
  no value we do not have. Never from a model.
* :func:`patch_gate` is the update-ring gate for ``AUTO-PATCH``: :func:`axoltek.patch.rings.decide_auto_patch`
  (known-exploited or critical, asset class on the operator's allow-list, never-auto-touch, maintenance window)
  and :func:`axoltek.patch.rings.promotion_decision` for every EARLIER ring (ring order: a later ring waits until
  the earlier ring finished cleanly and soaked) plus a halt check on the device's own ring.
* :func:`queue_proposal` turns a Hardener intent into an ``executor.propose_catalogue`` card (exact command,
  checks and undo step on the card). ``None`` = no catalogue entry fits; the caller keeps the plain card.

Everything here only builds cards. Nothing runs: a card still needs the owner's key ceremony, this computer as the
target, a signed Tier-2 policy listing the fix class (or two people for Tier 3), a person's approval and "Do
approved steps now" while the owner is present. Any doubt = recommendation only.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

#: exec-results outcome -> the state promotion_decision understands
_RING_STATE = {"succeeded": "succeeded", "failed_rolled_back": "rolled_back", "failed_manual_rollback": "failed"}


def _now(now: Optional[datetime]) -> datetime:
    if isinstance(now, datetime) and now.tzinfo is not None:
        return now
    return datetime.now(timezone.utc)


def _parse_at(text: Any) -> Optional[datetime]:
    try:
        dt = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


# ------------------------------------------------------------------------------------- entry choice ---
def operator_mapping(eng: Union[str, Path], cve: str, asset: Optional[str]) -> Optional[Tuple[str, Dict[str, Any]]]:
    """``(entry_id, params)`` from the operator's ``patch/remediation-map.json`` or None. Never raises."""
    from axoltek.patch.rings import MAP_REL
    if not cve:
        return None
    try:
        data = json.loads((Path(eng) / MAP_REL).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    for key in ((f"{cve}|{asset}" if asset else None), cve):
        m = data.get(key) if key else None
        if isinstance(m, dict) and isinstance(m.get("entry_id"), str) and m["entry_id"]:
            params = m.get("params") if isinstance(m.get("params"), dict) else {}
            return m["entry_id"], {str(k): v for k, v in params.items()}
    return None


def select_entry(c: Any, it: Any) -> Optional[Tuple[str, Dict[str, Any], Dict[str, Any]]]:
    """``(entry_id, params, finding item)`` for a Hardener intent, or None (no catalogue entry fits)."""
    from axoltek.swarm import roles
    cve = str(it.params.get("cve") or "")
    named = it.params.get("entry_id")
    finding: Dict[str, Any] = {}
    try:
        kind = "kev" if cve else "issue"
        probe = roles.Intent(it.action_id, "hardener", asset=it.asset, subject=it.subject,
                             params=dict(it.params, kind=kind))
        finding, entry, _adoc = roles._remediation_item(c.ctx, probe)
    except Exception:
        entry = None
    if isinstance(named, str) and named:
        return named, {}, finding
    mapped = operator_mapping(c.eng, cve, it.asset)
    if mapped is not None:
        return mapped[0], mapped[1], finding
    if entry is not None:
        return str(entry["id"]), {}, finding
    return None


# ---------------------------------------------------------------------------------- update-ring gate ---
def _ring_results(eng: Union[str, Path], ring_assets: List[str], entry_id: str) -> Tuple[List[Dict[str, Any]],
                                                                                        Optional[datetime]]:
    """promotion_decision results for one ring: every device in the ring, the latest patch result for this
    entry on it (``pending`` when it has none), and when the ring's first patch ran."""
    from axoltek.swarm import exec_results
    latest: Dict[str, Dict[str, Any]] = {}
    started: Optional[datetime] = None
    recs, _ok = exec_results.results(eng)
    for r in recs:
        if r.get("action_id") != "AUTO-PATCH" or r.get("entry_id") != entry_id or r.get("asset") not in ring_assets:
            continue
        if r.get("outcome") not in _RING_STATE:
            continue
        latest[str(r["asset"])] = r
        at = _parse_at(r.get("at"))
        if at is not None and (started is None or at < started):
            started = at
    out = [{"asset": a, "state": _RING_STATE[str(latest[a]["outcome"])] if a in latest else "pending"}
           for a in ring_assets]
    return out, started


def patch_gate(eng: Union[str, Path], asset: str, *, cve: str = "", entry_id: str, entry_tier: int = 2,
               finding: Optional[Dict[str, Any]] = None, now: Optional[datetime] = None,
               check_window: bool = True, ring_config: Any = None, inventory: Any = None) -> Dict[str, Any]:
    """The update-ring gate for one ``AUTO-PATCH`` step. Never raises; any doubt = not ok.

    ``{"ok", "reason_key", "required_tier", "ring", "decision", "earlier_rings"}``. ``reason_key`` is
    ``swarm.refuse.patch_not_eligible`` (not known-exploited / critical, asset class not on the allow-list, or a
    never-auto-touch device), ``swarm.refuse.ring_order`` (an earlier ring has not finished cleanly or soaked, or
    this ring is halted) or ``swarm.refuse.maintenance_window`` (only with ``check_window``: a card may be queued
    while the window is closed; it runs only inside it)."""
    from axoltek.patch import rings
    n = _now(now)
    out: Dict[str, Any] = {"ok": False, "reason_key": "swarm.refuse.patch_not_eligible", "required_tier": 3,
                           "ring": None, "decision": None, "earlier_rings": []}
    try:
        cfg = ring_config if ring_config is not None else rings.load_ring_config(Path(eng) / rings.CONFIG_REL)
        inv = list(inventory) if inventory is not None else rings.load_inventory(eng)
        adoc = dict(rings._find_asset(str(asset or ""), inv))
        item = dict(finding or {})
        item.setdefault("asset", asset)
        if cve:
            item.setdefault("cve", cve)
            kev = rings.load_kev_emergency(eng)
            for k in kev.get("items") or []:
                if str(k.get("cve") or "") == cve and str(k.get("asset") or asset) == str(asset):
                    item["kev"] = True
                    item.setdefault("severity", str(k.get("severity") or "critical"))
                    if k.get("never_auto_touch"):
                        item["never_auto_touch"] = True
        dec = rings.decide_auto_patch(item, adoc, cfg, n, entry_tier=int(entry_tier or 2))
        out["decision"] = dec
        out["ring"] = dec.get("ring")
        out["required_tier"] = int(dec.get("required_tier") or 3)
        chk = dec.get("checks") or {}
        if out["required_tier"] >= 3 or chk.get("never_auto_touch") or not chk.get("kev_or_critical") \
                or not chk.get("class_allowed"):
            return out
        own = cfg.ring(str(dec.get("ring")))
        if own is None:
            return out
        # Ring order: every earlier ring with devices must have finished cleanly and soaked.
        for r in cfg.rings:
            # devices by address (execution results name the device by its address)
            members = [str(a.get("ip") or rings.asset_key(a) or "") for a in inv
                       if rings.assign_ring(a, cfg).name == r.name]
            members = [m for m in members if m]
            if r.order >= own.order:
                if r.name == own.name and members:
                    res, started = _ring_results(eng, members, entry_id)
                    if sum(1 for x in res if x["state"] in ("failed", "rolled_back")) > own.max_failures:
                        out["reason_key"] = "swarm.refuse.ring_order"
                        out["earlier_rings"].append({"ring": r.name, "promote": False, "halt": True})
                        return out
                continue
            if not members:
                continue
            res, started = _ring_results(eng, members, entry_id)
            pd = rings.promotion_decision(r, res, started or n, n)
            out["earlier_rings"].append({"ring": r.name, "promote": bool(pd.get("promote")),
                                         "halt": bool(pd.get("halt"))})
            if not pd.get("promote"):
                out["reason_key"] = "swarm.refuse.ring_order"
                return out
        if check_window and not chk.get("window_open"):
            out["reason_key"] = "swarm.refuse.maintenance_window"
            return out
        out["ok"] = True
        out["reason_key"] = None
        return out
    except Exception:
        return out


# ---------------------------------------------------------------------------------------- proposals ---
def queue_proposal(c: Any, it: Any, tier: int) -> Optional[Dict[str, Any]]:
    """A Hardener intent (``AUTO-PATCH`` / ``CATALOGUE-T2-COMMAND`` / ``CATALOGUE-T3-COMMAND``) as a catalogue card
    through :func:`axoltek.remediation.executor.propose_catalogue`. None = no entry fits (or no device named): the
    caller queues the plain recommendation card instead."""
    from axoltek.remediation import executor
    from axoltek.remediation.catalogue import load_catalogue
    from axoltek.swarm import execution
    asset = str(it.asset or "")
    if not asset:
        return None
    sel = select_entry(c, it)
    if sel is None:
        return None
    entry_id, params, finding = sel
    try:
        cat = load_catalogue(execution.catalogue_path(c) or None)
        entry = (getattr(cat, "entries", None) or {}).get(entry_id)
    except Exception:
        entry = None
    if not entry:
        return None
    aid = str(it.action_id)
    entry_tier = int(entry.get("tier") or 2)
    gate = None
    cve = str(it.params.get("cve") or "")
    from axoltek.swarm.consumer import _now as run_now
    n = run_now(c)
    if aid == "AUTO-PATCH":
        gate = patch_gate(c.eng, asset, cve=cve, entry_id=entry_id, entry_tier=entry_tier, finding=finding,
                          now=n, check_window=False)
        if int(gate.get("required_tier") or 3) >= 3 and gate.get("decision") is not None \
                and (gate["decision"].get("checks") or {}).get("never_auto_touch"):
            aid, gate = "CATALOGUE-T3-COMMAND", None      # a never-auto-touch device: two people, never a patch ring
    elif entry_tier >= 3 or int(tier) >= 3:
        aid = "CATALOGUE-T3-COMMAND"
    res = executor.propose_catalogue(c.eng, entry_id, asset=asset, run_id=str(getattr(c, "run_id", "") or ""),
                                     params=params, ceremony_root=execution.ceremony_root(c),
                                     catalogue_path=execution.catalogue_path(c),
                                     local_addresses=execution.local_addresses(c),
                                     ring=(gate or {}).get("ring"), action_id=aid, patch_gate=gate,
                                     why="kev_listed" if cve else "agent_proposal", why_params={"cve": cve},
                                     cites=list(getattr(it, "cites", []) or [])[:20],
                                     evidence_ids=list(getattr(it, "evidence_ids", []) or [])[:20], now=n,
                                     cve=cve)
    if not res.get("ok") and res.get("error") in ("not_found", "bad_value"):
        return None
    return res
