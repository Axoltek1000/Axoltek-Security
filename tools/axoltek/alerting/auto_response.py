# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Decoy auto-response: the maintainer-approved carve-out (2026-11-18), MUST rules 7-12 and 15.

Only two kinds of action exist here, both reversible and both through the fixed executor map:

1. disable the decoy object named in the REGISTER ENTRY (never an account/host named in the alert);
2. block an external source IP for exactly 1 hour (renewable once, never past 2 h from the first
   hit), after it passed the never-block deny-list and the per-engagement caps.

Block state: ``<engagement>/alerts/state/blocks.json``. ``sweep`` removes expired blocks and
verifies the removal by read-back; an unverified removal stays open (status ``removal_unverified``)
and raises an urgent alert until a later sweep verifies it or a human confirms it.
"""

from __future__ import annotations

import re
import secrets
import threading
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union

from axoltek.alerting import audit, netguard
from axoltek.alerting import config as acfg
from axoltek.alerting.executor import Executor, ExecutorError
from axoltek.alerting.locking import xlock
from axoltek.deception import register
from axoltek.response import governance as gov
from axoltek.safety.never_touch import classify_location, never_touch_flagged

PathLike = Union[str, Path]
_LOCK = threading.RLock()  # kept for compatibility; state files use the cross-process xlock
RULE_VERSION = "decoy-carve-out/1 (2026-11-18)"
QUALIFYING_STATES = ("deployed", "verified")


def _state_path(eng: PathLike) -> Path:
    return Path(eng) / "alerts" / "state" / "blocks.json"


def load_blocks(eng: PathLike) -> List[Dict[str, Any]]:
    data = gov.load_json(_state_path(eng), default={})
    blocks = data.get("blocks") if isinstance(data, dict) else None
    return [b for b in blocks or [] if isinstance(b, dict)]


def _save_blocks(eng: PathLike, blocks: List[Dict[str, Any]]) -> None:
    gov.write_json(_state_path(eng), {"schema": "axoltek.alert-blocks/1", "blocks": blocks})


# ---------------------------------------------------------------------------
# Register matching (MUST rule 9)
# ---------------------------------------------------------------------------

def find_entry(eng: PathLike, decoy_id: str) -> Optional[Dict[str, Any]]:
    """Exact id match only (never by name text in the alert)."""
    if not re.fullmatch(r"DC-[0-9A-F]{8}", str(decoy_id or "")):
        return None
    for e in register.load_register(eng).get("entries", []):
        if e.get("id") == decoy_id:
            return e
    return None


def entry_qualifies(entry: Optional[Mapping[str, Any]], now: Optional[datetime] = None) -> Tuple[bool, str]:
    if not entry:
        return False, "decoy is not in the deception register"
    if entry.get("status") not in QUALIFYING_STATES:
        return False, f"decoy status is '{entry.get('status')}' (needs deployed or verified)"
    if register.is_expired(entry, now):
        return False, "decoy has expired"
    return True, ""


def decoy_never_touch(entry: Mapping[str, Any], scope: Optional[Mapping[str, Any]]) -> Optional[str]:
    """Never-touch check for the decoy object (MUST rule 15).

    Decoy accounts are bait and deliberately look like admin/backup accounts, so the account NAME is
    not run through the host-name classifier (that would refuse every default ``adm_bkp*`` decoy).
    Refused instead when: the entry carries a never-touch flag, its location host is in the
    never-touch class, or the decoy object id is listed in the scope never-touch lists.
    """
    if never_touch_flagged(entry):
        return "explicit"
    loc = str(entry.get("location") or "")
    if loc:
        hits = classify_location(loc)
        if hits:
            return hits[0]
    listed = set()
    if isinstance(scope, Mapping):
        for key in ("neverTouchAssets", "neverIsolate", "neverAutoTouch"):
            for v in scope.get(key) or []:
                listed.add(str(v).strip().lower())
    for _, params in decoy_actions(entry)[0]:
        for v in params.values():
            if str(v).strip().lower() in listed:
                return "scope_never_touch_list"
    return None


def decoy_actions(entry: Mapping[str, Any]) -> Tuple[List[Tuple[str, Dict[str, str]]], str]:
    """Map a register entry to [(action, params)] that disable THAT decoy. Returns (actions, note)."""
    t = entry.get("type")
    p = entry.get("params") or {}
    obj = entry.get("decoy_object") if isinstance(entry.get("decoy_object"), Mapping) else {}
    if t in ("honey_spn", "decoy_tier0_account"):
        user = p.get("upn") or obj.get("upn") or obj.get("user_object_id")
        if user:
            return [("entra.disable_user", {"user": str(user)})], ""
        if p.get("sam"):
            return [("ad.disable_account", {"sam": str(p["sam"])})], ""
        return [], "register entry has no sam/upn to disable"
    if t == "canary_cloud_key":
        prov = str(p.get("provider") or "").lower()
        if prov == "aws":
            key = p.get("access_key_id") or obj.get("access_key_id")
            if p.get("name") and key:
                return [("aws.deactivate_access_key", {"user_name": str(p["name"]), "access_key_id": str(key)})], ""
            return [], "AWS canary key: record decoy_object.access_key_id in the register entry to allow auto-disable"
        if prov == "azure":
            oid = p.get("object_id") or obj.get("service_principal_id") or obj.get("object_id")
            if oid:
                return [("entra.disable_service_principal", {"object_id": str(oid)})], ""
            return [], "Azure canary key: record decoy_object.service_principal_id to allow auto-disable"
        return [], f"no disable adapter for provider '{prov}'"
    return [], f"decoy type '{t}' has no credential to disable (file/row/URL decoy)"


_CHECKS = {"ad.disable_account": "ad.check_disabled", "entra.disable_user": "entra.check_user_disabled",
           "entra.disable_service_principal": "entra.check_service_principal_disabled",
           "aws.deactivate_access_key": "aws.check_access_key_inactive"}


def disable_decoy(eng: PathLike, cfg: Mapping[str, Any], scope: Mapping[str, Any], entry: Mapping[str, Any],
                  executor: Executor, *, event_id: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Disable the decoy object from the register entry. Returns an outcome record (audited)."""
    now = now or gov.utcnow()
    nt = decoy_never_touch(entry, scope)
    if nt:
        rec = {"decoy_id": entry.get("id"), "status": "refused_never_touch", "class": nt}
        audit.append(eng, "decoy_disable_refused", {**rec, "event_id": event_id}, now=now)
        return rec
    actions, note = decoy_actions(entry)
    if not actions:
        rec = {"decoy_id": entry.get("id"), "status": "nothing_to_disable", "note": note}
        audit.append(eng, "decoy_disable_skipped", {**rec, "event_id": event_id}, now=now)
        return rec
    results = []
    for action, params in actions:
        try:
            res = executor.run(action, params)
            if not res["dry_run"] and res["ok"] and action in _CHECKS:
                chk = executor.run(_CHECKS[action], params)
                res["verified"] = bool(chk.get("ok"))
        except ExecutorError as exc:
            res = {"action": action, "ok": False, "refused": str(exc)}
        results.append(res)
    ok = all(r.get("ok") for r in results)
    dry = all(r.get("dry_run") for r in results)
    # A live disable counts only when its read-back confirms it (verified False -> disable_unverified).
    unverified = any(r.get("verified") is False for r in results if not r.get("dry_run"))
    status = "dry_run" if dry else ("failed" if not ok else ("disable_unverified" if unverified else "disabled"))
    rec = {"decoy_id": entry.get("id"), "status": status,
           "actions": [{"action": r.get("action"), "ok": r.get("ok"), "dry_run": r.get("dry_run"),
                        "verified": r.get("verified"), "plan": r.get("plan")} for r in results],
           "rule": RULE_VERSION}
    rtype = {"dry_run": "decoy_disable_dry_run", "disable_unverified": "decoy_disable_unverified",
             "failed": "decoy_disable_failed"}.get(status, "decoy_disable_executed")
    audit.append(eng, rtype, {**rec, "event_id": event_id}, now=now)
    note_action = {"dry_run": "auto_disable_dry_run", "disable_unverified": "auto_disable_unverified",
                   "failed": "auto_disable_failed"}.get(status, "auto_disabled")
    _register_note(eng, entry.get("id"), note_action,
                   f"event {event_id}: {rec['status']} by alert service ({RULE_VERSION}); re-enable is a human action", now)
    return rec


def _register_note(eng: PathLike, entry_id: Any, action: str, note: str, now: datetime) -> None:
    """Append to the entry history through register.py (status is not changed)."""
    try:
        reg = register.load_register(eng)
        for e in reg.get("entries", []):
            if e.get("id") == entry_id:
                register._history(e, action, "axoltek-alerting", now, note)  # noqa: SLF001 - register's own helper
                register.save_register(eng, reg)
                return
    except (OSError, ValueError):
        pass


# ---------------------------------------------------------------------------
# IP blocks (MUST rules 7, 11, 12)
# ---------------------------------------------------------------------------

OPEN_STATES = ("applying", "active", "removal_unverified")


def _blocks_lock(eng: PathLike):
    """Cross-process lock around every load-modify-save of blocks.json (serve + CLI sweep/confirm)."""
    return xlock(_state_path(eng))


def _active(blocks: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [b for b in blocks if b.get("status") in OPEN_STATES]


def _remove_and_verify(ex: Executor, adapter: str, ip: str, block_id: str) -> Tuple[bool, Dict[str, Any], Dict[str, Any]]:
    """Run unblock, then decide ONLY from the presence read-back.

    Unblock's own return code is informational: removing rules that are already gone is not a
    failure, and a "successful" unblock proves nothing until the read-back says the block is absent.
    """
    params = {"ip": ip, "block_id": block_id}
    try:
        rm = ex.run(f"{adapter}.unblock_ip", params)
    except ExecutorError as exc:
        return False, {"error": str(exc)}, {}
    try:
        chk = ex.run(f"{adapter}.block_present", params)
    except ExecutorError as exc:
        return False, rm, {"error": str(exc)}
    verified = bool(chk.get("ok")) and chk.get("present") is False
    return verified, rm, chk


def _update_block(eng: PathLike, block_id: str, fn) -> Optional[Dict[str, Any]]:
    with _blocks_lock(eng):
        blocks = load_blocks(eng)
        for b in blocks:
            if b.get("block_id") == block_id:
                fn(b)
                _save_blocks(eng, blocks)
                return b
    return None


def block_ip(eng: PathLike, cfg: Mapping[str, Any], scope: Mapping[str, Any], ip: str, executor: Executor, *,
             decoy_id: str, event_id: str, now: Optional[datetime] = None,
             own_addresses: Optional[List[str]] = None) -> Dict[str, Any]:
    """Apply (or renew) a 1 h block. Returns {"status": blocked|renewed|refused, "reasons", "block"}.

    The block is reserved in blocks.json (status ``applying``) under the cross-process lock BEFORE
    the firewall command runs, so a concurrent sweep/confirm cannot lose it and a crash mid-apply
    still leaves a record the sweeper will remove. A failed or partial apply is rolled back at once
    and verified; if the rollback cannot be verified the block stays open as ``removal_unverified``.
    """
    now = now or gov.utcnow()
    reasons = netguard.never_block_reasons(ip, cfg, scope, own_addresses)
    if reasons:
        audit.append(eng, "block_refused", {"ip": ip, "reasons": reasons, "event_id": event_id}, now=now)
        return {"status": "refused", "kind": "protected", "reasons": reasons}
    ar = (cfg.get("deception") or {}).get("autoResponse") or {}
    adapter = str(ar.get("blockAdapter") or "windows_firewall")
    if adapter == "none":
        audit.append(eng, "block_refused", {"ip": ip, "reasons": ["no block adapter configured"], "event_id": event_id}, now=now)
        return {"status": "refused", "kind": "no_adapter", "reasons": ["no block adapter configured"]}
    ip = str(netguard.parse_ip(ip))
    live = bool(getattr(executor, "live", False))
    with _blocks_lock(eng):
        blocks = load_blocks(eng)
        current = [b for b in blocks if b.get("ip") == ip and b.get("status") in ("active", "applying")]
        if current:
            b = current[0]
            first = gov.parse_instant(b["first_hit"]) or now
            cap = first + timedelta(seconds=acfg.BLOCK_MAX_TOTAL_SECONDS)
            new_exp = min(now + timedelta(seconds=acfg.BLOCK_SECONDS), cap)
            old_exp = gov.parse_instant(b["expires_at"]) or now
            if old_exp <= now:
                # The block has already run its hour (the sweeper may be removing it right now):
                # a later hit is not a renewal, it goes to the two-person path (MUST rule 11).
                audit.append(eng, "block_refused", {"ip": ip, "block_id": b["block_id"], "reasons": ["repeat after expiry"],
                                                    "event_id": event_id}, now=now)
                return {"status": "refused", "kind": "repeat",
                        "reasons": ["repeat hit after the block expired: people decide"], "block": b}
            if b.get("renewed") or new_exp <= old_exp:
                audit.append(eng, "block_renewal_refused", {"ip": ip, "block_id": b["block_id"], "event_id": event_id},
                             now=now)
                return {"status": "refused", "kind": "renewal_exhausted",
                        "reasons": ["block already renewed once / 2 h limit reached"], "block": b}
            b["expires_at"] = gov.iso(new_exp)
            b["renewed"] = True
            b.setdefault("hits", []).append(gov.iso(now))
            _save_blocks(eng, blocks)
            audit.append(eng, "block_renewed", {"ip": ip, "block_id": b["block_id"], "expires_at": b["expires_at"],
                                                "event_id": event_id}, now=now)
            return {"status": "renewed", "block": b, "reasons": []}
        lookback = now - timedelta(hours=acfg.REPEAT_LOOKBACK_HOURS)
        prior = [b for b in blocks if b.get("ip") == ip and b.get("status") in ("removed", "removal_unverified")
                 and (gov.parse_instant(b.get("first_hit")) or now) > lookback]
        if prior:
            # Rule 11: one automatic block (+ at most one renewal) per address; later hits -> people decide.
            audit.append(eng, "block_refused", {"ip": ip, "reasons": ["repeat offender within lookback"],
                                                "prior_block_id": prior[-1].get("block_id"), "event_id": event_id}, now=now)
            return {"status": "refused", "kind": "repeat",
                    "reasons": [f"address was already auto-blocked in the last {acfg.REPEAT_LOOKBACK_HOURS} h: people decide"]}
        active = _active(blocks)
        max_conc = int(ar.get("maxConcurrentBlocks", acfg.DEFAULT_MAX_CONCURRENT_BLOCKS))
        max_hour = int(ar.get("maxBlocksPerHour", acfg.DEFAULT_MAX_BLOCKS_PER_HOUR))
        recent = [b for b in blocks if b.get("status") != "failed"
                  and (gov.parse_instant(b.get("created_at")) or now) > now - timedelta(hours=1)]
        if len(active) >= max_conc:
            audit.append(eng, "block_refused", {"ip": ip, "reasons": ["concurrent block cap"], "active": len(active),
                                                "event_id": event_id}, now=now)
            return {"status": "refused", "kind": "cap", "reasons": [f"concurrent auto-block cap ({max_conc}) reached"]}
        if len(recent) >= max_hour:
            audit.append(eng, "block_refused", {"ip": ip, "reasons": ["hourly block cap"], "event_id": event_id}, now=now)
            return {"status": "refused", "kind": "cap", "reasons": [f"hourly auto-block cap ({max_hour}) reached"]}
        block_id = "AXO-AB-" + secrets.token_hex(4).upper()
        expires = now + timedelta(seconds=acfg.BLOCK_SECONDS)
        b = {"block_id": block_id, "ip": ip, "decoy_id": decoy_id, "adapter": adapter, "first_hit": gov.iso(now),
             "created_at": gov.iso(now), "expires_at": gov.iso(expires), "renewed": False, "status": "applying",
             "dry_run": not live, "event_id": event_id, "hits": [gov.iso(now)], "rule": RULE_VERSION}
        blocks.append(b)
        _save_blocks(eng, blocks)
    params = {"ip": ip, "block_id": block_id, "expires_at": gov.iso(expires)}
    try:
        res = executor.run(f"{adapter}.block_ip", params)
    except ExecutorError as exc:
        # Refused before anything ran (parameter/adapter validation): drop the reservation.
        with _blocks_lock(eng):
            _save_blocks(eng, [x for x in load_blocks(eng) if x.get("block_id") != block_id])
        audit.append(eng, "block_refused", {"ip": ip, "reasons": [str(exc)], "event_id": event_id}, now=now)
        return {"status": "refused", "kind": "executor", "reasons": [str(exc)]}
    if not res["ok"]:
        # A partial apply is possible (e.g. inbound rule created, outbound failed): roll back now, verify.
        verified, _, _ = _remove_and_verify(executor, adapter, ip, block_id)

        def _close(x: Dict[str, Any]) -> None:
            x["dry_run"] = bool(res["dry_run"])
            x.setdefault("removal_attempts", []).append({"at": gov.iso(now), "verified": verified, "rollback": True})
            if verified:
                x["status"] = "failed"
                x["removed_at"] = gov.iso(now)
            else:
                x["status"] = "removal_unverified"
        rec = _update_block(eng, block_id, _close)
        audit.append(eng, "block_failed", {"ip": ip, "block_id": block_id, "event_id": event_id,
                                           "rolled_back": verified}, now=now)
        if not verified:
            audit.append(eng, "block_removal_unverified", {"block_id": block_id, "verified": False, "rollback": True},
                         now=now)
        return {"status": "refused", "kind": "failed", "reasons": ["block command failed"],
                "rollback_verified": verified, "block": rec}

    def _activate(x: Dict[str, Any]) -> None:
        if x.get("status") == "applying":
            x["status"] = "active"
        x["dry_run"] = bool(res["dry_run"])
    b = _update_block(eng, block_id, _activate) or b
    audit.append(eng, "block_dry_run" if res["dry_run"] else "block_applied",
                 {"ip": ip, "block_id": block_id, "expires_at": b["expires_at"], "adapter": adapter,
                  "decoy_id": decoy_id, "event_id": event_id, "plan": res.get("plan")}, now=now)
    return {"status": "blocked", "block": b, "reasons": []}


def sweep(eng: PathLike, cfg: Mapping[str, Any], executor: Executor, *, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Remove expired blocks and verify by read-back. Unverified removals stay open and alert.

    The due blocks are snapshotted under the cross-process lock, the (slow) unblock + read-back runs
    without the lock, and the results are merged back by block_id into a FRESH load, so a block
    created meanwhile by another process is never lost. A block applied live is only ever removed
    by a live executor: with a dry-run executor it stays ``removal_unverified`` (urgent alert),
    because a dry run proves nothing about a real firewall rule.
    """
    now = now or gov.utcnow()
    removed: List[str] = []
    unverified: List[str] = []
    with _blocks_lock(eng):
        due = []
        for b in load_blocks(eng):
            if b.get("status") not in OPEN_STATES:
                continue
            exp = gov.parse_instant(b.get("expires_at"))
            if b["status"] != "removal_unverified" and exp is not None and now < exp:
                continue
            due.append(dict(b))
    live = bool(getattr(executor, "live", False))
    results: Dict[str, Dict[str, Any]] = {}
    for b in due:
        if not b.get("dry_run") and not live:
            results[b["block_id"]] = {"verified": False, "dry_run": True, "needs_live_executor": True}
            continue
        ex = Executor(cfg, live=False) if b.get("dry_run") else executor
        verified, rm, _ = _remove_and_verify(ex, b["adapter"], b["ip"], b["block_id"])
        results[b["block_id"]] = {"verified": verified, "dry_run": bool(rm.get("dry_run"))}
    with _blocks_lock(eng):
        blocks = load_blocks(eng)
        for b in blocks:
            r = results.get(b.get("block_id"))
            if r is None or b.get("status") not in OPEN_STATES:
                continue          # closed meanwhile (e.g. a human confirmed it): leave as is
            attempt = {"at": gov.iso(now), "verified": r["verified"], "dry_run": r["dry_run"]}
            if r.get("needs_live_executor"):
                attempt["needs_live_executor"] = True
            b.setdefault("removal_attempts", []).append(attempt)
            if r["verified"]:
                b["status"] = "removed"
                b["removed_at"] = gov.iso(now)
                removed.append(b["block_id"])
            else:
                b["status"] = "removal_unverified"
                unverified.append(b["block_id"])
        _save_blocks(eng, blocks)
    for bid in removed:
        audit.append(eng, "block_removed", {"block_id": bid, "verified": True}, now=now)
    for bid in unverified:
        data: Dict[str, Any] = {"block_id": bid, "verified": False}
        if results[bid].get("needs_live_executor"):
            data["reason"] = "applied live but execution is no longer live: cannot be removed automatically"
        audit.append(eng, "block_removal_unverified", data, now=now)
    audit.append(eng, "expiry_check", {"checked": len(due), "removed": len(removed), "unverified": len(unverified)}, now=now)
    return {"checked": len(due), "removed": removed, "unverified": unverified}


def confirm_removal(eng: PathLike, block_id: str, *, by: str, note: str = "", scope: Optional[Mapping[str, Any]] = None,
                    now: Optional[datetime] = None) -> Dict[str, Any]:
    """A named human confirms an unverified removal (closes the alert)."""
    now = now or gov.utcnow()
    if not gov.is_human_name(by, scope):
        raise ValueError("confirmation needs a real, named person")
    with _blocks_lock(eng):
        blocks = load_blocks(eng)
        for b in blocks:
            if b.get("block_id") == block_id and b.get("status") == "removal_unverified":
                b["status"] = "removed"
                b["removed_at"] = gov.iso(now)
                b["confirmed_by"] = by
                _save_blocks(eng, blocks)
                audit.append(eng, "block_removal_confirmed", {"block_id": block_id, "by": by, "note": note[:200]}, now=now)
                return b
    raise ValueError("no unverified block with that id")
