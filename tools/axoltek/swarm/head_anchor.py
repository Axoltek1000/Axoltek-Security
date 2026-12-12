# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Remember the newest line of each swarm hash chain on this computer (docs/dev/SWARM-WAVE5-CONTRACT.md 3.5).

A hash chain alone shows a changed middle line, but not a rewritten newest line, a cut-off end or a deleted file.
After every append the writer records ``{entries, head}`` in this computer's HMAC-protected audit anchor
(``~/.axoltek/audit-anchors/<id>.json`` section ``swarm_chains``; same store as the Wave 2 decision-log anchors).
:func:`check` compares the file with what was recorded. Same limit as Wave 2: someone with this user's own
rights can change both, so this detects tampering, it does not prevent it. Never raises.

Writers call :func:`append_allowed` under their own lock before appending: a log whose newest line no longer
matches the record (cut off, edited, or a log with entries but no record) is not appended to, so a later append
can never re-anchor and hide the change. Only a person can accept the logs as they are now (:func:`adopt`, a
named, confirmed step in the app); the acceptance is recorded next to the anchors.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional, Union

CHAINS = ("hitl-queue.jsonl", "hitl-decisions.jsonl", "exec-results.jsonl",
          "live-runs.jsonl")     # Wave C: live containment runs (axoltek.swarm.live_executor)
SECTION = "swarm_chains"
STATES = ("intact", "changed", "none")


def _path(eng: Union[str, Path], name: str) -> Path:
    from axoltek.swarm import SWARM_DIRNAME
    return Path(eng) / SWARM_DIRNAME / name


def record_position(eng: Union[str, Path], name: str, entries: int, head: str) -> bool:
    """Record a known position (the writer already has it). False when it could not be saved."""
    if name not in CHAINS:
        return False
    try:
        from axoltek.agent.audit_anchor import _update
        _update(eng, SECTION, name, int(entries), str(head))
        return True
    except Exception:
        return False


def record(eng: Union[str, Path], name: str) -> bool:
    """Read the chain and record its newest position. Refuses (False) to anchor a broken chain."""
    if name not in CHAINS:
        return False
    try:
        from axoltek.swarm.hitl_queue import _sha, read_chain
        _recs, lines, ok, _why = read_chain(_path(eng, name))
        if not ok or not lines:
            return False
        return record_position(eng, name, len(lines), _sha(lines[-1]))
    except Exception:
        return False


def append_allowed(eng: Union[str, Path], name: str, lines: list) -> bool:
    """True when ``lines`` (the log as read under the writer's lock) still ends where this computer recorded it,
    or the log is empty and nothing was recorded. Fails closed."""
    if name not in CHAINS:
        return False
    try:
        from axoltek.agent.audit_anchor import anchored_position
        from axoltek.swarm.hitl_queue import _sha
        pos = anchored_position(eng, SECTION, name)
    except Exception:
        return False
    if pos is None:
        return not lines
    n = int(pos["entries"])
    if n == 0:
        return True
    return len(lines) >= n and _sha(lines[n - 1]) == pos["head"]


def adopt(eng: Union[str, Path], *, by: str, confirm: Any, now: Any = None) -> Dict[str, Any]:
    """A person accepts the logs as they are now (e.g. after moving the engagement folder, or a log from another
    computer). Each log whose hash chain is intact is recorded at its current end; a broken chain is not.
    ``{"ok", "chains": {name: "adopted|empty|broken"}}`` | errors ``confirm_required``, ``not_real_name``,
    ``io_error``. Never raises."""
    try:
        from axoltek.trust.tickets import is_real_name
        name = " ".join(str(by or "").split())[:120]
        if confirm is not True:
            return {"ok": False, "error": "confirm_required"}
        if not is_real_name(name):
            return {"ok": False, "error": "not_real_name"}
        from datetime import datetime, timezone
        from axoltek.agent.audit_anchor import AnchorTampered, _update, anchor_path, load_anchor
        from axoltek.swarm.hitl_queue import _sha, read_chain
        n = now if isinstance(now, datetime) and now.tzinfo is not None else datetime.now(timezone.utc)
        stamp = n.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        try:
            load_anchor(eng)
        except AnchorTampered:
            # An edited anchor file is kept (renamed), never silently repaired; the acceptance starts a new one.
            ap = anchor_path(eng)
            import os
            os.replace(ap, ap.with_name(ap.name + ".replaced-" + stamp.replace(":", "")))
        out: Dict[str, str] = {}
        for nm in CHAINS:
            _recs, lines, ok, _why = read_chain(_path(eng, nm))
            if not ok:
                out[nm] = "broken"
                continue
            if not lines:
                out[nm] = "empty"
                continue
            _update(eng, SECTION, nm, len(lines), _sha(lines[-1]))
            _update(eng, SECTION + "_adopted", nm, len(lines), f"{stamp}|{name}")
            out[nm] = "adopted"
        return {"ok": True, "chains": out}
    except Exception:
        return {"ok": False, "error": "io_error"}


def check(eng: Union[str, Path], name: str) -> Dict[str, Any]:
    """``{"state": "intact|changed|none", "entries", "anchored_entries"}``."""
    out: Dict[str, Any] = {"state": "none", "entries": 0, "anchored_entries": 0}
    if name not in CHAINS:
        return out
    try:
        from axoltek.agent.audit_anchor import anchored_position
        from axoltek.swarm.hitl_queue import _sha, read_chain
        p = _path(eng, name)
        _recs, lines, ok, _why = read_chain(p)
        out["entries"] = len(lines)
        try:
            pos: Optional[Dict[str, Any]] = anchored_position(eng, SECTION, name)
        except Exception:
            out["state"] = "changed"            # the anchor itself was edited
            return out
        if not ok:
            out["state"] = "changed"
            return out
        if pos is None:
            # No record on this computer: fine only while the log is empty. A log with entries but no record means
            # the record was deleted (or the log came from elsewhere): "changed" until a person accepts it (adopt).
            out["state"] = "none" if not lines else "changed"
            return out
        out["anchored_entries"] = pos["entries"]
        n = pos["entries"]
        if n == 0:
            out["state"] = "intact"
        elif len(lines) < n or _sha(lines[n - 1]) != pos["head"]:
            out["state"] = "changed"
        else:
            out["state"] = "intact"
        return out
    except Exception:
        out["state"] = "changed"
        return out


def check_all(eng: Union[str, Path]) -> Dict[str, Any]:
    chains = {name: check(eng, name)["state"] for name in CHAINS}
    return {"ok": True, "chains": chains, "all_intact": all(s != "changed" for s in chains.values())}
