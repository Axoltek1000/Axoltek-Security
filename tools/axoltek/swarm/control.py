# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Pause / resume control for the adaptive defence swarm (the only writer the GUI calls).

* ``request_pause(eng, by)`` writes ``<eng>/swarm/PAUSE`` atomically (``{"by", "at", "run_id"}``). The
  PAUSE is bound to the run that is working at that moment (``status.json`` ``run_id``): the Conductor
  finishes the current step and dispatches nothing new while a PAUSE for ITS run exists. A PAUSE left
  over from an earlier run (paused, then stopped or finished) is ignored by the next run, so a new run
  never sits silently in the pause loop until its time limit.
* ``request_resume(eng, by)`` removes it.
* ``is_paused(eng, run_id=None, since=None)``.

STOP is deliberately not here: the GUI keeps using its existing emergency stop (``STOP`` flag plus
process-tree kill). :func:`stop_requested` is what the swarm itself checks: the engagement ``STOP``
file and, when set, ``scope.json`` ``stopFlagPath``.

``PAUSE`` is in the agent write guard list (trust/sandbox.py): agent code can never write or remove
it; only these GUI-side functions do. None of the functions here raise.
"""

from __future__ import annotations

import json
import os
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from axoltek.swarm import SWARM_DIRNAME

PAUSE_NAME = "PAUSE"


def _eng(eng: Union[str, Path, None]) -> Path:
    if eng is None or (isinstance(eng, str) and not eng.strip()):
        raise ValueError("no engagement")
    p = Path(eng)
    if not p.is_dir():
        raise ValueError("engagement folder not found")
    return p


def pause_path(eng: Union[str, Path]) -> Path:
    return Path(eng) / SWARM_DIRNAME / PAUSE_NAME


def _clean_by(by: Any) -> str:
    from axoltek.swarm.explain import clean_text
    s = clean_text(by, limit=80)
    return s or "gui"


def _current_run_id(e: Path) -> str:
    """The run id in ``swarm/status.json`` (the run a PAUSE belongs to), or ""."""
    try:
        p = e / SWARM_DIRNAME / "status.json"
        if p.stat().st_size > 1024 * 1024:
            return ""
        doc = json.loads(p.read_text(encoding="utf-8"))
        rid = doc.get("run_id") if isinstance(doc, dict) else None
        return rid if isinstance(rid, str) and re.fullmatch(r"[0-9a-f]{32}", rid) else ""
    except Exception:
        return ""


def request_pause(eng: Union[str, Path], by: str = "gui") -> Dict[str, Any]:
    try:
        e = _eng(eng)
    except Exception:
        return {"ok": False, "error": "bad_engagement"}
    try:
        p = pause_path(e)
        p.parent.mkdir(parents=True, exist_ok=True)
        body = json.dumps({"by": _clean_by(by),
                           "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                           "run_id": _current_run_id(e)},
                          ensure_ascii=False).encode("utf-8")
        tmp = p.with_name(f"{PAUSE_NAME}.tmp-{os.getpid()}-{secrets.token_hex(3)}")
        try:
            with open(tmp, "wb") as fh:
                fh.write(body)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, p)
        finally:
            try:
                if tmp.exists():
                    tmp.unlink()
            except OSError:
                pass
        return {"ok": True, "paused": True}
    except Exception:
        return {"ok": False, "error": "io_error"}


def request_resume(eng: Union[str, Path], by: str = "gui") -> Dict[str, Any]:
    try:
        e = _eng(eng)
    except Exception:
        return {"ok": False, "error": "bad_engagement"}
    try:
        pause_path(e).unlink(missing_ok=True)
        return {"ok": True, "paused": False}
    except Exception:
        return {"ok": False, "error": "io_error"}


def read_pause(eng: Union[str, Path]) -> Optional[Dict[str, Any]]:
    """The PAUSE body (``{"by", "at", "run_id"}``), ``{}`` when it cannot be read, None when absent."""
    p = pause_path(eng)
    try:
        if not p.exists():
            return None
        if p.stat().st_size > 4096:
            return {}
        doc = json.loads(p.read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else {}
    except FileNotFoundError:
        return None
    except Exception:
        return {}


def is_paused(eng: Union[str, Path], run_id: Optional[str] = None, since: Optional[float] = None) -> bool:
    """True when a PAUSE exists. With ``run_id`` (the Conductor): only a PAUSE for that run counts; a
    PAUSE without a run id counts only when it was written after ``since`` (the run's start, epoch
    seconds), so a leftover from an earlier run is ignored."""
    try:
        body = read_pause(eng)
        if body is None:
            return False
        if run_id is None:
            return True
        rid = body.get("run_id")
        if isinstance(rid, str) and rid:
            return rid == run_id
        if since is None:
            return True
        return pause_path(eng).stat().st_mtime >= since - 1.0
    except Exception:
        return False


def reset_blackboard(eng: Union[str, Path], by: str) -> Dict[str, Any]:
    """GUI recovery for a damaged or deleted activity log (blackboard): a named person archives it and
    adaptive defence starts a new one. Nothing is deleted: the old file is moved to
    ``swarm/archive/`` with a note (who, when, why, SHA-256) and a line in ``activity-log.md``; the
    out-of-folder anchor of the blackboard is reset so the new log has its own start. Refused while a
    run is working, when the log is not damaged, or without a real name. Never raises."""
    try:
        e = _eng(eng)
    except Exception:
        return {"ok": False, "error": "bad_engagement"}
    who = _clean_by(by)
    if who == "gui" or len(who) < 2:
        return {"ok": False, "error": "name_required", "error_key": "dfc.reset_name_required"}
    try:
        import hashlib
        from axoltek.guard.lock import FileLock, atomic_write_json
        from axoltek.swarm.blackboard import BLACKBOARD_REL, blackboard_path, verify_blackboard
        from axoltek.swarm.runlock import pid_alive, read_lock
        lock = read_lock(e / SWARM_DIRNAME / "run.lock")
        if lock and pid_alive(lock.get("pid")):
            return {"ok": False, "error": "run_active", "error_key": "dfc.reset_running"}
        bb = blackboard_path(e)
        with FileLock(bb.with_name(bb.name + ".lock"), timeout=5.0):
            res = verify_blackboard(e)
            fresh = res.get("reason") in ("missing", "empty") and not res.get("anchored")
            if res.get("ok") or fresh:
                return {"ok": False, "error": "not_needed", "error_key": "dfc.reset_not_needed"}
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            arch = e / SWARM_DIRNAME / "archive"
            arch.mkdir(parents=True, exist_ok=True)
            note: Dict[str, Any] = {"schema": "axoltek.swarm.blackboard-reset/1", "reset_at": stamp, "by": who,
                                    "reason": str(res.get("reason")), "entries_ok": int(res.get("entries") or 0),
                                    "archived_file": None, "sha256": None}
            if bb.exists():
                dst = arch / f"blackboard-{stamp}-{secrets.token_hex(3)}.jsonl"
                note["sha256"] = hashlib.sha256(bb.read_bytes()).hexdigest()
                os.replace(bb, dst)
                note["archived_file"] = f"{SWARM_DIRNAME}/archive/{dst.name}"
            from axoltek.agent.audit_anchor import record_blackboard_head
            if not record_blackboard_head(e, BLACKBOARD_REL, 0, ""):
                return {"ok": False, "error": "io_error"}
            atomic_write_json(arch / f"reset-{stamp}-{secrets.token_hex(3)}.json", note)
        try:
            with open(e / "activity-log.md", "a", encoding="utf-8") as fh:
                fh.write(f"- {stamp}  adaptive defence activity log restarted by {who} "
                         f"(reason: {note['reason']}; old copy: {note['archived_file'] or 'none'})\n")
        except OSError:
            pass
        return {"ok": True, "archived": note["archived_file"]}
    except Exception:
        return {"ok": False, "error": "io_error"}


# ---------------------------------------------------------------------------- owner presence ----
# Wave 2 (docs/dev/SWARM-WAVE2-CONTRACT.md 3.3): an AI-written discovery script may run only while the owner
# is at the app. The browser posts a heartbeat every 30 s while the page is visible and was used in the
# last 10 minutes; the GUI writes it here. ``presence.json`` is in the agent write guard list: swarm code
# can read it but never write it.
PRESENCE_NAME = "presence.json"
PRESENCE_SCHEMA = "axoltek.swarm.presence/1"
PRESENCE_MAX_AGE_S = 90


def presence_path(eng: Union[str, Path]) -> Path:
    return Path(eng) / SWARM_DIRNAME / PRESENCE_NAME


def mark_present(eng: Union[str, Path], by: str = "gui") -> Dict[str, Any]:
    """Write ``swarm/presence.json`` atomically. ``{"ok": True, "at": ts}``. Never raises."""
    try:
        e = _eng(eng)
    except Exception:
        return {"ok": False, "error": "bad_engagement"}
    try:
        from axoltek.guard.lock import atomic_write_json
        at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        p = presence_path(e)
        p.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_json(p, {"schema": PRESENCE_SCHEMA, "by": _clean_by(by), "at": at})
        return {"ok": True, "at": at}
    except Exception:
        return {"ok": False, "error": "io_error"}


def owner_present(eng: Union[str, Path], max_age_s: int = PRESENCE_MAX_AGE_S,
                  now: Optional[datetime] = None) -> bool:
    """True only for a readable, well-formed heartbeat no older than ``max_age_s`` (and not from the
    future by more than a few seconds). Anything else is "away" (fail closed)."""
    try:
        p = presence_path(eng)
        if not p.is_file() or p.stat().st_size > 4096:
            return False
        doc = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or doc.get("schema") != PRESENCE_SCHEMA:
            return False
        at = datetime.fromisoformat(str(doc.get("at")).replace("Z", "+00:00"))
        if at.tzinfo is None:
            return False
        age = ((now or datetime.now(timezone.utc)) - at).total_seconds()
        return -5.0 <= age <= float(max_age_s)
    except Exception:
        return False


def clear_presence(eng: Union[str, Path]) -> Dict[str, Any]:
    """Remove the heartbeat (page hidden or closed). ``{"ok": True}``. Never raises."""
    try:
        e = _eng(eng)
    except Exception:
        return {"ok": False, "error": "bad_engagement"}
    try:
        presence_path(e).unlink(missing_ok=True)
        return {"ok": True}
    except Exception:
        return {"ok": False, "error": "io_error"}


def stop_flag_paths(eng: Union[str, Path]) -> List[Path]:
    """The engagement STOP file plus ``scope.json`` ``stopFlagPath`` (relative paths are checked
    against the engagement folder and its parent, like the runner's working folder)."""
    e = Path(eng)
    out = [e / "STOP"]
    try:
        scope = json.loads((e / "scope.json").read_text(encoding="utf-8-sig"))
        sfp = scope.get("stopFlagPath") if isinstance(scope, dict) else None
        if isinstance(sfp, str) and sfp.strip():
            p = Path(sfp.strip())
            if p.is_absolute():
                out.append(p)
            else:
                out.extend([e / p, e.parent / p, Path.cwd() / p])
    except Exception:
        pass
    return out


def stop_requested(eng: Union[str, Path]) -> bool:
    """True when any STOP flag exists. An unreadable check counts as "stop" only for the engagement
    STOP file itself (fail closed); the optional extra path is best-effort."""
    for i, p in enumerate(stop_flag_paths(eng)):
        try:
            if p.exists():
                return True
        except OSError:
            if i == 0:
                return True
    return False
