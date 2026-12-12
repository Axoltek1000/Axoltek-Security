# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Outcome memory of the adaptive defence swarm: ``<engagement>/swarm/lessons.json``.

Learning here is not model training. It is a small file that remembers, per (action, device,
subject):

* what happened last time (``ok``, ``issue_found``, ``no_answer``, ``recommended``, ``refused``, ...)
  and in which run, so the same step is never repeated inside one run (de-duplication);
* a cooldown (``suppressed_until``) after a check got no answer, so it is not retried at once;
* whether a previous run already found the route fine, which moves it down the list by at most 20%.

Lessons can never change a tier, add an action or add a target. A damaged lessons file is treated
as empty (more checks, never fewer safety rules) and is replaced on the next save.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Union

from axoltek.guard.lock import FileLock, atomic_write_json
from axoltek.swarm import SWARM_DIRNAME

SCHEMA = "axoltek.swarm.lessons/1"
MAX_ENTRIES = 20_000
MAX_FILE_BYTES = 8 * 1024 * 1024
NO_ANSWER_COOLDOWN = timedelta(hours=24)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(ts: Any) -> Optional[datetime]:
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def lesson_key(action_id: str, asset: Optional[str], subject: str) -> str:
    raw = f"{action_id}|{asset or '-'}|{subject or '-'}".encode("utf-8", "replace")
    return hashlib.sha256(raw).hexdigest()[:24]


class LessonsStore:
    def __init__(self, engagement_dir: Union[str, Path]):
        self.engagement_dir = Path(engagement_dir)
        self.path = self.engagement_dir / SWARM_DIRNAME / "lessons.json"
        self.lock_path = self.path.with_name(self.path.name + ".lock")
        self.entries: Dict[str, Dict[str, Any]] = {}
        self.damaged = False
        self.load()

    def load(self) -> None:
        self.entries = {}
        try:
            if not self.path.exists():
                return
            if self.path.stat().st_size > MAX_FILE_BYTES:
                raise ValueError("too large")
            doc = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(doc, dict) or doc.get("schema") != SCHEMA or not isinstance(doc.get("entries"), dict):
                raise ValueError("format")
            for k, v in doc["entries"].items():
                if isinstance(k, str) and isinstance(v, dict):
                    self.entries[k] = v
        except Exception:
            self.entries = {}
            self.damaged = True

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        return self.entries.get(key)

    def done_in_run(self, key: str, run_id: str) -> bool:
        e = self.entries.get(key)
        return bool(e and e.get("run_id") == run_id)

    def cooling_down(self, key: str, now: Optional[datetime] = None) -> bool:
        e = self.entries.get(key)
        if not e:
            return False
        until = _parse(e.get("suppressed_until"))
        return bool(until and (now or _now()) < until)

    def priority_factor(self, key: str, run_id: str) -> float:
        """0.8 when an earlier run found this route fine (moves it down, never by more than 20%)."""
        e = self.entries.get(key)
        if e and e.get("run_id") != run_id and e.get("outcome") in ("ok", "verified_fixed"):
            return 0.8
        return 1.0

    def record(self, action_id: str, asset: Optional[str], subject: str, outcome: str, run_id: str,
               cooldown: Optional[timedelta] = None) -> str:
        key = lesson_key(action_id, asset, subject)
        now = _now()
        prev = self.entries.get(key) or {}
        entry = {
            "action_id": action_id,
            "asset": asset,
            "subject": str(subject)[:120],
            "outcome": outcome,
            "run_id": run_id,
            "count": int(prev.get("count", 0) or 0) + 1,
            "last_at": _iso(now),
            "suppressed_until": _iso(now + cooldown) if cooldown else None,
        }
        self.entries[key] = entry
        if len(self.entries) > MAX_ENTRIES:
            for old in sorted(self.entries, key=lambda k: str(self.entries[k].get("last_at", "")))[
                    : len(self.entries) - MAX_ENTRIES]:
                self.entries.pop(old, None)
        return key

    def save(self) -> bool:
        try:
            with FileLock(self.lock_path, timeout=5.0):
                atomic_write_json(self.path, {"schema": SCHEMA, "entries": self.entries})
            return True
        except Exception:
            return False
