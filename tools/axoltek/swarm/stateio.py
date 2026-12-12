# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Small shared file helpers for the Wave 4 state files (docs/dev/SWARM-WAVE4-CONTRACT.md section 2).

JSON is UTF-8 without a BOM, time stamps are ISO-8601 UTC with ``Z``, and every write is a temp file plus
``os.replace`` with a short retry (on Windows a reader holding the file open makes ``os.replace`` fail for a
moment). Files that are written inside the swarm's agent write guard (``routes.json``, ``coverage.json``,
``watcher.json``) are replaced by their own module inside a :func:`axoltek.trust.sandbox.guarded_writer`
block; this module only prepares the temp file and does the retrying replace.
"""

from __future__ import annotations

import json
import os
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Union

MAX_JSON_BYTES = 8 * 1024 * 1024


def iso(dt: Optional[datetime] = None) -> str:
    d = dt if isinstance(dt, datetime) else datetime.now(timezone.utc)
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def now_utc(now: Optional[datetime] = None) -> datetime:
    if isinstance(now, datetime):
        return now if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc)


def parse_ts(value: Any) -> Optional[datetime]:
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def read_json(path: Union[str, Path], limit: int = MAX_JSON_BYTES) -> Optional[Dict[str, Any]]:
    """A JSON object from ``path``, or None (missing, too large, unreadable, not an object). Never raises."""
    try:
        p = Path(path)
        if not p.is_file() or p.stat().st_size > limit:
            return None
        doc = json.loads(p.read_text(encoding="utf-8-sig"))
        return doc if isinstance(doc, dict) else None
    except Exception:
        return None


def write_temp(path: Path, doc: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp-{os.getpid()}-{secrets.token_hex(4)}")
    data = (json.dumps(doc, indent=2, ensure_ascii=False, sort_keys=False) + "\n").encode("utf-8")
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    return tmp


def replace_retry(tmp: Path, path: Path, attempts: int = 40, delay_s: float = 0.05) -> None:
    last: Optional[OSError] = None
    for _ in range(attempts):
        try:
            os.replace(tmp, path)
            return
        except PermissionError as exc:      # another process has it open for a moment (Windows)
            if type(exc).__name__ == "ControlFileWriteDenied":
                raise                       # the agent write guard said no: never retried
            last = exc
            time.sleep(delay_s)
    if last is not None:
        raise last


def drop_temp(tmp: Path) -> None:
    try:
        if tmp.exists():
            tmp.unlink()
    except OSError:
        pass


def atomic_write(path: Union[str, Path], doc: Any) -> None:
    """Atomic JSON write for files that are never written inside the agent write guard."""
    p = Path(path)
    tmp = write_temp(p, doc)
    try:
        replace_retry(tmp, p)
    finally:
        drop_temp(tmp)
