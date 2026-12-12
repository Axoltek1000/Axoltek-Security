# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Hash-chained, append-only JSONL audit log for remediation decisions.

Same chaining idea as the guard evidence manifest and agent/loop.py: every
record carries ``prev_entry_sha256`` = SHA-256 of the previous raw line, so a
deleted or edited line breaks the chain and ``verify_chain`` reports it.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def append_audit(path: Union[str, Path], event: str, data: Dict[str, Any],
                 now: Optional[datetime] = None) -> Dict[str, Any]:
    """Append one record and return it. Creates parent directories."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    prev = ""
    if p.exists():
        lines = [ln for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if lines:
            prev = hashlib.sha256(lines[-1].encode("utf-8")).hexdigest()
    record = {
        "ts": (now.astimezone(timezone.utc).isoformat() if now else _utcnow_iso()),
        "event": str(event),
        "data": data,
        "prev_entry_sha256": prev,
    }
    line = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    with open(p, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(line + "\n")
    return record


def read_audit(path: Union[str, Path]) -> List[Dict[str, Any]]:
    p = Path(path)
    if not p.exists():
        return []
    out = []
    for ln in p.read_text(encoding="utf-8").splitlines():
        if ln.strip():
            out.append(json.loads(ln))
    return out


def verify_chain(path: Union[str, Path]) -> Tuple[bool, Optional[str]]:
    """Return (ok, reason). An absent log is trivially valid."""
    p = Path(path)
    if not p.exists():
        return True, None
    prev = ""
    for idx, ln in enumerate([x for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]):
        try:
            rec = json.loads(ln)
        except ValueError:
            return False, f"line {idx + 1}: not valid JSON"
        if rec.get("prev_entry_sha256", "") != prev:
            return False, f"line {idx + 1}: hash chain broken"
        prev = hashlib.sha256(ln.encode("utf-8")).hexdigest()
    return True, None
