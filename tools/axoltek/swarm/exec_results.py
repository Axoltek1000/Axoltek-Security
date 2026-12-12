# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Append-only record of every catalogue / patch execution (docs/dev/SWARM-WAVE5-CONTRACT.md 2.1).

``<eng>/swarm/exec-results.jsonl`` is a hash chain (``seq``, ``prev_entry_sha256`` = SHA-256 of the previous
line, ``entry_sha256`` = SHA-256 of this record without that field). Each append also records the newest line
on this computer (:mod:`axoltek.swarm.head_anchor`). A later check ("is it fixed now?") is appended as a
``{"kind": "verify", ...}`` line; nothing is ever edited in place. Only this module writes the file, through
its narrow :func:`axoltek.trust.sandbox.guarded_writer` exemption, so it works inside the agent write guard.
Never raises from the readers.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from axoltek.swarm import SWARM_DIRNAME

NAME = "exec-results.jsonl"
SCHEMA = "axoltek.swarm.exec/1"
LOCK_NAME = "exec-results.jsonl.lock"
OUTCOMES = ("succeeded", "precheck_failed", "failed_rolled_back", "failed_manual_rollback", "refused", "stopped")
VERIFIED = ("VERIFIED_FIXED", "STILL_OPEN")
MAX_LINES = 20000


class ChainBroken(Exception):
    pass


def path(eng: Union[str, Path]) -> Path:
    return Path(eng) / SWARM_DIRNAME / NAME


def new_result_id() -> str:
    return "X-" + secrets.token_hex(4)


def _line(rec: Dict[str, Any]) -> str:
    ln = json.dumps(rec, ensure_ascii=True, separators=(",", ":"))
    for ch, esc in (("\u0085", "\u0085"), (" ", "\u2028"), (" ", "\u2029")):
        ln = ln.replace(ch, esc)
    return ln


def _entry_sha(rec: Dict[str, Any]) -> str:
    body = {k: v for k, v in rec.items() if k != "entry_sha256"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=True,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()


def read(eng: Union[str, Path]) -> Tuple[List[Dict[str, Any]], bool, str]:
    """``(records, ok, reason)``: the chain and whether it is intact (incl. every ``entry_sha256``)."""
    try:
        from axoltek.swarm.hitl_queue import read_chain
        recs, _lines, ok, why = read_chain(path(eng))
        if ok:
            for i, r in enumerate(recs, start=1):
                if r.get("entry_sha256") != _entry_sha(r):
                    return recs[: i - 1], False, f"entry_changed:{i}"
        return recs, ok, why
    except Exception:
        return [], False, "unreadable"


def _write(p: Path, lines: List[str]) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(f"{p.name}.tmp-{os.getpid()}-{secrets.token_hex(4)}")
    with open(tmp, "wb") as fh:
        fh.write("".join(ln + "\n" for ln in lines).encode("utf-8"))
        fh.flush()
        os.fsync(fh.fileno())
    try:
        from axoltek.swarm.stateio import replace_retry
        from axoltek.trust.sandbox import guarded_writer
        with guarded_writer(p, writer="exec-results"):
            replace_retry(tmp, p)
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def _append(eng: Union[str, Path], rec: Dict[str, Any]) -> Dict[str, Any]:
    from axoltek.guard.lock import FileLock
    from axoltek.swarm.hitl_queue import _sha, read_chain
    p = path(eng)
    p.parent.mkdir(parents=True, exist_ok=True)
    with FileLock(p.with_name(LOCK_NAME), timeout=5.0):
        recs, lines, ok, why = read_chain(p)
        if ok:
            for r in recs:
                if r.get("entry_sha256") != _entry_sha(r):
                    ok, why = False, "entry_changed"
                    break
        if not ok:
            raise ChainBroken(why)
        if len(lines) >= MAX_LINES:
            raise ChainBroken("full")
        from axoltek.swarm import head_anchor
        if not head_anchor.append_allowed(eng, NAME, lines):
            raise ChainBroken("head_changed")     # a cut-off or edited end: never re-anchor over it
        out = dict(rec)
        out.pop("entry_sha256", None)
        out["seq"] = len(lines) + 1
        out["prev_entry_sha256"] = _sha(lines[-1]) if lines else ""
        out["entry_sha256"] = _entry_sha(out)
        ln = _line(out)
        _write(p, lines + [ln])
        try:
            from axoltek.swarm import head_anchor
            head_anchor.record_position(eng, NAME, len(lines) + 1, _sha(ln))
        except Exception:
            pass
        return out


def append_result(eng: Union[str, Path], rec: Dict[str, Any]) -> Dict[str, Any]:
    """Append one execution record (2.1). Raises :class:`ChainBroken` when the chain is not intact."""
    r = dict(rec)
    r["schema"] = SCHEMA
    r.setdefault("kind", "result")
    if r.get("outcome") not in OUTCOMES:
        raise ValueError("unknown outcome")
    return _append(eng, r)


def append_verify(eng: Union[str, Path], result_id: str, verified: str, *, at: str,
                  finding_key: Optional[str] = None) -> Dict[str, Any]:
    if verified not in VERIFIED:
        raise ValueError("unknown verification")
    return _append(eng, {"schema": SCHEMA, "kind": "verify", "result_id": str(result_id), "verified": verified,
                         "finding_key": finding_key, "at": at})


def results(eng: Union[str, Path]) -> Tuple[List[Dict[str, Any]], bool]:
    """Result records (oldest first) with ``verified`` folded in from later verify lines, and chain ok."""
    recs, ok, _why = read(eng)
    out: Dict[str, Dict[str, Any]] = {}
    order: List[str] = []
    for r in recs:
        if r.get("schema") != SCHEMA:
            continue
        if r.get("kind", "result") == "result" and isinstance(r.get("result_id"), str):
            if r["result_id"] not in out:
                out[r["result_id"]] = dict(r)
                order.append(r["result_id"])
        elif r.get("kind") == "verify" and r.get("result_id") in out and r.get("verified") in VERIFIED:
            out[r["result_id"]]["verified"] = r["verified"]
    return [out[i] for i in order], ok


def find(eng: Union[str, Path], result_id: str) -> Optional[Dict[str, Any]]:
    for r in results(eng)[0]:
        if r.get("result_id") == result_id:
            return r
    return None


def done_stages(eng: Union[str, Path], asset: Optional[str]) -> List[str]:
    """Catalogue entries that already ran successfully on ``asset`` (for ``requires_stage``)."""
    return sorted({str(r.get("entry_id")) for r in results(eng)[0]
                   if r.get("outcome") == "succeeded" and r.get("asset") == asset and r.get("entry_id")})


def iso(dt: Optional[datetime] = None) -> str:
    from axoltek.swarm.stateio import iso as _iso
    return _iso(dt)
