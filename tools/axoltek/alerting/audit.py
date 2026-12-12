# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Append-only, hash-chained audit log for the alerting slice (MUST rule 24).

File: ``<engagement>/alerts/audit.jsonl``. Each line is a JSON object::

    {"seq": n, "at": "...Z", "type": "event_received", "data": {...},
     "prev_hash": "<hash of previous record or 64 zeros>", "hash": "<sha256 of this record without 'hash'>"}

``anchor`` appends the current chain head to the engagement evidence manifest through the existing
hash-chained writer (``axoltek.guard.broker.append_evidence_manifest``, kind ``alert_audit_head``).
``verify`` recomputes every link and checks that every anchored head is still present, so editing,
deleting or truncating records is detected.

Secrets are never written here: ``scrub`` drops any key that looks like a secret before writing.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union

from axoltek.alerting.locking import xlock
from axoltek.response import governance as gov

PathLike = Union[str, Path]
GENESIS = "0" * 64
MANIFEST_KIND = "alert_audit_head"
_SECRET_KEY_RE = re.compile(
    r"(secret|token|password|passwd|key_hex|keyhex|signature|authorization|cookie|csrf|api[-_]?key|credential|value)$",
    re.IGNORECASE)
# Keys that end in a secret-like word but only ever carry a hash or an id.
_SAFE_KEYS = {"token_hash", "token_sha256", "package_sha256", "body_sha256", "key_id", "token_id"}
_LOCKS: Dict[str, threading.Lock] = {}
_LOCKS_GUARD = threading.Lock()


def audit_path(eng: PathLike) -> Path:
    return Path(eng) / "alerts" / "audit.jsonl"


def _lock_for(path: Path) -> threading.Lock:
    with _LOCKS_GUARD:
        return _LOCKS.setdefault(str(path.resolve()), threading.Lock())


def scrub(data: Any, _depth: int = 0) -> Any:
    """Remove secret-looking keys (recursively). Hash/id keys in ``_SAFE_KEYS`` are kept."""
    if _depth > 6:
        return "[depth]"
    if isinstance(data, Mapping):
        out = {}
        for k, v in data.items():
            ks = str(k)
            if ks not in _SAFE_KEYS and _SECRET_KEY_RE.search(ks):
                out[ks] = "[redacted]"
            else:
                out[ks] = scrub(v, _depth + 1)
        return out
    if isinstance(data, (list, tuple)):
        return [scrub(v, _depth + 1) for v in list(data)[:200]]
    if isinstance(data, str) and len(data) > 500:
        return data[:500] + "..."
    return data


def _record_hash(rec: Mapping[str, Any]) -> str:
    body = {k: v for k, v in rec.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()


def _tail(path: Path) -> Tuple[int, str]:
    if not path.is_file():
        return 0, GENESIS
    last = ""
    with open(path, "rb") as fh:
        try:
            fh.seek(-65536, 2)
        except OSError:
            fh.seek(0)
        chunk = fh.read().decode("utf-8", errors="replace")
    lines = [ln for ln in chunk.splitlines() if ln.strip()]
    if lines:
        last = lines[-1]
    if not last:
        return 0, GENESIS
    try:
        rec = json.loads(last)
        return int(rec.get("seq", 0)), str(rec.get("hash") or GENESIS)
    except (ValueError, TypeError):
        return 0, GENESIS


def append(eng: PathLike, rtype: str, data: Optional[Mapping[str, Any]] = None, *, now=None) -> Dict[str, Any]:
    """Append one record and return it. The file is only appended.

    The tail read and the append run under an in-process lock AND an OS-level exclusive file lock
    (``audit.jsonl.lock``), so ``serve`` and concurrent CLI commands cannot fork the chain.
    """
    path = audit_path(eng)
    path.parent.mkdir(parents=True, exist_ok=True)
    with xlock(path), _lock_for(path):  # same order everywhere (anchor holds xlock first)
        seq, prev = _tail(path)
        rec: Dict[str, Any] = {
            "seq": seq + 1,
            "at": gov.iso(now or gov.utcnow()),
            "type": str(rtype),
            "data": scrub(dict(data or {})),
            "prev_hash": prev,
        }
        rec["hash"] = _record_hash(rec)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n")
            fh.flush()
    return rec


def head(eng: PathLike) -> Tuple[int, str]:
    return _tail(audit_path(eng))


def anchor(eng: PathLike, reason: str = "") -> Optional[str]:
    """Append the chain head to the evidence manifest; returns the anchored hash (or None if empty).

    Held under the cross-process audit lock so the anchored head is still the head when the
    ``audit_anchored`` record is chained onto it.
    """
    path = audit_path(eng)
    path.parent.mkdir(parents=True, exist_ok=True)
    with xlock(path):
        seq, h = head(eng)
        if seq == 0:
            return None
        try:
            from axoltek.guard.broker import append_evidence_manifest
        except Exception:  # pragma: no cover - helper always present in this repo
            append_evidence_manifest = None
        if append_evidence_manifest is not None:
            append_evidence_manifest(eng, "alerts/audit.jsonl", h, kind=MANIFEST_KIND)
        append(eng, "audit_anchored", {"anchored_seq": seq, "anchored_hash": h, "reason": reason[:80]})
        return h


def _manifest_anchors(eng: PathLike) -> List[str]:
    mf = Path(eng) / "evidence" / "evidence-manifest.jsonl"
    out: List[str] = []
    if not mf.is_file():
        return out
    for ln in mf.read_text(encoding="utf-8").splitlines():
        try:
            rec = json.loads(ln)
        except ValueError:
            continue
        if rec.get("kind") == MANIFEST_KIND and rec.get("rel_path") == "alerts/audit.jsonl":
            out.append(str(rec.get("sha256", "")))
    return out


def verify(eng: PathLike) -> Dict[str, Any]:
    """Recompute the chain. Returns {"ok", "records", "problems", "head"}."""
    path = audit_path(eng)
    problems: List[str] = []
    hashes = set()
    prev = GENESIS
    n = 0
    if path.is_file():
        for i, ln in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not ln.strip():
                continue
            try:
                rec = json.loads(ln)
            except ValueError:
                problems.append(f"line {i}: not valid JSON")
                prev = "?"
                continue
            n += 1
            if rec.get("seq") != n:
                problems.append(f"line {i}: sequence {rec.get('seq')} != expected {n}")
            if rec.get("prev_hash") != prev:
                problems.append(f"line {i}: prev_hash does not match the previous record (chain broken)")
            if _record_hash(rec) != rec.get("hash"):
                problems.append(f"line {i}: record hash mismatch (record was modified)")
            prev = str(rec.get("hash"))
            hashes.add(prev)
    for a in _manifest_anchors(eng):
        if a not in hashes:
            problems.append(f"anchored head {a[:12]}... from the evidence manifest is missing (log truncated or rewritten)")
    return {"ok": not problems, "records": n, "problems": problems, "head": prev if n else None}
