# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Hash-chained evidence manifest writer (``evidence/evidence-manifest.jsonl``).

Moved out of ``guard/broker.py`` (which re-exports :func:`append_evidence_manifest`) so that the
credentialed collectors, the check-result writer and the authorization anchoring can use the same
writer without importing the broker's HTTP server. The line schema is unchanged
(``axoltek.evidence/v1``: ``rel_path, sha256, kind, timestamp, prevEntrySha256``).

Manifest ``kind`` values added by the credentialed-depth phase: ``authorization_record``,
``credentialed_collect``, ``credentialed_commands``, ``credentialed_probe_script``,
``ssh_hostkey_scan``, ``ssh_hostkey_pins``, ``check_results``.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Union

from axoltek.guard.lock import FileLock

MANIFEST_REL = "evidence/evidence-manifest.jsonl"
SCHEMA = "axoltek.evidence/v1"


def _manifest_paths(engagement_dir: Union[str, Path]):
    eng = Path(engagement_dir)
    ev_dir = eng / "evidence"
    return ev_dir, ev_dir / "evidence-manifest.jsonl", ev_dir / "evidence-manifest.jsonl.lock"


def append_evidence_manifest(
    engagement_dir: Union[str, Path],
    rel_path: str,
    sha256: str,
    kind: str = "ai_script"
) -> Path:
    """Append a hash-chained evidence entry to evidence/evidence-manifest.jsonl.

    ``rel_path`` is stored with "/" separators so a manifest made on Windows reads the same on macOS / Linux
    (nothing else is changed: an absolute or escaping path stays visible to the verifier, which rejects it)."""
    rel_path = str(rel_path).replace("\\", "/")
    ev_dir, manifest_file, lock_file = _manifest_paths(engagement_dir)
    ev_dir.mkdir(parents=True, exist_ok=True)

    with FileLock(lock_file, timeout=5.0):
        prev_hash = ""
        if manifest_file.exists():
            lines = [ln.strip() for ln in manifest_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
            if lines:
                prev_hash = hashlib.sha256(lines[-1].encode("utf-8")).hexdigest()

        entry = {
            "schema": SCHEMA,
            "rel_path": rel_path,
            "sha256": sha256,
            "kind": kind,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "prevEntrySha256": prev_hash
        }
        line = json.dumps(entry, ensure_ascii=False)
        with open(manifest_file, "a", encoding="utf-8") as f:
            f.write(line + "\n")
            f.flush()

    return manifest_file


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Union[str, Path]) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def latest_entry(engagement_dir: Union[str, Path], kind: str) -> Optional[Dict[str, Any]]:
    """The last manifest line with this ``kind`` (None when there is none or the file is absent)."""
    _ev, manifest_file, _lock = _manifest_paths(engagement_dir)
    if not manifest_file.exists():
        return None
    found: Optional[Dict[str, Any]] = None
    try:
        text = manifest_file.read_text(encoding="utf-8")
    except OSError:
        return None
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            obj = json.loads(ln)
        except ValueError:
            continue
        if isinstance(obj, dict) and obj.get("kind") == kind:
            found = obj
    return found


def normalize_rel(rel_path: str) -> str:
    """Forward-slash relative path with empty and '.' segments removed (manifest form)."""
    return "/".join(p for p in str(rel_path or "").replace("\\", "/").split("/") if p not in ("", "."))


def _rel_target(engagement_dir: Union[str, Path], rel_path: str) -> Path:
    """Resolve ``rel_path`` inside the engagement; refuse absolute paths and anything escaping it."""
    rel = str(rel_path or "").replace("\\", "/")
    if not rel or rel.startswith("/") or (len(rel) > 1 and rel[1] == ":"):
        raise ValueError("evidence path must be relative to the engagement folder")
    parts = [p for p in rel.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise ValueError("evidence path must not leave the engagement folder")
    base = Path(engagement_dir).resolve()
    target = (base / Path(*parts)).resolve()
    if target != base and base not in target.parents:
        raise ValueError("evidence path must not leave the engagement folder")
    return target


def atomic_write_bytes(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f"{target.name}.tmp-{os.getpid()}-{secrets.token_hex(4)}")
    try:
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        from axoltek.swarm.stateio import replace_retry     # Windows: a reader holding the file open for a moment
        replace_retry(tmp, target)
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def write_anchored(engagement_dir: Union[str, Path], rel_path: str, data: bytes, kind: str) -> str:
    """Atomically write ``data`` to ``<eng>/<rel_path>`` (never outside the engagement), append a manifest
    entry of ``kind`` and return the sha256 of the bytes written."""
    target = _rel_target(engagement_dir, rel_path)
    atomic_write_bytes(target, data)
    digest = sha256_bytes(data)
    rel = normalize_rel(rel_path)
    append_evidence_manifest(engagement_dir, rel, digest, kind=kind)
    return digest
