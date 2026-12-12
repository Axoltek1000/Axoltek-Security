# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Evidence ids for the swarm, on top of the existing hash-chained evidence manifest
(``evidence/evidence-manifest.jsonl``, axoltek.guard.evidence).

An evidence id is ``ev-`` + the first 16 hex characters of the file's SHA-256 as recorded in the
manifest. Files the swarm writes go through :func:`axoltek.guard.evidence.write_anchored`; input files
it reads (the inventory, the KEV emergency list) are registered once per content version.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Optional, Union

from axoltek.guard.evidence import MANIFEST_REL, append_evidence_manifest, normalize_rel, sha256_file, write_anchored
from axoltek.swarm.blackboard import EVIDENCE_ID_RE, evidence_id_for_sha

MAX_MANIFEST_BYTES = 64 * 1024 * 1024
MAX_INPUT_BYTES = 64 * 1024 * 1024


def _manifest_entries(eng: Path):
    p = eng / MANIFEST_REL
    try:
        if p.stat().st_size > MAX_MANIFEST_BYTES:
            return
        text = p.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            obj = json.loads(ln)
        except (ValueError, RecursionError):
            continue
        if isinstance(obj, dict):
            yield obj


def write_evidence(eng: Union[str, Path], rel: str, data: bytes, kind: str) -> str:
    """Write a file inside the engagement, anchor it in the manifest, return its evidence id."""
    digest = write_anchored(eng, rel, data, kind=kind)
    return evidence_id_for_sha(digest)


def register_input(eng: Union[str, Path], rel: str, kind: str = "swarm-input") -> Optional[str]:
    """Evidence id of an existing input file; appends a manifest entry only when this exact content
    is not anchored yet. None when the file is missing, too large or unreadable."""
    e = Path(eng)
    relp = normalize_rel(rel)
    p = e / relp
    try:
        if not p.is_file() or p.stat().st_size > MAX_INPUT_BYTES:
            return None
        digest = sha256_file(p)
    except OSError:
        return None
    for ent in _manifest_entries(e):
        if ent.get("rel_path") == relp and ent.get("sha256") == digest:
            return evidence_id_for_sha(digest)
    try:
        append_evidence_manifest(e, relp, digest, kind=kind)
    except Exception:
        return None
    return evidence_id_for_sha(digest)


def resolve(eng: Union[str, Path], evidence_id: str) -> Optional[Dict[str, Any]]:
    """``{"rel_path", "sha256", "kind"}`` of the newest manifest entry with this evidence id."""
    if not isinstance(evidence_id, str) or not EVIDENCE_ID_RE.match(evidence_id):
        return None
    prefix = evidence_id[3:]
    found = None
    for ent in _manifest_entries(Path(eng)):
        sha = str(ent.get("sha256") or "").lower()
        if sha.startswith(prefix) and isinstance(ent.get("rel_path"), str):
            found = {"rel_path": ent["rel_path"], "sha256": sha, "kind": str(ent.get("kind") or "")}
    return found
