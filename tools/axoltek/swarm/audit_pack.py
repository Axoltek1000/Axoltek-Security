# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""The "Export audit pack" of the Defence console (design section 6, Audit card).

One zip, built in memory, read-only for the engagement folder (nothing is written there):

* ``chains/blackboard.jsonl`` and ``chains/ai-decisions.jsonl``: the two hash-chained logs, byte for byte, so an
  auditor can re-check every link (redacting them would break the chain);
* ``transcripts/activity.txt``: one readable line per adaptive-defence step, secrets masked;
* ``transcripts/ai-decisions-redacted.jsonl``: the AI decision log with every text value masked;
* ``evidence/evidence-manifest.jsonl``: the hash-chained evidence manifest;
* ``swarm/summary.json``: the last run's summary (when present);
* ``verification.json``: the integrity result of both chains (with the out-of-folder anchor), their heads and
  the SHA-256 of every file in the pack;
* ``README.txt``: what is inside and how to check it.

Never raises: returns ``(bytes, "ok")`` or ``(None, <error code>)`` with codes ``bad_engagement``,
``nothing`` (neither log exists) and ``too_large``.
"""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from axoltek.swarm import SWARM_DIRNAME
from axoltek.swarm.blackboard import BLACKBOARD_REL, load_records, verify_blackboard
from axoltek.swarm.explain import clean_text, english

PACK_SCHEMA = "axoltek.swarm.audit-pack/1"
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 160 * 1024 * 1024
MAX_TEXT = 2000

README = """Axoltek adaptive defence: audit pack
=====================================

This pack was exported from the Defence console. It describes your network: keep it somewhere safe.

What is inside
--------------
chains/blackboard.jsonl            The adaptive defence activity log, unchanged. Each line carries the
                                   SHA-256 of the line before it, so a changed or removed line breaks the link.
chains/ai-decisions.jsonl          The AI decision log, unchanged, linked in the same way.
transcripts/activity.txt           One readable line per step of the activity log. Secret-looking values
                                   (passwords, tokens, cookies, keys) are replaced by [hidden].
transcripts/ai-decisions-redacted.jsonl
                                   The AI decision log with secret-looking values replaced by [hidden].
                                   For reading only: check the links on the unchanged copy in chains/.
evidence/evidence-manifest.jsonl   The list of evidence files with their SHA-256 fingerprints.
swarm/summary.json                 The summary of the last adaptive defence run (when there was one).
verification.json                  The integrity result of both logs when the pack was made, the last
                                   entry's fingerprint of each, and the SHA-256 of every file in this pack.

How to check it
---------------
Compare the SHA-256 of each file with the value in verification.json. The integrity result says whether the
logs were intact when the pack was made, including the comparison with the position this computer recorded
outside the engagement folder. It cannot prove anything about changes made before the logs were first written.
"""


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _read(p: Path) -> Optional[bytes]:
    try:
        if not p.is_file() or p.is_symlink():
            return None
        if p.stat().st_size > MAX_FILE_BYTES:
            raise OverflowError
        return p.read_bytes()
    except OverflowError:
        raise
    except OSError:
        return None


def _mask(obj: Any, depth: int = 0) -> Any:
    """Every text value passed through the secret masking of :func:`clean_text` (keys are kept)."""
    if depth > 12:
        return "[hidden]"
    if isinstance(obj, dict):
        return {str(k)[:80]: _mask(v, depth + 1) for k, v in list(obj.items())[:200]}
    if isinstance(obj, list):
        return [_mask(v, depth + 1) for v in obj[:500]]
    if isinstance(obj, str):
        return clean_text(obj, limit=MAX_TEXT)
    return obj


def _activity_lines(e: Path) -> List[str]:
    recs, _err = load_records(e)
    out = []
    for r in recs:
        parts = [str(r.get("ts") or ""), f"cycle {r.get('cycle')}", str(r.get("role") or ""),
                 str(r.get("kind") or ""), str(r.get("status") or "")]
        if r.get("action_id"):
            parts.append(str(r["action_id"]))
        if r.get("asset"):
            parts.append(str(r["asset"]))
        if r.get("tier") is not None:
            parts.append(f"tier {r.get('tier')}")
        parts.append("model" if str(r.get("producer") or "").startswith("model:") else "rule")
        line = " | ".join(clean_text(p, limit=120) for p in parts)
        msg = english(r.get("msg")) if isinstance(r.get("msg"), dict) else ""
        why = english(r.get("why")) if isinstance(r.get("why"), dict) else ""
        if msg:
            line += " | " + clean_text(msg, limit=MAX_TEXT)
        if why:
            line += " | why: " + clean_text(why, limit=MAX_TEXT)
        out.append(line)
    return out


def _redacted_decisions(raw: bytes) -> bytes:
    lines = []
    for ln in raw.decode("utf-8", "replace").splitlines():
        if not ln.strip():
            continue
        try:
            obj = json.loads(ln)
        except (ValueError, RecursionError):
            lines.append(json.dumps({"unreadable_line": True}))
            continue
        lines.append(json.dumps(_mask(obj), ensure_ascii=False, sort_keys=True))
    return ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")


def _decisions_check(p: Path) -> Dict[str, Any]:
    try:
        from axoltek.agent.audit_chain import chain_head, verify_chain_anchored
        res = dict(verify_chain_anchored(p))
        res["head"] = chain_head(p) if res.get("ok") else None
        return res
    except Exception:
        return {"ok": False, "reason": "unknown", "entries": 0, "anchored": False, "head": None}


def build_audit_pack(eng: Union[str, Path, None], now: Optional[datetime] = None
                     ) -> Tuple[Optional[bytes], str]:
    try:
        if eng is None or not Path(eng).is_dir():
            return None, "bad_engagement"
        e = Path(eng)
        from axoltek.guard.evidence import MANIFEST_REL
        try:
            bb_raw = _read(e / BLACKBOARD_REL)
            dec_raw = _read(e / "ai-decisions.jsonl")
            man_raw = _read(e / MANIFEST_REL)
            sum_raw = _read(e / SWARM_DIRNAME / "summary.json")
        except OverflowError:
            return None, "too_large"
        if bb_raw is None and dec_raw is None:
            return None, "nothing"
        if sum(len(b) for b in (bb_raw, dec_raw, man_raw, sum_raw) if b) > MAX_TOTAL_BYTES:
            return None, "too_large"

        files: Dict[str, bytes] = {"README.txt": README.encode("utf-8")}
        if bb_raw is not None:
            files["chains/blackboard.jsonl"] = bb_raw
            files["transcripts/activity.txt"] = ("\n".join(_activity_lines(e)) + "\n").encode("utf-8")
        if dec_raw is not None:
            files["chains/ai-decisions.jsonl"] = dec_raw
            files["transcripts/ai-decisions-redacted.jsonl"] = _redacted_decisions(dec_raw)
        if man_raw is not None:
            files["evidence/evidence-manifest.jsonl"] = man_raw
        if sum_raw is not None:
            files["swarm/summary.json"] = sum_raw

        bb = verify_blackboard(e)
        dec = _decisions_check(e / "ai-decisions.jsonl")
        when = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
        verification = {
            "schema": PACK_SCHEMA,
            "created_at": when,
            "engagement": clean_text(e.name, limit=120),
            "blackboard": {"ok": bool(bb.get("ok")), "entries": int(bb.get("entries") or 0),
                           "reason": str(bb.get("reason")), "anchored": bool(bb.get("anchored")),
                           "head": bb.get("head")},
            "ai_decisions": {"ok": bool(dec.get("ok")), "entries": int(dec.get("entries") or 0),
                             "reason": str(dec.get("reason")), "anchored": bool(dec.get("anchored")),
                             "head": dec.get("head")},
            "files": {name: _sha(body) for name, body in sorted(files.items())},
        }
        files["verification.json"] = json.dumps(verification, indent=2, sort_keys=True).encode("utf-8")

        buf = io.BytesIO()
        stamp = (now or datetime.now(timezone.utc)).timetuple()[:6]
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
            for name in sorted(files):
                zi = zipfile.ZipInfo(name, date_time=stamp)
                zi.compress_type = zipfile.ZIP_DEFLATED
                zi.external_attr = 0o644 << 16
                z.writestr(zi, files[name])
        return buf.getvalue(), "ok"
    except Exception:
        return None, "io_error"
