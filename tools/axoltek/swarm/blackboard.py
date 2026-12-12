# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""The swarm blackboard: ``<engagement>/swarm/blackboard.jsonl``.

Append-only, one JSON record per line (schema ``axoltek.swarm.record/1``), hash-chained exactly like
``ai-decisions.jsonl`` (axoltek.agent.audit_chain): ``prev_entry_sha256`` is the SHA-256 of the UTF-8
bytes of the previous stripped line, ``""`` for the first line. Every append happens under an
inter-process file lock, and the newest position is also anchored outside the engagement folder
(axoltek.agent.audit_anchor, section ``blackboard``) so a cut-back or deleted log is reported as
changed.

Every record is checked before it is written (fail closed): known kind / role / status, honest
``human_action``, catalogue-only messages, cited record ids that already exist earlier in the chain,
evidence ids in the manifest form ``ev-<16 hex>``, and a bounded ``data`` object.

Reading is bounded (64 MiB / 200 000 records) and never raises for the view functions.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

from axoltek.guard.lock import FileLock
from axoltek.swarm import RECORD_SCHEMA, SWARM_DIRNAME
from axoltek.swarm.actions import REGISTRY
from axoltek.swarm.explain import validate_message

BLACKBOARD_NAME = "blackboard.jsonl"
BLACKBOARD_REL = f"{SWARM_DIRNAME}/{BLACKBOARD_NAME}"
MAX_BYTES = 64 * 1024 * 1024
MAX_RECORDS = 200_000
MAX_DATA_BYTES = 16 * 1024

KINDS = ("run", "fact", "claim", "prediction", "intent", "decision", "outcome", "lesson")
ROLES = ("conductor", "warden", "sentinel", "triage", "scout", "hardener", "verifier", "scribe",
         "pathfinder", "watcher")          # Wave 4: pathfinder (routes), watcher (imported-log signals)
STATUSES = ("OBSERVED", "PLANNED", "DONE", "VERIFIED_FIXED", "STILL_OPEN", "FAILED", "RECOMMENDED",
            "REFUSED", "QUARANTINED", "INFO")
RISKS = ("R0", "R1", "R2", "R3")
RECORD_ID_RE = re.compile(r"^R-(\d{6})-([0-9a-f]{8})$")
EVIDENCE_ID_RE = re.compile(r"^ev-[0-9a-f]{16}$")
#: Wave 2 adds ``deterministic-fallback``: a model was asked, its answer was refused or missing, code order used.
_PRODUCER_RE = re.compile(r"^(deterministic|deterministic-fallback|template|model:[^\s@]{1,120}@[^\s]{1,160})$")
FIELD_ORDER = ("schema", "seq", "id", "ts", "run_id", "cycle", "kind", "role", "producer", "asset",
               "action_id", "tier", "risk", "status", "human_action", "cites", "evidence_ids", "msg",
               "why", "data", "prev_entry_sha256")

# Same line-break escaping as agent.loop._one_line_json: one record == one line.
_LINE_BREAK_ESCAPES = {"\u0085": "\\u0085", " ": "\\u2028", " ": "\\u2029"}


class BlackboardError(RuntimeError):
    """A record was refused (bad field) or the blackboard cannot be written safely."""


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _one_line(obj: Dict[str, Any]) -> str:
    line = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    for ch, esc in _LINE_BREAK_ESCAPES.items():
        if ch in line:
            line = line.replace(ch, esc)
    return line


def line_sha256(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def evidence_id_for_sha(sha256_hex: str) -> str:
    """Evidence id of a manifest entry: ``ev-`` + the first 16 hex of the file's SHA-256."""
    return "ev-" + str(sha256_hex or "").strip().lower()[:16]


def blackboard_path(engagement_dir: Union[str, Path]) -> Path:
    return Path(engagement_dir) / SWARM_DIRNAME / BLACKBOARD_NAME


def read_lines(path: Path, max_bytes: int = MAX_BYTES,
               partial_tail_ok: bool = False) -> Tuple[Optional[List[str]], Optional[str]]:
    """(stripped non-blank lines, error code). Error codes as in audit_chain: missing, parse_error,
    too_large. With ``partial_tail_ok`` a final line without its newline (a record still being
    appended by a live run) is left out instead of being read as damage."""
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return None, "missing"
    except OSError:
        return None, "parse_error"
    if size > max_bytes:
        return None, "too_large"
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return None, "missing"
    except OSError:
        return None, "parse_error"
    if len(raw) > max_bytes:
        return None, "too_large"
    if partial_tail_ok and raw and not raw.endswith(b"\n"):
        cut = raw.rfind(b"\n")
        raw = raw[: cut + 1] if cut >= 0 else b""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None, "parse_error"
    return [ln.strip() for ln in text.splitlines() if ln.strip()], None


def _record_problem(obj: Any, idx: int, known_ids: set) -> Optional[str]:
    """Schema check of one stored record (used by verify). None when fine."""
    if not isinstance(obj, dict):
        return "parse_error"
    if obj.get("schema") != RECORD_SCHEMA or obj.get("seq") != idx:
        return "parse_error"
    rid = obj.get("id")
    m = RECORD_ID_RE.match(rid) if isinstance(rid, str) else None
    if not m or int(m.group(1)) != idx:
        return "parse_error"
    if obj.get("kind") not in KINDS or obj.get("role") not in ROLES or obj.get("status") not in STATUSES:
        return "parse_error"
    cites = obj.get("cites")
    if not isinstance(cites, list) or any(not isinstance(c, str) or c not in known_ids for c in cites):
        return "parse_error"
    if validate_message(obj.get("msg")) or validate_message(obj.get("why")):
        return "parse_error"
    return None


def verify_blackboard(engagement_dir: Union[str, Path], max_bytes: int = MAX_BYTES,
                      max_records: int = MAX_RECORDS, use_anchor: bool = True,
                      partial_tail_ok: bool = False) -> Dict[str, Any]:
    """Walk the blackboard chain. Never raises.

    Returns ``{"ok", "entries", "broken_at", "reason", "head", "anchored"}`` with the reason codes of
    audit_chain (ok, missing, empty, parse_error, prev_mismatch, hash_mismatch, too_large).
    """
    out = {"ok": False, "entries": 0, "broken_at": None, "reason": "parse_error", "head": None,
           "anchored": False}
    try:
        eng = Path(engagement_dir)
        path = blackboard_path(eng)
        pos = None
        if use_anchor:
            from axoltek.agent.audit_anchor import AnchorTampered, anchored_position
            try:
                pos = anchored_position(eng, "blackboard", BLACKBOARD_REL)
            except AnchorTampered:
                out.update(reason="hash_mismatch", anchored=True)
                return out
            if pos and pos["entries"] > 0:
                out["anchored"] = True
        lines, err = read_lines(path, max_bytes, partial_tail_ok=partial_tail_ok)
        if err:
            out["reason"] = err
            return out
        assert lines is not None
        if not lines:
            out["reason"] = "empty"
            return out
        if len(lines) > max_records:
            out["reason"] = "too_large"
            return out
        prev = ""
        ids: set = set()
        for idx, line in enumerate(lines, start=1):
            try:
                obj = json.loads(line)
            except (ValueError, RecursionError):
                out.update(entries=idx - 1, broken_at=idx, reason="parse_error")
                return out
            if not isinstance(obj, dict) or not isinstance(obj.get("prev_entry_sha256"), str):
                out.update(entries=idx - 1, broken_at=idx, reason="parse_error")
                return out
            if obj["prev_entry_sha256"] != prev:
                out.update(entries=idx - 1, broken_at=idx, reason="prev_mismatch")
                return out
            problem = _record_problem(obj, idx, ids)
            if problem:
                out.update(entries=idx - 1, broken_at=idx, reason=problem)
                return out
            ids.add(obj["id"])
            prev = line_sha256(line)
        if pos and pos["entries"] > 0:
            n = pos["entries"]
            if len(lines) < n or line_sha256(lines[n - 1]) != pos["head"]:
                out.update(entries=len(lines), broken_at=min(n, len(lines)), reason="hash_mismatch")
                return out
        out.update(ok=True, entries=len(lines), reason="ok", head=prev)
        return out
    except Exception:
        out["reason"] = "parse_error"
        return out


def load_records(engagement_dir: Union[str, Path], max_bytes: int = MAX_BYTES,
                 max_records: int = MAX_RECORDS) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """Parsed records in file order (bad lines skipped) and an error code. Never raises."""
    try:
        lines, err = read_lines(blackboard_path(engagement_dir), max_bytes)
        if err:
            return [], err
        out: List[Dict[str, Any]] = []
        for ln in (lines or [])[:max_records]:
            try:
                obj = json.loads(ln)
            except (ValueError, RecursionError):
                continue
            if isinstance(obj, dict):
                out.append(obj)
        return out, None
    except Exception:
        return [], "parse_error"


class Blackboard:
    """Writer for one engagement's blackboard (the Conductor and the test fixtures use it)."""

    def __init__(self, engagement_dir: Union[str, Path], *, anchor: bool = True, lock_timeout: float = 5.0):
        self.engagement_dir = Path(engagement_dir)
        self.path = blackboard_path(self.engagement_dir)
        self.lock_path = self.path.with_name(self.path.name + ".lock")
        self.anchor = anchor
        self.lock_timeout = lock_timeout
        # Cache of the file state, refreshed whenever size / mtime changed since our last write.
        self._cache_stat: Optional[Tuple[int, int]] = None
        self._count = 0
        self._prev = ""
        self._ids: set = set()

    # -- state ---------------------------------------------------------------------------------
    def _stat(self) -> Optional[Tuple[int, int]]:
        try:
            st = self.path.stat()
            return (st.st_size, st.st_mtime_ns)
        except FileNotFoundError:
            return None

    def _refresh(self) -> None:
        st = self._stat()
        if st is not None and st == self._cache_stat:
            return
        lines, err = read_lines(self.path)
        if err == "missing":
            lines = []
        elif err:
            raise BlackboardError(f"blackboard cannot be read ({err})")
        assert lines is not None
        if len(lines) >= MAX_RECORDS:
            raise BlackboardError("blackboard is full")
        ids = set()
        for ln in lines:
            try:
                obj = json.loads(ln)
                if isinstance(obj, dict) and isinstance(obj.get("id"), str):
                    ids.add(obj["id"])
            except (ValueError, RecursionError):
                continue
        self._ids = ids
        self._count = len(lines)
        self._prev = line_sha256(lines[-1]) if lines else ""
        self._cache_stat = st

    def has(self, record_id: str) -> bool:
        return record_id in self._ids

    @property
    def count(self) -> int:
        return self._count

    # -- append --------------------------------------------------------------------------------
    def append(
        self,
        *,
        run_id: str,
        cycle: int,
        kind: str,
        role: str,
        status: str,
        producer: str = "deterministic",
        asset: Optional[str] = None,
        action_id: Optional[str] = None,
        tier: Optional[int] = None,
        risk: Optional[str] = None,
        human_action: Optional[str] = None,
        cites: Iterable[str] = (),
        evidence_ids: Iterable[str] = (),
        msg: Optional[Dict[str, Any]] = None,
        why: Optional[Dict[str, Any]] = None,
        data: Optional[Dict[str, Any]] = None,
        ts: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Validate and append one record; returns the stored record. Raises BlackboardError."""
        from axoltek.agent.loop import HumanAction

        if kind not in KINDS:
            raise BlackboardError(f"unknown kind {kind!r}")
        if role not in ROLES:
            raise BlackboardError(f"unknown role {role!r}")
        if status not in STATUSES:
            raise BlackboardError(f"unknown status {status!r}")
        if not isinstance(producer, str) or not _PRODUCER_RE.match(producer):
            raise BlackboardError("producer must be deterministic, deterministic-fallback, template or model:<name>@<digest>")
        if human_action is not None and not HumanAction.is_valid(human_action):
            raise BlackboardError("human_action is not an honest HumanAction value")
        if action_id is not None and action_id not in REGISTRY:
            raise BlackboardError("action_id is not in the registry")
        if tier is not None and (isinstance(tier, bool) or not isinstance(tier, int) or not 0 <= tier <= 3):
            raise BlackboardError("tier must be 0..3")
        if risk is not None and risk not in RISKS:
            raise BlackboardError("risk must be R0..R3")
        if asset is not None and (not isinstance(asset, str) or len(asset) > 64 or not asset.strip()):
            raise BlackboardError("asset must be a short inventory id")
        if not isinstance(run_id, str) or not re.fullmatch(r"[0-9a-f]{32}", run_id):
            raise BlackboardError("run_id must be 32 hex characters")
        if isinstance(cycle, bool) or not isinstance(cycle, int) or cycle < 0:
            raise BlackboardError("cycle must be a whole number >= 0")
        for m in (msg, why):
            problem = validate_message(m)
            if problem:
                raise BlackboardError(f"message refused ({problem})")
        ev = [str(e) for e in evidence_ids]
        if any(not EVIDENCE_ID_RE.match(e) for e in ev):
            raise BlackboardError("evidence ids must look like ev-<16 hex>")
        data = dict(data or {})
        try:
            data_json = json.dumps(data, ensure_ascii=False, sort_keys=True)
        except (TypeError, ValueError) as exc:
            raise BlackboardError("data must be JSON") from exc
        if len(data_json.encode("utf-8")) > MAX_DATA_BYTES:
            raise BlackboardError("data is too large")
        cites_l = [str(c) for c in cites]

        from axoltek.agent.audit_anchor import AnchorTampered, anchored_position, record_blackboard_head

        with FileLock(self.lock_path, timeout=self.lock_timeout):
            self._refresh()
            missing = [c for c in cites_l if c not in self._ids]
            if missing:
                raise BlackboardError("a cited record does not exist earlier in the chain")
            seq = self._count + 1
            rec = {
                "schema": RECORD_SCHEMA,
                "seq": seq,
                "id": f"R-{seq:06d}-{secrets.token_hex(4)}",
                "ts": ts or _now_iso(),
                "run_id": run_id,
                "cycle": cycle,
                "kind": kind,
                "role": role,
                "producer": producer,
                "asset": asset,
                "action_id": action_id,
                "tier": tier,
                "risk": risk,
                "status": status,
                "human_action": human_action,
                "cites": cites_l,
                "evidence_ids": ev,
                "msg": msg,
                "why": why,
                "data": json.loads(data_json),
                "prev_entry_sha256": self._prev,
            }
            line = _one_line(rec)
            consistent = True
            if self.anchor:
                try:
                    pos = anchored_position(self.engagement_dir, "blackboard", BLACKBOARD_REL)
                    if pos and pos["entries"] > 0:
                        consistent = pos["entries"] <= self._count  # never re-anchor a cut-back log
                except AnchorTampered:
                    consistent = False
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.path, "a", encoding="utf-8", newline="\n") as fh:
                fh.write(line + "\n")
                fh.flush()
            self._count = seq
            self._prev = line_sha256(line)
            self._ids.add(rec["id"])
            self._cache_stat = self._stat()
            if self.anchor and consistent:
                record_blackboard_head(self.engagement_dir, BLACKBOARD_REL, seq, self._prev)
        return rec
