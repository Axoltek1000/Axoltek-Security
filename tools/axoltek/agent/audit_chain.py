# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Checker for the hash-chained AI decision log (``engagement/ai-decisions.jsonl``).

Shared contract (used by the GUI "Audit log intact" badge)::

    verify_chain(path) -> {
        "ok": bool,              # True only when the log has entries and every link verifies
        "entries": int,          # number of entries read (up to the failure point when broken)
        "broken_at": int | None, # 1-based entry number where verification failed, else None
        "reason": str,           # stable reason code, see REASONS
    }

The walk mirrors ``axoltek.agent.loop.append_ai_decision`` exactly: the file is read as UTF-8 text,
split with ``str.splitlines()``, each line is ``strip()``-ed and blank lines are skipped. Entry 1 must
carry ``prev_entry_sha256 == ""``; every later entry must carry the SHA-256 (hex) of the UTF-8 bytes of
the previous stripped line.

What this can and cannot detect: an edited, removed, inserted or re-ordered entry breaks the next
link (``prev_mismatch``). Editing only the LAST entry, or rewriting the whole file with fresh hashes,
is only detectable against a head recorded elsewhere; pass ``expected_head`` (for example the head
anchored in the evidence manifest) and a mismatch is reported as ``hash_mismatch``.

``verify_chain`` never raises: any unexpected input yields ``ok=False`` with a reason code. Work is
capped (file size and entry count) so a huge or hostile file cannot stall the GUI.

Advanced use (command line)::

    python -m axoltek.agent.audit_chain <engagement-folder-or-ai-decisions.jsonl> [--expected-head HEX]

prints the result as JSON and exits 0 when intact, 1 when not, 2 on a usage error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

DECISIONS_FILENAME = "ai-decisions.jsonl"

#: Default work caps. A real per-engagement log is far below these.
MAX_BYTES = 64 * 1024 * 1024
MAX_ENTRIES = 500_000

#: Stable reason codes (the GUI translates these; never change their spelling).
REASONS = (
    "ok",             # chain intact
    "missing",        # no log file (nothing recorded yet, or deleted)
    "empty",          # log file exists but has no entries
    "parse_error",    # unreadable file, bad UTF-8, a line that is not a JSON object, bad prev field
    "prev_mismatch",  # an entry's prev_entry_sha256 does not match the previous entry
    "hash_mismatch",  # the chain head does not match the expected (anchored) head
    "too_large",      # over the size / entry cap: not verified (fail closed)
)


def _result(ok: bool, entries: int, broken_at: Optional[int], reason: str) -> Dict[str, Any]:
    return {"ok": bool(ok), "entries": int(entries), "broken_at": broken_at, "reason": reason}


def resolve_decisions_path(path: Union[str, Path, None]) -> Optional[Path]:
    """Accept the log file itself or an engagement folder containing it."""
    if path is None:
        return None
    try:
        p = Path(os.fsdecode(path) if isinstance(path, bytes) else str(path))
    except Exception:
        return None
    try:
        if p.is_dir():
            return p / DECISIONS_FILENAME
    except OSError:
        return p
    return p


def line_sha256(stripped_line: str) -> str:
    """Hash of one stored entry exactly as ``append_ai_decision`` computes it."""
    return hashlib.sha256(stripped_line.encode("utf-8")).hexdigest()


def _read_entries(p: Path, max_bytes: int):
    """Return (lines, error_reason). Lines are stripped, non-blank, in file order."""
    try:
        size = p.stat().st_size
    except FileNotFoundError:
        return None, "missing"
    except OSError:
        return None, "parse_error"
    if size > max_bytes:
        return None, "too_large"
    try:
        raw = p.read_bytes()
    except FileNotFoundError:
        return None, "missing"
    except OSError:
        return None, "parse_error"
    if len(raw) > max_bytes:  # grew between stat and read
        return None, "too_large"
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None, "parse_error"
    # Same splitting as append_ai_decision (read_text(...).splitlines(), strip, drop blanks). A UTF-8
    # BOM is kept as a character there too, so it is hashed identically here.
    return [ln.strip() for ln in text.splitlines() if ln.strip()], None


def verify_chain(
    path: Union[str, Path, None],
    expected_head: Optional[str] = None,
    max_bytes: int = MAX_BYTES,
    max_entries: int = MAX_ENTRIES,
) -> Dict[str, Any]:
    """Walk the ai-decisions.jsonl hash chain. Never raises; see the module docstring for the contract."""
    try:
        p = resolve_decisions_path(path)
        if p is None:
            return _result(False, 0, None, "missing")
        lines, err = _read_entries(p, max_bytes)
        if err:
            return _result(False, 0, None, err)
        assert lines is not None
        if not lines:
            return _result(False, 0, None, "empty")
        if len(lines) > max_entries:
            return _result(False, 0, None, "too_large")

        prev_hash = ""
        for idx, line in enumerate(lines, start=1):
            try:
                obj = json.loads(line)
            except (ValueError, RecursionError):
                return _result(False, idx - 1, idx, "parse_error")
            if not isinstance(obj, dict):
                return _result(False, idx - 1, idx, "parse_error")
            claimed = obj.get("prev_entry_sha256", None)
            if not isinstance(claimed, str):
                return _result(False, idx - 1, idx, "parse_error")
            if claimed != prev_hash:
                return _result(False, idx - 1, idx, "prev_mismatch")
            prev_hash = line_sha256(line)

        if expected_head is not None:
            exp = str(expected_head).strip().lower()
            if exp != prev_hash:
                return _result(False, len(lines), len(lines), "hash_mismatch")
        return _result(True, len(lines), None, "ok")
    except Exception:  # the contract: never raise on bad input
        return _result(False, 0, None, "parse_error")


def verify_chain_anchored(path: Union[str, Path, None], max_bytes: int = MAX_BYTES,
                          max_entries: int = MAX_ENTRIES) -> Dict[str, Any]:
    """:func:`verify_chain` plus the out-of-folder anchor (axoltek.agent.audit_anchor).

    Adds ``"anchored": bool`` (this computer recorded entries for this log). When anchored:
      * a deleted or emptied log is NOT "nothing yet": ``ok=False`` with reason ``missing``/``empty``
        and ``anchored=True`` (the GUI shows it as changed);
      * a log shorter than the anchored position, or different at it, fails with ``hash_mismatch``;
      * a changed anchor file fails with ``hash_mismatch``.
    Never raises.
    """
    try:
        p = resolve_decisions_path(path)
        limits = {}
        if max_bytes != MAX_BYTES:
            limits["max_bytes"] = max_bytes
        if max_entries != MAX_ENTRIES:
            limits["max_entries"] = max_entries
        res = dict(verify_chain(p, **limits))
        res["anchored"] = False
        if p is None:
            return res
        from axoltek.agent.audit_anchor import AnchorTampered, anchored_position
        try:
            pos = anchored_position(p.parent, "decisions", p.name)
        except AnchorTampered:
            out = _result(False, res.get("entries", 0), res.get("broken_at"), "hash_mismatch")
            out["anchored"] = True
            return out
        if not pos or pos["entries"] <= 0:
            return res
        res["anchored"] = True
        if not res["ok"]:
            return res
        lines, err = _read_entries(p, max_bytes)
        n = pos["entries"]
        if err or not lines or len(lines) < n or line_sha256(lines[n - 1]) != pos["head"]:
            out = _result(False, len(lines or []), min(n, len(lines or [])) or None, "hash_mismatch")
            out["anchored"] = True
            return out
        return res
    except Exception:
        out = _result(False, 0, None, "parse_error")
        out["anchored"] = False
        return out


def chain_head(path: Union[str, Path, None], max_bytes: int = MAX_BYTES) -> Optional[str]:
    """SHA-256 of the last entry (the value a later anchor should record), or None when unavailable."""
    try:
        p = resolve_decisions_path(path)
        if p is None:
            return None
        lines, err = _read_entries(p, max_bytes)
        if err or not lines:
            return None
        return line_sha256(lines[-1])
    except Exception:
        return None


def iter_entries_reversed(path: Union[str, Path, None], max_bytes: int = MAX_BYTES) -> List[Dict[str, Any]]:
    """Parsed entries newest-first (bad lines skipped). Bounded by ``max_bytes``; never raises."""
    try:
        p = resolve_decisions_path(path)
        if p is None:
            return []
        lines, err = _read_entries(p, max_bytes)
        if err or not lines:
            return []
        out: List[Dict[str, Any]] = []
        for ln in reversed(lines):
            try:
                obj = json.loads(ln)
            except (ValueError, RecursionError):
                continue
            if isinstance(obj, dict):
                out.append(obj)
        return out
    except Exception:
        return []


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m axoltek.agent.audit_chain",
        description="Check that the AI decision log (ai-decisions.jsonl) has not been altered.",
    )
    parser.add_argument("path", help="engagement folder or path to ai-decisions.jsonl")
    parser.add_argument("--expected-head", default=None,
                        help="SHA-256 of the last entry recorded elsewhere (detects tail edits)")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    res = verify_chain(args.path, expected_head=args.expected_head)
    res_out = dict(res)
    if res["ok"]:
        res_out["head"] = chain_head(args.path)
    sys.stdout.write(json.dumps(res_out, indent=2) + "\n")
    return 0 if res["ok"] else 1


if __name__ == "__main__":  # pragma: no cover - exercised through subprocess in tests
    sys.exit(main())
