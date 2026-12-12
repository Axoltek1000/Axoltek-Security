# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Offline evidence-chain verifier for distributed collectors.

The guard (tools/runner/Invoke-SafeScan.ps1) writes evidence/evidence-manifest.jsonl as an
append-only, hash-chained log: each line is compact JSON whose `prevEntrySha256` equals the
SHA-256 of the PREVIOUS line's exact text (no trailing newline), and whose `seq` runs 1..N.
The first line (or the first line after a `chainRestart`) has prevEntrySha256 == "".

`auditor_pack.reverify_evidence_manifest` re-checks each referenced file's SHA-256 but NOT the
chain links. This module adds the full link + seq walk and (optionally) the per-file re-hash,
so the aggregator can prove a collector's chain is intact BEFORE merging it. Pure stdlib.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Union


def _sha256_text(text: str) -> str:
    """SHA-256 hex of a line's exact text, matching the guard's Get-TextSha256Hex (UTF-8, no newline)."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest().lower()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest().lower()


@dataclass
class ChainResult:
    """Outcome of verifying one collector's evidence chain."""
    intact: bool
    entry_count: int
    chain_head_sha256: Optional[str]  # sha256 of the last line's text (what a signed manifest pins)
    errors: List[str] = field(default_factory=list)
    file_errors: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "intact": self.intact,
            "entry_count": self.entry_count,
            "chain_head_sha256": self.chain_head_sha256,
            "errors": self.errors,
            "file_errors": self.file_errors,
        }


def verify_chain(
    manifest_path: Union[str, Path],
    engagement_root: Optional[Union[str, Path]] = None,
    check_files: bool = True,
) -> ChainResult:
    """Verify the hash-chain links and sequence of an evidence-manifest.jsonl.

    Args:
        manifest_path: path to evidence-manifest.jsonl.
        engagement_root: root the manifest's relative file paths resolve against (defaults to the
            parent of the manifest's `evidence/` dir). Needed only when check_files is True.
        check_files: also re-hash every referenced output file and compare to its recorded sha256.

    Returns:
        ChainResult. `intact` is True only when every link, every seq, and (if check_files) every
        referenced file verifies.
    """
    manifest_path = Path(manifest_path)
    errors: List[str] = []
    file_errors: List[Dict[str, Any]] = []

    if not manifest_path.exists():
        # An engagement that ran no active tasks legitimately has no manifest: empty but intact.
        return ChainResult(intact=True, entry_count=0, chain_head_sha256=None)

    if engagement_root is None:
        # manifest is <root>/evidence/evidence-manifest.jsonl
        engagement_root = manifest_path.parent.parent
    engagement_root = Path(engagement_root)

    # Read raw lines preserving exact text (strip only the trailing newline), matching the guard's
    # ReadAllLines + non-empty filter.
    raw_lines = manifest_path.read_text(encoding="utf-8").splitlines()
    lines = [ln for ln in raw_lines if ln.strip()]

    prev_text = ""
    last_text: Optional[str] = None

    for idx, line in enumerate(lines):
        try:
            entry = json.loads(line)
        except Exception as exc:
            errors.append(f"line {idx + 1}: not valid JSON ({exc})")
            # A corrupt line breaks every subsequent link; stop walking the chain here.
            return ChainResult(False, len(lines), None, errors, file_errors)

        # chainRestart marks a fresh chain (guard writes it only when the JSONL was missing): the
        # link resets to "" at that entry. Accept prev == "" there, and reset the running prev.
        is_restart = bool(entry.get("chainRestart"))
        expected_prev = "" if (idx == 0 or is_restart) else prev_text
        # The hash LINK is the real integrity property. prevEntrySha256 is the guard's field name.
        actual_prev = str(entry.get("prevEntrySha256", ""))
        if actual_prev != expected_prev:
            errors.append(
                f"line {idx + 1} (seq={entry.get('seq')}): broken link — prevEntrySha256="
                f"'{actual_prev[:12]}...' expected '{(expected_prev or '<empty>')[:12]}...'"
            )

        # seq is a convenience the current guard writes but older/legacy-import entries omit, so it
        # is OPTIONAL: checked only when present, where it must equal the 1-based line position
        # (the guard derives seq from the existing line count, so seq == position even across a
        # restart, which only ever occurs on line 1). A missing seq is never an error.
        seq = entry.get("seq")
        if seq is not None and seq != idx + 1:
            errors.append(f"line {idx + 1}: seq={seq} expected {idx + 1}")

        if check_files:
            _check_entry_files(entry, engagement_root, idx + 1, file_errors)

        prev_text = _sha256_text(line)
        last_text = line

    chain_head = _sha256_text(last_text) if last_text is not None else None
    intact = not errors and not file_errors
    return ChainResult(intact, len(lines), chain_head, errors, file_errors)


def _check_entry_files(
    entry: Dict[str, Any], root: Path, line_no: int, file_errors: List[Dict[str, Any]]
) -> None:
    """Re-hash every output file an entry references and record any mismatch/missing file."""
    refs: List[Dict[str, str]] = []
    # Primary file (guard writes `file` + `sha256`)
    if entry.get("file") and entry.get("sha256"):
        refs.append({"file": str(entry["file"]), "sha256": str(entry["sha256"])})
    # Additional outputs[] (nmap -oA etc.)
    for out in entry.get("outputs", []) or []:
        if isinstance(out, dict) and out.get("file") and out.get("sha256"):
            refs.append({"file": str(out["file"]), "sha256": str(out["sha256"])})

    for ref in refs:
        rel = ref["file"].lstrip("/\\")
        target = root / rel
        if not target.exists():
            file_errors.append({"line": line_no, "file": rel, "status": "MISSING"})
            continue
        actual = _sha256_file(target)
        if actual != ref["sha256"].lower():
            file_errors.append({
                "line": line_no, "file": rel, "status": "TAMPERED",
                "expected_sha256": ref["sha256"], "actual_sha256": actual,
            })


def chain_head_sha256(manifest_path: Union[str, Path]) -> Optional[str]:
    """Return the SHA-256 of the manifest's last line text (the value a bundle manifest pins)."""
    manifest_path = Path(manifest_path)
    if not manifest_path.exists():
        return None
    lines = [ln for ln in manifest_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        return None
    return _sha256_text(lines[-1])


if __name__ == "__main__":
    import argparse
    import sys

    ap = argparse.ArgumentParser(description="Verify an Axoltek evidence hash-chain.")
    ap.add_argument("manifest", help="path to evidence-manifest.jsonl")
    ap.add_argument("--root", help="engagement root for file paths (default: manifest's grandparent)")
    ap.add_argument("--no-files", action="store_true", help="skip per-file re-hash (links/seq only)")
    args = ap.parse_args()

    res = verify_chain(args.manifest, engagement_root=args.root, check_files=not args.no_files)
    print(json.dumps(res.to_dict(), indent=2))
    sys.exit(0 if res.intact else 1)
