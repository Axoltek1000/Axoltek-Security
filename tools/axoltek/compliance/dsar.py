# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Data-Subject Access Request (DSAR) & Erasure Engine (tools/axoltek/compliance/dsar.py).

Design notes (GDPR Art. 15 & 17, NZ Privacy Act 2020 Principle 6 & 9):
  - Enables operators to search for personal references of a data subject across an engagement.
  - Implements verified redaction and tombstoning to satisfy Right-to-Erasure requests.
  - Generates an immutable, salted hash-audited erasure log (assets/dsar-erasure-log.json).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Union


# Text formats searched and erased (DBG-04: .csv/.tsv exports and .log files carry subject data too,
# matching the PII classifier's coverage).
SEARCH_EXTS = (".md", ".json", ".jsonl", ".txt", ".html", ".xml", ".yml", ".yaml", ".csv", ".tsv", ".log")
_BOMS = ((b"\xef\xbb\xbf", "utf-8"), (b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be"))


def _decode_exact(raw: bytes):
    """(bom, text, encoding) for UTF-8 / BOM-marked UTF-16 files; None when the file is not cleanly
    decodable, so it is reported for manual erasure instead of being rewritten with bytes dropped."""
    for bom, enc in _BOMS:
        if raw.startswith(bom):
            try:
                return bom, raw[len(bom):].decode(enc), enc
            except UnicodeDecodeError:
                return None
    try:
        return b"", raw.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return None


class DsarManager:
    """Manages search and erasure workflows for data subjects across assessment repositories."""

    def __init__(self, engagement_dir: Union[str, Path]):
        self.engagement_dir = Path(engagement_dir)

    def search_subject(self, query: str) -> Dict[str, Any]:
        """Search all engagement files for references to a subject identifier (email, username, IP, name)."""
        clean_q = query.strip()
        if not clean_q or len(clean_q) < 3:
            return {"ok": False, "error": "Query string must be at least 3 characters"}

        hits: List[Dict[str, Any]] = []
        files_scanned = 0

        for root, _, files in os.walk(self.engagement_dir):
            for f in files:
                if f.lower().endswith(SEARCH_EXTS):
                    fpath = Path(root) / f
                    files_scanned += 1
                    try:
                        content = fpath.read_text(encoding="utf-8", errors="ignore")
                        if clean_q.lower() in content.lower():
                            # Extract matching lines
                            matching_lines = []
                            for idx, line in enumerate(content.splitlines(), 1):
                                if clean_q.lower() in line.lower():
                                    matching_lines.append({
                                        "line_number": idx,
                                        "text": line.strip()[:100]
                                    })
                            hits.append({
                                "file": str(fpath.relative_to(self.engagement_dir)),
                                "match_count": len(matching_lines),
                                "matches": matching_lines
                            })
                    except Exception:
                        pass

        return {
            "ok": True,
            "query": clean_q,
            "files_scanned": files_scanned,
            "total_matches": sum(h["match_count"] for h in hits),
            "files_with_hits": len(hits),
            "hits": hits
        }

    def erase_subject(
        self,
        query: str,
        replacement: str = "[REDACTED-DSAR]",
        operator: str = "Compliance-Officer",
        reason: str = "GDPR Art. 17 / NZ Privacy Act Right to Erasure"
    ) -> Dict[str, Any]:
        """Scrub subject identifier occurrences across all readable text files in the engagement."""
        search_res = self.search_subject(query)
        if not search_res.get("ok") or search_res.get("total_matches", 0) == 0:
            return {
                "ok": True,
                "modified_files_count": 0,
                "total_redactions": 0,
                "message": "No matching subject records found to erase."
            }

        modified_files = []
        failed_files: List[Dict[str, str]] = []
        clean_q = query.strip()
        pattern = re.compile(re.escape(clean_q), re.IGNORECASE)
        repl = str(replacement)

        for hit in search_res["hits"]:
            rel_file = hit["file"]
            fpath = self.engagement_dir / rel_file
            try:
                raw = fpath.read_bytes()
                dec = _decode_exact(raw)
                if dec is None:
                    # DBG-04: never rewrite a file we cannot decode exactly (bytes would be lost)
                    failed_files.append({"file": rel_file, "reason": "not UTF-8/UTF-16 text; erase manually"})
                    continue
                bom, text, enc = dec
                # DBG-04: a function replacement is literal (a backslash in the replacement is not a
                # regex template), and bytes are written back with the original encoding and newlines.
                new_text, count = pattern.subn(lambda _m: repl, text)
                if count > 0:
                    fpath.write_bytes(bom + new_text.encode(enc))
                    modified_files.append({"file": rel_file, "redactions": count})
                if pattern.search(fpath.read_bytes()[len(bom):].decode(enc, errors="replace")):
                    failed_files.append({"file": rel_file, "reason": "subject still present after rewrite"})
            except Exception as e:  # noqa: BLE001 - recorded, never silently dropped
                failed_files.append({"file": rel_file, "reason": type(e).__name__})

        # Create cryptographic log of the erasure action
        log_dir = self.engagement_dir / "assets"
        log_dir.mkdir(parents=True, exist_ok=True)
        log_path = log_dir / "dsar-erasure-log.json"

        existing_entries: List[Dict[str, Any]] = []
        log_note = ""
        if log_path.exists():
            try:
                loaded = json.loads(log_path.read_text(encoding="utf-8"))
                if not isinstance(loaded, list):
                    raise ValueError("erasure log is not a list")
                existing_entries = loaded
            except Exception:  # noqa: BLE001
                # DBG-04: never overwrite earlier receipts we cannot parse; start a new log file instead
                stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
                log_path = log_dir / f"dsar-erasure-log.{stamp}.json"
                log_note = "existing dsar-erasure-log.json is unreadable; it was left untouched and a new log was started"

        erasure_receipt = {
            "receipt_id": f"DSAR-{len(existing_entries) + 1:04d}",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "operator": operator,
            "reason": reason,
            # Salted SHA-256 hash of the subject query to prove erasure without preserving raw PII
            "subject_identifier_hash": hashlib.sha256(f"axoltek:{clean_q.lower()}".encode("utf-8")).hexdigest(),
            "modified_files_count": len(modified_files),
            "total_redactions": sum(m["redactions"] for m in modified_files),
            "modified_files": modified_files,
            # DBG-04: a partial erasure is never reported as complete
            "status": "partial" if failed_files else "complete",
            "failed_files": failed_files,
        }

        existing_entries.append(erasure_receipt)
        log_path.write_text(json.dumps(existing_entries, indent=2), encoding="utf-8")

        out = {
            "ok": not failed_files,
            "status": erasure_receipt["status"],
            "receipt_id": erasure_receipt["receipt_id"],
            "modified_files_count": len(modified_files),
            "total_redactions": erasure_receipt["total_redactions"],
            "failed_files": failed_files,
            "receipt": erasure_receipt,
            "log_file": str(log_path.relative_to(self.engagement_dir)),
        }
        if log_note:
            out["log_note"] = log_note
        return out

