# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Automated Retention Enforcement and Cryptographic Destruction (tools/axoltek/compliance/retention.py).

Design notes (GDPR Art. 17, NZ Privacy Act Principle 9):
  - Automates purge and archiving of engagements past their `destroyBy` timestamp.
  - Generates verifiable cryptographic tombstone receipts (`retention-destruction-record.json`).
  - Purges sensitive raw network dumps, unmasked credentials, and ephemeral capture artifacts.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

DEFAULT_RETENTION_DAYS = 90


def _parse_iso(ts_str: str) -> Optional[datetime]:
    """Parse ISO 8601 string to timezone-aware datetime."""
    if not ts_str:
        return None
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def check_engagement_expiry(
    engagement_dir: Union[str, Path],
    now_utc: Optional[datetime] = None
) -> Dict[str, Any]:
    """Evaluate whether an engagement directory has exceeded its retention policy."""
    eng = Path(engagement_dir)
    scope_path = eng / "scope.json"
    now = now_utc or datetime.now(timezone.utc)

    if not eng.is_dir():
        return {"valid": False, "error": f"Directory not found: {eng}"}

    scope_data: Dict[str, Any] = {}
    if scope_path.exists():
        try:
            scope_data = json.loads(scope_path.read_text(encoding="utf-8"))
        except Exception:
            pass

    retention_cfg = scope_data.get("retention", {})
    destroy_by_str = retention_cfg.get("destroyBy") or scope_data.get("destroyBy")
    retention_days = retention_cfg.get("retentionDays") or DEFAULT_RETENTION_DAYS

    # Determine destruction target date
    destroy_by: Optional[datetime] = _parse_iso(destroy_by_str) if destroy_by_str else None

    # Fallback: engagement start timestamp + retentionDays
    if not destroy_by:
        start_str = scope_data.get("createdAt") or scope_data.get("startDate")
        start_dt = _parse_iso(start_str)
        if not start_dt:
            # Fallback to filesystem directory mtime
            start_dt = datetime.fromtimestamp(eng.stat().st_mtime, tz=timezone.utc)
        destroy_by = start_dt + timedelta(days=int(retention_days))

    is_expired = now >= destroy_by
    days_remaining = (destroy_by - now).total_seconds() / 86400.0

    return {
        "valid": True,
        "engagement_dir": str(eng),
        "engagement_id": scope_data.get("engagementId", eng.name),
        "destroy_by": destroy_by.isoformat(),
        "is_expired": is_expired,
        "days_remaining": round(days_remaining, 1),
        "has_destruction_record": (eng / "retention-destruction-record.json").exists()
    }


def purge_engagement(
    engagement_dir: Union[str, Path],
    dry_run: bool = False,
    operator: str = "Axoltek-Retention-Engine"
) -> Dict[str, Any]:
    """Execute retention purge for an expired engagement folder, generating a cryptographic tombstone."""
    eng = Path(engagement_dir)
    check = check_engagement_expiry(eng)
    if not check.get("valid"):
        return {"ok": False, "error": check.get("error")}

    if not check.get("is_expired") and not check.get("has_destruction_record"):
        return {
            "ok": False,
            "error": f"Engagement {check['engagement_id']} is not expired ({check['days_remaining']} days remaining)."
        }

    evidence_dir = eng / "evidence"
    assets_dir = eng / "assets"
    purged_items: List[str] = []
    retained_hashes: Dict[str, str] = {}

    # Target sensitive ephemeral files to purge
    # Raw dumps, pcap, packet logs, unmasked tokens
    purge_patterns = ["*.pcap", "*.cap", "*.dmp", "*unmasked*", "*.raw"]

    # DBG-06: purge recursively in evidence/ AND assets/ (tools write into evidence/<sub>/ folders),
    # and record any file that could not be removed instead of claiming a clean purge.
    purge_failures: List[Dict[str, str]] = []
    seen: set = set()
    for base in (evidence_dir, assets_dir):
        if not base.exists():
            continue
        for pat in purge_patterns:
            for p in sorted(base.rglob(pat)):
                if not p.is_file() or p in seen:
                    continue
                seen.add(p)
                rel = p.relative_to(eng).as_posix()
                if dry_run:
                    purged_items.append(rel)
                    continue
                try:
                    p.unlink()
                    purged_items.append(rel)
                except FileNotFoundError:
                    purged_items.append(rel)
                except OSError as exc:
                    purge_failures.append({"file": rel, "reason": type(exc).__name__})

    # Calculate SHA-256 hashes of retained governance records (reports, manifests)
    for target in [eng / "report" / "posture-report.html", eng / "evidence" / "evidence-manifest.jsonl", eng / "scope.json"]:
        if target.exists():
            h = hashlib.sha256(target.read_bytes()).hexdigest()
            retained_hashes[target.relative_to(eng).as_posix()] = h

    # Cryptographic destruction record
    destruction_record = {
        "schema": "axoltek.retention-tombstone/1",
        "destroyed_at": datetime.now(timezone.utc).isoformat(),
        "engagement_id": check["engagement_id"],
        "policy_destroy_by": check["destroy_by"],
        "operator": operator,
        "purged_files_count": len(purged_items),
        "purged_files": purged_items,
        "purge_failures": purge_failures,
        "retained_governance_hashes": retained_hashes,
        "tombstone_signature": hashlib.sha256(
            f"{check['engagement_id']}:{check['destroy_by']}:{len(purged_items)}".encode("utf-8")
        ).hexdigest()
    }

    tombstone_path = eng / "retention-destruction-record.json"
    if not dry_run:
        tombstone_path.write_text(json.dumps(destruction_record, indent=2), encoding="utf-8")

    return {
        "ok": not purge_failures,
        "dry_run": dry_run,
        "engagement_id": check["engagement_id"],
        "purged_files_count": len(purged_items),
        "purged_files": purged_items,
        "purge_failures": purge_failures,
        "tombstone": destruction_record
    }


def enforce_retention_all(
    engagements_root: Union[str, Path],
    dry_run: bool = False
) -> List[Dict[str, Any]]:
    """Scan root engagements folder and enforce retention on all expired directories."""
    root = Path(engagements_root)
    results = []
    if not root.exists():
        return results

    for item in root.iterdir():
        if item.is_dir() and (item / "scope.json").exists():
            check = check_engagement_expiry(item)
            if check.get("is_expired"):
                res = purge_engagement(item, dry_run=dry_run)
                results.append(res)
    return results
