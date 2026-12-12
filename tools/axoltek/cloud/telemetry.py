# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Shared contract writer for <engagement>/findings/telemetry-prereqs.json (roadmap D-0).

Two producers write this file: Invoke-ExpandedDiscovery.ps1 (host / AD / Linux checks) and the
cloud collectors (CloudTrail, Azure diagnostic settings). Each producer MERGES: it replaces only
checks whose id it emits and keeps everyone else's, so run order does not matter. A
"not_assessed" entry never overwrites a real "pass"/"fail" from another producer.

Contract: {"generated_at": iso, "synthetic": bool, "checks": [{"id","domain","description","status",
"evidence","synthetic"[,"applicable"]}]}
status is one of pass | fail | not_assessed.

Provenance is stamped PER CHECK ("synthetic": true for demo data). The file-level "synthetic" flag
is kept for older readers and is true when ANY check is synthetic, so a demo merge can never make
real checks look synthetic-free (or vice versa) just because it was the last writer. A synthetic
check never replaces a real one; a real check always replaces a synthetic one. Checks written
before per-check stamps existed inherit the file-level flag of the file they were read from.

"applicable": false marks a role-scoped check that does not apply to the assessed host (for
example a domain-controller audit subcategory on a member server). Its status stays
"not_assessed" (never a pass); readers exclude it from the domain roll-up.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple

VALID_STATUS = ("pass", "fail", "not_assessed")
CONTRACT_PATH = Path("findings") / "telemetry-prereqs.json"


def _truthy(value: Any) -> bool:
    return value is True or str(value).strip().lower() == "true"


def _stamped_synthetic(obj: Dict[str, Any]) -> bool:
    """Same rule as the report reader: synthetic, demo_mode or demoMode true."""
    return _truthy(obj.get("synthetic")) or _truthy(obj.get("demo_mode")) or _truthy(obj.get("demoMode"))


def _load_doc(engagement_dir: str) -> Tuple[List[Dict[str, Any]], bool, bool]:
    """(checks, file_synthetic, file_demo). file_demo = a whole-file demo_mode/demoMode stamp."""
    p = Path(engagement_dir) / CONTRACT_PATH
    try:
        data = json.loads(p.read_text(encoding="utf-8-sig"))
    except Exception:
        return [], False, False
    if not isinstance(data, dict):
        return [], False, False
    checks = data.get("checks")
    file_demo = _truthy(data.get("demo_mode")) or _truthy(data.get("demoMode"))
    return ([c for c in (checks or []) if isinstance(c, dict) and c.get("id")],
            _stamped_synthetic(data), file_demo)


def _check_synthetic(c: Dict[str, Any], file_syn: bool, file_demo: bool) -> bool:
    """Per-check provenance. Any per-check stamp counts; a missing/null ``synthetic`` stamp inherits
    the file flag; a whole-file demo_mode/demoMode stamp makes every check synthetic."""
    return file_demo or _stamped_synthetic(c) or (c.get("synthetic") is None and file_syn)


def load_checks(engagement_dir: str) -> List[Dict[str, Any]]:
    """Checks with a per-check ``synthetic`` stamp (legacy checks inherit the file-level flag)."""
    checks, file_syn, file_demo = _load_doc(engagement_dir)
    out = []
    for c in checks:
        c = dict(c)
        c["synthetic"] = _check_synthetic(c, file_syn, file_demo)
        out.append(c)
    return out


def _normalise(c: Dict[str, Any], synthetic: bool) -> Dict[str, Any]:
    st = str(c.get("status", "not_assessed"))
    out = {"id": str(c["id"]), "domain": str(c.get("domain", "")), "description": str(c.get("description", "")),
           "status": st if st in VALID_STATUS else "not_assessed", "evidence": str(c.get("evidence", ""))[:500],
           "synthetic": bool(synthetic)}
    if c.get("applicable") is False or str(c.get("applicable", "")).strip().lower() == "false":
        out["applicable"] = False
    return out


def merge_checks(engagement_dir: str, new_checks: Iterable[Dict[str, Any]], *, synthetic: bool = False) -> str:
    """Merge `new_checks` into the contract file and return its path."""
    existing = {c["id"]: c for c in load_checks(engagement_dir)}
    for c in new_checks:
        if not isinstance(c, dict) or not c.get("id"):
            continue
        c = _normalise(c, bool(synthetic) or _stamped_synthetic(c))
        prev = existing.get(c["id"])
        if prev:
            prev_syn = _truthy(prev.get("synthetic"))
            if c["synthetic"] and not prev_syn:
                continue  # demo data never replaces a real measurement (or a real not_assessed)
            if (c["synthetic"] == prev_syn and c["status"] == "not_assessed"
                    and prev.get("status") in ("pass", "fail")):
                continue
        existing[c["id"]] = c
    out = Path(engagement_dir) / CONTRACT_PATH
    out.parent.mkdir(parents=True, exist_ok=True)
    checks = sorted(existing.values(), key=lambda c: (c.get("domain", ""), c["id"]))
    doc = {"schema": "axoltek.telemetry-prereqs/1",
           "generated_at": datetime.now(timezone.utc).isoformat(),
           "synthetic": any(_truthy(c.get("synthetic")) for c in checks),
           "checks": checks}
    tmp = out.with_name(out.name + f".tmp-{os.getpid()}")
    tmp.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, out)
    return str(out)
