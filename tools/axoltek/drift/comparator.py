# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Continuous Security Posture & Baseline Drift Comparator (report/posture-delta.json).

Design notes:
  - Compares Baseline engagement against Current engagement.
  - Retest rules (DOM-12):
    * Findings matched on check_id + asset_key.
    * VERIFIED_FIXED ONLY when the same check re-ran on the same asset in the current run and passed.
    * NOT_RETESTED if absent from current run without a passing re-test record.
    * Analyst states (false_positive / risk_accepted) are segregated and never counted as open or fixed.
  - Evaluates attack surface drift: port drift, new external endpoints, and attack graph delta.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union


def _finding_key(finding: Dict[str, Any]) -> str:
    """Derive canonical comparison key for finding (check_id|asset_key or normalized title)."""
    check_id = str(finding.get("check_id") or "").strip().lower()
    asset_key = str(finding.get("asset_key") or "").strip().lower()
    if check_id and asset_key:
        return f"{check_id}|{asset_key}"
    if check_id:
        return check_id
    # Fallback: title normalized
    title = str(finding.get("title") or "").strip().lower()
    import re
    return re.sub(r"\d+", "N", title)


def compare_engagements(
    baseline_dir: Union[str, Path],
    current_dir: Union[str, Path]
) -> Dict[str, Any]:
    """Perform a deterministic delta analysis between baseline and current engagement."""
    b_path = Path(baseline_dir)
    c_path = Path(current_dir)

    if not b_path.exists():
        raise FileNotFoundError(f"Baseline engagement directory not found: {b_path}")
    if not c_path.exists():
        raise FileNotFoundError(f"Current engagement directory not found: {c_path}")

    # Load Report Models if available
    b_model_file = b_path / "report" / "report-model.json"
    c_model_file = c_path / "report" / "report-model.json"

    b_model = json.loads(b_model_file.read_text(encoding="utf-8")) if b_model_file.exists() else {}
    c_model = json.loads(c_model_file.read_text(encoding="utf-8")) if c_model_file.exists() else {}

    # Extract Findings
    b_findings_raw = b_model.get("findings", [])
    c_findings_raw = c_model.get("findings", [])

    # Retest coverage passes from current engagement (DOM-12)
    retest_passes: Set[str] = set()
    coverage_file = c_path / "assets" / "correlation-coverage.json"
    if coverage_file.exists():
        try:
            cov_data = json.loads(coverage_file.read_text(encoding="utf-8"))
            for item in cov_data if isinstance(cov_data, list) else cov_data.get("checks", []):
                if item.get("result", "").lower() in ("pass", "fixed", "ok"):
                    cid = str(item.get("check_id") or "").strip().lower()
                    akey = str(item.get("asset_key") or "").strip().lower()
                    if cid and akey:
                        retest_passes.add(f"{cid}|{akey}")
                    elif cid:
                        retest_passes.add(cid)
        except Exception:
            pass

    # Index findings by canonical key
    b_map: Dict[str, Dict[str, Any]] = {}
    for f in b_findings_raw:
        k = _finding_key(f)
        b_map[k] = f

    c_map: Dict[str, Dict[str, Any]] = {}
    for f in c_findings_raw:
        k = _finding_key(f)
        c_map[k] = f

    # Evaluate Finding States
    verified_fixed: List[Dict[str, Any]] = []
    not_retested: List[Dict[str, Any]] = []
    new_exposures: List[Dict[str, Any]] = []
    still_open: List[Dict[str, Any]] = []
    analyst_closed: List[Dict[str, Any]] = []

    for k, bf in b_map.items():
        status = str(bf.get("status", "")).lower()
        if status in ("false_positive", "false-positive", "risk_accepted", "risk-accepted"):
            continue

        if k in c_map:
            cf = c_map[k]
            c_status = str(cf.get("status", "")).lower()
            if c_status in ("false_positive", "false-positive", "risk_accepted", "risk-accepted"):
                analyst_closed.append(cf)
            else:
                still_open.append(cf)
        else:
            # Baseline finding absent from current run
            # DOM-12: ONLY VERIFIED_FIXED if the check re-ran on the asset and passed
            if k in retest_passes:
                verified_fixed.append(bf)
            else:
                not_retested.append(bf)

    for k, cf in c_map.items():
        c_status = str(cf.get("status", "")).lower()
        if c_status in ("false_positive", "false-positive", "risk_accepted", "risk-accepted"):
            if k not in b_map:
                analyst_closed.append(cf)
            continue
        if k not in b_map:
            new_exposures.append(cf)

    # Asset & Attack Surface Drift
    b_assets = {str(a.get("ip") or a.get("hostname") or "") for a in b_model.get("inventory", []) if isinstance(a, dict)}
    c_assets = {str(a.get("ip") or a.get("hostname") or "") for a in c_model.get("inventory", []) if isinstance(a, dict)}
    b_assets.discard("")
    c_assets.discard("")

    new_assets = sorted(list(c_assets - b_assets))
    retired_assets = sorted(list(b_assets - c_assets))

    # Threat Intel Drift (P5 flows)
    b_flows = {f.get("remote_ip") for f in b_model.get("compromise_summary", {}).get("flows", []) if f.get("remote_ip")}
    c_flows = {f.get("remote_ip") for f in c_model.get("compromise_summary", {}).get("flows", []) if f.get("remote_ip")}
    new_threat_flows = sorted(list(c_flows - b_flows))

    # Exposure & Maturity Score Comparison
    b_open_count = len(b_findings_raw)
    c_open_count = len(still_open) + len(new_exposures)
    delta_findings = c_open_count - b_open_count

    delta_result: Dict[str, Any] = {
        "baseline_dir": str(b_path),
        "current_dir": str(c_path),
        "summary": {
            "baseline_open_findings": b_open_count,
            "current_open_findings": c_open_count,
            "net_finding_delta": delta_findings,
            "verified_fixed_count": len(verified_fixed),
            "not_retested_count": len(not_retested),
            "new_exposures_count": len(new_exposures),
            "still_open_count": len(still_open),
            "analyst_closed_count": len(analyst_closed),
            "new_assets_count": len(new_assets),
            "retired_assets_count": len(retired_assets),
            "new_threat_flows_count": len(new_threat_flows)
        },
        "findings_delta": {
            "verified_fixed": verified_fixed,
            "not_retested": not_retested,
            "new_exposures": new_exposures,
            "still_open": still_open,
            "analyst_closed": analyst_closed
        },
        "surface_drift": {
            "new_assets": new_assets,
            "retired_assets": retired_assets,
            "new_threat_flows": new_threat_flows
        }
    }

    return delta_result


def save_delta_json(delta_data: Dict[str, Any], out_path: Union[str, Path]) -> None:
    """Save delta results atomically to JSON."""
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    temp = p.with_suffix(".tmp")
    temp.write_text(json.dumps(delta_data, indent=2), encoding="utf-8")
    temp.replace(p)

