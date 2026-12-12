# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Smart Home Assist log rows and the report-model section built from them .

Rows live in <engagement>/assets/home-assist-log.jsonl (one JSON object per line). Kinds:
  tx_region_changed   old / new region (device record type "tx_region"); Medium when the new
                      region does not match the home country
  home_pairing        a pairing through the pairing gate (class, method); listed as home_pairings
  tx_gate_refusal     a refused transmit (reason, origin, transport): count only
  homefs              device storage state snapshot / a confirmed format
  time_unsynced       the device clock was not set (Low only when schedules exist; otherwise Info)

Every row passes raw_policy.sanitize_record() before it is written, so no raw timing can reach the
log or the report. Rows are built from device data (home_info, analysis records): nothing here
talks to the device.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import raw_policy

LOG_NAME = "home-assist-log.jsonl"
KINDS = ("tx_region_changed", "home_pairing", "tx_gate_refusal", "homefs", "time_unsynced")
_SAFE = re.compile(r"[^A-Za-z0-9 _.:/+\-()]")
MAX_ROWS = 5000


def _clean(v: Any, n: int = 80) -> Any:
    if isinstance(v, bool) or isinstance(v, (int, float)) or v is None:
        return v
    return _SAFE.sub("", str(v))[:n]


def log_path(engagement_dir: Path) -> Path:
    return Path(engagement_dir) / "assets" / LOG_NAME


def append_row(engagement_dir: Path, kind: str, fields: Dict[str, Any], now: Optional[float] = None) -> Dict[str, Any]:
    if kind not in KINDS:
        raise ValueError(f"unknown home-assist log kind: {kind}")
    row = raw_policy.sanitize_record(dict(fields))
    row = {k: _clean(v) for k, v in row.items() if not isinstance(v, (dict, list))}
    row["kind"] = kind
    row["logged_at"] = int(now if now is not None else time.time())
    p = log_path(engagement_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, sort_keys=True) + "\n")
    return row


def rows_from_device_records(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Device analysis records (analysis_get) -> log rows (tx_region / homefs record types)."""
    out = []
    for r in raw_policy.sanitize_records(records):
        t = r.get("type")
        if t == "tx_region":
            out.append({"kind": "tx_region_changed", "old_region": r.get("old_region"),
                        "new_region": r.get("new_region"), "source": r.get("source"), "epoch": r.get("epoch"),
                        "record_id": r.get("id")})
        elif t == "homefs":
            out.append({"kind": "homefs", "state": r.get("state"), "event": r.get("finding"), "record_id": r.get("id")})
    return out


def rows_from_home_info(info: Dict[str, Any]) -> List[Dict[str, Any]]:
    """home_info reply -> snapshot rows (homefs state, gate refusals, clock)."""
    out: List[Dict[str, Any]] = []
    hf = info.get("homefs") if isinstance(info.get("homefs"), dict) else {}
    vault = info.get("vault") if isinstance(info.get("vault"), dict) else {}
    out.append({"kind": "homefs", "state": hf.get("state"), "offset": hf.get("offset"),
                "layout_ok": hf.get("layout_ok"), "vault_store": vault.get("store")})
    gate = info.get("tx_gate") if isinstance(info.get("tx_gate"), dict) else {}
    if gate.get("refusals"):
        out.append({"kind": "tx_gate_refusal", "count": gate.get("refusals"), "reason": gate.get("last_reason"),
                    "origin": gate.get("last_origin"), "transport": gate.get("last_transport")})
    t = info.get("time") if isinstance(info.get("time"), dict) else {}
    if t and not t.get("synced"):
        out.append({"kind": "time_unsynced", "source": t.get("source")})
    return out


def load_rows(engagement_dir: Path, limit: int = MAX_ROWS) -> List[Dict[str, Any]]:
    p = log_path(engagement_dir)
    if not p.is_file():
        return []
    rows: List[Dict[str, Any]] = []
    for ln in p.read_text(encoding="utf-8-sig").splitlines()[-limit:]:
        try:
            r = json.loads(ln)
        except Exception:
            continue
        if isinstance(r, dict) and r.get("kind") in KINDS:
            rows.append(raw_policy.sanitize_record(r))
    return rows


def build_section(rows: List[Dict[str, Any]], home_country: str = "NZ") -> Dict[str, Any]:
    """The report model's "home_assist" section (always present; empty when no rows)."""
    region_changes = [r for r in rows if r.get("kind") == "tx_region_changed"]
    pairings = [r for r in rows if r.get("kind") == "home_pairing"]
    refusals = [r for r in rows if r.get("kind") == "tx_gate_refusal"]
    homefs = [r for r in rows if r.get("kind") == "homefs"]
    unsynced = [r for r in rows if r.get("kind") == "time_unsynced"]
    findings: List[Dict[str, Any]] = []
    if rows:   # only once the device's home data was seen (no rows = section stays empty)
        findings.append({
            "type": "ota_not_supported", "severity": "Info",
            "title": "Firmware updates are USB-only (no over-the-air update slot)",
            "detail": "The unused OTA slot became home storage (homefs). Updates need the USB cable, "
                      "which is a smaller attack surface than OTA.",
        })
    for r in region_changes:
        new = str(r.get("new_region") or "")
        findings.append({
            "type": "tx_region_changed",
            "severity": "Info" if new == home_country else "Medium",
            "title": f"Transmit region changed {r.get('old_region')} -> {new}",
            "detail": "Changed over USB serial with the typed region name and a press on the device."
                      + ("" if new == home_country else f" The region does not match the home country ({home_country})."),
        })
    if pairings:
        findings.append({"type": "home_pairings", "severity": "Info",
                         "title": f"{len(pairings)} appliance pairing(s) recorded", "detail": "See the pairing list."})
    if unsynced:
        findings.append({"type": "time_unsynced", "severity": "Info",
                         "title": "Device clock was not set when last checked",
                         "detail": "Use 'Sync device clock' in the app (Low once schedules exist)."})
    return {
        "region_changes": region_changes,
        "home_pairings": pairings,
        "tx_gate_refusals": sum(int(r.get("count") or 1) for r in refusals),
        "homefs": homefs[-1] if homefs else {},
        "time_unsynced": bool(unsynced),
        "findings": findings,
    }


def load_section(engagement_dir: Path, home_country: str = "NZ") -> Dict[str, Any]:
    return build_section(load_rows(engagement_dir), home_country)
