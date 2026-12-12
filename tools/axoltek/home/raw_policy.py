# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Raw-timing persistence rules for captures that must never be stored or shared.

Raw timings of security / life-safety devices, of rolling or unverified codes and of IDs the user
has not claimed are NEVER persisted on the PC side: not in device storage uploads, bundles, logs, the report
JSON or any export. Only classification metadata survives (class, band, bit count, presses, a
hash of the timings as evidence). The device applies the same rule before anything is stored.

Every record that leaves a capture path towards storage or a report goes through sanitize_record().
"""
from __future__ import annotations

import copy
import hashlib
import json
from typing import Any, Dict, Iterable, List

from . import txgate

# Keys that may carry raw timings, raw frames or raw bit rows.
RAW_KEYS = frozenset({
    "raw", "raw_b64", "raw_edges_us", "pulses", "pulses_us", "pulsesUs", "edges", "edges_us", "timings",
    "timings_us", "sg_pulses", "ir_pulses", "frame_hex", "raw_hex", "bitrow", "bit_rows", "samples",
})
SECURITY_CLASSES = frozenset(txgate.BANNED_CLASSES) | {"smoke", "co_alarm", "interlink", "pendant"}
REPLAYABLE_CLASS = "FIXED"


def raw_allowed(record: Dict[str, Any]) -> bool:
    """True only for a claimed, non-security capture verified as a fixed code (or a plain IR code)."""
    cls = str(record.get("device_class") or record.get("class") or "").lower()
    if cls in SECURITY_CLASSES:
        return False
    if record.get("security") or record.get("life_safety"):
        return False
    if not record.get("claimed", False):
        return False
    transport = str(record.get("transport") or "").lower()
    if transport == "ir":
        return True
    return str(record.get("rf_class") or record.get("code") or "").upper() == REPLAYABLE_CLASS


def _timing_hash(value: Any) -> str:
    blob = json.dumps(value, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()[:16]


def _strip(obj: Any, hashes: List[str]) -> Any:
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k in RAW_KEYS:
                hashes.append(_timing_hash(v))
                continue
            out[k] = _strip(v, hashes)
        return out
    if isinstance(obj, list):
        return [_strip(v, hashes) for v in obj]
    return obj


def sanitize_record(record: Dict[str, Any]) -> Dict[str, Any]:
    """Copy of record without raw timings unless raw_allowed(); metadata and an evidence hash stay."""
    rec = copy.deepcopy(record) if isinstance(record, dict) else {}
    if raw_allowed(rec):
        return rec
    hashes: List[str] = []
    out = _strip(rec, hashes)
    if hashes:
        out["raw_withheld"] = True
        out.setdefault("timings_hash", hashes[0])
    return out


def sanitize_records(records: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [sanitize_record(r) for r in records if isinstance(r, dict)]


def tx_record_allowed(record: Dict[str, Any]) -> bool:
    """No transmit API may accept a record whose raw timings must not be kept (no TX by record id)."""
    return raw_allowed(record)
