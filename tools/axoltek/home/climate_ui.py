# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Heat pump / AC remote requests (device v2.9.9): one validator for the device bridge and the GUI.

The "climate" RPC never sends. ``stage`` hands the device a full state for one installed heat pump remote and
``setup`` opens the set-up wizard (brand > model / protocol family > OFF test > save); the device shows the
screen and every send is a physical wheel press there. ``frame`` (bridge / acceptance tooling only, never the
browser) asks the device to BUILD the state bytes of a state without sending them.

State keys match the device's climate state: the set-point is 16-31 C (the device
then clamps it to the unit's own limits), the OFF timer is the unit's own (0-12 h) and there is no ON timer.
"""
from __future__ import annotations

import re
from typing import Any, Dict

from . import climate_catalog as cc

OPS = ("status", "list", "stage", "setup", "cancel", "frame")
MODES = ("auto", "cool", "heat", "dry", "fan_only")
FANS = ("auto", "low", "medium", "high", "max")
BOOL_KEYS = ("power", "swing_v", "swing_h", "quiet", "powerful", "econo")
MAX_OFF_TIMER_H = 12
_ID_RE = re.compile(r"[a-z0-9_]{1,32}")


def validate_state(st: Any) -> Dict[str, Any]:
    if not isinstance(st, dict) or not st:
        raise ValueError("state must be an object with at least one setting")
    out: Dict[str, Any] = {}
    for k, v in st.items():
        if k in BOOL_KEYS:
            if not isinstance(v, bool):
                raise ValueError(f"{k} must be true or false")
            out[k] = v
        elif k == "mode":
            if v not in MODES:
                raise ValueError("mode must be one of " + ", ".join(MODES))
            out[k] = v
        elif k == "fan":
            if v not in FANS:
                raise ValueError("fan must be one of " + ", ".join(FANS))
            out[k] = v
        elif k == "temp_c":
            if not isinstance(v, int) or isinstance(v, bool) or not cc.PRODUCT_MIN_C <= v <= cc.PRODUCT_MAX_C:
                raise ValueError(f"temp_c must be {cc.PRODUCT_MIN_C}-{cc.PRODUCT_MAX_C}")
            out[k] = v
        elif k == "off_timer_h":
            if not isinstance(v, int) or isinstance(v, bool) or not 0 <= v <= MAX_OFF_TIMER_H:
                raise ValueError(f"off_timer_h must be 0-{MAX_OFF_TIMER_H} (the unit's own OFF timer)")
            out[k] = v
        else:
            raise ValueError(f"unknown state key {k!r} (there is no ON timer or schedule)")
    return out


def validate_request(p: Any, allow_frame: bool = False) -> Dict[str, Any]:
    """The payload for the device (raises ValueError with a plain-language reason)."""
    p = p if isinstance(p, dict) else {}
    extra = set(p) - {"op", "id", "brand", "state", "protocol", "model"}
    if extra:
        raise ValueError("unexpected field(s): " + ", ".join(sorted(extra)))
    op = str(p.get("op") or "status").strip().lower()
    ops = OPS if allow_frame else tuple(o for o in OPS if o != "frame")
    if op not in ops:
        raise ValueError("op must be one of " + ", ".join(ops))
    out: Dict[str, Any] = {"op": op}
    brands = {e["brand"]: e for e in cc.entries()}
    if op in ("list", "setup") and p.get("brand"):
        b = str(p["brand"]).strip()
        if b not in brands:
            raise ValueError("unknown heat pump brand")
        if op == "setup" and brands[b]["no_engine"]:
            raise ValueError("this brand has no built-in codes: use Learn a remote or the OFF sweep")
        out["brand"] = b
    if op in ("stage", "status") and p.get("id") not in (None, ""):
        pid = str(p.get("id"))
        if not _ID_RE.fullmatch(pid):
            raise ValueError("id: lowercase letters, digits and _ only (max 32)")
        out["id"] = pid
    if op == "stage":
        if "id" not in out:
            raise ValueError("stage needs the id of an installed heat pump remote")
        out["state"] = validate_state(p.get("state"))
    if op == "frame":
        fams = {(c["protocol"], c["model"]) for e in cc.entries() for c in e["candidates"]}
        model = p.get("model", -1)
        if not isinstance(model, int) or isinstance(model, bool) or (p.get("protocol"), model) not in fams:
            raise ValueError("protocol / model is not a catalogue family")
        out.update(protocol=p["protocol"], model=model)
        if p.get("state") is not None:
            out["state"] = validate_state(p["state"])
    return out


def families(brand: str) -> list:
    """The set-up wizard's try order for one brand (catalogue data, nothing from the device)."""
    for e in cc.entries():
        if e["brand"] == brand:
            return [{"protocol": c["protocol"], "model": c["model"], "label": c["label"],
                     "temp_min": c["temp_min"], "temp_max": c["temp_max"], "features": c["features"],
                     "toggle": c["toggle"], "power_toggle": c["power_toggle"]} for c in e["candidates"]]
    raise ValueError("unknown heat pump brand")
