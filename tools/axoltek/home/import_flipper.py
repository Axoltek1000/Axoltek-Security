# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Flipper Zero ``.ir`` importer and exporter.

Reads "IR signals file" and "IR library file" (Version 1): ``name:``, ``type: parsed`` (protocol,
address, command as little-endian hex bytes) or ``type: raw`` (frequency, duty_cycle, data =
microsecond timings, mark first). Parsed entries are converted to the device's (protocol, bits,
data) form with ircodes.flipper_to_code, so the device re-synthesises the same air bits; raw
entries are packed (rawpack). Exports a profile back to a Flipper ``.ir`` file (taught codes).

Provenance must be supplied by the caller: "flipper-irdb" (CC0-1.0 only for files created at or
after commit 2319685, see bundle.py), "flipper-fw" (GPL-3.0: notice kept) or "user-import".
"""
from __future__ import annotations

from typing import Dict, List, Optional

from . import import_common as ic
from . import ircodes, rawpack, schema


def _le_bytes(value: str, field: str) -> int:
    parts = value.split()
    if not 1 <= len(parts) <= 4:
        raise ValueError(f"{field}: expected 1-4 hex bytes")
    try:
        bs = [int(p, 16) for p in parts]
    except ValueError:
        raise ValueError(f"{field}: not hex bytes")
    if any(b > 0xFF for b in bs):
        raise ValueError(f"{field}: bytes are 00-FF")
    v = 0
    for i, b in enumerate(bs):
        v |= b << (8 * i)
    return v


def parse_entries(text: str) -> List[Dict]:
    """The signal blocks of a .ir file as dicts of their fields (strict, size-capped)."""
    text = ic.check_size(text)
    lines = [ln.strip() for ln in text.splitlines()]
    if not lines or not lines[0].startswith("Filetype:") or "IR" not in lines[0]:
        raise ic.ImportError_("not a Flipper IR file (first line must be 'Filetype: IR ...')")
    entries: List[Dict] = []
    cur: Optional[Dict] = None
    for ln in lines[1:]:
        if not ln or ln.startswith("#"):
            continue
        if ":" not in ln:
            raise ic.ImportError_(f"malformed line: {ln[:40]}")
        k, v = ln.split(":", 1)
        k, v = k.strip().lower(), v.strip()
        if k == "version":
            if v != "1":
                raise ic.ImportError_("only Flipper IR file version 1 is supported")
            continue
        if k == "name":
            cur = {"name": v}
            entries.append(cur)
            continue
        if cur is None:
            raise ic.ImportError_("field before the first 'name:'")
        if k in cur:
            raise ic.ImportError_(f"duplicate field '{k}' in {cur['name'][:30]}")
        cur[k] = v
    return entries


def parse(text: str, cls: str, name: str, prov: Dict, room: str = "") -> ic.ImportResult:
    res = ic.ImportResult()
    entries = parse_entries(text)
    seen: Dict[str, int] = {}
    buttons = []
    for e in entries:
        try:
            typ = e.get("type")
            if typ == "parsed":
                code = ircodes.flipper_to_code(e.get("protocol", ""), _le_bytes(e.get("address", ""), "address"),
                                               _le_bytes(e.get("command", ""), "command"))
            elif typ == "raw":
                freq = int(e.get("frequency", "38000"))
                data = [int(x) for x in e.get("data", "").split()]
                if not data:
                    raise ValueError("raw entry without data")
                code = ic.raw_code(ircodes.normalize_raw(data), freq, cls)
            else:
                raise ValueError(f"unknown type '{typ}'")
        except (ValueError, ircodes.CodeError, rawpack.RawPackError) as ex:
            res.warnings.append(f"{e.get('name', '?')[:30]}: {ex}")
            res.skipped += 1
            continue
        key = ic.unique_key(e["name"], seen)
        buttons.append({"key": key, "label": ic.label(e["name"]), "code_kind": ic.kind_for(key), "code": code})
    ic.build_profiles(name, cls, buttons, prov, res, room)
    return res


def export(profile: Dict) -> str:
    """A profile -> Flipper "IR signals file" text (decoded keys as parsed when Flipper has the
    protocol, everything else as raw timings)."""
    errs = schema.validate_profile(profile)
    if errs:
        raise ValueError("; ".join(errs))
    out = ["Filetype: IR signals file", "Version: 1",
           f"# Exported by Axoltek ({profile.get('name', '')}); provenance: "
           f"{profile.get('provenance', {}).get('source', '?')} / {profile.get('provenance', {}).get('licence', '?')}"]
    if profile.get("provenance", {}).get("source") == "flipper-fw":
        out.append("# Contains Flipper Zero firmware IR assets: GPL-3.0-only (keep this notice).")
    default_carrier = profile.get("ir", {}).get("carrier_hz", 38000)
    for b in profile["buttons"]:
        code = b["code"]
        out.append("#")
        out.append("name: " + (b.get("label") or b["key"]))
        flip = ircodes.code_to_flipper(code) if "proto" in code else None
        if flip:
            p, a, c = flip
            out += ["type: parsed", f"protocol: {p}",
                    "address: " + " ".join("%02X" % ((a >> (8 * i)) & 0xFF) for i in range(4)),
                    "command: " + " ".join("%02X" % ((c >> (8 * i)) & 0xFF) for i in range(4))]
            continue
        if "raw_b64" in code:
            edges = rawpack.unpack(code["raw_b64"])
            carrier = code.get("carrier_hz", default_carrier)
        else:
            edges, carrier = decoded_to_edges(code)
        out += ["type: raw", f"frequency: {carrier}", "duty_cycle: 0.330000", "data: " + " ".join(map(str, edges))]
    return "\n".join(out) + "\n"


def decoded_to_edges(code: Dict):
    """One frame of a decoded code as timings (for formats without that protocol)."""
    from . import irframes   # local import: host frame synthesis lives with the frame helpers
    p = ircodes.canonical(code["proto"])
    return irframes.encode_frame(p, code["bits"], int(code["data"], 16)), ircodes.PROTOCOLS[p][2]
