# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Pronto Hex importer / exporter.

Input: one learned Pronto code (``0000 ...``) per line, optionally prefixed by a key name and a
colon (``Power: 0000 006D 0022 0002 ...``). Only learned codes (type 0000) are accepted.
"""
from __future__ import annotations

import re
from typing import Dict

from . import import_common as ic
from . import ircodes, rawpack

_LINE = re.compile(r"^(?:(?P<name>[^:]{1,40}):)?\s*(?P<code>(?:[0-9A-Fa-f]{4}\s+){5,}[0-9A-Fa-f]{4})\s*$")


def parse(text: str, cls: str, name: str, prov: Dict, room: str = "") -> ic.ImportResult:
    text = ic.check_size(text)
    res = ic.ImportResult()
    seen: Dict[str, int] = {}
    buttons = []
    n = 0
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        m = _LINE.match(ln)
        if not m:
            res.warnings.append(f"not a Pronto line: {ln[:30]}")
            res.skipped += 1
            continue
        n += 1
        key_name = (m.group("name") or f"button {n}").strip()
        try:
            edges, carrier = ircodes.pronto_to_edges(m.group("code"))
            code = ic.raw_code(edges, carrier, cls)
        except (ValueError, ircodes.CodeError, rawpack.RawPackError) as ex:
            res.warnings.append(f"{key_name[:30]}: {ex}")
            res.skipped += 1
            continue
        key = ic.unique_key(key_name, seen)
        buttons.append({"key": key, "label": ic.label(key_name), "code_kind": ic.kind_for(key), "code": code})
    if n == 0:
        raise ic.ImportError_("no Pronto codes found")
    ic.build_profiles(name, cls, buttons, prov, res, room)
    return res


def export(profile: Dict) -> str:
    from .import_flipper import decoded_to_edges
    out = []
    for b in profile["buttons"]:
        c = b["code"]
        if "raw_b64" in c:
            edges, carrier = rawpack.unpack(c["raw_b64"]), c.get("carrier_hz", 38000)
        else:
            edges, carrier = decoded_to_edges(c)
        out.append(f"{b.get('label') or b['key']}: {ircodes.edges_to_pronto(edges, carrier)}")
    return "\n".join(out) + "\n"
