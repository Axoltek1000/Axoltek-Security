# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""LIRC ``lircd.conf`` RAW importer.

Accepts ``begin remote ... begin raw_codes ... name KEY <timings> ... end raw_codes ... end remote``
(timings in microseconds, mark first). The remote's ``frequency`` is the carrier (default 38 kHz).
Remotes with decoded ``begin codes`` sections are skipped with a warning: their bit layout depends
on many header fields this importer does not reproduce; learn those keys on the device instead.
"""
from __future__ import annotations

from typing import Dict, List

from . import import_common as ic
from . import ircodes, rawpack


def parse(text: str, cls: str, name: str, prov: Dict, room: str = "") -> ic.ImportResult:
    text = ic.check_size(text)
    res = ic.ImportResult()
    tokens: List[str] = []
    for ln in text.splitlines():
        ln = ln.split("#", 1)[0].strip()
        if ln:
            tokens.append(ln)
    remotes = 0
    i = 0
    while i < len(tokens):
        if tokens[i].lower() != "begin remote":
            i += 1
            continue
        remotes += 1
        i += 1
        rname, freq, buttons, seen = f"{name} {remotes}" if remotes > 1 else name, 38000, [], {}
        in_raw = False
        cur_key, cur = None, []  # type: ignore[assignment]

        def flush():
            nonlocal cur_key, cur
            if cur_key is None:
                return
            try:
                code = ic.raw_code(ircodes.normalize_raw(cur), freq, cls)
                key = ic.unique_key(cur_key, seen)
                buttons.append({"key": key, "label": ic.label(cur_key), "code_kind": ic.kind_for(key), "code": code})
            except (ValueError, ircodes.CodeError, rawpack.RawPackError) as ex:
                res.warnings.append(f"{cur_key[:30]}: {ex}")
                res.skipped += 1
            cur_key, cur = None, []

        while i < len(tokens) and tokens[i].lower() != "end remote":
            t = tokens[i]
            low = t.lower()
            parts = t.split()
            if low == "begin raw_codes":
                in_raw = True
            elif low == "end raw_codes":
                flush()
                in_raw = False
            elif low == "begin codes":
                res.warnings.append(f"{rname}: decoded LIRC codes are not imported (learn them on the device)")
            elif not in_raw and parts[0].lower() == "name" and len(parts) > 1:
                rname = " ".join(parts[1:])
            elif not in_raw and parts[0].lower() == "frequency" and len(parts) == 2:
                try:
                    freq = int(parts[1])
                except ValueError:
                    res.warnings.append("bad frequency line")
            elif in_raw and parts[0].lower() == "name":
                flush()
                cur_key = " ".join(parts[1:]) or "key"
            elif in_raw:
                try:
                    cur += [int(x) for x in parts]
                except ValueError:
                    res.warnings.append(f"non-numeric timing in {str(cur_key)[:30]}")
                if len(cur) > 4096:
                    raise ic.ImportError_("raw code too long")
            i += 1
        flush()
        ic.build_profiles(rname, cls, buttons, prov, res, room)
        i += 1
    if remotes == 0:
        raise ic.ImportError_("no 'begin remote' block found")
    return res
