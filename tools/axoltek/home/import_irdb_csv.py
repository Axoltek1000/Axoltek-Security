# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""IRDB CSV importer: LOCAL USER IMPORT ONLY.

The IRDB (probonopd) data is under its own restrictive licence. Axoltek never fetches, bundles or
shares it: the user supplies a file they obtained themselves, the GUI shows IRDB_LICENCE_NOTICE
first and this importer refuses to run unless that notice was acknowledged. Every profile it makes
has provenance "irdb-local" and bundle.py strips such profiles from every shared / exported bundle.

CSV columns: functionname,protocol,device,subdevice,function. Supported protocols map onto the
device encoders (NEC1 / NECx2 / Sony12/15/20 / RC5 / RC6 / JVC); others are skipped.
"""
from __future__ import annotations

import csv
import io
from typing import Dict

from . import import_common as ic
from . import ircodes

LICENCE_NOTICE = ic.IRDB_LICENCE_NOTICE


def _code(proto: str, device: int, sub: int, fn: int) -> Dict:
    p = proto.strip().lower()
    if p in ("nec1", "nec"):
        addr = device if sub in (-1, ((~device) & 0xFF)) else (device | (sub << 8))
        name, bits, data = ircodes.encode("NEC", addr, fn)
    elif p in ("necx1", "necx2"):
        if sub not in (-1, device):
            raise ircodes.CodeError("NECx with a different subdevice is not supported")
        name, bits, data = ircodes.encode("Samsung32", device, fn)
    elif p in ("sony12", "sony15", "sony20"):
        nb = int(p[4:])
        addr = device if sub < 0 or nb == 12 else (device | (sub << (5 if nb == 15 else 8)))
        name, bits, data = ircodes.encode("Sony", addr if nb != 15 else device, fn, nb)
    elif p == "rc5":
        name, bits, data = ircodes.encode("RC5", device, fn)
    elif p == "rc6":
        name, bits, data = ircodes.encode("RC6", device, fn)
    elif p == "jvc":
        name, bits, data = ircodes.encode("JVC", device, fn)
    else:
        raise ircodes.CodeError(f"IRDB protocol '{proto}' is not supported")
    return {"proto": name, "bits": bits, "data": "0x%X" % data}


def parse(text: str, cls: str, name: str, licence_acknowledged: bool, room: str = "") -> ic.ImportResult:
    if not licence_acknowledged:
        raise ic.ImportError_("show and acknowledge the IRDB licence notice first (local use only)")
    text = ic.check_size(text)
    res = ic.ImportResult()
    rows = list(csv.reader(io.StringIO(text)))
    if not rows or [h.strip().lower() for h in rows[0]][:5] != ["functionname", "protocol", "device", "subdevice", "function"]:
        raise ic.ImportError_("not an IRDB CSV (header functionname,protocol,device,subdevice,function)")
    seen: Dict[str, int] = {}
    buttons = []
    for r in rows[1:]:
        if len(r) < 5 or not r[0].strip():
            continue
        try:
            code = _code(r[1], int(r[2]), int(r[3]), int(r[4]))
        except (ValueError, ircodes.CodeError) as ex:
            res.warnings.append(f"{r[0][:30]}: {ex}")
            res.skipped += 1
            continue
        key = ic.unique_key(r[0], seen)
        buttons.append({"key": key, "label": ic.label(r[0]), "code_kind": ic.kind_for(key), "code": code})
    ic.build_profiles(name, cls, buttons, ic.provenance("irdb-local"), res, room)
    return res
