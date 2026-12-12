# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""One entry point for the GUI's /home/import page."""
from __future__ import annotations

from typing import Dict

from . import bundle, import_common as ic
from . import import_flipper, import_irdb_csv, import_lirc, import_pronto, import_smartir

FORMATS = ("flipper", "pronto", "lirc", "irdb_csv", "climate_json")
# Who may be named as the source of a Flipper file (decides the licence column).
FLIPPER_SOURCES = ("user-import", "flipper-irdb", "flipper-fw")


def import_text(fmt: str, text, cls: str, name: str, source: str = "user-import", commit: str = "",
                path: str = "", cc0_verified: bool = False, licence_acknowledged: bool = False,
                room: str = "") -> Dict:
    """Parses untrusted text into validated IR profiles + a provenance / licence table."""
    if fmt not in FORMATS:
        raise ic.ImportError_("format must be one of " + ", ".join(FORMATS))
    name = ic.label(name or "Imported remote")
    if fmt == "flipper":
        if source not in FLIPPER_SOURCES:
            raise ic.ImportError_("source must be one of " + ", ".join(FLIPPER_SOURCES))
        prov = ic.provenance(source, path, commit, cc0_verified if source == "flipper-irdb" else None)
        res = import_flipper.parse(text, cls, name, prov, room)
    elif fmt == "pronto":
        res = import_pronto.parse(text, cls, name, ic.provenance("user-import", path), room)
    elif fmt == "lirc":
        res = import_lirc.parse(text, cls, name, ic.provenance("user-import", path), room)
    elif fmt == "irdb_csv":
        res = import_irdb_csv.parse(text, cls, name, licence_acknowledged, room)
    else:
        res = import_smartir.parse(text, cls, name, room)
    out = res.as_dict()
    out["provenance"] = bundle.provenance_rows(res.profiles)
    if fmt == "irdb_csv":
        out["licence_notice"] = ic.IRDB_LICENCE_NOTICE
    return out
