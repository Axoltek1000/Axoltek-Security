# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Shared helpers for the code-database importers.

Every importer treats its input as untrusted: size-capped, strictly parsed, and its output is
validated with schema.validate_profile before anybody can install it. Importers only ever produce
IR profiles (never sub-GHz or any radio transport) and always record provenance.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from . import rawpack, schema, txgate

MAX_INPUT_BYTES = 512 * 1024
MAX_PROFILES_PER_IMPORT = 50

# Licence per provenance source (design 4.6). The display text never uses a third-party project
# name where its licence forbids that for derivatives (the MIT climate JSON files).
SOURCE_LICENCE = {
    "flipper-irdb": "CC0-1.0",           # only for files created at/after commit 2319685 (bundle.py)
    "flipper-fw": "GPL-3.0-only",        # Flipper firmware tv.ir / audio.ir / projector.ir / ac.ir
    "smartir": "MIT",                    # community climate JSON (name restriction: not shown)
    "irdb-local": "IRDB licence (local use only)",
    "learned": "owner",
    "builtin": "Apache-2.0",
    "host-gen": "Apache-2.0",
    "axoltek-climate": "Apache-2.0",
    "user-import": "user-supplied file",
    "ha-irp": "MIT",                     # v2.9.8 R1: Home Assistant infrared-protocols code tables
}

IRDB_LICENCE_NOTICE = (
    "IRDB (probonopd) code files are under their own restrictive licence. Axoltek never downloads, "
    "bundles or shares them: you may import a file you obtained yourself for use on your own "
    "devices only, and profiles made from it are left out of every exported or shared bundle.")


class ImportError_(ValueError):
    """Input that cannot be imported at all (too big, wrong format, licence not acknowledged)."""


@dataclass
class ImportResult:
    profiles: List[Dict] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    skipped: int = 0

    def as_dict(self) -> Dict:
        return {"profiles": self.profiles, "warnings": self.warnings, "skipped": self.skipped}


def check_size(text) -> str:
    if isinstance(text, (bytes, bytearray)):
        if len(text) > MAX_INPUT_BYTES:
            raise ImportError_(f"file larger than {MAX_INPUT_BYTES // 1024} KB")
        try:
            text = bytes(text).decode("utf-8")
        except UnicodeDecodeError:
            raise ImportError_("file is not UTF-8 text")
    if not isinstance(text, str):
        raise ImportError_("expected text")
    if len(text.encode("utf-8")) > MAX_INPUT_BYTES:
        raise ImportError_(f"file larger than {MAX_INPUT_BYTES // 1024} KB")
    return text


def slug(s: str, limit: int) -> str:
    out = re.sub(r"[^a-z0-9]+", "_", str(s).lower()).strip("_")
    return (out or "key")[:limit].strip("_") or "key"


def label(s: str) -> str:
    t = "".join(ch for ch in str(s) if 0x20 <= ord(ch) < 0x7F).strip()
    return (t or "Key")[:schema.MAX_LABEL]


def raw_code(edges: List[int], carrier: int, cls: str) -> Dict:
    limit = schema.MAX_EDGES_CLIMATE if cls == "climate" else schema.MAX_EDGES_OTHER
    if not edges:
        raise ValueError("empty raw code")
    if len(edges) > limit:
        raise ValueError(f"raw code has {len(edges)} edges (limit {limit} for class '{cls}')")
    c = max(schema.CARRIER_MIN_HZ, min(schema.CARRIER_MAX_HZ, int(carrier or 38000)))
    return {"raw_b64": rawpack.pack(edges), "raw_edges": len(edges), "carrier_hz": c}


def kind_for(key: str) -> str:
    k = key.lower()
    if k in ("off", "power_off", "poweroff") or k.endswith("_off"):
        return "discrete_off"
    if k in ("on", "power_on", "poweron") or k.endswith("_on"):
        return "discrete_on"
    if k in ("power", "power_toggle"):
        return "toggle"
    return "other"


def build_profiles(name: str, cls: str, buttons: List[Dict], provenance: Dict, result: ImportResult,
                   room: str = "") -> None:
    """Splits `buttons` into schema-valid IR profiles of <= 64 buttons and appends them to result."""
    if cls in txgate.BANNED_CLASSES:
        raise ImportError_(f"class '{cls}' is a security / access class: rejected at import")
    if cls not in schema.CLASSES:
        raise ImportError_(f"class '{cls}' is not an appliance class")
    if not buttons:
        result.warnings.append(f"{name}: no usable codes")
        return
    base = slug(name, 26)
    parts = [buttons[i:i + schema.MAX_BUTTONS] for i in range(0, len(buttons), schema.MAX_BUTTONS)]
    for n, part in enumerate(parts, 1):
        if len(result.profiles) >= MAX_PROFILES_PER_IMPORT:
            result.warnings.append(f"more than {MAX_PROFILES_PER_IMPORT} profiles: the rest was skipped")
            return
        pid = base if len(parts) == 1 else f"{base}_{n}"[:schema.MAX_ID]
        pname = label(name if len(parts) == 1 else f"{name} ({n})")
        carriers = [b["code"].get("carrier_hz") for b in part if b["code"].get("carrier_hz")]
        prof = {"schema": 1, "id": pid, "name": pname, "class": cls, "transport": "ir",
                "ir": {"carrier_hz": carriers[0] if carriers else 38000, "repeat": 1, "aim_variant": 0},
                "buttons": part,
                "safety": {"unattended_on": False, "max_on_min": 0, "verified_on_owner_hw": False},
                "provenance": dict(provenance)}
        if room:
            prof["room"] = label(room)
        if cls == "climate":
            prof["climate"] = {"engine": "scenes"}
        errs = schema.validate_profile(prof)
        if errs:
            result.warnings.append(f"{pname}: " + "; ".join(errs))
            result.skipped += len(part)
            continue
        result.profiles.append(prof)


def unique_key(key: str, seen: Dict[str, int]) -> str:
    k = slug(key, 24)
    if k not in seen:
        seen[k] = 1
        return k
    seen[k] += 1
    suffix = f"_{seen[k]}"
    return k[:24 - len(suffix)] + suffix


def provenance(source: str, path: str = "", commit: str = "", cc0_verified: Optional[bool] = None) -> Dict:
    if source not in schema.PROVENANCE_SOURCES:
        raise ImportError_(f"unknown provenance source '{source}'")
    p = {"source": source, "licence": SOURCE_LICENCE.get(source, "unknown")}
    if path:
        p["path"] = str(path)[:200]
    if commit:
        if not re.fullmatch(r"[0-9a-fA-F]{7,40}", commit):
            raise ImportError_("commit must be a git hash")
        p["commit"] = commit.lower()
    if cc0_verified is not None:
        p["cc0_verified"] = bool(cc0_verified)
    return p
