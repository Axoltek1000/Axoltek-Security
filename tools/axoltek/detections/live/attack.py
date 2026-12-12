# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""MITRE ATT&CK(R) technique ids per detection class (docs/dev/MILESTONE3-WAVE-DE-CONTRACT.md 5.3).

``data/detections/live/attack-map.json`` holds technique **ids and short names only** (no descriptions copied) with
its attribution and the Enterprise release it was checked against. A map that does not load, or an entry that does
not look like a technique id, yields no id for that class (never an invented one)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, Mapping, Tuple

MAP_PATH = Path(__file__).resolve().parents[4] / "data" / "detections" / "live" / "attack-map.json"
TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")
ATTRIBUTION = "MITRE ATT&CK(R) technique identifiers"


def load(path: Path = MAP_PATH) -> Dict[str, object]:
    """The parsed map document, or ``{}``."""
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else {}
    except Exception:
        return {}


def class_map(path: Path = MAP_PATH) -> Mapping[str, Tuple[str, ...]]:
    """``{detection class: (technique id, ...)}`` with every id checked."""
    doc = load(path)
    out: Dict[str, Tuple[str, ...]] = {}
    classes = doc.get("classes") if isinstance(doc.get("classes"), dict) else {}
    for cls, ids in classes.items():
        if not isinstance(cls, str) or not isinstance(ids, list):
            continue
        out[cls] = tuple(i for i in ids if isinstance(i, str) and TECHNIQUE_ID.fullmatch(i))
    return out


def names(path: Path = MAP_PATH) -> Mapping[str, str]:
    doc = load(path)
    t = doc.get("techniques") if isinstance(doc.get("techniques"), dict) else {}
    return {k: v for k, v in t.items() if isinstance(k, str) and TECHNIQUE_ID.fullmatch(k) and isinstance(v, str)}
