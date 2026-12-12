# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Evidence quarantine and per-source caps before anything reaches a model (design 7.3, Wave 2).

Every piece of evidence-derived text (a fact line built from the device list, an evidence excerpt) is a
*source*. Before a source may appear in a prompt it is:

1. capped in size (:data:`MAX_SOURCE_CHARS`) and the prompt is capped in sources (:data:`MAX_SOURCES`);
2. scanned with the hardened injection detector (``agent/defense.scan_prompt_injection_extended``). A hit,
   or a detector failure (fail closed), quarantines the source for the rest of the run: the fact is kept,
   an ``F-INJECTION`` finding is saved, the source never reaches a model again in this run, and any step
   built from it goes to a person;
3. neutralised and fenced (``agent/defense.neutralize_for_llm`` / ``fence_for_llm``) when it is used.

Steering limit: at most :data:`PROPOSALS_PER_SOURCE` model-ranked steps per source per run; later steps from
that source keep their rule-based place and are never shown to the model.

``<eng>/swarm/quarantine.json`` keeps the list (bounded) so the console and report can show it.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from axoltek.swarm import SWARM_DIRNAME

MAX_SOURCE_CHARS = 2000
MAX_SOURCES = 20
PROPOSALS_PER_SOURCE = 3
MAX_ENTRIES = 500
QUARANTINE_SCHEMA = "axoltek.swarm.quarantine/1"


def _iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def scan(text: str) -> List[str]:
    """Injection markers in ``text``; ``["detector-unavailable"]`` when the detector fails (fail closed)."""
    try:
        from axoltek.agent.defense import scan_prompt_injection_extended
        return list(scan_prompt_injection_extended(text or "", model_facing=True))
    except Exception:
        return ["detector-unavailable"]


class Quarantine:
    def __init__(self, eng: Union[str, Path], run_id: str, *, on_quarantine: Any = None):
        self.eng = Path(eng)
        self.run_id = run_id
        self._checked: Dict[str, bool] = {}          # source id -> clean?
        self.quarantined: Set[str] = set()
        self.assets: Dict[str, Optional[str]] = {}
        self.proposals: Dict[str, Set[str]] = {}
        self.capped: Set[str] = set()
        self._on_quarantine = on_quarantine          # callback(source_id, asset, markers) -> evidence id

    # -- screening -----------------------------------------------------------------------------
    def screen(self, source_id: str, text: str, asset: Optional[str] = None) -> Tuple[bool, List[str]]:
        """``(clean, markers)``. A source is screened once per run; a quarantined source stays out."""
        if source_id in self.quarantined:
            return False, []
        if source_id in self._checked:
            return self._checked[source_id], []
        capped = (text or "")[: MAX_SOURCE_CHARS * 4]     # the detector looks a bit further than the prompt
        markers = scan(capped)
        clean = not markers
        self._checked[source_id] = clean
        self.assets[source_id] = asset
        if not clean:
            self.quarantined.add(source_id)
            self._persist(source_id, asset, markers)
            if self._on_quarantine is not None:
                try:
                    self._on_quarantine(source_id, asset, markers)
                except Exception:
                    pass
        return clean, markers

    def is_quarantined(self, source_id: str) -> bool:
        return source_id in self.quarantined

    # -- steering limit ------------------------------------------------------------------------
    def over_cap(self, source_ids: List[str], key: str = "") -> Optional[str]:
        """The first source that already gave :data:`PROPOSALS_PER_SOURCE` other model-ranked steps, or None.
        ``key`` identifies the step (the same step ranked again in a later cycle is not a new proposal)."""
        for s in source_ids:
            seen = self.proposals.get(s, set())
            if key not in seen and len(seen) >= PROPOSALS_PER_SOURCE:
                return s
        return None

    def note_proposal(self, source_ids: List[str], key: str = "") -> None:
        for s in set(source_ids):
            self.proposals.setdefault(s, set()).add(key)

    def newly_capped(self, source_id: str) -> bool:
        if source_id in self.capped:
            return False
        self.capped.add(source_id)
        return True

    # -- prompt text ---------------------------------------------------------------------------
    @staticmethod
    def prompt_text(text: str) -> str:
        """Size-capped, neutralised text for a fence (never raises)."""
        try:
            from axoltek.agent.defense import neutralize_for_llm
            return neutralize_for_llm(text or "", max_chars=MAX_SOURCE_CHARS)
        except Exception:
            return ""

    # -- file ----------------------------------------------------------------------------------
    def _persist(self, source_id: str, asset: Optional[str], markers: List[str]) -> None:
        try:
            from axoltek.guard.lock import atomic_write_json
            p = self.eng / SWARM_DIRNAME / "quarantine.json"
            doc: Dict[str, Any] = {"schema": QUARANTINE_SCHEMA, "entries": []}
            try:
                if p.is_file() and p.stat().st_size < 4 * 1024 * 1024:
                    old = json.loads(p.read_text(encoding="utf-8"))
                    if isinstance(old, dict) and isinstance(old.get("entries"), list):
                        doc["entries"] = [e for e in old["entries"] if isinstance(e, dict)][-MAX_ENTRIES:]
            except Exception:
                doc["entries"] = []
            doc["entries"].append({"source": str(source_id)[:80], "asset": asset, "markers": len(markers),
                                   "categories": sorted({_category(m) for m in markers})[:10],
                                   "at": _iso(), "run_id": self.run_id})
            doc["entries"] = doc["entries"][-MAX_ENTRIES:]
            doc["updated_at"] = _iso()
            p.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_json(p, doc)
        except Exception:
            pass


def _category(marker: Any) -> str:
    """The detector's category slug only (never the hostile text a legacy canary match carries)."""
    head = str(marker).split(":", 1)[0].strip()
    return head if ":" in str(marker) and re.fullmatch(r"[a-z][a-z0-9-]{0,39}", head) else "canary"


def injection_finding_name(asset: Optional[str], source_id: str) -> str:
    raw = f"{asset or 'engagement'}|{source_id}"
    return "F-INJECTION-AI-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16] + ".json"
