# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Egress destination categories for compromise hunting (roadmap D-1 / D-3).

Classifies a destination hostname as ``webhook``, ``oast``, ``tunnel`` or ``llm_api``. The
built-in lists mirror the Agentic Intrusion Sigma pack egress rules; the intel lane's
``data/intel-cache/egress-categories.json`` (optional, refreshed only on explicit update)
extends them. Pure data lookups: nothing here resolves names or opens connections.
"""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional, Union

BUILTIN_EGRESS_CATEGORIES: Dict[str, List[str]] = {
    "webhook": ["webhook.site", "requestbin.net", "pipedream.net", "beeceptor.com"],
    "oast": ["interact.sh", "oast.fun", "oast.pro", "oast.live", "oast.site", "oast.online",
             "oast.me", "oastify.com", "burpcollaborator.net", "dnslog.cn"],
    "tunnel": ["ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com", "loca.lt",
               "serveo.net", "localhost.run"],
    "llm_api": ["api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com",
                "openai.azure.com", "api.mistral.ai", "api.groq.com", "openrouter.ai",
                "api.together.xyz", "api.deepseek.com", "api.cohere.ai"],
}


class EgressClassifier:
    """Suffix-match hostnames against egress categories."""

    def __init__(self, categories: Optional[Dict[str, List[str]]] = None,
                 intel_path: Optional[Union[str, Path]] = None, use_intel: bool = True):
        merged: Dict[str, List[str]] = {k: list(v) for k, v in BUILTIN_EGRESS_CATEGORIES.items()}
        extra: Dict[str, List[str]] = {}
        if categories is not None:
            extra = categories
        elif use_intel:
            from axoltek.detections.agentic_pack import load_egress_categories
            extra = load_egress_categories(intel_path)
        for cat, doms in extra.items():
            lst = merged.setdefault(cat, [])
            for d in doms:
                d = str(d).lower().strip(".")
                if d and d not in lst:
                    lst.append(d)
        self.categories = merged
        # longest suffix wins
        self._index = sorted(((d, c) for c, ds in merged.items() for d in ds), key=lambda x: -len(x[0]))

    def classify(self, hostname: Optional[str]) -> Optional[str]:
        h = str(hostname or "").lower().strip().rstrip(".")
        if not h:
            return None
        for dom, cat in self._index:
            if h == dom or h.endswith("." + dom):
                return cat
        return None
