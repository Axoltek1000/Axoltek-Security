# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Egress destination categories (AI-adversary roadmap TI-3).

Loads data/intel-cache/egress-categories.json and classifies a host name (or URL) into
curated categories: ``webhook``, ``oast``, ``tunnel``, ``paste``, ``file-share`` and
``llm-api``. Other lanes use this API:

  * compromise/classifier.py and beacon.py: label observed outbound destinations;
  * S-6 egress posture test and IR-1 "block an egress category" runbooks;
  * D-1 Sigma rules (webhook/OAST/tunnel destinations).

Matching rules (deterministic, label-boundary safe):
  * ``webhook.site``          matches webhook.site and x.webhook.site, never evilwebhook.site
  * ``*.openai.azure.com``    matches subdomains only (myres.openai.azure.com)
  * ``bedrock-runtime.*.amazonaws.com``  label-wise glob with the same label count

A match is context, not a verdict: ``llm-api`` and ``file-share`` are legitimate services
that matter only from servers or unapproved processes. Pure data lookup, no network.
"""
from __future__ import annotations

import fnmatch
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Union
from urllib.parse import urlsplit

DEFAULT_PATH = (Path(__file__).resolve().parent.parent.parent.parent
                / "data" / "intel-cache" / "egress-categories.json")

CATEGORY_IDS = ("webhook", "oast", "tunnel", "paste", "file-share", "llm-api")


@dataclass
class EgressMatch:
    host: str
    category: str
    pattern: str
    risk: str
    description: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def normalise_host(value: str) -> str:
    """Lower-case host from a host name, host:port or URL; strips trailing dot and userinfo."""
    s = str(value or "").strip()
    if not s:
        return ""
    if "://" in s:
        try:
            s = urlsplit(s).hostname or ""
        except ValueError:
            return ""
    else:
        s = s.split("/", 1)[0]
        if "@" in s:
            s = s.rsplit("@", 1)[1]
        if s.startswith("[") and "]" in s:  # [ipv6]:port
            s = s[1:s.index("]")]
        elif s.count(":") == 1:
            s = s.split(":", 1)[0]
    s = s.strip().rstrip(".").lower()
    try:
        s = s.encode("idna").decode("ascii") if s and not s.isascii() else s
    except UnicodeError:
        pass
    return s


def pattern_matches(host: str, pattern: str) -> bool:
    """Apply one category pattern to a normalised host."""
    h = normalise_host(host)
    p = str(pattern or "").strip().rstrip(".").lower()
    if not h or not p:
        return False
    if p.startswith("*.") and "*" not in p[2:]:
        base = p[2:]
        return h.endswith("." + base)
    if "*" in p:
        hl, pl = h.split("."), p.split(".")
        return len(hl) == len(pl) and all(fnmatch.fnmatchcase(a, b) for a, b in zip(hl, pl))
    return h == p or h.endswith("." + p)


class EgressCategories:
    """Category -> domain-pattern list, with suffix-safe matching."""

    def __init__(self, categories: Optional[Dict[str, Dict[str, Any]]] = None,
                 version: Optional[str] = None):
        self.categories: Dict[str, Dict[str, Any]] = categories or {}
        self.version = version

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "EgressCategories":
        cats: Dict[str, Dict[str, Any]] = {}
        raw = data.get("categories") if isinstance(data, dict) else None
        if isinstance(raw, dict):
            for cid, meta in raw.items():
                if not isinstance(meta, dict):
                    continue
                domains = [str(d).strip().lower() for d in meta.get("domains") or [] if str(d).strip()]
                cats[str(cid)] = {
                    "description": str(meta.get("description") or ""),
                    "risk": str(meta.get("risk") or "context"),
                    "verification": str(meta.get("verification") or "U"),
                    "domains": domains,
                }
        return cls(cats, version=(data.get("version") if isinstance(data, dict) else None))

    @classmethod
    def load(cls, path: Optional[Union[str, Path]] = None) -> "EgressCategories":
        """Load the curated list; a missing or unreadable file yields an empty (no-match) set."""
        p = Path(path) if path else DEFAULT_PATH
        if not p.exists():
            return cls({})
        try:
            return cls.from_dict(json.loads(p.read_text(encoding="utf-8-sig")))
        except Exception:
            return cls({})

    @property
    def loaded(self) -> bool:
        return bool(self.categories)

    def category_ids(self) -> List[str]:
        return sorted(self.categories)

    def domains_for(self, category: str) -> List[str]:
        return list((self.categories.get(category) or {}).get("domains") or [])

    def classify_all(self, host: str) -> List[EgressMatch]:
        h = normalise_host(host)
        out: List[EgressMatch] = []
        if not h:
            return out
        for cid in sorted(self.categories):
            meta = self.categories[cid]
            for pat in meta["domains"]:
                if pattern_matches(h, pat):
                    out.append(EgressMatch(host=h, category=cid, pattern=pat,
                                           risk=meta["risk"], description=meta["description"]))
                    break
        return out

    def classify(self, host: str) -> Optional[EgressMatch]:
        """Most specific category match (longest pattern wins), or None."""
        matches = self.classify_all(host)
        if not matches:
            return None
        return max(matches, key=lambda m: len(m.pattern.replace("*", "")))

    def is_category(self, host: str, category: str) -> bool:
        return any(m.category == category for m in self.classify_all(host))

    def classify_many(self, hosts: List[str]) -> Dict[str, Optional[Dict[str, Any]]]:
        return {h: (m.to_dict() if (m := self.classify(h)) else None) for h in hosts}


_DEFAULT: Optional[EgressCategories] = None


def default_categories() -> EgressCategories:
    """Process-wide cached instance of the shipped list."""
    global _DEFAULT
    if _DEFAULT is None:
        _DEFAULT = EgressCategories.load()
    return _DEFAULT


def classify_host(host: str) -> Optional[Dict[str, Any]]:
    """Convenience wrapper for other lanes: dict for the best match, or None."""
    m = default_categories().classify(host)
    return m.to_dict() if m else None
