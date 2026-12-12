# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""PII Inventory, Classification & Tokenization Engine (tools/axoltek/compliance/pii.py).

Design notes (GDPR Art. 5 & 30, NZ Privacy Act 2020):
  - Discovers and catalogs personal identifiers across engagement assets.
  - Categorizes records into three sensitivity tiers (Critical Secrets, Personal Identity, Operational Telemetry).
  - Provides reversible and irreversible tokenized masking consistent with report-mask-map.json.
"""

from __future__ import annotations

import os  # DBG-05: scan_engagement walks the engagement with os.walk
import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union


class PiiTier(str, Enum):
    TIER_1_CRITICAL = "TIER_1_CRITICAL"      # Passwords, private keys, API secrets, credentials
    TIER_2_HIGH = "TIER_2_HIGH"              # Personal emails, real names, national IDs, health IDs
    TIER_3_OPERATIONAL = "TIER_3_OPERATIONAL"# Internal IPs, MACs, usernames, hostnames


@dataclass
class PiiFinding:
    category: str
    value: str
    tier: PiiTier
    line_number: int = 1
    context: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "category": self.category,
            "value": self.value,
            "tier": self.tier.value,
            "line_number": self.line_number,
            "context": self.context
        }


# Regular expression patterns for PII detection
EMAIL_REGEX = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IPV4_REGEX = re.compile(r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b")
MAC_REGEX = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\b")
SECRET_KEY_REGEX = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")
PASSWORD_REGEX = re.compile(r"(?:password|passwd|secret|token|api_key|credential)\s*[:=]\s*([^\s;,\"'>]{4,})", re.IGNORECASE)
NZ_NHI_REGEX = re.compile(r"\b[A-HJ-NP-Z]{3}[0-9]{4}\b")  # NZ National Health Index format
CREDIT_CARD_REGEX = re.compile(r"\b(?:\d{4}[ -]?){3}\d{4}\b")


class PiiClassifier:
    """Discovers, inventories, and tokenizes PII across engagement documents."""

    def __init__(self, synthetic_whitelist: Optional[Set[str]] = None):
        self.whitelist = synthetic_whitelist or {
            "127.0.0.1", "0.0.0.0", "::1", "example.com", "axoltek.net",
            "admin@example.com", "test@example.com", "target.local"
        }

    def scan_text(self, text: str, source_label: str = "") -> List[PiiFinding]:
        """Scan string content for sensitive PII patterns."""
        findings: List[PiiFinding] = []
        lines = text.splitlines()

        for idx, line in enumerate(lines, 1):
            # 1. Critical Secrets (Tier 1)
            for m in SECRET_KEY_REGEX.finditer(line):
                val = m.group(0)
                findings.append(PiiFinding("API_SECRET", val, PiiTier.TIER_1_CRITICAL, idx, line.strip()[:80]))

            for m in PASSWORD_REGEX.finditer(line):
                val = m.group(1)
                if val.lower() not in ("masked", "null", "none", "true", "false", "[redacted]"):
                    findings.append(PiiFinding("CREDENTIAL_STRING", val, PiiTier.TIER_1_CRITICAL, idx, line.strip()[:80]))

            for m in CREDIT_CARD_REGEX.finditer(line):
                val = m.group(0)
                findings.append(PiiFinding("PAYMENT_CARD", val, PiiTier.TIER_1_CRITICAL, idx, line.strip()[:80]))

            # 2. Personal Identity & Health (Tier 2)
            for m in EMAIL_REGEX.finditer(line):
                val = m.group(0)
                if val.lower() not in self.whitelist and not val.lower().endswith("@example.com"):
                    findings.append(PiiFinding("EMAIL_ADDRESS", val, PiiTier.TIER_2_HIGH, idx, line.strip()[:80]))

            for m in NZ_NHI_REGEX.finditer(line):
                val = m.group(0)
                findings.append(PiiFinding("HEALTH_IDENTIFIER_NHI", val, PiiTier.TIER_2_HIGH, idx, line.strip()[:80]))

            # 3. Operational Telemetry (Tier 3)
            for m in IPV4_REGEX.finditer(line):
                val = m.group(0)
                if val not in self.whitelist:
                    findings.append(PiiFinding("IP_ADDRESS", val, PiiTier.TIER_3_OPERATIONAL, idx, line.strip()[:80]))

            for m in MAC_REGEX.finditer(line):
                val = m.group(0)
                findings.append(PiiFinding("MAC_ADDRESS", val, PiiTier.TIER_3_OPERATIONAL, idx, line.strip()[:80]))

        return findings

    def scan_file(self, filepath: Union[str, Path]) -> List[PiiFinding]:
        """Scan a single text file for PII."""
        p = Path(filepath)
        if not p.is_file():
            return []
        try:
            content = p.read_text(encoding="utf-8", errors="ignore")
            return self.scan_text(content, source_label=p.name)
        except Exception:
            return []

    def scan_engagement(self, engagement_dir: Union[str, Path]) -> Dict[str, Any]:
        """Produce a complete PII inventory of an engagement folder."""
        eng = Path(engagement_dir)
        total_findings: List[Dict[str, Any]] = []
        tier_counts = {t.value: 0 for t in PiiTier}
        category_counts: Dict[str, int] = {}

        for root, _, files in os.walk(eng):
            for f in files:
                if f.endswith((".md", ".json", ".jsonl", ".txt", ".html", ".csv", ".xml", ".yml", ".yaml")):
                    fpath = Path(root) / f
                    file_findings = self.scan_file(fpath)
                    for item in file_findings:
                        tier_counts[item.tier.value] += 1
                        category_counts[item.category] = category_counts.get(item.category, 0) + 1
                        total_findings.append({
                            "file": str(fpath.relative_to(eng)),
                            **item.to_dict()
                        })

        return {
            "engagement_dir": str(eng),
            "total_pii_records": len(total_findings),
            "tier_counts": tier_counts,
            "category_counts": category_counts,
            "findings": total_findings
        }

    def tokenize_text(
        self,
        text: str,
        mask_map: Optional[Dict[str, str]] = None
    ) -> Tuple[str, Dict[str, str]]:
        """Tokenize personal identifiers in text, returning redacted text and replacement dictionary."""
        mapping = dict(mask_map or {})
        findings = self.scan_text(text)

        # Sort findings by length descending to replace longest strings first (prevent partial collisions)
        sorted_findings = sorted(findings, key=lambda f: len(f.value), reverse=True)

        tokenized = text
        for item in sorted_findings:
            raw_val = item.value
            if raw_val not in mapping:
                if item.tier == PiiTier.TIER_1_CRITICAL:
                    token = "[REDACTED-SECRET]"
                elif item.category == "EMAIL_ADDRESS":
                    prefix = f"user{len(mapping) + 1}"
                    token = f"{prefix}@masked-domain.local"
                elif item.category == "IP_ADDRESS":
                    token = f"10.200.{len(mapping) % 250}.{(len(mapping) + 1) % 250}"
                else:
                    token = f"[{item.category}_{len(mapping) + 1}]"
                mapping[raw_val] = token

            tokenized = tokenized.replace(raw_val, mapping[raw_val])

        return tokenized, mapping

