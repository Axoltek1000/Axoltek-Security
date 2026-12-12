# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""
Axoltek Redaction & Data Fencing
================================
Ported from tools/Invoke-AiSynthesis.ps1:
1. Untrusted data fencing with sentinel neutralization.
2. Structured token-based identifier redaction (IPs, MACs, emails, domains, SSIDs).
3. Post-synthesis unredaction (longest token first).
4. Error-body credential sanitization (SEC-33).
"""

from __future__ import annotations

import re
from typing import Dict, List, Tuple, Optional

FENCE_BEGIN = "--- BEGIN UNTRUSTED FINDINGS DATA ---"
FENCE_END = "--- END UNTRUSTED FINDINGS DATA ---"
FENCE_SENTINEL_RE = re.compile(r"-{3,}\s*(BEGIN|END)\s+UNTRUSTED\s+FINDINGS\s+DATA\s*-{3,}", re.IGNORECASE)

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
WIN_USER_RE = re.compile(r"\b[A-Za-z0-9][A-Za-z0-9.-]*\\[A-Za-z0-9._$-]+")
MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:/\d{1,2})?\b")
IPV6_RE = re.compile(r"\b(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}\b")
KEY_RE = re.compile(r"\b(sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z-_]{35}|ghp_[0-9A-Za-z]{36})\b")


class RedactionEngine:
    def __init__(self, in_scope_domains: Optional[List[str]] = None, ssids: Optional[List[str]] = None):
        self.in_scope_domains = [d.strip() for d in (in_scope_domains or []) if d.strip()]
        self.ssids = [s.strip() for s in (ssids or []) if s.strip()]
        self.redact_map: Dict[str, str] = {}
        self.reverse_map: Dict[str, str] = {}
        self.counts: Dict[str, int] = {}

    def _get_or_create_token(self, val: str, prefix: str) -> str:
        if val in self.redact_map:
            return self.redact_map[val]
        count = self.counts.get(prefix, 0) + 1
        self.counts[prefix] = count
        token = f"{prefix}-{count:02d}"
        self.redact_map[val] = token
        self.reverse_map[token] = val
        return token

    def redact(self, text: str) -> str:
        """Redact sensitive identifiers in text with synthetic tokens."""
        if not text:
            return ""

        # 1. Emails
        text = EMAIL_RE.sub(lambda m: self._get_or_create_token(m.group(0), "ACCT"), text)

        # 2. Domain\user
        text = WIN_USER_RE.sub(lambda m: self._get_or_create_token(m.group(0), "ACCT"), text)

        # 3. Scope FQDNs
        for d in self.in_scope_domains:
            pattern = re.compile(rf"\b(?:[A-Za-z0-9-]+\.)*{re.escape(d)}\b", re.IGNORECASE)
            text = pattern.sub(lambda m: self._get_or_create_token(m.group(0), "HOST"), text)

        # 4. MAC addresses
        text = MAC_RE.sub(lambda m: self._get_or_create_token(m.group(0), "MAC"), text)

        # 5. IPv4
        text = IPV4_RE.sub(lambda m: self._get_or_create_token(m.group(0), "IP"), text)

        # 6. IPv6
        text = IPV6_RE.sub(lambda m: self._get_or_create_token(m.group(0), "IP6"), text)

        # 7. SSIDs
        for s in self.ssids:
            if s:
                pattern = re.compile(re.escape(s), re.IGNORECASE)
                text = pattern.sub(lambda m: self._get_or_create_token(m.group(0), "SSID"), text)

        return text

    def unredact(self, text: str) -> str:
        """Replace synthetic tokens in text back to original values."""
        if not text or not self.reverse_map:
            return text

        # Sort tokens by length descending so TOKEN-10 is not clobbered by TOKEN-1
        tokens_sorted = sorted(self.reverse_map.keys(), key=len, reverse=True)
        out = text
        for tok in tokens_sorted:
            out = out.replace(tok, self.reverse_map[tok])
        return out


def fence_untrusted_data(data_blob: str) -> str:
    """Neutralize internal fence sentinels and wrap data in untrusted markers."""
    sanitized = FENCE_SENTINEL_RE.sub("[fence marker removed]", data_blob or "")
    return f"{FENCE_BEGIN}\n{sanitized}\n{FENCE_END}"


def sanitize_error_text(error_message: str, secret: str = "") -> str:
    """Sanitize provider error strings so API keys and secrets are never leaked (SEC-33)."""
    t = str(error_message or "")
    if secret and len(secret) > 4:
        t = t.replace(secret, "[REDACTED SECRET]")
    t = KEY_RE.sub("[REDACTED KEY]", t)
    return t

