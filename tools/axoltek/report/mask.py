# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Identity masking for Report v2 (DOM-21 parity with the legacy engine).

With ``credentialDisclosure`` set to anything other than ``full`` (the default is to mask),
account names, Wi-Fi SSIDs and hostnames discovered during the engagement are replaced by
stable tokens (``ACCT-01``, ``SSID-01``, ``HOST-01``) in the rendered Markdown and HTML.
The token map is written to ``assets/report-mask-map.json`` on the assessor side and is never
placed inside ``report/``.

Masking is applied to the fully rendered output so it also covers finding text, the Tier-2
validation matrix and any embedded data. The inline ``<script>`` in the HTML is static UI
logic containing no engagement identifiers, so masking never alters it and the CSP script
hash stays valid.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Dict, List


def _load_json(path: Path):
    try:
        # Engagement JSON is written with a UTF-8 BOM by the PowerShell collectors.
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        return None


def should_mask(scope_data: dict) -> bool:
    """Mask unless the operator explicitly chose full credential disclosure."""
    reporting = (scope_data or {}).get("reporting") or {}
    disclosure = reporting.get("credentialDisclosure") or "masked"
    return str(disclosure).lower() != "full"


def build_mask_map(engagement_dir, scope_data: dict | None = None) -> Dict[str, str]:
    """Collect account names, SSIDs and hostnames → stable tokens (matches the v1 scheme)."""
    assets = Path(engagement_dir) / "assets"
    mask_map: Dict[str, str] = {}
    counters = {"ACCT": 0, "SSID": 0, "HOST": 0}

    def add(value, prefix: str) -> None:
        v = str(value or "").strip()
        v = re.sub(r"^.*\\", "", v)  # strip a DOMAIN\ prefix
        if len(v) < 3 or v in mask_map:
            return
        counters[prefix] += 1
        mask_map[v] = f"{prefix}-{counters[prefix]:02d}"

    ad = _load_json(assets / "ad-identity-posture.json")
    if isinstance(ad, dict):
        for key in (
            "kerberoastableAccounts", "dormantAccounts", "unconstrainedDelegation",
            "passwordsNeverExpire", "passwordsNeverExpireAccounts",
            "staleAdminAccounts", "missingLapsComputers",
        ):
            for acct in (ad.get(key) or []):
                add(acct, "ACCT")

    host = _load_json(assets / "host-posture.json")
    if isinstance(host, dict):
        if host.get("wifiSsid"):
            add(host["wifiSsid"], "SSID")
        if host.get("hostname"):
            add(host["hostname"], "HOST")

    inventory = _load_json(assets / "inventory.json")
    if isinstance(inventory, list):
        for h in inventory:
            if isinstance(h, dict) and h.get("hostname"):
                add(h["hostname"], "HOST")

    computername = os.environ.get("COMPUTERNAME")
    if computername:
        add(computername, "HOST")

    return mask_map


def apply_mask(text: str, mask_map: Dict[str, str]) -> str:
    """Replace each known secret with its token (case-insensitive, token-boundary safe)."""
    if not text or not mask_map:
        return text
    # Longest first so a hostname that contains a shorter token-source is masked whole.
    # Leading boundary keeps '_' (don't mask a secret that is a SUFFIX of a bigger token).
    # Trailing boundary drops '_' so a secret used as a PREFIX of a compound identifier
    # (e.g. a hostname in an attack-graph node id "HOST__volume") is still masked; a
    # genuine mid-word continuation (letter/digit) still blocks the match, so "svc-mon"
    # inside "svc-monitor" is left alone.
    for secret in sorted(mask_map, key=len, reverse=True):
        text = re.sub(
            r"(?<![A-Za-z0-9_.-])" + re.escape(secret) + r"(?![A-Za-z0-9-])",
            mask_map[secret],
            text,
            flags=re.IGNORECASE,
        )
    return text


def write_mask_map(engagement_dir, mask_map: Dict[str, str]) -> None:
    """Persist the token map on the assessor side (assets/, never report/)."""
    if not mask_map:
        return
    assets = Path(engagement_dir) / "assets"
    assets.mkdir(parents=True, exist_ok=True)
    (assets / "report-mask-map.json").write_text(
        json.dumps(mask_map, indent=2, ensure_ascii=False), encoding="utf-8"
    )
