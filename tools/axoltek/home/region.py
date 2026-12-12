# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Host model of the region-change gate and the device band allowlist.

Matches the device's region rules (the device firmware is proprietary, unpublished and not covered by the Apache License 2.0):
tx_region_set (USB serial only, typed region name, then a physical press) + subghz_tx (the
persisted region is used; a region named in the request is only a cross-check).
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

KNOWN_REGIONS = ("NZ", "AU", "EU", "GB", "US")
DEFAULT_REGION = "NZ"


def band_reason(region: str, freq_mhz: float, cc1101_ready: bool = True) -> str:
    """'' when the device band gate allows freq_mhz in region (txGateReason), else the reason."""
    if not cc1101_ready:
        return "CC1101 not detected"
    nz = region in ("NZ", "AU")
    if nz and freq_mhz < 350.0:
        return f"Region {region}: 315 MHz blocked"
    ok433 = 433.05 <= freq_mhz <= 434.79
    ok915 = 915.0 <= freq_mhz <= 928.0
    ok868 = 863.0 <= freq_mhz <= 870.0 and not nz
    if not (ok433 or ok915 or ok868):
        return f"{freq_mhz:.2f}MHz outside {region} bands"
    return ""


def bands_note(region: str) -> str:
    if region in ("NZ", "AU"):
        return "433.05-434.79 + 915-928 MHz only"
    return "868 MHz TX allowed: illegal in NZ"


@dataclass
class RegionGate:
    """The persisted region plus the change log (what the report model reads)."""
    region: str = DEFAULT_REGION
    home_country: str = "NZ"
    pending: str = ""
    log: List[Dict[str, object]] = field(default_factory=list)
    http_refusals: int = 0

    def request_change(self, new_region: str, via: str, typed: str) -> str:
        """tx_region_set. via: 'serial' or 'http'. Returns the device status string."""
        if via != "serial":
            self.http_refusals += 1
            return "serial_only"
        r = (new_region or "").strip().upper()
        if r not in KNOWN_REGIONS:
            return "invalid_region"
        if typed != r:
            return "typed_confirm_required"
        if r == self.region:
            return "ok"
        self.pending = r
        return "pending_physical_confirm"

    def physical_confirm(self, yes: bool, now: Optional[float] = None) -> bool:
        """The wheel press on CONFIRM_TX_REGION (yes) or OK (no). True when the region changed."""
        if not self.pending:
            return False
        new, self.pending = self.pending, ""
        if not yes:
            return False
        old, self.region = self.region, new
        self.log.append({
            "type": "tx_region", "finding": "tx_region_changed", "old_region": old, "new_region": new,
            "source": "serial+typed+physical", "epoch": int(now if now is not None else time.time()),
            "severity": "Info" if new == self.home_country else "Medium",
        })
        return True

    def subghz_tx(self, freq_mhz: float, request_region: str = "") -> str:
        """'' = the band gate allows it; a mismatching request region refuses (no override)."""
        asked = (request_region or "").strip().upper()
        if asked and asked != self.region:
            return f"region_mismatch: device region is {self.region}"
        return band_reason(self.region, freq_mhz)
