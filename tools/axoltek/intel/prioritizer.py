# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""SSVC Vulnerability Prioritization Engine (CISA KEV + FIRST EPSS + Exposure).

Per Audit Requirement #10 / plugins/.../threat-intel-and-vuln-prioritisation/SKILL.md:
  - Implements Stakeholder-Specific Vulnerability Categorization (SSVC).
  - Evaluates Exploitation (KEV / EPSS) x Exposure (Open / Controlled / Isolated) x Impact.
  - Generates Act Now / Attend / Track* / Track decisions with audit rationale.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any, Dict, Optional

from axoltek.intel.cisa_kev import CisaKevCatalog
from axoltek.intel.epss import EpssCatalog


class ExploitationState(str, Enum):
    ACTIVE = "active"          # In CISA KEV
    POC_HIGH = "poc_high"      # EPSS >= 0.36 or >= 95th percentile
    NONE_OBSERVED = "none"     # EPSS < 0.36 and not in KEV


class ExposureState(str, Enum):
    OPEN = "open"              # Internet-facing / perimeter
    CONTROLLED = "controlled"  # Internal segmented / behind auth
    ISOLATED = "isolated"      # Air-gapped / strictly hardened


class MissionImpact(str, Enum):
    VERY_HIGH = "very_high"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class SsvcDecision(str, Enum):
    ACT_NOW = "Act Now"        # Immediate out-of-band remediation
    ATTEND = "Attend"          # Remediate in next change cycle (accelerated)
    TRACK_STAR = "Track*"      # Close monitoring for exploit weaponization
    TRACK = "Track"            # Standard patching cadence


@dataclass
class SsvcResult:
    cve_id: str
    decision: SsvcDecision
    exploitation: ExploitationState
    exposure: ExposureState
    impact: MissionImpact
    in_kev: bool
    epss_score: float
    epss_percentile: float
    recommended_severity: str
    rationale: str

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["decision"] = self.decision.value
        d["exploitation"] = self.exploitation.value
        d["exposure"] = self.exposure.value
        d["impact"] = self.impact.value
        return d


class SsvcPrioritizer:
    """Evaluates SSVC decisions for CVE vulnerabilities."""

    def __init__(self, kev_catalog: CisaKevCatalog, epss_catalog: EpssCatalog):
        self.kev = kev_catalog
        self.epss = epss_catalog

    def evaluate(
        self,
        cve_id: str,
        exposure: ExposureState = ExposureState.CONTROLLED,
        impact: MissionImpact = MissionImpact.HIGH,
        base_severity: str = "Medium"
    ) -> SsvcResult:
        clean_cve = (cve_id or "").strip().upper()
        in_kev = self.kev.contains(clean_cve)
        epss_rec = self.epss.get(clean_cve)
        epss_score = epss_rec.epss_score if epss_rec else 0.0
        epss_perc = epss_rec.percentile if epss_rec else 0.0

        # Determine exploitation state
        if in_kev:
            exploit = ExploitationState.ACTIVE
        elif epss_score >= 0.36 or epss_perc >= 0.95:
            exploit = ExploitationState.POC_HIGH
        else:
            exploit = ExploitationState.NONE_OBSERVED

        # Decision matrix (SSVC 2.0 style)
        if exploit == ExploitationState.ACTIVE:
            if exposure == ExposureState.OPEN or impact in (MissionImpact.VERY_HIGH, MissionImpact.HIGH):
                decision = SsvcDecision.ACT_NOW
                rec_sev = "Critical"
                rationale = (
                    f"Active in-the-wild exploitation confirmed in CISA KEV with {exposure.value} exposure. "
                    "Mandatory immediate patch action."
                )
            else:
                decision = SsvcDecision.ATTEND
                rec_sev = "High"
                rationale = "Active exploitation in CISA KEV, mitigated by isolated network posture."

        elif exploit == ExploitationState.POC_HIGH:
            if exposure == ExposureState.OPEN:
                decision = SsvcDecision.ACT_NOW if impact in (MissionImpact.VERY_HIGH, MissionImpact.HIGH) else SsvcDecision.ATTEND
                rec_sev = "High"
                rationale = f"High probability of exploitation (EPSS: {epss_score * 100:.1f}%) on open asset."
            elif impact == MissionImpact.VERY_HIGH:
                decision = SsvcDecision.ATTEND
                rec_sev = "High"
                rationale = f"High EPSS probability ({epss_score * 100:.1f}%) affecting critical mission asset."
            else:
                decision = SsvcDecision.TRACK_STAR
                rec_sev = base_severity.capitalize()
                rationale = f"Elevated EPSS ({epss_score * 100:.1f}%) on internal asset. Monitor for weaponization."

        else:
            if exposure == ExposureState.OPEN and impact in (MissionImpact.VERY_HIGH, MissionImpact.HIGH):
                decision = SsvcDecision.ATTEND
                rec_sev = base_severity.capitalize()
                rationale = "No observed exploitation, but public exposure on key asset warrants attention."
            elif impact == MissionImpact.VERY_HIGH:
                decision = SsvcDecision.TRACK_STAR
                rec_sev = base_severity.capitalize()
                rationale = "Critical asset with low current exploitation probability. Track routinely."
            else:
                decision = SsvcDecision.TRACK
                rec_sev = base_severity.capitalize()
                rationale = "Low exploit likelihood and internal posture. Standard maintenance cycle."

        return SsvcResult(
            cve_id=clean_cve,
            decision=decision,
            exploitation=exploit,
            exposure=exposure,
            impact=impact,
            in_kev=in_kev,
            epss_score=epss_score,
            epss_percentile=epss_perc,
            recommended_severity=rec_sev,
            rationale=rationale
        )

