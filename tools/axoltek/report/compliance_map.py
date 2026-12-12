# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Compliance alignment crosswalk for the posture report (Executive tab).

Maps each assessed security domain to the control families of the major frameworks
(ISO/IEC 27001:2022 Annex A, SOC 2 Common Criteria, HIPAA Security Rule, NZISM,
NIST CSF 2.0) and derives a coarse indicator from the domain's maturity score.

IMPORTANT: this is an *alignment indicator to guide remediation*, NOT a certification
or an attestation of compliance. The report labels it as such ("Framework alignment
(indicator)"). The internal status codes stay ``met`` / ``partial`` / ``gap`` / ``n/a`` (data
contract shared with ``axoltek.governance.crosswalk``); what the reader sees comes from
:data:`STATUS_LABEL_KEYS`: "Strong indicators" / "Some gaps" / "Significant gaps" / "N/A".
The per-control, evidence-based view is the framework gap view (``governance/gap_view.py``).
"""
from __future__ import annotations

from typing import Any, Dict, List

STANDARDS = ["ISO 27001", "SOC 2", "HIPAA", "NZISM", "NIST CSF"]

#: Report heading for this crosswalk (CATALOG key, English default).
HEADING_KEY = "comp.title_indicator"
HEADING_DEFAULT = "Framework alignment (indicator)"

#: Status code -> CATALOG key of the label shown to the reader. The codes are a coarse maturity
#: band, never a statement that a control is met: score >= 4 "Strong indicators", >= 2 "Some
#: gaps", else "Significant gaps". The old keys comp.status_met/_partial/_gap carry the same new
#: text for one release.
STATUS_LABEL_KEYS: Dict[str, str] = {
    "met": "comp.status_strong",
    "partial": "comp.status_some",
    "gap": "comp.status_significant",
    "n/a": "comp.status_na",
}
STATUS_LABEL_DEFAULTS: Dict[str, str] = {
    "met": "Strong indicators",
    "partial": "Some gaps",
    "gap": "Significant gaps",
    "n/a": "N/A",
}
#: CSS class suffix per status code (rendered markup never carries the word "met").
STATUS_CSS: Dict[str, str] = {"met": "strong", "partial": "some", "gap": "significant", "n/a": "na"}

#: NZISM section ids (data/controls/nzism.json, NZISM v3.9 numbering) behind each category's
#: NZISM reference text below. tests/test_report_frameworks.py checks every id resolves to a
#: non-deprecated control in the catalogue, so the two never drift apart again.
NZISM_SECTIONS: Dict[str, List[str]] = {
    "identity": ["16.1", "16.3", "16.4", "16.5", "16.7"],
    "network": ["18.1", "19.3", "22.3"],
    "endpoint": ["14.1", "14.2"],
    "vuln": ["12.4", "6.2"],
    "wireless": ["18.2", "10.8"],
    "detection": ["16.6", "7.1", "18.4"],
    "data": ["17.1", "17.2", "17.9", "20.4"],
    "ai": ["22.1", "23.3", "23.4"],
    "_default": ["4.3", "5.5", "6.1"],
}

# Canonical category -> per-standard control-family reference. Domains are matched to a
# category by keyword so slight naming changes in the scorecard still map correctly.
_CROSSWALK: Dict[str, Dict[str, str]] = {
    "identity": {
        "ISO 27001": "A.5.15-5.18 (Access control, PAM)",
        "SOC 2": "CC6.1-6.3 (Logical access)",
        "HIPAA": "§164.312(a) (Access control)",
        "NZISM": "16.1, 16.3-16.5, 16.7 (Access, privileged access, MFA)",
        "NIST CSF": "PR.AA (Identity, auth & access)",
    },
    "network": {
        "ISO 27001": "A.8.20-8.22 (Network security & segregation)",
        "SOC 2": "CC6.6 (Boundary protection)",
        "HIPAA": "§164.312(e) (Transmission security)",
        "NZISM": "18.1, 19.3, 22.3 (Network, gateway & VLAN separation)",
        "NIST CSF": "PR.IR / PR.AA (Infra & access)",
    },
    "endpoint": {
        "ISO 27001": "A.8.1, 8.9 (Endpoints, config mgmt)",
        "SOC 2": "CC6.8 (Unauthorized/malicious software)",
        "HIPAA": "§164.308(a)(5) (Malware protection)",
        "NZISM": "14.1-14.2 (Hardened SOE, allow-listing)",
        "NIST CSF": "PR.PS (Platform security)",
    },
    "vuln": {
        "ISO 27001": "A.8.8 (Technical vulnerability mgmt)",
        "SOC 2": "CC7.1 (Vulnerability detection)",
        "HIPAA": "§164.308(a)(1)(ii)(B) (Risk management)",
        "NZISM": "12.4, 6.2 (Patching, vulnerability analysis)",
        "NIST CSF": "ID.RA / PR.PS (Risk & patch)",
    },
    "wireless": {
        "ISO 27001": "A.7 (Physical), A.8.20 (Wireless)",
        "SOC 2": "CC6.4 (Physical access)",
        "HIPAA": "§164.310 (Physical safeguards)",
        "NZISM": "18.2, 10.8 (Wireless LAN, network design)",
        "NIST CSF": "PR.AA / PR.IR (Access & infra)",
    },
    "detection": {
        "ISO 27001": "A.8.15-8.16 (Logging & monitoring)",
        "SOC 2": "CC7.2-7.3 (Monitoring & incident)",
        "HIPAA": "§164.308(a)(1)(ii)(D) (Activity review)",
        "NZISM": "16.6, 7.1, 18.4 (Event logging, incident detection, IDS)",
        "NIST CSF": "DE.CM / DE.AE / RS (Detect & respond)",
    },
    "data": {
        "ISO 27001": "A.8.24 (Cryptography), A.8.12 (DLP)",
        "SOC 2": "CC6.1 / C1.x (Confidentiality)",
        "HIPAA": "§164.312(a)(2)(iv)/(e)(2)(ii) (Encryption)",
        "NZISM": "17.1-17.2, 17.9, 20.4 (Cryptography, keys, databases)",
        "NIST CSF": "PR.DS (Data security)",
    },
    "ai": {
        "ISO 27001": "A.5.23 (Cloud svc); ISO/IEC 42001 (AI MS)",
        "SOC 2": "CC3 / CC9 (Risk & vendor mgmt)",
        "HIPAA": "§164.308(a)(1) (Risk analysis)",
        "NZISM": "22.1, 23.3-23.4 (Cloud risk, public cloud)",
        "NIST CSF": "GV.SC / ID.RA (+ NIST AI RMF, MITRE ATLAS)",
    },
    "_default": {
        "ISO 27001": "A.5 (Organizational controls)",
        "SOC 2": "CC1-CC9 (Common criteria)",
        "HIPAA": "§164.308 (Administrative safeguards)",
        "NZISM": "4.3, 5.5, 6.1 (Audits, procedures, reviews)",
        "NIST CSF": "GV / ID (Govern & identify)",
    },
}

# Ordered (keyword-tuple -> category) so the first keyword hit wins.
_CATEGORY_KEYWORDS = [
    (("identity", "least privilege", "iam", "access", "kerberos", "active directory"), "identity"),
    (("network", "segmentation", "perimeter", "exposure", "lateral"), "network"),
    (("endpoint", "host", "workstation", "hardening"), "endpoint"),
    (("vuln", "patch"), "vuln"),
    (("wireless", "physical", "ot", "ics"), "wireless"),
    (("detection", "purple", "soc", "logging", "siem", "monitor"), "detection"),
    (("data", "database", " db", "crypto", "pqc", "encryption", "storage"), "data"),
    (("ai", "agentic", "frontier", "llm"), "ai"),
]


def _category_for(domain_name: str) -> str:
    n = (domain_name or "").lower()
    for keywords, cat in _CATEGORY_KEYWORDS:
        if any(k in n for k in keywords):
            return cat
    return "_default"


def _status_for(entry: Dict[str, Any]) -> str:
    """Coarse status code (met / partial / gap / n/a) from a scorecard entry (0.0-5.0).

    Shown as "Strong indicators" / "Some gaps" / "Significant gaps" / "N/A" (STATUS_LABEL_KEYS)."""
    if not entry or entry.get("status") != "assessed":
        return "n/a"
    score = entry.get("score")
    if score is None:
        return "n/a"
    if score >= 4.0:
        return "met"
    if score >= 2.0:
        return "partial"
    return "gap"


def build_compliance_rows(model: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Return one row per domain with its per-standard control refs and a coarse status.

    Row shape:
      {
        "domain": str, "score": float|None, "status": "met|partial|gap|n/a",
        "status_key": CATALOG key of the shown label, "status_css": CSS suffix,
        "frameworks": [ {"name": "ISO 27001", "ref": "...", "status": "...", "status_key": "...",
                         "status_css": "..."}, ... ]  # in STANDARDS order
      }
    The per-framework status mirrors the domain's overall status (coarse, honest).
    """
    scorecard = (model or {}).get("maturity_scorecard") or {}
    rows: List[Dict[str, Any]] = []
    for domain, entry in scorecard.items():
        entry = entry or {}
        cat = _category_for(domain)
        refs = _CROSSWALK.get(cat, _CROSSWALK["_default"])
        status = _status_for(entry)
        rows.append({
            "domain": domain,
            "category": cat,
            "score": entry.get("score"),
            "status": status,
            "status_key": STATUS_LABEL_KEYS.get(status, "comp.status_na"),
            "status_css": STATUS_CSS.get(status, "na"),
            "frameworks": [
                {"name": std, "ref": refs.get(std, ""), "status": status,
                 "status_key": STATUS_LABEL_KEYS.get(status, "comp.status_na"),
                 "status_css": STATUS_CSS.get(status, "na")}
                for std in STANDARDS
            ],
        })
    return rows


def compliance_summary(rows: List[Dict[str, Any]]) -> Dict[str, int]:
    """Aggregate counts per status code (met / partial / gap / n/a) across domains."""
    out = {"met": 0, "partial": 0, "gap": 0, "n/a": 0}
    for r in rows:
        out[r.get("status", "n/a")] = out.get(r.get("status", "n/a"), 0) + 1
    return out


# --- AI-governance standards (WS-govern, G-4). Additive. ---
# Imported lazily: axoltek.governance.crosswalk itself imports this module's _category_for.
AI_ALIGNMENT_LABEL = "Alignment indicator, not certification"


def build_compliance_rows_with_ai(model: Dict[str, Any], standards: Any = None) -> List[Dict[str, Any]]:
    """Classic rows plus NIST AI RMF / ISO 42001 / OWASP LLM & Agentic / ATLAS / SAIF / NZ PSR columns.

    Falls back to the classic five columns when the governance package is unavailable. The extra
    columns are an alignment indicator, not a certification.
    """
    rows = build_compliance_rows(model)
    try:
        from axoltek.governance.crosswalk import extend_compliance_rows
    except Exception:  # governance package absent: keep the classic five columns
        return rows
    rows = extend_compliance_rows(rows, standards=standards)
    # The appended AI-standard columns carry only "status"; give them the same label/css contract
    # as the classic columns so templates never fall back to "N/A" for a met/partial/gap cell.
    for row in rows:
        for fw in row.get("frameworks") or []:
            st = fw.get("status", "n/a")
            fw.setdefault("status_key", STATUS_LABEL_KEYS.get(st, "comp.status_na"))
            fw.setdefault("status_css", STATUS_CSS.get(st, "na"))
    return rows
