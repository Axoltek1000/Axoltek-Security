# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Deterministic Facts Core Model Generator (report/report-model.json).

Design notes:
  - Generates the immutable facts core of findings, scores, coverage, and evidence chains.
  - Automation & AI layers may never modify, suppress, or hallucinate facts in this model.
  - Computes CVSS v3.1 mathematical base scores directly from vectors.
  - Enforces DOM-06: domains without evidence are marked 'not_assessed' and never scored.
"""

from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union

from axoltek.compromise.classifier import ClassifiedFlow, FlowClassifier, FlowVerdict
from axoltek.compromise.collector import ProcessRecord
from axoltek.intel.manager import IntelCacheManager
from axoltek.intel.prioritizer import ExposureState, MissionImpact
from axoltek.report.cvss import extract_or_calculate_cvss, score_to_severity

DOMAINS = [
    "Perimeter & Exposure",
    "Internal Network & Lateral Movement",
    "Identity & Access Management",
    "Endpoint & Workstation Security",
    "Privileged Access & Tier-0",
    "Active Directory & Kerberos",
    "Cloud & Infrastructure",
    "Database & Data Storage",
    "Web Application & API",
    "Email & Domain Anti-Spoofing",
    "Cryptographic & PKI Hygiene",
    "Purple-Team & Telemetry Visibility",
    # v2.9.3 (timing audit 1c): Axoltek handheld findings (workstream: wireless, DOM13-*.md,
    # assets/wireless-posture.json) are their own domain instead of being dropped.
    "Wireless & Physical Security",
]

# Findings that say a check was NOT evaluated (radio fault / nothing ran) are listed in the
# report but never make a domain "assessed" and never count toward its maturity.
_NOT_EVALUATED_MARK = "NOT-EVALUATED"
_DEVICE_SOURCES = ("axoltek-t-embed",)


def _is_not_evaluated(f: Dict[str, Any]) -> bool:
    if str(f.get("evaluated", "")).strip().lower() == "false":
        return True
    return _NOT_EVALUATED_MARK in str(f.get("id", "")).upper()


def _is_evidence_only(f: Dict[str, Any]) -> bool:
    """v2.9.3 review: a clean device result (NOTHING FOUND, healthy self-test, Info observation)
    is evidence that a check ran. It marks the domain assessed but is not a weakness, so it never
    lowers the maturity score."""
    return str(f.get("evidence_only", "")).strip().lower() == "true"


def load_wireless_posture(eng: Path) -> Dict[str, Any]:
    """assets/wireless-posture.json (written by the wireless assessor) -> compact summary."""
    p = eng / "assets" / "wireless-posture.json"
    if not p.is_file():
        return {"present": False, "evaluated": False}
    try:
        doc = json.loads(p.read_text(encoding="utf-8-sig"))
    except Exception:
        return {"present": True, "evaluated": False, "error": "unreadable"}
    ev = doc.get("evaluation") if isinstance(doc, dict) and isinstance(doc.get("evaluation"), dict) else {}
    score = ev.get("score")
    evaluated = (ev.get("evaluated") is not False and ev.get("assessed") is not False
                 and isinstance(score, (int, float)) and not isinstance(score, bool))
    faulted = ev.get("faulted_checks") if isinstance(ev.get("faulted_checks"), list) else []
    return {
        "present": True,
        "evaluated": bool(evaluated),
        "score": score if evaluated else None,
        "rating": ev.get("rating") if evaluated else "Not evaluated",
        "network_count": ev.get("network_count", 0),
        "faulted_checks": [str(x)[:40] for x in faulted][:20],
        "timestamp": doc.get("timestamp") if isinstance(doc, dict) else None,
    }


def load_device_events(eng: Path, limit_files: int = 31, limit_lines: int = 20000) -> Dict[str, Any]:
    """alerts/events-*.jsonl (signed device events accepted by the alert intake) -> counts by type."""
    d = eng / "alerts"
    out: Dict[str, Any] = {"total": 0, "by_type": {}, "files": 0}
    if not d.is_dir():
        return out
    lines_seen = 0
    for fp in sorted(d.glob("events-*.jsonl"))[-limit_files:]:
        out["files"] += 1
        try:
            text = fp.read_text(encoding="utf-8-sig")
        except Exception:
            continue
        for ln in text.splitlines():
            if lines_seen >= limit_lines:
                break
            ln = ln.strip()
            if not ln:
                continue
            lines_seen += 1
            try:
                ev = json.loads(ln)
            except Exception:
                continue
            if not isinstance(ev, dict):
                continue
            typ = re.sub(r"[^a-z0-9_]", "", str(ev.get("type") or ev.get("event_class") or "unknown").lower())[:32] or "unknown"
            out["total"] += 1
            out["by_type"][typ] = out["by_type"].get(typ, 0) + 1
    return out


#: Front-matter keys whose schema type is boolean ("true" / "false" in the markdown are read as booleans for the
#: schema check only; the finding keeps its text value as before).
_SCHEMA_BOOL_KEYS = ("synthetic",)


def finding_schema_issues(finding: Mapping[str, Any]) -> List[Dict[str, str]]:
    """Wave E (docs/dev/MILESTONE3-WAVE-DE-CONTRACT.md 3.7): the parsed front matter checked against
    ``data/findings.schema.json``. ``[]`` = valid; else ``[{"path", "code"}]`` (JSON pointers and codes only, never
    values). A schema that cannot be read makes every finding invalid (fail closed)."""
    doc: Dict[str, Any] = {}
    for k, v in finding.items():
        if k == "filename":
            continue
        if k in _SCHEMA_BOOL_KEYS and isinstance(v, str) and v.strip().lower() in ("true", "false"):
            doc[k] = v.strip().lower() == "true"
        elif k == "status" and isinstance(v, str):
            doc[k] = v.strip().lower()                       # writers use "Open" / "candidate" alike
        elif k == "confidence" and isinstance(v, str):
            # "confirmed (credentialed)" / "confirmed (credentialed read-only)": the word before the note counts
            doc[k] = re.sub(r"\s*\([^()]{0,120}\)\s*$", "", v.strip()).lower()
        else:
            doc[k] = v
    try:
        from axoltek import schema_check
        issues = schema_check.check(doc, "findings")
    except Exception as exc:
        code = getattr(exc, "code", "schema_missing")
        return [{"path": "", "code": code if code in ("schema_missing", "schema_unsupported") else "schema_missing"}]
    return [{"path": i.path, "code": i.code} for i in issues]


def parse_finding_markdown(filepath: Path, schema_issues: Optional[List[Dict[str, Any]]] = None
                           ) -> Optional[Dict[str, Any]]:
    """Parse a finding markdown file with key: value frontmatter lines.

    Wave E: the front matter must pass ``data/findings.schema.json``. An invalid finding is not returned (None);
    when ``schema_issues`` is a list, ``{"file": <name only>, "issues": [{path, code}]}`` is appended to it so the
    report can say how many files were left out and why."""
    try:
        # utf-8-sig: findings written by Windows PowerShell 5.1 carry a BOM; plain utf-8 left
        # it glued to the first key ("﻿id") and the whole finding was silently dropped.
        text = filepath.read_text(encoding="utf-8-sig")
    except Exception:
        return None

    finding: Dict[str, Any] = {"filename": filepath.name}
    lines = text.splitlines()

    for line in lines:
        if ":" in line:
            k, v = line.split(":", 1)
            k_clean = k.strip().lower()
            v_clean = v.strip()
            # Standard finding keys
            if k_clean in (
                "id", "title", "severity", "severity_rationale", "cvss", "cvss_version",
                "cve", "kev", "epss", "ssvc_decision", "ssvc", "workstream", "assets",
                "status", "check_id", "asset_key", "source", "synthetic", "description",
                "evidence", "attack_path", "mitre_attack", "business_impact", "remediation",
                "detection_engineering", "verification_steps", "owner", "effort", "framework_refs",
                # AI-Adversary Defence shared contract (optional): counter-matrix rows + Mandiant layer
                "counter_ids", "mandiant_layer",
                # v2.9.3 review: device records - fault / clean-evidence markers
                "evaluated", "evidence_only",
                # Vulnerability-match provenance (optional, single-line). Kept so the report can
                # tell 'potential' (banner/version inference) from 'confirmed (credentialed)'.
                # Rendered as a badge by report/supersede.py + templates. related_cves is a
                # comma-separated list and is deliberately NOT used for KEV lookup: that still
                # keys off the single 'cve' id only.
                "confidence", "match_source", "related_cves", "installed_version",
                "fixed_version", "kb", "merged_from", "credentialed_note"
            ):
                finding[k_clean] = v_clean

    if "id" not in finding or "title" not in finding:
        return None

    issues = finding_schema_issues(finding)
    if issues:
        if isinstance(schema_issues, list):
            schema_issues.append({"file": filepath.name, "issues": issues[:20]})
        return None

    # When this finding was last produced (file mtime): the lifecycle store (R-1) uses it as
    # first_seen / last_seen and to tell a genuine re-observation from a report rebuild.
    try:
        finding["observed_at"] = datetime.fromtimestamp(
            filepath.stat().st_mtime, tz=timezone.utc).replace(microsecond=0).isoformat()
    except Exception:
        pass

    # Calculate / verify CVSS
    raw_cvss = finding.get("cvss", "")
    score, vec, calculated_sev = extract_or_calculate_cvss(raw_cvss)
    finding["cvss_score"] = score
    finding["cvss_vector"] = vec
    if calculated_sev:
        finding["severity_normalized"] = calculated_sev
    else:
        finding["severity_normalized"] = finding.get("severity", "Medium").capitalize()

    return finding


def calculate_domain_maturity(
    findings: List[Dict[str, Any]],
    assessed_domains: set[str]
) -> Dict[str, Dict[str, Any]]:
    """Calculate 0.0 - 5.0 maturity scores and Essential Eight ratings per domain.

    Enforces DOM-06: unassessed domains are never scored.
    """
    maturity = {}

    for d in DOMAINS:
        if d not in assessed_domains:
            maturity[d] = {
                "status": "not_assessed",
                "score": None,
                "essential_eight_level": None,
                "findings_count": 0
            }
            continue

        # Count findings associated with this domain (a "not evaluated" note is not a finding)
        domain_findings = [f for f in findings if f.get("workstream", "").lower() in d.lower()
                           and not _is_not_evaluated(f) and not _is_evidence_only(f)]
        count = len(domain_findings)
        crit_high = [f for f in domain_findings if f.get("severity_normalized") in ("Critical", "High")]

        if crit_high:
            score = max(1.0, 3.0 - (len(crit_high) * 0.5))
            e8_level = 0
        elif count > 0:
            score = max(2.5, 4.0 - (count * 0.3))
            e8_level = 1
        else:
            score = 4.5
            e8_level = 2

        maturity[d] = {
            "status": "assessed",
            "score": round(score, 1),
            "essential_eight_level": e8_level,
            "findings_count": count
        }

    return maturity


def build_report_model(
    engagement_dir: Union[str, Path],
    demo_mode: bool = False,
    persist_lifecycle: bool = True,
    frameworks: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Build the deterministic facts core report model from engagement data.

    ``frameworks`` (optional, e.g. from ``--frameworks``) overrides ``scope.reporting.frameworks``
    for the framework gap views; unknown keys are dropped.
    """
    eng = Path(engagement_dir)
    findings_dir = eng / "findings"
    scope_path = eng / "scope.json"
    manifest_path = eng / "evidence" / "evidence-manifest.jsonl"
    inventory_path = eng / "assets" / "inventory.json"

    # 1. Scope (engagement JSON may carry a UTF-8 BOM from the PowerShell collectors)
    scope_data = {}
    if scope_path.exists():
        try:
            scope_data = json.loads(scope_path.read_text(encoding="utf-8-sig"))
        except Exception:
            pass

    # 2. Findings
    raw_findings = []
    synthetic_excluded = 0
    unreadable_findings: List[str] = []
    #: Wave E: findings whose front matter breaks data/findings.schema.json ({"file", "issues"}). They are also
    #: listed in unreadable_findings so the existing "could not be read" notice counts them (never silent).
    schema_issues: List[Dict[str, Any]] = []
    if findings_dir.exists():
        for fpath in findings_dir.glob("*.md"):
            if fpath.name.startswith("_"):
                continue
            f = parse_finding_markdown(fpath, schema_issues)
            if f is None:
                # Never drop a finding silently: the report states how many files could not be read.
                unreadable_findings.append(fpath.name)
                print(f"[report] WARNING: finding file could not be read and is not in the report: {fpath.name}",
                      file=sys.stderr)
                continue
            if f:
                # Synthetic filter: drop demo/fixture records on a real engagement, but count
                # them so the report can note the exclusion (parity with the legacy engine).
                is_synthetic = f.get("synthetic", "").lower() == "true"
                if is_synthetic and not demo_mode:
                    synthetic_excluded += 1
                    continue
                # v2.9.3 (timing audit 1c): Domain 13 files written before the workstream key
                # existed (DOM13-*.md) and device findings without one belong to "wireless".
                if not f.get("workstream") and (fpath.name.upper().startswith("DOM13-") or
                                                str(f.get("source", "")).lower().startswith(_DEVICE_SOURCES)):
                    f["workstream"] = "wireless"
                raw_findings.append(f)

    # 2b. Credentialed supersede (docs/CREDENTIALED-DEPTH-DESIGN.md 6.1, owner decision 6): after
    #     parsing + the synthetic filter, BEFORE KEV/EPSS enrichment and sorting. Confirmed results
    #     absorb potential banner matches; an authoritative "patched" rules a potential one out.
    #     A failure here never breaks the report: the findings are kept exactly as parsed.
    supersede_result: Dict[str, Any] = {}
    try:
        from axoltek.report.supersede import apply_supersede
        raw_findings, supersede_result = apply_supersede(raw_findings, eng)
    except Exception as exc:  # pragma: no cover - defensive
        print(f"[report] WARNING: credentialed supersede step skipped: {exc}", file=sys.stderr)
        supersede_result = {}

    intel = IntelCacheManager()

    # Enrich findings with KEV, EPSS, and SSVC threat intelligence
    for f in raw_findings:
        cve_id = f.get("cve", "")
        if cve_id and cve_id.upper().startswith("CVE-"):
            exposure = (
                ExposureState.OPEN
                if "perimeter" in f.get("workstream", "").lower() or "exposure" in f.get("workstream", "").lower()
                else ExposureState.CONTROLLED
            )
            impact = (
                MissionImpact.VERY_HIGH
                if f.get("severity_normalized") == "Critical"
                else (MissionImpact.HIGH if f.get("severity_normalized") == "High" else MissionImpact.MEDIUM)
            )
            ssvc_res = intel.prioritizer.evaluate(
                cve_id,
                exposure=exposure,
                impact=impact,
                base_severity=f.get("severity_normalized", "Medium")
            )
            f["in_cisa_kev"] = ssvc_res.in_kev
            f["epss_score"] = ssvc_res.epss_score
            f["epss_percentile"] = ssvc_res.epss_percentile
            f["ssvc_decision"] = ssvc_res.decision.value
            f["ssvc_rationale"] = ssvc_res.rationale
            if ssvc_res.in_kev and f.get("severity_normalized") in ("Low", "Medium"):
                f["severity_normalized"] = ssvc_res.recommended_severity

    # Sort findings: Critical -> High -> Medium -> Low -> None
    sev_rank = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "None": 0}
    raw_findings.sort(
        key=lambda x: (
            sev_rank.get(x.get("severity_normalized", "Medium"), 1),
            x.get("cvss_score") or 0.0
        ),
        reverse=True
    )

    # 2c. Per-host patch table (after enrichment so its severity / KEV counts match the report).
    host_patch_status: List[Dict[str, Any]] = []
    try:
        from axoltek.report.supersede import build_host_patch_status
        host_patch_status = build_host_patch_status(eng, raw_findings,
                                                    supersede_result.get("disproved_findings") or [])
    except Exception as exc:  # pragma: no cover - defensive
        print(f"[report] WARNING: per-host patch table skipped: {exc}", file=sys.stderr)

    # 3. Assessed Domains (derive from findings and discovered assets)
    assessed_domains = set()
    for f in raw_findings:
        if _is_not_evaluated(f):
            continue
        ws = f.get("workstream", "")
        for d in DOMAINS:
            if ws and ws.lower() in d.lower():
                assessed_domains.add(d)
    wireless_posture = load_wireless_posture(eng)
    if wireless_posture.get("evaluated"):
        assessed_domains.add("Wireless & Physical Security")
    device_events = load_device_events(eng)
    # v2.9.5 Smart Home Assist A0: region changes, pairings, gate refusals, homefs (raw-free rows).
    try:
        from axoltek.home import report_log as _home_log
        home_country = str((scope_data or {}).get("home_country") or "NZ").upper()[:2] if isinstance(scope_data, dict) else "NZ"
        home_assist = _home_log.load_section(eng, home_country)
    except Exception:
        home_assist = {"region_changes": [], "home_pairings": [], "tx_gate_refusals": 0, "homefs": {},
                       "time_unsynced": False, "findings": []}

    # By default, network and host reconnaissance always runs if inventory exists
    if inventory_path.exists() or len(scope_data.get("inScopeCidrs", [])) > 0:
        assessed_domains.add("Perimeter & Exposure")
        assessed_domains.add("Internal Network & Lateral Movement")

    # 4. Domain Maturity Scores
    maturity = calculate_domain_maturity(raw_findings, assessed_domains)

    # 5. Coverage Statement
    coverage = {
        "in_scope_cidrs": scope_data.get("inScopeCidrs", []),
        "in_scope_hosts": scope_data.get("inScopeHosts", []),
        "assessed_domain_count": len(assessed_domains),
        "total_domain_count": len(DOMAINS),
        "domains_assessed": sorted(list(assessed_domains)),
        "domains_unassessed": sorted([d for d in DOMAINS if d not in assessed_domains])
    }

    # 6. Evidence Manifest & Hash Chain Head
    evidence_meta = {"total_evidence_entries": 0, "chain_head_hash": None}
    if manifest_path.exists():
        try:
            lines = [ln.strip() for ln in manifest_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            evidence_meta["total_evidence_entries"] = len(lines)
            if lines:
                last_entry = json.loads(lines[-1])
                evidence_meta["chain_head_hash"] = last_entry.get("chain_hash") or last_entry.get("sha256")
        except Exception:
            pass

    # 6b. Tier-2/3 validation & purple-team canary telemetry records
    tier2_validations: List[Dict[str, Any]] = []
    tier23_path = eng / "assets" / "tier23-validation-results.json"
    if tier23_path.exists():
        try:
            recs = json.loads(tier23_path.read_text(encoding="utf-8-sig"))
            if isinstance(recs, list):
                for r in recs:
                    if not isinstance(r, dict):
                        continue
                    if str(r.get("synthetic", "")).lower() == "true" and not demo_mode:
                        synthetic_excluded += 1
                        continue
                    # Flatten display fields to a single line so an injected record title
                    # (newlines, "# heading", "id: F-..." front-matter) cannot break the
                    # Markdown structure. HTML injection is handled by Jinja autoescape.
                    clean = dict(r)
                    for fld in ("title", "summary", "details", "domain", "outcome",
                                "taskId", "target", "toolUsed", "remediation"):
                        if isinstance(clean.get(fld), str):
                            clean[fld] = re.sub(r"[\r\n]+", " ", clean[fld]).strip()
                    tier2_validations.append(clean)
        except Exception:
            pass

    # 7. Call-Home & Compromise Telemetry (Phase P5)
    call_home_path = eng / "assets" / "call-home-telemetry.json"
    call_home_flows = []
    raw_conns: List[Dict[str, Any]] = []
    proc_map: Dict[int, ProcessRecord] = {}

    if call_home_path.exists():
        try:
            ch_data = json.loads(call_home_path.read_text(encoding="utf-8"))
            # Provenance guard: a production report (demo_mode=False) must NEVER render
            # synthetic/demo telemetry. A stale `-DemoMode` collector file left in a real
            # engagement is ignored (treated as no capture) so no fake egress rows appear.
            is_synthetic = (str(ch_data.get("synthetic", "")).lower() == "true"
                            or bool(ch_data.get("demo_mode", False)))
            if is_synthetic and not demo_mode:
                raise ValueError("synthetic call-home telemetry excluded from production report")
            raw_conns = ch_data.get("connections", [])
            for k, p in ch_data.get("processes", {}).items():
                try:
                    pid = int(k)
                    proc_map[pid] = ProcessRecord(
                        pid=pid,
                        name=p.get("name", ""),
                        path=p.get("path", ""),
                        cmdline=p.get("cmdline", ""),
                        parent_pid=int(p.get("parent_pid", 0)),
                        parent_name=p.get("parent_name", ""),
                        sha256=p.get("sha256", ""),
                        signed=bool(p.get("signed", False)),
                        signer=p.get("signer", "")
                    )
                except Exception:
                    pass
        except Exception:
            pass
    elif demo_mode:
        # Synthetic demo call-home telemetry
        raw_conns = [
            {"src_ip": "192.168.1.50", "src_port": 51234, "remote_ip": "13.32.10.15", "remote_port": 443, "proto": "tcp", "pid": 1104, "process_name": "aws_sync.exe"},
            {"src_ip": "192.168.1.50", "src_port": 51235, "remote_ip": "34.64.4.12", "remote_port": 443, "proto": "tcp", "pid": 1208, "process_name": "gcloud_proxy.exe"},
            {"src_ip": "192.168.1.50", "src_port": 51236, "remote_ip": "198.51.100.23", "remote_port": 443, "proto": "tcp", "pid": 4412, "process_name": "updater_svc.exe"},
            {"src_ip": "192.168.1.50", "src_port": 51237, "remote_ip": "203.0.113.88", "remote_port": 8080, "proto": "tcp", "pid": 5510, "process_name": "rundll32.exe"},
            {"src_ip": "192.168.1.50", "src_port": 51238, "remote_ip": "1.1.1.1", "remote_port": 53, "proto": "udp", "pid": 800, "process_name": "dns_cache.exe"}
        ]
        proc_map = {
            1104: ProcessRecord(1104, "aws_sync.exe", "C:\\Program Files\\AWS\\sync.exe", "", 600, "services.exe", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", True, "Amazon.com, Inc."),
            1208: ProcessRecord(1208, "gcloud_proxy.exe", "C:\\Program Files\\Google\\proxy.exe", "", 600, "services.exe", "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e", True, "Google LLC"),
            4412: ProcessRecord(4412, "updater_svc.exe", "C:\\Windows\\Temp\\updater_svc.exe", "", 1024, "cmd.exe", "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9", False, "Unsigned"),
            5510: ProcessRecord(5510, "rundll32.exe", "C:\\Windows\\System32\\rundll32.exe", "", 1024, "powershell.exe", "c0535e4be2b79ffd93291305436bf889314e4a3faec05ecffcbb7ff3109190e7", False, "Unsigned / Process Injection"),
            800: ProcessRecord(800, "dns_cache.exe", "C:\\Windows\\System32\\svchost.exe", "", 600, "services.exe", "11f6ad8ec52a2984abaafd7c3b516503785c2072454ce184067b84158c533242", True, "Microsoft Windows")
        }

    classifier = FlowClassifier(intel)
    classified = classifier.classify_flows(raw_conns, proc_map)
    call_home_summary = classifier.summarize(classified)
    call_home_flows = [c.to_dict() for c in classified]

    # 7a. Internet-facing exposure (optional input for the exposure world map).
    external_exposure = _load_external_exposure(eng, demo_mode=demo_mode)

    # Assemble Model
    model = {
        "schema": "axoltek.report-model/1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "demo_mode": demo_mode,
        "engagement_id": scope_data.get("engagementId", "ENG-ADHOC"),
        "company_name": scope_data.get("companyName", "Assessment Target"),
        "authorized_by": scope_data.get("authorizedBy", ""),
        "findings_summary": {
            "total": len(raw_findings),
            "critical": sum(1 for f in raw_findings if f.get("severity_normalized") == "Critical"),
            "high": sum(1 for f in raw_findings if f.get("severity_normalized") == "High"),
            "medium": sum(1 for f in raw_findings if f.get("severity_normalized") == "Medium"),
            "low": sum(1 for f in raw_findings if f.get("severity_normalized") == "Low"),
        },
        "findings": raw_findings,
        "synthetic_excluded": synthetic_excluded,
        "unreadable_findings": sorted(unreadable_findings),
        "schema_issues": sorted(schema_issues, key=lambda s: s["file"]),
        "schema_skipped": len(schema_issues),
        "tier2_validations": tier2_validations,
        "maturity_scorecard": maturity,
        "coverage": coverage,
        "wireless_posture": wireless_posture,   # v2.9.3 (timing audit 1c)
        "device_events": device_events,
        "home_assist": home_assist,             # v2.9.5 Smart Home Assist A0
        "evidence_integrity": evidence_meta,
        "call_home_summary": call_home_summary,
        "call_home_flows": call_home_flows,
        "external_exposure": external_exposure,
        # Credentialed supersede (design 6.1): ruled-out potentials, run summary, per-host table.
        "disproved_findings": supersede_result.get("disproved_findings") or [],
        "credentialed_summary": supersede_result.get("credentialed_summary") or {"assessed": False},
        "host_patch_status": host_patch_status,
    }

    # 7b. AI-Adversary Defence sections (roadmap R-1, Rep-1, Rep-2, Rep-4). Each is optional:
    #     a missing contract file yields "not assessed", and a failure never breaks the report.
    attach_ai_adversary_sections(model, eng, demo_mode=demo_mode, persist=persist_lifecycle,
                                 aliases=supersede_result.get("lifecycle_aliases") or None,
                                 system_closures=supersede_result.get("system_closures") or None,
                                 supersede_applied=bool(supersede_result))

    # 7c. Framework gap views (docs/CREDENTIALED-DEPTH-DESIGN.md 2.21 / 3.13 / section 7). Built
    #     after lifecycle so closed findings do not count as observed gaps. Never breaks the report.
    attach_gap_views(model, eng, scope_data, frameworks=frameworks, demo_mode=demo_mode)

    # 7d. Third-party data sources this report used (design-C 6.4): the report footers print only
    #     their attribution strings (axoltek/legal.py DATA_ATTRIBUTIONS). Never breaks the report.
    try:
        from axoltek.legal import data_sources_used
        _feeds = ["kev"] if (model.get("advisories") or {}).get("kev_rows") else []
        _manifest = None
        try:
            _manifest = json.loads((Path(intel.cache_dir) / "manifest.json").read_text(encoding="utf-8-sig"))
        except Exception:
            _manifest = None
        model["data_sources_used"] = data_sources_used(
            list(model.get("findings") or []) + list(model.get("disproved_findings") or []),
            feeds=_feeds, feed_manifest=_manifest)
    except Exception as exc:  # pragma: no cover - defensive
        print(f"[report] WARNING: data-source attribution list skipped: {exc}", file=sys.stderr)

    # 8. P6 Attack Graph Generation
    from axoltek.graph.builder import build_attack_graph
    from axoltek.detections.sigma import generate_sigma_rule
    from axoltek.detections.transpiler import transpile_to_kql, transpile_to_spl
    from axoltek.detections.remediation import generate_remediation_script

    attack_graph = build_attack_graph(model, compromise_flows=call_home_flows)
    graph_path = eng / "assets" / "attack-graph.json"
    attack_graph.save_json(graph_path)

    # 9. P6 Detection-as-Code & Review-Before-Run Remediation
    sigma_dir = eng / "assets" / "detections" / "sigma"
    sentinel_dir = eng / "assets" / "detections" / "sentinel"
    splunk_dir = eng / "assets" / "detections" / "splunk"
    remediation_dir = eng / "assets" / "remediation"
    for d in (sigma_dir, sentinel_dir, splunk_dir, remediation_dir):
        d.mkdir(parents=True, exist_ok=True)

    detections_list = []
    remediations_list = []
    for f in raw_findings:
        f_id = f.get("id", "F-UNKNOWN")
        yaml_str, rule_dict = generate_sigma_rule(f)
        (sigma_dir / f"{f_id.lower()}.yml").write_text(yaml_str, encoding="utf-8")

        kql_str = transpile_to_kql(rule_dict)
        (sentinel_dir / f"{f_id.lower()}.kql").write_text(kql_str, encoding="utf-8")

        spl_str = transpile_to_spl(rule_dict)
        (splunk_dir / f"{f_id.lower()}.spl").write_text(spl_str, encoding="utf-8")

        rem_fname, rem_script = generate_remediation_script(f)
        (remediation_dir / rem_fname).write_text(rem_script, encoding="utf-8")

        detections_list.append({
            "finding_id": f_id,
            "title": rule_dict.get("title", ""),
            "sigma_yaml": yaml_str,
            "kql": kql_str,
            "spl": spl_str
        })
        remediations_list.append({
            "finding_id": f_id,
            "filename": rem_fname,
            "script": rem_script
        })

    model["attack_graph_summary"] = attack_graph.summary()
    model["attack_graph"] = attack_graph.to_dict()
    model["detections"] = detections_list
    model["remediations"] = remediations_list
    model["detections_summary"] = {
        "rules_generated": len(detections_list),
        "siem_queries_generated": len(detections_list) * 2,
        "remediation_scripts_generated": len(remediations_list)
    }

    return model


_EXPOSURE_LIST_KEYS = ("public_services", "cloud_regions")
_EXPOSURE_ROW_KEYS = ("ip", "port", "service", "label", "risk", "severity", "provider", "region",
                      "resources", "count", "lat", "lon", "latitude", "longitude",
                      "country_code", "country_name")


def _load_external_exposure(eng: Path, demo_mode: bool = False) -> Dict[str, Any]:
    """Read ``assets/external-exposure.json`` -> ``{"public_services": [...], "cloud_regions": [...]}``.

    Optional input for the exposure world map (report/exposure_map.py). Only the known row keys are
    kept, so the file cannot inject other model data. Provenance guard as for call-home telemetry: a
    file (or row) stamped ``synthetic`` / ``demo_mode`` is ignored in a production report. Missing or
    unreadable input gives empty lists (the map is then hidden); never raises.
    """
    out: Dict[str, Any] = {k: [] for k in _EXPOSURE_LIST_KEYS}
    try:
        data = json.loads((eng / "assets" / "external-exposure.json").read_text(encoding="utf-8-sig"))
    except Exception:
        return out
    if not isinstance(data, dict):
        return out

    def synthetic(obj: Dict[str, Any]) -> bool:
        return str(obj.get("synthetic", "")).lower() == "true" or obj.get("demo_mode") is True

    if synthetic(data) and not demo_mode:
        return out
    for key in _EXPOSURE_LIST_KEYS:
        for row in data.get(key) or []:
            if not isinstance(row, dict) or (synthetic(row) and not demo_mode):
                continue
            clean = {k: row[k] for k in _EXPOSURE_ROW_KEYS
                     if k in row and isinstance(row[k], (str, int, float)) and not isinstance(row[k], bool)}
            if clean:
                out[key].append(clean)
    return out


def attach_gap_views(
    model: Dict[str, Any],
    engagement_dir: Union[str, Path],
    scope_data: Optional[Dict[str, Any]] = None,
    frameworks: Optional[List[str]] = None,
    demo_mode: bool = False,
) -> Dict[str, Any]:
    """Add ``check_results``, ``selected_frameworks`` (alias ``frameworks_selected``),
    ``frameworks_selected_source`` and ``gap_views`` to the model (all additive keys).

    Check results come from ``evidence/check-results.jsonl`` (+ sealed snapshots). Frameworks:
    ``frameworks`` (CLI) > ``scope.reporting.frameworks`` > the engagement's org-profile default
    (``org-profile.json``) > none. Unknown framework keys are dropped, never used as paths. A
    failure leaves empty values and a ``section_errors`` entry; it never breaks the report.
    """
    eng = Path(engagement_dir)
    scope = scope_data if isinstance(scope_data, dict) else {}
    model["check_results"] = []
    model["selected_frameworks"] = []
    model["frameworks_selected"] = model["selected_frameworks"]
    model["frameworks_selected_source"] = "none"
    model["gap_views"] = []
    errors: List[str] = []
    results_ok = True
    try:
        from axoltek.guard.check_results import load_check_results
        recs = load_check_results(eng)
        if not demo_mode:
            # Provenance guard (same rule as findings): synthetic records never reach a real report.
            # load_check_results keeps extra keys, so a "synthetic": true line is dropped here.
            recs = [r for r in recs if str(r.get("synthetic", "")).lower() != "true"]
        model["check_results"] = recs
    except Exception as exc:
        # Unreadable is not "none recorded": the views say so instead of claiming no results exist.
        results_ok = False
        errors.append(f"check_results: {exc}")
    try:
        from axoltek.governance import gap_view as GV
        fws, source = GV.resolve_frameworks(scope, cli=frameworks,
                                            org_profile_id=GV.read_org_profile_id(eng))
        model["selected_frameworks"] = fws
        model["frameworks_selected"] = fws
        model["frameworks_selected_source"] = source
        if fws:
            model["gap_views"] = GV.build_gap_views(
                model, fws, check_results=model["check_results"],
                evidence_index=GV.evidence_index_from_manifest(eng), cde=GV.resolve_cde(scope),
                check_results_readable=results_ok)
    except Exception as exc:  # pragma: no cover - defensive
        errors.append(f"gap_views: {exc}")
        print(f"[report] WARNING: framework gap views skipped: {exc}", file=sys.stderr)
    if errors:
        model.setdefault("section_errors", []).extend(errors)
    return model


def attach_ai_adversary_sections(
    model: Dict[str, Any],
    engagement_dir: Union[str, Path],
    demo_mode: bool = False,
    now: Optional[datetime] = None,
    persist: bool = True,
    aliases: Optional[Dict[str, str]] = None,
    system_closures: Optional[List[Dict[str, Any]]] = None,
    supersede_applied: bool = False,
) -> Dict[str, Any]:
    """Add lifecycle, ai_readiness, advisories and trends to the model (all additive keys).

    ``aliases`` / ``system_closures`` come from report/supersede.apply_supersede: superseded
    fingerprints fold into their credentialed replacement, and potentials ruled out by an
    authoritative credentialed check close as false_positive (system reason credentialed-check).
    ``supersede_applied`` says ``model["findings"]`` went through apply_supersede (also with zero
    closures), which is what lets the lifecycle reopen a lapsed system closure.

    The lifecycle store (lifecycle/triage.json) is persisted only for real engagements: a
    demo build reads it but never writes, so demo data cannot leak into a real history. A
    dry run (persist=False) also reads without writing.
    """
    eng = Path(engagement_dir)
    now = now or datetime.now(timezone.utc)
    errors: List[str] = []
    findings = model.get("findings") or []

    lifecycle: Dict[str, Any] = {"assessed": False, "persisted": False, "metrics": None, "history": []}
    try:
        from axoltek.lifecycle.store import (
            update_engagement, finding_fingerprint, parse_time, DEFAULT_SLA_DAYS, DEFAULT_KEV_SLA_DAYS,
        )
        res = update_engagement(eng, findings=findings, now=now, write=persist and not demo_mode, demo_mode=demo_mode,
                                aliases=aliases, system_closures=system_closures,
                                supersede_applied=supersede_applied)
        triage = res.get("entries") or {}
        for f in findings:
            fp = finding_fingerprint(f)
            e = triage.get(fp) or {}
            f["fingerprint"] = fp
            f["lifecycle_state"] = e.get("state", "open")
            f["first_seen"] = e.get("first_seen") or f.get("observed_at")
            f["lifecycle_owner"] = e.get("owner")
            first = parse_time(f.get("first_seen"))
            if first is not None:
                # Clamped like lifecycle.store metrics: clock skew (first_seen from a file mtime ahead of
                # "now") must never print a negative "open for" age.
                age = round(max(0.0, (now - first).total_seconds() / 86400.0), 1)
                f["lifecycle_age_days"] = age
                sev = f.get("severity_normalized") or "Medium"
                limit = float(DEFAULT_SLA_DAYS.get(sev, DEFAULT_SLA_DAYS["Medium"]))
                if f.get("in_cisa_kev"):
                    limit = min(limit, DEFAULT_KEV_SLA_DAYS)
                due = first.timestamp() + limit * 86400.0
                f["lifecycle_due"] = datetime.fromtimestamp(due, tz=timezone.utc).date().isoformat()
                f["lifecycle_overdue"] = f["lifecycle_state"] in ("open", "retest_failed", "remediated_pending_retest") and now.timestamp() > due
        lifecycle = {"assessed": bool(triage), "persisted": bool(res.get("persisted")),
                     "metrics": res["metrics"], "history": res["history"],
                     "changes": res["changes"]}
    except Exception as exc:  # pragma: no cover - defensive
        errors.append(f"lifecycle: {exc}")
    model["lifecycle"] = lifecycle

    try:
        from axoltek.report.ai_readiness import build_advisories
        model["advisories"] = build_advisories(eng, now=now, demo_mode=demo_mode)
    except Exception as exc:  # pragma: no cover - defensive
        errors.append(f"advisories: {exc}")
        model["advisories"] = {"assessed": False, "rows": [], "kev_rows": [], "freshness": "not_assessed"}

    try:
        from axoltek.report.ai_readiness import build_ai_readiness
        model["ai_readiness"] = build_ai_readiness(eng, findings, coverage=model.get("coverage"),
                                                   lifecycle_metrics=lifecycle.get("metrics"),
                                                   demo_mode=demo_mode)
    except Exception as exc:  # pragma: no cover - defensive
        errors.append(f"ai_readiness: {exc}")
        model["ai_readiness"] = {"assessed": False, "rows": [], "layers": []}

    try:
        from axoltek.report.ai_readiness import build_trends
        model["trends"] = build_trends(lifecycle.get("metrics"), lifecycle.get("history"))
    except Exception as exc:  # pragma: no cover - defensive
        errors.append(f"trends: {exc}")
        model["trends"] = {"assessed": False, "points": [], "series": {}, "delta": {}}

    if errors:
        model["section_errors"] = errors
    return model


def save_report_model(model: Dict[str, Any], output_path: Union[str, Path]) -> Path:
    """Save report-model.json atomically."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f"{target.name}.tmp-{os.getpid()}")

    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(model, f, indent=2)

    os.replace(tmp, target)
    return target


if __name__ == "__main__":
    import argparse
    import sys

    parser = argparse.ArgumentParser(description="Axoltek Deterministic Facts Core Generator")
    parser.add_argument("engagement_dir", help="Path to engagement directory")
    parser.add_argument("--out", help="Custom output path for report-model.json")
    parser.add_argument("--demo-mode", action="store_true", help="Include synthetic demo findings")
    args = parser.parse_args()

    try:
        m = build_report_model(args.engagement_dir, demo_mode=args.demo_mode)
        out_p = Path(args.out) if args.out else Path(args.engagement_dir) / "report" / "report-model.json"
        save_report_model(m, out_p)
        print(f"Report model saved: {out_p}")
    except Exception as e:
        print(f"Error building report model: {e}", file=sys.stderr)
        sys.exit(1)

