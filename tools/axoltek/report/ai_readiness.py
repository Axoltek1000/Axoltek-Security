# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""AI-Adversary Defence report sections (roadmap Rep-1, Rep-2, Rep-3, Rep-4).

Deterministic builders that turn engagement data into plain dicts the Jinja templates
render. No LLM, no network, no command generation: every number comes from a file in the
engagement (or the repo's static data), and every optional input that is absent yields a
"not assessed" state rather than a guess.

Inputs (all optional; absent or unreadable => "Not assessed", never an exception):
  <engagement>/intel/advisory-matches.json      (intel lane, TI-1)
  <engagement>/intel/kev-emergency.json         (intel lane, R-2)
  <engagement>/findings/telemetry-prereqs.json  (discovery lane, D-0) - gates detection claims
  <engagement>/findings/ai-config-scan.json     (discovery lane, S-4/AI-1)
  <engagement>/findings/tempo.json              (detect lane, D-4) - measured MTTD/MTTC
  <engagement>/assets/tempo-estimate.json       (operator estimate, clearly labelled)
  <engagement>/lifecycle/triage.json            (R-1, this lane)
  data/ai-readiness/counter-matrix.json         (21-row counter matrix, Appendix A)
  data/ai-readiness/insurer-questionnaire.json  (Rep-3 insurer mapping)

Every string taken from an input file is flattened to one line and length-capped here;
HTML escaping is done by Jinja autoescape and Markdown table cells use the ``mdcell``
filter, so a hostile advisory title can neither break the HTML nor the Markdown.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple, Union

REPO_ROOT = Path(__file__).resolve().parents[3]
DATA_DIR = REPO_ROOT / "data" / "ai-readiness"
COUNTER_MATRIX_PATH = DATA_DIR / "counter-matrix.json"
INSURER_PATH = DATA_DIR / "insurer-questionnaire.json"

# Attacker tempo reported by GTIG/Mandiant: foothold to deep access in 15 minutes to 4 hours.
AGENT_WINDOW_FAST_MIN = 15.0
AGENT_WINDOW_SLOW_MIN = 240.0
# Exploits for disclosed bugs were built within ~24 hours (exploit_agent, PaperCut).
EXPLOIT_TEMPO_HOURS = 24.0
# Shared intel staleness defaults: warn after 24 h; after 7 days never claim "current".
STALE_WARN_HOURS = 24.0
STALE_NOT_CURRENT_HOURS = 168.0

SEV_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0, "None": 0}
OPEN_STATES = {"open", "remediated_pending_retest", "retest_failed"}

GTIG_STAGES: List[str] = [
    "Prompting",
    "LLMs inside malware",
    "Automation with a human in the loop",
    "Experimenting with autonomous frameworks",
    "Several lifecycle stages run by LLM tooling in the wild",
    "Multi-agent, unsophisticated attacks with little human input",
    "Sophisticated, fully autonomous attacks",
]
GTIG_CURRENT_STAGE = 5
GTIG_SOURCES: List[Dict[str, str]] = [
    {"title": "GTIG AI Threat Tracker: Agentic Threat Activity Crosses a Significant Threshold (GTIG + Mandiant, 17 Nov 2026)",
     "url": "https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold"},
    {"title": "ARTEX and Friends: Enter Agentic Offensive Frameworks (GTIG / Mandiant, 31 Oct 2026)",
     "url": "https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks"},
]

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_TECH_RE = re.compile(r"(?<![A-Za-z0-9])((?:AML\.)?T\d{4}(?:\.\d{3})?)(?![0-9])")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f\u2028\u2029]+")


# --------------------------------------------------------------------------- small helpers
def _now() -> datetime:
    return datetime.now(timezone.utc)


def flat(value: Any, limit: int = 300) -> str:
    """One-line, length-capped text (untrusted input is data; never markup or structure)."""
    if value is None:
        return ""
    s = _CTRL_RE.sub(" ", str(value))
    s = re.sub(r"\s+", " ", s).strip()
    if len(s) > limit:
        s = s[: limit - 1].rstrip() + "…"
    return s


def safe_url(value: Any) -> Optional[str]:
    """Only plain http(s) URLs without quotes/whitespace survive; anything else is dropped."""
    s = str(value or "").strip()
    if not s or len(s) > 500 or not re.match(r"^https?://[^\s\"'<>`]+$", s, re.IGNORECASE):
        return None
    return s


def parse_time(value: Any) -> Optional[datetime]:
    from axoltek.lifecycle.store import parse_time as _pt
    return _pt(value)


def _read_json(path: Path) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except Exception:
        return None


def _is_synthetic(obj: Any) -> bool:
    if not isinstance(obj, dict):
        return False
    flag = str(obj.get("synthetic", "")).strip().lower() == "true"
    return flag or obj.get("demo_mode") is True or obj.get("demoMode") is True


def read_contract(path: Path, demo_mode: bool = False) -> Any:
    """Read an optional contract file. Demo/synthetic data never reaches a real report:
    a file stamped synthetic/demo is ignored unless demo_mode, and so are stamped items."""
    data = _read_json(path)
    if data is None:
        return None
    if _is_synthetic(data) and not demo_mode:
        return None
    if isinstance(data, dict) and not demo_mode:
        for key in ("items", "checks"):
            if isinstance(data.get(key), list):
                data[key] = [i for i in data[key] if not _is_synthetic(i)]
    return data


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, str):
        return [p.strip() for p in re.split(r"[,;|]", value) if p.strip()]
    return [value]


def _sev(f: Dict[str, Any]) -> str:
    return str(f.get("severity_normalized") or f.get("severity") or "Medium").strip().capitalize() or "Medium"


def _is_kev(f: Dict[str, Any]) -> bool:
    v = f.get("in_cisa_kev")
    if v is None:
        v = f.get("kev")
    return v is True or str(v).strip().lower() in ("true", "yes", "1")


def _date(value: Any) -> Optional[str]:
    dt = parse_time(value)
    return dt.date().isoformat() if dt else None


def load_counter_matrix(path: Optional[Path] = None) -> Dict[str, Any]:
    data = _read_json(path or COUNTER_MATRIX_PATH)
    if not isinstance(data, dict) or not isinstance(data.get("rows"), list):
        return {"rows": [], "mandiant_layers": []}
    return data


def finding_techniques(f: Dict[str, Any]) -> List[str]:
    text = " ".join(str(f.get(k) or "") for k in ("mitre_attack", "framework_refs", "attack_techniques"))
    return sorted({m.group(1).upper() for m in _TECH_RE.finditer(text)})


def _kw_hit(keyword: str, text: str) -> bool:
    return re.search(r"(?<![a-z0-9])" + re.escape(keyword.lower()) + r"(?![a-z0-9])", text) is not None


def map_finding(f: Dict[str, Any], rows: List[Dict[str, Any]]) -> List[str]:
    """Counter-matrix rows (C01..C21) a finding maps to, by explicit ids or deterministic rules."""
    valid = {r.get("id") for r in rows}
    ids: Set[str] = {str(c).strip().upper() for c in _as_list(f.get("counter_ids")) if str(c).strip().upper() in valid}
    check = str(f.get("check_id") or "").strip().lower()
    ws = str(f.get("workstream") or "").strip().lower()
    title = str(f.get("title") or "").lower()
    techs = finding_techniques(f)
    has_cve = bool(str(f.get("cve") or "").upper().startswith("CVE-")) or _is_kev(f)
    for r in rows:
        m = r.get("match") or {}
        if check and any(check.startswith(p.lower()) for p in m.get("check_id_prefixes") or []):
            ids.add(r["id"]); continue
        if ws and ws in [w.lower() for w in m.get("workstreams") or []]:
            ids.add(r["id"]); continue
        if any(t == mt.upper() or t.startswith(mt.upper() + ".") for t in techs for mt in m.get("attack_techniques") or []):
            ids.add(r["id"]); continue
        if title and any(_kw_hit(k, title) for k in m.get("keywords") or []):
            ids.add(r["id"]); continue
        if m.get("has_cve") and has_cve:
            ids.add(r["id"])
    return sorted(ids)


def _exposure(f: Dict[str, Any]) -> str:
    """open | accepted | closed, from the lifecycle state (default open)."""
    state = str(f.get("lifecycle_state") or "open")
    if state in OPEN_STATES:
        return "open"
    if state == "risk_accepted":
        return "accepted"
    return "closed"


# --------------------------------------------------------------------------- telemetry (D-0 gate)
# Producer vocabularies differ: the discovery lane keys host checks on the OS ("windows", "linux",
# "macos"), while the counter matrix links rows to "identity", "endpoint", "network", "cloud",
# "database", "web" and "ai". Map on the consumer side (no contract change); unknown values pass through.
TELEMETRY_DOMAIN_ALIASES = {
    "windows": "endpoint", "linux": "endpoint", "macos": "endpoint", "host": "endpoint",
    "db": "database", "databases": "database", "databases & dspm": "database", "dspm": "database",
    "aws": "cloud", "azure": "cloud", "gcp": "cloud",
    "ad": "identity", "active directory": "identity",
}

# Role-scoped checks: Invoke-ExpandedDiscovery writes DC-only audit subcategories as not_assessed on
# member servers. Newer producers mark them "applicable": false; older files only carry this evidence.
_ROLE_SCOPED_EVIDENCE = re.compile(r"^\s*applies to domain controllers; this host is not a DC", re.IGNORECASE)


def normalize_telemetry_domain(value: Any) -> str:
    dom = flat(value or "general", 40).lower() or "general"
    dom = re.sub(r"^\d+\.\s*", "", dom) or "general"  # "4. Databases & DSPM" (workstream numbering)
    return TELEMETRY_DOMAIN_ALIASES.get(dom, dom)


def _not_applicable(c: Dict[str, Any], status: str) -> bool:
    """A role-scoped check that does not apply to this host. Only ever a not_assessed check:
    it is excluded from the domain roll-up, never counted as a pass."""
    if status != "not_assessed":
        return False
    app = c.get("applicable")
    if app is False or str(app).strip().lower() == "false":
        return True
    return bool(_ROLE_SCOPED_EVIDENCE.match(str(c.get("evidence") or "")))


def load_telemetry_prereqs(eng: Path, demo_mode: bool = False) -> Dict[str, Any]:
    # Provenance is per check (cloud/telemetry.py): a file that mixes real and demo checks keeps the
    # real ones in a real report. Checks without a per-check stamp inherit the file-level flag.
    data = _read_json(eng / "findings" / "telemetry-prereqs.json")
    checks = data.get("checks") if isinstance(data, dict) else None
    if not isinstance(checks, list):
        return {"present": False, "domains": {}, "checks": []}
    file_syn = _is_synthetic(data)
    # A file-level demo_mode/demoMode stamp means the whole file came from a demo run; no producer
    # writes it on a mixed file, so it overrides any per-check "synthetic": false.
    file_demo = data.get("demo_mode") is True or data.get("demoMode") is True
    domains: Dict[str, Dict[str, Any]] = {}
    clean: List[Dict[str, Any]] = []
    dropped = 0
    for c in checks[:500]:
        if not isinstance(c, dict):
            continue
        # Any per-check stamp (synthetic / demo_mode / demoMode) marks it synthetic; a missing or
        # null "synthetic" stamp inherits the file-level flag. Never loosen: either source wins.
        syn = file_demo or _is_synthetic(c) or (c.get("synthetic") is None and file_syn)
        if syn and not demo_mode:
            dropped += 1
            continue
        status = str(c.get("status") or "not_assessed").strip().lower()
        if status not in ("pass", "fail", "not_assessed"):
            status = "not_assessed"
        raw_dom = flat(c.get("domain") or "general", 40).lower() or "general"
        dom = normalize_telemetry_domain(raw_dom)
        if _not_applicable(c, status):
            status = "not_applicable"
        item = {"id": flat(c.get("id"), 60), "domain": dom, "description": flat(c.get("description"), 200),
                "status": status, "evidence": flat(c.get("evidence"), 200)}
        if raw_dom != dom:
            item["source_domain"] = raw_dom
        clean.append(item)
        d = domains.setdefault(dom, {"pass": 0, "fail": 0, "not_assessed": 0, "not_applicable": 0, "failing": []})
        d[status] += 1
        if status == "fail":
            d["failing"].append(item["id"] or item["description"])
    if file_syn and not demo_mode and not clean:
        return {"present": False, "domains": {}, "checks": [], "synthetic_dropped": dropped}
    for d in domains.values():
        if d["fail"]:
            d["status"] = "fail"
        elif d["pass"] and not d["not_assessed"]:
            d["status"] = "pass"
        elif d["pass"]:
            d["status"] = "partial"
        else:
            d["status"] = "not_assessed"
    return {"present": True, "domains": domains, "checks": clean, "synthetic_dropped": dropped}


# --------------------------------------------------------------------------- tempo
def _minutes(obj: Dict[str, Any], stem: str) -> Optional[float]:
    for key, factor in ((f"{stem}_minutes", 1.0), (f"{stem}_min", 1.0), (f"{stem}_seconds", 1 / 60.0),
                        (f"{stem}_hours", 60.0)):
        v = obj.get(key)
        if isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0:
            return round(float(v) * factor, 1)
    return None


def _extract_tempo(data: Any) -> Tuple[Optional[float], Optional[float]]:
    if not isinstance(data, dict):
        return None, None
    for cand in (data, data.get("summary"), data.get("metrics"), data.get("measured")):
        if isinstance(cand, dict):
            mttd, mttc = _minutes(cand, "mttd"), _minutes(cand, "mttc")
            if mttd is not None or mttc is not None:
                return mttd, mttc
    return None, None


def _attacker_tempo(data: Any) -> Optional[Dict[str, Any]]:
    """Measured ATTACKER tempo from the D-4 correlator (graph/tempo.py). This is how fast observed
    identities moved, not the organisation's time to detect / contain; it is shown beside, never
    instead of, MTTD/MTTC."""
    if not isinstance(data, dict):
        return None
    s = data.get("summary")
    if not isinstance(s, dict) or not isinstance(s.get("identities"), int) or isinstance(s.get("identities"), bool):
        return None

    def _num(v: Any) -> Optional[float]:
        return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0 else None

    fastest = _num(s.get("fastest_anomaly_to_privilege_seconds"))
    return {"provenance": "measured", "source": "findings/tempo.json",
            "identities": int(s["identities"]),
            "agent_like_identities": int(_num(s.get("agent_like_identities")) or 0),
            "suspicious_identities": int(_num(s.get("suspicious_identities")) or 0),
            "max_agent_tempo_score": int(_num(s.get("max_agent_tempo_score")) or 0),
            "fastest_anomaly_to_privilege_minutes": None if fastest is None else round(fastest / 60.0, 1)}


def build_tempo(eng: Path, lifecycle_metrics: Optional[Dict[str, Any]], demo_mode: bool = False) -> Dict[str, Any]:
    """Time-to-contain vs agent tempo. Measured beats estimate; neither => not assessed."""
    out: Dict[str, Any] = {"provenance": "not_assessed", "mttd_minutes": None, "mttc_minutes": None,
                           "total_minutes": None, "verdict": "not_assessed", "source": None,
                           "window_fast_minutes": AGENT_WINDOW_FAST_MIN, "window_slow_minutes": AGENT_WINDOW_SLOW_MIN}
    tempo_doc = read_contract(eng / "findings" / "tempo.json", demo_mode)
    out["attacker_tempo"] = _attacker_tempo(tempo_doc)
    mttd, mttc = _extract_tempo(tempo_doc)
    if mttd is not None or mttc is not None:
        out.update(provenance="measured", source="findings/tempo.json")
    else:
        est = read_contract(eng / "assets" / "tempo-estimate.json", demo_mode)
        mttd, mttc = _extract_tempo(est)
        if mttd is not None or mttc is not None:
            out.update(provenance="estimate", source="assets/tempo-estimate.json",
                       estimated_by=flat((est or {}).get("estimated_by"), 80) or None)
    if out["provenance"] != "not_assessed":
        total = round((mttd or 0.0) + (mttc or 0.0), 1)
        out.update(mttd_minutes=mttd, mttc_minutes=mttc, total_minutes=total,
                   partial=(mttd is None or mttc is None))
        if total <= AGENT_WINDOW_FAST_MIN:
            out["verdict"] = "inside"
        elif total <= AGENT_WINDOW_SLOW_MIN:
            out["verdict"] = "partial"
        else:
            out["verdict"] = "outside"
        out["gap_vs_fast_minutes"] = round(total - AGENT_WINDOW_FAST_MIN, 1)
        out["gap_vs_slow_minutes"] = round(total - AGENT_WINDOW_SLOW_MIN, 1)
    mttr = (lifecycle_metrics or {}).get("mttr_days")
    if isinstance(mttr, (int, float)):
        hours = round(float(mttr) * 24.0, 1)
        out["remediation"] = {"mttr_hours": hours, "exploit_tempo_hours": EXPLOIT_TEMPO_HOURS,
                              "ratio": round(hours / EXPLOIT_TEMPO_HOURS, 1),
                              "provenance": "measured", "source": "lifecycle/triage.json"}
    else:
        out["remediation"] = None
    return out


def _ai_config_issue_key(issue: Any) -> str:
    """Same slug rule as ConvertTo-Findings.ps1 Add-AutomatedFinding: [^a-zA-Z0-9-] -> '-', lower."""
    return re.sub(r"[^a-zA-Z0-9-]", "-", str(issue or "")).lower()


def _ai_config_issues_with_findings(findings: Iterable[Dict[str, Any]]) -> Set[str]:
    keys: Set[str] = set()
    for f in findings:
        check = str(f.get("check_id") or "").strip().lower()
        if check.startswith("aicfg-") and check != "aicfg-scan":
            keys.add(check[len("aicfg-"):])
        akey = str(f.get("asset_key") or "").strip().lower()
        if akey.startswith("aiconfig:"):
            keys.add(_ai_config_issue_key(akey[len("aiconfig:"):]))
    return keys


# --------------------------------------------------------------------------- Rep-1
def build_ai_readiness(eng: Union[str, Path], findings: List[Dict[str, Any]],
                       coverage: Optional[Dict[str, Any]] = None,
                       lifecycle_metrics: Optional[Dict[str, Any]] = None,
                       matrix: Optional[Dict[str, Any]] = None,
                       demo_mode: bool = False) -> Dict[str, Any]:
    """AI-Adversary Readiness: counter-matrix mapping, Mandiant layer scorecard, tempo gap."""
    eng = Path(eng)
    matrix = matrix or load_counter_matrix()
    rows = [r for r in matrix.get("rows") or [] if isinstance(r, dict) and r.get("id")]
    layers_meta = {int(l.get("layer")): l for l in matrix.get("mandiant_layers") or [] if isinstance(l, dict) and l.get("layer")}
    assessed_domains = set((coverage or {}).get("domains_assessed") or [])
    telemetry = load_telemetry_prereqs(eng, demo_mode)

    ai_cfg = read_contract(eng / "findings" / "ai-config-scan.json", demo_mode)
    ai_cfg_items = [i for i in (ai_cfg.get("items") if isinstance(ai_cfg, dict) else None) or [] if isinstance(i, dict)]

    row_state: Dict[str, Dict[str, Any]] = {}
    for r in rows:
        assessed = any(d in assessed_domains for d in r.get("domains") or []) or any(
            read_contract(eng / p, demo_mode) is not None for p in r.get("evidence_files") or [])
        row_state[r["id"]] = {"id": r["id"], "title": flat(r.get("title"), 120),
                              "evidence": flat(r.get("evidence"), 200),
                              "capability": {k: flat(v, 200) for k, v in (r.get("capability") or {}).items()},
                              "layer": int(r.get("mandiant_layer") or 0), "assessed": assessed,
                              "telemetry_domain": r.get("telemetry_domain"),
                              "open": [], "accepted": [], "status": "not_assessed"}

    mapped_count = 0
    unmapped: List[str] = []
    for f in findings:
        ids = map_finding(f, rows)
        f["ai_counter_ids"] = ids
        layers = sorted({row_state[i]["layer"] for i in ids if i in row_state} |
                        ({int(f["mandiant_layer"])} if str(f.get("mandiant_layer") or "").isdigit()
                         and 1 <= int(f["mandiant_layer"]) <= 5 else set()))
        f["ai_mandiant_layers"] = layers
        if not ids:
            unmapped.append(str(f.get("id") or ""))
            continue
        mapped_count += 1
        exp = _exposure(f)
        ref = {"id": flat(f.get("id"), 40), "title": flat(f.get("title"), 160), "severity": _sev(f),
               "kev": _is_kev(f), "state": f.get("lifecycle_state") or "open"}
        for i in ids:
            st = row_state[i]
            st["assessed"] = True
            if exp == "open":
                st["open"].append(ref)
            elif exp == "accepted":
                st["accepted"].append(ref)

    # S-4/AI-1 config scan items count against C14 (agent supply chain). ConvertTo-Findings.ps1 already
    # turns each issue group into a finding (check_id "aicfg-<issue>", asset_key "aiconfig:<issue>",
    # counter_ids C14); such a finding was counted above under its own lifecycle state, so the raw
    # items it covers are not added again.
    covered = _ai_config_issues_with_findings(findings)
    if ai_cfg_items and "C14" in row_state:
        st = row_state["C14"]
        st["assessed"] = True
        for it in ai_cfg_items[:50]:
            if _ai_config_issue_key(it.get("issue")) in covered:
                continue
            sev = flat(it.get("severity"), 12).capitalize() or "Medium"
            st["open"].append({"id": "ai-config", "title": flat(f"{it.get('issue') or 'agent config issue'} ({it.get('path') or ''})", 160),
                               "severity": sev if sev in SEV_RANK else "Medium", "kev": False, "state": "open"})
    elif isinstance(ai_cfg, dict) and "C14" in row_state:
        row_state["C14"]["assessed"] = True

    for st in row_state.values():
        high = [x for x in st["open"] if SEV_RANK.get(x["severity"], 2) >= 3 or x["kev"]]
        if high:
            st["status"] = "gap"
        elif st["open"] or st["accepted"]:
            st["status"] = "partial"
        elif st["assessed"]:
            st["status"] = "no_gap_observed"
        else:
            st["status"] = "not_assessed"
        st["open_count"] = len(st["open"])
        st["open"] = sorted(st["open"], key=lambda x: (-SEV_RANK.get(x["severity"], 2), x["id"]))[:8]

    tel_domains = telemetry["domains"]
    tel_all_pass = telemetry["present"] and tel_domains and all(d["status"] == "pass" for d in tel_domains.values())

    layers: List[Dict[str, Any]] = []
    for n in range(1, 6):
        meta = layers_meta.get(n, {})
        members = [s for s in row_state.values() if s["layer"] == n]
        statuses = {s["status"] for s in members}
        reason = None
        if "gap" in statuses:
            verdict = "likely"
        elif "partial" in statuses:
            verdict = "possible"
        elif "no_gap_observed" in statuses:
            verdict = "unlikely"
        else:
            verdict = "not_assessed"
        if n == 5 and verdict in ("unlikely", "possible"):
            # Requirement row 21: never score detection readiness without passing telemetry prerequisites.
            if not telemetry["present"]:
                verdict, reason = "not_scored", "telemetry_missing"
            elif not tel_all_pass:
                verdict, reason = "not_scored", "telemetry_failing"
        elif n == 5 and verdict == "not_assessed" and telemetry["present"] and not tel_all_pass:
            reason = "telemetry_failing"
        layers.append({
            "layer": n, "key": meta.get("key"), "title": flat(meta.get("title") or f"Layer {n}", 80),
            "prevention": flat(meta.get("prevention"), 300), "verdict": verdict, "reason": reason,
            "rows": [s["id"] for s in members],
            "gap_rows": [s["id"] for s in members if s["status"] == "gap"],
            "open_findings": sum(s["open_count"] for s in members),
            "indicative_score": {"likely": 1.0, "possible": 2.5, "unlikely": 4.5}.get(verdict),
        })

    detection: List[Dict[str, Any]] = []
    tel_names = sorted({s["telemetry_domain"] for s in row_state.values() if s["telemetry_domain"]} | set(tel_domains))
    for dom in tel_names:
        d = tel_domains.get(dom)
        gaps = [s["id"] for s in row_state.values() if s["telemetry_domain"] == dom and s["layer"] == 5 and s["status"] in ("gap", "partial")]
        if d is None:
            status = "not_assessed"
        elif d["status"] == "pass":
            status = "gaps" if gaps else "ready"
        elif d["status"] == "fail":
            status = "not_scored"
        else:
            status = "not_assessed"
        detection.append({"domain": dom, "prereq_status": (d or {}).get("status", "not_assessed"),
                          "failing": (d or {}).get("failing", [])[:10], "status": status, "gap_rows": gaps})

    return {
        "assessed": bool(findings) or any(s["assessed"] for s in row_state.values()),
        "rows": [row_state[r["id"]] for r in rows],
        "layers": layers,
        "mapped_findings": mapped_count,
        "unmapped_findings": len(unmapped),
        "telemetry": {"present": telemetry["present"], "all_pass": bool(tel_all_pass),
                      "domains": {k: {"status": v["status"], "failing": v["failing"][:10]} for k, v in tel_domains.items()},
                      "checks": telemetry["checks"][:100]},
        "detection_readiness": detection,
        "ai_config_scan": {"present": isinstance(ai_cfg, dict), "items": len(ai_cfg_items),
                           "items_reported_as_findings": sum(1 for it in ai_cfg_items
                                                             if _ai_config_issue_key(it.get("issue")) in covered),
                           "mcp_wildcard": (ai_cfg.get("mcpWildcardToolsDetected") if isinstance(ai_cfg, dict) else None)},
        "tempo": build_tempo(eng, lifecycle_metrics, demo_mode),
        "gtig": {"stages": GTIG_STAGES, "current_stage": GTIG_CURRENT_STAGE, "sources": GTIG_SOURCES},
    }


# --------------------------------------------------------------------------- Rep-2
def _freshness(generated_at: Optional[datetime], stale_flag: bool, now: datetime) -> Tuple[str, Optional[float]]:
    age = round((now - generated_at).total_seconds() / 3600.0, 1) if generated_at else None
    if age is not None and age > STALE_NOT_CURRENT_HOURS:
        return "not_current", age
    if stale_flag or age is None or age > STALE_WARN_HOURS:
        return "stale", age
    return "current", age


def _advisory_action(status: str, kev: bool, verification: str) -> str:
    if status == "not_affected":
        return "no_action"
    if status == "mitigated":
        return "verify_mitigation"
    if kev:
        return "patch_kev"
    if verification == "U":
        return "verify_then_patch"
    return "patch_or_mitigate"


def build_advisories(eng: Union[str, Path], now: Optional[datetime] = None,
                     demo_mode: bool = False) -> Dict[str, Any]:
    """"This week's advisories: does it affect you?" from the intel lane's contract files."""
    eng = Path(eng)
    now = now or _now()
    am = read_contract(eng / "intel" / "advisory-matches.json", demo_mode)
    kev = read_contract(eng / "intel" / "kev-emergency.json", demo_mode)
    if not isinstance(am, dict) and not isinstance(kev, dict):
        return {"assessed": False, "rows": [], "kev_rows": [], "freshness": "not_assessed"}

    generated = parse_time(am.get("generated_at")) if isinstance(am, dict) else None
    stale_flag = am.get("stale") is True if isinstance(am, dict) else False
    # Freshness is about the advisory CACHE, not the matching run: advisory-matches.json can be
    # generated a minute ago from a 10-day-old cache. The intel lane records the cache age in
    # intel_freshness (fetched_at / age_hours / status); generated_at is only a fallback.
    intel_fr = am.get("intel_freshness") if isinstance(am, dict) else None
    intel_fr = intel_fr if isinstance(intel_fr, dict) else {}
    basis_time = parse_time(intel_fr.get("fetched_at")) or generated
    if isinstance(am, dict):
        freshness, age_h = _freshness(basis_time, stale_flag or intel_fr.get("stale") is True, now)
        reported_age = intel_fr.get("age_hours")
        if isinstance(reported_age, (int, float)) and not isinstance(reported_age, bool) and reported_age >= 0:
            age_h = max(age_h or 0.0, round(float(reported_age), 1))
            if age_h > STALE_NOT_CURRENT_HOURS:
                freshness = "not_current"
            elif age_h > STALE_WARN_HOURS and freshness == "current":
                freshness = "stale"
        fr_status = str(intel_fr.get("status") or "").strip().lower()
        if fr_status in ("not_current", "missing"):
            freshness = "not_current"
        elif fr_status == "stale" and freshness == "current":
            freshness = "stale"
    else:
        freshness, age_h = "not_assessed", None

    rows: List[Dict[str, Any]] = []
    unmatched = 0
    items = am.get("items") if isinstance(am, dict) else None
    for it in (items if isinstance(items, list) else [])[:500]:
        if not isinstance(it, dict):
            continue
        assets = [flat(a, 80) for a in _as_list(it.get("matched_assets")) if flat(a, 80)][:20]
        if not assets:
            unmatched += 1
            continue
        status = str(it.get("status") or "open").strip().lower()
        if status not in ("open", "mitigated", "not_affected"):
            status = "open"
        ver = str(it.get("verification") or "U").strip().upper()[:1]
        if ver not in ("V", "S", "U"):
            ver = "U"
        is_kev = it.get("kev") is True
        due = parse_time(it.get("due_by"))
        details = [d for d in (it.get("match_details") or []) if isinstance(d, dict)] if isinstance(it.get("match_details"), list) else []
        # A product-name-only match is not a confirmed vulnerable version (intel lane contract).
        confirm_version = bool(details) and all(str(d.get("basis") or "") == "product_name" for d in details)
        rows.append({
            "advisory_id": flat(it.get("advisory_id"), 60), "source": flat(it.get("source"), 40),
            "title": flat(it.get("title"), 200), "url": safe_url(it.get("url")),
            "published": _date(it.get("published")),
            "cves": [c.upper() for c in (flat(x, 30) for x in _as_list(it.get("cves"))) if _CVE_RE.match(c)][:10],
            "products": [flat(p, 60) for p in _as_list(it.get("products"))][:6],
            "matched_assets": assets, "kev": is_kev, "status": status, "verification": ver,
            "due_by": due.date().isoformat() if due else None,
            "overdue": bool(due and due < now and status == "open"),
            "action": _advisory_action(status, is_kev, ver),
            "confirm_version": confirm_version,
        })
    rows.sort(key=lambda r: (r["status"] != "open", not r["kev"], r["due_by"] or "9999-12-31", r["advisory_id"]))

    kev_rows: List[Dict[str, Any]] = []
    kitems = kev.get("items") if isinstance(kev, dict) else None
    for it in (kitems if isinstance(kitems, list) else [])[:500]:
        if not isinstance(it, dict):
            continue
        cve = flat(it.get("cve"), 30).upper()
        state = str(it.get("state") or "open").strip().lower()
        if state not in ("open", "patched", "verified", "hunted"):
            state = "open"
        due = parse_time(it.get("due_by"))
        sla = it.get("sla_hours")
        # Items the KEV engine no longer re-detects are kept for history (still_detected: false).
        # They are shown, labelled, but never counted as an open emergency or put on a patch list.
        detected = it.get("still_detected") is not False
        kev_rows.append({
            "cve": cve if _CVE_RE.match(cve) else flat(it.get("cve"), 30),
            "asset": flat(it.get("asset"), 80), "product": flat(it.get("product"), 80),
            "kev_date_added": _date(it.get("kev_date_added")),
            "sla_hours": float(sla) if isinstance(sla, (int, float)) and not isinstance(sla, bool) else None,
            "due_by": due.isoformat() if due else None, "due_date": due.date().isoformat() if due else None,
            "state": state, "still_detected": detected,
            "overdue": bool(due and due < now and state == "open" and detected),
            "hours_left": round((due - now).total_seconds() / 3600.0, 1) if due and state == "open" and detected else None,
            "ticket_ref": flat(it.get("ticket_ref"), 60) or None,
        })
    kev_rows.sort(key=lambda r: (not (r["state"] == "open" and r["still_detected"]), not r["overdue"], r["due_by"] or "9999"))

    return {
        "assessed": True, "freshness": freshness, "age_hours": age_h,
        "generated_at": generated.isoformat() if generated else None, "stale_flag": stale_flag,
        "rows": rows[:100], "unmatched_count": unmatched,
        "open_count": sum(1 for r in rows if r["status"] == "open"),
        "kev_rows": kev_rows[:100],
        "kev_open": sum(1 for r in kev_rows if r["state"] == "open" and r["still_detected"]),
        "kev_overdue": sum(1 for r in kev_rows if r["overdue"]),
        "has_unverified": any(r["verification"] == "U" for r in rows),
    }


# --------------------------------------------------------------------------- Rep-4
def build_trends(metrics: Optional[Dict[str, Any]], history: Optional[List[Dict[str, Any]]]) -> Dict[str, Any]:
    points = [s for s in (history or []) if isinstance(s, dict) and s.get("at")]
    out: Dict[str, Any] = {"assessed": bool(metrics and metrics.get("total")) or len(points) > 1,
                           "points": points[-24:], "series": {}, "delta": {}}
    for key in ("sla_compliance_pct", "mttr_days", "open", "kev_exposure_window_hours_max", "overdue"):
        vals = [(p["at"][:10], p.get(key)) for p in out["points"] if isinstance(p.get(key), (int, float))]
        out["series"][key] = vals
        if len(vals) >= 2:
            out["delta"][key] = round(vals[-1][1] - vals[-2][1], 1)
    return out


# --------------------------------------------------------------------------- Rep-3 variants
def _open_findings(model: Dict[str, Any]) -> List[Dict[str, Any]]:
    fs = [f for f in model.get("findings") or [] if _exposure(f) == "open"]
    fs.sort(key=lambda f: (not _is_kev(f), -SEV_RANK.get(_sev(f), 2), -(f.get("lifecycle_age_days") or 0)))
    return fs


def _first_sentence(text: Any, limit: int = 220) -> str:
    s = flat(text, 2000)
    m = re.match(r"^(.+?\.)(\s|$)", s)
    return flat(m.group(1) if m else s, limit)


def build_board(model: Dict[str, Any]) -> Dict[str, Any]:
    """Board one-pager: top 5 decisions in time and impact terms (no dollar figures invented)."""
    decisions: List[Dict[str, Any]] = []
    adv = model.get("advisories") or {}
    for k in adv.get("kev_rows") or []:
        if k.get("state") == "open" and k.get("still_detected", True) and len(decisions) < 5:
            decisions.append({"kind": "kev", "title": f"{k.get('cve')} on {k.get('asset')}",
                              "decision": "approve_emergency_patch", "due": k.get("due_date"),
                              "overdue": k.get("overdue"), "age_days": None, "impact": flat(k.get("product"), 120),
                              "severity": "Critical"})
    for f in _open_findings(model):
        if len(decisions) >= 5:
            break
        sev = _sev(f)
        decisions.append({
            "kind": "finding", "title": flat(f.get("title"), 160),
            "decision": "fix_now" if (sev == "Critical" or _is_kev(f)) else ("fix_quarter" if sev == "High" else "fix_or_accept"),
            "due": f.get("lifecycle_due"), "overdue": bool(f.get("lifecycle_overdue")),
            "age_days": f.get("lifecycle_age_days"),
            "impact": flat(f.get("business_impact") or f.get("description"), 240), "severity": sev,
        })
    readiness = model.get("ai_readiness") or {}
    lm = (model.get("lifecycle") or {}).get("metrics") or {}
    return {
        "decisions": decisions,
        "layers": [{"key": l.get("key"), "title": l["title"], "verdict": l["verdict"]} for l in readiness.get("layers") or []],
        "tempo": readiness.get("tempo") or {},
        "sla_compliance_pct": lm.get("sla_compliance_pct"), "mttr_days": lm.get("mttr_days"),
        "overdue": lm.get("overdue_count"), "open": lm.get("open"),
        "kev_open": (adv.get("kev_open") if adv.get("assessed") else None),
        "summary": model.get("findings_summary") or {},
    }


def build_itadmin(model: Dict[str, Any]) -> List[Dict[str, Any]]:
    """IT-admin "do this Monday" checklist, most urgent first. Text only; never a command."""
    items: List[Dict[str, Any]] = []
    adv = model.get("advisories") or {}
    for k in adv.get("kev_rows") or []:
        if k.get("state") == "open" and k.get("still_detected", True):
            items.append({"priority": 1 if k.get("overdue") else 2, "kind": "kev",
                          "action": f"Patch {k.get('cve')} ({k.get('product') or 'affected product'})",
                          "target": k.get("asset"), "due": k.get("due_date"), "overdue": k.get("overdue"),
                          "why": "Known exploited (CISA KEV)"})
    for r in adv.get("rows") or []:
        if r.get("status") == "open":
            items.append({"priority": 2 if r.get("kev") else 3, "kind": "advisory",
                          "action": f"Apply the fix in {r.get('advisory_id') or 'advisory'}: {r.get('title')}",
                          "target": ", ".join(r.get("matched_assets") or []), "due": r.get("due_by"),
                          "overdue": r.get("overdue"),
                          "why": "Advisory matches your inventory" + (" (unverified intel)" if r.get("verification") == "U" else "")})
    for f in _open_findings(model):
        sev = _sev(f)
        if SEV_RANK.get(sev, 2) < 3 and not _is_kev(f):
            continue
        state = f.get("lifecycle_state") or "open"
        action = (f"Re-run the check to confirm the fix: {flat(f.get('title'), 140)}" if state == "remediated_pending_retest"
                  else _first_sentence(f.get("remediation")) or f"Fix: {flat(f.get('title'), 140)}")
        items.append({"priority": 3 if sev == "Critical" else 4, "kind": "finding", "action": action,
                      "target": flat(f.get("assets"), 120), "due": f.get("lifecycle_due"),
                      "overdue": bool(f.get("lifecycle_overdue")),
                      "why": f"{flat(f.get('id'), 20)} {flat(f.get('title'), 120)}"})
    items.sort(key=lambda i: (i["priority"], not i.get("overdue"), i.get("due") or "9999"))
    return items[:25]


def build_insurer(model: Dict[str, Any], path: Optional[Path] = None) -> List[Dict[str, Any]]:
    data = _read_json(path or INSURER_PATH)
    questions = data.get("questions") if isinstance(data, dict) else None
    if not isinstance(questions, list):
        return []
    readiness = model.get("ai_readiness") or {}
    row_state = {r["id"]: r for r in readiness.get("rows") or []}
    assessed_domains = set((model.get("coverage") or {}).get("domains_assessed") or [])
    lm = (model.get("lifecycle") or {}).get("metrics") or {}
    open_fs = _open_findings(model)
    out: List[Dict[str, Any]] = []
    for q in questions:
        if not isinstance(q, dict):
            continue
        cids = set(q.get("counter_ids") or [])
        kws = [k.lower() for k in q.get("keywords") or []]
        hits = [f for f in open_fs if cids & set(f.get("ai_counter_ids") or []) or
                any(_kw_hit(k, str(f.get("title") or "").lower()) for k in kws)]
        assessed = bool(hits) or any(d in assessed_domains for d in q.get("domains") or []) or any(
            (row_state.get(c) or {}).get("assessed") for c in cids)
        notes: List[str] = []
        if q.get("uses_lifecycle_sla") and lm.get("sla_compliance_pct") is not None:
            notes.append(f"SLA compliance {lm['sla_compliance_pct']}% (lifecycle/triage.json)")
        if q.get("uses_telemetry_prereqs"):
            tel = readiness.get("telemetry") or {}
            notes.append("Telemetry prerequisites: " + ("all pass" if tel.get("all_pass") else
                                                         ("some failing" if tel.get("present") else "not checked")))
        if q.get("uses_tempo"):
            tp = (readiness.get("tempo") or {}).get("provenance", "not_assessed")
            notes.append(f"Time-to-contain: {tp.replace('_', ' ')}")
        out.append({"id": flat(q.get("id"), 12), "question": flat(q.get("question"), 240),
                    "answer": "gap_evidenced" if hits else ("no_gap_observed" if assessed else "not_assessed"),
                    "evidence": [f"{flat(f.get('id'), 20)} {flat(f.get('title'), 120)}" for f in hits[:4]],
                    "notes": notes})
    return out


def build_regulator(model: Dict[str, Any], eng: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    pack = None
    if eng is not None:
        p = Path(eng) / "report" / "auditor-evidence-pack.zip"
        if p.exists():
            pack = p.name
    findings = model.get("findings") or []
    accepted = [{"id": flat(f.get("id"), 20), "title": flat(f.get("title"), 140),
                 "owner": flat(f.get("lifecycle_owner"), 80) or None}
                for f in findings if f.get("lifecycle_state") == "risk_accepted"]
    lm = (model.get("lifecycle") or {}).get("metrics") or {}
    return {"auditor_pack": pack, "coverage": model.get("coverage") or {},
            "evidence": model.get("evidence_integrity") or {}, "risk_accepted": accepted,
            "sla_compliance_pct": lm.get("sla_compliance_pct"), "mttr_days": lm.get("mttr_days"),
            "telemetry": (model.get("ai_readiness") or {}).get("telemetry") or {"present": False}}


VARIANTS = ("board", "regulator", "insurer", "itadmin")


def parse_variants(value: Optional[str]) -> List[str]:
    """'board,itadmin' / 'all' -> ordered list; unknown names raise ValueError."""
    if not value:
        return []
    names: List[str] = []
    for part in re.split(r"[,\s]+", str(value).strip().lower()):
        if not part:
            continue
        if part == "all":
            return list(VARIANTS)
        if part not in VARIANTS:
            raise ValueError(f"unknown report variant: {part!r} (use {', '.join(VARIANTS)} or all)")
        if part not in names:
            names.append(part)
    return names
