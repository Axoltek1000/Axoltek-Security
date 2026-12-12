# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Per-framework gap view (unit C4; contract docs/CREDENTIALED-DEPTH-DESIGN.md 2.21, 3.13, section 7).

For one framework, every catalogue control gets exactly one honest status, decided by the first
matching rule (contract 7.1):

1. ``not_assessable``   - the control is ``assessable: "no"`` (organisation must evidence it).
2. ``out_of_cde_scope`` - ``cde_conditional`` and no in-scope host is tagged as CDE.
3. ``gap_observed``     - a model finding (after supersede, not closed) whose check id maps
   **directly** to the control, or a latest direct check result ``fail``.
4. ``partial_evidence`` - ``assessable: "partial"`` and at least one direct check result ``pass``.
5. ``no_gap_observed``  - ``assessable: "scan"``, at least one direct ``pass``, no ``fail``/``error``.
6. ``coverage_unknown`` - direct checks are mapped, but none of them has a check-result record.
7. ``not_assessed``     - otherwise (no direct mapping, or only error / skipped / n/a results).

Honesty rules (contract 7.2): only direct evidence sets status; ``supporting`` mappings and
hub-inherited ``related`` entries are shown and never change status; hub inheritance only when
the catalogue allows it and the control is not ``assessable: "no"``. There is no compliance
percentage: ``technical_coverage_pct`` is the share of technically assessable controls tested and
is always shown with its label key. Nothing here says a control is met, compliant or certified.

The module only reads local data (catalogues, the check map, the model, check results and the
evidence manifest). It never touches the network or a target.
"""
from __future__ import annotations

import ipaddress
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple, Union

from axoltek.governance import crosswalk as X

SCHEMA = "axoltek.gap-view/1"
STATUSES = ("not_assessable", "out_of_cde_scope", "gap_observed", "partial_evidence",
            "no_gap_observed", "coverage_unknown", "not_assessed")
#: CATALOG key per status (tools/axoltek/i18n.py, block "C4-gap-view").
STATUS_KEYS = {s: f"gap.status_{s}" for s in STATUSES}
ALIGNMENT_LABEL = X.ALIGNMENT_LABEL
COVERAGE_LABEL_KEY = "gap.coverage_label"
REF_VERIFY_KEY = "gap.ref_to_verify"
RELATED_LABEL_KEY = "gap.related_via_hub"
#: Frameworks a gap view is offered for (contract 7.4), in display order.
GAP_VIEW_FRAMEWORKS = (
    "ISO-27001-2022", "SOC2-TSC", "PCI-DSS-4.0.1", "NIST-CSF-2.0", "NZ-Privacy-Act-2020", "GDPR",
    "MX-LFPDPPP-2025", "NZISM-NZPA", "HIPAA-Security", "ASD-Essential-Eight", "CIS-Controls-v8", "NZ-PSR",
)
PCI_FRAMEWORK = "PCI-DSS-4.0.1"
_TESTED = ("gap_observed", "partial_evidence", "no_gap_observed")
_SEV_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "None": 0, "Info": 0, "Informational": 0}
#: Lifecycle states in which a finding is no longer an observed gap (lifecycle/store.CLOSED_STATES).
_CLOSED_LIFECYCLE = {"retest_passed", "false_positive"}
_IPV4_LEAD = re.compile(r"^\s*((?:\d{1,3}\.){3}\d{1,3})(?![\d.])")
_IPV4_ANY = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.])")
_EVIDENCE_CAP = 50
_LIST_CAP = 200


# ---------------------------------------------------------------------------
# Framework selection
# ---------------------------------------------------------------------------

def _clean_keys(keys: Iterable[Any], allowed: Iterable[str]) -> Tuple[List[str], List[str]]:
    allowed_set = set(allowed)
    kept: List[str] = []
    dropped: List[str] = []
    for k in keys or []:
        key = str(k).strip() if isinstance(k, (str, int)) else ""
        if key in allowed_set:
            if key not in kept:
                kept.append(key)
        elif key:
            dropped.append(key)
    return kept, dropped


_UNSAFE_KEY_CHARS = re.compile(r"[^A-Za-z0-9._-]")
_DROPPED_PRINT_CAP = 20


def _printable_keys(keys: Iterable[str]) -> str:
    """Dropped keys made safe for a terminal: only ``[A-Za-z0-9._-]`` (others become ``?``), each at
    most 80 characters, at most 20 listed plus ``(+N more)``. Keys come from scope.json / the CLI."""
    clean = sorted({_UNSAFE_KEY_CHARS.sub("?", str(k))[:80] for k in keys})
    shown = clean[:_DROPPED_PRINT_CAP]
    extra = len(clean) - len(shown)
    return ", ".join(shown) + (f" (+{extra} more)" if extra > 0 else "")


def _available(available: Optional[Iterable[str]]) -> List[str]:
    if available is not None:
        return [str(a) for a in available]
    try:
        cats = X.load_catalogues()
    except X.CrosswalkError:
        cats = {}
    return [k for k in GAP_VIEW_FRAMEWORKS if k in cats]


def selected_frameworks(scope: Dict[str, Any], cli: Optional[Iterable[str]] = None,
                        available: Optional[Iterable[str]] = None) -> List[str]:
    """Frameworks to build gap views for: CLI list > ``scope.reporting.frameworks`` > ``[]``.

    Keys are matched exactly against ``available`` (default: gap-view frameworks whose catalogue
    loads). Unknown keys are dropped with a warning on stderr; a key is never used as a path.
    """
    allowed = _available(available)
    source = None
    if cli:
        source = list(cli) if not isinstance(cli, str) else [p for p in cli.split(",")]
    else:
        reporting = (scope or {}).get("reporting") if isinstance(scope, dict) else None
        fws = reporting.get("frameworks") if isinstance(reporting, dict) else None
        if isinstance(fws, list):
            source = fws
    if not source:
        return []
    kept, dropped = _clean_keys(source, allowed)
    if dropped:
        print(f"[gap-view] WARNING: unknown framework key(s) ignored: {_printable_keys(dropped)}",
              file=sys.stderr)
    return kept


def profile_frameworks(profile_id: Optional[str], available: Optional[Iterable[str]] = None,
                       profiles_doc: Optional[Dict[str, Any]] = None) -> List[str]:
    """Default gap-view frameworks for an org profile (``complianceFrameworks`` in org-profiles.json),
    limited to frameworks a gap view is offered for. Unknown / missing profile -> ``[]``."""
    if not profile_id:
        return []
    try:
        from axoltek import profiles as P
        prof = P.get_profile(str(profile_id), profiles_doc)
    except Exception:
        return []
    allowed = [a for a in _available(available) if a in GAP_VIEW_FRAMEWORKS]
    kept, _ = _clean_keys(prof.get("complianceFrameworks") or [], allowed)
    return kept


def read_org_profile_id(engagement_dir: Union[str, Path]) -> Optional[str]:
    """Profile id chosen for an engagement (``org-profile.json`` written by the GUI), or ``None``."""
    p = Path(engagement_dir) / "org-profile.json"
    try:
        doc = json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    pid = doc.get("profile") if isinstance(doc, dict) else None
    return pid if isinstance(pid, str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,40}", pid) else None


def resolve_frameworks(scope: Dict[str, Any], *, cli: Optional[Iterable[str]] = None,
                       org_profile_id: Optional[str] = None,
                       available: Optional[Iterable[str]] = None) -> Tuple[List[str], str]:
    """``(frameworks, source)``: CLI > scope ``reporting.frameworks`` > org-profile default > none.

    ``source`` is ``"cli" | "scope" | "org_profile" | "none"``. An explicit empty
    ``reporting.frameworks: []`` in scope means "no gap views" and is respected.
    """
    avail = _available(available)
    if cli:
        return selected_frameworks(scope, cli=cli, available=avail), "cli"
    reporting = (scope or {}).get("reporting") if isinstance(scope, dict) else None
    if isinstance(reporting, dict) and isinstance(reporting.get("frameworks"), list):
        return selected_frameworks(scope, available=avail), "scope"
    fws = profile_frameworks(org_profile_id, available=avail)
    if fws:
        return fws, "org_profile"
    return [], "none"


def list_frameworks(controls_dir: Optional[Path] = None) -> List[Dict[str, Any]]:
    """GUI ``/api/frameworks`` backend: gap-view frameworks whose catalogue loads.

    ``[{"key", "title", "version", "counts": {"total", "scan", "partial", "no"}}]`` in display
    order. Deprecated entries are not counted.
    """
    try:
        cats = X.load_catalogues(controls_dir)
    except X.CrosswalkError:
        return []
    out = []
    for key in GAP_VIEW_FRAMEWORKS:
        cat = cats.get(key)
        if not cat:
            continue
        counts = {"total": 0, "scan": 0, "partial": 0, "no": 0}
        for ctl in cat["controls"].values():
            if ctl.get("deprecated"):
                continue
            counts["total"] += 1
            a = ctl.get("assessable")
            if a in counts:
                counts[a] += 1
        out.append({"key": key, "title": cat.get("title") or key, "version": cat.get("version"),
                    "counts": counts})
    return out


# ---------------------------------------------------------------------------
# CDE (cardholder data environment) scope
# ---------------------------------------------------------------------------

def _ip(s: Any) -> Optional[ipaddress.IPv4Address]:
    try:
        return ipaddress.IPv4Address(str(s).strip())
    except (ipaddress.AddressValueError, ValueError):
        return None


def _net(s: Any) -> Optional[ipaddress.IPv4Network]:
    try:
        return ipaddress.IPv4Network(str(s).strip(), strict=False)
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
        return None


def resolve_cde(scope: Dict[str, Any]) -> Dict[str, Any]:
    """CDE tagging from scope (contract 3.1.3): ``reporting.cde.hosts`` / ``reporting.cde.cidrs``.

    A CDE host must also be in scope (``inScopeHosts`` / ``inScopeCidrs``) to count. For tolerance,
    an ``inScopeHosts`` entry written as an object with ``tags`` containing ``"cde"`` is also read
    (``inScopeHosts`` normally stays a list of strings). Returns ``{"present", "hosts", "cidrs",
    "scope_hosts", "scope_cidrs"}`` (all strings, sorted) for :func:`build_gap_view`.
    """
    scope = scope if isinstance(scope, dict) else {}
    scope_hosts: Set[str] = set()
    tagged: Set[str] = set()
    for h in scope.get("inScopeHosts") or []:
        if isinstance(h, dict):
            ip = _ip(h.get("host") or h.get("ip") or h.get("address"))
            tags = [str(t).lower() for t in (h.get("tags") or []) if isinstance(t, str)]
            if ip is not None:
                scope_hosts.add(str(ip))
                if "cde" in tags:
                    tagged.add(str(ip))
        else:
            ip = _ip(h)
            if ip is not None:
                scope_hosts.add(str(ip))
    scope_cidrs = {str(n) for n in (_net(c) for c in scope.get("inScopeCidrs") or []) if n is not None}
    reporting = scope.get("reporting") if isinstance(scope.get("reporting"), dict) else {}
    cde = reporting.get("cde") if isinstance(reporting.get("cde"), dict) else {}
    for h in cde.get("hosts") or []:
        ip = _ip(h)
        if ip is not None:
            tagged.add(str(ip))
    cde_cidrs = {str(n) for n in (_net(c) for c in cde.get("cidrs") or []) if n is not None}
    m = _CdeMatcher({"hosts": sorted(tagged), "cidrs": sorted(cde_cidrs),
                     "scope_hosts": sorted(scope_hosts), "scope_cidrs": sorted(scope_cidrs)})
    present = any(m.in_scope(_ip(h)) for h in tagged)
    if not present:
        sc_nets = [_net(c) for c in scope_cidrs]
        for c in cde_cidrs:
            n = _net(c)
            if any(n.overlaps(s) for s in sc_nets) or any(_ip(h) in n for h in scope_hosts):
                present = True
                break
    return {"present": present, "hosts": sorted(tagged), "cidrs": sorted(cde_cidrs),
            "scope_hosts": sorted(scope_hosts), "scope_cidrs": sorted(scope_cidrs)}


class _CdeMatcher:
    def __init__(self, cde: Optional[Dict[str, Any]]):
        cde = cde or {}
        self.hosts = {str(ip) for ip in (_ip(h) for h in cde.get("hosts") or []) if ip is not None}
        self.cidrs = [n for n in (_net(c) for c in cde.get("cidrs") or []) if n is not None]
        self.scope_hosts = {str(ip) for ip in (_ip(h) for h in cde.get("scope_hosts") or []) if ip is not None}
        self.scope_cidrs = [n for n in (_net(c) for c in cde.get("scope_cidrs") or []) if n is not None]
        self.scope_known = "scope_hosts" in cde or "scope_cidrs" in cde
        if "present" in cde:
            self.present = bool(cde.get("present"))
        else:
            self.present = any(self.is_cde(_ip(h)) for h in self.hosts) or bool(self.cidrs)

    def in_scope(self, ip: Optional[ipaddress.IPv4Address]) -> bool:
        if ip is None:
            return False
        if not self.scope_known:
            return True
        return str(ip) in self.scope_hosts or any(ip in n for n in self.scope_cidrs)

    def is_cde(self, ip: Optional[ipaddress.IPv4Address]) -> bool:
        if ip is None:
            return False
        tagged = str(ip) in self.hosts or any(ip in n for n in self.cidrs)
        return tagged and self.in_scope(ip)


def _finding_ips(f: Dict[str, Any]) -> List[ipaddress.IPv4Address]:
    ips: List[ipaddress.IPv4Address] = []
    m = _IPV4_LEAD.match(str(f.get("asset_key") or ""))
    if m and _ip(m.group(1)):
        ips.append(_ip(m.group(1)))
    for tok in _IPV4_ANY.findall(str(f.get("assets") or "")):
        ip = _ip(tok)
        if ip is not None and ip not in ips:
            ips.append(ip)
    return ips


def _key_ips(keys: Iterable[Any]) -> List[ipaddress.IPv4Address]:
    out = []
    for k in keys or []:
        m = _IPV4_LEAD.match(str(k))
        ip = _ip(m.group(1)) if m else None
        if ip is not None:
            out.append(ip)
    return out


# ---------------------------------------------------------------------------
# Evidence index
# ---------------------------------------------------------------------------

def evidence_index_from_manifest(engagement_dir: Union[str, Path]) -> Dict[str, Dict[str, Any]]:
    """``{rel_path: {"sha256", "verification"}}`` from ``auditor_pack.reverify_evidence_manifest``
    (contract 7.3). Re-hashes each listed file; an unreadable manifest yields ``{}``."""
    try:
        from axoltek.report.auditor_pack import reverify_evidence_manifest
        _ok, recs = reverify_evidence_manifest(engagement_dir)
    except Exception:
        return {}
    out: Dict[str, Dict[str, Any]] = {}
    for r in recs or []:
        path = str(r.get("path") or "")
        if not path:
            continue
        out[path.replace("\\", "/")] = {"sha256": r.get("actual_sha256") or r.get("expected_sha256"),
                                        "verification": r.get("status") or "UNKNOWN"}
    return out


# ---------------------------------------------------------------------------
# Gap view
# ---------------------------------------------------------------------------

def _latest(check_results: Optional[Iterable[Dict[str, Any]]]) -> Dict[str, Dict[str, Any]]:
    from axoltek.guard.check_results import latest_by_check
    return latest_by_check(list(check_results or []))


def _canon(fw: str, ids: Iterable[str], cats: Dict[str, Any]) -> List[str]:
    out = []
    for cid in ids or []:
        c = X.resolve_control_id(fw, cid, catalogues=cats)
        if c and c not in out:
            out.append(c)
    return out


def _counts_as_gap(f: Dict[str, Any]) -> bool:
    if str(f.get("evaluated", "")).strip().lower() == "false" or "NOT-EVALUATED" in str(f.get("id", "")).upper():
        return False
    if str(f.get("evidence_only", "")).strip().lower() == "true":
        return False
    if str(f.get("lifecycle_state") or "").strip() in _CLOSED_LIFECYCLE:
        return False
    return True


def _finding_evidence_paths(f: Dict[str, Any], evidence_index: Dict[str, Any]) -> List[str]:
    text = str(f.get("evidence") or "")
    if not text or not evidence_index:
        return []
    out = []
    for tok in re.split(r"[\s,;]+", text):
        tok = tok.strip().strip("`'\"()[]").replace("\\", "/")
        if tok in evidence_index and tok not in out:
            out.append(tok)
    return out


def _empty_summary() -> Dict[str, Any]:
    s: Dict[str, Any] = {st: 0 for st in STATUSES}
    s["technical_coverage_pct"] = None
    s["technical_coverage_label_key"] = COVERAGE_LABEL_KEY
    return s


def build_gap_view(model: Dict[str, Any], framework: str, *,
                   catalogues: Optional[Dict[str, Any]] = None, check_map: Optional[Dict[str, Any]] = None,
                   check_results: Optional[List[Dict[str, Any]]] = None,
                   evidence_index: Optional[Dict[str, Dict[str, Any]]] = None,
                   cde: Optional[Dict[str, Any]] = None,
                   check_results_readable: bool = True) -> Dict[str, Any]:
    """Gap view for one framework (output shape: contract 3.13).

    ``check_results`` are raw ``axoltek.check-result/1`` records (``model["check_results"]`` when
    omitted); the latest per check is used. ``cde`` is :func:`resolve_cde` output (or
    ``{"hosts", "cidrs"}``); without it, no host is CDE and ``cde_conditional`` controls are
    ``out_of_cde_scope``. ``evidence_index`` is :func:`evidence_index_from_manifest` output.
    ``check_results_readable=False`` means the records could not be read (not that none exist): the
    view then carries ``gap.caveat_check_results_unreadable`` instead of ``gap.caveat_no_check_results``.
    """
    model = model or {}
    cats = catalogues if catalogues is not None else X.load_catalogues()
    cmap = check_map if check_map is not None else X.load_check_map()
    if check_results is None:
        check_results = model.get("check_results") or []
    evidence_index = evidence_index or {}
    latest = _latest(check_results)
    results_present = bool(latest)
    matcher = _CdeMatcher(cde)

    cat = cats.get(framework)
    view: Dict[str, Any] = {
        "schema": SCHEMA, "framework": framework, "available": bool(cat),
        "title": (cat or {}).get("title") or framework, "version": (cat or {}).get("version"),
        "label": ALIGNMENT_LABEL, "label_key": "gap.alignment_label",
        "attribution": (cat or {}).get("attribution") or "",
        "verify_items": list((cat or {}).get("verify_items") or []),
        "caveat_keys": ["gap.caveat_not_audit"],
        "check_results_present": results_present,
        "cde_present": matcher.present,
        "summary": _empty_summary(), "rows": [], "unmapped_finding_ids": [],
    }
    if framework == PCI_FRAMEWORK:
        view["caveat_keys"] += ["gap.caveat_pci_not_asv", "gap.caveat_pci_not_qsa"]
    if not check_results_readable:
        view["caveat_keys"].append("gap.caveat_check_results_unreadable")
    elif not results_present:
        view["caveat_keys"].append("gap.caveat_no_check_results")
    if not cat:
        view["caveat_keys"].append("gap.framework_unavailable")
        return view
    if framework == PCI_FRAMEWORK and not matcher.present:
        view["caveat_keys"].append("gap.caveat_cde_none")

    mappings = X.check_map_mappings(cmap)
    hub_on = bool(cat.get("allow_hub_inheritance")) and framework != X.HUB_FRAMEWORK

    # Static map view: which map keys name each control directly / as supporting.
    static_direct: Dict[str, Set[str]] = {}
    static_support: Dict[str, Set[str]] = {}
    for key, entry in mappings.items():
        if not isinstance(entry, dict):
            continue
        split = X.mapping_controls(entry)
        for cid in _canon(framework, split["direct"].get(framework) or [], cats):
            static_direct.setdefault(cid, set()).add(key)
        for cid in _canon(framework, split["supporting"].get(framework) or [], cats):
            static_support.setdefault(cid, set()).add(key)

    # Per observed check id: resolved direct controls, supporting controls, CSF ids (for the hub).
    resolved: Dict[str, Dict[str, Any]] = {}

    def _resolve(check_id: str) -> Dict[str, Any]:
        if check_id in resolved:
            return resolved[check_id]
        dkey, dentry = X.resolve_check_mapping(check_id, cmap, direct_only=True)
        akey, aentry = X.resolve_check_mapping(check_id, cmap)
        dsplit = X.mapping_controls(dentry)
        asplit = X.mapping_controls(aentry)
        info = {
            "mapped": dkey is not None or akey is not None,
            "direct": set(_canon(framework, dsplit["direct"].get(framework) or [], cats)),
            "supporting": set(_canon(framework, asplit["supporting"].get(framework) or [], cats)),
            "csf": set(dsplit["direct"].get(X.HUB_FRAMEWORK) or []) | set(asplit["direct"].get(X.HUB_FRAMEWORK) or []),
        }
        resolved[check_id] = info
        return info

    findings = [f for f in (model.get("findings") or []) if isinstance(f, dict)]
    unmapped: List[str] = []
    gap_findings: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
    for f in findings:
        cid = str(f.get("check_id") or "").strip()
        info = _resolve(cid) if cid else None
        if not info or not info["mapped"]:
            unmapped.append(str(f.get("id") or ""))
            continue
        if _counts_as_gap(f):
            gap_findings.append((f, info))
    view["unmapped_finding_ids"] = sorted(i for i in unmapped if i)[:_LIST_CAP]

    result_info = {cid: (rec, _resolve(cid)) for cid, rec in sorted(latest.items())}

    seen_checks = sorted({str(f.get("check_id")) for f, _ in gap_findings} | set(result_info))
    summary = _empty_summary()
    rows: List[Dict[str, Any]] = []
    for cid, ctl in cat["controls"].items():
        if ctl.get("deprecated"):
            continue
        assessable = ctl.get("assessable") or "partial"
        cde_cond = bool(ctl.get("cde_conditional"))
        hub_refs = list(ctl.get("hub_refs") or [])

        direct_keys = set(static_direct.get(cid, set()))
        support_keys = set(static_support.get(cid, set()))
        row_findings = []
        for f, info in gap_findings:
            if cid in info["direct"]:
                direct_keys.add(str(f.get("check_id")))
                if cde_cond and not any(matcher.is_cde(ip) for ip in _finding_ips(f)):
                    continue
                row_findings.append(f)
            elif cid in info["supporting"]:
                support_keys.add(str(f.get("check_id")))
        row_results = []
        for rcid, (rec, info) in result_info.items():
            if cid in info["direct"]:
                direct_keys.add(rcid)
                row_results.append(rec)
            elif cid in info["supporting"]:
                support_keys.add(rcid)

        # Effective results for status. CDE-conditional rows only count CDE hosts: the merged record
        # (worst result across collectors) is re-read from its CDE-filtered asset keys, so a fail on
        # non-CDE hosts with every CDE host passing reads "pass" here.
        eff: List[str] = []
        for rec in row_results:
            res = rec.get("result")
            if cde_cond:
                cde_failed = any(matcher.is_cde(ip) for ip in _key_ips(rec.get("failed_asset_keys")))
                cde_passed = any(matcher.is_cde(ip) for ip in _key_ips(rec.get("passed_asset_keys")))
                if cde_failed:
                    res = "fail"
                elif cde_passed:
                    res = "pass"
                else:
                    res = "error" if res == "error" else "n/a"
            eff.append(res)

        if assessable == "no":
            status = "not_assessable"
        elif cde_cond and not matcher.present:
            status = "out_of_cde_scope"
        elif row_findings or "fail" in eff:
            status = "gap_observed"
        elif assessable == "partial" and "pass" in eff:
            status = "partial_evidence"
        elif assessable == "scan" and "pass" in eff and "error" not in eff:
            status = "no_gap_observed"
        elif direct_keys and not row_results:
            status = "coverage_unknown"
        else:
            status = "not_assessed"

        # Hub-inherited related entries: displayed only, never change status.
        related = []
        if hub_on and assessable != "no" and hub_refs:
            for rcid in seen_checks:
                if rcid in direct_keys:
                    continue
                via = sorted(_resolve(rcid)["csf"] & set(hub_refs))
                if via:
                    related.append({"check_id": rcid, "via_hub": via, "basis": "inherited",
                                    "label_key": RELATED_LABEL_KEY})

        ev_paths: List[str] = []
        for rec in row_results:
            for p in rec.get("evidence_rel_paths") or []:
                p = str(p).replace("\\", "/")
                if p not in ev_paths:
                    ev_paths.append(p)
        for f in row_findings:
            for p in _finding_evidence_paths(f, evidence_index):
                if p not in ev_paths:
                    ev_paths.append(p)
        evidence = []
        for p in ev_paths[:_EVIDENCE_CAP]:
            meta = evidence_index.get(p) or {}
            evidence.append({"rel_path": p, "sha256": meta.get("sha256"),
                             "verification": meta.get("verification") or "NOT_IN_MANIFEST"})

        # assessable "no": findings are shown as related only, never as the control's gap (7.2).
        related_finding_ids: List[str] = []
        if assessable == "no" and row_findings:
            related_finding_ids = sorted({str(f.get("id")) for f in row_findings})[:_LIST_CAP]
            row_findings = []
        max_sev = None
        if row_findings:
            max_sev = max((str(f.get("severity_normalized") or f.get("severity") or "Medium") for f in row_findings),
                          key=lambda s: _SEV_RANK.get(s, 2))
        row = {
            "control_id": cid, "title": ctl.get("title") or "", "group": ctl.get("group"),
            "nature": ctl.get("nature"), "kind": ctl.get("kind"), "assessable": assessable,
            "status": status, "status_key": STATUS_KEYS[status],
            "direct_check_ids": sorted(direct_keys)[:_LIST_CAP],
            "finding_ids": sorted({str(f.get("id")) for f in row_findings})[:_LIST_CAP],
            "max_severity": max_sev,
            "related_finding_ids": related_finding_ids,
            "check_results": [dict({"check_id": r.get("check_id"), "result": r.get("result"), "run_id": r.get("run_id"),
                                    "targets_total": r.get("targets_total"), "targets_ok": r.get("targets_ok")},
                                   **({"cde_result": e} if cde_cond else {}))
                              for r, e in zip(row_results, eff)],
            "evidence": evidence,
            "evidence_present": sum(1 for e in evidence if e["verification"] == "VERIFIED"),
            "supporting_check_ids": sorted(support_keys - direct_keys)[:_LIST_CAP],
            "related": related[:_LIST_CAP],
            "cde_conditional": cde_cond, "ref_status": ctl.get("ref_status") or "verified",
            "ref_note_key": REF_VERIFY_KEY if ctl.get("ref_status") == "verify" else None,
            "confidence": ctl.get("confidence"), "hub_refs": hub_refs,
        }
        rows.append(row)
        summary[status] += 1

    denom = sum(1 for r in rows if r["assessable"] in ("scan", "partial") and r["status"] != "out_of_cde_scope")
    numer = sum(1 for r in rows if r["assessable"] in ("scan", "partial") and r["status"] in _TESTED)
    summary["technical_coverage_pct"] = int(round(100.0 * numer / denom)) if denom else None
    view["summary"] = summary
    view["rows"] = rows
    return view


def build_gap_views(model: Dict[str, Any], frameworks: Iterable[str], **kw: Any) -> List[Dict[str, Any]]:
    """One gap view per framework key (catalogues / check map loaded once). Keys without a
    loaded catalogue still return a view with ``available: False`` (never a crash)."""
    if kw.get("catalogues") is None:
        kw["catalogues"] = X.load_catalogues()
    if kw.get("check_map") is None:
        kw["check_map"] = X.load_check_map()
    out = []
    seen: Set[str] = set()
    for fw in frameworks or []:
        fw = str(fw)
        if fw in seen:
            continue
        seen.add(fw)
        out.append(build_gap_view(model, fw, **kw))
    return out


def localize_gap_views(views: Iterable[Dict[str, Any]], lang: Optional[str], *,
                       catalogues: Optional[Dict[str, Any]] = None,
                       controls_dir: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Copies of ``views`` whose row titles are shown in ``lang`` (P4 sidecars, English fallback).

    Display-only: the views a report model stores keep the canonical English ``title``. Each copied
    row gets ``title`` (display text), ``title_en`` (the English catalogue title) and ``title_lang``
    (the language of ``title``). Control IDs, the framework title and attribution are unchanged.
    For English, an unknown locale or a failure to load catalogues the views come back unchanged.
    """
    views = [v for v in (views or []) if isinstance(v, dict)]
    if not lang or lang == "en" or lang not in X.I18N_LOCALES:
        return views
    try:
        cats = catalogues if catalogues is not None else X.load_catalogues(controls_dir)
    except X.CrosswalkError:
        return views
    out: List[Dict[str, Any]] = []
    for v in views:
        fw = str(v.get("framework") or "")
        rows = []
        for r in v.get("rows") or []:
            if not isinstance(r, dict):
                rows.append(r)
                continue
            tx = X.localized_control_text(fw, str(r.get("control_id") or ""), lang,
                                          controls_dir=controls_dir, catalogues=cats)
            en = r.get("title_en", r.get("title") or "")
            row = dict(r, title_en=en, title=en, title_lang="en")
            if tx is not None and tx["lang"] == lang:
                row["title"], row["title_lang"] = tx["title"], lang
            rows.append(row)
        out.append(dict(v, rows=rows))
    return out


__all__ = [
    "SCHEMA", "STATUSES", "STATUS_KEYS", "GAP_VIEW_FRAMEWORKS", "ALIGNMENT_LABEL", "COVERAGE_LABEL_KEY",
    "build_gap_view", "build_gap_views", "localize_gap_views", "selected_frameworks", "resolve_frameworks", "profile_frameworks",
    "read_org_profile_id", "list_frameworks", "resolve_cde", "evidence_index_from_manifest",
]
