# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""AI-governance control crosswalk (AI-adversary roadmap G-4).

Loads every control catalogue under ``data/controls/`` (schema
``axoltek.control-catalog/1`` or ``/2``; JSON Schema in
``data/controls/control-catalog.schema.json``) and the AI crosswalk
``data/controls/ai-crosswalk.json`` (schema ``axoltek.control-crosswalk/1``), and exposes:

* :func:`load_catalogues` - every catalogue keyed by framework; v1 entries get the
  documented v2 defaults so callers can rely on ``nature`` / ``assessable`` / ``kind``.
* :func:`resolve_control_id` / :func:`resolve_control` - follow ``aliases`` so old
  control IDs keep resolving after a catalogue is renumbered.
* :func:`validate_catalogues` - JSON Schema + cross-file checks (``hub_refs`` must
  resolve in the NIST CSF 2.0 hub, aliases unique, i18n sidecars match the catalogues).
* :func:`localized_title` / :func:`localized_control_text` - display text in a GUI
  language from ``data/controls/i18n/<lang>/<catalogue>.json`` with English fallback
  (control IDs stay English); :func:`validate_control_sidecars` checks those files.

* :data:`AI_STANDARDS` - NIST AI RMF, ISO/IEC 42001, OWASP LLM Top 10 (2025),
  OWASP Agentic threats, MITRE ATLAS, Google SAIF and NZ PSR.
* :func:`build_ai_compliance_rows` - same row shape as
  ``axoltek.report.compliance_map.build_compliance_rows`` but for the AI
  standards, so the report can show them as extra columns.
* :func:`extend_compliance_rows` - additively appends the AI-standard columns to
  rows produced by ``compliance_map.build_compliance_rows`` (existing columns are
  untouched).
* :func:`controls_for_counter` / :func:`controls_for_check` - map an Appendix A
  counter-matrix row (``C01``..``C21``) or a check / finding ID to control IDs,
  each labelled with the catalogue's confidence.
* :func:`validate_crosswalk` - every referenced control ID must exist in a
  catalogue (used by the test suite so a typo cannot ship).
* Check-control map v2 (``data/check-control-map.json``): :func:`load_check_map`,
  :func:`resolve_check_mapping` (exact key, then longest glob; no fallback),
  :func:`mapping_controls` (direct vs supporting), :func:`controls_for_check_id` and
  :func:`validate_check_map` (contract section 3.12).

IMPORTANT: this is an *alignment indicator to guide remediation*, NOT a
certification or an attestation of compliance. Every output carries
:data:`ALIGNMENT_LABEL`.

The domain-category keywords mirror ``compliance_map._CATEGORY_KEYWORDS`` so rows
line up; when ``axoltek.report.compliance_map`` is importable its own
``_category_for`` is used instead, so the two can never drift.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

ALIGNMENT_LABEL = "Alignment indicator, not certification"

_REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CONTROLS_DIR = _REPO_ROOT / "data" / "controls"
CROSSWALK_FILE = "ai-crosswalk.json"
CATALOG_SCHEMA_V1 = "axoltek.control-catalog/1"
CATALOG_SCHEMA_V2 = "axoltek.control-catalog/2"
#: Current catalogue schema (new files use this).
CATALOG_SCHEMA = CATALOG_SCHEMA_V2
#: Every catalogue schema the loader accepts.
CATALOG_SCHEMAS = (CATALOG_SCHEMA_V1, CATALOG_SCHEMA_V2)
CATALOG_JSON_SCHEMA_FILE = "control-catalog.schema.json"
CROSSWALK_SCHEMA = "axoltek.control-crosswalk/1"
#: Framework key of the NIST CSF 2.0 hub every ``hub_refs`` value must resolve in.
HUB_FRAMEWORK = "NIST-CSF-2.0"

#: Defaults applied to entries of catalogues that predate (or omit) v2 fields.
#: Contract: docs/CREDENTIALED-DEPTH-DESIGN.md section 3.11.
CONTROL_DEFAULTS: Dict[str, Any] = {
    "nature": "technical",
    "assessable": "partial",
    "kind": "control",
    "ref_status": "verified",
}
_CONTROL_LIST_DEFAULTS = ("hub_refs", "evidence_hint", "aliases")

#: Display names, in column order (matches ai-crosswalk.json "standards").
AI_STANDARDS = [
    "NIST AI RMF", "ISO/IEC 42001", "OWASP LLM 2025", "OWASP Agentic",
    "MITRE ATLAS", "Google SAIF", "NZ PSR",
]

# Fallback copy of compliance_map._CATEGORY_KEYWORDS (kept in sync by a test when
# the report package is present).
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


class CrosswalkError(ValueError):
    """Raised when a catalogue or the crosswalk file is malformed."""


def _read_json(path: Path) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8-sig") as fh:
        return json.load(fh)


def _catalogue_entries(doc: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Controls list; Essential Eight historically uses ``strategies``."""
    entries = doc.get("controls")
    if entries is None:
        entries = doc.get("strategies")
    return list(entries or [])


def _with_defaults(entry: Dict[str, Any]) -> Dict[str, Any]:
    """Copy of a control entry with the v2 defaults filled in (input not mutated)."""
    out = dict(CONTROL_DEFAULTS)
    for key in _CONTROL_LIST_DEFAULTS:
        out[key] = []
    out.update(entry)
    for key in _CONTROL_LIST_DEFAULTS:
        out[key] = list(out.get(key) or [])
    return out


def load_catalogues(controls_dir: Optional[Union[str, Path]] = None) -> Dict[str, Dict[str, Any]]:
    """Load every ``axoltek.control-catalog/1`` or ``/2`` file, keyed by ``framework``.

    Each value is ``{"title", "version", "file", "schema", "controls": {id: entry},
    "aliases": {old_id: id}, ...catalogue metadata}``. Entries carry the v2 defaults
    (``nature``, ``assessable``, ``kind``, ``ref_status``, ``hub_refs``,
    ``evidence_hint``, ``aliases``) when the file omits them. Files with another
    schema (e.g. the crosswalk or the JSON Schema itself) are skipped. A missing
    directory yields ``{}`` (callers report "Not assessed", never crash).
    """
    d = Path(controls_dir) if controls_dir else DEFAULT_CONTROLS_DIR
    if not d.is_dir():
        return {}
    out: Dict[str, Dict[str, Any]] = {}
    for f in sorted(d.glob("*.json")):
        try:
            doc = _read_json(f)
        except (OSError, json.JSONDecodeError) as exc:
            raise CrosswalkError(f"cannot read control catalogue {f.name}: {exc}") from exc
        if not isinstance(doc, dict) or doc.get("schema") not in CATALOG_SCHEMAS:
            continue
        fw = doc.get("framework")
        if not fw:
            raise CrosswalkError(f"{f.name}: missing 'framework'")
        if fw in out:
            raise CrosswalkError(f"{f.name}: duplicate framework '{fw}' (also in {out[fw]['file']})")
        controls: Dict[str, Dict[str, Any]] = {}
        for entry in _catalogue_entries(doc):
            cid = entry.get("id") if isinstance(entry, dict) else None
            if not cid:
                raise CrosswalkError(f"{f.name}: control without id")
            if cid in controls:
                raise CrosswalkError(f"{f.name}: duplicate control id '{cid}'")
            controls[cid] = _with_defaults(entry)
        aliases: Dict[str, str] = {}
        for cid, entry in controls.items():
            for alias in entry["aliases"]:
                if not isinstance(alias, str) or not alias.strip():
                    raise CrosswalkError(f"{f.name}: control '{cid}' has invalid alias {alias!r}")
                if alias in controls:
                    raise CrosswalkError(f"{f.name}: alias '{alias}' of '{cid}' is also a control id")
                if alias in aliases and aliases[alias] != cid:
                    raise CrosswalkError(
                        f"{f.name}: alias '{alias}' claimed by both '{aliases[alias]}' and '{cid}'")
                aliases[alias] = cid
        # Must be a JSON boolean: a malformed value such as the string "false"
        # must not silently become True through bool().
        inherit = doc.get("allow_hub_inheritance", True)
        if not isinstance(inherit, bool):
            raise CrosswalkError(f"{f.name}: 'allow_hub_inheritance' must be true or false, got {inherit!r}")
        out[fw] = {
            "title": doc.get("title", fw),
            "version": doc.get("version"),
            "file": f.name,
            "schema": doc.get("schema"),
            "alignment_note": doc.get("alignment_note"),
            "attribution": doc.get("attribution"),
            "licence_note": doc.get("licence_note"),
            "title_policy": doc.get("title_policy"),
            "completeness": doc.get("completeness"),
            "allow_hub_inheritance": inherit,
            "verify_items": list(doc.get("verify_items") or []),
            "last_reviewed": doc.get("last_reviewed"),
            "jurisdiction": doc.get("jurisdiction"),
            "is_hub": bool(doc.get("is_hub", False)),
            "controls": controls,
            "aliases": aliases,
        }
    return out


def resolve_control_id(
    framework: str,
    control_id: str,
    controls_dir: Optional[Union[str, Path]] = None,
    catalogues: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Optional[str]:
    """Canonical control ID for ``control_id`` in ``framework``, following ``aliases``.

    Returns ``None`` when the framework or the ID (and every alias) is unknown.
    Pass ``catalogues`` (from :func:`load_catalogues`) to avoid re-reading files.
    """
    cats = catalogues if catalogues is not None else _cached_catalogues(_dir_key(controls_dir))
    cat = cats.get(framework)
    if not cat or not control_id:
        return None
    cid = str(control_id).strip()
    if cid in cat["controls"]:
        return cid
    return (cat.get("aliases") or {}).get(cid)


def resolve_control(
    framework: str,
    control_id: str,
    controls_dir: Optional[Union[str, Path]] = None,
    catalogues: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Optional[Dict[str, Any]]:
    """Catalogue entry for ``control_id`` (alias-aware), or ``None`` when unknown.

    The returned dict is a copy of the entry plus ``framework``,
    ``requested_id`` and ``resolved_via_alias`` (True when an old ID was used).
    """
    cats = catalogues if catalogues is not None else _cached_catalogues(_dir_key(controls_dir))
    canonical = resolve_control_id(framework, control_id, catalogues=cats)
    if canonical is None:
        return None
    entry = dict(cats[framework]["controls"][canonical])
    entry["framework"] = framework
    entry["requested_id"] = str(control_id).strip()
    entry["resolved_via_alias"] = canonical != entry["requested_id"]
    return entry


def load_catalogue_json_schema() -> Dict[str, Any]:
    """The shipped JSON Schema for catalogue files.

    Always the copy under :data:`DEFAULT_CONTROLS_DIR`: a directory being validated
    must not be able to supply its own (e.g. permissive) schema. Pass an explicit
    ``json_schema=`` to :func:`validate_catalogues` to override deliberately.
    """
    return _read_json(DEFAULT_CONTROLS_DIR / CATALOG_JSON_SCHEMA_FILE)


def validate_catalogue_doc(doc: Any, json_schema: Optional[Dict[str, Any]] = None) -> List[str]:
    """JSON Schema problems for one catalogue document (empty list = valid)."""
    import jsonschema  # runtime dependency (tools/packaging/runtime-requirements.in)

    schema = json_schema if json_schema is not None else load_catalogue_json_schema()
    validator = jsonschema.Draft202012Validator(schema)
    problems = []
    for err in sorted(validator.iter_errors(doc), key=lambda e: list(e.absolute_path)):
        where = "/".join(str(p) for p in err.absolute_path) or "<root>"
        problems.append(f"{where}: {err.message}")
    return problems


def validate_catalogues(
    controls_dir: Optional[Union[str, Path]] = None,
    json_schema: Optional[Dict[str, Any]] = None,
) -> List[str]:
    """Validate every catalogue file in ``controls_dir``.

    Checks: JSON Schema (v1 and v2), loader rules (duplicate IDs / frameworks,
    alias collisions), every ``hub_refs`` value resolves to a control in the
    NIST CSF 2.0 hub, and a declared ``completeness.expected_count`` matches.
    """
    d = Path(controls_dir) if controls_dir else DEFAULT_CONTROLS_DIR
    problems: List[str] = []
    if not d.is_dir():
        return problems
    schema = json_schema if json_schema is not None else load_catalogue_json_schema()
    for f in sorted(d.glob("*.json")):
        if f.name == CATALOG_JSON_SCHEMA_FILE:
            continue
        try:
            doc = _read_json(f)
        except (OSError, json.JSONDecodeError) as exc:
            problems.append(f"{f.name}: unreadable: {exc}")
            continue
        if not isinstance(doc, dict) or doc.get("schema") not in CATALOG_SCHEMAS:
            continue
        problems.extend(f"{f.name}: {p}" for p in validate_catalogue_doc(doc, schema))
        expected = (doc.get("completeness") or {}).get("expected_count")
        if isinstance(expected, int):
            got = len(_catalogue_entries(doc))
            if got != expected:
                problems.append(f"{f.name}: completeness.expected_count is {expected} but file has {got} controls")
    try:
        cats = load_catalogues(d)
    except CrosswalkError as exc:
        problems.append(str(exc))
        return problems
    hub = (cats.get(HUB_FRAMEWORK) or {}).get("controls") or {}
    for fw, cat in cats.items():
        for cid, entry in cat["controls"].items():
            for ref in entry.get("hub_refs") or []:
                if ref not in hub:
                    problems.append(f"{cat['file']}: {cid}: hub_ref '{ref}' not in {HUB_FRAMEWORK} hub")
            # A deprecated control's superseded_by must name a real, non-deprecated control.
            sup = entry.get("superseded_by")
            if sup is not None:
                tgt = ((cats.get(str((sup or {}).get("framework"))) or {}).get("controls") or {}).get(
                    str((sup or {}).get("id"))) if isinstance(sup, dict) else None
                if not tgt:
                    problems.append(f"{cat['file']}: {cid}: superseded_by {sup!r} does not resolve")
                elif tgt.get("deprecated"):
                    problems.append(f"{cat['file']}: {cid}: superseded_by points to a deprecated control")
    # Per-locale display-text sidecars (data/controls/i18n/<lang>/<stem>.json) must match the catalogues.
    problems.extend(validate_control_sidecars(d, cats))
    return problems


def load_crosswalk(controls_dir: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """Load ``ai-crosswalk.json``; returns an empty skeleton when absent."""
    d = Path(controls_dir) if controls_dir else DEFAULT_CONTROLS_DIR
    f = d / CROSSWALK_FILE
    if not f.exists():
        return {"schema": CROSSWALK_SCHEMA, "standards": [], "categories": {}, "counters": {}, "checks": {}}
    doc = _read_json(f)
    if doc.get("schema") != CROSSWALK_SCHEMA:
        raise CrosswalkError(f"{CROSSWALK_FILE}: schema must be '{CROSSWALK_SCHEMA}'")
    return doc


@lru_cache(maxsize=4)
def _cached(controls_dir: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    return load_catalogues(controls_dir), load_crosswalk(controls_dir)


def _dir_key(controls_dir: Optional[Union[str, Path]]) -> str:
    return str(Path(controls_dir) if controls_dir else DEFAULT_CONTROLS_DIR)


@lru_cache(maxsize=4)
def _cached_catalogues(controls_dir: str) -> Dict[str, Any]:
    return load_catalogues(controls_dir)


def _data(controls_dir: Optional[Union[str, Path]]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    return _cached(str(Path(controls_dir) if controls_dir else DEFAULT_CONTROLS_DIR))


def _safe_crosswalk(controls_dir: Optional[Union[str, Path]]) -> Dict[str, Any]:
    """Crosswalk for report rows: a malformed catalogue must never crash the report."""
    try:
        return _data(controls_dir)[1]
    except (CrosswalkError, OSError, ValueError):
        try:
            return load_crosswalk(controls_dir)
        except (CrosswalkError, OSError, ValueError):
            return {"schema": CROSSWALK_SCHEMA, "standards": [], "categories": {}, "counters": {}, "checks": {}}


def validate_crosswalk(controls_dir: Optional[Union[str, Path]] = None) -> List[str]:
    """Return problems: unknown frameworks / control IDs, bad counter IDs, missing standards."""
    catalogues = load_catalogues(controls_dir)
    xwalk = load_crosswalk(controls_dir)
    problems: List[str] = []
    std_names = [s.get("name") for s in xwalk.get("standards", [])]
    for s in xwalk.get("standards", []):
        if s.get("framework") not in catalogues:
            problems.append(f"standard '{s.get('name')}' references unknown framework '{s.get('framework')}'")
    if std_names and std_names != AI_STANDARDS:
        problems.append(f"standards order {std_names} differs from AI_STANDARDS {AI_STANDARDS}")
    for cat, refs in (xwalk.get("categories") or {}).items():
        for name in AI_STANDARDS:
            if name not in refs:
                problems.append(f"category '{cat}' missing a reference for '{name}'")

    def _check_controls(where: str, controls: Dict[str, List[str]]) -> None:
        for fw, ids in (controls or {}).items():
            if fw not in catalogues:
                problems.append(f"{where}: unknown framework '{fw}'")
                continue
            for cid in ids:
                if resolve_control_id(fw, cid, catalogues=catalogues) is None:
                    problems.append(f"{where}: control '{cid}' not in {fw} catalogue")

    counters = xwalk.get("counters") or {}
    expected = {f"C{n:02d}" for n in range(1, 22)}
    if counters and set(counters) != expected:
        problems.append(f"counters must be exactly C01..C21 (missing {sorted(expected - set(counters))}, "
                        f"extra {sorted(set(counters) - expected)})")
    for cid, row in counters.items():
        _check_controls(f"counter {cid}", row.get("controls") or {})
    for chk, row in (xwalk.get("checks") or {}).items():
        _check_controls(f"check {chk}", row.get("controls") or {})
        for c in row.get("counter_ids") or []:
            if c not in expected:
                problems.append(f"check {chk}: unknown counter id '{c}'")
    return problems


def _category_for(domain_name: str) -> str:
    try:  # prefer the report's own matcher so the two never drift
        from axoltek.report.compliance_map import _category_for as report_category_for  # type: ignore
        return report_category_for(domain_name)
    except Exception:
        pass
    n = (domain_name or "").lower()
    for keywords, cat in _CATEGORY_KEYWORDS:
        if any(k in n for k in keywords):
            return cat
    return "_default"


def _status_for(entry: Dict[str, Any]) -> str:
    """Coarse met / partial / gap / n/a, identical thresholds to compliance_map."""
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


def _ref_status(ref: str, status: str) -> str:
    return "n/a" if ref.strip().lower().startswith("n/a") else status


def build_ai_compliance_rows(
    model: Dict[str, Any],
    standards: Optional[List[str]] = None,
    controls_dir: Optional[Union[str, Path]] = None,
) -> List[Dict[str, Any]]:
    """One row per scorecard domain with AI-standard refs and a coarse status.

    Row shape matches ``compliance_map.build_compliance_rows`` plus
    ``"label": ALIGNMENT_LABEL``. A standard whose ref is "n/a" for a domain gets
    status "n/a" (it is honestly not applicable, not "met").
    """
    xwalk = _safe_crosswalk(controls_dir)
    cats = xwalk.get("categories") or {}
    wanted = [s for s in (standards or AI_STANDARDS) if s in AI_STANDARDS]
    scorecard = (model or {}).get("maturity_scorecard") or {}
    rows: List[Dict[str, Any]] = []
    for domain, entry in scorecard.items():
        entry = entry or {}
        cat = _category_for(domain)
        refs = cats.get(cat) or cats.get("_default") or {}
        status = _status_for(entry)
        rows.append({
            "domain": domain,
            "category": cat,
            "score": entry.get("score"),
            "status": status,
            "label": ALIGNMENT_LABEL,
            "frameworks": [
                {"name": std, "ref": refs.get(std, "n/a"), "status": _ref_status(refs.get(std, "n/a"), status)}
                for std in wanted
            ],
        })
    return rows


def extend_compliance_rows(
    rows: List[Dict[str, Any]],
    standards: Optional[List[str]] = None,
    controls_dir: Optional[Union[str, Path]] = None,
) -> List[Dict[str, Any]]:
    """Return copies of ``compliance_map`` rows with AI-standard columns appended.

    Existing framework entries are preserved in order; AI standards already
    present (by name) are not duplicated.
    """
    xwalk = _safe_crosswalk(controls_dir)
    cats = xwalk.get("categories") or {}
    wanted = [s for s in (standards or AI_STANDARDS) if s in AI_STANDARDS]
    out: List[Dict[str, Any]] = []
    for row in rows or []:
        new = dict(row)
        fws = list(row.get("frameworks") or [])
        have = {f.get("name") for f in fws}
        cat = row.get("category") or _category_for(row.get("domain", ""))
        refs = cats.get(cat) or cats.get("_default") or {}
        status = row.get("status", "n/a")
        for std in wanted:
            if std in have:
                continue
            ref = refs.get(std, "n/a")
            fws.append({"name": std, "ref": ref, "status": _ref_status(ref, status)})
        new["frameworks"] = fws
        new.setdefault("label", ALIGNMENT_LABEL)
        out.append(new)
    return out


def _labelled(controls: Dict[str, List[str]], catalogues: Dict[str, Any]) -> List[Dict[str, str]]:
    out = []
    for fw, ids in (controls or {}).items():
        cat = catalogues.get(fw) or {}
        for cid in ids:
            entry = (cat.get("controls") or {}).get(cid)
            if entry is None:  # old ID kept as an alias after renumbering
                entry = (cat.get("controls") or {}).get((cat.get("aliases") or {}).get(cid, "")) or {}
            out.append({
                "framework": fw,
                "id": cid,
                "title": entry.get("title", ""),
                "confidence": entry.get("confidence", "high" if entry else "unknown"),
            })
    return out


def controls_for_counter(counter_id: str, controls_dir: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """Controls for an Appendix A counter row (``C01``..``C21``; ``C1`` / ``c01`` accepted)."""
    catalogues, xwalk = _data(controls_dir)
    cid = str(counter_id or "").strip().upper()
    if cid.startswith("C") and cid[1:].isdigit():
        cid = f"C{int(cid[1:]):02d}"
    row = (xwalk.get("counters") or {}).get(cid)
    if not row:
        return {"counter_id": cid, "title": None, "controls": [], "label": ALIGNMENT_LABEL, "mapped": False}
    return {"counter_id": cid, "title": row.get("title"), "controls": _labelled(row.get("controls"), catalogues),
            "label": ALIGNMENT_LABEL, "mapped": True}


def controls_for_check(check_id: str, controls_dir: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """Controls for an AI-related check / finding ID; unmapped IDs return ``mapped: False``."""
    catalogues, xwalk = _data(controls_dir)
    row = (xwalk.get("checks") or {}).get(check_id)
    if not row:
        return {"check_id": check_id, "controls": [], "counter_ids": [], "label": ALIGNMENT_LABEL, "mapped": False}
    return {"check_id": check_id, "title": row.get("title"), "counter_ids": list(row.get("counter_ids") or []),
            "controls": _labelled(row.get("controls"), catalogues), "proposed": bool(row.get("proposed")),
            "label": ALIGNMENT_LABEL, "mapped": True}


def controls_for_finding(finding: Dict[str, Any], controls_dir: Optional[Union[str, Path]] = None) -> List[Dict[str, str]]:
    """Union of controls for a finding's ``check_id``/``id`` and its ``counter_ids``."""
    seen = set()
    out: List[Dict[str, str]] = []
    ids = [finding.get("check_id"), finding.get("id")]
    for i in ids:
        if not i:
            continue
        for c in controls_for_check(str(i), controls_dir)["controls"]:
            key = (c["framework"], c["id"])
            if key not in seen:
                seen.add(key)
                out.append(c)
    for counter in finding.get("counter_ids") or []:
        for c in controls_for_counter(counter, controls_dir)["controls"]:
            key = (c["framework"], c["id"])
            if key not in seen:
                seen.add(key)
                out.append(c)
    return out


# ---------------------------------------------------------------------------
# Check -> control map (``data/check-control-map.json``), unit C3.
# Contract: docs/CREDENTIALED-DEPTH-DESIGN.md section 3.12.
# ---------------------------------------------------------------------------

CHECK_MAP_SCHEMA_V1 = "axoltek.check-control-map/1"
CHECK_MAP_SCHEMA_V2 = "axoltek.check-control-map/2"
#: Every check-map schema the loader accepts (v1 entries get the v2 defaults).
CHECK_MAP_SCHEMAS = (CHECK_MAP_SCHEMA_V1, CHECK_MAP_SCHEMA_V2)
DEFAULT_CHECK_MAP_FILE = _REPO_ROOT / "data" / "check-control-map.json"
#: Frameworks every mapping must address: controls or an explicit ``na`` reason.
CHECK_MAP_REQUIRED_FRAMEWORKS = ("ISO-27001-2022", "SOC2-TSC", "PCI-DSS-4.0.1")
#: Privacy laws never set gap status: they may only sit under an entry's ``supporting`` block.
CHECK_MAP_SUPPORTING_ONLY_FRAMEWORKS = ("NZ-Privacy-Act-2020", "GDPR", "MX-LFPDPPP-2025")
CHECK_MAP_ASSURANCE = ("direct", "supporting")
#: Same vocabulary as a catalogue control's ``evidence_hint``.
CHECK_MAP_EVIDENCE_KINDS = ("scan", "config", "log", "document", "interview", "observation")
_GLOB_CHARS = "*?["


def is_glob_key(key: str) -> bool:
    """True when a check-map key is a glob pattern (``*``, ``?`` or ``[``)."""
    return any(ch in str(key) for ch in _GLOB_CHARS)


def load_check_map(path: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """Load the whole check-control map document (v1 or v2).

    Raises :class:`CrosswalkError` when the file is unreadable or has another schema.
    A missing file yields an empty v2 skeleton (callers then list every finding as unmapped).
    """
    p = Path(path) if path else DEFAULT_CHECK_MAP_FILE
    if not p.exists():
        return {"schema": CHECK_MAP_SCHEMA_V2, "version": None, "mappings": {}}
    try:
        doc = _read_json(p)
    except (OSError, json.JSONDecodeError) as exc:
        raise CrosswalkError(f"cannot read check map {p.name}: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("schema") not in CHECK_MAP_SCHEMAS:
        raise CrosswalkError(f"{p.name}: schema must be one of {CHECK_MAP_SCHEMAS}")
    if not isinstance(doc.get("mappings"), dict):
        raise CrosswalkError(f"{p.name}: 'mappings' must be an object")
    return doc


def check_map_mappings(check_map: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The ``mappings`` object of a check-map document.

    Accepts either a whole document (with ``schema`` + ``mappings``) or an already
    extracted mappings dict (what ``auditor_pack.load_check_control_map`` returns), so
    callers do not need to know which one they hold. ``None`` loads the shipped map.
    """
    if check_map is None:
        check_map = load_check_map()
    if isinstance(check_map.get("mappings"), dict) and str(check_map.get("schema", "")).startswith(
            "axoltek.check-control-map/"):
        return check_map["mappings"]
    return check_map


def resolve_check_mapping(check_id: str, check_map: Optional[Dict[str, Any]] = None,
                          direct_only: bool = False) -> Tuple[Optional[str], Dict[str, Any]]:
    """Mapping entry for ``check_id``: exact key first, then the longest matching glob.

    Matching is case-sensitive (``fnmatchcase``) so it behaves the same on every OS. Ties
    between equally long globs go to the lexically smallest key (deterministic). Entries
    without any ``controls`` / ``supporting`` ids never match. With ``direct_only=True`` only
    entries that carry direct evidence (non-empty ``mapping_controls(entry)["direct"]``) take
    part, so a longer supporting-only glob cannot shadow a shorter direct one (auditor pack).
    There is no fallback: an unknown check id returns ``(None, {})`` and must be reported as
    unmapped.
    """
    from fnmatch import fnmatchcase

    mappings = check_map_mappings(check_map)
    cid = str(check_id or "").strip()
    if not cid or not mappings:
        return None, {}

    def _usable(entry: Any) -> bool:
        if not isinstance(entry, dict):
            return False
        if direct_only:
            return any(mapping_controls(entry)["direct"].values())
        return bool(entry.get("controls") or entry.get("supporting"))

    entry = mappings.get(cid)
    if _usable(entry) and not is_glob_key(cid):
        return cid, entry
    best: Optional[str] = None
    for key in sorted(mappings):
        if not is_glob_key(key) or not _usable(mappings[key]):
            continue
        if fnmatchcase(cid, key) and (best is None or len(key) > len(best)):
            best = key
    if best is None:
        return None, {}
    return best, mappings[best]


def mapping_controls(entry: Optional[Dict[str, Any]]) -> Dict[str, Dict[str, List[str]]]:
    """Split a mapping entry into ``{"direct": {fw: ids}, "supporting": {fw: ids}, "na": {fw: reason}}``.

    ``controls`` is direct evidence unless the entry's ``assurance`` is ``"supporting"``
    (then everything is supporting). A missing ``assurance`` means ``direct`` (v1
    compatibility). Only ``direct`` ids may set a gap-view status.
    """
    entry = entry or {}
    controls = {fw: list(ids or []) for fw, ids in (entry.get("controls") or {}).items()}
    supporting = {fw: list(ids or []) for fw, ids in (entry.get("supporting") or {}).items()}
    if entry.get("assurance", "direct") == "supporting":
        for fw, ids in controls.items():
            cur = supporting.setdefault(fw, [])
            cur.extend(i for i in ids if i not in cur)
        controls = {}
    return {"direct": controls, "supporting": supporting, "na": dict(entry.get("na") or {})}


def controls_for_check_id(check_id: str, check_map: Optional[Dict[str, Any]] = None,
                          catalogues: Optional[Dict[str, Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Resolved, labelled controls for one check id (GUI / report helper).

    Returns ``{"check_id", "matched_key", "mapped", "title", "direct": [...], "supporting": [...],
    "na": {...}, "label"}``; each control is ``{"framework", "id", "canonical_id", "title",
    "assessable"}`` with ids resolved through catalogue ``aliases``.
    """
    cats = catalogues if catalogues is not None else _cached_catalogues(_dir_key(None))
    key, entry = resolve_check_mapping(check_id, check_map)
    split = mapping_controls(entry)

    def _label(block: Dict[str, List[str]]) -> List[Dict[str, Any]]:
        out = []
        for fw, ids in block.items():
            for cid in ids:
                canonical = resolve_control_id(fw, cid, catalogues=cats)
                ctl = ((cats.get(fw) or {}).get("controls") or {}).get(canonical or "", {})
                out.append({"framework": fw, "id": cid, "canonical_id": canonical,
                            "title": ctl.get("title", ""), "assessable": ctl.get("assessable")})
        return out

    return {"check_id": check_id, "matched_key": key, "mapped": key is not None,
            "title": (entry or {}).get("title"), "direct": _label(split["direct"]),
            "supporting": _label(split["supporting"]), "na": split["na"], "label": ALIGNMENT_LABEL}


def validate_check_map(check_map: Optional[Dict[str, Any]] = None,
                       catalogues: Optional[Dict[str, Dict[str, Any]]] = None,
                       controls_dir: Optional[Union[str, Path]] = None) -> List[str]:
    """Return problems in a check-control map (empty list = valid).

    Rules (contract 3.12): v2 schema; every entry has a ``title``; ``assurance`` and
    ``evidence_kind`` from the allowed sets; every framework key is a known catalogue;
    every control id resolves in its catalogue (``aliases`` followed); each mapping has an
    effective direct ``NIST-CSF-2.0`` entry and, for each of ISO 27001, SOC 2 and PCI DSS,
    either effective direct controls or a non-empty ``na`` reason (not both). "Effective"
    means after :func:`mapping_controls`, so an entry with ``assurance: "supporting"`` has no
    direct ids and is rejected (it would otherwise drop out of the auditor pack as unmapped).
    No direct mapping lands on an ``assessable: "no"`` control (honesty rule, section 7);
    privacy laws (:data:`CHECK_MAP_SUPPORTING_ONLY_FRAMEWORKS`) appear under ``supporting``
    only; no duplicated ids; glob keys are well-formed.
    """
    from fnmatch import translate

    doc = check_map if check_map is not None else load_check_map()
    cats = catalogues if catalogues is not None else load_catalogues(controls_dir)
    problems: List[str] = []
    if doc.get("schema") != CHECK_MAP_SCHEMA_V2:
        problems.append(f"schema must be '{CHECK_MAP_SCHEMA_V2}', got {doc.get('schema')!r}")
    mappings = doc.get("mappings")
    if not isinstance(mappings, dict) or not mappings:
        return problems + ["'mappings' must be a non-empty object"]
    for key, entry in mappings.items():
        where = f"mapping '{key}'"
        if not isinstance(key, str) or not key.strip() or key != key.strip():
            problems.append(f"{where}: key must be a non-empty string without surrounding spaces")
            continue
        if is_glob_key(key):
            try:
                import re as _re
                _re.compile(translate(key))
            except Exception as exc:  # pragma: no cover - defensive
                problems.append(f"{where}: bad glob: {exc}")
        if not isinstance(entry, dict):
            problems.append(f"{where}: entry must be an object")
            continue
        if not str(entry.get("title") or "").strip():
            problems.append(f"{where}: missing title")
        assurance = entry.get("assurance", "direct")
        if assurance not in CHECK_MAP_ASSURANCE:
            problems.append(f"{where}: assurance {assurance!r} not in {CHECK_MAP_ASSURANCE}")
        kind = entry.get("evidence_kind")
        if kind not in CHECK_MAP_EVIDENCE_KINDS:
            problems.append(f"{where}: evidence_kind {kind!r} not in {CHECK_MAP_EVIDENCE_KINDS}")
        na = entry.get("na") or {}
        if not isinstance(na, dict):
            problems.append(f"{where}: 'na' must be an object")
            na = {}
        blocks: Dict[str, Dict[str, Any]] = {}
        for section in ("controls", "supporting"):
            block = entry.get(section) or {}
            if not isinstance(block, dict):
                problems.append(f"{where}: '{section}' must be an object")
                block = {}
            blocks[section] = block
            for fw, ids in block.items():
                if fw not in cats:
                    problems.append(f"{where}: {section}: unknown framework '{fw}'")
                    continue
                if not isinstance(ids, list) or not ids:
                    problems.append(f"{where}: {section}: {fw} must be a non-empty list")
                    continue
                if len(set(ids)) != len(ids):
                    problems.append(f"{where}: {section}: {fw} lists an id twice")
                for cid in ids:
                    canonical = resolve_control_id(fw, cid, catalogues=cats) if isinstance(cid, str) else None
                    if canonical is None:
                        problems.append(f"{where}: {section}: control '{cid}' not in {fw} catalogue")
                        continue
                    ctl = cats[fw]["controls"][canonical]
                    if (section == "controls" and assurance == "direct"
                            and ctl.get("assessable") == "no"):
                        problems.append(f"{where}: direct mapping to {fw} {cid} which is assessable 'no' "
                                        "(move it to 'supporting')")
                    if ctl.get("deprecated"):
                        problems.append(f"{where}: {section}: {fw} {cid} is deprecated in its catalogue")
        # Effective direct evidence: assurance "supporting" demotes the whole controls block,
        # so such an entry has no direct ids and fails the hub / required-framework rules.
        direct = mapping_controls({"controls": blocks["controls"], "assurance": assurance})["direct"]
        for fw in blocks["controls"]:
            if fw in CHECK_MAP_SUPPORTING_ONLY_FRAMEWORKS:
                problems.append(f"{where}: {fw} may only appear under 'supporting'")
        if not direct.get(HUB_FRAMEWORK):
            problems.append(f"{where}: no direct {HUB_FRAMEWORK} entry")
        for fw in CHECK_MAP_REQUIRED_FRAMEWORKS:
            has_ids = bool(direct.get(fw))
            reason = na.get(fw)
            has_na = isinstance(reason, str) and bool(reason.strip())
            if has_ids and fw in na:
                problems.append(f"{where}: {fw} has both controls and an 'na' reason")
            elif not has_ids and not has_na:
                problems.append(f"{where}: {fw} needs controls or an 'na' reason")
        for fw, reason in na.items():
            if fw not in cats:
                problems.append(f"{where}: na: unknown framework '{fw}'")
            if not isinstance(reason, str) or not reason.strip():
                problems.append(f"{where}: na: {fw} needs a non-empty reason")
    return problems


# ------------------------------------------------------------------------------------------------
# Localised control text (P4): per-locale sidecar files with English fallback.
#
#   data/controls/i18n/<lang>/<catalogue-file-stem>.json   {control_id: {"title", "assess_note"?, "axoltek_scope"?}}
#
# One file per locale and catalogue, so translators of different locales never edit the same file and
# the shared English catalogue stays untouched. Control IDs, the framework title and the attribution
# stay English. Keys starting with "_" (for example "_comment") are metadata and are ignored. Only
# catalogues whose titles are Axoltek's own words (title_policy "own-words-paraphrase") may be
# translated: any catalogue whose title_policy is not "own-words-paraphrase" stays untranslated
# (so official third-party short names cannot be adapted accidentally). The optional per-control
# "i18n" map in the catalogue schema stays
# allowed but is unused; sidecars are the only source read here.
# ------------------------------------------------------------------------------------------------

I18N_DIRNAME = "i18n"
I18N_LOCALES = ("de", "es", "fr", "it", "pt", "ja", "ko", "zh-Hans", "zh-Hant")
SIDECAR_FIELDS = ("title", "assess_note", "axoltek_scope")
TRANSLATABLE_TITLE_POLICIES = ("own-words-paraphrase",)
# Translations may run longer than English (German, French): same single-line rule, looser caps.
SIDECAR_CAPS = {"title": 140, "assess_note": 450, "axoltek_scope": 200}


def catalogue_translatable(cat: Optional[Dict[str, Any]]) -> bool:
    """True when the catalogue's titles are Axoltek's own words and may be translated."""
    return bool(cat) and cat.get("title_policy") in TRANSLATABLE_TITLE_POLICIES


def control_sidecar_path(file_name: str, lang: str, controls_dir: Optional[Union[str, Path]] = None) -> Path:
    """Where the ``lang`` sidecar of catalogue file ``file_name`` lives."""
    d = Path(controls_dir) if controls_dir else DEFAULT_CONTROLS_DIR
    return d / I18N_DIRNAME / lang / f"{Path(file_name).stem}.json"


def _sidecar_text_ok(field: str, value: Any) -> bool:
    return (isinstance(value, str) and bool(value.strip()) and "\n" not in value
            and len(value) <= SIDECAR_CAPS.get(field, 140))


@lru_cache(maxsize=256)
def _load_control_sidecar(controls_dir: str, lang: str, file_name: str) -> Dict[str, Dict[str, str]]:
    """Usable entries of one sidecar ({id: {field: text}}). A missing or unreadable file and malformed
    entries are skipped, never raised: a broken translation falls back to English instead of breaking a
    report (validate_control_sidecars reports them to the test suite)."""
    p = control_sidecar_path(file_name, lang, controls_dir)
    try:
        doc = _read_json(p) if p.is_file() else {}
    except (OSError, ValueError):
        return {}
    out: Dict[str, Dict[str, str]] = {}
    if not isinstance(doc, dict):
        return out
    for cid, entry in doc.items():
        if str(cid).startswith("_") or not isinstance(entry, dict):
            continue
        texts = {f: entry[f] for f in SIDECAR_FIELDS if _sidecar_text_ok(f, entry.get(f))}
        if texts:
            out[str(cid)] = texts
    return out


def clear_i18n_cache() -> None:
    """Forget cached sidecars (tests, or a long-running GUI process after a translation update)."""
    _load_control_sidecar.cache_clear()


def localized_control_text(
    framework: str,
    control_id: str,
    lang: Optional[str],
    controls_dir: Optional[Union[str, Path]] = None,
    catalogues: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Optional[Dict[str, Any]]:
    """``{"id", "title", "assess_note", "lang"}`` (plus ``"axoltek_scope"`` when the English control has
    one) for display in ``lang`` (alias-aware).

    Each field comes from the ``lang`` sidecar when it has one, else from the English catalogue;
    ``lang`` in the result is the language of the returned title ("en" on fallback). ``None`` when the
    control is unknown. The ID returned is always the canonical (English) control ID.
    """
    cats = catalogues if catalogues is not None else _cached_catalogues(_dir_key(controls_dir))
    canonical = resolve_control_id(framework, control_id, catalogues=cats)
    if canonical is None:
        return None
    cat = cats[framework]
    entry = cat["controls"][canonical]
    out = {"id": canonical, "title": entry.get("title") or "", "assess_note": entry.get("assess_note"),
           "lang": "en"}
    if entry.get("axoltek_scope"):                     # only catalogues that carry Axoltek scope notes (CIS)
        out["axoltek_scope"] = entry["axoltek_scope"]
    if lang in I18N_LOCALES and catalogue_translatable(cat) and cat.get("file"):
        tr = _load_control_sidecar(_dir_key(controls_dir), lang, cat["file"]).get(canonical) or {}
        if tr.get("title"):
            out["title"] = tr["title"]
            out["lang"] = lang
        if tr.get("assess_note") and entry.get("assess_note"):
            out["assess_note"] = tr["assess_note"]
        if tr.get("axoltek_scope") and entry.get("axoltek_scope"):
            out["axoltek_scope"] = tr["axoltek_scope"]
    return out


def localized_title(
    framework: str,
    control_id: str,
    lang: Optional[str],
    controls_dir: Optional[Union[str, Path]] = None,
    catalogues: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Optional[str]:
    """Display title of a control in ``lang``, English when there is no usable translation (English or
    unknown locale, no sidecar or entry, or a catalogue that may not be translated). ``None`` when the
    control is unknown."""
    tx = localized_control_text(framework, control_id, lang, controls_dir=controls_dir, catalogues=catalogues)
    return None if tx is None else tx["title"]


def validate_control_sidecars(
    controls_dir: Optional[Union[str, Path]] = None,
    catalogues: Optional[Dict[str, Dict[str, Any]]] = None,
) -> List[str]:
    """Problems in ``data/controls/i18n/``: unknown locale folders, files that match no catalogue or a
    catalogue that may not be translated, IDs that are not canonical control IDs of that catalogue,
    unknown fields and malformed text (empty, multi-line, too long)."""
    d = Path(controls_dir) if controls_dir else DEFAULT_CONTROLS_DIR
    root = d / I18N_DIRNAME
    if not root.is_dir():
        return []
    try:
        cats = catalogues if catalogues is not None else load_catalogues(d)
    except CrosswalkError as exc:
        return [f"{I18N_DIRNAME}: catalogues unreadable: {exc}"]
    problems: List[str] = []
    by_stem = {Path(c["file"]).stem: c for c in cats.values() if c.get("file")}
    for sub in sorted(root.iterdir()):
        rel = f"{I18N_DIRNAME}/{sub.name}"
        if sub.name == "README.md":
            continue
        if not sub.is_dir():
            problems.append(f"{rel}: only locale folders (and README.md) belong here")
            continue
        if sub.name not in I18N_LOCALES:
            problems.append(f"{rel}: unknown locale (expected one of {', '.join(I18N_LOCALES)})")
            continue
        for f in sorted(sub.iterdir()):
            frel = f"{rel}/{f.name}"
            if f.suffix != ".json" or not f.is_file():
                problems.append(f"{frel}: only <catalogue>.json files belong here")
                continue
            cat = by_stem.get(f.stem)
            if cat is None:
                problems.append(f"{frel}: no catalogue file {f.stem}.json")
                continue
            if not catalogue_translatable(cat):
                problems.append(f"{frel}: {cat['file']} titles may not be translated "
                                f"(title_policy {cat.get('title_policy')!r})")
                continue
            try:
                doc = _read_json(f)
            except (OSError, ValueError) as exc:
                problems.append(f"{frel}: unreadable: {exc}")
                continue
            if not isinstance(doc, dict):
                problems.append(f"{frel}: top level must be an object of control_id -> texts")
                continue
            for cid, entry in doc.items():
                if str(cid).startswith("_"):
                    continue
                if cid not in cat["controls"]:
                    hint = " (an alias: use the canonical id)" if cid in (cat.get("aliases") or {}) else ""
                    problems.append(f"{frel}: {cid}: not a control id of {cat['file']}{hint}")
                    continue
                if not isinstance(entry, dict) or not entry:
                    problems.append(f"{frel}: {cid}: must be an object with a title")
                    continue
                for k, v in entry.items():
                    if k not in SIDECAR_FIELDS:
                        problems.append(f"{frel}: {cid}.{k}: not a translatable field {SIDECAR_FIELDS}")
                    elif not _sidecar_text_ok(k, v):
                        problems.append(f"{frel}: {cid}.{k}: must be one line of 1-{SIDECAR_CAPS[k]} characters")
                for opt in ("assess_note", "axoltek_scope"):
                    if opt in entry and not cat["controls"][cid].get(opt):
                        problems.append(f"{frel}: {cid}.{opt}: the English control has no {opt}")
    return problems
