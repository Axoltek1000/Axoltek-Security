# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Org profiles loader, validator and recommender (AI-adversary roadmap PROF).

``data/org-profiles.json`` defines six profiles (home, small-office, smb, msp,
enterprise, regulated). Each one sets *defaults and ceilings* for the scan
profile, check domains, connectors, report variants, deployment mode, compliance
frameworks and automation levels. A profile never grants authorisation: scope,
approvals and Tier-3 governance stay human-only and the guard still derives the
minimum tier from each action.

Validation has two layers:
  1. JSON Schema (``data/org-profiles.schema.json``) when ``jsonschema`` is
     installed - it is optional, so the loader also works on a bare stdlib.
  2. Safety invariants enforced in code (always): home / small-office / smb
     have every connector off; containment always needs two approvers and is
     unavailable to home/small-office/smb; live secret verification is never a
     profile default; auto-patch is limited to KEV/critical on allow-listed
     classes and never touches the never-auto-touch classes (DCs, backup,
     hypervisors, OT); check domains come from the catalogue.

``recommend_profile`` maps a handful of plain answers (seats, AD, cloud,
regulated sector, MSP, SOC) to a profile id with human-readable reasons, for the
first-run wizard.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

PROFILE_IDS = ("home", "small-office", "smb", "msp", "enterprise", "regulated")
SCHEMA_ID = "axoltek.org-profiles/1"
REQUIRED_NEVER_AUTO_TOUCH = ("domain-controller", "backup-server", "hypervisor", "ot-ics")
CONNECTORS_OFF_PROFILES = ("home", "small-office", "smb")
NO_CONTAINMENT_PROFILES = ("home", "small-office", "smb")

_REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PROFILES_PATH = _REPO_ROOT / "data" / "org-profiles.json"
DEFAULT_SCHEMA_PATH = _REPO_ROOT / "data" / "org-profiles.schema.json"


class ProfileError(ValueError):
    """Raised when the org-profiles document is missing, malformed or unsafe."""


def _read_json(path: Path) -> Dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            return json.load(fh)
    except FileNotFoundError as exc:
        raise ProfileError(f"org profiles file not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ProfileError(f"org profiles file is not valid JSON: {path}: {exc}") from exc


def _schema_errors(doc: Dict[str, Any], schema_path: Optional[Path]) -> List[str]:
    """JSON-Schema errors, or [] when jsonschema / the schema file is unavailable."""
    if schema_path is None or not Path(schema_path).exists():
        return []
    try:
        import jsonschema  # type: ignore
    except ImportError:
        return []
    schema = _read_json(Path(schema_path))
    validator_cls = jsonschema.validators.validator_for(schema)
    validator = validator_cls(schema)
    errors = []
    for err in sorted(validator.iter_errors(doc), key=lambda e: list(e.absolute_path)):
        loc = "/".join(str(p) for p in err.absolute_path) or "<root>"
        errors.append(f"schema: {loc}: {err.message}")
    return errors


def validate_profiles(doc: Dict[str, Any], schema_path: Optional[Path] = DEFAULT_SCHEMA_PATH) -> List[str]:
    """Return a list of problems (empty list means valid and safe)."""
    problems: List[str] = []
    if not isinstance(doc, dict):
        return ["document must be a JSON object"]
    problems.extend(_schema_errors(doc, schema_path))

    if doc.get("schema") != SCHEMA_ID:
        problems.append(f"schema must be '{SCHEMA_ID}'")
    profiles = doc.get("profiles")
    if not isinstance(profiles, dict) or not profiles:
        problems.append("profiles must be a non-empty object")
        return problems
    for pid in PROFILE_IDS:
        if pid not in profiles:
            problems.append(f"missing required profile '{pid}'")
    default = doc.get("defaultProfile")
    if default not in profiles:
        problems.append(f"defaultProfile '{default}' is not a defined profile")

    never = set(doc.get("neverAutoTouchAssetClasses") or [])
    for cls in REQUIRED_NEVER_AUTO_TOUCH:
        if cls not in never:
            problems.append(f"neverAutoTouchAssetClasses must include '{cls}'")
    catalogue = set(doc.get("checkDomainCatalogue") or [])

    for pid, prof in profiles.items():
        if not isinstance(prof, dict):
            problems.append(f"{pid}: profile must be an object")
            continue
        for dom in prof.get("checkDomains") or []:
            if catalogue and dom not in catalogue:
                problems.append(f"{pid}: check domain '{dom}' is not in checkDomainCatalogue")
        conns = prof.get("connectors") or {}
        if pid in CONNECTORS_OFF_PROFILES and any(bool(v) for v in conns.values()):
            problems.append(f"{pid}: connectors must all be off by default (locked decision)")
        auto = prof.get("automation") or {}
        if auto.get("containmentRequiresTwoApprovers") is not True:
            problems.append(f"{pid}: containment must always require two distinct approvers")
        if pid in NO_CONTAINMENT_PROFILES and auto.get("containmentAvailable"):
            problems.append(f"{pid}: containment must not be available for this profile")
        if auto.get("liveSecretVerification"):
            problems.append(f"{pid}: live secret verification can never be a profile default (Tier-2 opt-in only)")
        if auto.get("autoPatchAllowed"):
            if auto.get("autoPatchScope") != "kev-or-critical-on-allowlisted-asset-classes-in-window":
                problems.append(f"{pid}: auto-patch scope must be limited to KEV/critical on allow-listed classes")
            classes = set(auto.get("autoPatchAssetClasses") or [])
            if not classes:
                problems.append(f"{pid}: auto-patch needs an explicit asset-class allow-list")
            bad = classes & never
            if bad:
                problems.append(f"{pid}: auto-patch allow-list includes never-auto-touch classes {sorted(bad)}")
        elif auto.get("autoPatchAssetClasses"):
            problems.append(f"{pid}: autoPatchAssetClasses set while autoPatchAllowed is false")
        tier = auto.get("maxTierDefault")
        if tier not in (1, 2, 3):
            problems.append(f"{pid}: maxTierDefault must be 1, 2 or 3")
        if auto.get("deceptionAvailable") and tier != 3:
            problems.append(f"{pid}: deception is Tier 3 only, so maxTierDefault must be 3 when available")
        if auto.get("containmentAvailable") and tier != 3:
            problems.append(f"{pid}: containment is Tier 3 only, so maxTierDefault must be 3 when available")
        llm = prof.get("llm") or {}
        if llm.get("cloudOptIn"):
            problems.append(f"{pid}: cloud LLM use is an explicit per-feature opt-in, never a profile default")
    return problems


def load_profiles(
    path: Optional[Union[str, Path]] = None,
    schema_path: Optional[Union[str, Path]] = DEFAULT_SCHEMA_PATH,
    strict: bool = True,
) -> Dict[str, Any]:
    """Load and validate the org-profiles document.

    Raises :class:`ProfileError` when ``strict`` and any problem is found.
    """
    p = Path(path) if path else DEFAULT_PROFILES_PATH
    doc = _read_json(p)
    problems = validate_profiles(doc, Path(schema_path) if schema_path else None)
    if problems and strict:
        raise ProfileError("invalid org profiles: " + "; ".join(problems))
    return doc


def get_profile(profile_id: Optional[str] = None, doc: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Return a deep copy of one profile (``defaultProfile`` when id is None), with its id."""
    doc = doc if doc is not None else load_profiles()
    pid = profile_id or doc.get("defaultProfile")
    profiles = doc.get("profiles") or {}
    if pid not in profiles:
        raise ProfileError(f"unknown org profile '{pid}'; choose one of {sorted(profiles)}")
    prof = copy.deepcopy(profiles[pid])
    prof["id"] = pid
    prof["neverAutoTouchAssetClasses"] = list(doc.get("neverAutoTouchAssetClasses") or [])
    return prof


def list_profiles(doc: Optional[Dict[str, Any]] = None) -> List[Dict[str, str]]:
    """Summaries for a picker: ``[{"id", "label", "description"}]`` in canonical order."""
    doc = doc if doc is not None else load_profiles()
    profiles = doc.get("profiles") or {}
    order = [p for p in PROFILE_IDS if p in profiles] + sorted(p for p in profiles if p not in PROFILE_IDS)
    return [{"id": p, "label": profiles[p].get("label", p), "description": profiles[p].get("description", "")}
            for p in order]


def is_auto_patch_permitted(
    profile: Dict[str, Any],
    asset_class: str,
    is_kev_or_critical: bool,
    in_maintenance_window: bool,
) -> Tuple[bool, str]:
    """Decide whether the profile *default* allows auto-patching this item.

    True only for KEV/critical items, on an allow-listed asset class, inside a
    maintenance window, and never for a never-auto-touch class. Everything else
    needs a named approval (Tier 2). Returns ``(allowed, reason)``.
    """
    auto = profile.get("automation") or {}
    # The required never-auto-touch classes always apply, even if a profile dict
    # passed in by a caller omits or trims its own list.
    never = {str(c).strip().lower() for c in (profile.get("neverAutoTouchAssetClasses") or [])}
    never |= set(REQUIRED_NEVER_AUTO_TOUCH)
    cls = str(asset_class or "").strip().lower()
    if not cls:
        return False, "asset class unknown; approval required"
    if cls in never:
        return False, f"'{asset_class}' is a never-auto-touch asset class"
    if not auto.get("autoPatchAllowed"):
        return False, "profile does not allow automatic patching; approval required"
    if cls not in {str(c).strip().lower() for c in (auto.get("autoPatchAssetClasses") or [])}:
        return False, f"'{asset_class}' is not on the profile's auto-patch allow-list"
    if not is_kev_or_critical:
        return False, "only KEV or critical items may be auto-patched; approval required"
    if not in_maintenance_window:
        return False, "outside the maintenance window"
    return True, "KEV/critical on an allow-listed asset class inside the maintenance window"


def recommend_profile(
    seats: int,
    has_ad: bool = False,
    has_cloud: bool = False,
    regulated: bool = False,
    is_msp: bool = False,
    has_soc: bool = False,
    is_home: bool = False,
) -> Dict[str, Any]:
    """Recommend a profile from simple answers. Pure function, no I/O.

    Returns ``{"profile": id, "reasons": [str], "alternatives": [id]}``. The
    operator always confirms; this is a suggestion for the first-run wizard.
    """
    try:
        seats = int(seats)
    except (TypeError, ValueError):
        seats = 0
    seats = max(seats, 0)
    reasons: List[str] = []
    alternatives: List[str] = []

    if regulated:
        reasons.append("regulated sector or public body: formal assurance and notification duties")
        alternatives = ["enterprise"] if seats > 250 or has_soc else ["smb"]
        return {"profile": "regulated", "reasons": reasons, "alternatives": alternatives}
    if is_msp:
        reasons.append("assessing several client estates: per-client engagements and distributed sensors")
        return {"profile": "msp", "reasons": reasons, "alternatives": ["enterprise"]}
    if is_home and seats <= 10 and not has_ad:
        reasons.append("household network with a few personal devices")
        return {"profile": "home", "reasons": reasons, "alternatives": ["small-office"]}
    if seats > 250 or has_soc:
        if seats > 250:
            reasons.append(f"{seats} seats is above the SMB range")
        if has_soc:
            reasons.append("a security operations team can act on SIEM/EDR connectors and Tier-3 workflows")
        return {"profile": "enterprise", "reasons": reasons, "alternatives": ["smb"]}
    if seats > 20 or has_ad:
        if seats > 20:
            reasons.append(f"{seats} seats is in the SMB range (21-250)")
        if has_ad:
            reasons.append("an Active Directory domain adds identity checks (AD attack paths)")
        if has_cloud:
            reasons.append("cloud tenant present: cloud posture checks enabled")
        return {"profile": "smb", "reasons": reasons, "alternatives": ["small-office", "enterprise"]}
    if seats >= 2 or has_cloud:
        reasons.append(f"{seats or 'a few'} seats with no dedicated IT staff assumed")
        if has_cloud:
            reasons.append("cloud productivity suite present: identity-cloud checks enabled")
        return {"profile": "small-office", "reasons": reasons, "alternatives": ["home", "smb"]}
    reasons.append("single user or household")
    return {"profile": "home", "reasons": reasons, "alternatives": ["small-office"]}


def scan_defaults_for(profile_id: str, doc: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Flattened defaults a runner / GUI can apply (all still overridable by the operator)."""
    prof = get_profile(profile_id, doc)
    auto = prof.get("automation") or {}
    return {
        "profile": prof["id"],
        "scanProfile": prof.get("scanProfile", "Standard"),
        "checkDomains": list(prof.get("checkDomains") or []),
        "connectorsEnabled": sorted(k for k, v in (prof.get("connectors") or {}).items() if v),
        "reportVariants": list(prof.get("reportVariants") or []),
        "deploymentMode": prof.get("deploymentMode"),
        "complianceFrameworks": list(prof.get("complianceFrameworks") or []),
        "maxTierDefault": auto.get("maxTierDefault", 1),
        "autoPatchAllowed": bool(auto.get("autoPatchAllowed")),
        "deceptionAvailable": bool(auto.get("deceptionAvailable")),
        "containmentAvailable": bool(auto.get("containmentAvailable")),
        "neverAutoTouchAssetClasses": list(prof.get("neverAutoTouchAssetClasses") or []),
    }


def _main(argv: Optional[List[str]] = None) -> int:
    import argparse

    ap = argparse.ArgumentParser(description="Validate / show / recommend Axoltek org profiles.")
    ap.add_argument("--file", default=None, help="path to org-profiles.json")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("validate")
    sub.add_parser("list")
    show = sub.add_parser("show")
    show.add_argument("profile")
    rec = sub.add_parser("recommend")
    rec.add_argument("--seats", type=int, default=1)
    rec.add_argument("--has-ad", action="store_true")
    rec.add_argument("--has-cloud", action="store_true")
    rec.add_argument("--regulated", action="store_true")
    rec.add_argument("--msp", action="store_true")
    rec.add_argument("--soc", action="store_true")
    rec.add_argument("--home", action="store_true")
    args = ap.parse_args(argv)

    if args.cmd == "recommend":
        print(json.dumps(recommend_profile(args.seats, args.has_ad, args.has_cloud, args.regulated,
                                           args.msp, args.soc, args.home), indent=2))
        return 0
    doc = load_profiles(args.file, strict=False)
    problems = validate_profiles(doc)
    if args.cmd == "list":
        print(json.dumps(list_profiles(doc), indent=2))
    elif args.cmd == "show":
        print(json.dumps(scan_defaults_for(args.profile, doc), indent=2))
    else:
        print(json.dumps({"valid": not problems, "problems": problems}, indent=2))
    return 1 if problems else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_main())
