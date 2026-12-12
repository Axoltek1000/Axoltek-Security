# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""AI-agent TTP library loader and validator (AI-adversary roadmap TI-2).

Loads data/ttp/agentic-frameworks.json, validates it against
data/ttp/agentic-frameworks.schema.json (jsonschema when available, plus built-in semantic
checks), and exposes query helpers for the detection (D-1) and report (Rep-1) lanes.

Rules enforced here:
  * Hunting leads are tier "hunting" and expire (90 days by default). Expired leads are
    excluded unless ``include_expired=True``; signatures lose value fast because forks
    rename artefacts.
  * Frameworks past ``review_by`` stay loaded but are flagged ``needs_review``.
  * [U]-unverified content is kept and labelled, never silently dropped.
  * Library text is community-contributable content, so it is scanned with
    agent/defense.py injection canaries; any hit is a validation error.
  * Optional Ed25519 signature check through trust/keys.verify_canonical (signed bundle).

No network access; the file is data only and is never executed.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

from axoltek.agent.defense import scan_prompt_injection_canary

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent
DEFAULT_LIBRARY_PATH = _REPO_ROOT / "data" / "ttp" / "agentic-frameworks.json"
DEFAULT_SCHEMA_PATH = _REPO_ROOT / "data" / "ttp" / "agentic-frameworks.schema.json"

HUNTING_LEAD_MAX_DAYS = 90
VERIFICATION_LABELS = {"V": "verified", "S": "secondary", "U": "unverified"}

# Strings that must never appear in shipped TTP content (capability-level only).
_FORBIDDEN_CONTENT = [
    re.compile(r"(?i)<\?php"),
    re.compile(r"(?i)\bpowershell(\.exe)?\s+-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}"),
    re.compile(r"(?i)\bmsfvenom\b"),
    re.compile(r"(?i)\bshellcode\b\s*[:=]"),
    re.compile(r"\\x[0-9a-fA-F]{2}(\\x[0-9a-fA-F]{2}){7,}"),
]


class TtpLibraryError(ValueError):
    """Raised when the library fails validation in strict mode."""


def _today(now: Optional[Union[date, datetime]]) -> date:
    if now is None:
        return datetime.now(timezone.utc).date()
    if isinstance(now, datetime):
        return (now.astimezone(timezone.utc) if now.tzinfo else now).date()
    return now


def _parse_date(s: Any) -> Optional[date]:
    try:
        return datetime.strptime(str(s)[:10], "%Y-%m-%d").date()
    except (TypeError, ValueError):
        return None


def _iter_strings(obj: Any) -> Iterable[str]:
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _iter_strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _iter_strings(v)


def _schema_errors(data: Any, schema: Optional[Dict[str, Any]]) -> List[str]:
    if not schema:
        return []
    try:
        import jsonschema  # type: ignore
    except ImportError:  # pragma: no cover - jsonschema is a declared dependency
        return _minimal_schema_errors(data)
    validator = jsonschema.Draft7Validator(schema)
    return [f"schema: {'/'.join(str(p) for p in e.absolute_path) or '<root>'}: {e.message}"
            for e in sorted(validator.iter_errors(data), key=lambda e: list(e.absolute_path))]


def _minimal_schema_errors(data: Any) -> List[str]:
    errs: List[str] = []
    if not isinstance(data, dict):
        return ["schema: <root>: not an object"]
    for k in ("schema", "version", "generated_at", "frameworks"):
        if k not in data:
            errs.append(f"schema: <root>: missing '{k}'")
    if not isinstance(data.get("frameworks"), list):
        errs.append("schema: frameworks: not a list")
    return errs


def validate_library(
    data: Any,
    schema: Optional[Dict[str, Any]] = None,
    max_hunting_days: int = HUNTING_LEAD_MAX_DAYS,
) -> List[str]:
    """Return a list of validation errors (empty means valid)."""
    errors = _schema_errors(data, schema)
    if not isinstance(data, dict) or not isinstance(data.get("frameworks"), list):
        return errors or ["library is not an object with a 'frameworks' list"]

    seen_fw: set = set()
    seen_ids: set = set()
    for fw in data["frameworks"]:
        if not isinstance(fw, dict):
            errors.append("framework entry is not an object")
            continue
        fid = fw.get("id")
        if fid in seen_fw:
            errors.append(f"duplicate framework id '{fid}'")
        seen_fw.add(fid)
        for coll in ("behaviours", "hunting_leads"):
            for item in fw.get(coll) or []:
                iid = item.get("id") if isinstance(item, dict) else None
                if iid in seen_ids:
                    errors.append(f"duplicate id '{iid}' in {fid}")
                seen_ids.add(iid)
        for lead in fw.get("hunting_leads") or []:
            if not isinstance(lead, dict):
                continue
            fs, ex = _parse_date(lead.get("first_seen")), _parse_date(lead.get("expires"))
            if lead.get("tier") != "hunting":
                errors.append(f"{lead.get('id')}: hunting lead tier must be 'hunting'")
            if fs is None or ex is None:
                errors.append(f"{lead.get('id')}: hunting lead needs first_seen and expires dates")
            elif ex < fs:
                errors.append(f"{lead.get('id')}: expires before first_seen")
            elif (ex - fs).days > max_hunting_days:
                errors.append(f"{lead.get('id')}: expiry exceeds {max_hunting_days} days")
            pat = lead.get("pattern")
            if pat and lead.get("indicator_type") != "domain":
                try:
                    re.compile(pat)
                except re.error as exc:
                    errors.append(f"{lead.get('id')}: invalid regex pattern ({exc})")
        fs, rb = _parse_date(fw.get("first_seen")), _parse_date(fw.get("review_by"))
        if fs and rb and rb < fs:
            errors.append(f"{fid}: review_by before first_seen")

    for text in _iter_strings(data):
        hits = scan_prompt_injection_canary(text)
        if hits:
            errors.append(f"injection marker in library content: {hits[0]!r}")
        for pat in _FORBIDDEN_CONTENT:
            if pat.search(text):
                errors.append(f"forbidden operational content in library: /{pat.pattern}/")
    return errors


@dataclass
class TtpLibrary:
    data: Dict[str, Any]
    as_of: date
    include_expired: bool = False
    errors: List[str] = field(default_factory=list)
    signature_status: str = "unsigned"

    @property
    def valid(self) -> bool:
        return not self.errors

    @property
    def version(self) -> Optional[str]:
        return self.data.get("version")

    @property
    def frameworks(self) -> List[Dict[str, Any]]:
        out = []
        for fw in self.data.get("frameworks") or []:
            if not isinstance(fw, dict):
                continue
            fw2 = dict(fw)
            rb = _parse_date(fw.get("review_by"))
            fw2["needs_review"] = bool(rb and rb < self.as_of)
            fw2["verification_label"] = VERIFICATION_LABELS.get(fw.get("verification", "U"), "unverified")
            fw2["hunting_leads"] = self._filter_leads(fw.get("hunting_leads") or [])
            out.append(fw2)
        return out

    def _lead_expired(self, lead: Dict[str, Any]) -> bool:
        ex = _parse_date(lead.get("expires"))
        return ex is None or ex < self.as_of

    def _filter_leads(self, leads: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        out = []
        for lead in leads:
            if not isinstance(lead, dict):
                continue
            expired = self._lead_expired(lead)
            if expired and not self.include_expired:
                continue
            out.append({**lead, "expired": expired})
        return out

    def get(self, framework_id: str) -> Optional[Dict[str, Any]]:
        fid = str(framework_id or "").strip().lower()
        for fw in self.frameworks:
            names = [fw.get("id", ""), fw.get("name", "")] + list(fw.get("aliases") or [])
            if fid in {str(n).strip().lower() for n in names}:
                return fw
        return None

    def hunting_leads(self) -> List[Dict[str, Any]]:
        return [{**lead, "framework": fw["id"]} for fw in self.frameworks for lead in fw["hunting_leads"]]

    def expired_hunting_leads(self) -> List[Dict[str, Any]]:
        out = []
        for fw in self.data.get("frameworks") or []:
            for lead in fw.get("hunting_leads") or []:
                if isinstance(lead, dict) and self._lead_expired(lead):
                    out.append({**lead, "framework": fw.get("id"), "expired": True})
        return out

    def behaviours(self, counter_id: Optional[str] = None,
                   mandiant_layer: Optional[int] = None) -> List[Dict[str, Any]]:
        out = []
        for fw in self.frameworks:
            for b in fw.get("behaviours") or []:
                if counter_id and counter_id not in (b.get("counter_ids") or []):
                    continue
                if mandiant_layer and b.get("mandiant_layer") != mandiant_layer:
                    continue
                out.append({**b, "framework": fw["id"]})
        return out

    def attack_ids(self) -> List[str]:
        ids = set()
        for fw in self.frameworks:
            for p in fw.get("phases") or []:
                ids.update(p.get("attack") or [])
            for b in fw.get("behaviours") or []:
                ids.update(b.get("attack") or [])
        return sorted(ids)

    def counter_coverage(self) -> Dict[str, List[str]]:
        """Counter-matrix row (C01..C21) -> behaviour ids that evidence it."""
        cov: Dict[str, List[str]] = {}
        for b in self.behaviours():
            for c in b.get("counter_ids") or []:
                cov.setdefault(c, []).append(b["id"])
        return dict(sorted(cov.items()))

    def summary(self) -> Dict[str, Any]:
        fws = self.frameworks
        return {
            "version": self.version,
            "as_of": self.as_of.isoformat(),
            "valid": self.valid,
            "errors": list(self.errors),
            "signature_status": self.signature_status,
            "frameworks": len(fws),
            "needs_review": [f["id"] for f in fws if f["needs_review"]],
            "unverified": [f["id"] for f in fws if f.get("verification") == "U"],
            "active_hunting_leads": len(self.hunting_leads()),
            "expired_hunting_leads": len(self.expired_hunting_leads()),
        }


def _read_json(path: Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def check_signature(data: Any, signature_b64: Optional[str], public_key: Any) -> str:
    """'valid' | 'invalid' | 'unsigned' using the existing trust/ Ed25519 helpers."""
    if not signature_b64 or public_key is None:
        return "unsigned"
    from axoltek.trust.keys import verify_canonical
    return "valid" if verify_canonical(data, signature_b64, public_key) else "invalid"


def load_library(
    path: Optional[Union[str, Path]] = None,
    schema_path: Optional[Union[str, Path]] = None,
    now: Optional[Union[date, datetime]] = None,
    include_expired: bool = False,
    strict: bool = False,
    public_key: Any = None,
) -> TtpLibrary:
    """Load and validate the library.

    A missing file yields an empty library with an error (callers render "Not assessed").
    ``strict=True`` raises TtpLibraryError on any validation error or a bad signature.
    When ``public_key`` is given, ``<path>.sig`` (Base64 Ed25519 over canonical JSON) is checked.
    """
    p = Path(path) if path else DEFAULT_LIBRARY_PATH
    sp = Path(schema_path) if schema_path else DEFAULT_SCHEMA_PATH
    as_of = _today(now)
    if not p.exists():
        lib = TtpLibrary({"frameworks": []}, as_of, include_expired, [f"library not found: {p.name}"])
        if strict:
            raise TtpLibraryError(lib.errors[0])
        return lib
    try:
        data = _read_json(p)
    except Exception as exc:
        lib = TtpLibrary({"frameworks": []}, as_of, include_expired, [f"library unreadable: {exc}"])
        if strict:
            raise TtpLibraryError(lib.errors[0])
        return lib
    schema = None
    if sp.exists():
        try:
            schema = _read_json(sp)
        except Exception:
            schema = None
    errors = validate_library(data, schema)

    sig_status = "unsigned"
    if public_key is not None:
        sig_path = p.with_name(p.name + ".sig")
        sig = sig_path.read_text(encoding="utf-8").strip() if sig_path.exists() else None
        sig_status = check_signature(data, sig, public_key)
        if sig_status == "invalid":
            errors.append("signature invalid")
        elif sig_status == "unsigned":
            # A key was supplied, so a signature is expected: deleting the .sig must not pass.
            errors.append("signature missing (a public key was supplied)")
    if not isinstance(data, dict):
        data = {"frameworks": []}
    lib = TtpLibrary(data, as_of, include_expired, errors, sig_status)
    if strict and errors:
        raise TtpLibraryError("; ".join(errors[:5]))
    return lib


def match_hunting_leads(lib: TtpLibrary, values: Iterable[str],
                        indicator_types: Optional[Tuple[str, ...]] = None) -> List[Dict[str, Any]]:
    """Match observed strings (file names, account names, banners...) against active leads.

    Pure regex/literal matching on data; nothing is executed. Domain leads match at a label
    boundary (see egress_categories.pattern_matches)."""
    from axoltek.intel.egress_categories import pattern_matches

    hits: List[Dict[str, Any]] = []
    vals = [str(v) for v in values if v]
    for lead in lib.hunting_leads():
        if indicator_types and lead.get("indicator_type") not in indicator_types:
            continue
        pat = lead.get("pattern")
        if not pat:
            continue
        for v in vals:
            if lead.get("indicator_type") == "domain":
                ok = pattern_matches(v, pat)
            else:
                try:
                    ok = re.search(pat, v[:4096]) is not None
                except re.error:
                    ok = False
            if ok:
                hits.append({"lead_id": lead["id"], "framework": lead["framework"], "value": v[:200],
                             "tier": "hunting", "verification": lead.get("verification", "U"),
                             "expires": lead.get("expires")})
    return hits
