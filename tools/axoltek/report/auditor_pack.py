# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Auditor Evidence Pack Generator (``axoltek.auditor-pack/2``) & SHA-256 Hash Integrity Verifier.

Pack v2 layout and rules: docs/CREDENTIALED-DEPTH-DESIGN.md sections 2.23 and 3.14 (README, 00-pack-manifest
with optional Ed25519 signature, 01..09 sections, masked report model, optional evidence copies). The pack
is evidence to help an auditor plan their own review: it is never a certification, attestation, audit
opinion or Statement of Applicability, and its integrity wording is "tamper-evident" only.

Earlier (v1) design notes, still true for the helpers below and the compatibility copies:
  - Generates compliance audit pack containing:
      1. control-index.json and control-index.csv (Framework Control -> Findings -> Evidence Index).
         Findings whose check_id has no entry in data/check-control-map.json are listed as
         UNMAPPED; the pack never invents a control mapping.
      2. SHA-256 evidence integrity re-check verification statement (contained to the
         engagement directory) plus the hash-chain walk (distributed/chain_verify.py).
      3. Zip archive containing all evidence indices and manifests. In masked mode (the default)
         the raw evidence manifest is replaced by a masked copy; the raw file is included only
         when scope.json reporting.credentialDisclosure is 'full'.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import html
import io
import json
import os
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple, Union

DATA_DIR = Path(__file__).parent.parent.parent.parent / "data"

CSV_FIELDS = ["framework", "control_id", "finding_id", "finding_title", "severity", "evidence_reference"]
# Marker used in the CSV for findings with no evidence-based control mapping.
#: Evidence-manifest kinds whose sha256 is a marker hash of an event (session_seal.revocation_sha), not the hash
#: of a file: re-hashing the named file can never match, so they are reported as EVENT_MARKER.
EVENT_MARKER_KINDS = frozenset({"swarm_approver_hold", "swarm_device_enrolled", "swarm_device_revoked",
                                "swarm_seal_revoked"})
UNMAPPED_FRAMEWORK = "UNMAPPED"
UNMAPPED_CONTROL = "(no control mapping for this check_id)"


def load_check_control_map() -> Dict[str, Any]:
    """Load the ``mappings`` of the centralized check-to-control map (v1 or v2 schema).

    Delegates to ``governance.crosswalk.load_check_map`` (contract section 3.12). An unreadable
    or malformed map yields ``{}`` so every finding is listed as unmapped instead of the pack failing.
    """
    from axoltek.governance import crosswalk as _xw  # local import: keeps report import light

    map_path = DATA_DIR / "check-control-map.json"
    try:
        return dict(_xw.load_check_map(map_path).get("mappings") or {})
    except (_xw.CrosswalkError, OSError, ValueError):
        return {}


def resolve_check_mapping(check_id: str, check_map: Dict[str, Any]) -> Tuple[Optional[str], Dict[str, Any]]:
    """Resolve a check_id to its DIRECT control mapping: exact key first, then the longest matching glob.

    Resolution is ``governance.crosswalk.resolve_check_mapping(..., direct_only=True)`` (the one
    shared resolver; the GUI helper ``controls_for_check_id`` uses it too). Matching is
    case-sensitive (fnmatchcase) so it behaves the same on every OS. Only entries with direct
    (``controls``) ids take part, so a longer supporting-only glob never shadows a shorter direct
    one; ``supporting`` ids never become control rows, and there is no fallback mapping.

    Returns:
        (matched_key or None, direct controls dict {framework: [ids]} - empty when nothing matched)
    """
    from axoltek.governance import crosswalk as _xw

    if not check_id or not check_map:
        return None, {}
    key, entry = _xw.resolve_check_mapping(check_id, check_map, direct_only=True)
    if key is None:
        return None, {}
    direct = _xw.mapping_controls(entry)["direct"]
    if not direct:
        return None, {}
    return key, direct


def build_control_index_full(
    report_model: Dict[str, Any],
    check_map: Optional[Dict[str, Any]] = None
) -> Dict[str, List[Dict[str, Any]]]:
    """Map findings to framework controls, listing unmapped findings explicitly.

    The only mapping basis is the finding's check_id resolved against the check-control map
    (exact, then glob). Nothing is guessed from finding ids, titles or workstreams.

    Returns:
        {"entries": [...control rows...], "unmapped_findings": [...findings with no mapping...]}
    """
    if check_map is None:
        check_map = load_check_control_map()

    index_rows: List[Dict[str, Any]] = []
    unmapped: List[Dict[str, Any]] = []

    for f in report_model.get("findings", []) or []:
        fid = f.get("id", "F-UNKNOWN")
        ftitle = f.get("title", "")
        fsev = f.get("severity_normalized", "Medium")
        fevid = f.get("evidence", "engagement/evidence/")
        cid = f.get("check_id", "") or ""

        _key, mapped_frameworks = resolve_check_mapping(cid, check_map)
        if not mapped_frameworks:
            unmapped.append({
                "finding_id": fid,
                "finding_title": ftitle,
                "severity": fsev,
                "check_id": cid,
                "evidence_reference": fevid,
                "reason": "no check_id" if not cid else "check_id not in check-control-map",
            })
            continue

        for framework, control_list in mapped_frameworks.items():
            for ctrl in control_list:
                index_rows.append({
                    "framework": framework,
                    "control_id": ctrl,
                    "finding_id": fid,
                    "finding_title": ftitle,
                    "severity": fsev,
                    "evidence_reference": fevid
                })

    return {"entries": index_rows, "unmapped_findings": unmapped}


def build_control_index(
    report_model: Dict[str, Any],
    check_map: Optional[Dict[str, Any]] = None
) -> List[Dict[str, Any]]:
    """Build the control rows (mapped findings only). See build_control_index_full for unmapped."""
    return build_control_index_full(report_model, check_map)["entries"]


def _rejected_reason(eng_resolved: Path, rel_path: str) -> Optional[str]:
    """Return why a manifest path must not be read, or None when it stays inside the engagement.

    Rejects absolute / drive-anchored paths and any '..' segment (checked under both POSIX and
    Windows parsing so a backslash path is caught on every OS), then resolves the path (following
    symlinks) and requires the result to remain under the engagement directory.
    """
    # A NUL byte makes os.stat raise ValueError ("embedded null character"); reject it up front
    # so a malformed entry is reported, not allowed to abort the whole pack.
    if "\x00" in rel_path:
        return "invalid path (NUL byte)"
    if os.name == "nt" and ":" in rel_path:
        # On Windows 'file:stream' opens an NTFS alternate data stream, never a plain evidence file.
        return "invalid path (colon / alternate data stream)"
    if PurePosixPath(rel_path).is_absolute() or PureWindowsPath(rel_path).anchor:
        return "absolute path"
    if ".." in PurePosixPath(rel_path).parts or ".." in PureWindowsPath(rel_path).parts:
        return "parent-directory traversal"
    try:
        resolved = (eng_resolved / rel_path).resolve()
    except (OSError, RuntimeError, ValueError):
        # ValueError: any other path the OS layer refuses to parse (defence in depth).
        return "unresolvable path"
    try:
        resolved.relative_to(eng_resolved)
    except ValueError:
        return "resolves outside the engagement directory"
    return None


def reverify_evidence_manifest(
    engagement_dir: Union[str, Path]
) -> Tuple[bool, List[Dict[str, Any]]]:
    """Re-verify the SHA-256 hash of every artifact recorded in evidence-manifest.jsonl.

    Every path is contained to the engagement directory: entries that are absolute, use '..' or
    resolve (e.g. via a symlink) outside it are reported as REJECTED and never opened.

    Returns:
        (is_fully_intact: bool, verification_records: list[dict])
    """
    eng = Path(engagement_dir)
    manifest_path = eng / "evidence" / "evidence-manifest.jsonl"
    if not manifest_path.exists():
        return True, []

    eng_resolved = eng.resolve()
    records = []
    all_ok = True

    with open(manifest_path, "r", encoding="utf-8") as f:
        for line in f:
            ln = line.strip()
            if not ln:
                continue
            try:
                entry = json.loads(ln)
            except Exception:
                continue

            rel_path = entry.get("rel_path") or entry.get("path")
            expected_hash = entry.get("sha256")
            if not rel_path or not expected_hash:
                continue
            rel_path = str(rel_path)
            # A manifest written on Windows may store "assets\file.json": on macOS / Linux a backslash is part of a
            # file name, so the path is read with "/" separators on every OS (a "\\server" or "C:\" path still reads
            # as absolute and is rejected). The record keeps the original string.
            fs_rel = rel_path.replace("\\", "/")
            kind = str(entry.get("kind") or "")

            if kind in EVENT_MARKER_KINDS:
                # An event marker (phone enrolled / removed, approver hold, seal revoked) stores a marker hash of
                # the event, not a file hash, and its path may carry a '#...' suffix: never open it as a file.
                # The line itself is covered by the manifest's own hash chain (verify_evidence_chain).
                reason = _rejected_reason(eng_resolved, fs_rel.split("#", 1)[0])
                records.append({
                    "path": rel_path,
                    "kind": kind,
                    "status": "REJECTED" if reason else "EVENT_MARKER",
                    "reason": reason,
                    "expected_sha256": expected_hash,
                    "actual_sha256": None
                })
                if reason:
                    all_ok = False
                continue

            reason = _rejected_reason(eng_resolved, fs_rel)
            if reason is not None:
                records.append({
                    "path": rel_path,
                    "status": "REJECTED",
                    "reason": reason,
                    "expected_sha256": expected_hash,
                    "actual_sha256": None
                })
                all_ok = False
                continue

            target_file = eng_resolved / fs_rel
            if not target_file.is_file():
                records.append({
                    "path": rel_path,
                    "status": "MISSING",
                    "expected_sha256": expected_hash,
                    "actual_sha256": None
                })
                all_ok = False
                continue

            # Compute SHA-256
            h = hashlib.sha256()
            with open(target_file, "rb") as tf:
                while chunk := tf.read(65536):
                    h.update(chunk)
            actual_hash = h.hexdigest().lower()

            matches = (actual_hash == str(expected_hash).lower())
            if not matches:
                all_ok = False

            records.append({
                "path": rel_path,
                "status": "VERIFIED" if matches else "TAMPERED",
                "expected_sha256": expected_hash,
                "actual_sha256": actual_hash
            })

    return all_ok, records


def verify_evidence_chain(engagement_dir: Union[str, Path]) -> Dict[str, Any]:
    """Walk the manifest's hash-chain links and seq numbers (distributed/chain_verify.py).

    Per-file re-hashing is left to reverify_evidence_manifest, which enforces path containment,
    so check_files=False here: chain_verify never opens a file the manifest names.
    """
    from axoltek.distributed.chain_verify import verify_chain
    manifest_path = Path(engagement_dir) / "evidence" / "evidence-manifest.jsonl"
    res = verify_chain(manifest_path, engagement_root=engagement_dir, check_files=False).to_dict()
    res["manifest_present"] = manifest_path.exists()
    res["file_rehash"] = "see evidence-verification.json (contained re-hash)"
    return res


def _load_report_model(eng: Path) -> Dict[str, Any]:
    """Use the persisted report/report-model.json, else build the model without side effects."""
    model_file = eng / "report" / "report-model.json"
    if model_file.exists():
        try:
            return json.loads(model_file.read_text(encoding="utf-8-sig"))
        except Exception:
            pass
    from axoltek.report.model import build_report_model
    return build_report_model(eng, persist_lifecycle=False)


# ---------------------------------------------------------------------------
# Auditor pack v2 (axoltek.auditor-pack/2; contract docs/CREDENTIALED-DEPTH-DESIGN.md 2.23 / 3.14)
# ---------------------------------------------------------------------------

PACK_SCHEMA = "axoltek.auditor-pack/2"
PACK_SIGNATURE_SCHEMA = "axoltek.pack-signature/1"
MANIFEST_NAME = "00-pack-manifest.json"
SIGNATURE_NAME = MANIFEST_NAME + ".sig"
DEFAULT_PACK_NAME = "auditor-evidence-pack.zip"
#: Fixed zip timestamp (deterministic output; the zip format cannot store an earlier date).
ZIP_DATE_TIME = (1980, 1, 1, 0, 0, 0)
#: Frameworks the matrix covers when neither the caller, scope.json, the org profile nor the model
#: chose any (the three certification-style frameworks plus the NIST CSF hub).
DEFAULT_PACK_FRAMEWORKS = ("ISO-27001-2022", "SOC2-TSC", "PCI-DSS-4.0.1", "NIST-CSF-2.0")
#: Cells beginning with one of these are read as formulas by spreadsheet programs.
_CSV_FORMULA_LEAD = ("=", "+", "-", "@", "\t", "\r")
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]")
#: Evidence copies larger than this are listed as excluded rather than copied into the pack.
EVIDENCE_COPY_MAX_BYTES = 25 * 1024 * 1024
#: Keys whose values are never copied from scope.json into the pack (defence in depth).
_SECRETISH_KEY = re.compile(r"(pass(word)?|secret|token|private|credential_value|apikey|api_key)", re.I)
#: Words the pack must never use about itself (contract section 5 lint).
FORBIDDEN_PACK_WORDS = ("tamper-proof", "forensically sound", "court-admissible")
_STRICT_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"

MATRIX_FIELDS = ["framework", "control_id", "title_en", "nature", "assessable", "status", "basis",
                 "check_ids", "finding_ids", "max_severity", "evidence_rel_path", "evidence_sha256",
                 "verification", "hub_refs", "confidence", "ref_status",
                 # Translated display labels (pack language) for the coded columns above; the codes stay for machines.
                 "nature_label", "assessable_label", "status_label"]
FINDINGS_FIELDS = ["finding_id", "title", "severity", "check_id", "confidence", "lifecycle_state",
                   "affected", "mapped", "evidence_reference"]
UNMAPPED_FIELDS = ["finding_id", "finding_title", "severity", "check_id", "reason", "evidence_reference"]


def csv_safe(cell: Any) -> str:
    """Spreadsheet-safe cell text: ``None`` -> ``""``; a leading ``= + - @ TAB CR`` gets a ``'`` prefix."""
    if cell is None:
        return ""
    if isinstance(cell, (list, tuple, set)):
        cell = ";".join(str(c) for c in cell)
    s = str(cell)
    if s.startswith(_CSV_FORMULA_LEAD):
        return "'" + s
    return s


def _csv_bytes(header: List[str], rows: List[List[Any]], mask: Callable[[str], str],
               preamble: Optional[List[List[str]]] = None) -> bytes:
    """UTF-8 with BOM (Excel opens non-Latin text correctly); every cell masked then made formula-safe."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    for pre in preamble or []:
        w.writerow([csv_safe(mask(str(c))) for c in pre])
    w.writerow([csv_safe(mask(str(h))) for h in header])
    for r in rows:
        w.writerow([csv_safe(mask("" if c is None else (";".join(map(str, c)) if isinstance(c, (list, tuple))
                                                     else str(c)))) for c in r])
    return b"\xef\xbb\xbf" + buf.getvalue().encode("utf-8")


def _identity(text: str) -> str:
    return text


def _mask_obj(obj: Any, mask: Callable[[str], str]) -> Any:
    """Mask every string (dict keys included) BEFORE serialisation, so an identity that JSON or HTML
    would escape (quotes, apostrophes, '&') is still replaced. Non-JSON scalars are stringified first."""
    if isinstance(obj, str):
        return mask(obj)
    if isinstance(obj, dict):
        return {(mask(k) if isinstance(k, str) else k): _mask_obj(v, mask) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [_mask_obj(v, mask) for v in obj]
    if obj is None or isinstance(obj, (bool, int, float)):
        return obj
    return mask(str(obj))


def _json_bytes(obj: Any, mask: Callable[[str], str]) -> bytes:
    return (json.dumps(_mask_obj(obj, mask), indent=2, ensure_ascii=False, sort_keys=False, default=str)
            + "\n").encode("utf-8")


def _text_bytes(text: str, mask: Callable[[str], str]) -> bytes:
    """Plain text / Markdown only. HTML is built from per-value masked + escaped parts (``_html_bytes``)."""
    return mask(text).encode("utf-8")


def _html_bytes(page: str) -> bytes:
    # Never mask a finished HTML page: values are masked before escaping (masking after could miss
    # escaped identities or corrupt entities).
    return page.encode("utf-8")


def _esc(v: Any) -> str:
    return html.escape("" if v is None else str(v), quote=True)


def _cell_text(c: Any) -> str:
    return ";".join(map(str, c)) if isinstance(c, (list, tuple)) else ("" if c is None else str(c))


def _html_page(title: str, body: str, lang: str, mask: Callable[[str], str] = _identity) -> str:
    """Static page: body already masked + escaped by the caller; the title is masked + escaped here.
    No scripts, strict CSP."""
    t_esc = _esc(mask(title or ""))
    return (
        "<!doctype html>\n"
        f'<html lang="{_esc(lang)}"><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{_STRICT_CSP}">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{t_esc}</title>"
        "<style>body{font-family:system-ui,sans-serif;margin:24px;color:#111;background:#fff}"
        "table{border-collapse:collapse;font-size:13px}th,td{border:1px solid #bbb;padding:4px 6px;"
        "text-align:left;vertical-align:top}th{background:#eee}.banner{border:2px solid #a60;"
        "padding:8px 12px;background:#fff7e6;margin:12px 0}.muted{color:#555}</style>"
        f"</head><body>\n<h1>{t_esc}</h1>\n{body}\n</body></html>\n"
    )


def _html_table(header: List[str], rows: List[List[Any]], mask: Callable[[str], str] = _identity) -> str:
    out = ["<table><thead><tr>"]
    out += [f"<th>{_esc(mask(_cell_text(h)))}</th>" for h in header]
    out.append("</tr></thead><tbody>")
    for r in rows:
        out.append("<tr>" + "".join(f"<td>{_esc(mask(_cell_text(c)))}</td>" for c in r) + "</tr>")
    out.append("</tbody></table>")
    return "".join(out)


def _md_table(header: List[str], rows: List[List[Any]]) -> str:
    """Markdown table; the finished Markdown text is masked once by ``_text_bytes`` (the mask also
    matches the backslash-pipe escaped form of an identity)."""
    def cell(c: Any) -> str:
        s = _cell_text(c)
        return s.replace("|", "\\|").replace("\r", " ").replace("\n", " ")
    lines = ["| " + " | ".join(cell(h) for h in header) + " |",
             "|" + "|".join(" --- " for _ in header) + "|"]
    lines += ["| " + " | ".join(cell(c) for c in r) + " |" for r in rows]
    return "\n".join(lines)


def _masked_jsonl_bytes(text: str, mask: Callable[[str], str]) -> bytes:
    """Masked JSON Lines view: each line is parsed, masked as an object and re-serialised (compact);
    a line that is not JSON is masked as text."""
    out = []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            out.append(mask(line))
            continue
        out.append(json.dumps(_mask_obj(obj, mask), ensure_ascii=False, separators=(",", ":"), default=str))
    return ("\n".join(out) + ("\n" if out else "")).encode("utf-8")


def _mask_text_payload(text: str, mask: Callable[[str], str]) -> bytes:
    """Mask a text evidence file. A whole-JSON document is masked structurally (re-serialised with
    indent 2); anything else is masked as text, where the pack mask also matches the JSON- and
    HTML-escaped forms of each identity."""
    stripped = text.strip()
    if stripped[:1] in ("{", "["):
        try:
            obj = json.loads(stripped)
        except ValueError:
            obj = None
        if obj is not None:
            return (json.dumps(_mask_obj(obj, mask), indent=2, ensure_ascii=False, default=str) + "\n").encode("utf-8")
    return mask(text).encode("utf-8")


def _safe_entry_name(name: str) -> str:
    """Zip / folder entry names are fixed relative POSIX paths: no anchor, no '..', no backslash, no NUL."""
    if (not name or "\x00" in name or "\\" in name or ":" in name or name.startswith("/")
            or any(p in ("", ".", "..") for p in name.split("/"))):
        raise ValueError(f"unsafe pack entry name: {name!r}")
    return name


def _sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _file_sha256(p: Path) -> Optional[str]:
    try:
        h = hashlib.sha256()
        with open(p, "rb") as fh:
            while chunk := fh.read(65536):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _load_scope(eng: Path) -> Dict[str, Any]:
    try:
        doc = json.loads((eng / "scope.json").read_text(encoding="utf-8-sig"))
        return doc if isinstance(doc, dict) else {}
    except (OSError, ValueError):
        return {}


def _tool_version() -> str:
    try:
        return (DATA_DIR.parent / "VERSION").read_text(encoding="utf-8").strip() or "unknown"
    except OSError:
        return "unknown"


def _strip_secretish(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _strip_secretish(v) for k, v in obj.items() if not _SECRETISH_KEY.search(str(k))}
    if isinstance(obj, list):
        return [_strip_secretish(v) for v in obj]
    return obj


def _code_label(t: Callable[..., str], prefix: str, code: Any) -> str:
    """People-facing label of a control code (``gap.nature_*`` / ``gap.assessable_*``); an unknown code is shown
    as it is, never as the catalog key."""
    raw = "" if code is None else str(code).strip()
    if not raw:
        return ""
    key = prefix + re.sub(r"[^a-z0-9]+", "_", raw.lower()).strip("_")
    val = t(key)
    return raw if (not val or val == key) else val


def _translator(lang: str) -> Callable[..., str]:
    from axoltek.i18n import translator
    base = translator(lang)

    def t(key: str, **params: Any) -> str:
        text = base(key)
        if params:
            try:
                return text.format(**params)
            except (KeyError, IndexError, ValueError):
                # A broken placeholder in a translation must never break the pack: fall back to English.
                from axoltek.i18n import CATALOG
                try:
                    return CATALOG.get(key, key).format(**params)
                except (KeyError, IndexError, ValueError):
                    return CATALOG.get(key, key)
        return text
    return t


def validate_pack_frameworks(frameworks: Optional[Iterable[str]]) -> List[str]:
    """Exact-key validation of requested frameworks against the gap-view frameworks whose catalogue
    loads. Unknown keys raise ``ValueError`` (a key is never used as a path)."""
    from axoltek.governance import gap_view as GV
    if frameworks is None:
        return []
    items = [p.strip() for p in frameworks.split(",")] if isinstance(frameworks, str) else [str(p).strip() for p in frameworks]
    items = [p for p in items if p]
    allowed = GV._available(None)
    bad = [p for p in items if p not in allowed]
    if bad:
        raise ValueError("unknown framework key(s): " + GV._printable_keys(bad)
                         + "; available: " + ", ".join(allowed))
    out: List[str] = []
    for p in items:
        if p not in out:
            out.append(p)
    return out


def _resolve_pack_frameworks(eng: Path, scope: Dict[str, Any], model: Dict[str, Any],
                             frameworks: Optional[Iterable[str]]) -> Tuple[List[str], str]:
    from axoltek.governance import gap_view as GV
    if frameworks:
        return validate_pack_frameworks(frameworks), "caller"
    fws, source = GV.resolve_frameworks(scope, org_profile_id=GV.read_org_profile_id(eng))
    if fws:
        return fws, source
    allowed = GV._available(None)
    from_model = [f for f in (model.get("selected_frameworks") or []) if f in allowed]
    if from_model:
        return from_model, "model"
    return [f for f in DEFAULT_PACK_FRAMEWORKS if f in allowed], "default"


def _check_results_for(eng: Path, model: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], bool]:
    if isinstance(model.get("check_results"), list):
        return [r for r in model["check_results"] if isinstance(r, dict)], True
    try:
        from axoltek.guard.check_results import load_check_results
        return [r for r in load_check_results(eng) if isinstance(r, dict) and not r.get("synthetic")], True
    except Exception:
        return [], False


def _latest_results(records: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    try:
        from axoltek.guard.check_results import latest_by_check
        return latest_by_check(records)
    except Exception:
        return {}


def _data_attributions() -> Dict[str, Any]:
    try:
        from axoltek import legal
        d = getattr(legal, "DATA_ATTRIBUTIONS", None)
        return dict(d) if isinstance(d, dict) else {}
    except Exception:
        return {}


def _intel_snapshots(model: Dict[str, Any]) -> Dict[str, Any]:
    """``{feed: fetched_at}`` from the model's ``data_sources_used`` (list or dict); ``{}`` when absent."""
    src = model.get("data_sources_used")
    out: Dict[str, Any] = {}
    if isinstance(src, dict):
        for k, v in src.items():
            out[str(k)] = (v.get("fetched_at") or v.get("as_of")) if isinstance(v, dict) else v
    elif isinstance(src, list):
        for v in src:
            if isinstance(v, dict) and (v.get("feed") or v.get("id") or v.get("source")):
                out[str(v.get("feed") or v.get("id") or v.get("source"))] = v.get("fetched_at") or v.get("as_of")
    return dict(sorted(out.items()))


def _evidence_index(records: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for r in records:
        p = str(r.get("path") or "").replace("\\", "/")
        if p:
            out[p] = {"sha256": r.get("actual_sha256") or r.get("expected_sha256"),
                      "verification": r.get("status") or "UNKNOWN"}
    return out


def _now_utc(now_fn: Optional[Callable[[], datetime]]) -> datetime:
    now = now_fn() if now_fn else datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc).replace(microsecond=0)


def _is_text(data: bytes) -> bool:
    if b"\x00" in data:
        return False
    try:
        data.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def _load_signing_key(signing_key: Any, passphrase: Optional[str]):
    from axoltek.trust import keys as K
    if signing_key is None:
        raise ValueError("sign=True needs a signing key (an Ed25519 private key or the path to its PEM file)")
    if hasattr(signing_key, "sign") and hasattr(signing_key, "public_key"):
        return signing_key
    if passphrase is None:
        passphrase = K.read_passphrase(False)
    return K.load_private_key(signing_key if isinstance(signing_key, bytes) else Path(signing_key), passphrase=passphrase)


def _signature_envelope(manifest_bytes: bytes, private_key: Any) -> bytes:
    from axoltek.trust import keys as K
    pub = private_key.public_key()
    env = {
        "schema": PACK_SIGNATURE_SCHEMA,
        "algorithm": "Ed25519",
        "signed_file": MANIFEST_NAME,
        "signed_sha256": _sha256_bytes(manifest_bytes),
        "key_fingerprint": K.key_fingerprint(pub),
        "public_key_pem": K.export_public_key_pem(pub).decode("ascii"),
        "signature": base64.b64encode(private_key.sign(manifest_bytes)).decode("ascii"),
        "note": "Detached Ed25519 signature over the exact bytes of 00-pack-manifest.json. "
                "Confirm the key fingerprint with the sender through a separate channel.",
    }
    return (json.dumps(env, indent=2) + "\n").encode("utf-8")


def _canonical_manifest_sha256(manifest: Dict[str, Any]) -> str:
    """SHA-256 of the manifest without its ``pack_sha256`` field, canonical JSON (sorted keys, compact)."""
    core = {k: v for k, v in manifest.items() if k != "pack_sha256"}
    return _sha256_bytes(json.dumps(core, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
                                    default=str).encode("utf-8"))


def _pack_sha256(files: List[Dict[str, Any]], manifest: Optional[Dict[str, Any]] = None) -> str:
    """sha256sum-style digest over the sorted ``<sha256>  <path>`` lines of every file except the
    manifest and its signature, plus (when ``manifest`` is given) a final line
    ``<canonical manifest sha256>  00-pack-manifest.json`` so the manifest statements (masking mode,
    frameworks, exclusions, ...) are covered too. Raises ``TypeError`` on a malformed entry."""
    for f in files:
        if not isinstance(f, dict) or not isinstance(f.get("path"), str) or not isinstance(f.get("sha256"), str):
            raise TypeError("malformed manifest file entry")
    lines = "".join(f"{f['sha256']}  {f['path']}\n" for f in sorted(files, key=lambda x: x["path"]))
    if manifest is not None:
        lines += f"{_canonical_manifest_sha256(manifest)}  {MANIFEST_NAME}\n"
    return _sha256_bytes(lines.encode("utf-8"))


def _check_output_targets(eng_resolved: Path, out: Any, out_dir: Any) -> None:
    """Refuse any output that could overwrite engagement files (the evidence folder, the persisted
    report model, scope.json, ...). Inside the engagement only ``<eng>/report/**.zip`` (zip) and a new
    or empty ``<eng>/report/auditor-pack*/`` folder (unzipped copy) are allowed. An existing,
    non-empty ``out_dir`` is refused so stale files never mix into a pack."""
    evidence_root = eng_resolved / "evidence"
    report_root = eng_resolved / "report"
    zip_res = Path(out).resolve() if out is not None else (report_root / DEFAULT_PACK_NAME)
    if out is not None:
        if zip_res == evidence_root or zip_res.is_relative_to(evidence_root):
            raise ValueError("the pack must not be written inside the engagement evidence folder")
        if zip_res.is_dir():
            raise ValueError("--out must be a zip file path, not a folder")
        if zip_res.is_relative_to(eng_resolved) and not (
                zip_res.is_relative_to(report_root) and zip_res.suffix.lower() == ".zip"):
            raise ValueError("inside the engagement the pack zip may only be written under report/ as a .zip file")
    if out_dir is None:
        return
    d = Path(out_dir).resolve()
    if d == evidence_root or d.is_relative_to(evidence_root):
        raise ValueError("the pack must not be written inside the engagement evidence folder")
    if d == eng_resolved or eng_resolved.is_relative_to(d):
        raise ValueError("the unzipped pack folder must not be the engagement folder or a folder above it")
    if d.is_relative_to(eng_resolved) and not (d.parent == report_root and d.name.lower().startswith("auditor-pack")):
        raise ValueError("inside the engagement the unzipped pack may only go to report/auditor-pack*/")
    if d.exists():
        if not d.is_dir() or d.is_symlink():
            raise ValueError("the unzipped pack folder path exists and is not a folder")
        if any(d.iterdir()):
            raise ValueError("the unzipped pack folder already exists and is not empty; choose a new or empty folder")
    if zip_res == d or zip_res.is_relative_to(d):
        raise ValueError("the pack zip must not be written inside the unzipped pack folder")


def _sidecar_title(framework: str, control_id: str, lang: str, cats: Dict[str, Any]) -> Optional[str]:
    """Control title from the ``lang`` sidecar (P4), or None when English would be shown anyway."""
    if not lang or lang == "en":
        return None
    try:
        from axoltek.governance import crosswalk as _xw
        tx = _xw.localized_control_text(framework, control_id, lang, catalogues=cats)
    except Exception:
        return None
    return tx["title"] if tx and tx.get("lang") == lang else None


def build_auditor_pack(
    engagement_dir: Union[str, Path],
    report_model: Optional[Dict[str, Any]] = None,
    *,
    out: Optional[Union[str, Path]] = None,
    out_dir: Optional[Union[str, Path]] = None,
    frameworks: Optional[Iterable[str]] = None,
    lang: str = "en",
    include_evidence: bool = False,
    include_authorization_doc: bool = False,
    sign: bool = False,
    signing_key: Any = None,
    signing_key_passphrase: Optional[str] = None,
    title_translate_fn: Optional[Callable[[str, str], str]] = None,
    now_fn: Optional[Callable[[], datetime]] = None,
) -> Dict[str, Any]:
    """Build the auditor evidence pack v2 (``axoltek.auditor-pack/2``).

    Writes a deterministic zip (``out``; default ``<eng>/report/auditor-evidence-pack.zip``) and,
    when ``out_dir`` is given, the same files unzipped there. ``report_model`` may be None: the
    persisted ``report/report-model.json`` is used, else the model is built (no lifecycle write).
    ``frameworks`` are exact catalogue keys (unknown keys raise ``ValueError``); ``lang`` is a
    supported language code (``ValueError`` otherwise). ``sign=True`` needs ``signing_key`` (an
    Ed25519 private key object, PEM bytes or a PEM path; passphrase from ``signing_key_passphrase``
    or ``AXOLTEK_KEY_PASSPHRASE``). The ``title_<lang>`` matrix column and the
    readiness-sheet titles use the reviewed per-locale sidecar (``data/controls/i18n/<lang>/``) when it
    has the control; otherwise ``title_translate_fn(text, lang)`` may supply the matrix column, else it
    repeats the English reference title.
    ``now_fn`` fixes the timestamp (tests / reproducible builds).

    Returns ``{"zip", "dir", "pack_sha256", "files", "signed", "frameworks", "masked"}``.
    """
    from axoltek.i18n import LANGUAGES
    from axoltek.governance import crosswalk as X
    from axoltek.governance import gap_view as GV
    from axoltek.legal import LEGAL_ATTRIBUTION, LEGAL_COPYRIGHT, LICENSE_ID, SOURCE_CODE_URL

    if lang not in LANGUAGES:
        raise ValueError(f"unsupported language {lang!r}; choose one of: {', '.join(LANGUAGES)}")
    eng = Path(engagement_dir)
    if not eng.is_dir():
        raise FileNotFoundError(f"engagement directory not found: {eng}")
    eng_resolved = eng.resolve()
    _check_output_targets(eng_resolved, out, out_dir)
    private_key = _load_signing_key(signing_key, signing_key_passphrase) if sign else None

    if report_model is None:
        report_model = _load_report_model(eng)
    model = report_model if isinstance(report_model, dict) else {}
    scope = _load_scope(eng)
    masked_mode, mask = _mask_fn(eng)
    t = _translator(lang)

    def E(v: Any) -> str:  # mask THEN escape, for every value placed in HTML
        return _esc(mask("" if v is None else str(v)))

    now = _now_utc(now_fn)
    generated_at = now.isoformat().replace("+00:00", "Z")

    fws, fw_source = _resolve_pack_frameworks(eng, scope, model, frameworks)
    try:
        cats = X.load_catalogues()
    except X.CrosswalkError:
        cats = {}
    try:
        cmap_doc = X.load_check_map()
    except X.CrosswalkError:
        cmap_doc = {"schema": None, "version": None, "mappings": {}}
    check_results, results_ok = _check_results_for(eng, model)
    latest = _latest_results(check_results)

    # Evidence verification (contained re-hash) and the hash-chain walk on the RAW manifest.
    is_intact, verify_records = reverify_evidence_manifest(eng)
    chain = verify_evidence_chain(eng)
    try:
        from axoltek.guard.check_results import verify_check_results
        cr_anchor = verify_check_results(eng)
    except Exception as exc:  # never let an unreadable record set abort the pack
        cr_anchor = {"error": type(exc).__name__}
    ev_index = _evidence_index(verify_records)

    views = GV.build_gap_views(model, fws, catalogues=cats, check_map=cmap_doc, check_results=check_results,
                               evidence_index=ev_index, cde=GV.resolve_cde(scope),
                               check_results_readable=results_ok) if fws else []

    files: Dict[str, bytes] = {}

    # ---- 04 control evidence matrix -------------------------------------------------------
    lang_title_col = f"title_{lang}" if lang != "en" else None
    matrix_header = list(MATRIX_FIELDS)
    if lang_title_col:
        matrix_header.insert(3, lang_title_col)
    matrix_rows: List[Dict[str, Any]] = []
    for v in views:
        for r in v.get("rows") or []:
            ev = r.get("evidence") or []
            basis = "direct" if r.get("direct_check_ids") else ("inherited" if r.get("related") else "")
            title = r.get("title") or ""
            row = {
                "framework": v["framework"], "control_id": r["control_id"], "title_en": title,
                "nature": r.get("nature"), "assessable": r.get("assessable"), "status": r.get("status"),
                "basis": basis, "check_ids": list(r.get("direct_check_ids") or []),
                "finding_ids": list(r.get("finding_ids") or []), "max_severity": r.get("max_severity"),
                "evidence_rel_path": [e.get("rel_path") for e in ev],
                "evidence_sha256": [e.get("sha256") or "" for e in ev],
                "verification": [e.get("verification") for e in ev],
                "hub_refs": list(r.get("hub_refs") or []), "confidence": r.get("confidence"),
                "ref_status": r.get("ref_status"),
                "nature_label": _code_label(t, "gap.nature_", r.get("nature")),
                "assessable_label": _code_label(t, "gap.assessable_", r.get("assessable")),
                "status_label": t(GV.STATUS_KEYS[r["status"]]) if r.get("status") in GV.STATUS_KEYS
                else (r.get("status") or ""),
            }
            if lang_title_col:
                # Reviewed per-locale sidecar text first (data/controls/i18n/<lang>/), then the optional
                # translate hook, else English. title_en always stays the canonical English title.
                tl = _sidecar_title(v["framework"], r["control_id"], lang, cats) or title
                if tl == title and title_translate_fn and title:
                    try:
                        tl = title_translate_fn(title, lang) or title
                    except Exception:
                        tl = title
                row[lang_title_col] = tl
            matrix_rows.append(row)
    files["04-control-evidence-matrix.json"] = _json_bytes({
        "schema": "axoltek.control-evidence-matrix/1", "generated_at": generated_at, "language": lang,
        "label": GV.ALIGNMENT_LABEL, "frameworks": fws,
        "views": [{"framework": v["framework"], "title": v.get("title"), "version": v.get("version"),
                   "available": v.get("available"), "summary": v.get("summary"),
                   "caveats": [t(k) for k in v.get("caveat_keys") or []],
                   "unmapped_finding_ids": v.get("unmapped_finding_ids") or []} for v in views],
        "columns": matrix_header, "rows": matrix_rows}, mask)
    files["04-control-evidence-matrix.csv"] = _csv_bytes(
        matrix_header, [[row.get(c) for c in matrix_header] for row in matrix_rows], mask)
    status_label = {s: t(k) for s, k in GV.STATUS_KEYS.items()}
    mh_labels = [t("pack.col_framework"), t("pack.col_id"), t("pack.col_title")] + (
        [t("pack.col_title_lang", lang=LANGUAGES[lang])] if lang_title_col else []) + [
        t("pack.col_nature"), t("pack.col_assessable"), t("pack.col_status"), t("pack.col_basis"),
        t("pack.col_checks"), t("pack.col_findings"), t("pack.col_max_severity"), t("pack.col_evidence"),
        t("pack.col_verification"), t("pack.col_hub_refs"), t("pack.col_confidence"), t("pack.col_ref_status")]
    mh_rows = []
    for row in matrix_rows:
        cells = [row["framework"], row["control_id"], row["title_en"]] + (
            [row[lang_title_col]] if lang_title_col else []) + [
            row["nature_label"], row["assessable_label"], row["status_label"], row["basis"],
            row["check_ids"], row["finding_ids"], row["max_severity"],
            [f"{p} ({s[:12]})" if s else p for p, s in zip(row["evidence_rel_path"], row["evidence_sha256"])],
            row["verification"], row["hub_refs"], row["confidence"], row["ref_status"]]
        mh_rows.append(cells)
    files["04-control-evidence-matrix.html"] = _html_bytes(_html_page(
        t("pack.matrix_title"),
        f'<p class="banner">{E(t("gap.alignment_label"))}. {E(t("pack.matrix_intro"))}</p>'
        + _html_table(mh_labels, mh_rows, mask), lang, mask))

    # ---- 05 readiness sheets --------------------------------------------------------------
    banner = t("pack.readiness_banner")
    # People see translated Nature / Testable labels; the CSV also keeps both codes (for sorting and machines)
    # just before the four columns the organisation fills in. The HTML sheet shows the labels only.
    rd_header = [t("pack.col_id"), t("pack.col_title"), t("pack.col_nature"), t("pack.col_assessable"),
                 t("pack.col_observation"), t("pack.col_evidence"), t("pack.col_nature_code"),
                 t("pack.col_assessable_code"), t("pack.col_applicable"),
                 t("pack.col_justification"), t("pack.col_impl_status"), t("pack.col_owner")]
    rd_html_header = rd_header[:6] + rd_header[8:]
    for v in views:
        safe = _SAFE_NAME.sub("_", v["framework"])
        rows, html_rows = [], []
        for r in v.get("rows") or []:
            refs = [e.get("rel_path") for e in r.get("evidence") or []] + list(r.get("finding_ids") or [])
            shown = _sidecar_title(v["framework"], r["control_id"], lang, cats) or r.get("title") or ""
            people = [r["control_id"], shown, _code_label(t, "gap.nature_", r.get("nature")),
                      _code_label(t, "gap.assessable_", r.get("assessable")),
                      status_label.get(r.get("status"), r.get("status")), refs]
            rows.append(people + [r.get("nature"), r.get("assessable"), "", "", "", ""])
            html_rows.append(people + ["", "", "", ""])
        files[f"05-readiness/{safe}.csv"] = _csv_bytes(rd_header, rows, mask, preamble=[[banner], [v["framework"]]])
        files[f"05-readiness/{safe}.html"] = _html_bytes(_html_page(
            t("pack.readiness_title", framework=v["framework"]),
            f'<p class="banner">{E(banner)}</p>' + _html_table(rd_html_header, html_rows, mask), lang, mask))

    # ---- 06 findings ----------------------------------------------------------------------
    ctrl = build_control_index_full(model, X.check_map_mappings(cmap_doc))
    unmapped_ids = {u["finding_id"] for u in ctrl["unmapped_findings"]}
    frows = []
    for f in model.get("findings") or []:
        if not isinstance(f, dict):
            continue
        fid = f.get("id", "F-UNKNOWN")
        frows.append([fid, f.get("title", ""), f.get("severity_normalized") or f.get("severity"),
                      f.get("check_id", ""), f.get("confidence", ""), f.get("lifecycle_state", ""),
                      f.get("affected") or f.get("asset") or f.get("asset_key") or "",
                      "no" if fid in unmapped_ids else "yes", f.get("evidence", "")])
    files["06-findings.csv"] = _csv_bytes(FINDINGS_FIELDS, frows, mask)
    files["06-unmapped-findings.csv"] = _csv_bytes(
        UNMAPPED_FIELDS, [[u.get(c) for c in UNMAPPED_FIELDS] for u in ctrl["unmapped_findings"]], mask)

    # ---- 07 evidence verification ---------------------------------------------------------
    verify_statement = {
        "schema": "axoltek.evidence-verification/2",
        "verified_at": generated_at,
        "integrity_label": "tamper-evident",
        "is_intact": is_intact,
        "chain_intact": chain["intact"],
        "total_verified": len(verify_records),
        "discrepancies": [r for r in verify_records if r["status"] != "VERIFIED"],
        "records": verify_records,
        "chain_verification": chain,
        "check_results_anchoring": cr_anchor,
    }
    files["07-evidence-verification.json"] = _json_bytes(verify_statement, mask)

    # ---- 01 scope and authorisation -------------------------------------------------------
    from axoltek.safety import authorization as A
    record = scope.get("authorization") if isinstance(scope.get("authorization"), dict) else None
    summary = A.record_summary(record, mask=masked_mode) if record else {"present": False}
    window = scope.get("window") if isinstance(scope.get("window"), dict) else {}
    scope_summary = {
        "engagement_id": scope.get("engagementId") or model.get("engagement_id"),
        "window": {"start": window.get("start"), "end": window.get("end")},
        "in_scope_cidrs": list(scope.get("inScopeCidrs") or []),
        "in_scope_hosts": list(scope.get("inScopeHosts") or []),
        "in_scope_domains": list(scope.get("inScopeDomains") or []),
        "out_of_scope": list(scope.get("outOfScope") or []),
        "tier3_governance_recorded": bool(scope.get("tier3Governance")),
        "credentialed_scope": _strip_secretish(scope.get("credentialedScope") or {}),
    }
    auth_doc_note = t("pack.scope_doc_excluded")
    if include_authorization_doc and record:
        doc = record.get("signed_document") if isinstance(record.get("signed_document"), dict) else {}
        rel = str(doc.get("path") or "")
        reason = _rejected_reason(eng_resolved, rel) if rel else "no path recorded"
        src = (eng_resolved / rel) if rel and reason is None else None
        if src is not None and src.is_file() and not src.is_symlink():
            data = src.read_bytes()
            if doc.get("sha256") and _sha256_bytes(data) != str(doc["sha256"]).lower():
                auth_doc_note = t("pack.scope_doc_mismatch")
            else:
                files["01-scope-and-authorization/signed-authorization-document" + _SAFE_NAME.sub("_", src.suffix)[:10]] = data
                auth_doc_note = t("pack.scope_doc_included")
        else:
            auth_doc_note = t("pack.scope_doc_unavailable")
    files["01-scope-and-authorization/authorization-record.json"] = _json_bytes(
        {"schema": "axoltek.pack-authorization/1", "record_summary": summary,
         "record_sha256": summary.get("sha256"), "signed_document_note": auth_doc_note}, mask)
    files["01-scope-and-authorization/scope-summary.json"] = _json_bytes(scope_summary, mask)
    sc_rows = [[t("pack.scope_record_sha"), summary.get("sha256") or "-"],
               [t("pack.scope_window"), f"{window.get('start') or '-'} / {window.get('end') or '-'}"],
               [t("pack.scope_in"), scope_summary["in_scope_cidrs"] + scope_summary["in_scope_hosts"]
                + scope_summary["in_scope_domains"]],
               [t("pack.scope_out"), scope_summary["out_of_scope"]]]
    if summary.get("present"):
        sc_rows += [[t("pack.scope_basis"), summary.get("authority_basis")],
                    [t("pack.scope_valid"), f"{summary.get('valid_from')} / {summary.get('valid_to')}"],
                    [t("pack.scope_document"), f"{(summary.get('signed_document') or {}).get('ref')} "
                                               f"({(summary.get('signed_document') or {}).get('date')})"]]
        for plat, info in sorted((summary.get("platforms") or {}).items()):
            sc_rows.append([t("pack.scope_platform"), t("pack.limits_cred_platform", platform=plat,
                                                        hosts=info.get("hosts"), cidrs=info.get("cidrs"))])
    body = ("" if summary.get("present") else f"<p class=\"banner\">{E(t('pack.scope_record_missing'))}</p>")
    body += _html_table([t("pack.col_item"), t("pack.col_value")], sc_rows, mask) + f"<p>{E(auth_doc_note)}</p>"
    files["01-scope-and-authorization/authorization-record.html"] = _html_bytes(
        _html_page(t("pack.scope_title"), body, lang, mask))

    # ---- 02 methodology -------------------------------------------------------------------
    collectors = sorted({str(r.get("collector")) for r in check_results if r.get("collector")})
    chk_rows = [[cid, rec.get("result"), rec.get("collector"), rec.get("run_id"),
                 f"{rec.get('targets_ok', '-')} / {rec.get('targets_total', '-')}"] for cid, rec in sorted(latest.items())]
    attributions = _data_attributions()
    snapshots = _intel_snapshots(model)
    feed_rows = []
    for feed, when in snapshots.items():
        a = attributions.get(feed) if isinstance(attributions.get(feed), dict) else {}
        feed_rows.append([feed, when or "-", a.get("licence") or a.get("license") or "-"])
    ai = model.get("ai_provenance") if isinstance(model.get("ai_provenance"), dict) else {}
    ai_text = (t("pack.method_ai_used", provider=ai.get("provider"), model=ai.get("model"))
               if ai.get("provider") else t("pack.method_ai_none"))
    tr_text = t("report.translation_notice") if lang != "en" else t("pack.method_translation_en")
    md = [f"# {t('pack.method_title')}", "", t("report.reg_method_text"), "",
          f"## {t('pack.method_collectors')}", "",
          ("\n".join(f"- {c}" for c in collectors) if collectors else t("pack.method_none")), "",
          f"## {t('pack.method_checks')}", "",
          (_md_table([t("pack.col_check"), t("pack.col_result"), t("pack.col_collector"), t("pack.col_run"),
                      t("pack.col_targets")], chk_rows) if chk_rows else t("pack.method_none")), "",
          f"## {t('pack.method_feeds')}", "",
          (_md_table([t("pack.col_feed"), t("pack.col_snapshot"), t("pack.col_licence")], feed_rows)
           if feed_rows else t("pack.method_none")), "",
          f"## {t('pack.method_ai_title')}", "", ai_text, "",
          f"## {t('pack.method_translation')}", "", tr_text, ""]
    files["02-methodology.md"] = _text_bytes("\n".join(md), mask)
    mbody = (f"<p>{E(t('report.reg_method_text'))}</p><h2>{E(t('pack.method_collectors'))}</h2>"
             + ("<ul>" + "".join(f"<li>{E(c)}</li>" for c in collectors) + "</ul>" if collectors
                else f"<p>{E(t('pack.method_none'))}</p>")
             + f"<h2>{E(t('pack.method_checks'))}</h2>"
             + (_html_table([t("pack.col_check"), t("pack.col_result"), t("pack.col_collector"), t("pack.col_run"),
                             t("pack.col_targets")], chk_rows, mask) if chk_rows else f"<p>{E(t('pack.method_none'))}</p>")
             + f"<h2>{E(t('pack.method_feeds'))}</h2>"
             + (_html_table([t("pack.col_feed"), t("pack.col_snapshot"), t("pack.col_licence")], feed_rows, mask)
                if feed_rows else f"<p>{E(t('pack.method_none'))}</p>")
             + f"<h2>{E(t('pack.method_ai_title'))}</h2><p>{E(ai_text)}</p>"
             + f"<h2>{E(t('pack.method_translation'))}</h2><p>{E(tr_text)}</p>")
    files["02-methodology.html"] = _html_bytes(_html_page(t("pack.method_title"), mbody, lang, mask))

    # ---- 03 limitations -------------------------------------------------------------------
    lim = [f"# {t('pack.limits_title')}", "",
           f"- {t('report.reg_limit_point_in_time')}", f"- {t('report.reg_limit_scope')}",
           f"- {t('report.reg_limit_org')}", f"- {t('gap.caveat_not_audit')}"]
    for v in views:
        n = (v.get("summary") or {}).get("not_assessable") or 0
        if n:
            lim.append(f"- {t('pack.limits_not_assessable', framework=v['framework'], count=n)}")
        if v.get("framework") == GV.PCI_FRAMEWORK:
            lim += [f"- {t('gap.caveat_pci_not_asv')}", f"- {t('gap.caveat_pci_not_qsa')}"]
            if "gap.caveat_cde_none" in (v.get("caveat_keys") or []):
                lim.append(f"- {t('gap.caveat_cde_none')}")
        if v.get("framework") == "SOC2-TSC":
            lim.append(f"- {t('pack.limits_soc2_cpa')}")
        if any(cats.get(v["framework"], {}).get("controls", {}).get(r["control_id"], {}).get("ref_status") == "verify"
               for r in v.get("rows") or []):
            lim.append(f"- {t('report.reg_limit_refs')} ({v['framework']})")
    if not results_ok:
        lim.append(f"- {t('gap.caveat_check_results_unreadable')}")
    elif not latest:
        lim.append(f"- {t('gap.caveat_no_check_results')}")
    lim += ["", f"## {t('pack.limits_credentials')}", ""]
    plats = (summary.get("platforms") or {}) if summary.get("present") else {}
    if plats:
        lim += [f"- {t('pack.limits_cred_platform', platform=p, hosts=i.get('hosts'), cidrs=i.get('cidrs'))}"
                for p, i in sorted(plats.items())]
    else:
        lim.append(f"- {t('pack.limits_cred_none')}")
    lim += ["", f"## {t('pack.method_feeds')}", "", f"- {t('pack.limits_feeds')}", ""]
    files["03-limitations.md"] = _text_bytes("\n".join(lim), mask)

    # ---- 08 chain of custody --------------------------------------------------------------
    recorded_by = (record or {}).get("recorded_by")
    operator = ("(masked)" if masked_mode else (recorded_by or "-")) if recorded_by else "-"
    custody = {
        "schema": "axoltek.chain-of-custody/1", "generated_by": operator, "generated_at": generated_at,
        "tool": f"Axoltek {_tool_version()}", "engagement_manifest_head_sha256": chain.get("chain_head_sha256"),
        "pack_sha256": "recorded in 00-pack-manifest.json (pack_sha256)",
        "transfer_log": [],
    }
    files["08-chain-of-custody.json"] = _json_bytes(custody, mask)
    tl_header = [t("pack.custody_released_by"), t("pack.custody_received_by"), t("pack.custody_date"),
                 t("pack.custody_method"), t("pack.custody_sha")]
    cmd = [f"# {t('pack.custody_title')}", "",
           f"- {t('pack.custody_generated_by')}: {operator}", f"- {t('pack.custody_generated_at')}: {generated_at}",
           f"- {t('pack.custody_engagement_head')}: {chain.get('chain_head_sha256') or '-'}",
           f"- {t('pack.custody_pack_hash')}", "", f"## {t('pack.custody_transfer_title')}", "",
           _md_table(tl_header, [[""] * 5 for _ in range(5)]), ""]
    files["08-chain-of-custody.md"] = _text_bytes("\n".join(cmd), mask)

    # ---- 09 attributions and notices (attribution strings stay English) --------------------
    att = [f"# {t('pack.notices_title')}", "", GV.ALIGNMENT_LABEL, "", f"## {t('pack.notices_frameworks')}", ""]
    for fw in fws:
        c = cats.get(fw) or {}
        att.append(f"- {fw} ({c.get('title') or fw}, {c.get('version') or '-'}): {c.get('attribution') or '-'}")
        if c.get("licence_note"):
            att.append(f"  - {c['licence_note']}")
    att += ["", f"## {t('pack.notices_data')}", ""]
    if attributions:
        for k in sorted(attributions):
            a = attributions[k]
            att.append(f"- {k}: " + (a.get("attribution") or a.get("text") or json.dumps(a, sort_keys=True)
                                     if isinstance(a, dict) else str(a)))
    else:
        att.append("- -")
    att += ["", f"## {t('pack.notices_licence')}", "", LEGAL_ATTRIBUTION, LEGAL_COPYRIGHT,
            f"Licence: {LICENSE_ID}. Source code: {SOURCE_CODE_URL}", ""]
    files["09-attributions-and-notices.md"] = _text_bytes("\n".join(att), mask)

    # ---- report model (masked) ------------------------------------------------------------
    model_copy = dict(model)
    if masked_mode and model_copy.get("authorized_by"):
        model_copy["authorized_by"] = "(masked)"
    files["report-model.json"] = _json_bytes(model_copy, mask)

    # ---- evidence manifest view -------------------------------------------------------------
    manifest_path = eng / "evidence" / "evidence-manifest.jsonl"
    if manifest_path.exists():
        if masked_mode:
            # Masking changes the bytes, so the chain cannot be re-walked from this copy; the chain
            # result in 07 (computed on the raw file, incl. its head SHA-256) is the statement for it.
            files["evidence-manifest.masked.jsonl"] = _masked_jsonl_bytes(manifest_path.read_text(encoding="utf-8"), mask)
        else:
            files["evidence-manifest.jsonl"] = manifest_path.read_bytes()

    # ---- optional evidence copies ---------------------------------------------------------
    excluded: List[Dict[str, str]] = []
    if include_evidence:
        for r in verify_records:
            rel = str(r.get("path") or "").replace("\\", "/")
            if r.get("status") != "VERIFIED":
                excluded.append({"path": rel, "reason": f"not verified ({r.get('status')})"})
                continue
            src = eng_resolved / rel
            if src.is_symlink():
                excluded.append({"path": rel, "reason": "symbolic link"})
                continue
            # Masked mode masks the entry name too, so a host name in a file name never leaks.
            # Engagement evidence/<x> -> pack evidence/<x>; any other engagement path -> evidence/_engagement/<path>.
            shown = mask(rel) if masked_mode else rel
            name = ("evidence/" + shown[len("evidence/"):] if shown.startswith("evidence/")
                    else "evidence/_engagement/" + shown)
            if name in files:
                excluded.append({"path": rel, "reason": "duplicate name after masking"})
                continue
            try:
                _safe_entry_name(name)
            except ValueError:
                excluded.append({"path": rel, "reason": "unsafe name"})
                continue
            if masked_mode and src.name == "authorization-record.json":
                excluded.append({"path": rel, "reason": "authorisation record (summary in 01-scope-and-authorization)"})
                continue
            try:
                if src.stat().st_size > EVIDENCE_COPY_MAX_BYTES:
                    excluded.append({"path": rel, "reason": "larger than the copy limit"})
                    continue
                data = src.read_bytes()
            except OSError:
                excluded.append({"path": rel, "reason": "unreadable"})
                continue
            # Close the check/use gap: the copied bytes must still match the hash verified above.
            if _sha256_bytes(data) != str(r.get("expected_sha256") or "").lower():
                excluded.append({"path": rel, "reason": "changed after verification"})
                continue
            if _is_text(data):
                files[name] = data if not masked_mode else _mask_text_payload(data.decode("utf-8"), mask)
            elif not masked_mode:
                files[name] = data
            else:
                excluded.append({"path": rel, "reason": "binary file (included only with full disclosure)"})

    # ---- legacy (v1) compatibility copies ---------------------------------------------------
    legacy_index = {"schema": "axoltek.control-index/1", "entries": ctrl["entries"],
                    "unmapped_findings": ctrl["unmapped_findings"]}
    files["control-index.json"] = _json_bytes(legacy_index, mask)
    legacy_rows = [[e.get(c) for c in CSV_FIELDS] for e in ctrl["entries"]] + [
        [UNMAPPED_FRAMEWORK, UNMAPPED_CONTROL, u["finding_id"], u["finding_title"], u["severity"],
         u["evidence_reference"]] for u in ctrl["unmapped_findings"]]
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(CSV_FIELDS)
    for lr in legacy_rows:
        w.writerow([csv_safe(mask("" if c is None else str(c))) for c in lr])
    files["control-index.csv"] = buf.getvalue().encode("utf-8")
    files["evidence-verification.json"] = _json_bytes(verify_statement, mask)
    files["chain-verification.json"] = _json_bytes(chain, mask)

    # ---- README ---------------------------------------------------------------------------
    file_desc = [
        (MANIFEST_NAME, t("pack.file_manifest")),
        ("01-scope-and-authorization/", t("report.aud_contents_scope")),
        ("02-methodology.html / .md", t("report.aud_contents_method")),
        ("03-limitations.md", t("report.aud_contents_limits")),
        ("04-control-evidence-matrix.csv / .json / .html", t("report.aud_contents_matrix")),
        ("05-readiness/", t("report.aud_contents_readiness")),
        ("06-findings.csv / 06-unmapped-findings.csv", t("report.aud_contents_findings")),
        ("07-evidence-verification.json", t("report.aud_contents_verify")),
        ("08-chain-of-custody.md / .json", t("report.aud_contents_custody")),
        ("09-attributions-and-notices.md", t("report.aud_contents_notices")),
        ("report-model.json", t("pack.file_model")),
    ]
    if include_evidence:
        file_desc.append(("evidence/", t("pack.file_evidence")))
    if sign:
        file_desc.insert(1, (SIGNATURE_NAME, t("pack.file_signature")))
    readme_points = [t("report.aud_what_text"), t("report.aud_isnot_text"),
                     t("pack.readme_masking_masked") if masked_mode else t("pack.readme_masking_full"),
                     t("pack.readme_integrity_text"),
                     t("pack.readme_signature_present") if sign else t("pack.readme_signature_absent"),
                     t("pack.readme_legacy_note")]
    if include_evidence:
        readme_points.append(t("pack.readme_evidence_included"))
    if lang != "en":
        readme_points.insert(0, t("report.translation_notice"))
    readme_points.insert(0, t("pack.readme_reference_line"))
    rmd = [f"# {t('pack.readme_title')}", "", f"{t('gap.alignment_label')}. {generated_at}", ""]
    rmd += [f"- {p}" for p in readme_points]
    rmd += ["", f"## {t('pack.readme_files_title')}", "", _md_table([t("pack.col_file"), t("pack.col_contents")],
                                                                      [[a, b] for a, b in file_desc]),
            "", f"## {t('pack.readme_frameworks_title')}", "",
            (", ".join(fws) if fws else t("report.aud_fw_none")), "", LEGAL_ATTRIBUTION, ""]
    files["README.md"] = _text_bytes("\n".join(rmd), mask)
    rbody = (f'<p class="banner">{E(t("gap.alignment_label"))}</p><ul>'
             + "".join(f"<li>{E(p)}</li>" for p in readme_points) + "</ul>"
             + f"<h2>{E(t('pack.readme_files_title'))}</h2>"
             + _html_table([t("pack.col_file"), t("pack.col_contents")], [[a, b] for a, b in file_desc], mask)
             + f"<h2>{E(t('pack.readme_frameworks_title'))}</h2><p>{E(', '.join(fws) or t('report.aud_fw_none'))}</p>"
             + f'<p class="muted">{E(LEGAL_ATTRIBUTION)}</p>')
    files["README.html"] = _html_bytes(_html_page(t("pack.readme_title"), rbody, lang, mask))

    # ---- 00 manifest (+ optional signature) -------------------------------------------------
    for name in files:
        _safe_entry_name(name)
    file_list = [{"path": n, "sha256": _sha256_bytes(b), "bytes": len(b)} for n, b in sorted(files.items())]
    cat_list = []
    for fw in fws:
        c = cats.get(fw) or {}
        fname = c.get("file")
        cat_list.append({"framework": fw, "file": fname, "version": c.get("version"),
                         "sha256": _file_sha256(X.DEFAULT_CONTROLS_DIR / fname) if fname else None})
    manifest = {
        "schema": PACK_SCHEMA,
        "generated_at": generated_at,
        "tool_version": _tool_version(),
        "language": lang,
        "masking_mode": "masked" if masked_mode else "full",
        "integrity_label": "tamper-evident",
        "label": GV.ALIGNMENT_LABEL,
        "frameworks": fws,
        "frameworks_source": fw_source,
        "files": file_list,
        "catalogues": cat_list,
        "check_map": {"version": cmap_doc.get("version"), "schema": cmap_doc.get("schema"),
                      "sha256": _file_sha256(X.DEFAULT_CHECK_MAP_FILE)},
        "intel_snapshots": snapshots,
        "engagement_manifest_head_sha256": chain.get("chain_head_sha256"),
        "evidence_included": bool(include_evidence),
        "evidence_excluded": excluded,
        "signed": bool(sign),
        "pack_sha256_method": "sha256 of the sorted lines '<sha256>  <path>\\n' for every file except "
                              "00-pack-manifest.json and its .sig, followed by the line '<m>  "
                              "00-pack-manifest.json\\n' where <m> is the sha256 of this manifest without "
                              "pack_sha256 as JSON with sorted keys, separators (',', ':') and UTF-8 text",
    }
    # Mask first, then hash exactly what is stored, so a recipient can recompute it from the file.
    manifest = json.loads(json.dumps(_mask_obj(manifest, mask), ensure_ascii=False, default=str))
    manifest["pack_sha256"] = _pack_sha256(file_list, manifest)
    manifest_bytes = _json_bytes(manifest, _identity)
    files[MANIFEST_NAME] = manifest_bytes
    if private_key is not None:
        files[SIGNATURE_NAME] = _signature_envelope(manifest_bytes, private_key)

    # ---- write ----------------------------------------------------------------------------
    target_zip = Path(out) if out else eng / "report" / DEFAULT_PACK_NAME
    target_zip.parent.mkdir(parents=True, exist_ok=True)
    tmp = target_zip.with_name(f".{target_zip.name}.{os.getpid()}.tmp")
    try:
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zf:
            for name in sorted(files):
                zi = zipfile.ZipInfo(_safe_entry_name(name), date_time=ZIP_DATE_TIME)
                zi.compress_type = zipfile.ZIP_DEFLATED
                zi.create_system = 0
                zi.external_attr = 0o644 << 16
                zf.writestr(zi, files[name])
        os.replace(tmp, target_zip)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass

    written_dir = None
    if out_dir is not None:
        d = Path(out_dir)
        d.mkdir(parents=True, exist_ok=True)
        d_res = d.resolve()
        if any(d_res.iterdir()):  # re-check: never mix stale files into a pack folder
            raise ValueError("the unzipped pack folder is not empty")
        for name in sorted(files):
            dest = (d_res / _safe_entry_name(name)).resolve()
            if d_res not in dest.parents:
                raise ValueError(f"pack entry escapes the output folder: {name!r}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.is_symlink():
                raise ValueError(f"refusing to write through a symbolic link: {name!r}")
            dest.write_bytes(files[name])
        written_dir = d

    return {"zip": target_zip, "dir": written_dir, "pack_sha256": manifest["pack_sha256"],
            "files": len(files), "signed": private_key is not None, "frameworks": fws,
            "masked": masked_mode, "language": lang}


PACK_VERIFY_MAX_MEMBERS = 10000
PACK_VERIFY_MAX_MEMBER_BYTES = 500 * 1024 * 1024
PACK_VERIFY_MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024


def _read_pack_files(pack: Union[str, Path]) -> Dict[str, bytes]:
    """Read a pack (zip or folder) with bounds: member count, per-member and total size, safe and
    unique names. Raises ``ValueError`` when a bound or name rule is broken."""
    p = Path(pack)
    out: Dict[str, bytes] = {}
    total = 0

    def _admit(name: str, size: int) -> None:
        nonlocal total
        _safe_entry_name(name)
        if name in out:
            raise ValueError(f"duplicate pack member: {name!r}")
        if len(out) >= PACK_VERIFY_MAX_MEMBERS:
            raise ValueError("pack has too many files")
        if size > PACK_VERIFY_MAX_MEMBER_BYTES:
            raise ValueError(f"pack member too large: {name!r}")
        total += size
        if total > PACK_VERIFY_MAX_TOTAL_BYTES:
            raise ValueError("pack is too large")

    if p.is_dir():
        root = p.resolve()
        for f in sorted(root.rglob("*")):
            if f.is_file() and not f.is_symlink():
                name = f.relative_to(root).as_posix()
                _admit(name, f.stat().st_size)
                out[name] = f.read_bytes()
    else:
        with zipfile.ZipFile(p) as zf:
            infos = zf.infolist()
            if len(infos) > PACK_VERIFY_MAX_MEMBERS:
                raise ValueError("pack has too many files")
            for info in infos:
                if info.is_dir():
                    continue
                _admit(info.filename, info.file_size)
                with zf.open(info) as fh:  # bounded read: never trust the declared size alone
                    data = fh.read(PACK_VERIFY_MAX_MEMBER_BYTES + 1)
                if len(data) > PACK_VERIFY_MAX_MEMBER_BYTES:
                    raise ValueError(f"pack member too large: {info.filename!r}")
                out[info.filename] = data
    return out


def verify_pack(pack: Union[str, Path], public_key: Any = None) -> Dict[str, Any]:
    """Re-check a pack (zip or folder): every listed file's SHA-256, unlisted extra files, the
    ``pack_sha256`` value (which also covers the manifest statements) and the Ed25519 signature.

    ``signature`` is one of: ``absent`` (no .sig and none expected), ``missing`` (``public_key`` was
    given or the manifest says ``signed`` but there is no .sig; ``ok`` is False), ``valid`` (verified
    against the caller's ``public_key``; ``key_trusted`` True), ``valid-embedded-key-unverified``
    (verified only against the key inside the .sig: proves the manifest matches that key, NOT who
    signed; ``key_trusted`` False), ``invalid``. A malformed or hostile pack never raises: ``ok`` is
    False and ``error`` says why."""
    res: Dict[str, Any] = {"ok": False, "manifest": False, "mismatched": [], "missing": [],
                           "unlisted": [], "pack_sha256_ok": False, "signature": "absent", "key_trusted": False}
    try:
        files = _read_pack_files(pack)
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError, NotImplementedError) as exc:
        res["error"] = f"unreadable pack: {exc}"
        return res
    if MANIFEST_NAME not in files:
        res["error"] = "manifest missing"
        return res
    try:
        man = json.loads(files[MANIFEST_NAME].decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        res["error"] = "manifest is not valid JSON"
        return res
    if not isinstance(man, dict) or not isinstance(man.get("files", []), list):
        res["error"] = "manifest has the wrong shape"
        return res
    res["manifest"] = True
    try:
        listed: Dict[str, Dict[str, Any]] = {}
        for f in man.get("files") or []:
            path = f.get("path") if isinstance(f, dict) else None
            if not (isinstance(path, str) and isinstance(f.get("sha256"), str)):
                res["mismatched"].append(path if isinstance(path, str) else "<malformed manifest entry>")
                continue
            if path in listed or path in (MANIFEST_NAME, SIGNATURE_NAME):
                res["mismatched"].append(path)
                continue
            listed[path] = f
        for path, f in listed.items():
            if path not in files:
                res["missing"].append(path)
            elif _sha256_bytes(files[path]) != f["sha256"]:
                res["mismatched"].append(path)
        res["unlisted"] = sorted(n for n in files if n not in listed and n not in (MANIFEST_NAME, SIGNATURE_NAME))
        res["pack_sha256_ok"] = (not res["mismatched"]
                                 and _pack_sha256(list(listed.values()), man) == man.get("pack_sha256"))
    except (KeyError, TypeError, ValueError) as exc:
        res["error"] = f"malformed manifest: {type(exc).__name__}"
        return res

    expects_sig = public_key is not None or man.get("signed") is True
    if SIGNATURE_NAME in files:
        from axoltek.trust import keys as K
        try:
            env = json.loads(files[SIGNATURE_NAME].decode("utf-8"))
            if not isinstance(env, dict):
                raise ValueError("signature envelope is not an object")
            if env.get("signed_sha256") != _sha256_bytes(files[MANIFEST_NAME]):
                raise ValueError("signed_sha256 does not match the manifest")
            trusted = public_key is not None
            pub = public_key if trusted else K.load_public_key(str(env["public_key_pem"]).encode("ascii"))
            if isinstance(pub, (str, Path, bytes)):
                pub = K.load_public_key(pub)
            pub.verify(base64.b64decode(env["signature"]), files[MANIFEST_NAME])
            res["signature"] = "valid" if trusted else "valid-embedded-key-unverified"
            res["key_trusted"] = trusted
            res["key_fingerprint"] = K.key_fingerprint(pub)
        except Exception:
            res["signature"] = "invalid"
    elif expects_sig:
        res["signature"] = "missing"
    res["ok"] = (not res["mismatched"] and not res["missing"] and not res["unlisted"] and res["pack_sha256_ok"]
                 and res["signature"] not in ("invalid", "missing"))
    return res


def build_auditor_pack_zip(
    engagement_dir: Union[str, Path],
    report_model: Optional[Dict[str, Any]] = None,
    out_zip_path: Optional[Union[str, Path]] = None
) -> Path:
    """Compatibility wrapper (v1 signature): build the v2 pack and return the zip path.

    report_model may be None: the persisted report/report-model.json is used when present,
    otherwise the model is built from the engagement (lifecycle state is not written).
    """
    return build_auditor_pack(engagement_dir, report_model, out=out_zip_path)["zip"]


def _mask_fn(eng: Path) -> Tuple[bool, Callable[[str], str]]:
    """Identity masking (DOM-21) for pack contents, unless credentialDisclosure is 'full'.

    Returns (masked_mode, mask). masked_mode reflects the setting, not whether any identifiers
    were found, so the raw manifest is withheld whenever disclosure is not 'full'.
    """
    from axoltek.report.mask import build_mask_map, should_mask
    scope_data: dict = {}
    scope_path = eng / "scope.json"
    if scope_path.exists():
        try:
            scope_data = json.loads(scope_path.read_text(encoding="utf-8-sig"))
        except Exception:
            scope_data = {}
    masked_mode = should_mask(scope_data)
    mask_map = build_mask_map(eng, scope_data) if masked_mode else {}
    if not mask_map:
        return masked_mode, (lambda text: text)
    # The pack goes to a third party, so it masks more eagerly than the report: an identity is also
    # replaced inside file names and compound tokens ("scan-<host>.txt", "<host>_c$"), i.e. only a
    # letter or digit next to it blocks the match. One alternation pass (longest first) so a token
    # is never re-masked. This is a superset of report.mask.apply_mask matches.
    # Structured output is masked before serialisation; the escaped forms (JSON, HTML, Markdown "\|")
    # are added as well so free text that already carries an escaped identity (an evidence file, the
    # Markdown pages) is still masked.
    variants: Dict[str, str] = {}
    for k, v in mask_map.items():
        if not k:
            continue
        for form in (k, json.dumps(k, ensure_ascii=False)[1:-1], json.dumps(k)[1:-1],
                     html.escape(k, quote=True), html.escape(k, quote=False),
                     html.escape(k, quote=True).replace("&#x27;", "&#39;"), k.replace("|", "\\|")):
            if form:
                variants.setdefault(form.lower(), v)
    by_lower = variants
    pattern = re.compile(
        r"(?<![A-Za-z0-9])(" + "|".join(re.escape(k) for k in sorted(variants, key=len, reverse=True))
        + r")(?![A-Za-z0-9])", re.IGNORECASE)

    def _pack_mask(text: str) -> str:
        if not text:
            return text
        return pattern.sub(lambda m: by_lower.get(m.group(1).lower(), m.group(1)), text)

    return masked_mode, _pack_mask


if __name__ == "__main__":
    import sys

    # Same options as `python -m axoltek.report.cli auditor-pack` (one parser, two entry points).
    from axoltek.report.cli import add_auditor_pack_arguments, run_auditor_pack
    import argparse

    parser = argparse.ArgumentParser(description="Axoltek Auditor Evidence Pack Generator")
    add_auditor_pack_arguments(parser)
    args = parser.parse_args()
    sys.exit(run_auditor_pack(args))
