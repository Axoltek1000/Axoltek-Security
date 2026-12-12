# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Log import for adaptive defence (Wave 4, docs/dev/SWARM-WAVE4-CONTRACT.md 2.4 / 3.6).

The GUI hands over the bytes of one exported log file. They are **hostile data**: they are only ever read by the
fixed parsers that already exist (``compromise.event_importers``, ``compromise.log_importers``,
``detections.scanner_fingerprint``), never run, never shown to a model except through the Wave 2 quarantine /
nonce fences, and every text field kept is cut short and stripped of control characters.

On success the raw file is kept as ``<eng>/swarm/imports/IMP-<8hex>.raw`` (anchored in the evidence manifest), the
normalised records as ``IMP-<8hex>.jsonl`` and one item is added to ``imports/index.json``. A refused file
(``empty``, ``too_large``, ``bad_kind``, ``unrecognised``, ``parse_error``) is not kept.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from dataclasses import asdict, is_dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from axoltek.swarm import SWARM_DIRNAME
from axoltek.swarm.stateio import atomic_write, iso, now_utc, read_json

IMPORTS_SCHEMA = "axoltek.swarm.imports/1"
KINDS = ("evtx-xml", "evtx-json", "entra-signins", "m365-ual", "cloudtrail", "azure-activity",
         "zeek-conn", "suricata-eve", "windows-dns", "access-log", "llm-usage")
MAX_BYTES = 64 * 1024 * 1024
MAX_RECORDS = 200_000
MAX_FIELD_CHARS = 512
MAX_ITEMS = 500
STATUSES = ("ok", "unrecognised", "parse_error", "empty")
IMPORT_ID_RE = re.compile(r"^IMP-[0-9a-f]{8}$")

#: KINDS id -> (family, event_importers.PARSERS key or None)
_EVENT_KEYS = {"evtx-xml": "evtx_xml", "evtx-json": "evtx_json", "entra-signins": "entra_signin",
               "m365-ual": "m365_ual", "cloudtrail": "cloudtrail", "azure-activity": "azure_activity"}
FAMILY = {**{k: "events" for k in _EVENT_KEYS}, "zeek-conn": "flows", "suricata-eve": "flows",
          "windows-dns": "flows", "access-log": "http",
          # Wave 5: AI-service usage exports, parsed only by compromise/llm_spend.import_usage (never auto-detected:
          # the person picks this kind).
          "llm-usage": "usage"}

_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f​-‏‪-‮⁦-⁩]")
_NAME_BAD = re.compile(r"[^A-Za-z0-9._ -]+")


def imports_dir(eng: Union[str, Path]) -> Path:
    return Path(eng) / SWARM_DIRNAME / "imports"


def clean_filename(name: Any) -> str:
    base = re.split(r"[\\/]", str(name or ""))[-1]
    base = _NAME_BAD.sub("_", _CTRL.sub("", base)).strip(" .")
    return (base or "log")[:80]


def _clean(v: Any, depth: int = 0) -> Any:
    """Cut every string short and drop control / bidi characters (hostile input)."""
    if depth > 6:
        return None
    if isinstance(v, str):
        return _CTRL.sub("", v)[:MAX_FIELD_CHARS]
    if isinstance(v, dict):
        return {str(k)[:64]: _clean(x, depth + 1) for k, x in list(v.items())[:64]}
    if isinstance(v, (list, tuple)):
        return [_clean(x, depth + 1) for x in list(v)[:64]]
    if isinstance(v, (int, float, bool)) or v is None:
        return v
    return _clean(str(v), depth)


def _as_dict(obj: Any) -> Dict[str, Any]:
    if hasattr(obj, "to_dict"):
        return obj.to_dict()
    if is_dataclass(obj):
        return asdict(obj)
    return dict(obj) if isinstance(obj, dict) else {}


def _parser(kind: str) -> Callable[[Path], List[Any]]:
    if kind in _EVENT_KEYS:
        from axoltek.compromise.event_importers import PARSERS
        return PARSERS[_EVENT_KEYS[kind]]
    if kind == "access-log":
        from axoltek.detections.scanner_fingerprint import parse_access_log
        return parse_access_log
    if kind == "llm-usage":
        from axoltek.compromise.llm_spend import import_usage
        return import_usage
    from axoltek.compromise.log_importers import LogImporter
    return {"zeek-conn": LogImporter.parse_zeek_conn_log, "suricata-eve": LogImporter.parse_suricata_eve_json,
            "windows-dns": LogImporter.parse_windows_dns_log}[kind]


def _detect(path: Path, head: str) -> Optional[str]:
    try:
        from axoltek.compromise.event_importers import detect_kind
        k = detect_kind(path)
    except Exception:
        k = None
    for ours, theirs in _EVENT_KEYS.items():
        if k == theirs:
            return ours
    if "#fields" in head or '"id.orig_h"' in head:
        return "zeek-conn"
    if '"event_type"' in head:
        return "suricata-eve"
    if '"QueryName"' in head:
        return "windows-dns"
    try:
        from axoltek.detections.scanner_fingerprint import parse_access_log
        if parse_access_log(path):
            return "access-log"
    except Exception:
        pass
    return None


def _load_index(eng: Path) -> Dict[str, Any]:
    doc = read_json(imports_dir(eng) / "index.json")
    if not isinstance(doc, dict) or doc.get("schema") != IMPORTS_SCHEMA or not isinstance(doc.get("items"), list):
        return {"schema": IMPORTS_SCHEMA, "items": []}
    doc["items"] = [i for i in doc["items"] if isinstance(i, dict) and IMPORT_ID_RE.match(str(i.get("import_id")))]
    return doc


def _err(code: str) -> Dict[str, Any]:
    return {"ok": False, "error": code}


def _parse(tmp: Path, kind: Optional[str]) -> Tuple[Optional[str], List[Dict[str, Any]], Optional[str]]:
    """(kind, records, error)."""
    try:
        head = tmp.read_bytes()[:8192].decode("utf-8", "ignore")
    except OSError:
        return None, [], "io_error"
    k = kind or _detect(tmp, head)
    if not k:
        return None, [], "unrecognised"
    try:
        rows = _parser(k)(tmp)
    except Exception:
        return k, [], "parse_error"
    recs = [_clean(_as_dict(r)) for r in (rows or [])[:MAX_RECORDS]]
    recs = [r for r in recs if isinstance(r, dict) and r]
    if not recs:
        return k, [], ("unrecognised" if kind is None else "parse_error")
    return k, recs, None


def import_log(eng: Union[str, Path], data: bytes, *, filename: str, kind: Optional[str] = None, by: str = "gui",
               now: Optional[datetime] = None) -> Dict[str, Any]:
    """Import one log file. Never raises; never runs or interprets the content beyond the fixed parsers."""
    try:
        e = Path(eng)
        if kind is not None and kind not in KINDS:
            return _err("bad_kind")
        if not isinstance(data, (bytes, bytearray)):
            return _err("empty")
        if len(data) > MAX_BYTES:
            return _err("too_large")
        if not bytes(data).strip():
            return _err("empty")
        d = imports_dir(e)
        d.mkdir(parents=True, exist_ok=True)
        tmp = d / f".parse-{os.getpid()}-{secrets.token_hex(4)}.tmp"
        try:
            tmp.write_bytes(bytes(data))
            k, recs, err = _parse(tmp, kind)
        finally:
            try:
                tmp.unlink()
            except OSError:
                pass
        if err:
            return _err(err)
        sha = hashlib.sha256(bytes(data)).hexdigest()
        idx = _load_index(e)
        used = {i["import_id"] for i in idx["items"]}
        import_id = "IMP-" + hashlib.sha256(f"{sha}|{secrets.token_hex(8)}".encode()).hexdigest()[:8]
        while import_id in used:
            import_id = "IMP-" + secrets.token_hex(4)
        from axoltek.swarm.evidence import write_evidence
        rel = f"{SWARM_DIRNAME}/imports/{import_id}.raw"
        ev = write_evidence(e, rel, bytes(data), kind="swarm-log-import")
        lines = "".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in recs)
        (d / f"{import_id}.jsonl").write_text(lines, encoding="utf-8", newline="\n")
        item = {"import_id": import_id, "filename": clean_filename(filename), "kind": k, "family": FAMILY[k],
                "bytes": len(data), "sha256": sha, "evidence_id": ev, "imported_at": iso(now_utc(now)),
                "by": _clean(str(by or "gui"))[:80] or "gui", "records": len(recs), "status": "ok"}
        idx["items"] = (idx["items"] + [item])[-MAX_ITEMS:]
        atomic_write(d / "index.json", idx)
        return {"ok": True, "import_id": import_id, "kind": k, "family": FAMILY[k], "records": len(recs),
                "status": "ok"}
    except Exception:
        return _err("io_error")


def import_path(eng: Union[str, Path], path: Union[str, Path], *, kind: Optional[str] = None,
                by: str = "cli") -> Dict[str, Any]:
    """CLI helper: read a file (size-capped before reading) and import it."""
    try:
        p = Path(path)
        if not p.is_file():
            return _err("io_error")
        if p.stat().st_size > MAX_BYTES:
            return _err("too_large")
        return import_log(eng, p.read_bytes(), filename=p.name, kind=kind, by=by)
    except Exception:
        return _err("io_error")


def list_imports(eng: Union[str, Path]) -> Dict[str, Any]:
    try:
        items = list(reversed(_load_index(Path(eng))["items"]))
        return {"ok": True, "items": items}
    except Exception:
        return _err("io_error")


def load_records(eng: Union[str, Path], family: str, *, import_ids: Optional[List[str]] = None,
                 limit: int = MAX_RECORDS) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Normalised records of one family from the import store (for the Watcher). Returns (records, import ids)."""
    e = Path(eng)
    out: List[Dict[str, Any]] = []
    used: List[str] = []
    for item in _load_index(e)["items"]:
        if item.get("family") != family or item.get("status") != "ok":
            continue
        iid = item["import_id"]
        if import_ids is not None and iid not in import_ids:
            continue
        p = imports_dir(e) / f"{iid}.jsonl"
        try:
            if not p.is_file() or p.stat().st_size > MAX_BYTES * 2:
                continue
            with open(p, "r", encoding="utf-8") as fh:
                for ln in fh:
                    if len(out) >= limit:
                        break
                    try:
                        obj = json.loads(ln)
                    except (ValueError, RecursionError):
                        continue
                    if isinstance(obj, dict):
                        out.append(obj)
        except OSError:
            continue
        used.append(iid)
    return out, used
