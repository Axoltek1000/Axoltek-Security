# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""The war room of one incident (Milestone 3 Wave D, contract 2.1-2.5 and 3.1).

One shared, append-only, hash-chained thread per incident (``swarm/incidents/<INC>/thread.jsonl``) that both
surfaces read: the desktop app and an enrolled phone. The thread mirrors what the M2 machinery already recorded
(plans, device approvals, seals, escalation, runs, watch alerts) and adds what people and detectors say: findings,
notes, questions and the local AI's read-only answers. Decision cards (``warroom_cards``) are built by code from the
plan file only.

Nothing here runs anything. A phone "Go" goes through ``cosign.confirm_device`` (the second of two device-bound
approvals of two different people); a "No-Go" through ``cosign.decline_device``. Every public function never raises
and answers ``{"ok": False, "error": <code>}`` on a problem; the chain, the index, the links and every card are
checked before they are trusted (fail closed).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Tuple, Union

PathLike = Union[str, Path]

EVENT_SCHEMA = "axoltek.swarm.warroom-event/1"
INDEX_SCHEMA = "axoltek.swarm.warroom-index/1"
LINKS_SCHEMA = "axoltek.swarm.warroom-links/1"
EVENT_KINDS = ("incident_opened", "detection", "detection_update", "plan_proposed", "plan_refused", "card",
               "card_enriched", "approval_recorded", "decline_recorded", "seal", "escalation", "run", "watch_alert",
               "note", "question", "answer", "injection_suspected", "incident_closed")
SURFACES = ("desktop-gui", "phone")
BYE_REASONS = ("device_revoked", "link_revoked", "incident_closed", "expired", "stop", "thread_damaged",
               "max_time", "server_stop")
HEARTBEAT_S = 15.0
POLL_S = 1.0
STREAM_MAX_S = 3600.0
SYNC_EVERY_S = 5.0
MAX_EVENT_BYTES = 16384
MAX_THREAD_LINES = 20000
MAX_THREAD_BYTES = 16 * 1024 * 1024
MAX_NOTE_CHARS = 1000
MAX_QUESTION_CHARS = 500
NOTE_RATE = (10, 60)
PHONE_LINK_TTL_S = 8 * 3600
MAX_LINKS_PER_INCIDENT = 5
MAX_STREAMS_PER_DEVICE = 2
MAX_STREAMS_TOTAL = 16
MAX_INCIDENTS = 500
LINK_STATES = ("active", "revoked", "expired")
OPENED_BY_KINDS = ("detector", "person", "alert", "plan")
GENESIS = "0" * 64
#: Seam for tests: a clock used when ``now`` is not given.
NOW_FN: Optional[Callable[[], datetime]] = None
ANCHOR_SECTION = "warroom_threads"

_REPO = Path(__file__).resolve().parents[3]
EVENT_SCHEMA_PATH = _REPO / "data" / "warroom" / "thread-event.schema.json"

_INC = re.compile(r"^INC-\d{8}-[0-9A-F]{8}$")
_PLAN = re.compile(r"^LP-[0-9a-f]{8}$")
_WCARD = re.compile(r"^WC-[0-9a-f]{8}$")
_QCARD = re.compile(r"^C-[0-9a-f]{8}$")
_LINK = re.compile(r"^WL-[0-9a-f]{8}$")
_FINDING = re.compile(r"^DF-[0-9a-f]{8}$")
_DETECTOR = re.compile(r"^D[1-9]$")
_CLASS = re.compile(r"^[a-z][a-z0-9_]{1,39}$")
_CORR = re.compile(r"^[a-z0-9_:.@=-]{1,200}$")
_TOKEN = re.compile(r"^[A-Za-z0-9_-]{40,64}$")
_COOKIE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_APPROVER = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_DEVICE = re.compile(r"^DEV-[0-9A-Fa-f]{8}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_ISO = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_LAST_ID = re.compile(r"^(INC-\d{8}-[0-9A-F]{8})/(\d{1,6})$")
_REASON = re.compile(r"^[a-z_]{1,40}$")
_REF = re.compile(r"^(lr|da|df|dec|seal|esc|ww|q|ans|inj|card|plan|enr|det|ref):[A-Za-z0-9:._-]{1,160}$")
_EVENT_FIELDS = ("schema", "incident_id", "seq", "event_id", "at", "kind", "actor", "data", "source_ref",
                 "prev_sha256", "sha256")
#: Bidi controls, zero-width characters and the BOM (explain.clean_text drops Cf too; this is belt and braces).
_HIDDEN = re.compile("[​-‏‪-‮⁠-⁩﻿­]")
#: TOTP seeds and otpauth links are masked too (an enrolment QR copied into a note must not leak the seed).
_EXTRA_SECRETS = (re.compile(r"(?i)otpauth://\S+"),
                  re.compile(r"(?i)\b(secret|seed|totp)\s*[:=]\s*[A-Z2-7=]{16,}\b"),
                  # a bare base32 seed right after a secret-like word ("token JBSW...", "key: ...")
                  re.compile(r"\b(?i:secret|seed|totp|token|key|code|passw\w*|pin)\b\W{0,3}[A-Z2-7]{16,}={0,6}"
                             r"(?![A-Za-z0-9])"),
                  re.compile(r"\b[A-Z2-7]{32}(?:[A-Z2-7]{8})*={0,6}(?![A-Za-z0-9])"))

_LOCAL = threading.RLock()
_RATE: Dict[str, List[float]] = {}
_THREAD_CACHE: Dict[str, Tuple[Tuple[int, int], Tuple[List[Dict[str, Any]], List[str], bool, Optional[str]]]] = {}
_VALIDATOR: List[Any] = []
_SYNC_AT: Dict[str, float] = {}
_DAMAGED_LOGGED: set = set()


class BadLastEventId(ValueError):
    """A ``Last-Event-ID`` that names another incident, is malformed or is negative."""


@dataclass(frozen=True)
class Viewer:
    surface: str
    name: Optional[str]
    approver_id: Optional[str]
    device_id: Optional[str]
    lang: str


@dataclass(frozen=True)
class PhoneAccess:
    incident_id: str
    approver_id: str
    device_id: str
    link_id: str
    name: str


# ------------------------------------------------------------------------------------------ basics ---
def _now(now: Optional[datetime] = None) -> datetime:
    if isinstance(now, datetime):
        n = now
    elif NOW_FN is not None:
        n = NOW_FN()
    else:
        n = datetime.now(timezone.utc)
    if n.tzinfo is None:
        n = n.replace(tzinfo=timezone.utc)
    return n.astimezone(timezone.utc).replace(microsecond=0)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(v: Any) -> Optional[datetime]:
    if not isinstance(v, str) or not _ISO.fullmatch(v):
        return None
    try:
        return datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _swarm(eng: PathLike) -> Path:
    return Path(eng) / "swarm"


def incidents_dir(eng: PathLike) -> Path:
    return _swarm(eng) / "incidents"


def index_path(eng: PathLike) -> Path:
    return incidents_dir(eng) / "warroom-index.json"


def thread_path(eng: PathLike, incident_id: str) -> Path:
    return incidents_dir(eng) / incident_id / "thread.jsonl"


def links_path(eng: PathLike, incident_id: str) -> Path:
    return incidents_dir(eng) / incident_id / "warroom-links.json"


def cards_dir(eng: PathLike, incident_id: str) -> Path:
    return incidents_dir(eng) / incident_id / "cards"


def _lock(eng: PathLike, name: str):
    """Locks live in ``<eng>/swarm/`` (not under ``incidents/``, which the agent write guard refuses to open for
    writing; decision recorded in contract 10.1)."""
    from axoltek.guard.lock import FileLock
    d = _swarm(eng)
    d.mkdir(parents=True, exist_ok=True)
    return FileLock(d / name, timeout=5.0)


def _thread_lock(eng: PathLike, incident_id: str):
    return _lock(eng, f".warroom-{incident_id}.lock")


def _audit(eng: PathLike, rtype: str, data: Mapping[str, Any], now: datetime, *, anchor: bool = False) -> None:
    try:
        from axoltek.alerting import audit
        audit.append(eng, rtype, dict(data), now=now)
        if anchor:
            audit.anchor(eng, rtype)
    except Exception:
        pass


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canon(obj: Any) -> bytes:
    from axoltek.trust.keys import canonical_json
    return canonical_json(obj)


def _replace(tmp: Path, p: Path) -> None:
    """Atomic replace through the sandbox's folder-bound ``guarded_writer`` exemption for this module (thread,
    index, card files under ``swarm/incidents``). Other names fall back to a plain replace, which the agent write
    guard refuses when it is active (fail closed)."""
    from axoltek.swarm.stateio import replace_retry
    cm = None
    try:
        from axoltek.trust.sandbox import ControlFileWriteDenied, guarded_writer
        try:
            cm = guarded_writer(p, writer="warroom")
        except ControlFileWriteDenied:
            cm = None
    except Exception:
        cm = None
    if cm is None:
        replace_retry(tmp, p)
        return
    with cm:
        replace_retry(tmp, p)


def _write_bytes(p: Path, data: bytes) -> None:
    """Temp file in ``<eng>/swarm/`` (same volume, not a protected folder) then an atomic replace."""
    p.parent.mkdir(parents=True, exist_ok=True)
    base = p.parent
    for anc in p.parents:
        if anc.name.lower() == "swarm":
            base = anc
            break
    tmp = base / f".warroom-write-{os.getpid()}-{secrets.token_hex(4)}.tmp"
    try:
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        _replace(tmp, p)
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def _write_json(p: Path, doc: Any) -> None:
    _write_bytes(p, (json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8"))


def _read_json(p: Path, limit: int = 8 * 1024 * 1024) -> Any:
    try:
        if not p.is_file() or p.stat().st_size > limit:
            return None
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None


def _mac_of(eng: PathLike, prefix: bytes, body: Mapping[str, Any]) -> str:
    from axoltek.swarm import approver_devices as ad
    return ad.mac_of(eng, prefix, body)


def _mac_ok(eng: PathLike, prefix: bytes, doc: Mapping[str, Any]) -> bool:
    from axoltek.swarm import approver_devices as ad
    return ad.mac_ok(eng, prefix, doc)


def _is_person(name: Any, eng: PathLike) -> bool:
    try:
        from axoltek.swarm import approver_devices as ad
        return bool(ad.is_person(name, eng))
    except Exception:
        return False


def _clean_name(v: Any) -> str:
    return " ".join(clean_text(v, 120).split())[:120]


# -------------------------------------------------------------------------------------------- text ---
def clean_text(value: Any, limit: int) -> str:
    """Control / bidi / zero-width characters removed, NFC, secrets masked (``explain._SECRET_RES``,
    ``vault_bridge.redact``, TOTP seeds and otpauth links), whitespace collapsed, cut to ``limit``. Never raises."""
    try:
        lim = int(limit) if isinstance(limit, int) and not isinstance(limit, bool) and limit > 0 else 0
        if lim == 0 or value is None:
            return ""
        s = value if isinstance(value, str) else str(value)
        s = s[: max(lim * 4, 64) + 4096]
        s = unicodedata.normalize("NFC", s)
        s = _HIDDEN.sub("", s)
        s = "".join(ch if unicodedata.category(ch)[0] != "C" else " " for ch in s)
        for rx in _EXTRA_SECRETS:
            s = rx.sub("[redacted]", s)
        from axoltek.swarm.explain import clean_text as _ex_clean
        s = _ex_clean(s, max(lim * 2, lim + 64))
        try:
            from axoltek.alerting.vault_bridge import redact
            s = redact(s)
        except Exception:
            return ""
        s = unicodedata.normalize("NFC", _HIDDEN.sub("", s))
        return " ".join(s.split())[:lim]
    except Exception:
        return ""


# -------------------------------------------------------------------------------------------- index ---
def _empty_index() -> Dict[str, Any]:
    return {"schema": INDEX_SCHEMA, "incidents": []}


def _load_index(eng: PathLike) -> Tuple[Dict[str, Any], str]:
    """``(doc, state)``: ``ok`` | ``absent`` | ``damaged`` (MAC or shape wrong; reads as empty, writes refused)."""
    p = index_path(eng)
    if not p.exists():
        return _empty_index(), "absent"
    doc = _read_json(p)
    if not isinstance(doc, dict) or doc.get("schema") != INDEX_SCHEMA or not isinstance(doc.get("incidents"), list) \
            or not _mac_ok(eng, b"warroom-index|", doc):
        return _empty_index(), "damaged"
    return {k: v for k, v in doc.items() if k != "mac"}, "ok"


def _save_index(eng: PathLike, doc: Mapping[str, Any]) -> None:
    incs = [i for i in doc.get("incidents") or [] if isinstance(i, dict)]
    if len(incs) > MAX_INCIDENTS:
        closed = sorted([i for i in incs if i.get("state") == "closed"], key=lambda i: str(i.get("opened_at") or ""))
        drop = {id(i) for i in closed[: len(incs) - MAX_INCIDENTS]}
        incs = [i for i in incs if id(i) not in drop]
    body = {"schema": INDEX_SCHEMA, "incidents": incs}
    body["mac"] = _mac_of(eng, b"warroom-index|", body)
    _write_json(index_path(eng), body)


def _index_update(eng: PathLike, fn: Callable[[Dict[str, Any]], Any]) -> Any:
    """Read-modify-write of the index under its lock. RAISES on a damaged index (never silently rebuilt)."""
    with _lock(eng, "warroom-index.lock"):
        doc, st = _load_index(eng)
        if st == "damaged":
            raise RuntimeError("index_damaged")
        out = fn(doc)
        _save_index(eng, doc)
        return out


def _entry(doc: Mapping[str, Any], incident_id: str) -> Optional[Dict[str, Any]]:
    for i in doc.get("incidents") or []:
        if isinstance(i, dict) and i.get("incident_id") == incident_id:
            return i
    return None


def _new_entry(incident_id: str, *, opened_by: str, detection_class: Optional[str], n: datetime) -> Dict[str, Any]:
    return {"incident_id": incident_id, "state": "open", "opened_at": _iso(n), "opened_by": opened_by,
            "detection_classes": [detection_class] if detection_class else [], "correlation_sha256": [],
            "plan_ids": [], "head_seq": 0, "head_sha256": GENESIS, "closed_at": None, "closed_by": None,
            "synced": {"live_runs": None, "approvals": [], "findings": None}}


def corr_sha(key: str) -> str:
    return _sha(("wr-corr|" + key).encode("utf-8"))


def _new_incident_id(n: datetime) -> str:
    return f"INC-{n.strftime('%Y%m%d')}-{secrets.token_hex(4).upper()}"


def _actor(type_: str = "system", *, name: Optional[str] = None, approver_id: Optional[str] = None,
           device_id: Optional[str] = None, surface: str = "system", model: Optional[str] = None,
           detector: Optional[str] = None) -> Dict[str, Any]:
    return {"type": type_, "name": name, "approver_id": approver_id, "device_id": device_id, "surface": surface,
            "model": model, "detector": detector}


def _open_entry(eng: PathLike, incident_id: str, *, opened_by: str, opened_by_kind: str,
                detection_class: Optional[str], corr: Optional[str], n: datetime) -> Tuple[bool, str]:
    """Create the index entry of ``incident_id`` (when absent) and write ``incident_opened`` as seq 1.
    ``(created, incident_id)``; when an open incident with the same correlation appeared meanwhile, that one."""
    with _thread_lock(eng, incident_id):
        def mk(doc: Dict[str, Any]) -> Tuple[bool, str]:
            if corr is not None:
                for i in doc["incidents"]:
                    if isinstance(i, dict) and i.get("state") == "open" and corr in (i.get("correlation_sha256") or []):
                        return False, str(i["incident_id"])
            e = _entry(doc, incident_id)
            if e is not None:
                return False, incident_id
            e = _new_entry(incident_id, opened_by=opened_by, detection_class=detection_class, n=n)
            if corr is not None:
                e["correlation_sha256"] = [corr]
            doc["incidents"].append(e)
            return True, incident_id
        created, inc = _index_update(eng, mk)
        if not created:
            return False, inc
        res = _append_locked(eng, incident_id, "incident_opened",
                             {"detection_class": detection_class, "opened_by_kind": opened_by_kind},
                             actor=_actor("detector" if opened_by_kind == "detector" else "system",
                                          detector=opened_by.split(":", 1)[1]
                                          if opened_by.startswith("detector:") and _DETECTOR.fullmatch(
                                              opened_by.split(":", 1)[1]) else None),
                             source_ref=None, n=n)
        if not res.get("ok"):
            raise RuntimeError(str(res.get("error")))
    _audit(eng, "warroom_incident_opened", {"incident_id": incident_id, "opened_by_kind": opened_by_kind,
                                            "detection_class": detection_class}, n)
    return True, incident_id


def ensure_incident(eng: PathLike, *, correlation_key: str, detection_class: Optional[str], opened_by: str,
                    opened_by_kind: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    """The open incident whose correlation list holds this key, else a new one (``incident_opened``)."""
    n = _now(now)
    try:
        if not isinstance(correlation_key, str) or not _CORR.fullmatch(correlation_key) \
                or opened_by_kind not in OPENED_BY_KINDS \
                or (detection_class is not None and not (isinstance(detection_class, str)
                                                         and _CLASS.fullmatch(detection_class))):
            return {"ok": False, "error": "bad_value"}
        by = _clean_name(opened_by) or "system"
        corr = corr_sha(correlation_key)
        doc, st = _load_index(eng)
        if st == "damaged":
            return {"ok": False, "error": "io_error"}
        for i in doc["incidents"]:
            if isinstance(i, dict) and i.get("state") == "open" and corr in (i.get("correlation_sha256") or []):
                inc = str(i["incident_id"])
                if detection_class and detection_class not in (i.get("detection_classes") or []):
                    _index_update(eng, lambda d: _add_class(d, inc, detection_class))
                return {"ok": True, "incident_id": inc, "created": False}
        created, inc = _open_entry(eng, _new_incident_id(n), opened_by=by, opened_by_kind=opened_by_kind,
                                   detection_class=detection_class, corr=corr, n=n)
        if not created and detection_class:
            _index_update(eng, lambda d: _add_class(d, inc, detection_class))
        return {"ok": True, "incident_id": inc, "created": created}
    except Exception:
        return {"ok": False, "error": "io_error"}


def _add_class(doc: Dict[str, Any], inc: str, cls: Optional[str]) -> None:
    e = _entry(doc, inc)
    if e is not None and cls and cls not in (e.get("detection_classes") or []):
        e["detection_classes"] = list(e.get("detection_classes") or [])[:19] + [cls]


def _ensure_known(eng: PathLike, incident_id: str, *, detection_class: Optional[str], n: datetime) -> bool:
    """An incident named by an M2 record (plan / seal) is indexed under ITS id (opened by ``plan``)."""
    doc, st = _load_index(eng)
    if st == "damaged":
        return False
    if _entry(doc, incident_id) is not None:
        return True
    created, _inc = _open_entry(eng, incident_id, opened_by="alert-service", opened_by_kind="plan",
                                detection_class=detection_class, corr=None, n=n)
    return True


def link_plan(eng: PathLike, incident_id: str, plan_id: str, *, now: Optional[datetime] = None) -> Dict[str, Any]:
    try:
        if not isinstance(incident_id, str) or not _INC.fullmatch(incident_id) \
                or not isinstance(plan_id, str) or not _PLAN.fullmatch(plan_id):
            return {"ok": False, "error": "bad_value"}

        def fn(doc: Dict[str, Any]) -> bool:
            e = _entry(doc, incident_id)
            if e is None:
                return False
            if plan_id not in (e.get("plan_ids") or []):
                e["plan_ids"] = list(e.get("plan_ids") or [])[-49:] + [plan_id]
            return True
        if not _index_update(eng, fn):
            return {"ok": False, "error": "not_found"}
        return {"ok": True}
    except Exception:
        return {"ok": False, "error": "io_error"}


# ------------------------------------------------------------------------------------------- thread ---
def _event_sha(ev: Mapping[str, Any]) -> str:
    return _sha(_canon({k: v for k, v in ev.items() if k != "sha256"}))


def _line_of(ev: Mapping[str, Any]) -> str:
    return json.dumps(ev, ensure_ascii=True, separators=(",", ":"), sort_keys=True)


def _read_thread(eng: PathLike, incident_id: str) -> Tuple[List[Dict[str, Any]], List[str], bool, Optional[str]]:
    """``(events, lines, ok, problem)``; cached by file size / mtime. A missing file is ``([], [], True, None)``."""
    p = thread_path(eng, incident_id)
    try:
        st = p.stat()
    except FileNotFoundError:
        return [], [], True, None
    except OSError:
        return [], [], False, "unreadable"
    key = str(p)
    sig = (st.st_size, st.st_mtime_ns)
    with _LOCAL:
        hit = _THREAD_CACHE.get(key)
        if hit is not None and hit[0] == sig:
            ev, ln, ok, why = hit[1]
            return list(ev), list(ln), ok, why
    res = _parse_thread(p, incident_id, st.st_size)
    with _LOCAL:
        _THREAD_CACHE[key] = (sig, res)
        if len(_THREAD_CACHE) > 64:
            _THREAD_CACHE.pop(next(iter(_THREAD_CACHE)))
    return list(res[0]), list(res[1]), res[2], res[3]


def _parse_thread(p: Path, incident_id: str, size: int) -> Tuple[List[Dict[str, Any]], List[str], bool, Optional[str]]:
    if size > MAX_THREAD_BYTES + MAX_EVENT_BYTES:
        return [], [], False, "too_large"
    try:
        raw = p.read_bytes()
    except OSError:
        return [], [], False, "unreadable"
    if raw and not raw.endswith(b"\n"):
        return [], [], False, "partial_line"
    lines = raw.decode("utf-8", errors="strict").split("\n")[:-1] if raw else []
    events: List[Dict[str, Any]] = []
    prev = GENESIS
    for i, ln in enumerate(lines, start=1):
        if len(ln.encode("utf-8")) > MAX_EVENT_BYTES:
            return events, lines[: i - 1], False, f"line_too_long:{i}"
        try:
            ev = json.loads(ln)
        except Exception:
            return events, lines[: i - 1], False, f"not_json:{i}"
        if not isinstance(ev, dict) or tuple(sorted(ev)) != tuple(sorted(_EVENT_FIELDS)) \
                or ev.get("schema") != EVENT_SCHEMA or ev.get("incident_id") != incident_id \
                or ev.get("seq") != i or ev.get("event_id") != f"{incident_id}/{i}" \
                or ev.get("kind") not in EVENT_KINDS or not isinstance(ev.get("data"), dict) \
                or not isinstance(ev.get("actor"), dict):
            return events, lines[: i - 1], False, f"bad_event:{i}"
        if ev.get("prev_sha256") != prev:
            return events, lines[: i - 1], False, f"prev_mismatch:{i}"
        if ev.get("sha256") != _event_sha(ev):
            return events, lines[: i - 1], False, f"sha_mismatch:{i}"
        prev = ev["sha256"]
        events.append(ev)
    return events, lines, True, None


def _anchored(eng: PathLike, incident_id: str) -> Tuple[Optional[Dict[str, Any]], bool]:
    """``(position, tampered)``."""
    try:
        from axoltek.agent import audit_anchor
        return audit_anchor.anchored_position(eng, ANCHOR_SECTION, incident_id), False
    except Exception:
        return None, True


def _anchor_head(eng: PathLike, incident_id: str, seq: int, head: str) -> None:
    try:
        from axoltek.agent import audit_anchor
        audit_anchor._update(eng, ANCHOR_SECTION, incident_id, int(seq), str(head))
    except Exception:
        pass


def _verify(eng: PathLike, incident_id: str, events: List[Dict[str, Any]], ok: bool, problem: Optional[str],
            entry: Optional[Mapping[str, Any]]) -> Tuple[str, Optional[str], bool]:
    """``(chain, problem, anchored)``."""
    if not ok:
        return "changed", problem, False
    head_seq = len(events)
    head = events[-1]["sha256"] if events else GENESIS
    if entry is not None:
        if entry.get("head_seq") != head_seq or entry.get("head_sha256") != head:
            return "changed", "index_head_differs", False
    pos, tampered = _anchored(eng, incident_id)
    if tampered:
        return "changed", "anchor_tampered", False
    anchored = False
    if pos is not None:
        k = pos["entries"]
        if k > head_seq or (k > 0 and events[k - 1]["sha256"] != pos["head"]):
            return "changed", "anchor_differs", False
        anchored = True
    if not events:
        return ("none" if entry is None else "changed" if entry.get("head_seq") else "none"), None, anchored
    return "intact", None, anchored


def _thread_damaged(eng: PathLike, incident_id: str, problem: Optional[str], n: datetime) -> None:
    key = f"{Path(eng)}|{incident_id}|{problem}"
    with _LOCAL:
        if key in _DAMAGED_LOGGED:
            return
        _DAMAGED_LOGGED.add(key)
    _audit(eng, "warroom_thread_damaged", {"incident_id": incident_id, "problem": str(problem or "")[:40]}, n,
           anchor=True)


def _snapshot_once(eng: PathLike, incident_id: str) -> Dict[str, Any]:
    doc, st = _load_index(eng)
    entry = _entry(doc, incident_id)
    events, lines, ok, problem = _read_thread(eng, incident_id)
    if st == "damaged":
        chain, prob, anchored = "changed", "index_damaged", False
    else:
        chain, prob, anchored = _verify(eng, incident_id, events, ok, problem, entry)
    return {"doc": doc, "st": st, "entry": entry, "events": events, "lines": lines, "chain": chain,
            "problem": prob, "anchored": anchored}


def _snapshot(eng: PathLike, incident_id: str) -> Dict[str, Any]:
    """Index entry + thread + verdict as one consistent view. A writer appends the thread line first and then moves
    the index head, so a lock-free reader can land between the two and see "changed" for a healthy thread. A reader
    that sees "changed" therefore looks again holding the thread lock (the writers' lock); only that verdict counts.
    The common, healthy case never waits for the lock."""
    snap = _snapshot_once(eng, incident_id)
    if snap["chain"] != "changed":
        return snap
    try:
        with _thread_lock(eng, incident_id):
            return _snapshot_once(eng, incident_id)
    except Exception:
        return snap


def verify_thread(eng: PathLike, incident_id: str) -> Dict[str, Any]:
    try:
        if not isinstance(incident_id, str) or not _INC.fullmatch(incident_id):
            return {"ok": False, "error": "not_found"}
        snap = _snapshot(eng, incident_id)
        if snap["st"] == "damaged":
            return {"ok": True, "chain": "changed", "head_seq": 0, "head_sha256": GENESIS, "anchored": False,
                    "problem": "index_damaged"}
        events = snap["events"]
        chain, problem, anchored = snap["chain"], snap["problem"], snap["anchored"]
        return {"ok": True, "chain": chain, "head_seq": len(events),
                "head_sha256": events[-1]["sha256"] if events else GENESIS, "anchored": anchored,
                "problem": problem}
    except Exception:
        return {"ok": False, "error": "io_error"}


def _validator():
    with _LOCAL:
        if not _VALIDATOR:
            import jsonschema
            schema = json.loads(EVENT_SCHEMA_PATH.read_text(encoding="utf-8"))
            jsonschema.Draft202012Validator.check_schema(schema)
            _VALIDATOR.append(jsonschema.Draft202012Validator(schema))
        return _VALIDATOR[0]


def _valid_event(ev: Mapping[str, Any]) -> bool:
    try:
        return not any(True for _ in _validator().iter_errors(dict(ev)))
    except Exception:
        return False


_TEXT_KINDS = {"note": ("text", MAX_NOTE_CHARS), "question": ("text", MAX_QUESTION_CHARS), "answer": ("text", 1200)}


def _clean_data(kind: str, data: Mapping[str, Any]) -> Dict[str, Any]:
    d = json.loads(json.dumps(dict(data), ensure_ascii=True))         # deep copy of plain JSON (refuses objects)
    if kind in _TEXT_KINDS:
        f, lim = _TEXT_KINDS[kind]
        if f in d:
            d[f] = clean_text(d[f], lim)
    if kind in ("approval_recorded", "decline_recorded") and "name" in d:
        d["name"] = _clean_name(d["name"])
    if kind == "incident_closed" and "by" in d:
        d["by"] = _clean_name(d["by"])
    if kind == "seal" and isinstance(d.get("names"), list):
        d["names"] = [_clean_name(x) for x in d["names"]][:4]
    if kind == "card_enriched" and isinstance(d.get("fields"), dict):
        d["fields"] = {k: clean_text(v, 400) for k, v in d["fields"].items()}
    return d



def _append_locked(eng: PathLike, incident_id: str, kind: str, data: Mapping[str, Any], *,
                   actor: Mapping[str, Any], source_ref: Optional[str], n: datetime) -> Dict[str, Any]:
    """Append one event; the caller holds the thread lock."""
    events, lines, ok, problem = _read_thread(eng, incident_id)
    doc, st = _load_index(eng)
    if st == "damaged":
        return {"ok": False, "error": "io_error"}
    entry = _entry(doc, incident_id)
    if entry is None:
        return {"ok": False, "error": "not_found"}
    chain, problem, _anch = _verify(eng, incident_id, events, ok, problem, entry)
    if chain == "changed":
        _thread_damaged(eng, incident_id, problem, n)
        return {"ok": False, "error": "thread_damaged"}
    if kind != "incident_closed" and (entry.get("state") == "closed"
                                      or any(e.get("kind") == "incident_closed" for e in events)):
        return {"ok": False, "error": "incident_closed"}
    if kind == "incident_closed" and any(e.get("kind") == "incident_closed" for e in events):
        return {"ok": True, "duplicate": True, "seq": len(events), "event_id": f"{incident_id}/{len(events)}"}
    if source_ref is not None:
        for e in events:
            if e.get("source_ref") == source_ref:
                return {"ok": True, "duplicate": True, "seq": e["seq"], "event_id": e["event_id"]}
    size = sum(len(x) + 1 for x in lines)
    if len(lines) >= MAX_THREAD_LINES or size >= MAX_THREAD_BYTES:
        return {"ok": False, "error": "thread_full"}
    seq = len(events) + 1
    ev = {"schema": EVENT_SCHEMA, "incident_id": incident_id, "seq": seq, "event_id": f"{incident_id}/{seq}",
          "at": _iso(n), "kind": kind, "actor": dict(actor), "data": _clean_data(kind, data),
          "source_ref": source_ref, "prev_sha256": events[-1]["sha256"] if events else GENESIS, "sha256": GENESIS}
    ev["sha256"] = _event_sha(ev)
    if not _valid_event(ev):
        return {"ok": False, "error": "bad_value"}
    ln = _line_of(ev)
    if len(ln.encode("utf-8")) > MAX_EVENT_BYTES:
        return {"ok": False, "error": "too_long"}
    if size + len(ln) + 1 > MAX_THREAD_BYTES:
        return {"ok": False, "error": "thread_full"}
    p = thread_path(eng, incident_id)
    _write_thread(p, lines, ln)

    def upd(d: Dict[str, Any]) -> None:
        e = _entry(d, incident_id)
        if e is not None:
            e["head_seq"] = seq
            e["head_sha256"] = ev["sha256"]
            if kind == "detection" and isinstance(ev["data"].get("detection_class"), str):
                _add_class(d, incident_id, ev["data"]["detection_class"])
    _index_update(eng, upd)
    if kind in ("incident_opened", "approval_recorded", "incident_closed") or \
            (kind == "run" and ev["data"].get("phase") == "finished"):
        _anchor_head(eng, incident_id, seq, ev["sha256"])
    return {"ok": True, "seq": seq, "event_id": ev["event_id"], "event": ev}


def _write_thread(p: Path, lines: List[str], ln: str) -> None:
    """In place append (fsync) outside the agent write guard; inside it the whole file is replaced through the
    folder-bound exemption (the guard allows only an atomic replace)."""
    try:
        from axoltek.trust.sandbox import agent_write_guard_active
        guarded = agent_write_guard_active()
    except Exception:
        guarded = True
    p.parent.mkdir(parents=True, exist_ok=True)
    if not guarded and (p.exists() or not lines):
        with open(p, "ab") as fh:
            fh.write((ln + "\n").encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        return
    _write_bytes(p, "".join(x + "\n" for x in lines + [ln]).encode("utf-8"))


def append(eng: PathLike, incident_id: str, kind: str, data: Mapping[str, Any], *, actor: Mapping[str, Any],
           source_ref: Optional[str] = None, now: Optional[datetime] = None) -> Dict[str, Any]:
    """CORE-internal writer. ``{"ok", "seq", "event_id"}`` (``"duplicate": True`` for a known ``source_ref``)."""
    n = _now(now)
    try:
        if not isinstance(incident_id, str) or not _INC.fullmatch(incident_id):
            return {"ok": False, "error": "not_found"}
        if kind not in EVENT_KINDS or not isinstance(data, Mapping) or not isinstance(actor, Mapping):
            return {"ok": False, "error": "bad_value"}
        if source_ref is not None and not (isinstance(source_ref, str) and _REF.fullmatch(source_ref)):
            return {"ok": False, "error": "bad_value"}
        a = _actor()
        a.update({k: actor.get(k) for k in a if k in actor})
        if isinstance(a.get("name"), str):
            a["name"] = _clean_name(a["name"]) or None
        with _thread_lock(eng, incident_id):
            res = _append_locked(eng, incident_id, kind, data, actor=a, source_ref=source_ref, n=n)
        res.pop("event", None)
        return res
    except Exception:
        return {"ok": False, "error": "io_error"}


def _public(ev: Mapping[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in ev.items() if k != "prev_sha256"}


def read_since(eng: PathLike, incident_id: str, after_seq: int, *, limit: int = 500) -> Dict[str, Any]:
    try:
        if not isinstance(incident_id, str) or not _INC.fullmatch(incident_id):
            return {"ok": False, "error": "not_found"}
        after = after_seq if isinstance(after_seq, int) and not isinstance(after_seq, bool) and after_seq >= 0 else 0
        lim = limit if isinstance(limit, int) and not isinstance(limit, bool) and 0 < limit <= 5000 else 500
        snap = _snapshot(eng, incident_id)
        if snap["entry"] is None and snap["st"] != "damaged":
            return {"ok": False, "error": "not_found"}
        events, chain = snap["events"], snap["chain"]
        return {"ok": True, "events": [_public(e) for e in events if e["seq"] > after][:lim],
                "head_seq": len(events), "chain": chain}
    except Exception:
        return {"ok": False, "error": "io_error"}


def latest_detection(eng: PathLike, incident_id: str, cls: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """The newest ``detection`` event data of the incident (optionally of one class), merged with later updates."""
    events, _l, ok, _p = _read_thread(eng, incident_id)
    if not ok:
        return None
    best: Optional[Dict[str, Any]] = None
    for e in events:
        d = e.get("data") or {}
        if e.get("kind") == "detection" and (cls is None or d.get("detection_class") == cls):
            best = dict(d)
        elif e.get("kind") == "detection_update" and best is not None and d.get("finding_id") == best.get("finding_id"):
            best["signals"] = d.get("signals", best.get("signals"))
            best["independent_sources"] = d.get("independent_sources", best.get("independent_sources"))
    return best


# -------------------------------------------------------------------------------------------- cards ---
def _card_files(eng: PathLike, incident_id: str, card_id: str) -> List[Tuple[int, Path]]:
    d = cards_dir(eng, incident_id)
    out: List[Tuple[int, Path]] = []
    if not d.is_dir():
        return out
    base = d / f"{card_id}.json"
    if base.is_file():
        out.append((1, base))
    for p in d.glob(f"{card_id}.v*.json"):
        m = re.fullmatch(re.escape(card_id) + r"\.v(\d{1,4})\.json", p.name)
        if m and int(m.group(1)) >= 2:
            out.append((int(m.group(1)), p))
    out.sort()
    return out


def _card_ok(card: Any, incident_id: str, card_id: str, version: int) -> bool:
    try:
        from axoltek.swarm import warroom_cards as wc
        return isinstance(card, dict) and card.get("schema") == wc.CARD_SCHEMA and card.get("card_id") == card_id \
            and card.get("incident_id") == incident_id and card.get("version") == version \
            and card.get("card_sha256") == wc.card_sha256(card) and wc._schema_ok(card)
    except Exception:
        return False


def latest_card(eng: PathLike, incident_id: str, card_id: str) -> Optional[Dict[str, Any]]:
    """The newest intact version of a card (a changed file reads as absent)."""
    files = _card_files(eng, incident_id, card_id)
    if not files:
        return None
    v, p = files[-1]
    card = _read_json(p, 256 * 1024)
    return card if _card_ok(card, incident_id, card_id, v) else None


def list_card_ids(eng: PathLike, incident_id: str) -> List[str]:
    d = cards_dir(eng, incident_id)
    if not d.is_dir():
        return []
    ids = set()
    for p in d.glob("WC-*.json"):
        m = re.match(r"^(WC-[0-9a-f]{8})(\.v\d{1,4})?\.json$", p.name)
        if m:
            ids.add(m.group(1))
    return sorted(ids)


def _notify_update(eng: PathLike, incident_id: str, card_id: Any, n: datetime, *,
                   skip_approver: Optional[str] = None, skip_name: Optional[str] = None, reason: str) -> int:
    """Send the minimal ``warroom_update`` notice (contract 3.5: engagement short id, severity, class and the card id;
    never a link, host, person or detail) to each registered approver's own channel. Best effort: a send failure
    never blocks the war room, and nothing here can approve or run anything. Returns the number sent."""
    if not (isinstance(card_id, str) and _WCARD.fullmatch(card_id)):
        return 0
    sent = 0
    try:
        from axoltek.swarm import approver_devices as ad
        skip_key = _clean_name(skip_name).casefold() if skip_name else ""
        tried = 0
        for aid, a in sorted(ad.registered_approvers(eng).items()):
            if aid == skip_approver or (skip_key and _clean_name(a.get("name")).casefold() == skip_key):
                continue
            tried += 1
            if ad._send_to_approver(eng, aid, "warroom_update", card_id):
                sent += 1
        if tried:
            _audit(eng, "warroom_update_sent", {"incident_id": str(incident_id)[:24], "card_id": card_id,
                                                "reason": reason, "sent": sent}, n)
    except Exception:
        pass
    return sent


def _publish_card(eng: PathLike, incident_id: str, card: Dict[str, Any], n: datetime) -> Optional[str]:
    """Write a new card version when its content, state, approvals or escalation stage changed, and append a
    ``card`` event. Returns the card id."""
    cid = card["card_id"]
    files = _card_files(eng, incident_id, cid)
    prev = latest_card(eng, incident_id, cid) if files else None
    if prev is not None:
        same = (prev.get("card_sha256") == card.get("card_sha256") and prev.get("state") == card.get("state")
                and (prev.get("approvals") or {}).get("have") == (card.get("approvals") or {}).get("have")
                and (prev.get("escalation") or {}).get("stage") == (card.get("escalation") or {}).get("stage"))
        if same:
            return cid
    version = (files[-1][0] + 1) if files else 1
    out = dict(card, version=version)
    p = cards_dir(eng, incident_id) / (f"{cid}.json" if version == 1 else f"{cid}.v{version}.json")
    _write_json(p, out)
    res = append(eng, incident_id, "card", {"card_id": cid, "version": version, "card_sha256": out["card_sha256"],
                                            "plan_id": out.get("plan_id"), "kind": out["kind"],
                                            "state": out["state"]},
                 actor=_actor(), source_ref=f"card:{cid}:v{version}", now=n)
    if res.get("ok") and not res.get("duplicate"):
        _audit(eng, "warroom_card_published", {"card_id": cid, "version": version, "kind": out["kind"]}, n)
        if version == 1 and out.get("kind") == "containment":
            # A new card that needs two people: tell every approver there is something to look at.
            _notify_update(eng, incident_id, cid, n, reason="new_card")
    return cid


def _refresh_plan_card(eng: PathLike, incident_id: str, plan_id: str, n: datetime,
                       finding: Optional[Mapping[str, Any]] = None) -> Optional[str]:
    from axoltek.swarm import warroom_cards as wc
    r = wc.build_card(eng, incident_id=incident_id, plan_id=plan_id, finding=finding, now=n)
    if not r.get("ok"):
        return None
    return _publish_card(eng, incident_id, r["card"], n)


# ---------------------------------------------------------------------------------------- detection ---
def _finding_counts(finding: Mapping[str, Any]) -> Tuple[int, int]:
    from axoltek.swarm import warroom_cards as wc
    v = wc._finding_view(dict(finding, detection_class=wc.DETECTION_CLASSES[0]))
    return int(v["signals"]), int(v["sources"])


def post_detection(eng: PathLike, incident_id: str, finding: Mapping[str, Any], *, plan_id: Optional[str],
                   plan_error: Optional[Mapping[str, Any]] = None, now: Optional[datetime] = None) -> Dict[str, Any]:
    n = _now(now)
    try:
        from axoltek.swarm import warroom_cards as wc
        if not isinstance(incident_id, str) or not _INC.fullmatch(incident_id) or not isinstance(finding, Mapping):
            return {"ok": False, "error": "bad_value"}
        fid, det, cls = finding.get("finding_id"), finding.get("detector"), finding.get("detection_class")
        if not (isinstance(fid, str) and _FINDING.fullmatch(fid) and isinstance(det, str) and _DETECTOR.fullmatch(det)
                and isinstance(cls, str) and _CLASS.fullmatch(cls)):
            return {"ok": False, "error": "bad_value"}
        if plan_id is not None and not (isinstance(plan_id, str) and _PLAN.fullmatch(plan_id)):
            return {"ok": False, "error": "bad_value"}
        sev = finding.get("severity") if finding.get("severity") in ("medium", "high", "critical") else "medium"
        signals, sources = _finding_counts(finding)
        actor = _actor("detector", detector=det)
        events, _l, ok, _p = _read_thread(eng, incident_id)
        known = ok and any(e.get("kind") == "detection" and (e.get("data") or {}).get("finding_id") == fid
                           for e in events)
        if known:
            last = finding.get("last_seen") if isinstance(finding.get("last_seen"), str) \
                and _ISO.fullmatch(finding["last_seen"]) else _iso(n)
            res = append(eng, incident_id, "detection_update",
                         {"finding_id": fid, "signals": signals, "independent_sources": sources, "last_seen": last},
                         actor=actor, source_ref=f"df:{fid}:{signals}:{sources}:{last.replace(':', '')}", now=n)
        else:
            res = append(eng, incident_id, "detection",
                         {"finding_id": fid, "detector": det, "detection_class": cls, "severity": sev,
                          "attack": [a for a in finding.get("attack") or [] if isinstance(a, str)
                                     and re.fullmatch(r"T\d{4}(\.\d{3})?", a)][:20],
                          "signals": signals, "independent_sources": sources,
                          "facts": wc.clean_facts(finding.get("facts")),
                          "advice_only": finding.get("advice_only") is True},
                         actor=actor, source_ref=f"df:{fid}", now=n)
        if not res.get("ok"):
            return {"ok": False, "error": res.get("error", "io_error")}
        seq = res.get("seq")
        if isinstance(plan_error, Mapping):
            err = plan_error.get("error")
            err = err if err in ("unknown_playbook", "bad_target", "permission_missing", "connector_missing",
                                 "scope_not_ready", "queue_full", "io_error") else "io_error"
            fld = plan_error.get("field") if isinstance(plan_error.get("field"), str) \
                and _REASON.fullmatch(plan_error["field"]) else None
            append(eng, incident_id, "plan_refused", {"detection_class": cls, "error": err, "field": fld},
                   actor=actor, source_ref=f"df:{fid}:refused", now=n)
        card_id = None
        if plan_id is not None:
            link_plan(eng, incident_id, plan_id, now=n)
            card_id = _refresh_plan_card(eng, incident_id, plan_id, n, finding=finding)
        else:
            advice = finding.get("advice_only") is True or cls in wc.ADVICE_CLASSES
            r = wc.build_card(eng, incident_id=incident_id, finding=finding, now=n, watching=not advice)
            if r.get("ok"):
                card_id = _publish_card(eng, incident_id, r["card"], n)
        return {"ok": True, "seq": seq, "card_id": card_id}
    except Exception:
        return {"ok": False, "error": "io_error"}


# --------------------------------------------------------------------------------------------- notes ---
def _rate_ok(key: str, limit: Tuple[int, int], clock: Optional[float] = None) -> bool:
    t = time.monotonic() if clock is None else clock
    count, window = limit
    with _LOCAL:
        hits = [x for x in _RATE.get(key, []) if t - x < window]
        if len(hits) >= count:
            _RATE[key] = hits
            return False
        hits.append(t)
        _RATE[key] = hits
        if len(_RATE) > 4096:
            _RATE.pop(next(iter(_RATE)))
        return True


def _viewer_ok(eng: PathLike, viewer: Any) -> bool:
    if not isinstance(viewer, Viewer) or viewer.surface not in SURFACES:
        return False
    if viewer.surface == "phone":
        return bool(isinstance(viewer.approver_id, str) and _APPROVER.fullmatch(viewer.approver_id)
                    and isinstance(viewer.device_id, str) and _DEVICE.fullmatch(viewer.device_id)
                    and isinstance(viewer.name, str) and viewer.name)
    return _is_person(viewer.name, eng)


def _viewer_actor(viewer: Viewer) -> Dict[str, Any]:
    return _actor("person", name=_clean_name(viewer.name) or None,
                  approver_id=viewer.approver_id if viewer.surface == "phone" else None,
                  device_id=viewer.device_id if viewer.surface == "phone" else None, surface=viewer.surface)


def rate_key(viewer: Viewer) -> str:
    if viewer.surface == "phone":
        return f"dev:{viewer.device_id}"
    from axoltek.trust import tickets as tk
    return f"gui:{tk.name_key(viewer.name)}"


def post_note(eng: PathLike, incident_id: str, text: str, *, viewer: Viewer,
              now: Optional[datetime] = None) -> Dict[str, Any]:
    n = _now(now)
    try:
        if not isinstance(incident_id, str) or not _INC.fullmatch(incident_id):
            return {"ok": False, "error": "io_error"}
        if not _viewer_ok(eng, viewer):
            return {"ok": False, "error": "not_participant"}
        raw = text if isinstance(text, str) else ""
        full = clean_text(raw, MAX_NOTE_CHARS * 4)
        if not full:
            return {"ok": False, "error": "empty"}
        if len(full) > MAX_NOTE_CHARS:
            return {"ok": False, "error": "too_long"}
        doc, st = _load_index(eng)
        e = _entry(doc, incident_id)
        if e is None:
            return {"ok": False, "error": "io_error"}
        if e.get("state") == "closed":
            return {"ok": False, "error": "incident_closed"}
        if not _rate_ok("note|" + rate_key(viewer), NOTE_RATE):
            return {"ok": False, "error": "rate_limited"}
        res = append(eng, incident_id, "note", {"text": full}, actor=_viewer_actor(viewer), now=n)
        if not res.get("ok"):
            err = res.get("error")
            return {"ok": False, "error": err if err in ("incident_closed", "thread_damaged", "thread_full")
                    else "io_error"}
        _audit(eng, "warroom_note_posted", {"incident_id": incident_id, "chars": len(full),
                                            "surface": viewer.surface}, n)
        return {"ok": True, "seq": res["seq"]}
    except Exception:
        return {"ok": False, "error": "io_error"}


# ------------------------------------------------------------------------------------------- listing ---
def _seal_summary(eng: PathLike, incident_id: str, n: datetime) -> Dict[str, Any]:
    try:
        from axoltek.swarm import session_seal
        st = session_seal.status(eng, incident_id, now=n)
        seals = [s for s in st.get("seals") or [] if s.get("incident_id") == incident_id]
        act = [s for s in seals if s.get("state") == "active"]
        pick = act[-1] if act else (seals[-1] if seals else None)
        if pick is None:
            if st.get("handshakes"):
                hs = st["handshakes"][-1]
                return {"state": "handshake", "mode": hs.get("requested_mode"), "names": list(hs.get("joined") or []),
                        "expires_at": hs.get("expires_at"), "remaining_s": 0}
            return {"state": "none", "mode": None, "names": [], "expires_at": None, "remaining_s": 0}
        return {"state": pick.get("state"), "mode": pick.get("mode"),
                "names": [str(a.get("name") or "") for a in pick.get("approvers") or []],
                "expires_at": pick.get("expires_at"), "remaining_s": int(pick.get("remaining_s") or 0)}
    except Exception:
        return {"state": "none", "mode": None, "names": [], "expires_at": None, "remaining_s": 0}


def _public_entry(e: Mapping[str, Any]) -> Dict[str, Any]:
    return {k: e.get(k) for k in ("incident_id", "state", "opened_at", "opened_by", "detection_classes", "plan_ids",
                                  "head_seq", "closed_at", "closed_by")}


def list_incidents(eng: PathLike, *, state: str = "open", limit: int = 50) -> Dict[str, Any]:
    try:
        n = _now(None)
        doc, st = _load_index(eng)
        if st == "damaged":
            return {"ok": False, "error": "io_error", "incidents": []}
        lim = limit if isinstance(limit, int) and not isinstance(limit, bool) and 0 < limit <= 500 else 50
        out = []
        for e in sorted([i for i in doc["incidents"] if isinstance(i, dict)],
                        key=lambda i: str(i.get("opened_at") or ""), reverse=True):
            if state in ("open", "closed") and e.get("state") != state:
                continue
            snap = _snapshot(eng, str(e["incident_id"]))
            chain = snap["chain"]
            if snap["entry"] is not None:
                e = snap["entry"]
            pending = 0
            for cid in list_card_ids(eng, str(e["incident_id"])):
                c = latest_card(eng, str(e["incident_id"]), cid)
                if c is not None and c.get("state") in ("waiting", "waiting_second"):
                    pending += 1
            item = _public_entry(e)
            item.update({"pending_cards": pending, "seal_state": _seal_summary(eng, str(e["incident_id"]), n)["state"],
                         "chain": "changed" if chain == "changed" else "intact"})
            out.append(item)
            if len(out) >= lim:
                break
        return {"ok": True, "incidents": out}
    except Exception:
        return {"ok": False, "error": "io_error", "incidents": []}


# ------------------------------------------------------------------------------------------------ sync ---
def _plan_meta(eng: PathLike, plan_id: Any, cache: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not isinstance(plan_id, str) or not _PLAN.fullmatch(plan_id):
        return None
    if plan_id not in cache:
        try:
            from axoltek.swarm import live_executor
            cache[plan_id] = live_executor._load_plan(eng, plan_id)
        except Exception:
            cache[plan_id] = None
    return cache[plan_id]


def _sync_runs(eng: PathLike, only: Optional[str], n: datetime, touched: Dict[str, set],
               plans: Dict[str, Any]) -> int:
    from axoltek.swarm import live_executor
    from axoltek.swarm import warroom_cards as wc
    recs, _ok, _why = live_executor.read_runs(eng)
    run_plan: Dict[str, str] = {}
    appended = 0
    for r in recs:
        kind = r.get("kind")
        rid = r.get("run_id") if isinstance(r.get("run_id"), str) and re.fullmatch(r"LR-[0-9a-f]{8}", r["run_id"]) else None
        pid = r.get("plan_id") if isinstance(r.get("plan_id"), str) and _PLAN.fullmatch(r["plan_id"]) else None
        if rid and pid:
            run_plan.setdefault(rid, pid)
        if pid is None and rid:
            pid = run_plan.get(rid)
        plan = _plan_meta(eng, pid, plans)
        if plan is None:
            continue
        inc = plan.get("incident_id")
        if not isinstance(inc, str) or not _INC.fullmatch(inc) or (only is not None and inc != only):
            continue
        sha = str(r.get("entry_sha256") or "")
        if not _HEX64.fullmatch(sha):
            continue
        ref = f"lr:{sha[:8]}"
        cls = plan.get("detection_class") if isinstance(plan.get("detection_class"), str) \
            and _CLASS.fullmatch(plan["detection_class"]) else None
        if kind == "plan_proposed":
            if not _ensure_known(eng, inc, detection_class=cls, n=n):
                continue
            link_plan(eng, inc, pid, now=n)
            verbs = [str(s.get("verb")) for s in plan.get("steps") or [] if isinstance(s, dict)][:8]
            res = append(eng, inc, "plan_proposed",
                         {"plan_id": pid, "card_id": wc.card_id_for(inc, pid, None),
                          "playbook_id": str(plan.get("playbook_id") or "manual")[:40],
                          "verbs": verbs, "needs_override": plan.get("needs_override")
                          if isinstance(plan.get("needs_override"), str) and _REASON.fullmatch(plan["needs_override"])
                          else None}, actor=_actor(), source_ref=ref, now=n)
        elif kind in ("run_started", "step", "run_finished") and rid:
            phase = {"run_started": "started", "step": "step", "run_finished": "finished"}[kind]
            step = r.get("step") if isinstance(r.get("step"), int) and not isinstance(r.get("step"), bool) \
                and 0 <= r["step"] <= 100 else None
            verb = r.get("verb") if isinstance(r.get("verb"), str) and re.fullmatch(
                r"[a-z][a-z_]{0,30}\.[a-z][a-z_]{0,40}", r["verb"]) else None
            status = r.get("status") if isinstance(r.get("status"), str) and re.fullmatch(r"[a-z_]{1,20}", r["status"]) \
                else "ok"
            dk = r.get("detail_key")
            try:
                from axoltek.swarm.explain import is_message_key
                dk = dk if is_message_key(dk) else "swarm.live.step.failed"
            except Exception:
                dk = "swarm.live.step.failed"
            outcome = r.get("outcome") if isinstance(r.get("outcome"), str) and _REASON.fullmatch(r["outcome"]) else None
            if _entry(_load_index(eng)[0], inc) is None:
                continue
            res = append(eng, inc, "run", {"run_id": rid, "plan_id": pid, "phase": phase, "step": step, "verb": verb,
                                           "status": status, "detail_key": dk, "outcome": outcome},
                         actor=_actor(), source_ref=ref, now=n)
        elif kind in ("watch_check", "counter_move") and (r.get("ok") is False or kind == "counter_move"
                                                          or r.get("status") == "failed"):
            if _entry(_load_index(eng)[0], inc) is None:
                continue
            res = append(eng, inc, "watch_alert", {"watch_kind": kind, "plan_id": pid}, actor=_actor(),
                         source_ref="ww:" + sha[:8], now=n)
        else:
            continue
        if res.get("ok") and not res.get("duplicate"):
            appended += 1
        touched.setdefault(inc, set()).add(pid)
    return appended


def _sync_approvals(eng: PathLike, only: Optional[str], n: datetime, touched: Dict[str, set],
                    plans: Dict[str, Any]) -> int:
    from axoltek.swarm import cosign
    appended = 0
    recs = cosign._load_approvals(eng)
    for aid, r in sorted(recs.items(), key=lambda kv: str(kv[1].get("at") or "")):
        plan = _plan_meta(eng, r.get("plan_id"), plans)
        if plan is None:
            continue
        inc = plan.get("incident_id")
        if not isinstance(inc, str) or (only is not None and inc != only) or _entry(_load_index(eng)[0], inc) is None:
            continue
        name = _clean_name(r.get("name"))
        if not name or r.get("role") not in ("first", "second"):
            continue
        res = append(eng, inc, "approval_recorded",
                     {"plan_id": r["plan_id"], "role": r["role"], "name": name,
                      "surface": r.get("surface") if r.get("surface") in SURFACES else "desktop-gui"},
                     actor=_actor("person", name=name, approver_id=r.get("approver_id")
                                  if isinstance(r.get("approver_id"), str) and _APPROVER.fullmatch(r["approver_id"])
                                  else None,
                                  device_id=r.get("device_id") if isinstance(r.get("device_id"), str)
                                  and _DEVICE.fullmatch(r["device_id"]) else None,
                                  surface=r.get("surface") if r.get("surface") in SURFACES else "desktop-gui"),
                     source_ref=f"da:{aid}", now=n)
        if res.get("ok") and not res.get("duplicate"):
            appended += 1
            if r["role"] == "first":
                # The first Go is in: the other approvers are told a second approval is needed (no link, no detail).
                from axoltek.swarm import warroom_cards as wc
                _notify_update(eng, inc, wc.card_id_for(inc, r["plan_id"], None), n,
                               skip_approver=r.get("approver_id") if isinstance(r.get("approver_id"), str) else None,
                               skip_name=name, reason="first_go")
        touched.setdefault(inc, set()).add(r["plan_id"])
    return appended


def _sync_declines(eng: PathLike, only: Optional[str], n: datetime, touched: Dict[str, set],
                   plans: Dict[str, Any]) -> int:
    from axoltek.swarm import hitl_queue
    appended = 0
    snap = hitl_queue.snapshot(eng)
    for iid, it in (snap.get("items") or {}).items():
        args = it.get("args") if isinstance(it.get("args"), dict) else {}
        plan = _plan_meta(eng, args.get("plan_id"), plans)
        if plan is None:
            continue
        inc = plan.get("incident_id")
        if not isinstance(inc, str) or (only is not None and inc != only) or _entry(_load_index(eng)[0], inc) is None:
            continue
        for t in (snap.get("tickets") or {}).get(iid) or []:
            if t.get("decision") != "REJECT" or not isinstance(t.get("ticket_id"), str):
                continue
            tid = re.sub(r"[^A-Za-z0-9:._-]", "", t["ticket_id"])[:60]
            name = _clean_name(((t.get("approvers") or [{}])[0] or {}).get("name"))
            if not tid or not name:
                continue
            res = append(eng, inc, "decline_recorded", {"plan_id": args["plan_id"], "name": name,
                                                        "surface": "desktop-gui"},
                         actor=_actor("person", name=name, surface="desktop-gui"), source_ref=f"dec:{tid}", now=n)
            if res.get("ok") and not res.get("duplicate"):
                appended += 1
            touched.setdefault(inc, set()).add(args["plan_id"])
    return appended


def _sync_seals(eng: PathLike, inc: str, n: datetime) -> int:
    from axoltek.swarm import session_seal
    appended = 0
    st = session_seal.status(eng, inc, now=n)
    for hs in st.get("handshakes") or []:
        hid = re.sub(r"[^A-Za-z0-9-]", "", str(hs.get("handshake_id") or ""))[:40]
        if not hid:
            continue
        mode = hs.get("requested_mode") if hs.get("requested_mode") in ("dry_run", "live") else "dry_run"
        names = [_clean_name(x) for x in hs.get("joined") or [] if _clean_name(x)][:4]
        r = append(eng, inc, "seal", {"stage": "handshake_opened", "seal_id": None, "names": [], "mode": mode,
                                      "reason": None}, actor=_actor(), source_ref=f"seal:{hid}:opened", now=n)
        appended += int(bool(r.get("ok") and not r.get("duplicate")))
        if names:
            r = append(eng, inc, "seal", {"stage": "joined", "seal_id": None, "names": names, "mode": mode,
                                          "reason": None}, actor=_actor(),
                       source_ref=f"seal:{hid}:joined:{len(names)}", now=n)
            appended += int(bool(r.get("ok") and not r.get("duplicate")))
    for s in st.get("seals") or []:
        sid = s.get("seal_id")
        if s.get("incident_id") != inc or not isinstance(sid, str) or not re.fullmatch(r"SEAL-[0-9A-F]{8}", sid):
            continue
        mode = s.get("mode") if s.get("mode") in ("dry_run", "live") else "dry_run"
        names = [_clean_name(a.get("name")) for a in s.get("approvers") or [] if _clean_name(a.get("name"))][:4]
        r = append(eng, inc, "seal", {"stage": "minted", "seal_id": sid, "names": names, "mode": mode, "reason": None},
                   actor=_actor(), source_ref=f"seal:{sid}:minted", now=n)
        appended += int(bool(r.get("ok") and not r.get("duplicate")))
        if s.get("state") in ("expired", "revoked"):
            reason = s.get("revoked_reason") if isinstance(s.get("revoked_reason"), str) \
                and _REASON.fullmatch(s["revoked_reason"]) else None
            r = append(eng, inc, "seal", {"stage": s["state"], "seal_id": sid, "names": names, "mode": mode,
                                          "reason": reason}, actor=_actor(), source_ref=f"seal:{sid}:{s['state']}",
                       now=n)
            appended += int(bool(r.get("ok") and not r.get("duplicate")))
    return appended


def _sync_escalation(eng: PathLike, inc: str, n: datetime) -> int:
    from axoltek.swarm import cosign
    appended = 0
    for cid in list_card_ids(eng, inc):
        c = latest_card(eng, inc, cid)
        q = c.get("queue_card_id") if c else None
        if not isinstance(q, str) or not _QCARD.fullmatch(q):
            continue
        es = cosign.escalation_state(eng, q, now=n)
        if not es.get("ok") or es.get("stage") not in ("reminded", "backups_paged", "expired"):
            continue
        r = append(eng, inc, "escalation", {"card_id": cid, "stage": es["stage"],
                                            "elapsed_s": max(0, int(es.get("elapsed_s") or 0))},
                   actor=_actor(), source_ref=f"esc:{q}:{es['stage']}", now=n)
        appended += int(bool(r.get("ok") and not r.get("duplicate")))
    return appended


def sync_sources(eng: PathLike, incident_id: Optional[str] = None, *, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Mirror M2 state into the threads (idempotent by ``source_ref``); rebuild card versions on a state change."""
    n = _now(now)
    try:
        if incident_id is not None and not (isinstance(incident_id, str) and _INC.fullmatch(incident_id)):
            return {"ok": False, "error": "not_found"}
        appended = 0
        touched: Dict[str, set] = {}
        plans: Dict[str, Any] = {}
        with _lock(eng, "warroom.lock"):
            for step in (_sync_runs, _sync_approvals, _sync_declines):
                try:
                    appended += step(eng, incident_id, n, touched, plans)
                except Exception:
                    pass
            doc, st = _load_index(eng)
            if st == "damaged":
                return {"ok": False, "error": "io_error", "appended": appended}
            for e in doc["incidents"]:
                if not isinstance(e, dict) or e.get("state") != "open":
                    continue
                inc = str(e["incident_id"])
                if incident_id is not None and inc != incident_id:
                    continue
                for pid in e.get("plan_ids") or []:
                    touched.setdefault(inc, set()).add(pid)
                try:
                    appended += _sync_seals(eng, inc, n)
                except Exception:
                    pass
                for pid in sorted(p for p in touched.get(inc, set()) if isinstance(p, str)):
                    try:
                        _refresh_plan_card(eng, inc, pid, n)
                    except Exception:
                        pass
                try:
                    appended += _sync_escalation(eng, inc, n)
                except Exception:
                    pass
        return {"ok": True, "appended": appended}
    except Exception:
        return {"ok": False, "error": "io_error"}


def maybe_sync(eng: PathLike, incident_id: Optional[str], *, now: Optional[datetime] = None,
               every_s: float = SYNC_EVERY_S, clock: Callable[[], float] = time.monotonic) -> None:
    """``sync_sources`` at most every ``every_s`` per (engagement, incident) in this process."""
    key = f"{Path(eng)}|{incident_id}"
    t = clock()
    with _LOCAL:
        last = _SYNC_AT.get(key)
        if last is not None and t - last < every_s:
            return
        _SYNC_AT[key] = t
    sync_sources(eng, incident_id, now=now)


# ----------------------------------------------------------------------------------------- state view ---
def assets_view(eng: PathLike, incident_id: str) -> Dict[str, Any]:
    try:
        if not isinstance(incident_id, str) or not _INC.fullmatch(incident_id):
            return {"ok": False, "error": "not_found", "assets": []}
        from axoltek.swarm import warroom_cards as wc
        by: Dict[str, Dict[str, Any]] = {}
        order: List[str] = []

        def add(a: str, display: Optional[str] = None) -> None:
            if a not in wc.ASSET_CLASSES:
                return
            if a not in by:
                by[a] = {"asset_class": a, "label_key": f"wr.asset.{a}.label", "why_key": f"wr.asset.{a}.why",
                         "targets": [], "count": 0}
                order.append(a)
            if display and display not in by[a]["targets"]:
                by[a]["targets"].append(display)
                by[a]["count"] = len(by[a]["targets"])
        for cid in list_card_ids(eng, incident_id):
            c = latest_card(eng, incident_id, cid)
            if c is None:
                continue
            for t in c.get("targets") or []:
                add(str(t.get("asset_class")), str(t.get("display")))
            for a in c.get("assets") or []:
                add(str(a.get("asset_class")))
        doc, _st = _load_index(eng)
        e = _entry(doc, incident_id)
        try:
            tmpl = wc.load_templates()
            for cls in (e or {}).get("detection_classes") or []:
                d = tmpl["detections"].get(cls)
                if d:
                    for a in [d["asset_class"]] + list(d.get("extra_assets") or []):
                        add(a)
        except Exception:
            pass
        return {"ok": True, "assets": [by[a] for a in order][:16]}
    except Exception:
        return {"ok": False, "error": "io_error", "assets": []}


def state(eng: PathLike, incident_id: str, *, viewer: Viewer, now: Optional[datetime] = None) -> Dict[str, Any]:
    n = _now(now)
    try:
        from axoltek.swarm import warroom_cards as wc
        if not isinstance(incident_id, str) or not _INC.fullmatch(incident_id):
            return {"ok": False, "error": "not_found"}
        doc, st = _load_index(eng)
        e = _entry(doc, incident_id)
        if e is None:
            return {"ok": False, "error": "not_found"}
        lang = viewer.lang if isinstance(viewer, Viewer) else "en"
        snap = _snapshot(eng, incident_id)
        events, chain = snap["events"], snap["chain"]
        if snap["entry"] is not None:
            e = snap["entry"]
        cards = []
        for cid in list_card_ids(eng, incident_id):
            c = latest_card(eng, incident_id, cid)
            if c is not None:
                cards.append(dict(c, rendered=wc.render(c, lang)))
        try:
            from axoltek.router import slots
            ai = slots.brief(eng)
        except Exception:
            ai = {"qa": False, "enrich": False, "deep_reasoner": None, "fast_triage": None}
        open_ = e.get("state") == "open"
        participant = _viewer_ok(eng, viewer)
        return {"ok": True, "incident": _public_entry(e), "cards": cards, "seal": _seal_summary(eng, incident_id, n),
                "assets": assets_view(eng, incident_id).get("assets", []), "head_seq": len(events), "chain": chain,
                "server_time": _iso(n), "ai": ai,
                "can_post": bool(open_ and chain != "changed" and participant),
                "can_decide": bool(open_ and chain != "changed" and participant and viewer.surface == "phone")}
    except Exception:
        return {"ok": False, "error": "io_error"}


# ------------------------------------------------------------------------------------------------ SSE ---
def parse_last_event_id(value: Optional[str], incident_id: str) -> int:
    """``None`` / ``""`` -> 0. RAISES :class:`BadLastEventId` for a foreign incident, bad syntax or a negative seq."""
    if value is None:
        return 0
    if not isinstance(value, str):
        raise BadLastEventId("bad_last_event_id")
    v = value.strip()
    if v == "":
        return 0
    m = _LAST_ID.fullmatch(v)
    if m is None or m.group(1) != incident_id:
        raise BadLastEventId("bad_last_event_id")
    return int(m.group(2))


def _dumps(data: Mapping[str, Any]) -> str:
    s = json.dumps(data, ensure_ascii=True, separators=(",", ":"))
    return s.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def sse_frame(event: str, data: Mapping[str, Any], *, event_id: Optional[str] = None) -> bytes:
    ev = re.sub(r"[^a-z_]", "", str(event))[:20] or "message"
    out = ""
    if event_id is not None:
        out += "id: " + re.sub(r"[^A-Za-z0-9/_-]", "", str(event_id))[:80] + "\n"
    out += f"event: {ev}\ndata: {_dumps(data)}\n\n"
    return out.encode("utf-8")


def sse_comment(text: str) -> bytes:
    return (": " + re.sub(r"[^A-Za-z0-9 :._-]", "", str(text))[:80] + "\n\n").encode("utf-8")


def stream(eng: PathLike, incident_id: str, *, after_seq: int, viewer: Viewer,
           alive: Callable[[], Optional[str]], clock: Callable[[], float] = time.monotonic,
           sleep: Callable[[float], None] = time.sleep, heartbeat_s: float = HEARTBEAT_S, poll_s: float = POLL_S,
           max_s: float = STREAM_MAX_S) -> Iterator[bytes]:
    """Complete SSE frames (contract 2.5). Never yields a partial frame."""
    start = clock()
    yield b"retry: 3000\n\n"
    snap = _snapshot(eng, incident_id)
    events, chain = snap["events"], snap["chain"]
    yield sse_frame("hello", {"incident_id": incident_id, "head_seq": len(events), "server_time": _iso(_now(None)),
                              "chain": chain})
    if chain == "changed":
        yield sse_frame("integrity", {"chain": "changed", "at_seq": len(events)})
        yield sse_frame("bye", {"reason": "thread_damaged"})
        return
    last_sent = clock()
    seq = max(0, int(after_seq))
    known: List[str] = [e["sha256"] for e in events]

    def emit_new(evs: List[Dict[str, Any]]) -> Iterator[bytes]:
        nonlocal seq
        for e in evs:
            if e["seq"] > seq:
                seq = e["seq"]
                yield sse_frame("wr", _public(e), event_id=e["event_id"])

    for fr in emit_new(events):
        last_sent = clock()
        yield fr
    while True:
        if clock() - start >= max_s:
            yield sse_frame("bye", {"reason": "max_time"})
            return
        sleep(poll_s)
        try:
            why = alive()
        except Exception:
            why = "stop"
        if why is not None:
            yield sse_frame("bye", {"reason": why if why in BYE_REASONS else "stop"})
            return
        try:
            maybe_sync(eng, incident_id, clock=clock)
        except Exception:
            pass
        snap = _snapshot(eng, incident_id)
        evs, chain = snap["events"], snap["chain"]
        prefix_ok = len(evs) >= len(known) and all(evs[i]["sha256"] == known[i] for i in range(len(known)))
        if chain == "changed" or not prefix_ok:
            at = next((i + 1 for i in range(min(len(evs), len(known))) if evs[i]["sha256"] != known[i]),
                      min(len(evs), len(known)))
            yield sse_frame("integrity", {"chain": "changed", "at_seq": at})
            yield sse_frame("bye", {"reason": "thread_damaged"})
            return
        known = [e["sha256"] for e in evs]
        sent = False
        for fr in emit_new(evs):
            sent = True
            yield fr
        if sent:
            last_sent = clock()
        elif clock() - last_sent >= heartbeat_s:
            last_sent = clock()
            yield sse_comment("hb " + _iso(_now(None)))


# ------------------------------------------------------------------------------------------ phone links ---
def _empty_links(incident_id: str) -> Dict[str, Any]:
    return {"schema": LINKS_SCHEMA, "incident_id": incident_id, "links": []}


def _load_links(eng: PathLike, incident_id: str) -> Tuple[Dict[str, Any], str]:
    p = links_path(eng, incident_id)
    if not p.exists():
        return _empty_links(incident_id), "absent"
    doc = _read_json(p, 1024 * 1024)
    if not isinstance(doc, dict) or doc.get("schema") != LINKS_SCHEMA or doc.get("incident_id") != incident_id \
            or not isinstance(doc.get("links"), list) or not _mac_ok(eng, b"warroom-links|", doc):
        return _empty_links(incident_id), "damaged"
    return {k: v for k, v in doc.items() if k != "mac"}, "ok"


def _save_links(eng: PathLike, incident_id: str, doc: Mapping[str, Any]) -> None:
    body = {"schema": LINKS_SCHEMA, "incident_id": incident_id,
            "links": [x for x in doc.get("links") or [] if isinstance(x, dict)][-200:]}
    body["mac"] = _mac_of(eng, b"warroom-links|", body)
    _write_json(links_path(eng, incident_id), body)


def _link_state(link: Mapping[str, Any], n: datetime) -> str:
    st = link.get("state")
    if st == "active":
        exp = _parse(link.get("expires_at"))
        if exp is None or n >= exp:
            return "expired"
    return st if st in LINK_STATES else "revoked"


def _incident_targets(eng: PathLike, incident_id: str, plan_ids: List[str]) -> List[str]:
    targets: List[str] = []
    try:
        from axoltek.swarm import cosign
        for pid in plan_ids:
            targets += cosign._plan_targets(cosign.load_plan(eng, pid))
    except Exception:
        pass
    try:
        from axoltek.swarm import session_seal
        targets += list(session_seal.incident_targets(eng, incident_id) or [])
    except Exception:
        pass
    return targets


def issue_phone_link(eng: PathLike, incident_id: str, approver_id: str, *, by: str,
                     now: Optional[datetime] = None) -> Dict[str, Any]:
    n = _now(now)

    def refuse(err: str) -> Dict[str, Any]:
        _audit(eng, "warroom_phone_link_refused", {"incident_id": str(incident_id)[:24],
                                                   "approver_id": str(approver_id)[:64], "reason": err}, n)
        return {"ok": False, "error": err}
    try:
        from axoltek.swarm import approver_devices as ad
        from axoltek.swarm import cosign
        if not isinstance(incident_id, str) or not _INC.fullmatch(incident_id):
            return refuse("not_found")
        if not _is_person(by, eng):
            return refuse("not_real_name")
        doc, st = _load_index(eng)
        e = _entry(doc, incident_id)
        if e is None or st == "damaged":
            return refuse("not_found")
        if e.get("state") != "open":
            return refuse("incident_closed")
        reg = ad.registered_approvers(eng)
        if not isinstance(approver_id, str) or approver_id not in reg:
            return refuse("not_found")
        if not ad.approver_ready(eng, approver_id):
            return refuse("no_device")
        targets = _incident_targets(eng, incident_id, list(e.get("plan_ids") or []))
        if cosign.blast_radius_conflict(eng, approver_id, targets=targets, now=n) is not None:
            return refuse("in_blast_radius")
        cfg, appr = ad._approver_cfg(eng, approver_id)
        if appr is None:
            return refuse("channel_missing")
        base = str((cfg.get("service") or {}).get("publicBaseUrl") or "").strip().rstrip("/")
        if not base:
            return refuse("service_not_set_up")
        token = secrets.token_urlsafe(32)
        link_id = "WL-" + secrets.token_hex(4)
        with _lock(eng, "warroom-links.lock"):
            ldoc, lst = _load_links(eng, incident_id)
            if lst == "damaged":
                return refuse("io_error")
            active = [x for x in ldoc["links"] if _link_state(x, n) == "active"]
            if len(active) >= MAX_LINKS_PER_INCIDENT:
                return refuse("too_many_links")
            exp = n + timedelta(seconds=PHONE_LINK_TTL_S)
            ldoc["links"].append({"link_id": link_id, "approver_id": approver_id,
                                  "token_sha256": _sha(token.encode("utf-8")), "issued_at": _iso(n),
                                  "issued_by": _clean_name(by), "expires_at": _iso(exp), "first_device_id": None,
                                  "state": "active", "revoked_reason": None})
            _save_links(eng, incident_id, ldoc)
        from axoltek.alerting import config as acfg
        from axoltek.alerting import notify
        try:
            msg = notify.build_message(acfg.short_id(cfg), "high", "warroom_invite", link_id,
                                       f"{base}/v1/warroom/{token}")
            sender = ad.DEFAULT_SENDER_FACTORY(eng, cfg)
            sent = bool(sender(appr, msg))
        except Exception:
            sent = False
        if not sent:
            revoke_links(eng, reason="send_failed", incident_id=incident_id, approver_id=approver_id, now=n,
                         _link_id=link_id)
            return refuse("channel_missing")
        _audit(eng, "warroom_phone_link_sent", {"incident_id": incident_id, "approver_id": approver_id,
                                                "link_id": link_id}, n)
        return {"ok": True, "link_id": link_id, "expires_at": _iso(exp),
                "channel_kind": cosign._channel_kind(cfg, appr)}
    except Exception:
        return refuse("io_error")


def _find_link(eng: PathLike, token: str) -> Optional[Tuple[str, Dict[str, Any]]]:
    th = _sha(token.encode("utf-8"))
    doc, st = _load_index(eng)
    if st == "damaged":
        return None
    for e in doc["incidents"]:
        if not isinstance(e, dict):
            continue
        inc = str(e.get("incident_id") or "")
        if not _INC.fullmatch(inc) or not links_path(eng, inc).exists():
            continue
        ldoc, lst = _load_links(eng, inc)
        if lst != "ok":
            continue
        for x in ldoc["links"]:
            if isinstance(x, dict) and hmac.compare_digest(str(x.get("token_sha256") or ""), th):
                return inc, x
    return None


def phone_access(eng: PathLike, token: str, device_cookie: Optional[str], *, gui_session: bool = False,
                 now: Optional[datetime] = None) -> Tuple[Optional[PhoneAccess], Optional[str]]:
    n = _now(now)
    try:
        from axoltek.swarm import approver_devices as ad
        if gui_session:
            return None, "gui_session"
        if not isinstance(token, str) or not _TOKEN.fullmatch(token):
            return None, "not_found"
        hit = _find_link(eng, token)
        if hit is None:
            return None, "not_found"
        inc, link = hit
        doc, _st = _load_index(eng)
        e = _entry(doc, inc)
        if e is None or e.get("state") != "open":
            return None, "incident_closed"
        ls = _link_state(link, n)
        if ls == "revoked":
            return None, "link_revoked"
        if ls == "expired":
            return None, "expired"
        if not isinstance(device_cookie, str) or not _COOKIE.fullmatch(device_cookie):
            return None, "no_cookie"
        owner = ad.cookie_device(eng, device_cookie)
        if owner is None:
            return None, "device_revoked"
        aid, did = owner
        if aid != link.get("approver_id"):
            return None, "wrong_approver"
        if link.get("first_device_id") not in (None, did):
            return None, "wrong_device"
        if not ad.device_active(eng, aid, did):
            return None, "device_revoked"
        name = (ad.registered_approvers(eng).get(aid) or {}).get("name")
        if not name:
            return None, "wrong_approver"
        if link.get("first_device_id") is None:
            with _lock(eng, "warroom-links.lock"):
                ldoc, lst = _load_links(eng, inc)
                if lst != "ok":
                    return None, "not_found"
                for x in ldoc["links"]:
                    if x.get("link_id") == link.get("link_id"):
                        if x.get("first_device_id") not in (None, did):
                            return None, "wrong_device"
                        x["first_device_id"] = did
                _save_links(eng, inc, ldoc)
        return PhoneAccess(incident_id=inc, approver_id=aid, device_id=did, link_id=str(link.get("link_id")),
                           name=str(name)), None
    except Exception:
        return None, "not_found"


def phone_alive(eng: PathLike, access: PhoneAccess, *, now: Optional[datetime] = None) -> Callable[[], Optional[str]]:
    """Closure for :func:`stream`: link, device, incident, STOP and expiry; cached by file modification times."""
    from axoltek.swarm import approver_devices as ad
    cache: Dict[str, Any] = {"sig": None, "why": None, "exp": None}

    def sig() -> Tuple[Any, ...]:
        out = []
        # alerting.json is part of the key: removing the approver from the approver list ends an open stream too.
        for p in (links_path(eng, access.incident_id), ad.devices_path(eng), index_path(eng),
                  Path(eng) / "alerting.json"):
            try:
                s = p.stat()
                out.append((s.st_size, s.st_mtime_ns))
            except OSError:
                out.append(None)
        return tuple(out)

    def check() -> Optional[str]:
        try:
            from axoltek.swarm import control
            if control.stop_requested(eng):
                return "stop"
        except Exception:
            return "stop"
        n = _now(now) if now is not None and NOW_FN is None else _now(None)
        if cache["exp"] is not None and n >= cache["exp"]:
            return "expired"
        s = sig()
        if s == cache["sig"]:
            return cache["why"]
        why: Optional[str] = None
        doc, _st = _load_index(eng)
        e = _entry(doc, access.incident_id)
        ldoc, lst = _load_links(eng, access.incident_id)
        link = next((x for x in ldoc["links"] if isinstance(x, dict) and x.get("link_id") == access.link_id), None)
        if e is None or e.get("state") != "open":
            why = "incident_closed"
        elif not (ad.registered_approvers(eng).get(access.approver_id) or {}).get("name"):
            # The person is no longer an approver (same as phone_access). Checked before the device: removing an
            # approver also retires their phones, but the reason the phone must show is "link revoked".
            why = "link_revoked"
        elif not ad.device_active(eng, access.approver_id, access.device_id) or \
                (isinstance(link, dict) and link.get("revoked_reason") == "device_revoked"):
            why = "device_revoked"                        # checked first: a device revocation also revokes its links
        elif lst != "ok" or link is None or link.get("state") == "revoked":
            why = "link_revoked"
        elif link.get("first_device_id") not in (None, access.device_id):
            why = "device_revoked"
        else:
            cache["exp"] = _parse(link.get("expires_at"))
            if cache["exp"] is None or n >= cache["exp"]:
                why = "expired"
        cache["sig"], cache["why"] = s, why
        return why
    return check


def revoke_links(eng: PathLike, *, reason: str, incident_id: Optional[str] = None,
                 approver_id: Optional[str] = None, device_id: Optional[str] = None, by: str = "system",
                 now: Optional[datetime] = None, _link_id: Optional[str] = None) -> Dict[str, Any]:
    """Revoke (or, with ``reason == "expired"``, mark expired) matching active links. ``{"ok", "revoked"}``."""
    n = _now(now)
    try:
        r = reason if isinstance(reason, str) and _REASON.fullmatch(reason) else "revoked"
        doc, st = _load_index(eng)
        if st == "damaged":
            return {"ok": False, "error": "io_error"}
        count = 0
        for e in doc["incidents"]:
            inc = str((e or {}).get("incident_id") or "")
            if not _INC.fullmatch(inc) or (incident_id is not None and inc != incident_id):
                continue
            if not links_path(eng, inc).exists():
                continue
            with _lock(eng, "warroom-links.lock"):
                ldoc, lst = _load_links(eng, inc)
                if lst != "ok":
                    continue
                changed = 0
                for x in ldoc["links"]:
                    if not isinstance(x, dict) or x.get("state") != "active":
                        continue
                    if _link_id is not None and x.get("link_id") != _link_id:
                        continue
                    if approver_id is not None and x.get("approver_id") != approver_id:
                        continue
                    if device_id is not None and x.get("first_device_id") != device_id:
                        continue
                    if r == "expired":
                        if _link_state(x, n) != "expired":
                            continue
                        x["state"] = "expired"
                    else:
                        x["state"] = "revoked"
                        x["revoked_reason"] = r
                    changed += 1
                if changed:
                    _save_links(eng, inc, ldoc)
                    count += changed
        if count:
            _audit(eng, "warroom_links_revoked", {"count": count, "reason": r}, n)
        return {"ok": True, "revoked": count}
    except Exception:
        return {"ok": False, "error": "io_error"}


# ------------------------------------------------------------------------------------------ decisions ---
def decide_phone(eng: PathLike, access: PhoneAccess, *, card_id: str, decision: str, typed_name: str,
                 device_code: str, device_cookie: str, override_phrase: Optional[str] = None,
                 now: Optional[datetime] = None) -> Dict[str, Any]:
    n = _now(now)
    plan_id = None

    def refuse(err: str) -> Dict[str, Any]:
        _audit(eng, "warroom_decision_refused", {"plan_id": plan_id, "error": str(err)[:40], "surface": "phone"}, n)
        return {"ok": False, "error": err}
    try:
        from axoltek.swarm import cosign
        if not isinstance(access, PhoneAccess):
            return refuse("not_found")
        if decision not in ("go", "no_go"):
            return refuse("bad_value")
        if not isinstance(card_id, str) or not _WCARD.fullmatch(card_id):
            return refuse("not_found")
        card = latest_card(eng, access.incident_id, card_id)
        if card is None or not card.get("plan_id") or not card.get("queue_card_id"):
            return refuse("not_found")
        plan_id = card["plan_id"]
        # the newest state (a desktop approval may have just been recorded)
        from axoltek.swarm import warroom_cards as wc
        r = wc.build_card(eng, incident_id=access.incident_id, plan_id=plan_id, now=n)
        cur = r["card"] if r.get("ok") else card
        if decision == "go":
            if cur.get("state") == "waiting":
                return refuse("first_missing")
            if cur.get("state") != "waiting_second":
                return refuse("not_waiting")
            res = cosign.confirm_device(eng, card_id=card["queue_card_id"], approver_id=access.approver_id,
                                        typed_name=typed_name, device_code=device_code, device_cookie=device_cookie,
                                        override_phrase=override_phrase, surface="phone", now=n)
            if not res.get("ok"):
                return refuse(str(res.get("error") or "io_error"))
            _audit(eng, "warroom_decision_recorded", {"plan_id": plan_id, "decision": "go", "surface": "phone"}, n)
            sync_sources(eng, access.incident_id, now=n)
            return {"ok": True, "result": "second_recorded"}
        if cur.get("state") not in ("waiting", "waiting_second"):
            return refuse("not_waiting")
        res = cosign.decline_device(eng, card_id=card["queue_card_id"], approver_id=access.approver_id,
                                    typed_name=typed_name, device_cookie=device_cookie, now=n)
        if not res.get("ok"):
            return refuse(str(res.get("error") or "io_error"))
        sid = re.sub(r"[^A-Za-z0-9:._-]", "", str(res.get("status_id") or secrets.token_hex(4)))[:60]
        append(eng, access.incident_id, "decline_recorded", {"plan_id": plan_id, "name": access.name,
                                                             "surface": "phone"},
               actor=_actor("person", name=access.name, approver_id=access.approver_id, device_id=access.device_id,
                            surface="phone"), source_ref=f"dec:{sid}", now=n)
        _audit(eng, "warroom_decision_recorded", {"plan_id": plan_id, "decision": "no_go", "surface": "phone"}, n)
        _refresh_plan_card(eng, access.incident_id, plan_id, n)
        return {"ok": True, "result": "declined"}
    except Exception:
        return refuse("io_error")


def close_incident(eng: PathLike, incident_id: str, *, by: str, confirm: bool,
                   now: Optional[datetime] = None) -> Dict[str, Any]:
    n = _now(now)
    try:
        if not isinstance(incident_id, str) or not _INC.fullmatch(incident_id):
            return {"ok": False, "error": "not_found"}
        if not _is_person(by, eng):
            return {"ok": False, "error": "not_real_name"}
        if confirm is not True:
            return {"ok": False, "error": "confirm_required"}
        doc, st = _load_index(eng)
        e = _entry(doc, incident_id)
        if e is None or st == "damaged":
            return {"ok": False, "error": "not_found"}
        if e.get("state") == "closed":
            return {"ok": False, "error": "incident_closed"}
        from axoltek.swarm import live_executor
        for pid in e.get("plan_ids") or []:
            gp = live_executor.get_plan(eng, pid, now=n)
            if gp.get("ok") and gp.get("state") == "running":
                return {"ok": False, "error": "plan_running"}
        name = _clean_name(by)
        revoke_links(eng, reason="incident_closed", incident_id=incident_id, by=name, now=n)
        try:
            from axoltek.swarm import session_seal
            for s in session_seal.status(eng, incident_id, now=n).get("seals") or []:
                if s.get("incident_id") == incident_id and s.get("state") == "active":
                    session_seal.revoke(eng, str(s.get("seal_id")), by=name, reason="closed", now=n)
        except Exception:
            pass
        res = append(eng, incident_id, "incident_closed", {"by": name}, actor=_actor("person", name=name,
                                                                                       surface="desktop-gui"), now=n)
        if not res.get("ok"):
            return {"ok": False, "error": res.get("error", "io_error")}

        def fn(d: Dict[str, Any]) -> None:
            x = _entry(d, incident_id)
            if x is not None:
                x["state"] = "closed"
                x["closed_at"] = _iso(n)
                x["closed_by"] = name
        _index_update(eng, fn)
        _audit(eng, "warroom_incident_closed", {"incident_id": incident_id, "by": name}, n, anchor=True)
        return {"ok": True}
    except Exception:
        return {"ok": False, "error": "io_error"}


__all__ = [
    "EVENT_SCHEMA", "INDEX_SCHEMA", "LINKS_SCHEMA", "EVENT_KINDS", "SURFACES", "BYE_REASONS", "HEARTBEAT_S", "POLL_S",
    "STREAM_MAX_S", "MAX_EVENT_BYTES", "MAX_THREAD_LINES", "MAX_THREAD_BYTES", "MAX_NOTE_CHARS",
    "MAX_QUESTION_CHARS", "NOTE_RATE", "PHONE_LINK_TTL_S", "MAX_LINKS_PER_INCIDENT", "MAX_STREAMS_PER_DEVICE",
    "MAX_STREAMS_TOTAL", "NOW_FN", "Viewer", "PhoneAccess", "BadLastEventId", "clean_text", "ensure_incident",
    "link_plan", "list_incidents", "append", "post_detection", "post_note", "read_since", "verify_thread",
    "sync_sources", "state", "parse_last_event_id", "stream", "sse_frame", "sse_comment", "issue_phone_link",
    "phone_access", "phone_alive", "revoke_links", "decide_phone", "close_incident", "assets_view",
]
