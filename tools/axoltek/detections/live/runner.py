# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Runs the live detectors D1-D9 and hands their findings to the war room (docs/dev/MILESTONE3-WAVE-DE-CONTRACT.md
3.7 / 5.2 / 5.4).

What it does, in order, for each new or changed finding:

1. records it in ``<eng>/swarm/detect/findings.jsonl`` (a hash chain whose newest line is anchored on this computer);
2. opens (or finds) the war-room incident for it (``warroom.ensure_incident``);
3. only when two independent sources agree, the class has a fixed playbook and Active Defence is set up in the
   scope: asks the live executor to PROPOSE a plan (``live_executor.propose_plan``). A plan never runs from here:
   two different people on two enrolled devices decide in the war room;
4. posts the finding to the incident (``warroom.post_detection``).

Fail closed: a damaged state, settings or blocklist file reads as absent (defaults, empty list); a broken findings
chain stops the run (``chain_damaged``) instead of writing after it. No model, no network, no command is used.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from axoltek.detections.live import attack as attack_map
from axoltek.detections.live import sources
from axoltek.detections.live.base import DETECTORS, Finding, iso, parse_ts, utc

PathLike = Union[str, Path]
STATE_SCHEMA = "axoltek.detect.state/1"
SETTINGS_SCHEMA = "axoltek.detect.settings/1"
BLOCKLIST_SCHEMA = "axoltek.detect.driver-blocklist/1"
LINE_SCHEMA = "axoltek.detect.finding-line/1"
STATE_PREFIX = b"detect-state|"
SETTINGS_PREFIX = b"detect-settings|"
BLOCKLIST_PREFIX = b"driver-blocklist|"
ANCHOR_SECTION = "detect_chains"
FINDINGS_NAME = "findings.jsonl"
DEDUPE = timedelta(hours=24)
TICK_GAP = timedelta(seconds=60)
MAX_BLOCKLIST = 5000
MAX_BLOCKLIST_BYTES = 1024 * 1024
MAX_LINES = 50_000
MAX_KEYS = 5000
GENESIS = "0" * 64
DATA_DIR = Path(__file__).resolve().parents[4] / "data" / "detections" / "live"
#: Which inputs each detector needs, and the panel key naming what to import when they are missing.
INPUTS: Mapping[str, Tuple[Tuple[str, ...], str]] = {
    "D1": (("entra-signins", "m365-ual"), "wr.detect.input.entra-signins"),
    "D2": (("entra-signins",), "wr.detect.input.entra-signins"),
    "D3": (("entra-signins",), "wr.detect.input.entra-signins"),
    "D4": (("entra-signins", "m365-ual"), "wr.detect.input.m365-ual"),
    "D5": (("m365-ual",), "wr.detect.input.m365-ual"),
    "D6": (("sysmon",), "wr.detect.input.sysmon"),
    "D7": (("heartbeats",), "wr.detect.input.heartbeats"),
    "D8": (("cloudtrail",), "wr.detect.input.cloudtrail"),
    "D9": (("edge_alerts",), "wr.detect.input.edge_alerts"),
}
THRESHOLD_NAMES = ("d1_window_min", "d2_window_min", "d3_baseline_days", "d4_window_h", "d4_burst_count",
                   "d8_delete_count", "d8_ssec_count", "d9_silent_min")
_HEX = re.compile(r"^(?:[0-9a-f]{64}|[0-9a-f]{40})$")

#: Every wr.detect.* / wr.health.* message key this lane emits (contract 6.6 / 6.7); lane GUI translates them.
MESSAGE_KEYS: Tuple[str, ...] = tuple(
    ["wr.detect." + k for k in ("title", "subtitle", "run", "last_run", "findings_24h", "inputs_present",
                                "inputs_missing", "thresholds", "sanctioned_rmm", "sanctioned_rmm_help", "blocklist",
                                "blocklist_help", "blocklist_imported", "blocklist_limit", "cred_age", "saved",
                                "plan_waiting", "plan_ready", "advice_only", "temp_key", "pick_target", "disabled")]
    + ["wr.detect.d%d.name" % i for i in range(1, 10)]
    + ["wr.detect.input." + k for k in ("entra-signins", "m365-ual", "cloudtrail", "evtx", "sysmon", "heartbeats",
                                        "edge_alerts")]
    + ["wr.detect.threshold." + k for k in THRESHOLD_NAMES]
    + ["wr.health." + k for k in ("title", "subtitle", "run", "overall.ok", "overall.attention", "overall.problem",
                                  "overall.unknown")]
    + ["wr.health.llm_bind." + s for s in ("ok", "problem", "unknown", "fix")]
    + ["wr.health.llm_version." + s for s in ("ok", "attention", "unknown", "fix")]
    + ["wr.health.gui_bind." + s for s in ("ok", "problem", "fix")]
    + ["wr.health.gui_token." + s for s in ("ok", "problem", "fix")]
    + ["wr.health.alert_bind." + s for s in ("ok", "attention", "fix")]
    + ["wr.health.vault." + s for s in ("ok", "attention", "problem", "fix")]
    + ["wr.health.cred_age." + s for s in ("ok", "attention", "fix")]
    + ["wr.health.scope_permissions." + s for s in ("ok", "attention", "fix")]
    + ["wr.health.connector_tests." + s for s in ("ok", "attention", "fix")]
    + ["wr.health.approvers." + s for s in ("ok", "attention", "problem", "fix")]
)


# --------------------------------------------------------------------------------------- paths ---
def detect_dir(eng: PathLike) -> Path:
    from axoltek.swarm import SWARM_DIRNAME
    return Path(eng) / SWARM_DIRNAME / "detect"


def findings_path(eng: PathLike) -> Path:
    return detect_dir(eng) / FINDINGS_NAME


def _p(eng: PathLike, name: str) -> Path:
    return detect_dir(eng) / name


# ---------------------------------------------------------------------------------------- write ---
def _replace(tmp: Path, p: Path) -> None:
    """Atomic replace through the sandbox's folder-bound ``guarded_writer`` exemption for this module (lane CORE adds
    it, contract 2.0); outside the agent write guard it is a plain atomic replace."""
    from axoltek.swarm.stateio import replace_retry
    try:
        from axoltek.trust.sandbox import ControlFileWriteDenied, guarded_writer
        try:
            cm = guarded_writer(p, writer="detect-runner")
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
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.parent.parent / f".detect-write-{os.getpid()}-{secrets.token_hex(4)}.tmp"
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


def _write_signed(eng: PathLike, p: Path, prefix: bytes, body: Mapping[str, Any]) -> None:
    doc = dict(body)
    doc.pop("mac", None)
    doc["mac"] = sources.mac_of(eng, prefix, doc)
    _write_bytes(p, (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8"))


def _read_signed(eng: PathLike, p: Path, prefix: bytes, schema: str) -> Optional[Dict[str, Any]]:
    """The document when its schema and MAC are intact, else None (damaged = absent)."""
    try:
        if not p.is_file() or p.stat().st_size > 8 * 1024 * 1024:
            return None
        doc = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(doc, dict) or doc.get("schema") != schema or not sources.mac_ok(eng, prefix, doc):
        return None
    return doc


def _audit(eng: PathLike, rtype: str, data: Mapping[str, Any], now: datetime) -> None:
    try:
        from axoltek.alerting import audit
        audit.append(eng, rtype, dict(data), now=now)
    except Exception:
        pass


# -------------------------------------------------------------------------------- findings chain ---
class ChainDamaged(Exception):
    pass


def _canon(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")


def _line_sha(rec: Mapping[str, Any]) -> str:
    return hashlib.sha256(_canon({k: v for k, v in rec.items() if k != "sha256"})).hexdigest()


def read_findings(eng: PathLike) -> Tuple[List[Dict[str, Any]], str]:
    """``(lines, state)``: state ``intact`` | ``none`` | ``changed`` (edited, removed, reordered or cut-off lines,
    or a head that differs from the one anchored on this computer). Never raises."""
    p = findings_path(eng)
    try:
        from axoltek.agent.audit_anchor import anchored_position
        try:
            pos = anchored_position(eng, ANCHOR_SECTION, FINDINGS_NAME)
        except Exception:
            return [], "changed"
        if not p.is_file():
            return [], "none" if pos is None or pos["entries"] == 0 else "changed"
        raw = p.read_text(encoding="utf-8").splitlines()
    except Exception:
        return [], "changed"
    recs: List[Dict[str, Any]] = []
    prev = GENESIS
    for i, ln in enumerate(raw, start=1):
        try:
            r = json.loads(ln)
        except ValueError:
            return recs, "changed"
        if not isinstance(r, dict) or r.get("seq") != i or r.get("prev_sha256") != prev or r.get("sha256") != _line_sha(r):
            return recs, "changed"
        prev = r["sha256"]
        recs.append(r)
    if pos is None:
        return recs, "none" if not recs else "changed"
    n = pos["entries"]
    if len(recs) < n or (n and recs[n - 1]["sha256"] != pos["head"]):
        return recs, "changed"
    return recs, "intact" if recs else "none"


def _append_finding(eng: PathLike, kind: str, finding: Mapping[str, Any], now: datetime) -> Dict[str, Any]:
    from axoltek.agent.audit_anchor import _update
    from axoltek.guard.lock import FileLock
    p = findings_path(eng)
    p.parent.mkdir(parents=True, exist_ok=True)
    with FileLock(p.parent / "findings.lock", timeout=5.0):
        recs, state = read_findings(eng)
        if state == "changed":
            raise ChainDamaged("changed")
        if len(recs) >= MAX_LINES:
            raise ChainDamaged("full")
        rec: Dict[str, Any] = {"schema": LINE_SCHEMA, "seq": len(recs) + 1, "at": iso(now), "kind": kind,
                               "finding": dict(finding), "prev_sha256": recs[-1]["sha256"] if recs else GENESIS}
        rec["sha256"] = _line_sha(rec)
        body = "".join(json.dumps(r, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n"
                       for r in recs + [rec])
        _write_bytes(p, body.encode("utf-8"))
        _update(eng, ANCHOR_SECTION, FINDINGS_NAME, rec["seq"], rec["sha256"])
        return rec


# ------------------------------------------------------------------------------------- settings ---
def _defaults() -> Dict[str, Any]:
    try:
        return json.loads((DATA_DIR / "detector-defaults.json").read_text(encoding="utf-8"))
    except Exception:
        return {}


def rmm_catalogue() -> List[Dict[str, Any]]:
    try:
        doc = json.loads((DATA_DIR / "rmm-tools.json").read_text(encoding="utf-8"))
        return [t for t in doc.get("tools") or [] if isinstance(t, dict) and isinstance(t.get("id"), str)]
    except Exception:
        return []


def settings_view(eng: PathLike) -> Dict[str, Any]:
    """Effective settings (defaults overlaid with the person's saved, MAC-intact settings)."""
    d = _defaults()
    thr = {k: int(v.get("default")) for k, v in (d.get("thresholds") or {}).items()
           if isinstance(v, dict) and isinstance(v.get("default"), int)}
    cred = d.get("cred_age_days") or {}
    out: Dict[str, Any] = {"thresholds": thr, "sanctioned_rmm": [], "cred_age_days": int(cred.get("default", 90)),
                           "enabled": {det: True for det in DETECTORS}, "saved_by": None, "saved_at": None}
    doc = _read_signed(eng, _p(eng, "detect-settings.json"), SETTINGS_PREFIX, SETTINGS_SCHEMA)
    if doc is not None:
        for k, v in (doc.get("thresholds") or {}).items():
            if k in thr and isinstance(v, int) and not isinstance(v, bool):
                thr[k] = v
        known = {t["id"] for t in rmm_catalogue()}
        out["sanctioned_rmm"] = sorted(x for x in doc.get("sanctioned_rmm") or [] if x in known)
        if isinstance(doc.get("cred_age_days"), int):
            out["cred_age_days"] = doc["cred_age_days"]
        for det, on in (doc.get("enabled") or {}).items():
            if det in DETECTORS and isinstance(on, bool):
                out["enabled"][det] = on
        out["saved_by"], out["saved_at"] = doc.get("by"), doc.get("at")
    return out


def _detector_settings(eng: PathLike, view: Mapping[str, Any]) -> Dict[str, Any]:
    d = _defaults()
    th = dict(view["thresholds"])
    for k, v in (d.get("fixed") or {}).items():
        if isinstance(v, int):
            th.setdefault(k, v)
    edr_min = 30
    try:
        from axoltek.swarm import live_executor as le
        edr_min = int(le._settings(eng).get("edr_silent_minutes") or 30)
    except Exception:
        pass
    return {"thresholds": th, "sanctioned_rmm": list(view["sanctioned_rmm"]), "rmm_tools": rmm_catalogue(),
            "mfa_failure_codes": list(d.get("mfa_failure_codes") or []),
            "d5_allowed_actors": list(d.get("d5_allowed_actors") or []),
            "inventory": sources.inventory(eng), "driver_blocklist": sorted(blocklist(eng)),
            "edr_silent_minutes": edr_min, "attack": attack_map.class_map()}


def _real_name(by: Any) -> Optional[str]:
    try:
        from axoltek.trust.tickets import is_real_name
        name = " ".join(str(by or "").split())[:120]
        return name if is_real_name(name) else None
    except Exception:
        return None


def save_settings(eng: PathLike, *, thresholds: Mapping[str, int], sanctioned_rmm: List[str], cred_age_days: int,
                  enabled: Mapping[str, bool], by: str, confirm: bool, now: Any = None) -> Dict[str, Any]:
    n = utc(now)
    if confirm is not True:
        return {"ok": False, "error": "confirm_required"}
    name = _real_name(by)
    if name is None:
        return {"ok": False, "error": "not_real_name"}
    d = _defaults()
    ranges = d.get("thresholds") or {}
    if not isinstance(thresholds, Mapping) or not isinstance(enabled, Mapping) \
            or not isinstance(sanctioned_rmm, (list, tuple)):
        return {"ok": False, "error": "bad_value"}
    thr: Dict[str, int] = {}
    for k, v in thresholds.items():
        r = ranges.get(k)
        if not isinstance(r, dict) or isinstance(v, bool) or not isinstance(v, int) or not r["min"] <= v <= r["max"]:
            return {"ok": False, "error": "bad_value"}
        thr[k] = v
    known = {t["id"] for t in rmm_catalogue()}
    if len(sanctioned_rmm) > len(known) or any(not isinstance(x, str) or x not in known for x in sanctioned_rmm):
        return {"ok": False, "error": "bad_value"}
    cr = d.get("cred_age_days") or {"min": 30, "max": 365}
    if isinstance(cred_age_days, bool) or not isinstance(cred_age_days, int) \
            or not cr["min"] <= cred_age_days <= cr["max"]:
        return {"ok": False, "error": "bad_value"}
    en: Dict[str, bool] = {}
    for k, v in enabled.items():
        if k not in DETECTORS or not isinstance(v, bool):
            return {"ok": False, "error": "bad_value"}
        en[k] = v
    body = {"schema": SETTINGS_SCHEMA, "thresholds": thr, "sanctioned_rmm": sorted(set(sanctioned_rmm)),
            "cred_age_days": cred_age_days, "enabled": en, "by": name, "at": iso(n)}
    try:
        from axoltek.guard.lock import FileLock
        detect_dir(eng).mkdir(parents=True, exist_ok=True)
        with FileLock(detect_dir(eng) / "settings.lock", timeout=5.0):
            _write_signed(eng, _p(eng, "detect-settings.json"), SETTINGS_PREFIX, body)
    except Exception:
        return {"ok": False, "error": "io_error"}
    _audit(eng, "detect_settings_changed", {"by": name, "thresholds": sorted(thr), "sanctioned": len(body["sanctioned_rmm"]),
                                            "cred_age_days": cred_age_days,
                                            "disabled": sorted(k for k, v in en.items() if not v)}, n)
    return {"ok": True, "settings": settings_view(eng)}


# ------------------------------------------------------------------------------------ blocklist ---
def blocklist(eng: PathLike) -> set:
    doc = _read_signed(eng, _p(eng, "driver-blocklist.json"), BLOCKLIST_PREFIX, BLOCKLIST_SCHEMA)
    if doc is None:
        return set()
    return {h for h in doc.get("hashes") or [] if isinstance(h, str) and _HEX.fullmatch(h)}


def import_driver_blocklist(eng: PathLike, data: bytes, *, by: str, confirm: bool, now: Any = None) -> Dict[str, Any]:
    """The person's own list of driver fingerprints (SHA-256 or SHA-1, one per line; CSV cells are read one by one).
    A line with no fingerprint is ignored and counted. Axoltek ships no such list."""
    n = utc(now)
    if confirm is not True:
        return {"ok": False, "error": "confirm_required"}
    name = _real_name(by)
    if name is None:
        return {"ok": False, "error": "not_real_name"}
    if not isinstance(data, (bytes, bytearray)) or not data or len(data) > MAX_BLOCKLIST_BYTES:
        return {"ok": False, "error": "bad_value"}
    try:
        text = bytes(data).decode("utf-8-sig")
    except UnicodeDecodeError:
        return {"ok": False, "error": "bad_value"}
    found: List[str] = []
    ignored = 0
    for ln in text.splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        cells = [c.strip().strip('"').strip("'").lower() for c in re.split(r"[,;\t ]+", s)]
        hit = [c for c in cells if _HEX.fullmatch(c)]
        if hit:
            found.extend(hit)
        else:
            ignored += 1
    try:
        from axoltek.guard.lock import FileLock
        detect_dir(eng).mkdir(parents=True, exist_ok=True)
        with FileLock(detect_dir(eng) / "blocklist.lock", timeout=5.0):
            have = blocklist(eng)
            before = len(have)
            for h in found:
                if len(have) >= MAX_BLOCKLIST:
                    break
                have.add(h)
            added = len(have) - before
            body = {"schema": BLOCKLIST_SCHEMA, "hashes": sorted(have), "by": name, "at": iso(n)}
            _write_signed(eng, _p(eng, "driver-blocklist.json"), BLOCKLIST_PREFIX, body)
    except Exception:
        return {"ok": False, "error": "io_error"}
    _audit(eng, "detect_blocklist_imported", {"by": name, "added": added, "ignored": ignored, "total": len(have)}, n)
    return {"ok": True, "added": added, "ignored": ignored, "total": len(have)}


# ---------------------------------------------------------------------------------------- state ---
def _state(eng: PathLike) -> Dict[str, Any]:
    doc = _read_signed(eng, _p(eng, "detect-state.json"), STATE_PREFIX, STATE_SCHEMA)
    if doc is None:
        doc = {"schema": STATE_SCHEMA, "last_run_at": None, "last_tick_at": None, "inputs_token": None,
               "keys": {}, "per_detector": {}}
    doc.setdefault("keys", {})
    doc.setdefault("per_detector", {})
    if not isinstance(doc["keys"], dict):
        doc["keys"] = {}
    if not isinstance(doc["per_detector"], dict):
        doc["per_detector"] = {}
    return doc


def _save_state(eng: PathLike, st: Dict[str, Any], now: datetime) -> None:
    keys = st.get("keys") or {}
    if len(keys) > MAX_KEYS:
        newest = sorted(keys.items(), key=lambda kv: str(kv[1].get("updated_at") or ""))[-MAX_KEYS:]
        st["keys"] = dict(newest)
    for det, v in list((st.get("per_detector") or {}).items()):
        hist = [h for h in v.get("history") or [] if isinstance(h, str)
                and (parse_ts(h) or now) >= now - timedelta(hours=24)]
        v["history"] = hist[-500:]
    _write_signed(eng, _p(eng, "detect-state.json"), STATE_PREFIX, st)


def inputs_token(eng: PathLike) -> str:
    ids = [i["import_id"] for i in sources.event_imports(eng)]
    raw = "|".join(sorted(ids)) + "#" + sources.alerts_fingerprint(eng) + "#" + sources.heartbeats_fingerprint(eng)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def needs_run(eng: PathLike) -> Optional[str]:
    """The current inputs token when something arrived since the last completed run (new event imports, alert
    files or heartbeats), else None. Cheap: names, sizes and times only."""
    try:
        tok = inputs_token(eng)
        if not sources.event_imports(eng) and sources.alerts_fingerprint(eng) == sources.EMPTY_FP \
                and sources.heartbeats_fingerprint(eng) == "none":
            return None
        return None if _state(eng).get("inputs_token") == tok else tok
    except Exception:
        return None


# -------------------------------------------------------------------------------------- the run ---
def _detect_all(records, alerts, heartbeats, settings, now, enabled: Mapping[str, bool],
                only: Optional[Sequence[str]] = None) -> Tuple[List[Finding], List[str]]:
    from axoltek.detections.live import DETECTOR_FUNCS
    out: List[Finding] = []
    failed: List[str] = []
    for det in DETECTORS:
        if not enabled.get(det, True) or (only is not None and det not in only):
            continue
        try:
            out.extend(DETECTOR_FUNCS[det](records, alerts, heartbeats, settings, now))
        except Exception:
            failed.append(det)            # one detector's failure never stops the others
    return out, failed


def _plan_open(eng: PathLike, plan_id: Any, now: datetime) -> bool:
    if not isinstance(plan_id, str) or not plan_id:
        return False
    try:
        from axoltek.swarm import live_executor as le
        return le._plan_state(eng, plan_id, now)[0] in le._OPEN_PLAN_STATES
    except Exception:
        return True                        # unknown -> treat as still open (never a second plan by mistake)


def _digest(f: Finding) -> str:
    return hashlib.sha256(_canon({"ev": sorted(f.evidence_ids), "src": f.independent_sources,
                                  "t": sorted(f.to_dict()["targets"].items())})).hexdigest()[:16]


def _warroom():
    try:
        from axoltek.swarm import warroom
        return warroom
    except Exception:
        return None


def _active_defence_present(eng: PathLike) -> bool:
    try:
        from axoltek.swarm import session_seal
        return bool(session_seal.active_defence(eng).get("present"))
    except Exception:
        return False


def _plan_targets(f: Finding, incident_id: str) -> Dict[str, Any]:
    t: Dict[str, Any] = {}
    for k, v in f.targets.items():
        t[k] = list(v) if isinstance(v, tuple) else v
    try:
        from axoltek.swarm import live_executor as le
        if any(v in ("network.isolate_host",) for v in le.PLAYBOOKS.get(f.detection_class, ())):
            t.setdefault("ttl_minutes", le.DEFAULT_TTL_MIN)
    except Exception:
        pass
    t["incident_id"] = incident_id
    return t


def _process(eng: PathLike, findings: Sequence[Finding], *, run_id: str, now: datetime,
             st: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {"ok": True, "findings": [], "plans": [], "advice": [], "watching": [], "refused": [],
                           "detectors": []}
    wr = _warroom()
    try:
        from axoltek.swarm import live_executor as le
        playbooks = le.PLAYBOOKS
    except Exception:
        le, playbooks = None, {}
    ad_present = None
    for f in sorted(findings, key=lambda x: (x.first_seen, x.correlation_key)):
        prev = st["keys"].get(f.correlation_key) if isinstance(st["keys"].get(f.correlation_key), dict) else None
        same_episode = False
        if prev is not None:
            upd = parse_ts(prev.get("updated_at"))
            same_episode = (upd is not None and now - upd < DEDUPE) or _plan_open(eng, prev.get("plan_id"), now)
        dig = _digest(f)
        if same_episode:
            f = replace(f, finding_id=str(prev.get("finding_id") or f.finding_id))
            if prev.get("digest") == dig:
                continue                                   # nothing new about this one
            kind = "update"
        else:
            kind = "finding"
        fd = f.to_dict()
        try:
            _append_finding(eng, kind, fd, now)
        except ChainDamaged as exc:
            out["ok"] = False
            out["error"] = "chain_damaged" if str(exc) != "full" else "chain_full"
            return out
        entry = {"finding_id": f.finding_id, "detector": f.detector, "detection_class": f.detection_class,
                 "digest": dig, "updated_at": iso(now), "first_seen": f.first_seen,
                 "incident_id": (prev or {}).get("incident_id") if same_episode else None,
                 "plan_id": (prev or {}).get("plan_id") if same_episode else None}
        st["keys"][f.correlation_key] = entry
        pd = st["per_detector"].setdefault(f.detector, {"history": [], "last_finding_at": None})
        pd.setdefault("history", []).append(iso(now))
        pd["last_finding_at"] = iso(now)
        out["findings"].append(f.finding_id)
        if f.detector not in out["detectors"]:
            out["detectors"].append(f.detector)
        plan_id: Optional[str] = None
        plan_error: Optional[str] = None
        inc: Optional[str] = None
        if wr is None:
            out["refused"].append({"detection_class": f.detection_class, "error": "warroom_unavailable"})
        else:
            try:
                res = wr.ensure_incident(eng, correlation_key=f.correlation_key, detection_class=f.detection_class,
                                         opened_by=f"detector:{f.detector}", opened_by_kind="detector", now=now)
            except Exception:
                res = {"ok": False, "error": "io_error"}
            if res.get("ok") and isinstance(res.get("incident_id"), str):
                inc = res["incident_id"]
                entry["incident_id"] = inc
            else:
                out["refused"].append({"detection_class": f.detection_class,
                                       "error": str(res.get("error") or "io_error")[:40]})
        wants_plan = (not f.advice_only and f.independent_sources >= 2 and f.detection_class in playbooks
                      and inc is not None and le is not None and not _plan_open(eng, entry.get("plan_id"), now))
        if wants_plan:
            if ad_present is None:
                ad_present = _active_defence_present(eng)
            wants_plan = ad_present
        if wants_plan:
            try:
                res = le.propose_plan(eng, response_id="", detection_class=f.detection_class,
                                      targets=_plan_targets(f, inc), source_event_ids=list(f.evidence_ids[:20]),
                                      run_id=run_id, now=now)
            except Exception:
                res = {"ok": False, "error": "io_error"}
            if res.get("ok") and isinstance(res.get("plan_id"), str):
                plan_id = res["plan_id"]
                entry["plan_id"] = plan_id
                out["plans"].append(plan_id)
                try:
                    wr.link_plan(eng, inc, plan_id, now=now)
                except Exception:
                    pass
            else:
                plan_error = str(res.get("error") or "io_error")[:60]
                out["refused"].append({"detection_class": f.detection_class, "error": plan_error})
        if plan_id is None:
            if f.advice_only or f.detection_class not in playbooks:
                out["advice"].append(f.finding_id)
            else:
                out["watching"].append(f.finding_id)
        if wr is not None and inc is not None:
            try:
                wr.post_detection(eng, inc, fd, plan_id=plan_id, plan_error=plan_error, now=now)
            except Exception:
                out["refused"].append({"detection_class": f.detection_class, "error": "post_failed"})
        _audit(eng, "detect_finding", {"finding_id": f.finding_id, "detector": f.detector,
                                       "detection_class": f.detection_class,
                                       "independent_sources": f.independent_sources, "plan_id": plan_id}, now)
    return out


def run(eng: PathLike, *, run_id: str, import_ids: Optional[List[str]] = None, now: Any = None) -> Dict[str, Any]:
    """Run D1-D9 over imported records + signed alerts + heartbeats (contract 3.7). Never raises."""
    n = utc(now).replace(microsecond=0)
    rid = re.sub(r"[^A-Za-z0-9._:-]", "", str(run_id or ""))[:80] or ("DR-" + secrets.token_hex(4))
    try:
        from axoltek.guard.lock import FileLock
        detect_dir(eng).mkdir(parents=True, exist_ok=True)
        with FileLock(detect_dir(eng) / "run.lock", timeout=10.0):
            tok = inputs_token(eng)
            recs, _used = sources.records(eng, import_ids)
            al = sources.alerts(eng, n)
            hb, _hb_state = sources.heartbeats(eng)
            view = settings_view(eng)
            found, failed = _detect_all(recs, al, hb, _detector_settings(eng, view), n, view["enabled"])
            st = _state(eng)
            out = _process(eng, found, run_id=rid, now=n, st=st)
            st["last_run_at"] = iso(n)
            if out.get("ok") and import_ids is None:
                st["inputs_token"] = tok
            _save_state(eng, st, n)
    except Exception:
        return {"ok": False, "error": "io_error", "findings": [], "plans": [], "advice": [], "watching": [],
                "refused": []}
    if failed:
        out["failed_detectors"] = failed
    _audit(eng, "detect_run", {"run_id": rid, "findings": len(out["findings"]), "plans": len(out["plans"]),
                               "advice": len(out["advice"]), "watching": len(out["watching"]),
                               "refused": len(out["refused"]), "failed": failed}, n)
    return out


def tick(eng: PathLike, *, now: Any = None) -> Dict[str, Any]:
    """The time-based part (D7 / D9 heartbeat silence) and the alert-based D9. At most once per 60 seconds."""
    n = utc(now).replace(microsecond=0)
    try:
        st = _state(eng)
        last = parse_ts(st.get("last_tick_at"))
        if last is not None and timedelta(0) <= n - last < TICK_GAP:
            return {"ok": True, "skipped": True, "findings": [], "plans": [], "advice": [], "watching": [],
                    "refused": []}
        from axoltek.guard.lock import FileLock
        detect_dir(eng).mkdir(parents=True, exist_ok=True)
        with FileLock(detect_dir(eng) / "run.lock", timeout=10.0):
            al = sources.alerts(eng, n)
            hb, _s = sources.heartbeats(eng)
            view = settings_view(eng)
            found, _failed = _detect_all([], al, hb, _detector_settings(eng, view), n, view["enabled"],
                                         only=("D7", "D9"))
            st = _state(eng)
            out = _process(eng, found, run_id="tick-" + n.strftime("%Y%m%dT%H%M%S"), now=n, st=st)
            st["last_tick_at"] = iso(n)
            _save_state(eng, st, n)
        return out
    except Exception:
        return {"ok": False, "error": "io_error", "findings": [], "plans": [], "advice": [], "watching": [],
                "refused": []}


def status(eng: PathLike) -> Dict[str, Any]:
    """What the Detectors panel shows. Read-only, never raises."""
    try:
        st = _state(eng)
        cov = sources.coverage(eng)
        view = settings_view(eng)
        now = utc()
        per: Dict[str, Any] = {}
        for det in DETECTORS:
            pd = st["per_detector"].get(det) or {}
            hist = [h for h in pd.get("history") or [] if (parse_ts(h) or now - DEDUPE * 2) >= now - DEDUPE]
            need, key = INPUTS[det]
            present = any(cov.get(x) for x in need) if det in ("D7", "D9") else all(cov.get(x) for x in need)
            per[det] = {"findings_24h": len(hist), "last_finding_at": pd.get("last_finding_at"),
                        "inputs_present": bool(present), "inputs_missing_key": None if present else key,
                        "enabled": bool(view["enabled"].get(det, True))}
        _lines, chain = read_findings(eng)
        return {"ok": True, "last_run_at": st.get("last_run_at"), "per_detector": per, "settings": view,
                "coverage": cov, "blocklist_total": len(blocklist(eng)), "chain": chain,
                "rmm_tools": [{"id": t["id"], "label": str(t.get("label") or t["id"])[:60]} for t in rmm_catalogue()]}
    except Exception:
        return {"ok": False, "error": "io_error"}
