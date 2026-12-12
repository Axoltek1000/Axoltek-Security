# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Inputs of the live detectors (docs/dev/MILESTONE3-WAVE-DE-CONTRACT.md 5.1): imported event records, signed alerts
and heartbeats. Read-only. Every value is treated as hostile data:

* imported records keep their normalised fields and get an evidence id ``<import id>:<line>``;
* signed alerts keep ONLY the structured fields ``id``, ``source`` (as a registered detector id), ``type``/``kind``,
  ``severity``, ``src_ip``, ``target.{hostname, ip, id, role}``, ``containment.params`` and ``received_at``. The
  free-text ``detail`` is never read. Alerts from a source that is not a registered detector product, or that names
  a language model, are dropped;
* heartbeats are read only when their MAC (written by the alert service) is intact; a damaged file reads as absent.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from axoltek.detections.live.base import lower, parse_ts, validate_target

PathLike = Union[str, Path]
HEARTBEATS_SCHEMA = "axoltek.alerts.heartbeats/1"
HEARTBEATS_PREFIX = b"heartbeats|"
MAX_RECORDS = 200_000
ALERT_LOOKBACK = timedelta(hours=24)
_ALERT_ID = re.compile(r"^[A-Za-z0-9._:-]{1,80}$")
_KIND = re.compile(r"^[a-z0-9_]{1,60}$")
_ALERT_PARAM_NAMES = ("user", "method_ids", "added_since", "rule_ids", "grant_id", "object_id", "account_id",
                      "user_name", "access_key_id", "machine_id", "host_ip", "ip", "vpn_user")
#: Import kinds whose records the detectors read, and the input group each one counts for (status coverage).
EVENT_KINDS = ("evtx-xml", "evtx-json", "entra-signins", "m365-ual", "cloudtrail", "azure-activity")


def mac_ok(eng: PathLike, prefix: bytes, doc: Mapping[str, Any]) -> bool:
    try:
        from axoltek.alerting.approvals import _service_key
        from axoltek.trust.keys import canonical_json
        mac = doc.get("mac")
        if not isinstance(mac, str):
            return False
        body = {k: v for k, v in doc.items() if k != "mac"}
        want = hmac.new(_service_key(eng), prefix + canonical_json(body), hashlib.sha256).hexdigest()
        return hmac.compare_digest(want, mac)
    except Exception:
        return False


def mac_of(eng: PathLike, prefix: bytes, body: Mapping[str, Any]) -> str:
    from axoltek.alerting.approvals import _service_key
    from axoltek.trust.keys import canonical_json
    return hmac.new(_service_key(eng), prefix + canonical_json(dict(body)), hashlib.sha256).hexdigest()


# --------------------------------------------------------------------------------------- records ---
def event_imports(eng: PathLike) -> List[Dict[str, Any]]:
    """The ``ok`` event-family imports (newest last)."""
    try:
        from axoltek.swarm.ingest import list_imports
        items = list(reversed(list_imports(eng).get("items") or []))
    except Exception:
        return []
    return [i for i in items if i.get("family") == "events" and i.get("status") == "ok"
            and isinstance(i.get("import_id"), str)]


def records(eng: PathLike, import_ids: Optional[Sequence[str]] = None,
            limit: int = MAX_RECORDS) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Event records of the selected imports, each with ``_eid`` = ``<import id>:<line>`` and ``_kind``."""
    from axoltek.swarm.ingest import load_records
    out: List[Dict[str, Any]] = []
    used: List[str] = []
    for item in event_imports(eng):
        iid = item["import_id"]
        if import_ids is not None and iid not in import_ids:
            continue
        recs, ids = load_records(eng, "events", import_ids=[iid], limit=max(0, limit - len(out)))
        if not ids:
            continue
        used.append(iid)
        for n, r in enumerate(recs, start=1):
            r = dict(r)
            r["_eid"] = f"{iid}:{n}"
            r["_kind"] = str(item.get("kind") or "")
            out.append(r)
        if len(out) >= limit:
            break
    return out, used


# ---------------------------------------------------------------------------------------- alerts ---
def _scope(eng: PathLike) -> Dict[str, Any]:
    """The engagement scope, or ``{}`` when it is missing, unreadable or fails ``data/scope.schema.json`` (Wave E
    7.3). An empty scope counts no alert source and no inventory host as in scope (fail closed)."""
    try:
        from axoltek.swarm.live_executor import _scope_state
        return _scope_state(eng)[0]
    except Exception:
        return {}


def clean_alert(ev: Mapping[str, Any], scope: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """The structured part of one signed alert, or None when it must not count (5.1)."""
    try:
        from axoltek.response import governance as gov
    except Exception:
        return None
    if not isinstance(ev, Mapping) or ev.get("event_class") != "siem_alert" or ev.get("decoy_id"):
        return None
    src = str(ev.get("source") or "").strip().lower()
    if not src or gov.llm_model_tag(src) or gov.llm_origin(ev.get("origin")) or not gov.is_detector_source(src, scope):
        return None
    aid = ev.get("id")
    if not isinstance(aid, str) or not _ALERT_ID.fullmatch(aid):
        return None
    kind = lower(ev.get("type") or ev.get("kind"), 60)
    if not _KIND.fullmatch(kind or ""):
        return None
    at = parse_ts(ev.get("received_at"))
    if at is None:
        return None
    det = re.sub(r"[^a-z0-9._-]", "-", gov.detector_id(src))[:60]
    targets: Dict[str, str] = {}
    tgt = ev.get("target") if isinstance(ev.get("target"), Mapping) else {}
    for src_k, dst in (("hostname", "host_name"), ("ip", "host_ip"), ("id", "machine_id"), ("role", "host_role")):
        v = tgt.get(src_k)
        if isinstance(v, str) and 0 < len(v.strip()) <= 200:
            targets[dst] = v.strip()
    sip = ev.get("src_ip")
    if isinstance(sip, str) and sip.strip():
        try:
            targets["ip"] = str(ipaddress.ip_address(sip.strip()))
        except ValueError:
            pass
    params: Dict[str, Any] = {}
    cont = ev.get("containment") if isinstance(ev.get("containment"), Mapping) else {}
    raw = cont.get("params") if isinstance(cont.get("params"), Mapping) else {}
    for k in _ALERT_PARAM_NAMES:
        if k in raw:
            v = validate_target(k, raw[k])
            if v is not None:
                params[k] = v
                if isinstance(v, str):
                    targets.setdefault(k, v)
    sev = lower(ev.get("severity"), 20)
    return {"id": aid, "detector": det, "kind": kind, "severity": sev if sev in ("low", "medium", "high", "critical")
            else "", "received_at": ev.get("received_at"), "targets": targets, "params": params}


def alerts(eng: PathLike, now: datetime) -> List[Dict[str, Any]]:
    """Signed alerts of the last 24 hours from registered detector products (structured fields only)."""
    scope = _scope(eng)
    d = Path(eng) / "alerts"
    out: List[Dict[str, Any]] = []
    try:
        files = sorted(f for f in d.iterdir() if re.fullmatch(r"events-\d{8}\.jsonl", f.name)) if d.is_dir() else []
    except OSError:
        return out
    for f in files[-3:]:
        try:
            if f.stat().st_size > 64 * 1024 * 1024:
                continue
            lines = f.read_text(encoding="utf-8").splitlines()[-5000:]
        except OSError:
            continue
        for ln in lines:
            try:
                ev = json.loads(ln)
            except (ValueError, RecursionError):
                continue
            a = clean_alert(ev, scope) if isinstance(ev, dict) else None
            if a is None:
                continue
            at = parse_ts(a["received_at"])
            if at is None or at > now + timedelta(minutes=5) or now - at > ALERT_LOOKBACK:
                continue
            out.append(a)
    return out


def alerts_fingerprint(eng: PathLike) -> str:
    """Names, sizes and times of the alert files (cheap 'did anything arrive' check)."""
    d = Path(eng) / "alerts"
    parts = []
    try:
        for f in sorted(d.iterdir()) if d.is_dir() else []:
            if re.fullmatch(r"events-\d{8}\.jsonl", f.name):
                st = f.stat()
                parts.append(f"{f.name}:{st.st_size}:{int(st.st_mtime)}")
    except OSError:
        pass
    return hashlib.sha256("|".join(parts[-3:]).encode("utf-8")).hexdigest()[:16]


# ------------------------------------------------------------------------------------ heartbeats ---
def heartbeats_path(eng: PathLike) -> Path:
    return Path(eng) / "alerts" / "state" / "heartbeats.json"


def heartbeats(eng: PathLike) -> Tuple[List[Dict[str, Any]], str]:
    """``(sensors, state)``; state ``ok`` | ``absent`` | ``damaged`` (a damaged file reads as no sensors)."""
    p = heartbeats_path(eng)
    if not p.is_file():
        return [], "absent"
    try:
        if p.stat().st_size > 4 * 1024 * 1024:
            return [], "damaged"
        doc = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return [], "damaged"
    if not isinstance(doc, dict) or doc.get("schema") != HEARTBEATS_SCHEMA or not mac_ok(eng, HEARTBEATS_PREFIX, doc):
        return [], "damaged"
    out = []
    for s in (doc.get("sensors") or [])[:2000]:
        if not isinstance(s, dict) or s.get("kind") not in ("edr_heartbeat", "edge_heartbeat"):
            continue
        subj = s.get("subject")
        if not isinstance(subj, str) or not subj.strip() or len(subj) > 255:
            continue
        out.append({"kind": s["kind"], "source": lower(s.get("source"), 60), "subject": subj.strip(),
                    "subject_ip": s.get("subject_ip") if isinstance(s.get("subject_ip"), str) else None,
                    "first_seen": s.get("first_seen"), "last_seen": s.get("last_seen"),
                    "count": s.get("count") if isinstance(s.get("count"), int) else 0})
    return out, "ok"


def heartbeats_fingerprint(eng: PathLike) -> str:
    try:
        st = heartbeats_path(eng).stat()
        return f"{st.st_size}:{int(st.st_mtime)}"
    except OSError:
        return "none"


# ------------------------------------------------------------------------------------- inventory ---
def _in_scope(ip: str, scope: Mapping[str, Any]) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False

    def nets(key: str) -> List[Any]:
        out = []
        for c in scope.get(key) or []:
            try:
                out.append(ipaddress.ip_network(str(c), strict=False))
            except ValueError:
                continue
        return out
    if any(a in n for n in nets("outOfScope")):
        return False
    hosts = {str(h).strip().lower() for h in scope.get("inScopeHosts") or [] if isinstance(h, str)}
    return any(a in n for n in nets("inScopeCidrs")) or ip in hosts


def inventory(eng: PathLike) -> Dict[str, str]:
    """``{host name lower: internal address}`` from Axoltek's own inventory, in scope only."""
    scope = _scope(eng)
    try:
        from axoltek.intel.inventory_products import load_inventory
        hosts = load_inventory(eng)
    except Exception:
        return {}
    out: Dict[str, str] = {}
    for h in hosts[:20000]:
        ip = h.get("ip")
        name = h.get("hostname") or h.get("name")
        if not isinstance(ip, str) or not isinstance(name, str) or not name.strip():
            continue
        ipv = validate_target("host_ip", ip)
        if ipv is None or not _in_scope(ipv, scope):
            continue
        out.setdefault(name.strip().lower()[:255], ipv)
    return out


def coverage(eng: PathLike) -> Dict[str, bool]:
    """Which input groups are present (for the Detectors panel)."""
    kinds = {str(i.get("kind")) for i in event_imports(eng)}
    hb, state = heartbeats(eng)
    return {"entra-signins": "entra-signins" in kinds, "m365-ual": "m365-ual" in kinds,
            "cloudtrail": "cloudtrail" in kinds, "evtx": bool(kinds & {"evtx-xml", "evtx-json"}),
            "sysmon": bool(kinds & {"evtx-xml", "evtx-json"}),
            "heartbeats": state == "ok" and bool(hb),
            "edge_alerts": any(s.get("kind") == "edge_heartbeat" for s in hb) or alerts_fingerprint(eng) != EMPTY_FP}


EMPTY_FP = hashlib.sha256(b"").hexdigest()[:16]
