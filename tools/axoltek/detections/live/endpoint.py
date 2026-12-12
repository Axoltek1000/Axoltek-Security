# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Endpoint detectors D6 (unapproved remote-control tools) and D7 (silent security tools, risky drivers)
(docs/dev/MILESTONE3-WAVE-DE-CONTRACT.md 5.1). Pure functions. ``host_ip`` comes only from Axoltek's own inventory
(exact host-name match, in scope) or a signed alert's machine id, never from log text or a heartbeat's own
self-reported address."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from axoltek.detections.live.base import (
    Finding, build, events, field_of, host_ip_for, lower, make_signal, parse_ts, truthy, validate_target,
    with_alerts)

Rec = Mapping[str, Any]
TR = Tuple[datetime, Rec]

USER_WRITABLE = ("\\users\\", "\\temp\\", "\\programdata\\", "\\appdata\\", "/tmp/")
_HASH = re.compile(r"(?:sha256|sha1)=([0-9a-f]{64}|[0-9a-f]{40})", re.I)
_KERNEL_TYPES = ("kernel mode driver", "kernel driver", "0x1", "1", "file system driver", "0x2", "2")


def record_source(r: Rec) -> Optional[str]:
    """Signal source of one imported Windows record (System-channel events become ``evtx_system``)."""
    s = r.get("source")
    if s in ("sysmon", "evtx_security"):
        return str(s)
    if s == "evtx":
        ch = lower(field_of(r, "Channel"))
        return "evtx_system" if ch == "system" else None
    return None


def _eid(r: Rec) -> Optional[str]:
    v = r.get("_eid")
    return v if isinstance(v, str) else None


def _sig(source: str, family: str, items: Sequence[TR]):
    return make_signal(source, family, [(t, _eid(r)) for t, r in items])


_EXE_END = re.compile(r"\.(?:exe|com|scr|sys|dll|bat|cmd|ps1)(?=\s|$)")


def image_path(path: Any) -> str:
    """The program path of a Windows image / service ``ImagePath`` value, lower-cased: surrounding quotes and any
    arguments removed (``"C:\\Program Files\\X\\x.exe" --service`` -> ``c:\\program files\\x\\x.exe``)."""
    p = lower(path, 400).replace("/", "\\").strip()
    if p.startswith('"'):
        end = p.find('"', 1)
        return p[1:end] if end > 0 else p[1:]
    m = _EXE_END.search(p)
    if m:
        return p[:m.end()]
    return p


def _base(path: Any) -> str:
    return image_path(path).rsplit("\\", 1)[-1]


def _host(r: Rec) -> str:
    return lower(r.get("host") or field_of(r, "Computer"), 255)


def _attack(settings: Mapping[str, Any]) -> Mapping[str, Tuple[str, ...]]:
    return settings.get("attack") or {}


def _catalogue(settings: Mapping[str, Any]) -> List[Dict[str, Any]]:
    sanctioned = {lower(s) for s in settings.get("sanctioned_rmm") or ()}
    out = []
    for t in settings.get("rmm_tools") or ():
        if not isinstance(t, Mapping) or lower(t.get("id")) in sanctioned:
            continue
        out.append({"id": lower(t.get("id"), 40), "names": {lower(n) for n in t.get("names") or ()},
                    "services": {lower(n) for n in t.get("services") or ()}})
    return out


def _tool_of_names(names: Sequence[str], cat: Sequence[Mapping[str, Any]]) -> Optional[str]:
    for t in cat:
        if any(n and n in t["names"] for n in names):
            return t["id"]
    return None


def _service_install(records: Sequence[Rec]) -> List[TR]:
    return [(t, r) for t, r in events(records, actions=("service_install",)) if record_source(r)]


# ------------------------------------------------------------------------------------------ D6 ---
def d6(records, alerts, heartbeats, settings, now) -> List[Finding]:
    cat = _catalogue(settings)
    if not cat:
        return []
    inv = settings.get("inventory") or {}
    per: Dict[Tuple[str, str], Dict[str, List[TR]]] = defaultdict(lambda: defaultdict(list))
    # (host, image base name) -> tool, so the network leg also counts for a renamed binary that was recognised
    # through its OriginalFileName (or a service whose name matched).
    images: Dict[Tuple[str, str], str] = {}
    for t, r in events(records, source="sysmon", actions=("process_create",)):
        names = [_base(field_of(r, "Image") or r.get("target")), lower(field_of(r, "OriginalFileName"))]
        tool = _tool_of_names(names, cat)
        if tool and _host(r):
            per[(_host(r), tool)]["rmm_process"].append((t, r))
            if names[0]:
                images.setdefault((_host(r), names[0]), tool)
    for t, r in _service_install(records):
        svc = lower(field_of(r, "ServiceName"))
        img = _base(field_of(r, "ImagePath") or field_of(r, "ServiceFileName"))
        tool = _tool_of_names([img], cat) or next((x["id"] for x in cat if svc and any(
            s and s in svc for s in x["services"])), None)
        if tool and _host(r):
            per[(_host(r), tool)]["rmm_service"].append((t, r))
            if img:
                images.setdefault((_host(r), img), tool)
    for t, r in events(records, source="sysmon", actions=("network_connection",)):
        h = _host(r)
        img = _base(field_of(r, "Image"))
        tool = _tool_of_names([img], cat) or images.get((h, img))
        if tool and (h, tool) in per:
            per[(h, tool)]["rmm_network"].append((t, r))
    hosts_per_tool: Dict[str, int] = defaultdict(int)
    for (h, tool) in per:
        hosts_per_tool[tool] += 1
    out: List[Finding] = []
    for (h, tool), fams in sorted(per.items()):
        sigs = []
        for fam in ("rmm_process", "rmm_service", "rmm_network"):
            by_src: Dict[str, List[TR]] = defaultdict(list)
            for t, r in fams.get(fam, []):
                by_src[record_source(r) or "sysmon"].append((t, r))
            for src, xs in sorted(by_src.items()):
                sigs.append(_sig(src, fam, xs))
        ip = host_ip_for(h, inv)
        targets = {"host_ip": ip} if ip else {}
        f = build("rmm_unsanctioned", primary=ip or h, signals=sigs, targets=targets,
                  facts={"tool": tool, "hosts": hosts_per_tool[tool]}, attack=_attack(settings))
        if f is not None:
            out.append(with_alerts(f, alerts, [x for x in (ip, h) if x]))
    return out


# ------------------------------------------------------------------------------------------ D7 ---
def _hb_id(s: Mapping[str, Any]) -> str:
    raw = f"{s.get('kind')}|{s.get('source')}|{s.get('subject')}"
    return "hb:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def silent_sensors(heartbeats: Sequence[Mapping[str, Any]], kind: str, minutes: int, now: datetime
                   ) -> List[Tuple[Mapping[str, Any], datetime, int]]:
    """Sensors of ``kind`` seen before (>= 2 heartbeats) whose newest heartbeat is older than ``minutes``."""
    out = []
    for s in heartbeats or ():
        if not isinstance(s, Mapping) or s.get("kind") != kind:
            continue
        last = parse_ts(s.get("last_seen"))
        first = parse_ts(s.get("first_seen"))
        cnt = s.get("count")
        seen_before = (isinstance(cnt, int) and not isinstance(cnt, bool) and cnt >= 2) or (
            first is not None and last is not None and last > first)
        if last is None or not seen_before or last > now:
            continue
        silent = int((now - last).total_seconds() // 60)
        if silent >= minutes:
            out.append((s, last, silent))
    return out


def _hashes(r: Rec) -> Set[str]:
    return {m.lower() for m in _HASH.findall(str(field_of(r, "Hashes") or ""))}


def d7(records, alerts, heartbeats, settings, now) -> List[Finding]:
    inv = settings.get("inventory") or {}
    silent_min = settings.get("edr_silent_minutes") if isinstance(settings.get("edr_silent_minutes"), int) else 30
    block = {lower(h) for h in settings.get("driver_blocklist") or ()}
    attack = _attack(settings)
    out: List[Finding] = []
    win_recs = [(t, r) for t, r in events(records) if record_source(r)]
    silent_hosts: Dict[str, Tuple[Mapping[str, Any], datetime, int]] = {}
    for s, last, minutes in silent_sensors(heartbeats, "edr_heartbeat", max(1, int(silent_min)), now):
        subj = lower(s.get("subject"), 255)
        # host_ip only from Axoltek's own inventory (contract 5.1). The heartbeat's self-reported subject_ip is
        # never a target and never widens the "host still active" match: otherwise whoever sends heartbeats could
        # choose which internal host gets proposed for isolation.
        ip = host_ip_for(subj, inv)
        silent_hosts[subj] = (s, last, minutes)
        hb_sig = make_signal("heartbeat", "heartbeat_silence", [(last, _hb_id(s))])
        act: Dict[str, List[TR]] = defaultdict(list)
        for t, r in win_recs:
            if t > last and (_host(r) == subj or (ip and lower(r.get("src_ip")) == ip)):
                act[record_source(r) or "sysmon"].append((t, r))
        sigs = [hb_sig] + [_sig(src, "host_still_active", xs) for src, xs in sorted(act.items())]
        machine = None
        for a in alerts:
            m = (a.get("params") or {}).get("machine_id")
            keys = {lower(v) for v in (a.get("targets") or {}).values() if isinstance(v, str)}
            if m and (subj in keys or (ip and ip in keys)):
                machine = validate_target("machine_id", m)
                if machine:
                    break
        cls = "edr_heartbeat_lost" if machine else "edr_silent_host"
        targets: Dict[str, Any] = {}
        if machine:
            targets["machine_id"] = machine
        if ip:
            targets["host_ip"] = ip
        f = build(cls, primary=machine or ip or subj, signals=sigs, targets=targets,
                  facts={"minutes_silent": minutes}, attack=attack)
        if f is not None:
            out.append(with_alerts(f, alerts, [x for x in (machine, ip, subj) if x]))
    # bring-your-own-vulnerable-driver: a risky driver load and / or a kernel-driver service from a user folder
    per: Dict[str, Dict[str, List[TR]]] = defaultdict(lambda: defaultdict(list))
    for t, r in events(records, source="sysmon", actions=("driver_load",)):
        unsigned = not truthy(field_of(r, "Signed")) or lower(field_of(r, "SignatureStatus")) != "valid"
        if (unsigned or (_hashes(r) & block)) and _host(r):
            per[_host(r)]["driver_load"].append((t, r))
    for t, r in _service_install(records):
        stype = lower(field_of(r, "ServiceType"))
        path = lower(field_of(r, "ImagePath") or field_of(r, "ServiceFileName"), 400).replace("/", "\\")
        if stype in _KERNEL_TYPES and any(u in path for u in USER_WRITABLE) and _host(r):
            per[_host(r)]["driver_service"].append((t, r))
    for h, fams in sorted(per.items()):
        sigs = []
        for fam in ("driver_load", "driver_service"):
            by_src: Dict[str, List[TR]] = defaultdict(list)
            for t, r in fams.get(fam, []):
                by_src[record_source(r) or "sysmon"].append((t, r))
            for src, xs in sorted(by_src.items()):
                sigs.append(_sig(src, fam, xs))
        if h in silent_hosts:
            s, last, _m = silent_hosts[h]
            sigs.append(make_signal("heartbeat", "heartbeat_silence", [(last, _hb_id(s))]))
        ip = host_ip_for(h, inv)
        drivers = len({_base(field_of(r, "ImageLoaded") or field_of(r, "ImagePath") or field_of(r, "ServiceFileName"))
                       for xs in fams.values() for _t, r in xs})
        f = build("byovd_driver_load", primary=ip or h, signals=sigs, targets={"host_ip": ip} if ip else {},
                  facts={"drivers": drivers}, attack=attack)
        if f is not None:
            out.append(with_alerts(f, alerts, [x for x in (ip, h) if x]))
    return out


DETECTORS = {"D6": d6, "D7": d7}
