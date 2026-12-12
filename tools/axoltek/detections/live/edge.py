# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Edge detector D9: the network gate went silent, changed its settings, or a new VPN account was used at once
(docs/dev/MILESTONE3-WAVE-DE-CONTRACT.md 5.1 / 5.2). Pure function over heartbeats and signed alerts (structured
fields only). Silence and a settings change are advice only: no fixed step can "check the hinges"."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, List, Mapping, Optional, Tuple

from axoltek.detections.live.base import (
    Finding, build, host_ip_for, lower, make_signal, parse_ts, validate_target, with_alerts)
from axoltek.detections.live.endpoint import _hb_id, silent_sensors


def _alert_items(alerts, kind: str) -> List[Tuple[datetime, Mapping[str, Any]]]:
    out = []
    for a in alerts or ():
        if a.get("kind") != kind:
            continue
        t = parse_ts(a.get("received_at"))
        if t is not None:
            out.append((t, a))
    out.sort(key=lambda x: x[0])
    return out


def _subject(a: Mapping[str, Any]) -> str:
    tg = a.get("targets") or {}
    for k in ("host_name", "host_ip", "ip"):
        v = tg.get(k)
        if isinstance(v, str) and v:
            return lower(v)
    return "detector-" + lower(a.get("detector"), 60)


def _device_target(subject: Any, inv: Mapping[str, str], alert_targets: Optional[Mapping[str, Any]] = None
                   ) -> Dict[str, Any]:
    """Which network gate device an ADVICE card is about, so the person knows what to go and check: the inventory
    address of the subject's host name, else the subject itself when it is a valid internal address, else a signed
    alert's structured ``host_ip``. Advice cards never become plans, so this is display only."""
    ip = host_ip_for(subject, inv) or validate_target("host_ip", lower(subject, 64) or None)
    if not ip and alert_targets:
        ip = validate_target("host_ip", alert_targets.get("host_ip"))
    return {"host_ip": ip} if ip else {}


def d9(records, alerts, heartbeats, settings, now) -> List[Finding]:
    th = settings.get("thresholds") or {}
    silent_min = th.get("d9_silent_min", 30) if isinstance(th.get("d9_silent_min"), int) else 30
    attack = settings.get("attack") or {}
    inv = settings.get("inventory") or {}
    out: List[Finding] = []
    for s, last, minutes in silent_sensors(heartbeats, "edge_heartbeat", max(1, silent_min), now):
        subj = lower(s.get("subject"), 255)
        f = build("edge_log_silence", primary=subj,
                  signals=[make_signal("heartbeat", "edge_silence", [(last, _hb_id(s))])],
                  targets=_device_target(subj, inv), facts={"minutes_silent": minutes}, attack=attack)
        if f is not None:
            out.append(f)
    changes: Dict[str, List[Tuple[datetime, Mapping[str, Any]]]] = defaultdict(list)
    for t, a in _alert_items(alerts, "edge_config_change"):
        changes[_subject(a)].append((t, a))
    for subj, items in sorted(changes.items()):
        by_src: Dict[str, list] = defaultdict(list)
        for t, a in items:
            by_src[f"siem:{a['detector']}"].append((t, a.get("id")))
        sigs = [make_signal(src, "edge_change", xs) for src, xs in sorted(by_src.items())]
        tg: Dict[str, Any] = {}
        for _t, a in items:
            tg = _device_target(subj, inv, a.get("targets") if isinstance(a.get("targets"), Mapping) else None)
            if tg:
                break
        f = build("edge_config_change", primary=subj, signals=sigs, targets=tg, facts={"count": len(items)},
                  attack=attack)
        if f is not None:
            out.append(f)
    accounts: Dict[str, List[Tuple[datetime, Mapping[str, Any]]]] = defaultdict(list)
    for t, a in _alert_items(alerts, "vpn_account_created"):
        u = validate_target("vpn_user", (a.get("params") or {}).get("vpn_user"))
        if u:
            accounts[lower(u)].append((t, a))
    for t, a in _alert_items(alerts, "vpn_session"):
        u = validate_target("vpn_user", (a.get("params") or {}).get("vpn_user"))
        if not u or lower(u) not in accounts:
            continue
        acc = [x for x in accounts[lower(u)] if x[0] <= t]
        if not acc:
            continue
        sess = [x for x in _alert_items(alerts, "vpn_session")
                if lower((x[1].get("params") or {}).get("vpn_user")) == lower(u) and x[0] >= acc[0][0]]
        sigs = []
        for fam, xs in (("vpn_account", acc), ("vpn_session", sess)):
            by_src: Dict[str, list] = defaultdict(list)
            for tt, aa in xs:
                by_src[f"siem:{aa['detector']}"].append((tt, aa.get("id")))
            sigs += [make_signal(src, fam, ys) for src, ys in sorted(by_src.items())]
        f = build("vpn_session_anomaly", primary=u, signals=sigs, targets={"vpn_user": u},
                  facts={"minutes": int((sess[0][0] - acc[0][0]).total_seconds() // 60)}, attack=attack)
        if f is not None:
            out.append(with_alerts(f, alerts, [u]))
        accounts.pop(lower(u), None)
    return out


DETECTORS = {"D9": d9}
