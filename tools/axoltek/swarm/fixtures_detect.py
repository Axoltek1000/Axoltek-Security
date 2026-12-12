# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Synthetic inputs for the live detectors D1-D9 (Milestone 3 Wave D tests, E2E and the GUI demo).

Everything here is invented: documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), example.com
accounts, made-up ids. No record comes from a real tenant, computer or person.

* ``rec(...)`` builds one normalised record exactly as ``swarm.ingest`` stores it (``SecurityEvent`` dict) plus the
  evidence id the runner adds;
* ``alert(...)`` builds the structured part of a signed alert as ``detections.live.sources.clean_alert`` returns it;
  ``raw_alert(...)`` the line the alert service writes to ``alerts/events-*.jsonl``;
* ``scenario_dN(now)`` returns ``(records, alerts, heartbeats)`` that make detector DN fire;
* ``settings(**over)`` returns the detector settings (defaults + the shipped catalogues);
* ``write_heartbeats`` / ``write_alerts`` / ``import_records`` put inputs into an engagement for runner tests.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union

PathLike = Union[str, Path]
BASE = datetime(2026, 11, 2, 9, 0, 0, tzinfo=timezone.utc)
USER = "user.one@example.com"
USER2 = "user.two@example.com"
ADMIN = "admin.a@example.com"
HOST = "ws-01.example.com"
HOST_IP = "192.0.2.20"
ATTACKER_IP = "203.0.113.50"
HOME_IP = "198.51.100.10"
AWS_ACCOUNT = "111122223333"
AWS_USER = "build-bot"
AWS_KEY = "AKIA" + "EXAMPLE000000009"
AWS_TEMP_KEY = "ASIA" + "EXAMPLE000000009"
SP_ID = "11111111-2222-3333-4444-555555555555"
GRANT_ID = "grant-0001"
MACHINE_ID = "0123456789abcdef0123456789abcdef01234567"
VPN_USER = "vpn.user@example.com"
SIEM = "sentinel"
EDGE = "opnsense"
IMPORT = "IMP-0000d001"


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


_SEQ = {"n": 0}


def rec(source: str, action: str, t: datetime, *, identity: str = "", src_ip: str = "", host: str = "",
        target: str = "", outcome: str = "unknown", fields: Optional[Mapping[str, Any]] = None,
        event_id: str = "") -> Dict[str, Any]:
    _SEQ["n"] += 1
    return {"timestamp": iso(t), "source": source, "event_id": event_id or action, "action": action,
            "identity": identity, "src_ip": src_ip, "host": host, "target": target, "outcome": outcome,
            "control_plane": "identity", "fields": dict(fields or {}), "_eid": f"{IMPORT}:{_SEQ['n']}"}


def signin(t: datetime, user: str = USER, *, ok: bool = True, ip: str = HOME_IP, **fields: Any) -> Dict[str, Any]:
    f = {"UserPrincipalName": user, "IPAddress": ip, "ResultType": 0 if ok else fields.pop("code", 500121)}
    f.update(fields)
    return rec("entra_signin", "signin_success" if ok else "signin_failure", t, identity=user, src_ip=ip,
               outcome="success" if ok else "failure", fields=f)


def ual(t: datetime, op: str, user: str = USER, *, ip: str = ATTACKER_IP, target: str = "",
        **fields: Any) -> Dict[str, Any]:
    f = {"Operation": op, "UserId": user, "ClientIP": ip, "Workload": "Exchange", "ResultStatus": "Succeeded"}
    f.update(fields)
    return rec("m365_ual", op, t, identity=user, src_ip=ip, target=target, outcome="success", fields=f)


def win(t: datetime, source: str, action: str, *, host: str = HOST, channel: str = "", **fields: Any) -> Dict[str, Any]:
    f = dict(fields)
    if channel:
        f["Channel"] = channel
    f["Computer"] = host
    return rec(source, action, t, host=host, fields=f)


def ct(t: datetime, name: str, *, key: str = AWS_KEY, user: str = AWS_USER, req: Optional[Mapping[str, Any]] = None
       ) -> Dict[str, Any]:
    uid = {"type": "IAMUser", "arn": f"arn:aws:iam::{AWS_ACCOUNT}:user/{user}", "userName": user,
           "accountId": AWS_ACCOUNT, "accessKeyId": key}
    return rec("cloudtrail", name, t, identity=uid["arn"], src_ip=ATTACKER_IP, target="s3.amazonaws.com",
               fields={"eventName": name, "userIdentity": uid, "requestParameters": dict(req or {}),
                       "recipientAccountId": AWS_ACCOUNT})


def alert(kind: str, t: datetime, *, detector: str = SIEM, aid: str = "", targets: Optional[Mapping[str, str]] = None,
          params: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    return {"id": aid or f"AL-{kind[:10]}-{int(t.timestamp())}-{detector}", "detector": detector, "kind": kind,
            "severity": "high", "received_at": iso(t), "targets": dict(targets or {}), "params": dict(params or {})}


def raw_alert(kind: str, t: datetime, *, source: str = SIEM, aid: str = "", target: Optional[Mapping[str, str]] = None,
              params: Optional[Mapping[str, Any]] = None, src_ip: str = "", detail: str = "") -> Dict[str, Any]:
    ev: Dict[str, Any] = {"event_class": "siem_alert", "id": aid or f"AL-{kind[:10]}-{int(t.timestamp())}-{source}",
                          "source": source, "type": kind, "severity": "high", "received_at": iso(t),
                          "target": dict(target or {}), "containment": {"params": dict(params or {})}}
    if src_ip:
        ev["src_ip"] = src_ip
    if detail:
        ev["detail"] = detail
    return ev


def sensor(kind: str, subject: str, last: datetime, *, first: Optional[datetime] = None, count: int = 50,
           subject_ip: Optional[str] = None, source: str = "defender") -> Dict[str, Any]:
    return {"kind": kind, "source": source, "subject": subject, "subject_ip": subject_ip,
            "first_seen": iso(first or last - timedelta(days=2)), "last_seen": iso(last), "count": count}


def settings(**over: Any) -> Dict[str, Any]:
    from axoltek.detections.live import attack, runner
    d = json.loads((runner.DATA_DIR / "detector-defaults.json").read_text(encoding="utf-8"))
    th = {k: v["default"] for k, v in d["thresholds"].items()}
    th.update(d.get("fixed") or {})
    th.update(over.pop("thresholds", {}) or {})
    s = {"thresholds": th, "sanctioned_rmm": [], "rmm_tools": runner.rmm_catalogue(),
         "mfa_failure_codes": list(d["mfa_failure_codes"]), "d5_allowed_actors": [],
         "inventory": {HOST: HOST_IP}, "driver_blocklist": [], "edr_silent_minutes": 30,
         "attack": attack.class_map()}
    s.update(over)
    return s


# ------------------------------------------------------------------------------------- scenarios ---
Scenario = Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]


def scenario_d1(now: datetime = BASE) -> Scenario:
    r = [signin(now - timedelta(days=3), ip=HOME_IP, autonomousSystemNumber=None),
         signin(now, ip=ATTACKER_IP, RiskLevelDuringSignIn="high", RiskState="atRisk", Asn=64500),
         ual(now + timedelta(minutes=12), "New-InboxRule")]
    return r, [], []


def scenario_d2(now: datetime = BASE) -> Scenario:
    r = [signin(now, ip=HOME_IP, SessionId="sess-1", Asn=64496, IsInteractive=True),
         signin(now + timedelta(minutes=20), ip=ATTACKER_IP, SessionId="sess-1", Asn=64511, IsInteractive=False),
         ual(now + timedelta(minutes=25), "MailItemsAccessed", ip=ATTACKER_IP)]
    return r, [], []


def scenario_d3(now: datetime = BASE) -> Scenario:
    r = [signin(now, ip=ATTACKER_IP, AuthenticationProtocol="deviceCode"),
         ual(now + timedelta(minutes=5), "MailItemsAccessed", ip=ATTACKER_IP)]
    return r, [], []


def scenario_d4(now: datetime = BASE) -> Scenario:
    r = [signin(now - timedelta(days=5), DeviceId="dev-home", Asn=64496),
         ual(now, "Admin registered security info", ADMIN, target=USER, Workload="AzureActiveDirectory"),
         signin(now + timedelta(hours=2), ip=ATTACKER_IP, DeviceId="dev-new", Asn=64511)]
    return r, [], []


def scenario_d4_burst(now: datetime = BASE) -> Scenario:
    r = [signin(now + timedelta(seconds=30 * i), ok=False, code=500121) for i in range(6)]
    r.append(signin(now + timedelta(minutes=4)))
    return r, [], []


def scenario_d5(now: datetime = BASE) -> Scenario:
    r = [ual(now, "Add service principal credentials.", ADMIN, target=SP_ID, Workload="AzureActiveDirectory"),
         signin(now + timedelta(minutes=10), SP_ID, ip=ATTACKER_IP),
         ual(now + timedelta(minutes=1), "Consent to application.", USER, target=GRANT_ID,
             Workload="AzureActiveDirectory"),
         ual(now + timedelta(minutes=2), "Set federation settings on domain.", ADMIN, target="example.com",
             Workload="AzureActiveDirectory")]
    return r, [], []


def scenario_d6(now: datetime = BASE) -> Scenario:
    r = [win(now, "sysmon", "process_create", channel="Microsoft-Windows-Sysmon/Operational",
             Image="C:\\Users\\Public\\AnyDesk.exe", OriginalFileName="AnyDesk.exe"),
         win(now + timedelta(minutes=1), "evtx", "service_install", channel="System", ServiceName="AnyDesk",
             ImagePath="C:\\Users\\Public\\AnyDesk.exe --service", ServiceType="user mode service"),
         win(now + timedelta(minutes=2), "sysmon", "network_connection", channel="Microsoft-Windows-Sysmon/Operational",
             Image="C:\\Users\\Public\\AnyDesk.exe")]
    return r, [], []


def scenario_d7_silent(now: datetime = BASE) -> Scenario:
    hb = [sensor("edr_heartbeat", HOST, now - timedelta(minutes=90))]
    r = [win(now - timedelta(minutes=10), "sysmon", "process_create", Image="C:\\Windows\\explorer.exe")]
    return r, [], hb


def scenario_d7_byovd(now: datetime = BASE) -> Scenario:
    r = [win(now, "sysmon", "driver_load", ImageLoaded="C:\\Users\\Public\\vuln.sys", Signed="false",
             SignatureStatus="Unavailable", Hashes="SHA256=" + "a" * 64),
         win(now - timedelta(minutes=1), "evtx", "service_install", channel="System", ServiceName="vulnsvc",
             ImagePath="C:\\Users\\Public\\vuln.sys", ServiceType="kernel mode driver")]
    return r, [], []


def scenario_d8(now: datetime = BASE) -> Scenario:
    r = [ct(now + timedelta(seconds=20 * i), "DeleteSnapshot") for i in range(10)]
    r.append(ct(now + timedelta(minutes=5), "PutObject",
                req={"bucketName": "example-bucket", "x-amz-server-side-encryption-customer-algorithm": "AES256"}))
    r += [ct(now + timedelta(minutes=5, seconds=i), "PutObject",
             req={"x-amz-server-side-encryption-customer-algorithm": "AES256"}) for i in range(1, 20)]
    return r, [], []


def scenario_d9(now: datetime = BASE) -> Scenario:
    a = [alert("vpn_account_created", now, detector=EDGE, params={"vpn_user": VPN_USER}),
         alert("vpn_session", now + timedelta(minutes=3), detector=EDGE, params={"vpn_user": VPN_USER}),
         alert("edge_config_change", now + timedelta(minutes=1), detector=EDGE, targets={"host_name": "gw-01"})]
    hb = [sensor("edge_heartbeat", "gw-01", now - timedelta(minutes=45), source=EDGE)]
    return [], a, hb


SCENARIOS = {"D1": scenario_d1, "D2": scenario_d2, "D3": scenario_d3, "D4": scenario_d4, "D5": scenario_d5,
             "D6": scenario_d6, "D7": scenario_d7_byovd, "D8": scenario_d8, "D9": scenario_d9}


# ------------------------------------------------------------------------------- engagement I/O ---
def write_heartbeats(eng: PathLike, sensors: List[Mapping[str, Any]], *, mac: bool = True) -> Path:
    """Heartbeats as lane CORE's alert service writes them (schema + MAC)."""
    from axoltek.detections.live import sources
    body = {"schema": sources.HEARTBEATS_SCHEMA, "sensors": [dict(s) for s in sensors]}
    body["mac"] = sources.mac_of(eng, sources.HEARTBEATS_PREFIX, body) if mac else "0" * 64
    p = sources.heartbeats_path(eng)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(body, indent=2), encoding="utf-8")
    return p


def write_alerts(eng: PathLike, events: List[Mapping[str, Any]], *, day: Optional[datetime] = None) -> Path:
    d = Path(eng) / "alerts"
    d.mkdir(parents=True, exist_ok=True)
    p = d / f"events-{(day or BASE).strftime('%Y%m%d')}.jsonl"
    with open(p, "a", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev) + "\n")
    return p


def import_records(eng: PathLike, kind: str, raw: bytes, *, filename: str = "export.json") -> Dict[str, Any]:
    from axoltek.swarm.ingest import import_log
    return import_log(eng, raw, filename=filename, kind=kind, by="Approver A")


def entra_export(rows: List[Mapping[str, Any]]) -> bytes:
    return json.dumps({"value": list(rows)}).encode("utf-8")


def write_inventory(eng: PathLike, hosts: Optional[List[Mapping[str, Any]]] = None) -> Path:
    p = Path(eng) / "assets" / "inventory.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"hosts": list(hosts or [{"ip": HOST_IP, "hostname": HOST}])}), encoding="utf-8")
    return p


__all__ = ["BASE", "USER", "HOST", "HOST_IP", "rec", "signin", "ual", "win", "ct", "alert", "raw_alert", "sensor",
           "settings", "SCENARIOS", "write_heartbeats", "write_alerts", "import_records", "entra_export",
           "write_inventory"]
