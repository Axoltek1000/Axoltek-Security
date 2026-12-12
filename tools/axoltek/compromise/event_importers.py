# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Offline security-event importers (roadmap D-2).

Normalises exported log files into one common event shape that the Agentic Intrusion Sigma
pack (:mod:`axoltek.detections.agentic_pack`), the tempo correlator
(:mod:`axoltek.graph.tempo`) and the post-patch hunt can consume:

  * Windows EVTX exported as XML (``wevtutil qe /f:xml``, Event Viewer "Save as XML") or as
    JSON (evtx_dump, winlogbeat/ECS, flat ``EventID``-keyed records). Security 4624/4625/
    4662/4688/4720/4724/4728/4732/4756/4769 and Sysmon 1/3/11/22 are mapped to Sigma field
    names; any other event keeps its named EventData fields.
  * Entra ID (Azure AD) sign-in log exports (Graph JSON, portal JSON, Log Analytics).
  * Microsoft 365 Unified Audit Log exports (JSON records or the portal CSV with an
    ``AuditData`` column).
  * AWS CloudTrail JSON (``{"Records": [...]}``, arrays, JSON Lines, ``.gz``).
  * Azure Activity log JSON (REST/portal shape and Log Analytics ``AzureActivity``).

Offline file import only: nothing here calls a cloud API or a remote host. File content is
untrusted data; it is parsed, never executed. XML with a DOCTYPE/ENTITY declaration is
refused. Identifiers can be masked with stable tokens before events are stored (see
:class:`IdentifierMasker`); the token style matches ``report/mask.py`` and, when that module
is importable, its ``apply_mask`` is reused for free text.
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import logging
import re
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Union

log = logging.getLogger(__name__)

MAX_IMPORT_BYTES = 512 * 1024 * 1024

try:  # report lane module; optional (the report package may be absent in some checkouts)
    from axoltek.report.mask import apply_mask as _report_apply_mask  # type: ignore
except Exception:  # pragma: no cover - depends on checkout
    _report_apply_mask = None


@dataclass
class SecurityEvent:
    """Common normalised event shape (D-2 contract, also consumed by D-4 and the D-1 pack)."""

    timestamp: str
    source: str            # evtx_security | sysmon | evtx | entra_signin | m365_ual | cloudtrail | azure_activity
    event_id: str
    action: str
    identity: str = ""
    src_ip: str = ""
    host: str = ""
    target: str = ""
    outcome: str = "unknown"   # success | failure | unknown
    control_plane: str = "host"  # identity | host | cloud | db | network | web
    fields: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _iso(value: Any) -> str:
    """Normalise many timestamp spellings to ISO-8601 UTC; '' when unparseable."""
    if value is None or value == "":
        return ""
    if isinstance(value, dict):
        value = value.get("SystemTime") or value.get("#attributes", {}).get("SystemTime") or ""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        secs = float(value) / (1000.0 if value > 1e11 else 1.0)
        try:
            return datetime.fromtimestamp(secs, tz=timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            return ""
    s = str(value).strip()
    m = re.match(r"^/Date\((\d+)([+-]\d+)?\)/$", s)
    if m:
        try:
            return datetime.fromtimestamp(int(m.group(1)) / 1000.0, tz=timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            return ""
    if s.isdigit():
        return _iso(int(s))
    s2 = s.replace("Z", "+00:00")
    s2 = re.sub(r"(\.\d{6})\d+", r"\1", s2)
    for cand in (s2, s2.replace(" ", "T", 1)):
        try:
            dt = datetime.fromisoformat(cand)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat()
        except ValueError:
            continue
    for fmt in ("%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S", "%d/%m/%Y %H:%M:%S"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc).isoformat()
        except ValueError:
            continue
    return ""


def _read_text(path: Union[str, Path], max_bytes: int = MAX_IMPORT_BYTES) -> str:
    p = Path(path)
    if not p.is_file():
        return ""
    if p.stat().st_size > max_bytes:
        raise ValueError(f"{p.name} exceeds the import size limit ({max_bytes} bytes)")
    raw = p.read_bytes()
    if p.suffix.lower() == ".gz" or raw[:2] == b"\x1f\x8b":
        # Stream-decompress with a hard cap so a small gzip bomb cannot exhaust memory.
        buf = io.BytesIO()
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
                while True:
                    chunk = gz.read(1024 * 1024)
                    if not chunk:
                        break
                    buf.write(chunk)
                    if buf.tell() > max_bytes:
                        raise ValueError(f"{p.name} decompresses beyond the import size limit")
        except (OSError, EOFError) as exc:
            raise ValueError(f"{p.name} is not a valid gzip file: {exc}") from exc
        raw = buf.getvalue()
    # UTF-16 only when it is evidently UTF-16 (BOM or NUL bytes); otherwise any even-length
    # UTF-8-invalid input would "decode" as UTF-16 garbage.
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff") or b"\x00" in raw[:512]:
        try:
            return raw.decode("utf-16")
        except UnicodeDecodeError:
            pass
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("utf-8", errors="ignore")


def _json_records(text: str, *unwrap_keys: str) -> List[Dict[str, Any]]:
    """Parse JSON array / object-with-list / JSON Lines into a list of dicts."""
    text = text.strip()
    if not text:
        return []
    records: List[Any] = []
    try:
        data = json.loads(text)
        if isinstance(data, list):
            records = data
        elif isinstance(data, dict):
            for k in unwrap_keys + ("value", "Records", "records", "items", "data"):
                if isinstance(data.get(k), list):
                    records = data[k]
                    break
            else:
                records = [data]
    except ValueError:
        for line in text.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if isinstance(obj, dict) and isinstance(obj.get("Records"), list):
                records.extend(obj["Records"])
            else:
                records.append(obj)
    return [r for r in records if isinstance(r, dict)]


def _get(d: Any, *paths: str, default: Any = "") -> Any:
    for path in paths:
        cur = d
        ok = True
        for part in path.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                ok = False
                break
        if ok and cur not in (None, ""):
            return cur
    return default


# ---------------------------------------------------------------------------
# Windows EVTX (XML / JSON)
# ---------------------------------------------------------------------------

_SYSMON_CHANNEL = "microsoft-windows-sysmon/operational"
_SECURITY_IDENTITY_EVENTS = {4624, 4625, 4634, 4648, 4662, 4720, 4722, 4724, 4725, 4726, 4728,
                             4732, 4738, 4740, 4756, 4767, 4768, 4769, 4771, 4776}
_SECURITY_ACTIONS = {
    4624: "logon_success", 4625: "logon_failure", 4662: "directory_object_access",
    4688: "process_create", 4720: "account_created", 4722: "account_enabled",
    4724: "password_reset", 4728: "group_member_added", 4732: "group_member_added",
    4756: "group_member_added", 4769: "kerberos_service_ticket", 4768: "kerberos_tgt",
}
_SYSMON_ACTIONS = {1: "process_create", 3: "network_connection", 11: "file_create", 22: "dns_query"}
_SYSMON_CATEGORY = {1: "process_creation", 3: "network_connection", 11: "file_event", 22: "dns_query"}
# Milestone 3 Wave D (docs/dev/MILESTONE3-WAVE-DE-CONTRACT.md 5.1), additive: Sysmon 6 = a kernel driver was loaded;
# System 7045 / Security 4697 = a service was installed. Other event ids keep their old actions.
_SYSMON_EXTRA_ACTIONS = {6: "driver_load"}
_SERVICE_INSTALL_IDS = {7045, 4697}


def _windows_event(system: Dict[str, Any], data: Dict[str, Any], source_hint: str = "") -> SecurityEvent:
    try:
        eid = int(str(system.get("EventID", "0")).strip() or 0)
    except ValueError:
        eid = 0
    channel = str(system.get("Channel", "") or "")
    provider = str(system.get("Provider", "") or "")
    is_sysmon = channel.lower() == _SYSMON_CHANNEL or "sysmon" in provider.lower() or source_hint == "sysmon"
    host = str(system.get("Computer", "") or "")
    fields: Dict[str, Any] = {k: v for k, v in data.items() if v not in (None,)}
    fields["EventID"] = eid
    if channel:
        fields["Channel"] = channel
    if host:
        fields["Computer"] = host
    ts = _iso(system.get("TimeCreated"))
    identity = ""
    src_ip = ""
    target = ""
    outcome = "unknown"
    plane = "host"
    if is_sysmon:
        source = "sysmon"
        action = _SYSMON_ACTIONS.get(eid) or _SYSMON_EXTRA_ACTIONS.get(eid) or f"sysmon_{eid}"
        if eid in _SYSMON_CATEGORY:
            fields["EventCategory"] = _SYSMON_CATEGORY[eid]
        identity = str(data.get("User", "") or "")
        if eid == 3:
            src_ip = str(data.get("SourceIp", "") or "")
            target = str(data.get("DestinationHostname") or data.get("DestinationIp") or "")
            plane = "network"
        elif eid == 22:
            target = str(data.get("QueryName", "") or "")
            plane = "network"
        elif eid == 11:
            target = str(data.get("TargetFilename", "") or "")
        elif eid == 1:
            target = str(data.get("Image", "") or "")
    elif channel.lower() == "security" or eid in _SECURITY_ACTIONS or eid in _SECURITY_IDENTITY_EVENTS:
        source = "evtx_security"
        action = _SECURITY_ACTIONS.get(eid) or ("service_install" if eid in _SERVICE_INSTALL_IDS else f"security_{eid}")
        identity = str(data.get("SubjectUserName") or data.get("TargetUserName") or "")
        if eid in (4624, 4625, 4648, 4768, 4769, 4771, 4776):
            identity = str(data.get("TargetUserName") or data.get("SubjectUserName") or "")
        target = str(data.get("TargetUserName") or data.get("ServiceName") or data.get("ObjectName") or "")
        if eid == 4769:
            target = str(data.get("ServiceName", "") or "")
        src_ip = str(data.get("IpAddress", "") or "")
        if src_ip == "-":
            src_ip = ""
        if src_ip.lower().startswith("::ffff:"):
            src_ip = src_ip[7:]
        if eid == 4688:
            fields.setdefault("Image", data.get("NewProcessName", ""))
            fields.setdefault("ParentImage", data.get("ParentProcessName", ""))
            fields["EventCategory"] = "process_creation"
            target = str(data.get("NewProcessName", "") or "")
            plane = "host"
        else:
            plane = "identity" if eid in _SECURITY_IDENTITY_EVENTS else "host"
        if eid in (4625, 4771, 4776) and str(data.get("Status", "0x0")).lower() not in ("0x0", "0"):
            outcome = "failure"
        elif eid == 4625:
            outcome = "failure"
        else:
            outcome = "success"
    else:
        source = "evtx"
        action = "service_install" if eid in _SERVICE_INSTALL_IDS and channel.lower() == "system" else f"event_{eid}"
        identity = str(data.get("SubjectUserName") or data.get("User") or "")
    return SecurityEvent(timestamp=ts, source=source, event_id=str(eid), action=action,
                         identity=identity, src_ip=src_ip, host=host, target=target,
                         outcome=outcome, control_plane=plane, fields=fields)


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def parse_evtx_xml(path: Union[str, Path]) -> List[SecurityEvent]:
    """Parse Windows events exported as XML (with or without an ``<Events>`` root)."""
    text = _read_text(path)
    if not text.strip():
        return []
    if re.search(r"<!DOCTYPE|<!ENTITY", text, re.IGNORECASE):
        raise ValueError("refusing XML with DOCTYPE/ENTITY declarations")
    body = re.sub(r"^\s*<\?xml[^>]*\?>", "", text)
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        try:
            root = ET.fromstring(f"<Events>{body}</Events>")
        except ET.ParseError as exc:
            raise ValueError(f"malformed event XML: {exc}") from exc
    events = [root] if _strip_ns(root.tag) == "Event" else [e for e in root.iter() if _strip_ns(e.tag) == "Event"]
    out: List[SecurityEvent] = []
    for ev in events:
        system: Dict[str, Any] = {}
        data: Dict[str, Any] = {}
        for child in ev:
            tag = _strip_ns(child.tag)
            if tag == "System":
                for s in child:
                    st = _strip_ns(s.tag)
                    if st == "TimeCreated":
                        system["TimeCreated"] = s.attrib.get("SystemTime", "")
                    elif st == "Provider":
                        system["Provider"] = s.attrib.get("Name", "")
                    else:
                        system[st] = (s.text or "").strip()
            elif tag in ("EventData", "UserData"):
                for idx, d in enumerate(child.iter()):
                    if d is child:
                        continue
                    name = d.attrib.get("Name") or (_strip_ns(d.tag) if _strip_ns(d.tag) != "Data" else f"Data{idx}")
                    if list(d) and _strip_ns(d.tag) != "Data":
                        continue
                    data[name] = (d.text or "").strip()
        out.append(_windows_event(system, data))
    return out


def parse_evtx_json(path: Union[str, Path]) -> List[SecurityEvent]:
    """Parse Windows events exported as JSON (evtx_dump, winlogbeat/ECS or flat records)."""
    out: List[SecurityEvent] = []
    for rec in _json_records(_read_text(path)):
        if isinstance(rec.get("Event"), dict):  # evtx_dump
            ev = rec["Event"]
            sysd = ev.get("System") or {}
            eid = sysd.get("EventID")
            if isinstance(eid, dict):
                eid = eid.get("#text") or eid.get("value")
            prov = sysd.get("Provider")
            system = {"EventID": eid, "Channel": sysd.get("Channel", ""), "Computer": sysd.get("Computer", ""),
                      "Provider": prov.get("#attributes", {}).get("Name", "") if isinstance(prov, dict) else prov or "",
                      "TimeCreated": _get(sysd, "TimeCreated.#attributes.SystemTime", "TimeCreated.SystemTime", "TimeCreated")}
            data = ev.get("EventData") or ev.get("UserData") or {}
            if not isinstance(data, dict):
                data = {}
            out.append(_windows_event(system, {k: v for k, v in data.items() if not str(k).startswith("#")}))
        elif isinstance(rec.get("winlog"), dict):  # winlogbeat / ECS
            wl = rec["winlog"]
            system = {"EventID": wl.get("event_id"), "Channel": wl.get("channel", ""),
                      "Computer": wl.get("computer_name", ""), "Provider": wl.get("provider_name", ""),
                      "TimeCreated": rec.get("@timestamp", "")}
            out.append(_windows_event(system, dict(wl.get("event_data") or {})))
        else:  # flat
            eid = rec.get("EventID", rec.get("EventId", rec.get("Id")))
            if eid is None:
                continue
            system = {"EventID": eid, "Channel": rec.get("Channel") or rec.get("LogName") or "",
                      "Computer": rec.get("Computer") or rec.get("MachineName") or "",
                      "Provider": rec.get("ProviderName") or rec.get("Provider") or "",
                      "TimeCreated": rec.get("TimeCreated") or rec.get("timestamp") or rec.get("@timestamp") or ""}
            data = rec.get("EventData") if isinstance(rec.get("EventData"), dict) else {
                k: v for k, v in rec.items()
                if k not in ("EventID", "EventId", "Id", "Channel", "LogName", "Computer", "MachineName",
                             "ProviderName", "Provider", "TimeCreated", "timestamp", "@timestamp", "Message",
                             "Properties")}
            out.append(_windows_event(system, data))
    return out


# ---------------------------------------------------------------------------
# Entra sign-in logs and M365 Unified Audit Log
# ---------------------------------------------------------------------------

# Milestone 3 Wave D (contract 5.1), additive Entra sign-in fields for the live detectors. A field is added only when
# the record has it, so the output for older exports is exactly as before.
_ENTRA_EXTRA = (
    ("AuthenticationProtocol", ("authenticationProtocol", "AuthenticationProtocol")),
    ("OriginalTransferMethod", ("originalTransferMethod", "OriginalTransferMethod")),
    ("RiskLevelDuringSignIn", ("riskLevelDuringSignIn", "RiskLevelDuringSignIn")),
    ("RiskState", ("riskState", "RiskState")),
    ("SessionId", ("sessionId", "SessionId")),
    ("CorrelationId", ("correlationId", "CorrelationId")),
    ("UniqueTokenId", ("uniqueTokenIdentifier", "UniqueTokenIdentifier")),
    ("IncomingTokenType", ("incomingTokenType", "IncomingTokenType")),
    ("Asn", ("autonomousSystemNumber", "AutonomousSystemNumber")),
    ("DeviceId", ("deviceDetail.deviceId", "DeviceDetail.deviceId")),
    ("IsInteractive", ("isInteractive", "IsInteractive")),
    ("AuthenticationRequirement", ("authenticationRequirement", "AuthenticationRequirement")),
)


def _entra_extra_fields(rec: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for name, paths in _ENTRA_EXTRA:
        v = _get(rec, *paths, default=None)
        if v is None or isinstance(v, (dict, list)):
            continue
        out[name] = v
    risk = _get(rec, "riskEventTypes_v2", "RiskEventTypes_V2", "riskEventTypes", default=None)
    if isinstance(risk, list):
        items = [str(x) for x in risk if isinstance(x, (str, int)) and not isinstance(x, bool)][:10]
        if items:
            out["RiskEventTypes"] = ",".join(items)
    elif isinstance(risk, str) and risk:
        out["RiskEventTypes"] = ",".join(risk.split(",")[:10])
    return out


def parse_entra_signins(path: Union[str, Path]) -> List[SecurityEvent]:
    out: List[SecurityEvent] = []
    for rec in _json_records(_read_text(path)):
        upn = _get(rec, "userPrincipalName", "UserPrincipalName")
        if not upn and not _get(rec, "createdDateTime", "TimeGenerated"):
            continue
        code = _get(rec, "status.errorCode", "ResultType", "Status.errorCode", default=0)
        try:
            code_i = int(code)
        except (TypeError, ValueError):
            code_i = code
        fields = {
            "UserPrincipalName": upn,
            "IPAddress": _get(rec, "ipAddress", "IPAddress"),
            "ResultType": code_i,
            "ResultDescription": _get(rec, "status.failureReason", "ResultDescription"),
            "AppDisplayName": _get(rec, "appDisplayName", "AppDisplayName"),
            "ResourceDisplayName": _get(rec, "resourceDisplayName", "ResourceDisplayName"),
            "ClientAppUsed": _get(rec, "clientAppUsed", "ClientAppUsed"),
            "UserAgent": _get(rec, "userAgent", "UserAgent"),
            "Location": _get(rec, "location.countryOrRegion", "Location"),
            "ConditionalAccessStatus": _get(rec, "conditionalAccessStatus", "ConditionalAccessStatus"),
        }
        fields.update(_entra_extra_fields(rec))
        out.append(SecurityEvent(
            timestamp=_iso(_get(rec, "createdDateTime", "TimeGenerated")), source="entra_signin",
            event_id=str(code_i), action="signin_success" if code_i in (0, "0") else "signin_failure",
            identity=str(upn), src_ip=str(fields["IPAddress"]), host="", target=str(fields["AppDisplayName"]),
            outcome="success" if code_i in (0, "0") else "failure", control_plane="identity", fields=fields))
    return out


_UAL_IDENTITY_OPS = re.compile(r"(user|password|role|group|member|consent|service principal|application|credential)", re.I)


def _ual_event(rec: Dict[str, Any]) -> Optional[SecurityEvent]:
    # Audit exports carry the same activity name with and without trailing spaces; keep it trimmed so detectors
    # and the timeline see one spelling.
    op = " ".join(str(_get(rec, "Operation", "Operations")).split())
    if not op:
        return None
    workload = str(_get(rec, "Workload"))
    status = str(_get(rec, "ResultStatus"))
    plane = "identity" if workload == "AzureActiveDirectory" or _UAL_IDENTITY_OPS.search(op) else "cloud"
    fields = {k: v for k, v in rec.items() if not isinstance(v, (dict, list))}
    fields.update({"Operation": op, "UserId": _get(rec, "UserId", "UserIds"), "ClientIP": _get(rec, "ClientIP", "ClientIPAddress"),
                   "Workload": workload, "ResultStatus": status})
    fail = status.lower() in ("failed", "failure", "false")
    return SecurityEvent(
        timestamp=_iso(_get(rec, "CreationTime", "CreationDate")), source="m365_ual", event_id=op,
        action=op, identity=str(fields["UserId"]), src_ip=str(fields["ClientIP"]).split(":")[0] if str(fields["ClientIP"]).count(":") == 1 else str(fields["ClientIP"]),
        host="", target=str(_get(rec, "ObjectId")), outcome="failure" if fail else ("success" if status else "unknown"),
        control_plane=plane, fields=fields)


def parse_m365_ual(path: Union[str, Path]) -> List[SecurityEvent]:
    text = _read_text(path)
    out: List[SecurityEvent] = []
    stripped = text.lstrip()
    if stripped.startswith(("[", "{")):
        recs = _json_records(text)
    else:
        recs = []
        for row in csv.DictReader(io.StringIO(text)):
            audit = row.get("AuditData") or ""
            try:
                rec = json.loads(audit) if audit else {}
            except ValueError:
                rec = {}
            if not isinstance(rec, dict):
                rec = {}
            rec.setdefault("CreationTime", row.get("CreationDate", ""))
            rec.setdefault("Operation", row.get("Operations", ""))
            rec.setdefault("UserId", row.get("UserIds", ""))
            recs.append(rec)
    for rec in recs:
        ev = _ual_event(rec)
        if ev:
            out.append(ev)
    return out


# ---------------------------------------------------------------------------
# AWS CloudTrail and Azure Activity
# ---------------------------------------------------------------------------

_DB_SOURCES = ("rds.amazonaws.com", "dynamodb.amazonaws.com", "redshift.amazonaws.com", "docdb", "neptune")


def parse_cloudtrail(path: Union[str, Path]) -> List[SecurityEvent]:
    out: List[SecurityEvent] = []
    for rec in _json_records(_read_text(path), "Records"):
        name = rec.get("eventName")
        src = str(rec.get("eventSource", ""))
        if not name:
            continue
        uid = rec.get("userIdentity") or {}
        identity = str(_get(uid, "arn", "userName", "principalId", default=""))
        if src in ("iam.amazonaws.com", "sts.amazonaws.com", "sso.amazonaws.com", "identitystore.amazonaws.com"):
            plane = "identity"
        elif any(d in src for d in _DB_SOURCES):
            plane = "db"
        else:
            plane = "cloud"
        err = rec.get("errorCode")
        out.append(SecurityEvent(
            timestamp=_iso(rec.get("eventTime")), source="cloudtrail", event_id=str(name), action=str(name),
            identity=identity, src_ip=str(rec.get("sourceIPAddress", "")), host="",
            target=src, outcome="failure" if err else "success", control_plane=plane, fields=dict(rec)))
    return out


def parse_azure_activity(path: Union[str, Path]) -> List[SecurityEvent]:
    out: List[SecurityEvent] = []
    for rec in _json_records(_read_text(path)):
        op = _get(rec, "operationName.value", "operationName", "OperationNameValue", "OperationName")
        if isinstance(op, dict):
            op = op.get("value", "")
        op = str(op or "")
        if not op:
            continue
        status = _get(rec, "status.value", "status", "ActivityStatusValue", "ActivityStatus")
        if isinstance(status, dict):
            status = status.get("value", "")
        caller = str(_get(rec, "caller", "Caller"))
        ip = str(_get(rec, "httpRequest.clientIpAddress", "callerIpAddress", "CallerIpAddress"))
        rid = str(_get(rec, "resourceId", "ResourceId", "_ResourceId"))
        low = op.lower()
        if low.startswith("microsoft.authorization") or "roleassignments" in low:
            plane = "identity"
        elif any(p in low for p in ("microsoft.sql", "microsoft.documentdb", "microsoft.dbfor")):
            plane = "db"
        else:
            plane = "cloud"
        category = _get(rec, "category.value", "category", "CategoryValue")
        if isinstance(category, dict):
            category = category.get("value", "")
        fields = {"operationName": op, "caller": caller, "status": str(status), "resourceId": rid,
                  "callerIpAddress": ip, "category": str(category or ""),
                  "subscriptionId": _get(rec, "subscriptionId", "SubscriptionId")}
        st = str(status).lower()
        out.append(SecurityEvent(
            timestamp=_iso(_get(rec, "eventTimestamp", "TimeGenerated", "time")), source="azure_activity",
            event_id=op, action=op, identity=caller, src_ip=ip, host="", target=rid,
            outcome="failure" if st in ("failed", "failure") else ("success" if st in ("succeeded", "success", "started", "accepted") else "unknown"),
            control_plane=plane, fields=fields))
    return out


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------

PARSERS: Dict[str, Callable[[Union[str, Path]], List[SecurityEvent]]] = {
    "evtx_xml": parse_evtx_xml,
    "evtx_json": parse_evtx_json,
    "entra_signin": parse_entra_signins,
    "m365_ual": parse_m365_ual,
    "cloudtrail": parse_cloudtrail,
    "azure_activity": parse_azure_activity,
}


def detect_kind(path: Union[str, Path]) -> Optional[str]:
    """Sniff an export and return its parser key (``None`` = unknown)."""
    text = _read_text(path)
    head = text.lstrip()[:4096]
    if not head:
        return None
    if head.startswith("<"):
        return "evtx_xml"
    if not head.startswith(("[", "{")):
        first = head.splitlines()[0] if head else ""
        return "m365_ual" if "AuditData" in first else None
    recs = _json_records(text, "Records")
    if not recs:
        return None
    r = recs[0]
    if "eventSource" in r and "eventName" in r:
        return "cloudtrail"
    if "createdDateTime" in r or ("UserPrincipalName" in r and "ResultType" in r) or "userPrincipalName" in r:
        return "entra_signin"
    if "Operation" in r and ("Workload" in r or "RecordType" in r or "CreationTime" in r):
        return "m365_ual"
    if "OperationNameValue" in r or ("operationName" in r and ("caller" in r or "eventTimestamp" in r or "resourceId" in r)):
        return "azure_activity"
    if "Event" in r or "winlog" in r or "EventID" in r or "EventId" in r:
        return "evtx_json"
    return None


def import_events(path: Union[str, Path], kind: Optional[str] = None) -> List[SecurityEvent]:
    """Import one exported file; ``kind`` forces a parser, otherwise the format is sniffed."""
    p = Path(path)
    if not p.is_file():
        return []
    k = kind or detect_kind(p)
    if k not in PARSERS:
        log.warning("unrecognised event export: %s", p.name)
        return []
    return PARSERS[k](p)


def import_directory(directory: Union[str, Path]) -> List[SecurityEvent]:
    """Import every recognised export under *directory* (non-recursive), sorted by time."""
    d = Path(directory)
    events: List[SecurityEvent] = []
    if not d.is_dir():
        return events
    for p in sorted(d.iterdir()):
        if p.is_file() and p.suffix.lower() in (".xml", ".json", ".jsonl", ".csv", ".gz"):
            try:
                events.extend(import_events(p))
            except (ValueError, OSError, csv.Error) as exc:
                log.warning("skipped %s: %s", p.name, exc)
    events.sort(key=lambda e: e.timestamp)
    return events


# ---------------------------------------------------------------------------
# Masking
# ---------------------------------------------------------------------------

_ACCOUNT_FIELDS = ("TargetUserName", "SubjectUserName", "UserPrincipalName", "UserId", "User", "caller",
                   "MemberName", "userName", "arn", "principalId", "accountId", "subscriptionId")
_HOST_FIELDS = ("Computer", "WorkstationName", "DestinationHostname")
_IP_FIELDS = ("IpAddress", "IPAddress", "ClientIP", "sourceIPAddress", "callerIpAddress", "SourceIp", "DestinationIp")


class IdentifierMasker:
    """Stable token masking (``ACCT-01``, ``HOST-01``, ``IP-01``) for stored events.

    The mapping is kept so the assessor can merge it into ``assets/report-mask-map.json``
    (the report lane's map; never written under ``report/``). Masking is deterministic per
    masker instance so correlation by identity still works on masked data.
    """

    def __init__(self, mask_map: Optional[Dict[str, str]] = None):
        self.mask_map: Dict[str, str] = dict(mask_map or {})
        self._counters = {"ACCT": 0, "HOST": 0, "IP": 0}
        for tok in self.mask_map.values():
            m = re.match(r"^(ACCT|HOST|IP)-(\d+)$", str(tok))
            if m:
                self._counters[m.group(1)] = max(self._counters[m.group(1)], int(m.group(2)))

    def token(self, value: Any, prefix: str) -> Any:
        if value in (None, "", "-") or not isinstance(value, (str, int)):
            return value
        s = str(value)
        if re.match(r"^(ACCT|HOST|IP)-\d+$", s):
            return s
        for k, v in self.mask_map.items():
            if k.lower() == s.lower():
                return v
        self._counters[prefix] += 1
        tok = f"{prefix}-{self._counters[prefix]:02d}"
        self.mask_map[s] = tok
        return tok

    def mask_text(self, text: str) -> str:
        if _report_apply_mask is not None:
            return _report_apply_mask(text, self.mask_map)
        for secret in sorted(self.mask_map, key=len, reverse=True):
            text = re.sub(r"(?<![A-Za-z0-9_.-])" + re.escape(secret) + r"(?![A-Za-z0-9-])",
                          self.mask_map[secret], text, flags=re.IGNORECASE)
        return text

    def _mask_fields(self, obj: Any) -> Any:
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                if k in _ACCOUNT_FIELDS:
                    out[k] = self.token(v, "ACCT")
                elif k in _HOST_FIELDS:
                    out[k] = self.token(v, "HOST")
                elif k in _IP_FIELDS:
                    out[k] = self.token(v, "IP")
                else:
                    out[k] = self._mask_fields(v)
            return out
        if isinstance(obj, list):
            return [self._mask_fields(v) for v in obj]
        return obj

    def mask_event(self, event: Union[SecurityEvent, Dict[str, Any]]) -> Dict[str, Any]:
        d = event.to_dict() if isinstance(event, SecurityEvent) else dict(event)
        d["identity"] = self.token(d.get("identity"), "ACCT")
        d["host"] = self.token(d.get("host"), "HOST")
        d["src_ip"] = self.token(d.get("src_ip"), "IP")
        d["fields"] = self._mask_fields(d.get("fields") or {})
        # Second pass: identifiers already tokenised also appear inside free text (command
        # lines, file paths such as C:\Users\<name>\..., UPNs in targets); mask those too.
        d["fields"] = self._mask_free_text(d["fields"])
        if isinstance(d.get("target"), str) and d["target"]:
            d["target"] = self._mask_free_text(d["target"])
        return d

    def _free_text_re(self) -> Optional["re.Pattern[str]"]:
        keys = [k for k in self.mask_map if len(str(k)) >= 3]
        cache = getattr(self, "_ft_cache", None)
        if cache is not None and cache[0] == len(self.mask_map):
            return cache[1]
        rx = None
        if keys:
            alt = "|".join(re.escape(str(k)) for k in sorted(keys, key=len, reverse=True))
            rx = re.compile(r"(?<![A-Za-z0-9_.-])(" + alt + r")(?![A-Za-z0-9-])", re.IGNORECASE)
        self._ft_cache = (len(self.mask_map), rx)
        self._ft_lookup = {str(k).lower(): v for k, v in self.mask_map.items()}
        return rx

    def _mask_free_text(self, obj: Any) -> Any:
        if isinstance(obj, dict):
            return {k: self._mask_free_text(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self._mask_free_text(v) for v in obj]
        if isinstance(obj, str) and obj:
            rx = self._free_text_re()
            if rx is None:
                return obj
            return rx.sub(lambda m: self._ft_lookup.get(m.group(1).lower(), m.group(1)), obj)
        return obj


def write_events_jsonl(events: Iterable[Union[SecurityEvent, Dict[str, Any]]], path: Union[str, Path],
                       mask: bool = True, masker: Optional[IdentifierMasker] = None) -> Optional[IdentifierMasker]:
    """Store normalised events as JSON Lines, masking identifiers by default."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    m = masker or (IdentifierMasker() if mask else None)
    with open(p, "w", encoding="utf-8", newline="\n") as fh:
        for ev in events:
            d = m.mask_event(ev) if m else (ev.to_dict() if isinstance(ev, SecurityEvent) else dict(ev))
            fh.write(json.dumps(d, ensure_ascii=False, default=str) + "\n")
    return m


def events_as_dicts(events: Iterable[Union[SecurityEvent, Dict[str, Any]]]) -> List[Dict[str, Any]]:
    return [e.to_dict() if isinstance(e, SecurityEvent) else dict(e) for e in events]


def iter_jsonl(path: Union[str, Path]) -> Iterator[Dict[str, Any]]:
    p = Path(path)
    if not p.is_file():
        return
    with open(p, "r", encoding="utf-8-sig", errors="ignore") as fh:
        for line in fh:
            line = line.strip()
            if line.startswith("{"):
                try:
                    yield json.loads(line)
                except ValueError:
                    continue
