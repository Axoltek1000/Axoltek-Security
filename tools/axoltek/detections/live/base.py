# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Shared types and checks of the live detectors D1-D9 (docs/dev/MILESTONE3-WAVE-DE-CONTRACT.md 3.7 / 5.1 / 5.2).

A detector is a pure function ``detect(records, alerts, heartbeats, settings, now) -> List[Finding]``: no I/O, no
model, no network. Everything a detector reads is hostile data. Only these leave a detector:

* fixed family / class / detector names from this package,
* numbers and ISO times,
* targets that pass the same validators the live executor uses (:data:`TARGET_KINDS`),
* evidence ids that match :data:`EVIDENCE_ID` (import id + line, signed alert id, heartbeat id).

Free text from logs (rule names, app names, user agents, alert ``detail``) never reaches a finding.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

FINDING_SCHEMA = "axoltek.detect.finding/1"
DETECTORS = ("D1", "D2", "D3", "D4", "D5", "D6", "D7", "D8", "D9")
SEVERITIES = ("medium", "high", "critical")
EVIDENCE_ID = re.compile(r"^[A-Za-z0-9._:-]{1,80}$")
CORRELATION_KEY = re.compile(r"^[a-z0-9_:.@=-]{1,200}$")
MAX_EVENT_IDS = 20
#: Signal sources (5.1). ``siem:<detector id>`` is added for a signed alert from a registered detector product.
#: ``cloudtrail_data`` = CloudTrail data events (S3 object writes), recorded apart from management events (5.2).
SOURCES = ("entra_signin", "m365_ual", "cloudtrail", "cloudtrail_data", "azure_activity", "sysmon",
           "evtx_security", "evtx_system", "heartbeat")
_SIEM_SOURCE = re.compile(r"^siem:[a-z0-9._-]{1,60}$")

#: Every detection class a detector of this package emits -> (detector, severity, advice_only).
CLASSES: Mapping[str, Tuple[str, str, bool]] = {
    "risky_signin_inbox_rule": ("D1", "high", False),
    "token_replay": ("D2", "high", False),
    "device_code_phish": ("D3", "high", False),
    "mfa_reset_new_device": ("D4", "high", False),
    "oauth_consent_abuse": ("D5", "high", False),
    "sp_credential_added": ("D5", "high", False),
    "tenant_trust_change": ("D5", "high", True),
    "rmm_unsanctioned": ("D6", "high", False),
    "edr_heartbeat_lost": ("D7", "high", False),
    "edr_silent_host": ("D7", "high", False),
    "byovd_driver_load": ("D7", "critical", False),
    "cloud_ransom_precursor": ("D8", "critical", False),
    "cloud_key_anomaly": ("D8", "high", False),
    "edge_log_silence": ("D9", "medium", True),
    "edge_config_change": ("D9", "high", True),
    "vpn_session_anomaly": ("D9", "high", False),
}

#: Target field -> executor validator kind (``alerting.executor._check_kind``). Fields not listed are never set.
TARGET_KINDS: Mapping[str, str] = {
    "user": "upn_or_oid", "method_ids": "method_ids", "added_since": "iso_ts", "rule_ids": "rule_ids",
    "grant_id": "grant_id", "object_id": "uuid", "account_id": "aws_account", "user_name": "aws_user",
    "access_key_id": "aws_key", "machine_id": "machine_id", "isolation_type": "isolation_type",
    "host_ip": "internal_ip", "ip": "public_ip", "ttl_minutes": "ttl", "vpn_user": "vpn_user",
}
#: Targets a detector may take ONLY from a signed alert's structured params (never from imported log text).
ALERT_ONLY_TARGETS: Mapping[str, Tuple[str, ...]] = {
    "risky_signin_inbox_rule": ("rule_ids",),
    "mfa_reset_new_device": ("method_ids", "added_since"),
    "edr_heartbeat_lost": ("machine_id",),
    "vpn_session_anomaly": ("vpn_user",),
}
#: Classes whose plan rule (5.2) counts two named families of one log product as two independent sources.
FAMILY_PAIRS: Mapping[str, Tuple[Tuple[str, ...], Tuple[str, ...]]] = {
    "rmm_unsanctioned": (("rmm_process", "rmm_service"), ("rmm_network",)),
    "vpn_session_anomaly": (("vpn_account",), ("vpn_session",)),
}


# ------------------------------------------------------------------------------------------ time ---
def utc(now: Any = None) -> datetime:
    n = now if isinstance(now, datetime) else datetime.now(timezone.utc)
    if n.tzinfo is None:
        n = n.replace(tzinfo=timezone.utc)
    return n.astimezone(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


_TS = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(\.\d{1,9})?(Z|[+-]\d{2}:?\d{2})?$")


def parse_ts(v: Any) -> Optional[datetime]:
    """An ISO-8601 time as aware UTC, or None (anything odd is None, never an exception)."""
    if not isinstance(v, str) or len(v) > 40:
        return None
    m = _TS.fullmatch(v.strip())
    if not m:
        return None
    try:
        dt = datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)),
                      int(m.group(6)), tzinfo=timezone.utc)
        z = m.group(8)
        if z and z != "Z":
            sign = 1 if z[0] == "+" else -1
            hh, mm = int(z[1:3]), int(z[-2:])
            if hh > 23 or mm > 59:
                return None
            dt = dt - sign * timedelta(hours=hh, minutes=mm)
        return dt
    except ValueError:
        return None


# --------------------------------------------------------------------------------------- values ---
def ev_id(v: Any) -> Optional[str]:
    return v if isinstance(v, str) and EVIDENCE_ID.fullmatch(v) else None


def lower(v: Any, n: int = 200) -> str:
    return str(v).strip().lower()[:n] if isinstance(v, (str, int)) and not isinstance(v, bool) else ""


def field_of(rec: Mapping[str, Any], name: str) -> Any:
    f = rec.get("fields")
    return f.get(name) if isinstance(f, Mapping) else None


def truthy(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("true", "1", "yes")


def validate_target(name: str, value: Any) -> Any:
    """The validated value for one target field, or None (unknown field or a value the executor would refuse)."""
    kind = TARGET_KINDS.get(name)
    if kind is None or value is None:
        return None
    try:
        from axoltek.alerting.executor import ParamSpec, _check_kind
        out = _check_kind(ParamSpec(name, kind), value, {})
    except Exception:
        return None
    if isinstance(out, (list, tuple)):
        return tuple(str(x) for x in out)
    if isinstance(out, bool):
        return None
    return out


def clean_targets(targets: Mapping[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in (targets or {}).items():
        val = validate_target(str(k), v)
        if val is not None:
            out[str(k)] = val
    return out


def primary_key(cls: str, value: Any) -> str:
    """``"<class>:<primary lower-cased>"`` limited to the war room's key alphabet; odd characters are hashed so two
    different values never collapse into one key."""
    raw = lower(value) or "unknown"
    safe = re.sub(r"[^a-z0-9_:.@=-]", "-", raw)
    if safe != raw:
        safe = safe[:150] + "=" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
    return f"{cls}:{safe}"[:200]


def host_ip_for(host: Any, inventory: Mapping[str, str]) -> Optional[str]:
    """``host_ip`` only from Axoltek's own inventory (exact host-name match, already in scope); never from log text."""
    name = lower(host, 255)
    if not name:
        return None
    ip = inventory.get(name) or inventory.get(name.split(".")[0])
    return validate_target("host_ip", ip) if ip else None


def is_public_ip(v: Any) -> bool:
    try:
        return ipaddress.ip_address(str(v).strip()).is_global
    except ValueError:
        return False


# -------------------------------------------------------------------------------------- results ---
@dataclass(frozen=True)
class Signal:
    source: str
    family: str
    count: int
    event_ids: Tuple[str, ...]
    first_at: str
    last_at: str

    def to_dict(self) -> Dict[str, Any]:
        return {"source": self.source, "family": self.family, "count": int(self.count),
                "event_ids": list(self.event_ids), "first_at": self.first_at, "last_at": self.last_at}


def valid_source(s: Any) -> bool:
    return isinstance(s, str) and (s in SOURCES or bool(_SIEM_SOURCE.fullmatch(s)))


def make_signal(source: str, family: str, items: Sequence[Tuple[datetime, Optional[str]]]) -> Optional[Signal]:
    """One signal from ``(time, evidence id)`` pairs; None when empty or the source is unknown."""
    if not items or not valid_source(source) or not re.fullmatch(r"[a-z0-9_]{1,40}", family or ""):
        return None
    times = sorted(t for t, _e in items)
    ids: List[str] = []
    for _t, e in sorted(items, key=lambda x: x[0]):
        e2 = ev_id(e)
        if e2 and e2 not in ids:
            ids.append(e2)
    return Signal(source, family, len(items), tuple(ids[:MAX_EVENT_IDS]), iso(times[0]), iso(times[-1]))


@dataclass(frozen=True)
class Finding:
    finding_id: str
    detector: str
    detection_class: str
    severity: str
    correlation_key: str
    first_seen: str
    last_seen: str
    attack: Tuple[str, ...]
    signals: Tuple[Signal, ...]
    independent_sources: int
    targets: Mapping[str, Any]
    facts: Mapping[str, Any]
    evidence_ids: Tuple[str, ...]
    advice_only: bool
    schema: str = field(default=FINDING_SCHEMA)

    def to_dict(self) -> Dict[str, Any]:
        tg: Dict[str, Any] = {}
        for k, v in sorted(self.targets.items()):
            tg[k] = list(v) if isinstance(v, tuple) else v
        return {"schema": self.schema, "finding_id": self.finding_id, "detector": self.detector,
                "detection_class": self.detection_class, "severity": self.severity,
                "correlation_key": self.correlation_key, "first_seen": self.first_seen, "last_seen": self.last_seen,
                "attack": list(self.attack), "signals": [s.to_dict() for s in self.signals],
                "independent_sources": int(self.independent_sources), "targets": tg,
                "facts": dict(sorted(self.facts.items())), "evidence_ids": list(self.evidence_ids),
                "advice_only": bool(self.advice_only)}


def independence(cls: str, signals: Iterable[Signal]) -> int:
    """Distinct ``Signal.source`` values (5.1); for the classes of :data:`FAMILY_PAIRS` a named pair of families of one
    product also counts as two (5.2 "plan when" column)."""
    sigs = list(signals)
    n = len({s.source for s in sigs})
    pair = FAMILY_PAIRS.get(cls)
    if pair is not None:
        fams = {s.family for s in sigs}
        if fams & set(pair[0]) and fams & set(pair[1]):
            n = max(n, 2)
    if cls == "cloud_ransom_precursor":
        fams = {s.family for s in sigs if s.family in ("recovery_delete", "backup_weaken", "ssec_burst")}
        if len(fams) >= 2:
            n = max(n, 2)
    return n


def _clean_facts(facts: Mapping[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in (facts or {}).items():
        if not isinstance(k, str) or not re.fullmatch(r"[a-z_]{1,30}", k):
            continue
        if isinstance(v, bool):
            out[k] = v
        elif isinstance(v, int):
            out[k] = max(-10 ** 9, min(10 ** 9, v))
        elif isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,40}", v):
            out[k] = v
    return out


def build(cls: str, *, primary: Any, signals: Sequence[Optional[Signal]], targets: Mapping[str, Any],
          facts: Mapping[str, Any], attack: Mapping[str, Tuple[str, ...]], advice_only: Optional[bool] = None
          ) -> Optional[Finding]:
    """A validated :class:`Finding` (None when the class is unknown or there is no signal)."""
    if cls not in CLASSES:
        return None
    det, sev, adv = CLASSES[cls]
    sigs = tuple(s for s in signals if isinstance(s, Signal))
    if not sigs:
        return None
    first = min(s.first_at for s in sigs)
    last = max(s.last_at for s in sigs)
    key = primary_key(cls, primary)
    fid = "DF-" + hashlib.sha256(f"{key}|{first}".encode("utf-8")).hexdigest()[:8]
    ev: List[str] = []
    for s in sigs:
        for e in s.event_ids:
            if e not in ev:
                ev.append(e)
    return Finding(finding_id=fid, detector=det, detection_class=cls, severity=sev, correlation_key=key,
                   first_seen=first, last_seen=last, attack=tuple(attack.get(cls, ())), signals=sigs,
                   independent_sources=independence(cls, sigs), targets=clean_targets(targets),
                   facts=_clean_facts(facts), evidence_ids=tuple(ev[:40]),
                   advice_only=bool(adv if advice_only is None else advice_only))


def with_alerts(f: Finding, alerts: Sequence[Mapping[str, Any]], primaries: Sequence[str]) -> Finding:
    """Add each signed alert of the same class about the same thing as its own ``siem:<id>`` signal (5.1
    independence), and the alert-only targets of :data:`ALERT_ONLY_TARGETS` from those alerts' structured params."""
    match: Dict[str, List[Tuple[datetime, Optional[str]]]] = {}
    extra: Dict[str, Any] = {}
    want = {lower(p) for p in primaries if lower(p)}
    for a in alerts:
        if a.get("kind") != f.detection_class:
            continue
        keys = {lower(v) for v in (a.get("targets") or {}).values() if isinstance(v, str)}
        if not want or not (keys & want):
            continue
        at = parse_ts(a.get("received_at"))
        if at is None:
            continue
        match.setdefault(f"siem:{a['detector']}", []).append((at, a.get("id")))
        for name in ALERT_ONLY_TARGETS.get(f.detection_class, ()):
            v = (a.get("params") or {}).get(name)
            if name not in extra and v is not None:
                val = validate_target(name, v)
                if val is not None:
                    extra[name] = val
    if not match and not extra:
        return f
    sigs = list(f.signals)
    for src, items in sorted(match.items()):
        s = make_signal(src, "siem_alert", items)
        if s is not None:
            sigs.append(s)
    ev = list(f.evidence_ids)
    for s in sigs:
        for e in s.event_ids:
            if e not in ev:
                ev.append(e)
    tg = dict(f.targets)
    for k, v in extra.items():
        tg.setdefault(k, v)
    return replace(f, signals=tuple(sigs), independent_sources=independence(f.detection_class, sigs),
                   targets=tg, evidence_ids=tuple(ev[:40]), last_seen=max(s.last_at for s in sigs),
                   first_seen=min(s.first_at for s in sigs))


_DASHES = re.compile(r"[‐-―−]")
_WS = re.compile(r"\s+")


def norm_op(v: Any) -> str:
    """Normalised operation / action name for comparison: case-folded, any dash becomes "-", whitespace collapsed,
    trailing full stops and spaces removed. Microsoft audit data writes the same activity with and without a trailing
    space or full stop ("Add service principal credentials." / "... credentials")."""
    if not isinstance(v, str):
        return ""
    s = _WS.sub(" ", _DASHES.sub("-", v[:300])).strip().casefold()
    return s.rstrip(". ")


def events(records: Iterable[Mapping[str, Any]], *, source: Optional[str] = None,
           actions: Optional[Iterable[str]] = None) -> List[Tuple[datetime, Mapping[str, Any]]]:
    """``(time, record)`` of the records with a readable time, sorted by time."""
    acts = {norm_op(a) for a in actions} if actions is not None else None
    out = []
    for r in records:
        if not isinstance(r, Mapping):
            continue
        if source is not None and r.get("source") != source:
            continue
        if acts is not None and norm_op(r.get("action")) not in acts:
            continue
        t = parse_ts(r.get("timestamp"))
        if t is not None:
            out.append((t, r))
    out.sort(key=lambda x: x[0])
    return out


__all__ = ["FINDING_SCHEMA", "DETECTORS", "SEVERITIES", "SOURCES", "CLASSES", "TARGET_KINDS", "Signal", "Finding",
           "build", "with_alerts", "make_signal", "independence", "validate_target", "clean_targets",
           "primary_key", "parse_ts", "iso", "utc", "events", "field_of", "host_ip_for", "lower", "truthy", "ev_id",
           "norm_op"]
