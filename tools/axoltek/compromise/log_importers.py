# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Log Importers for External Network Sensors (Zeek, Suricata, Windows DNS).

Design notes:
  - Normalizes Zeek conn.log (TSV / JSON format).
  - Normalizes Suricata eve.json (JSON Lines format).
  - Normalizes Windows DNS client/server event logs.
  - Generates unified FlowRecord objects for compromise correlation and beaconing detection.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Union


@dataclass
class FlowRecord:
    timestamp: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str
    service: str
    bytes_sent: int
    bytes_recv: int
    duration: float
    conn_state: str
    source_log: str
    details: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class LogImporter:
    """Ingests and normalizes network logs into standard FlowRecord representations."""

    @classmethod
    def import_file(cls, path: Union[str, Path]) -> List[FlowRecord]:
        p = Path(path)
        if not p.is_file():
            return []

        name = p.name.lower()
        if "conn" in name or name.endswith(".log"):
            return cls.parse_zeek_conn_log(p)
        elif "eve" in name or name.endswith(".json"):
            # Check if it's Suricata eve.json
            return cls.parse_suricata_eve_json(p)
        elif "dns" in name:
            return cls.parse_windows_dns_log(p)
        else:
            # Fallback auto-detection
            return cls.parse_zeek_conn_log(p) or cls.parse_suricata_eve_json(p)

    @classmethod
    def parse_zeek_conn_log(cls, path: Union[str, Path]) -> List[FlowRecord]:
        """Parse Zeek conn.log in TSV or JSON Lines format."""
        p = Path(path)
        if not p.exists():
            return []

        flows: List[FlowRecord] = []
        try:
            lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
        except Exception:
            return []

        fields: List[str] = []
        for line in lines:
            line_str = line.strip()
            if not line_str:
                continue

            # Try parsing as JSON first (Zeek JSON output)
            if line_str.startswith("{") and line_str.endswith("}"):
                try:
                    obj = json.loads(line_str)
                    ts_val = obj.get("ts", 0)
                    ts_iso = datetime.fromtimestamp(float(ts_val), tz=timezone.utc).isoformat() if ts_val else ""
                    flow = FlowRecord(
                        timestamp=ts_iso,
                        src_ip=str(obj.get("id.orig_h") or obj.get("src_ip", "")),
                        src_port=int(obj.get("id.orig_p") or obj.get("src_port", 0)),
                        dst_ip=str(obj.get("id.resp_h") or obj.get("dst_ip", "")),
                        dst_port=int(obj.get("id.resp_p") or obj.get("dst_port", 0)),
                        protocol=str(obj.get("proto", "tcp")).lower(),
                        service=str(obj.get("service", "-")),
                        bytes_sent=int(obj.get("orig_bytes") or 0) if str(obj.get("orig_bytes", "")).isdigit() else 0,
                        bytes_recv=int(obj.get("resp_bytes") or 0) if str(obj.get("resp_bytes", "")).isdigit() else 0,
                        duration=float(obj.get("duration") or 0.0) if str(obj.get("duration", "")).replace(".", "").isdigit() else 0.0,
                        conn_state=str(obj.get("conn_state", "")),
                        source_log="zeek",
                        details=f"Zeek uid: {obj.get('uid', '')}"
                    )
                    flows.append(flow)
                    continue
                except Exception:
                    pass

            # Handle Zeek standard TSV headers
            if line_str.startswith("#fields"):
                fields = line_str.split()[1:]
                continue
            if line_str.startswith("#"):
                continue

            # TSV row
            parts = line_str.split("\t")
            if fields and len(parts) >= len(fields):
                row = dict(zip(fields, parts))
                try:
                    ts_num = float(row.get("ts", 0))
                    ts_iso = datetime.fromtimestamp(ts_num, tz=timezone.utc).isoformat()
                except Exception:
                    ts_iso = ""

                dur = 0.0
                try:
                    dur = float(row.get("duration", 0)) if row.get("duration") != "-" else 0.0
                except Exception:
                    pass

                orig_b = int(row.get("orig_bytes", 0)) if row.get("orig_bytes", "").isdigit() else 0
                resp_b = int(row.get("resp_bytes", 0)) if row.get("resp_bytes", "").isdigit() else 0

                flows.append(FlowRecord(
                    timestamp=ts_iso,
                    src_ip=row.get("id.orig_h", ""),
                    src_port=int(row.get("id.orig_p", 0)) if row.get("id.orig_p", "").isdigit() else 0,
                    dst_ip=row.get("id.resp_h", ""),
                    dst_port=int(row.get("id.resp_p", 0)) if row.get("id.resp_p", "").isdigit() else 0,
                    protocol=row.get("proto", "tcp").lower(),
                    service=row.get("service", "-"),
                    bytes_sent=orig_b,
                    bytes_recv=resp_b,
                    duration=dur,
                    conn_state=row.get("conn_state", ""),
                    source_log="zeek",
                    details=f"Zeek conn.log ({row.get('conn_state', '')})"
                ))
        return flows

    @classmethod
    def parse_suricata_eve_json(cls, path: Union[str, Path]) -> List[FlowRecord]:
        """Parse Suricata eve.json format."""
        p = Path(path)
        if not p.exists():
            return []

        flows: List[FlowRecord] = []
        try:
            with open(p, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line_str = line.strip()
                    if not line_str or not (line_str.startswith("{") and line_str.endswith("}")):
                        continue
                    try:
                        ev = json.loads(line_str)
                    except Exception:
                        continue

                    # Filter for flow, alert, http, or dns event types
                    etype = ev.get("event_type", "")
                    if etype not in ("flow", "alert", "dns", "http", "tls"):
                        continue

                    ts = ev.get("timestamp", "")
                    src_ip = ev.get("src_ip", "")
                    src_port = int(ev.get("src_port") or 0)
                    dst_ip = ev.get("dest_ip", "")
                    dst_port = int(ev.get("dest_port") or 0)
                    proto = str(ev.get("proto", "TCP")).lower()

                    details = f"Suricata event: {etype}"
                    if etype == "alert":
                        alert_info = ev.get("alert", {})
                        details = f"Suricata ALERT: {alert_info.get('signature', 'Unknown Alert')}"

                    flow_info = ev.get("flow", {})
                    bytes_sent = flow_info.get("bytes_toclient", 0)
                    bytes_recv = flow_info.get("bytes_toserver", 0)

                    flows.append(FlowRecord(
                        timestamp=ts,
                        src_ip=src_ip,
                        src_port=src_port,
                        dst_ip=dst_ip,
                        dst_port=dst_port,
                        protocol=proto,
                        service=etype,
                        bytes_sent=bytes_sent,
                        bytes_recv=bytes_recv,
                        duration=float(flow_info.get("age", 0.0)),
                        conn_state=flow_info.get("state", etype),
                        source_log="suricata",
                        details=details
                    ))
        except Exception:
            pass
        return flows

    @classmethod
    def parse_windows_dns_log(cls, path: Union[str, Path]) -> List[FlowRecord]:
        """Parse Windows DNS query logs."""
        p = Path(path)
        if not p.exists():
            return []

        flows: List[FlowRecord] = []
        try:
            lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
            for line in lines:
                clean = line.strip()
                if not clean:
                    continue
                # If JSON line
                if clean.startswith("{") and clean.endswith("}"):
                    try:
                        it = json.loads(clean)
                        flows.append(FlowRecord(
                            timestamp=it.get("TimeCreated", datetime.now(timezone.utc).isoformat()),
                            src_ip=it.get("ClientIP", "127.0.0.1"),
                            src_port=0,
                            dst_ip=it.get("ServerIP", "127.0.0.1"),
                            dst_port=53,
                            protocol="udp",
                            service="dns",
                            bytes_sent=0,
                            bytes_recv=0,
                            duration=0.0,
                            conn_state="QUERY",
                            source_log="windows_dns",
                            details=f"Query: {it.get('QueryName', '')} Type: {it.get('QueryType', '')}"
                        ))
                    except Exception:
                        pass
        except Exception:
            pass
        return flows


    # ------------------------------------------------------------------
    # Security-event importers (roadmap D-2). Additive: these return the common
    # SecurityEvent shape from axoltek.compromise.event_importers, not FlowRecord, so the
    # existing network-flow API above is unchanged.
    # ------------------------------------------------------------------

    @classmethod
    def import_events(cls, path: Union[str, Path], kind: Optional[str] = None) -> List[Any]:
        """Import an exported EVTX (XML/JSON), Entra sign-in, M365 UAL, CloudTrail or Azure
        Activity file into normalised SecurityEvent objects (offline file import only)."""
        from axoltek.compromise.event_importers import import_events
        return import_events(path, kind)

    @classmethod
    def parse_evtx_xml(cls, path: Union[str, Path]) -> List[Any]:
        from axoltek.compromise.event_importers import parse_evtx_xml
        return parse_evtx_xml(path)

    @classmethod
    def parse_evtx_json(cls, path: Union[str, Path]) -> List[Any]:
        from axoltek.compromise.event_importers import parse_evtx_json
        return parse_evtx_json(path)

    @classmethod
    def parse_entra_signins(cls, path: Union[str, Path]) -> List[Any]:
        from axoltek.compromise.event_importers import parse_entra_signins
        return parse_entra_signins(path)

    @classmethod
    def parse_m365_ual(cls, path: Union[str, Path]) -> List[Any]:
        from axoltek.compromise.event_importers import parse_m365_ual
        return parse_m365_ual(path)

    @classmethod
    def parse_cloudtrail(cls, path: Union[str, Path]) -> List[Any]:
        from axoltek.compromise.event_importers import parse_cloudtrail
        return parse_cloudtrail(path)

    @classmethod
    def parse_azure_activity(cls, path: Union[str, Path]) -> List[Any]:
        from axoltek.compromise.event_importers import parse_azure_activity
        return parse_azure_activity(path)
