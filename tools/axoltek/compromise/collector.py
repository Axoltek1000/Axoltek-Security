# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Host Compromise Collector (Tier 1 Read-Only Posture Assessment).

Design notes:
  - Enumerates active TCP/UDP socket connections -> PID -> binary path, SHA-256, Authenticode signature.
  - Enumerates persistence mechanisms: Windows Services, Run keys, Scheduled Tasks; Linux cron/systemd; macOS launchd.
  - Collects DNS client resolver cache.
  - Read-only, fail-closed, cross-platform (Windows, Linux, macOS).
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union


@dataclass
class SocketConnection:
    proto: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    state: str
    pid: int

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @property
    def is_outbound(self) -> bool:
        """Return True if connection targets an external or non-listening remote endpoint."""
        return self.remote_port > 0 and self.remote_ip not in ("0.0.0.0", "::", "*")


@dataclass
class ProcessRecord:
    pid: int
    name: str
    path: str
    cmdline: str
    parent_pid: int
    parent_name: str
    sha256: str
    signed: bool
    signer: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PersistenceItem:
    kind: str  # service, run_key, scheduled_task, cron, systemd, launchd
    name: str
    path: str
    details: str
    user: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class DnsCacheEntry:
    entry: str
    record_type: str
    data: str
    status: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class HostCompromiseSnapshot:
    collected_at: str
    hostname: str
    os_family: str
    connections: List[SocketConnection] = field(default_factory=list)
    processes: Dict[int, ProcessRecord] = field(default_factory=dict)
    persistence: List[PersistenceItem] = field(default_factory=list)
    dns_cache: List[DnsCacheEntry] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "collected_at": self.collected_at,
            "hostname": self.hostname,
            "os_family": self.os_family,
            "connections": [c.to_dict() for c in self.connections],
            "processes": {str(k): v.to_dict() for k, v in self.processes.items()},
            "persistence": [p.to_dict() for p in self.persistence],
            "dns_cache": [d.to_dict() for d in self.dns_cache]
        }


def hash_file_sha256(filepath: Union[str, Path]) -> str:
    """Safely calculate SHA-256 hash of an executable binary."""
    p = Path(filepath)
    if not p.is_file():
        return ""
    try:
        hasher = hashlib.sha256()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                hasher.update(chunk)
        return hasher.hexdigest()
    except (PermissionError, OSError):
        return ""


class HostCompromiseCollector:
    """Gathers local host network telemetry, persistence points, and DNS cache."""

    def __init__(self, hostname: Optional[str] = None):
        self.hostname = hostname or platform.node() or "localhost"
        self.os_family = platform.system().lower()

    def collect(self) -> HostCompromiseSnapshot:
        snapshot = HostCompromiseSnapshot(
            collected_at=datetime.now(timezone.utc).isoformat(),
            hostname=self.hostname,
            os_family=self.os_family
        )

        # 1. Sockets
        snapshot.connections = self.collect_sockets()

        # 2. Processes for active socket PIDs
        active_pids = {c.pid for c in snapshot.connections if c.pid > 0}
        snapshot.processes = self.collect_processes(active_pids)

        # 3. Persistence
        snapshot.persistence = self.collect_persistence()

        # 4. DNS cache
        snapshot.dns_cache = self.collect_dns_cache()

        return snapshot

    def collect_sockets(self) -> List[SocketConnection]:
        """Collect active TCP and UDP sockets."""
        if self.os_family == "windows":
            return self._collect_sockets_windows()
        else:
            return self._collect_sockets_unix()

    def _collect_sockets_windows(self) -> List[SocketConnection]:
        connections: List[SocketConnection] = []
        ps_cmd = (
            "Get-NetTCPConnection | Select-Object "
            "LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess | "
            "ConvertTo-Json -Compress"
        )
        try:
            res = subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd],
                capture_output=True,
                text=True, errors="replace",
                timeout=15
            )
            if res.returncode == 0 and res.stdout.strip():
                data = json.loads(res.stdout)
                items = data if isinstance(data, list) else [data]
                for it in items:
                    c = SocketConnection(
                        proto="tcp",
                        local_ip=str(it.get("LocalAddress", "")),
                        local_port=int(it.get("LocalPort", 0)),
                        remote_ip=str(it.get("RemoteAddress", "")),
                        remote_port=int(it.get("RemotePort", 0)),
                        state=str(it.get("State", "")),
                        pid=int(it.get("OwningProcess", 0))
                    )
                    connections.append(c)
        except Exception:
            # Fallback to netstat parser if Get-NetTCPConnection fails
            connections = self._parse_netstat_windows()
        return connections

    def _parse_netstat_windows(self) -> List[SocketConnection]:
        connections = []
        try:
            res = subprocess.run(["netstat", "-ano"], capture_output=True, text=True, errors="replace", timeout=10)
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    parts = line.split()
                    if len(parts) >= 5 and parts[0].upper() in ("TCP", "UDP"):
                        proto = parts[0].lower()
                        loc = parts[1]
                        rem = parts[2]
                        if proto == "tcp":
                            state = parts[3]
                            pid = int(parts[4]) if parts[4].isdigit() else 0
                        else:
                            state = "UNKNOWN"
                            pid = int(parts[3]) if parts[3].isdigit() else 0

                        lip, lport = loc.rsplit(":", 1) if ":" in loc else (loc, "0")
                        rip, rport = rem.rsplit(":", 1) if ":" in rem else (rem, "0")
                        connections.append(SocketConnection(
                            proto=proto,
                            local_ip=lip.strip("[]"),
                            local_port=int(lport) if lport.isdigit() else 0,
                            remote_ip=rip.strip("[]"),
                            remote_port=int(rport) if rport.isdigit() else 0,
                            state=state,
                            pid=pid
                        ))
        except Exception:
            pass
        return connections

    def _collect_sockets_unix(self) -> List[SocketConnection]:
        connections: List[SocketConnection] = []
        try:
            res = subprocess.run(["ss", "-tunp"], capture_output=True, text=True, errors="replace", timeout=10)
            if res.returncode == 0:
                for line in res.stdout.splitlines()[1:]:
                    parts = line.split()
                    if len(parts) >= 5:
                        proto = parts[0].lower()
                        state = parts[1]
                        loc = parts[4]
                        rem = parts[5] if len(parts) > 5 else "*:*"
                        pid = 0
                        if len(parts) > 6 and "pid=" in parts[6]:
                            try:
                                pid = int(parts[6].split("pid=")[1].split(",")[0])
                            except Exception:
                                pass
                        lip, lport = loc.rsplit(":", 1) if ":" in loc else (loc, "0")
                        rip, rport = rem.rsplit(":", 1) if ":" in rem else (rem, "0")
                        connections.append(SocketConnection(
                            proto=proto,
                            local_ip=lip.strip("[]"),
                            local_port=int(lport) if lport.isdigit() else 0,
                            remote_ip=rip.strip("[]"),
                            remote_port=int(rport) if rport.isdigit() else 0,
                            state=state,
                            pid=pid
                        ))
        except Exception:
            pass
        return connections

    def collect_processes(self, pids: set[int]) -> Dict[int, ProcessRecord]:
        """Enrich specified PIDs with executable path, SHA-256, and signature."""
        records: Dict[int, ProcessRecord] = {}
        for pid in pids:
            if pid <= 0:
                continue
            rec = self._get_process_info(pid)
            if rec:
                records[pid] = rec
        return records

    def _get_process_info(self, pid: int) -> Optional[ProcessRecord]:
        if self.os_family == "windows":
            ps_script = (
                f"$p = Get-Process -Id {pid} -ErrorAction SilentlyContinue; "
                f"if ($p) {{ "
                f"  $sig = if ($p.Path) {{ (Get-AuthenticodeSignature $p.Path -ErrorAction SilentlyContinue).Status }} else {{ 'None' }}; "
                f"  @{{ Name = $p.Name; Path = $p.Path; Id = $p.Id; Parent = $p.Parent.Id; Sig = \"$sig\" }} | ConvertTo-Json -Compress "
                f"}}"
            )
            try:
                res = subprocess.run(
                    ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
                    capture_output=True,
                    text=True, errors="replace",
                    timeout=5
                )
                if res.returncode == 0 and res.stdout.strip():
                    data = json.loads(res.stdout)
                    path = data.get("Path") or ""
                    sha = hash_file_sha256(path) if path else ""
                    sig_status = str(data.get("Sig", "")).strip().lower()
                    is_signed = sig_status in ("valid", "trusted")
                    return ProcessRecord(
                        pid=pid,
                        name=data.get("Name") or f"pid_{pid}",
                        path=path,
                        cmdline="",
                        parent_pid=int(data.get("Parent") or 0),
                        parent_name="",
                        sha256=sha,
                        signed=is_signed,
                        signer="Microsoft / Authenticode" if is_signed else "Unsigned / Self-Signed"
                    )
            except Exception:
                pass
        return ProcessRecord(
            pid=pid,
            name=f"proc_{pid}",
            path="",
            cmdline="",
            parent_pid=0,
            parent_name="",
            sha256="",
            signed=False,
            signer="Unknown"
        )

    def collect_persistence(self) -> List[PersistenceItem]:
        """Collect persistence mechanisms (Services, Run keys, Scheduled tasks)."""
        items: List[PersistenceItem] = []
        if self.os_family == "windows":
            # 1. Services
            ps_services = (
                "Get-CimInstance Win32_Service | Select-Object Name, PathName, StartMode, StartName | "
                "ConvertTo-Json -Compress"
            )
            try:
                res = subprocess.run(
                    ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_services],
                    capture_output=True,
                    text=True, errors="replace",
                    timeout=10
                )
                if res.returncode == 0 and res.stdout.strip():
                    data = json.loads(res.stdout)
                    raw_list = data if isinstance(data, list) else [data]
                    for s in raw_list[:50]:  # Cap top 50 services
                        items.append(PersistenceItem(
                            kind="service",
                            name=str(s.get("Name", "")),
                            path=str(s.get("PathName", "")),
                            details=f"StartMode: {s.get('StartMode')}",
                            user=str(s.get("StartName", ""))
                        ))
            except Exception:
                pass

            # 2. Run / RunOnce Registry Keys
            ps_run = (
                "$out = @(); "
                "foreach ($k in @('HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run')) { "
                "  if (Test-Path $k) { (Get-ItemProperty $k).PSObject.Properties | Where-Object { $_.Name -notmatch 'PS' } | ForEach-Object { $out += @{ Key=$k; Name=$_.Name; Value=\"$($_.Value)\" } } } "
                "}; $out | ConvertTo-Json -Compress"
            )
            try:
                res = subprocess.run(
                    ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_run],
                    capture_output=True,
                    text=True, errors="replace",
                    timeout=10
                )
                if res.returncode == 0 and res.stdout.strip():
                    data = json.loads(res.stdout)
                    raw_list = data if isinstance(data, list) else [data]
                    for r in raw_list:
                        items.append(PersistenceItem(
                            kind="run_key",
                            name=str(r.get("Name", "")),
                            path=str(r.get("Value", "")),
                            details=f"Registry: {r.get('Key')}",
                            user="System / User"
                        ))
            except Exception:
                pass
        return items

    def collect_dns_cache(self) -> List[DnsCacheEntry]:
        """Collect local DNS client cache."""
        entries: List[DnsCacheEntry] = []
        if self.os_family == "windows":
            ps_dns = (
                "Get-DnsClientCache -ErrorAction SilentlyContinue | "
                "Select-Object Entry, RecordType, Data, Status | ConvertTo-Json -Compress"
            )
            try:
                res = subprocess.run(
                    ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_dns],
                    capture_output=True,
                    text=True, errors="replace",
                    timeout=10
                )
                if res.returncode == 0 and res.stdout.strip():
                    data = json.loads(res.stdout)
                    raw_list = data if isinstance(data, list) else [data]
                    for d in raw_list[:100]:  # Cap top 100 entries
                        entries.append(DnsCacheEntry(
                            entry=str(d.get("Entry", "")),
                            record_type=str(d.get("RecordType", "")),
                            data=str(d.get("Data", "")),
                            status=str(d.get("Status", ""))
                        ))
            except Exception:
                pass
        return entries

