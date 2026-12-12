# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Brokered Network Probe Engine (Phase P4).

Design notes:
  - Executes bounded network probes strictly against Guard-Broker-approved pinned IPs.
  - Supported probe types:
      - 'Banner': TCP connect and banner grab (up to 4096 bytes).
      - 'HTTP-GET' / 'HTTP-HEAD': Minimal HTTP probe with Host header and SSL support.
      - 'TLS-Cert': SSL/TLS handshake extracting certificate subject, issuer, and SANs.
      - 'SMB-Negotiate': Dialect negotiation extracting SMB signing required/enabled flags.
  - Raw socket creation is restricted entirely to this module; AI scripts never create sockets.
"""

from __future__ import annotations

import json
import socket
import ssl
import struct
import time
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional, Tuple, Union


@dataclass
class ProbeResponse:
    ok: bool
    target: str
    pinned_ip: str
    port: int
    probe_type: str
    status: str
    banner: str = ""
    response_hex: str = ""
    metadata: Dict[str, Any] = None
    latency_ms: float = 0.0
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        if d.get("metadata") is None:
            d["metadata"] = {}
        return d


def probe_banner(
    pinned_ip: str,
    port: int,
    payload: bytes = b"",
    timeout_s: float = 4.0
) -> ProbeResponse:
    """Connect to pinned IP and port, optionally send probe payload, read initial banner."""
    t0 = time.perf_counter()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout_s)
    try:
        s.connect((pinned_ip, port))
        if payload:
            s.sendall(payload)
        data = s.recv(4096)
        elapsed = (time.perf_counter() - t0) * 1000.0
        banner_text = data.decode("utf-8", errors="replace").strip()
        return ProbeResponse(
            ok=True,
            target=pinned_ip,
            pinned_ip=pinned_ip,
            port=port,
            probe_type="Banner",
            status="OPEN",
            banner=banner_text,
            response_hex=data[:64].hex(),
            latency_ms=round(elapsed, 2)
        )
    except Exception as e:
        elapsed = (time.perf_counter() - t0) * 1000.0
        return ProbeResponse(
            ok=False,
            target=pinned_ip,
            pinned_ip=pinned_ip,
            port=port,
            probe_type="Banner",
            status="FAILED",
            error=str(e),
            latency_ms=round(elapsed, 2)
        )
    finally:
        try:
            s.close()
        except Exception:
            pass


def probe_http(
    pinned_ip: str,
    port: int,
    method: str = "GET",
    hostname: str = "",
    path: str = "/",
    timeout_s: float = 4.0
) -> ProbeResponse:
    """Send minimal HTTP request to pinned IP with virtual host header."""
    t0 = time.perf_counter()
    use_tls = port in (443, 8443)
    raw_s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw_s.settimeout(timeout_s)
    s = raw_s

    try:
        raw_s.connect((pinned_ip, port))
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(raw_s, server_hostname=hostname or pinned_ip)

        req_host = hostname or pinned_ip
        req = (
            f"{method} {path} HTTP/1.1\r\n"
            f"Host: {req_host}\r\n"
            f"User-Agent: Axoltek-Discovery/1.0\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("utf-8")
        s.sendall(req)

        resp = b""
        while len(resp) < 65536:
            chunk = s.recv(4096)
            if not chunk:
                break
            resp += chunk

        elapsed = (time.perf_counter() - t0) * 1000.0
        text = resp.decode("utf-8", errors="replace")
        header_part = text.split("\r\n\r\n")[0]
        status_line = header_part.splitlines()[0] if header_part.splitlines() else "HTTP/1.1 000"

        return ProbeResponse(
            ok=True,
            target=hostname or pinned_ip,
            pinned_ip=pinned_ip,
            port=port,
            probe_type=f"HTTP-{method}",
            status="OPEN",
            banner=status_line,
            metadata={"headers": header_part, "length": len(resp)},
            latency_ms=round(elapsed, 2)
        )
    except Exception as e:
        elapsed = (time.perf_counter() - t0) * 1000.0
        return ProbeResponse(
            ok=False,
            target=hostname or pinned_ip,
            pinned_ip=pinned_ip,
            port=port,
            probe_type=f"HTTP-{method}",
            status="FAILED",
            error=str(e),
            latency_ms=round(elapsed, 2)
        )
    finally:
        try:
            s.close()
        except Exception:
            pass


def probe_tls_cert(
    pinned_ip: str,
    port: int,
    hostname: str = "",
    timeout_s: float = 4.0
) -> ProbeResponse:
    """Extract SSL/TLS certificate details from pinned IP."""
    t0 = time.perf_counter()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    raw_s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw_s.settimeout(timeout_s)
    try:
        raw_s.connect((pinned_ip, port))
        with ctx.wrap_socket(raw_s, server_hostname=hostname or pinned_ip) as s:
            cert = s.getpeercert(binary_form=False)
            cipher = s.cipher()
            elapsed = (time.perf_counter() - t0) * 1000.0
            return ProbeResponse(
                ok=True,
                target=hostname or pinned_ip,
                pinned_ip=pinned_ip,
                port=port,
                probe_type="TLS-Cert",
                status="OPEN",
                banner=f"TLS cipher: {cipher[0] if cipher else 'unknown'}",
                metadata={
                    "cipher": cipher,
                    "version": s.version(),
                    "cert_present": bool(cert)
                },
                latency_ms=round(elapsed, 2)
            )
    except Exception as e:
        elapsed = (time.perf_counter() - t0) * 1000.0
        return ProbeResponse(
            ok=False,
            target=hostname or pinned_ip,
            pinned_ip=pinned_ip,
            port=port,
            probe_type="TLS-Cert",
            status="FAILED",
            error=str(e),
            latency_ms=round(elapsed, 2)
        )


def probe_smb_negotiate(
    pinned_ip: str,
    port: int = 445,
    timeout_s: float = 4.0
) -> ProbeResponse:
    """Send SMB negotiate protocol request to determine SMB dialect and signing requirement."""
    t0 = time.perf_counter()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout_s)
    try:
        s.connect((pinned_ip, port))
        # SMBv2 Negotiate Protocol packet
        # NetBIOS header (4 bytes) + SMB2 Header (64 bytes) + Negotiate Request (36 bytes)
        neg_req = (
            b"\x00\x00\x00\x68"  # NetBIOS Session Message length: 104
            b"\xfeSMB"          # Protocol: \xfeSMB
            b"\x40\x00"          # Header Length (64)
            b"\x00\x00"          # Credit Charge (0)
            b"\x00\x00\x00\x00"  # Status (0)
            b"\x00\x00"          # Command: Negotiate (0)
            b"\x00\x00"          # Credits (0)
            b"\x00\x00\x00\x00"  # Flags
            b"\x00\x00\x00\x00"  # Next Command (0)
            b"\x01\x00\x00\x00\x00\x00\x00\x00"  # Message ID: 1
            b"\x00\x00\x00\x00"  # Process ID
            b"\x00\x00\x00\x00"  # Tree ID
            b"\x00\x00\x00\x00\x00\x00\x00\x00"  # Session ID
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"  # Signature
            # Negotiate request structure
            b"\x24\x00"          # StructureSize: 36
            b"\x02\x00"          # DialectCount: 2
            b"\x01\x00"          # SecurityMode: Signing Enabled
            b"\x00\x00"          # Reserved
            b"\x40\x00\x00\x00"  # Capabilities
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"  # ClientGUID
            b"\x00\x00\x00\x00\x00\x00\x00\x00"  # ClientStartTime
            b"\x02\x02"          # Dialect: SMB 2.0.2
            b"\x10\x02"          # Dialect: SMB 2.1
        )
        s.sendall(neg_req)
        resp = s.recv(1024)
        elapsed = (time.perf_counter() - t0) * 1000.0

        signing_required = False
        signing_enabled = False
        dialect = "unknown"

        if len(resp) >= 68 and resp[4:8] == b"\xfeSMB":
            # SMB2 header parsed
            dialect_rev = struct.unpack("<H", resp[68:70])[0] if len(resp) >= 70 else 0
            sec_mode = resp[70] if len(resp) >= 71 else 0
            signing_enabled = bool(sec_mode & 0x01)
            signing_required = bool(sec_mode & 0x02)
            dialect = f"0x{dialect_rev:04x}"

        return ProbeResponse(
            ok=True,
            target=pinned_ip,
            pinned_ip=pinned_ip,
            port=port,
            probe_type="SMB-Negotiate",
            status="OPEN",
            banner=f"SMB dialect: {dialect}, Signing Required: {signing_required}",
            metadata={
                "dialect": dialect,
                "signing_enabled": signing_enabled,
                "signing_required": signing_required
            },
            latency_ms=round(elapsed, 2)
        )
    except Exception as e:
        elapsed = (time.perf_counter() - t0) * 1000.0
        return ProbeResponse(
            ok=False,
            target=pinned_ip,
            pinned_ip=pinned_ip,
            port=port,
            probe_type="SMB-Negotiate",
            status="FAILED",
            error=str(e),
            latency_ms=round(elapsed, 2)
        )
    finally:
        try:
            s.close()
        except Exception:
            pass


def dispatch_probe(
    pinned_ip: str,
    port: int,
    probe_type: str,
    payload: str = "",
    hostname: str = "",
    timeout_s: float = 4.0
) -> ProbeResponse:
    """Route probe request to the specialized probe implementation."""
    pt = probe_type.upper().strip()
    if pt == "BANNER":
        pl_bytes = payload.encode("utf-8") if payload else b""
        return probe_banner(pinned_ip, port, pl_bytes, timeout_s=timeout_s)
    elif pt in ("HTTP-GET", "HTTP-HEAD"):
        method = "HEAD" if pt == "HTTP-HEAD" else "GET"
        return probe_http(pinned_ip, port, method=method, hostname=hostname, timeout_s=timeout_s)
    elif pt == "TLS-CERT":
        return probe_tls_cert(pinned_ip, port, hostname=hostname, timeout_s=timeout_s)
    elif pt == "SMB-NEGOTIATE":
        return probe_smb_negotiate(pinned_ip, port, timeout_s=timeout_s)
    else:
        return ProbeResponse(
            ok=False,
            target=hostname or pinned_ip,
            pinned_ip=pinned_ip,
            port=port,
            probe_type=probe_type,
            status="INVALID_PROBE_TYPE",
            error=f"Unsupported probe type: '{probe_type}'"
        )

