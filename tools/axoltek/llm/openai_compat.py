# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""
Axoltek On-Prem OpenAI-Compatible Provider & SSRF-Hardened Cluster Probe
========================================================================
Supports self-hosted / LAN / datacenter inference servers exposing the OpenAI-compatible
``/v1/models`` and ``/v1/chat/completions`` endpoints (``vLLM``, ``SGLang``, ``llama.cpp``).

Security invariants:
- Standard library only (``http.client`` / ``ssl`` / ``socket``); zero shell or subprocess invocation.
- Strict SSRF protection: refuses non-http(s) schemes, embedded credentials, query/fragment
  smuggling, arbitrary paths, HTTP redirects, cloud metadata endpoints (``169.254.0.0/16``,
  ``fe80::/10``, ``fd00:ec2::254``, ``100.100.100.200``, ``192.0.0.192``, ``metadata.google.internal``),
  IPv4-mapped IPv6 bypasses (``::ffff:169.254.169.254``), integer/octal/hex IP obfuscation,
  IPv6 zone IDs (``fe80::1%eth0``), unspecified (``0.0.0.0``, ``::``), broadcast, and multicast addresses.
- Address classes: loopback is accepted only when typed as a loopback literal (``127.0.0.0/8``, ``::1``,
  ``localhost``); a hostname that resolves to loopback is refused. RFC 1918 / ULA addresses are private LAN.
  Carrier-grade NAT (``100.64.0.0/10``) is refused unless the operator explicitly opts in (``allow_cgnat``).
  Public addresses are refused unless the host is explicitly allowlisted.
- DNS-rebinding / TOCTOU safe: the hostname is resolved ONCE, every resolved address is vetted, and the TCP
  connection is pinned to a vetted address (the original hostname is still sent as the HTTP ``Host`` header and
  used for TLS SNI and certificate hostname verification). The peer address is re-checked after connect.
- Never routes through inherited ``HTTP(S)_PROXY`` settings and never follows HTTP 3xx redirects.
- Probe failures after validation return one uniform message and error key, and every such failure is padded
  to a minimum response time (the probe timeout) so a closed port, a silent open port and a banner-sending
  service do not answer at visibly different speeds. This blunts, but cannot fully eliminate, timing-based
  port probing (a slow peer can still exceed the timeout); the probe endpoint must stay token-guarded and
  operator-driven.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from axoltek.llm.base import LlmProvider, LlmResponse
from axoltek.llm.redaction import sanitize_error_text

MAX_PROBE_BYTES = 2 * 1024 * 1024
MAX_CHAT_BYTES = 4 * 1024 * 1024
DEFAULT_PROBE_TIMEOUT_S = 3.0
DEFAULT_CHAT_TIMEOUT_S = 60.0

#: Uniform probe error (and its i18n key) for every failure after the endpoint passed validation:
#: connection refused, timeout, TLS failure, non-HTTP service, non-200 status, redirect, bad JSON.
PROBE_UNREACHABLE_ERROR = "Endpoint not reachable or not an OpenAI-compatible server."
PROBE_UNREACHABLE_KEY = "wb.err_cluster_unreachable"

# Clock / sleep used to pad post-validation probe failures to a fixed minimum time (timing-oracle blunting).
# Module-level so tests can substitute a fake clock instead of really waiting.
_probe_clock = time.monotonic
_probe_sleep = time.sleep

ADDRESS_CLASS_LOOPBACK = "loopback"
ADDRESS_CLASS_PRIVATE_LAN = "private-lan"
ADDRESS_CLASS_CGNAT = "cgnat"
ADDRESS_CLASS_PUBLIC = "public"

_ALLOWED_PATHS = ("", "/", "/v1", "/v1/", "/v1/models", "/v1/chat/completions")
_BLOCKED_HOSTNAMES = frozenset({
    "metadata",
    "metadata.goog",
    "metadata.google.internal",
    "metadata.azure.com",
    "metadata.packet.net",
    "instance-data",
    "0.0.0.0",
})
_HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)

_LINK_LOCAL_V4 = ipaddress.ip_network("169.254.0.0/16")
_NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
_EXPLICIT_METADATA_IPS = frozenset({
    ipaddress.ip_address("100.100.100.200"),   # Alibaba Cloud IMDS
    ipaddress.ip_address("192.0.0.192"),       # Oracle Cloud IMDS
    ipaddress.ip_address("255.255.255.255"),   # IPv4 broadcast
    ipaddress.ip_address("fd00:ec2::254"),     # AWS IPv6 IMDS
})
_LOOPBACK_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),       # IPv4 loopback
    ipaddress.ip_network("::1/128"),           # IPv6 loopback
)
_PRIVATE_LAN_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),        # RFC 1918 Class A LAN
    ipaddress.ip_network("172.16.0.0/12"),     # RFC 1918 Class B LAN
    ipaddress.ip_network("192.168.0.0/16"),    # RFC 1918 Class C LAN
    ipaddress.ip_network("fc00::/7"),          # IPv6 Unique Local Address (ULA)
)
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")  # Carrier-grade NAT / mesh VPN (opt-in only)


class ClusterConnectionRefused(Exception):
    """Raised when a pinned connection would violate the SSRF guard (redirect, peer-address mismatch)."""


@dataclass(frozen=True)
class VettedEndpoint:
    """A validated on-prem endpoint. ``pinned_ips`` are the only addresses a connection may use."""

    scheme: str
    host: str
    port: int
    base_url: str
    pinned_ips: Tuple[str, ...] = ()
    address_classes: FrozenSet[str] = field(default_factory=frozenset)


def _unwrap_ip(ip_obj: ipaddress._BaseAddress) -> ipaddress._BaseAddress:
    """Unwrap IPv4-mapped or NAT64 IPv6 addresses so metadata checks cannot be bypassed via IPv6."""
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            return ip_obj.ipv4_mapped
        if ip_obj in _NAT64_WELL_KNOWN:
            return ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
    return ip_obj


def _classify_ip(
    raw_ip: ipaddress._BaseAddress,
    *,
    allow_public: bool = False,
    allow_cgnat: bool = False,
    allow_loopback: bool = True,
) -> Tuple[bool, str, str]:
    """Return ``(ok, reason, address_class)`` for one IP address (SSRF, metadata and LAN boundaries)."""
    if getattr(raw_ip, "scope_id", None):
        return False, f"Refused IPv6 address with a zone ID '{raw_ip}' (SSRF protection).", ""
    if raw_ip in _EXPLICIT_METADATA_IPS:
        return False, f"Refused cloud metadata or broadcast IP '{raw_ip}' (SSRF protection).", ""
    ip_obj = _unwrap_ip(raw_ip)
    if ip_obj in _EXPLICIT_METADATA_IPS:
        return False, f"Refused cloud metadata or broadcast IP '{ip_obj}' (SSRF protection).", ""
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _LINK_LOCAL_V4:
        return False, f"Refused link-local / cloud metadata IP '{ip_obj}' in 169.254.0.0/16 (SSRF protection).", ""
    if ip_obj.is_link_local:
        return False, f"Refused link-local IP '{ip_obj}' (SSRF protection).", ""
    if ip_obj.is_unspecified:
        return False, f"Refused unspecified IP '{ip_obj}' (SSRF protection).", ""
    if ip_obj.is_multicast:
        return False, f"Refused multicast IP '{ip_obj}' (SSRF protection).", ""
    if isinstance(ip_obj, ipaddress.IPv4Address) and (int(ip_obj) >> 28) == 0xF:
        return False, f"Refused reserved IP '{ip_obj}' (SSRF protection).", ""

    if any(ip_obj in net for net in _LOOPBACK_NETS):
        if allow_loopback:
            return True, "ok", ADDRESS_CLASS_LOOPBACK
        return (
            False,
            "Refused a hostname that resolves to a loopback address (SSRF protection); "
            "enter 127.0.0.1, ::1 or localhost explicitly for a cluster on this computer.",
            "",
        )
    if any(ip_obj in net for net in _PRIVATE_LAN_NETS):
        return True, "ok", ADDRESS_CLASS_PRIVATE_LAN
    if ip_obj in _CGNAT_NET:
        if allow_cgnat or allow_public:
            return True, "ok", ADDRESS_CLASS_CGNAT
        return (
            False,
            f"Refused carrier-grade NAT / mesh VPN address '{ip_obj}' (100.64.0.0/10): allow this range for the "
            "cluster explicitly in the GUI first.",
            "",
        )
    if allow_public:
        return True, "ok", ADDRESS_CLASS_PUBLIC
    return (
        False,
        f"Refused non-private IP '{ip_obj}': on-prem cluster endpoints must reside on loopback or "
        "private LAN ranges unless explicitly allowlisted.",
        "",
    )


def _check_ip_ssrf(
    raw_ip: ipaddress._BaseAddress,
    *,
    allow_public: bool = False,
    allow_cgnat: bool = False,
    allow_loopback: bool = True,
) -> Tuple[bool, str]:
    """Validate a single IP address against SSRF, link-local metadata, and private LAN boundaries."""
    ok, reason, _cls = _classify_ip(
        raw_ip, allow_public=allow_public, allow_cgnat=allow_cgnat, allow_loopback=allow_loopback
    )
    return ok, reason


def _is_obfuscated_ip_literal(host: str) -> bool:
    """Detect decimal-integer, hex, or octal IPv4 obfuscation tricks (e.g. 2852039166, 0xa9fea9fe, 0251.0376...)."""
    if not host:
        return False
    if host.isdigit() or host.startswith("0x"):
        return True
    parts = host.split(".")
    if all(p.isdigit() or p.startswith("0x") for p in parts if p):
        return True
    return False


def _policy_list(policy_id: Optional[str], policy_ids: Optional[Iterable[str]]) -> List[str]:
    out: List[str] = []
    for p in ([policy_id] if policy_id is not None else []) + list(policy_ids or []):
        s = str(p if p is not None else "")
        if s not in out:
            out.append(s)
    return out


def _vet_endpoint(
    endpoint_url: str,
    *,
    policy_ids: Sequence[str] = (),
    allowlisted_hosts: Optional[Sequence[str]] = None,
    resolve_dns: bool = True,
    allow_cgnat: bool = False,
) -> Tuple[Optional[VettedEndpoint], str, bool]:
    """Validate an endpoint. Returns ``(vetted_or_None, reason, ssrf_blocked)``.

    With ``resolve_dns=True`` a hostname is resolved exactly once and the result is pinned in
    ``VettedEndpoint.pinned_ips``; callers must connect through :func:`_pinned_request`, never by name.
    """
    if not isinstance(endpoint_url, str):
        return None, "Cluster endpoint URL must be a non-empty http(s) URL.", True
    raw = endpoint_url.strip()
    if not raw or len(raw) > 256:
        return None, "Cluster endpoint URL must be between 1 and 256 characters.", True
    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in raw):
        return None, "Cluster endpoint URL contains control or whitespace characters.", True

    try:
        parts = urlsplit(raw)
    except ValueError:
        return None, "Malformed cluster endpoint URL.", True

    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        return None, f"Unsupported URL scheme '{scheme or 'none'}': only http and https are allowed.", True

    if parts.username or parts.password:
        return None, "Embedded credentials in cluster endpoint URLs are refused.", True
    if parts.query or parts.fragment:
        return None, "Query parameters and fragments are not permitted in cluster base URLs.", True

    if "%" in (parts.netloc or ""):
        return None, "IPv6 zone IDs and percent-encoded hosts are refused (SSRF protection).", True

    try:
        port = parts.port
    except ValueError:
        return None, "Invalid TCP port in cluster endpoint URL.", True

    if port is not None and not (1 <= port <= 65535):
        return None, "TCP port must be in 1..65535.", True

    path = parts.path or ""
    if path not in _ALLOWED_PATHS:
        return None, f"Unexpected endpoint path '{path}': supply base URL or /v1 only.", True

    host = (parts.hostname or "").strip().lower().rstrip(".")
    if not host:
        return None, "Cluster endpoint URL is missing a hostname or IP address.", True

    if host in _BLOCKED_HOSTNAMES:
        return None, f"Refused cloud metadata / reserved host '{host}' (SSRF protection).", True

    allow_set = {
        str(h).strip().lower().rstrip(".")
        for h in (allowlisted_hosts or ())
        if isinstance(h, str) and str(h).strip()
    }
    is_allowlisted = host in allow_set
    effective_port = port or (443 if scheme == "https" else 80)
    pinned: List[str] = []
    classes: set = set()

    if host == "localhost":
        # Never resolved through DNS / hosts files: 'localhost' always means this computer's IPv4 loopback.
        pinned = ["127.0.0.1"]
        classes = {ADDRESS_CLASS_LOOPBACK}
    else:
        parsed_ip: Optional[ipaddress._BaseAddress] = None
        try:
            parsed_ip = ipaddress.ip_address(host)
        except ValueError:
            parsed_ip = None

        if parsed_ip is not None:
            ok_ip, ip_reason, cls = _classify_ip(
                parsed_ip, allow_public=is_allowlisted, allow_cgnat=allow_cgnat, allow_loopback=True
            )
            if not ok_ip:
                return None, ip_reason, True
            pinned = [str(parsed_ip)]
            classes = {cls}
        else:
            if ":" in host or _is_obfuscated_ip_literal(host):
                return None, f"Refused malformed or obfuscated IP literal '{host}' (SSRF protection).", True
            if not _HOSTNAME_RE.match(host):
                return None, f"Invalid hostname '{host}'.", True
            if resolve_dns:
                try:
                    infos = socket.getaddrinfo(host, effective_port, type=socket.SOCK_STREAM)
                except socket.gaierror:
                    return None, f"Could not resolve cluster hostname '{host}'.", False
                except Exception as exc:
                    return None, f"Hostname lookup failed for '{host}': {type(exc).__name__}.", False

                if not infos:
                    return None, f"No network addresses resolved for '{host}'.", False

                for info in infos:
                    sockaddr = info[4]
                    addr_str = str(sockaddr[0])
                    if "%" in addr_str or (len(sockaddr) >= 4 and sockaddr[3]):
                        return None, f"Host '{host}' resolved to an address with an IPv6 zone ID (SSRF protection).", True
                    try:
                        ip_candidate = ipaddress.ip_address(addr_str)
                    except ValueError:
                        return None, f"Unparseable resolved address for '{host}'.", True
                    # Hostnames never get the loopback exemption: that is reserved for typed loopback literals.
                    ok_ip, ip_reason, cls = _classify_ip(
                        ip_candidate, allow_public=is_allowlisted, allow_cgnat=allow_cgnat, allow_loopback=False
                    )
                    if not ok_ip:
                        return None, f"Host '{host}' resolved to blocked IP ({ip_reason})", True
                    if str(ip_candidate) not in pinned:
                        pinned.append(str(ip_candidate))
                    classes.add(cls)
            # resolve_dns=False: structural check only; classes stay empty ("unknown") and nothing is pinned, so
            # the endpoint cannot be connected to until it is vetted again with DNS.

    shown_host = f"[{host}]" if ":" in host else host
    normalized = f"{scheme}://{shown_host}:{port}" if port is not None else f"{scheme}://{shown_host}"

    # Jurisdiction / zero-egress policy boundary (after SSRF validation so SSRF is always flagged first).
    # Every listed policy must allow the provider AND this address class (allowedEndpoints tokens or exact URL).
    if policy_ids:
        from axoltek.router.policy import resolve_policy_profile
        for pid in policy_ids:
            policy = resolve_policy_profile(pid)
            if policy is None:
                return None, f"Unknown AI policy '{pid}'; refusing cluster endpoint (fail closed).", False
            ok_pol, why = policy.onprem_endpoint_decision(normalized, classes or {"unknown"})
            if not ok_pol:
                return None, why, False

    vetted = VettedEndpoint(
        scheme=scheme,
        host=host,
        port=effective_port,
        base_url=normalized,
        pinned_ips=tuple(pinned),
        address_classes=frozenset(classes),
    )
    return vetted, "ok", False


def _validate_onprem_endpoint_detail(
    endpoint_url: str,
    *,
    policy_id: Optional[str] = None,
    allowlisted_hosts: Optional[Sequence[str]] = None,
    resolve_dns: bool = True,
    allow_cgnat: bool = False,
    policy_ids: Optional[Sequence[str]] = None,
) -> Tuple[bool, Optional[str], str, bool]:
    """Internal validator returning ``(ok, normalized_base_url, reason, ssrf_blocked)``."""
    vetted, reason, ssrf = _vet_endpoint(
        endpoint_url,
        policy_ids=_policy_list(policy_id, policy_ids),
        allowlisted_hosts=allowlisted_hosts,
        resolve_dns=resolve_dns,
        allow_cgnat=allow_cgnat,
    )
    if vetted is None:
        return False, None, reason, ssrf
    return True, vetted.base_url, "ok", False


def validate_onprem_endpoint(
    endpoint_url: str,
    *,
    policy_id: Optional[str] = None,
    allowlisted_hosts: Optional[Sequence[str]] = None,
    resolve_dns: bool = True,
    allow_cgnat: bool = False,
    policy_ids: Optional[Sequence[str]] = None,
) -> Tuple[bool, Optional[str], str]:
    """Validate and normalize an on-prem OpenAI-compatible base URL.

    Returns ``(ok, normalized_base_url, reason)``. Validation alone never makes a connection safe: connect only
    through :func:`vet_onprem_endpoint` + the pinned transport used by the probe and provider.
    """
    ok, norm, reason, _ssrf = _validate_onprem_endpoint_detail(
        endpoint_url,
        policy_id=policy_id,
        allowlisted_hosts=allowlisted_hosts,
        resolve_dns=resolve_dns,
        allow_cgnat=allow_cgnat,
        policy_ids=policy_ids,
    )
    return ok, norm, reason


def vet_onprem_endpoint(
    endpoint_url: str,
    *,
    policy_ids: Optional[Sequence[str]] = None,
    allowlisted_hosts: Optional[Sequence[str]] = None,
    allow_cgnat: bool = False,
) -> Tuple[Optional[VettedEndpoint], str, bool]:
    """Resolve ONCE, vet every address under every policy, and return the pinned endpoint.

    Returns ``(vetted_or_None, reason, ssrf_blocked)``. Pass the result to :func:`probe_openai_compat_cluster`
    (``vetted=``) so the probe connects only to the addresses checked here.
    """
    return _vet_endpoint(
        endpoint_url,
        policy_ids=_policy_list(None, policy_ids),
        allowlisted_hosts=allowlisted_hosts,
        resolve_dns=True,
        allow_cgnat=allow_cgnat,
    )


# ---------------------------------------------------------------------------
# Pinned transport (no DNS at connect time, no proxies, no redirects)
# ---------------------------------------------------------------------------

def _create_connection(address: Tuple[str, int], timeout: float) -> socket.socket:
    """Open a TCP connection to an already-vetted IP literal (separate function so tests can observe it).

    Built by hand instead of ``socket.create_connection`` so no name lookup of any kind happens at connect time."""
    ip_obj = ipaddress.ip_address(address[0])
    family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect((str(ip_obj), int(address[1])))
    except BaseException:
        sock.close()
        raise
    return sock


def _open_pinned_socket(pinned_ip: str, port: int, timeout: float) -> socket.socket:
    sock = _create_connection((pinned_ip, port), timeout)
    try:
        peer = sock.getpeername()
        peer_ip = ipaddress.ip_address(str(peer[0]).split("%", 1)[0])
        if peer_ip != ipaddress.ip_address(pinned_ip):
            raise ClusterConnectionRefused("peer address did not match the vetted address")
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
    except BaseException:
        sock.close()
        raise
    return sock


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP connection whose TCP socket goes to a vetted IP; ``Host`` still carries the original hostname."""

    def __init__(self, host: str, port: int, *, pinned_ip: str, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = _open_pinned_socket(self._pinned_ip, self.port, self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS variant: pinned TCP socket, TLS SNI and certificate hostname verification for the original name."""

    def __init__(self, host: str, port: int, *, pinned_ip: str, timeout: float,
                 context: Optional[ssl.SSLContext] = None):
        ctx = context or ssl.create_default_context()
        super().__init__(host, port, timeout=timeout, context=ctx)
        self._pinned_ip = pinned_ip
        self._pinned_ctx = ctx

    def connect(self) -> None:
        raw = _open_pinned_socket(self._pinned_ip, self.port, self.timeout)
        try:
            self.sock = self._pinned_ctx.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def _pinned_request(
    vetted: VettedEndpoint,
    method: str,
    path: str,
    *,
    headers: Dict[str, str],
    body: Optional[bytes] = None,
    timeout: float,
    max_bytes: int,
) -> Tuple[int, Any, bytes]:
    """Send one request to a vetted endpoint over a pinned connection. Returns ``(status, headers, body)``.

    Tries each vetted address in turn only while CONNECTING (so a request body is never sent twice).
    Raises :class:`ClusterConnectionRefused` for redirects / peer mismatch, ``OSError`` etc. otherwise.
    """
    if not vetted.pinned_ips:
        raise ClusterConnectionRefused("endpoint has no vetted address (resolve and vet it first)")
    last_exc: Optional[BaseException] = None
    for ip in vetted.pinned_ips:
        if vetted.scheme == "https":
            conn: http.client.HTTPConnection = _PinnedHTTPSConnection(
                vetted.host, vetted.port, pinned_ip=ip, timeout=timeout
            )
        else:
            conn = _PinnedHTTPConnection(vetted.host, vetted.port, pinned_ip=ip, timeout=timeout)
        try:
            try:
                conn.connect()
            except ClusterConnectionRefused:
                raise
            except (OSError, ssl.SSLError) as exc:
                last_exc = exc
                continue
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            status = int(resp.status)
            if 300 <= status < 400:
                raise ClusterConnectionRefused(f"HTTP redirect refused by SSRF guard ({status})")
            raw = resp.read(max_bytes + 1)
            return status, resp.headers, raw
        finally:
            conn.close()
    raise last_exc if last_exc is not None else OSError("no vetted address could be reached")


def _detect_server_kind(headers: Any, body: Dict[str, Any]) -> str:
    """Infer vLLM / SGLang / llama.cpp from response headers and /v1/models metadata."""
    server_hdr = ""
    try:
        server_hdr = f"{headers.get('Server', '')} {headers.get('X-Powered-By', '')}".lower()
    except Exception:
        server_hdr = ""

    owned_tokens: List[str] = [server_hdr]
    for item in (body.get("data") or []) if isinstance(body.get("data"), list) else []:
        if isinstance(item, dict):
            owned_tokens.append(str(item.get("owned_by") or "").lower())
            owned_tokens.append(str(item.get("root") or "").lower())

    joined = " ".join(owned_tokens)
    if "vllm" in joined:
        return "vllm"
    if "sglang" in joined:
        return "sglang"
    if "llamacpp" in joined or "llama.cpp" in joined or "llama-server" in joined:
        return "llama.cpp"
    return "openai_compat"


def probe_openai_compat_cluster(
    endpoint_url: str,
    *,
    api_key: Optional[str] = None,
    timeout: float = DEFAULT_PROBE_TIMEOUT_S,
    policy_id: Optional[str] = None,
    allowlisted_hosts: Optional[Sequence[str]] = None,
    allow_cgnat: bool = False,
    policy_ids: Optional[Sequence[str]] = None,
    vetted: Optional[VettedEndpoint] = None,
) -> Dict[str, Any]:
    """SSRF-hardened probe of an on-prem OpenAI-compatible server (vLLM / SGLang / llama.cpp) via GET /v1/models.

    ``policy_id`` / ``policy_ids``: every policy must allow the endpoint, and each advertised model must meet
    every policy. ``vetted``: an endpoint already returned by :func:`vet_onprem_endpoint` (resolved once and
    pinned); when given, ``endpoint_url`` is not resolved again.

    Never raises; returns a JSON-safe dictionary suitable for GUI and CLI consumption.
    """
    pols = _policy_list(policy_id, policy_ids)
    base_result: Dict[str, Any] = {
        "ok": False,
        "verified": False,
        "provider": "openai_compat",
        "endpoint": None,
        "server_kind": "openai_compat",
        "models": [],
        "eligible_models": [],
        "blocked_models": [],
        "tier_promoted": 0,
        "tier_id": "",
        "error": None,
        "error_key": None,
        "ssrf_blocked": False,
    }

    if vetted is None:
        vetted, reason, ssrf_blocked = _vet_endpoint(
            endpoint_url,
            policy_ids=pols,
            allowlisted_hosts=allowlisted_hosts,
            resolve_dns=True,
            allow_cgnat=allow_cgnat,
        )
        if vetted is None:
            base_result["error"] = reason
            base_result["ssrf_blocked"] = ssrf_blocked
            return base_result

    norm_url = vetted.base_url
    base_result["endpoint"] = norm_url
    headers: Dict[str, str] = {
        "User-Agent": "AxoltekPlatform/1.0",
        "Accept": "application/json",
    }
    clean_key = (api_key or "").strip()
    if clean_key:
        headers["Authorization"] = f"Bearer {clean_key}"

    eff_timeout = max(0.2, min(float(timeout or DEFAULT_PROBE_TIMEOUT_S), 30.0))
    started = _probe_clock()

    def _unreachable() -> Dict[str, Any]:
        # Pad every post-validation failure to at least the probe timeout so response time does not tell
        # closed, silent-open and banner-sending ports apart.
        remaining = eff_timeout - (_probe_clock() - started)
        if remaining > 0:
            try:
                _probe_sleep(remaining)
            except Exception:
                pass
        base_result["error"] = PROBE_UNREACHABLE_ERROR
        base_result["error_key"] = PROBE_UNREACHABLE_KEY
        return base_result

    try:
        status, resp_headers, raw = _pinned_request(
            vetted, "GET", "/v1/models", headers=headers, timeout=eff_timeout, max_bytes=MAX_PROBE_BYTES
        )
    except Exception:
        # Uniform on purpose (refused / timeout / TLS / redirect / not HTTP); _unreachable() also pads the
        # response time, so neither the message nor the latency is a clean port-state oracle.
        return _unreachable()
    finally:
        headers.pop("Authorization", None)

    if status != 200 or len(raw) > MAX_PROBE_BYTES:
        return _unreachable()
    try:
        doc = json.loads(raw.decode("utf-8"))
    except Exception:
        return _unreachable()
    if not isinstance(doc, dict) or not isinstance(doc.get("data"), list):
        return _unreachable()

    models: List[str] = []
    for item in doc["data"]:
        if isinstance(item, dict):
            mid = str(item.get("id") or "").strip()
            if mid and len(mid) <= 160 and mid not in models:
                models.append(mid)

    eligible: List[str] = []
    blocked: List[Dict[str, str]] = []
    if pols:
        from axoltek.router.policy import can_select_model
        for mid in models:
            allowed, why = True, ""
            for pid in pols:
                # The endpoint itself was already vetted under every policy above; only the model is checked here.
                allowed, why = can_select_model(pid, mid, provider="openai_compat")
                if not allowed:
                    break
            if allowed:
                eligible.append(mid)
            else:
                blocked.append({"model": mid, "reason": why})
    else:
        eligible = list(models)

    base_result.update(
        ok=True,
        verified=True,
        server_kind=_detect_server_kind(resp_headers, doc),
        models=models,
        eligible_models=eligible,
        blocked_models=blocked,
        tier_promoted=4,
        tier_id="TIER_4_FORTUNE500_CLUSTER",
        error=None,
        error_key=None,
    )
    return base_result


def list_openai_compat_models(
    endpoint_url: str,
    *,
    api_key: Optional[str] = None,
    timeout: float = DEFAULT_PROBE_TIMEOUT_S,
    policy_id: Optional[str] = None,
    allowlisted_hosts: Optional[Sequence[str]] = None,
    allow_cgnat: bool = False,
) -> Optional[List[str]]:
    """Return model IDs advertised by an on-prem OpenAI-compatible server, or None on failure."""
    res = probe_openai_compat_cluster(
        endpoint_url,
        api_key=api_key,
        timeout=timeout,
        policy_id=policy_id,
        allowlisted_hosts=allowlisted_hosts,
        allow_cgnat=allow_cgnat,
    )
    if not res.get("ok"):
        return None
    return list(res.get("eligible_models") if policy_id is not None else res.get("models") or [])


def _strip_reasoning_think_block(text: str) -> str:
    """Strip a leading ``<think>...</think>`` CoT block emitted by DeepSeek-R1 / Qwen3 before JSON output."""
    stripped = text.lstrip()
    if stripped.startswith("<think>"):
        end_idx = stripped.find("</think>")
        if end_idx != -1:
            return stripped[end_idx + len("</think>"):].strip()
    return text.strip()


class OpenAiCompatProvider(LlmProvider):
    """On-prem OpenAI-compatible ``/v1/chat/completions`` provider (vLLM, SGLang, llama.cpp)."""

    def __init__(
        self,
        model_id: str,
        base_url: str = "http://127.0.0.1:8000",
        api_key: Optional[str] = None,
        timeout: float = DEFAULT_CHAT_TIMEOUT_S,
        allowlisted_hosts: Optional[Sequence[str]] = None,
        allow_cgnat: bool = False,
    ):
        from axoltek.llm.providers import ProviderRefused

        super().__init__(model_id=model_id, provider_name="openai_compat")
        self.allowlisted_hosts = tuple(allowlisted_hosts or ())
        self.allow_cgnat = bool(allow_cgnat)
        ok, norm_url, reason = validate_onprem_endpoint(
            base_url,
            allowlisted_hosts=self.allowlisted_hosts,
            resolve_dns=False,
            allow_cgnat=self.allow_cgnat,
        )
        if not ok or not norm_url:
            raise ProviderRefused(f"On-prem OpenAI-compatible endpoint refused: {reason}")
        self.base_url = norm_url
        self.api_key = (api_key or "").strip()
        self.timeout = float(timeout)

    def _refused(self, message: str) -> LlmResponse:
        return LlmResponse(
            text="",
            data=None,
            model_id=self.model_id,
            provider=self.provider_name,
            is_valid=False,
            validation_error=sanitize_error_text(message, self.api_key),
        )

    def generate(
        self,
        prompt: str,
        system: str = "",
        schema: Optional[Dict[str, Any]] = None,
        temperature: float = 0.2,
        options: Optional[Dict[str, Any]] = None,
    ) -> LlmResponse:
        # Resolve and vet the host once per call, then connect ONLY to the vetted address(es): a DNS answer that
        # changes between this check and the connection (rebinding) can never redirect the request.
        vetted, reason, _ssrf = _vet_endpoint(
            self.base_url,
            allowlisted_hosts=self.allowlisted_hosts,
            resolve_dns=True,
            allow_cgnat=self.allow_cgnat,
        )
        if vetted is None:
            return self._refused(f"OpenAI-compatible endpoint refused: {reason}")

        messages: List[Dict[str, str]] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})

        payload: Dict[str, Any] = {
            "model": self.model_id,
            "messages": messages,
            "temperature": temperature,
            "stream": False,
        }
        if options and isinstance(options.get("max_tokens"), int):
            payload["max_tokens"] = int(options["max_tokens"])

        if schema:
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": "axoltek_response",
                    "strict": True,
                    "schema": schema,
                },
            }

        headers: Dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "AxoltekPlatform/1.0",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        req_data = json.dumps(payload).encode("utf-8")
        try:
            status, _hdrs, raw_bytes = _pinned_request(
                vetted,
                "POST",
                "/v1/chat/completions",
                headers=headers,
                body=req_data,
                timeout=self.timeout,
                max_bytes=MAX_CHAT_BYTES,
            )
        except ClusterConnectionRefused as exc:
            return self._refused(f"OpenAI-compatible request refused: {exc}")
        except Exception as exc:
            return self._refused(f"OpenAI-compatible request error: {type(exc).__name__}: {exc}")

        if status != 200:
            return self._refused(f"OpenAI-compatible request failed: HTTP {status}.")
        if len(raw_bytes) > MAX_CHAT_BYTES:
            return self._refused("OpenAI-compatible execution failed: response exceeded 4 MiB cap.")
        try:
            body = json.loads(raw_bytes.decode("utf-8"))
        except Exception as exc:
            return self._refused(f"OpenAI-compatible execution failed: {type(exc).__name__}.")

        choices = body.get("choices") if isinstance(body, dict) else None
        raw_text = ""
        if isinstance(choices, list) and choices and isinstance(choices[0], dict):
            msg = choices[0].get("message")
            if isinstance(msg, dict):
                raw_text = str(msg.get("content") or "").strip()

        if schema and raw_text:
            raw_text = _strip_reasoning_think_block(raw_text)

        usage = body.get("usage") if isinstance(body, dict) and isinstance(body.get("usage"), dict) else {}
        measured = isinstance(usage.get("prompt_tokens"), int) and isinstance(usage.get("completion_tokens"), int)
        in_tok = int(usage["prompt_tokens"]) if isinstance(usage.get("prompt_tokens"), int) else (len(prompt) // 4)
        out_tok = int(usage["completion_tokens"]) if isinstance(usage.get("completion_tokens"), int) else (len(raw_text) // 4)
        digest = ""
        if isinstance(body, dict) and isinstance(body.get("system_fingerprint"), str):
            digest = body["system_fingerprint"].strip()

        data, is_valid, val_err = self.parse_and_validate(raw_text, schema)
        return LlmResponse(
            text=raw_text,
            data=data,
            model_id=self.model_id,
            provider=self.provider_name,
            input_tokens=in_tok,
            output_tokens=out_tok,
            tokens_measured=measured,
            is_valid=is_valid,
            validation_error=val_err,
            model_digest=digest,
        )
