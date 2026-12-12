# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Network guards: client IP resolution (MUST rule 6) and the never-block deny-list (MUST rules 7-8).

``client_ip`` takes the TCP peer. Forwarding headers (``X-Forwarded-For``, ``Forwarded``,
``X-Real-IP``) are honoured only when the peer itself is a configured trusted proxy; then the
right-most hop that is not a trusted proxy is used.

``never_block_reasons`` returns why an address must never be auto-blocked. An empty list means the
address is public/external and not protected. Anything unparsable is refused (fail closed).
"""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any, Iterable, List, Mapping, Optional, Sequence, Union

IPAddr = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]

CGNAT = ipaddress.ip_network("100.64.0.0/10")
_EXTRA_NEVER = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
    "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8", "2001:db8::/32", "64:ff9b::/96",
    "2002::/16", "2001::/32")]


def parse_ip(value: Any) -> Optional[IPAddr]:
    text = str(value or "").strip().strip("[]")
    if "%" in text:  # zone id
        text = text.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _networks(items: Iterable[Any]) -> List[ipaddress._BaseNetwork]:
    out = []
    for x in items or []:
        try:
            out.append(ipaddress.ip_network(str(x).strip(), strict=False))
        except ValueError:
            continue
    return out


def _in_any(ip: IPAddr, nets: Sequence[ipaddress._BaseNetwork]) -> bool:
    return any(ip.version == n.version and ip in n for n in nets)


def is_trusted_proxy(ip: Optional[IPAddr], trusted: Iterable[Any]) -> bool:
    return ip is not None and _in_any(ip, _networks(trusted))


def _forwarded_for(value: str) -> List[str]:
    out = []
    for part in value.split(","):
        for kv in part.split(";"):
            k, _, v = kv.strip().partition("=")
            if k.strip().lower() == "for":
                v = v.strip().strip('"')
                if v.startswith("["):
                    v = v[1:].split("]", 1)[0]
                elif v.count(":") == 1:
                    v = v.split(":", 1)[0]
                out.append(v)
    return out


def client_ip(peer: Any, headers: Mapping[str, str], trusted_proxies: Iterable[Any]) -> str:
    """Source IP for an inbound request. Headers are ignored unless the peer is a trusted proxy."""
    peer_ip = parse_ip(peer)
    if peer_ip is None:
        return str(peer or "")
    trusted = list(trusted_proxies or [])
    if not trusted or not is_trusted_proxy(peer_ip, trusted):
        return str(peer_ip)
    lower = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    chain: List[str] = []
    if lower.get("forwarded"):
        chain = _forwarded_for(lower["forwarded"])
    elif lower.get("x-forwarded-for"):
        chain = [x.strip() for x in lower["x-forwarded-for"].split(",") if x.strip()]
    elif lower.get("x-real-ip"):
        chain = [lower["x-real-ip"].strip()]
    for hop in reversed(chain):
        ip = parse_ip(hop)
        if ip is None:
            return str(peer_ip)  # garbage in the chain: fall back to the peer (fail safe)
        if not is_trusted_proxy(ip, trusted):
            return str(ip)
    return str(peer_ip)


def local_addresses() -> List[str]:
    """Best-effort list of this host's own addresses (used by the deny-list)."""
    out = {"127.0.0.1", "::1"}
    try:
        host = socket.gethostname()
        for info in socket.getaddrinfo(host, None):
            out.add(str(info[4][0]).split("%", 1)[0])
    except OSError:
        pass
    return sorted(out)


def _scope_ip_items(scope: Optional[Mapping[str, Any]]) -> List[str]:
    if not isinstance(scope, Mapping):
        return []
    items: List[str] = []
    for key in ("inScopeCidrs", "inScopeHosts", "neverTouchAssets", "neverIsolate", "neverAutoTouch"):
        vals = scope.get(key)
        if isinstance(vals, list):
            items.extend(str(v) for v in vals)
    return items


def never_block_reasons(ip_text: Any, cfg: Mapping[str, Any], scope: Optional[Mapping[str, Any]] = None,
                        own_addresses: Optional[Iterable[str]] = None) -> List[str]:
    """Reasons ``ip_text`` must never be auto-blocked (threat model section 5). [] = blockable."""
    ip = parse_ip(ip_text)
    if ip is None:
        return ["source IP is missing or not a valid address"]
    reasons: List[str] = []
    if ip.is_loopback:
        reasons.append("loopback")
    if ip.is_private:
        reasons.append("private / reserved range")
    if ip.is_link_local:
        reasons.append("link-local")
    if ip.is_multicast:
        reasons.append("multicast")
    if ip.is_unspecified:
        reasons.append("unspecified")
    if ip.is_reserved:
        reasons.append("reserved")
    if isinstance(ip, ipaddress.IPv4Address) and ip in CGNAT:
        reasons.append("CGNAT 100.64.0.0/10")
    if isinstance(ip, ipaddress.IPv6Address) and (ip in ipaddress.ip_network("fc00::/7")):
        reasons.append("IPv6 ULA")
    if _in_any(ip, _EXTRA_NEVER) and not reasons:
        reasons.append("special-purpose range")
    if not ip.is_global and not reasons:
        reasons.append("not a global (public) address")
    prot = cfg.get("protected") or {}
    labels = {"gateways": "configured gateway", "dnsServers": "configured DNS server",
              "domainControllers": "configured domain controller", "neverTouchHosts": "never-touch host",
              "allowList": "configured allow-list", "approverNetworks": "approver network",
              "ownAddresses": "Axoltek host address"}
    for key, label in labels.items():
        if _in_any(ip, _networks(prot.get(key) or [])):
            reasons.append(label)
    svc = cfg.get("service") or {}
    if _in_any(ip, _networks(svc.get("trustedProxies") or [])):
        reasons.append("trusted proxy")
    if _in_any(ip, _networks(_scope_ip_items(scope))):
        reasons.append("engagement in-scope or never-touch address")
    own = list(own_addresses) if own_addresses is not None else local_addresses()
    if _in_any(ip, _networks(own + [str(svc.get("bind") or "")])):
        reasons.append("Axoltek host address")
    return list(dict.fromkeys(reasons))


def is_internal(ip_text: Any) -> bool:
    ip = parse_ip(ip_text)
    return ip is None or not ip.is_global or (isinstance(ip, ipaddress.IPv4Address) and ip in CGNAT)


_IPISH = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}\b")


def contains_ip(text: str) -> bool:
    return bool(_IPISH.search(str(text or "")))
