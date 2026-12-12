# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""SSRF-hardened, pinned HTTPS client for the Wave C connectors (docs/dev/MILESTONE2-WAVE-C-CONTRACT.md 3.6).

Every outbound connector request goes through :class:`PinnedHttpsTransport`. It reuses the vetted primitives of
:mod:`axoltek.llm.openai_compat` (read-only; a test pins every private name imported here):

* ``https`` only; no user name / password, no fragment, and no query in the base URL;
* the host must be on the allow-list (``scope.activeDefence.connectorHosts``), compared exactly;
* cloud-metadata names, obfuscated IPv4 literals (``2852039166``, ``0xa9fea9fe``, ``0251.0376.0251.0376``) and
  metadata / link-local / IPv4-mapped / NAT64 / unspecified / multicast / reserved / loopback addresses are always
  refused (``openai_compat._classify_ip(allow_public=True, allow_loopback=False)``);
* the name is resolved ONCE, every address is vetted, and the TCP connection goes to a vetted address only
  (no lookup at connect time); the peer address is checked again after connecting;
* no proxy (``http.client`` never reads proxy settings), any 3xx answer is refused (never followed), TLS is verified
  against the system store or the connector's own public CA certificate (``ca_pem``).

Refusals raise :class:`SsrfRefused` before any socket is opened. The test suite installs :data:`CONNECT_GUARD`
so no test can open a non-loopback socket through this module.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
from pathlib import Path
from typing import Any, Callable, Iterable, List, Mapping, Optional, Tuple, Union
from urllib.parse import urlsplit

from axoltek.alerting.connectors.base import MAX_BODY, HttpResult
from axoltek.alerting.executor import ExecutorError
from axoltek.llm.openai_compat import (_BLOCKED_HOSTNAMES, _HOSTNAME_RE, VettedEndpoint, _classify_ip,
                                       _is_obfuscated_ip_literal, _open_pinned_socket, _PinnedHTTPSConnection)

#: The names imported from openai_compat (a lane-EXEC test pins that each one still exists there).
OPENAI_COMPAT_NAMES = ("_BLOCKED_HOSTNAMES", "_HOSTNAME_RE", "VettedEndpoint", "_classify_ip",
                       "_is_obfuscated_ip_literal", "_open_pinned_socket", "_PinnedHTTPSConnection")
METHODS = ("GET", "POST", "PATCH", "PUT", "DELETE")
MAX_URL = 2048

#: Seam: ``guard(ip, port)`` called right before a socket is opened (the test suite refuses non-loopback).
CONNECT_GUARD: Optional[Callable[[str, int], None]] = None


class SsrfRefused(ExecutorError):
    """A connector URL or address was refused. ``code`` is ``ssrf_refused`` or ``host_not_allowed``; the message
    never holds a secret."""

    def __init__(self, reason: str, code: str = "ssrf_refused"):
        super().__init__(reason)
        self.code = code


def _default_resolver(host: str) -> List[str]:
    infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    out: List[str] = []
    for info in infos:
        ip = str(info[4][0]).split("%", 1)[0]
        if ip not in out:
            out.append(ip)
    return out


def _norm_hosts(allowed_hosts: Iterable[str]) -> List[str]:
    out = []
    for h in allowed_hosts or ():
        s = str(h or "").strip().lower().rstrip(".")
        if s and s not in out:
            out.append(s)
    return out


def _split(url: str, *, allow_query: bool) -> Tuple[str, str, int, str]:
    """``(host, port, path_with_query)`` checks shared by the vetting and the request."""
    if not isinstance(url, str) or not url or len(url) > MAX_URL:
        raise SsrfRefused("url is missing or too long")
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 or c == "\\" for c in url):
        raise SsrfRefused("url holds whitespace or control characters")
    try:
        u = urlsplit(url)
        port = u.port
    except ValueError:
        raise SsrfRefused("url does not parse") from None
    if u.scheme != "https":
        raise SsrfRefused("only https is allowed")
    if u.username is not None or u.password is not None or "@" in (u.netloc or ""):
        raise SsrfRefused("user information in the url is not allowed")
    if u.fragment or "#" in url:
        raise SsrfRefused("a fragment is not allowed")
    if (u.query or "?" in url) and not allow_query:
        raise SsrfRefused("a query is not allowed in a base url")
    host = (u.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise SsrfRefused("url has no host")
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    return u.scheme, host, int(port or 443), path


#: Refused on top of ``openai_compat._classify_ip`` for connector traffic: cloud-platform service addresses that
#: answer like metadata endpoints (Azure WireServer 168.63.129.16), benchmark space, and IPv6 forms that carry an
#: IPv4 address inside (6to4, Teredo, IPv4-compatible, NAT64) or are deprecated site-local space. A connector
#: never needs any of them; an address inside them could reach a host the scope does not name.
_EXTRA_DENY = tuple(ipaddress.ip_network(n) for n in (
    "168.63.129.16/32", "198.18.0.0/15", "2002::/16", "2001::/32", "::/96", "fec0::/10", "64:ff9b::/96",
    "64:ff9b:1::/48"))


def _extra_denied(ip: Any) -> bool:
    try:
        return any(ip.version == n.version and ip in n for n in _EXTRA_DENY)
    except Exception:
        return True


def _literal(host: str) -> Optional[ipaddress._BaseAddress]:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def vet_host(host: str, port: int, *, allowed_hosts: Iterable[str],
             resolver: Optional[Callable[[str], List[str]]] = None) -> VettedEndpoint:
    """Vet one host name or address literal. RAISES :class:`SsrfRefused`."""
    if host in _BLOCKED_HOSTNAMES or host.endswith(".internal") or host == "localhost" or host.endswith(".localhost"):
        raise SsrfRefused("cloud metadata or local host names are not allowed")
    lit = _literal(host)
    if lit is None:
        if _is_obfuscated_ip_literal(host):
            raise SsrfRefused("obfuscated address literal")
        if not _HOSTNAME_RE.fullmatch(host):
            raise SsrfRefused("host name is not valid")
    else:
        if isinstance(lit, ipaddress.IPv4Address) and str(lit) != host:
            raise SsrfRefused("address literal is not in canonical form")
        if not _classify_ip(lit, allow_public=True, allow_loopback=False)[0] or _extra_denied(lit):
            raise SsrfRefused("refused address literal")
    allowed = _norm_hosts(allowed_hosts)
    if host not in allowed:
        raise SsrfRefused("host is not on the scope's allowed list", code="host_not_allowed")
    if lit is not None:
        candidates = [str(lit)]
    else:
        try:
            candidates = list((resolver or _default_resolver)(host))
        except Exception:
            raise SsrfRefused("host name could not be resolved") from None
        if not candidates:
            raise SsrfRefused("host name has no address")
    pinned: List[str] = []
    classes = set()
    for raw in candidates[:16]:
        try:
            ip = None if "%" in str(raw) else ipaddress.ip_address(str(raw))   # zone ids are refused
        except ValueError:
            ip = None
        if ip is None:
            raise SsrfRefused("resolver returned an address that is not valid")
        ok, _why, cls = _classify_ip(ip, allow_public=True, allow_loopback=False)
        if not ok or _extra_denied(ip):
            # One bad address refuses the whole name (DNS rebinding / split answers).
            raise SsrfRefused("host resolves to a refused address")
        if str(ip) not in pinned:
            pinned.append(str(ip))
            classes.add(cls)
    return VettedEndpoint(scheme="https", host=host, port=int(port), base_url=f"https://{host}:{int(port)}",
                          pinned_ips=tuple(pinned), address_classes=frozenset(classes))


def vet_connector_url(url: str, *, allowed_hosts: Iterable[str],
                      resolver: Optional[Callable[[str], List[str]]] = None) -> VettedEndpoint:
    """Vet a connector BASE url (no query). RAISES :class:`SsrfRefused` before any socket."""
    _scheme, host, port, _path = _split(url, allow_query=False)
    return vet_host(host, port, allowed_hosts=allowed_hosts, resolver=resolver)


def scope_hosts(eng: Union[str, Path]) -> List[str]:
    """``scope.activeDefence.connectorHosts`` of the engagement, lower-cased; [] when absent (fail closed)."""
    try:
        from axoltek.response import governance as gov
        ad = (gov.load_scope(eng) or {}).get("activeDefence")
        if not isinstance(ad, Mapping):
            return []
        return _norm_hosts(h for h in (ad.get("connectorHosts") or []) if isinstance(h, str))
    except Exception:
        return []


def _open_socket(ip: str, port: int, timeout: float) -> socket.socket:
    if CONNECT_GUARD is not None:
        CONNECT_GUARD(ip, port)
    return _open_pinned_socket(ip, port, timeout)


class _Conn(_PinnedHTTPSConnection):
    """openai_compat's pinned HTTPS connection, opening its socket through :func:`_open_socket` (the guard seam)."""

    def connect(self) -> None:
        raw = _open_socket(self._pinned_ip, self.port, self.timeout)
        try:
            self.sock = self._pinned_ctx.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


class PinnedHttpsTransport:
    """The real connector transport. One instance per engagement / connector; never shares state across them."""

    def __init__(self, *, allowed_hosts: Iterable[str], ca_pem: Optional[str] = None,
                 resolver: Optional[Callable[[str], List[str]]] = None):
        self.allowed_hosts = tuple(_norm_hosts(allowed_hosts))
        self._ca_pem = ca_pem if isinstance(ca_pem, str) and ca_pem.strip() else None
        self._resolver = resolver
        self.cache_key = "pinned-" + str(id(self))

    def _context(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        if self._ca_pem:
            ctx.load_verify_locations(cadata=self._ca_pem)
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx

    def request(self, method: str, url: str, *, headers: Mapping[str, str], body: Optional[bytes],
                timeout: float) -> HttpResult:
        m = str(method or "").upper()
        if m not in METHODS:
            raise SsrfRefused("method is not allowed")
        _scheme, host, port, path = _split(url, allow_query=True)
        vetted = vet_host(host, port, allowed_hosts=self.allowed_hosts, resolver=self._resolver)
        hdrs = {str(k): str(v) for k, v in (headers or {}).items()}
        for k, v in hdrs.items():
            if any(c in k + v for c in "\r\n\x00"):
                raise SsrfRefused("header holds a line break")
        ctx = self._context()
        last_exc: Optional[BaseException] = None
        for ip in vetted.pinned_ips:
            conn = _Conn(host, port, pinned_ip=ip, timeout=float(timeout), context=ctx)
            try:
                conn.connect()
            except SsrfRefused:
                conn.close()
                raise
            except (OSError, ssl.SSLError) as exc:
                conn.close()
                last_exc = exc
                continue
            try:
                conn.request(m, path, body=body, headers=hdrs)
                resp = conn.getresponse()
                status = int(resp.status)
                if 300 <= status < 400:
                    raise SsrfRefused("redirects are never followed")
                data = resp.read(MAX_BODY + 1)
                rh = {str(k): str(v) for k, v in resp.getheaders()[:64]}
                return HttpResult(status, data[:MAX_BODY], rh)
            finally:
                conn.close()
        del last_exc
        raise ExecutorError("connection failed")


def classify_error(exc: BaseException) -> str:
    """Message key suffix for a transport error (never the exception text)."""
    if isinstance(exc, SsrfRefused):
        return "host_not_allowed" if getattr(exc, "code", "") == "host_not_allowed" else "ssrf_refused"
    return "step_failed"


__all__ = ["SsrfRefused", "vet_connector_url", "vet_host", "PinnedHttpsTransport", "scope_hosts",
           "OPENAI_COMPAT_NAMES", "CONNECT_GUARD", "classify_error"]
