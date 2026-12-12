# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""On-prem OpenAI-compatible transport: DNS-rebinding / TOCTOU pinning, peer re-check, zone IDs, address classes
(loopback literal only, CGNAT opt-in), policy allowedEndpoints tokens and uniform probe errors."""

from __future__ import annotations

import json
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, List, Tuple

import pytest

from axoltek.llm import openai_compat as oc
from axoltek.llm.openai_compat import (
    PROBE_UNREACHABLE_ERROR,
    PROBE_UNREACHABLE_KEY,
    ClusterConnectionRefused,
    OpenAiCompatProvider,
    VettedEndpoint,
    probe_openai_compat_cluster,
    validate_onprem_endpoint,
    vet_onprem_endpoint,
)
from axoltek.router.policy import PolicyProfile, load_policy_profiles

HOST = "cluster.lan.example"
SAFE_IP = "10.0.0.5"
METADATA_IP = "169.254.169.254"


def _gai(ip: str, port: int) -> List[Tuple[Any, ...]]:
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sockaddr = (ip, port, 0, 0) if fam == socket.AF_INET6 else (ip, port)
    return [(fam, socket.SOCK_STREAM, 6, "", sockaddr)]


class _Rebinder:
    """getaddrinfo that answers a safe LAN address first and the cloud metadata address afterwards."""

    def __init__(self, answers: List[str]):
        self.answers = list(answers)
        self.calls: List[str] = []

    def __call__(self, host, port, *args, **kwargs):
        self.calls.append(host)
        ip = self.answers[min(len(self.calls) - 1, len(self.answers) - 1)]
        return _gai(ip, int(port))


class _ConnectRecorder:
    def __init__(self):
        self.addresses: List[Tuple[str, int]] = []

    def __call__(self, address, timeout):
        self.addresses.append((str(address[0]), int(address[1])))
        raise ConnectionRefusedError("test: nothing listening")


@pytest.fixture
def rebinding(monkeypatch):
    resolver = _Rebinder([SAFE_IP, METADATA_IP])
    connector = _ConnectRecorder()
    monkeypatch.setattr(oc.socket, "getaddrinfo", resolver)
    monkeypatch.setattr(oc, "_create_connection", connector)
    return resolver, connector


def _start_server(handler_cls) -> Tuple[int, Any]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    def stop():
        srv.shutdown()
        srv.server_close()

    return srv.server_address[1], stop


# --------------------------------------------------------------------------- DNS rebinding / TOCTOU

def test_probe_resolves_once_and_never_connects_to_rebound_address(rebinding):
    resolver, connector = rebinding
    res = probe_openai_compat_cluster(f"http://{HOST}:8000", policy_id="five-eyes-gov")
    assert res["ok"] is False and res["verified"] is False
    assert res["error"] == PROBE_UNREACHABLE_ERROR and res["error_key"] == PROBE_UNREACHABLE_KEY
    assert resolver.calls == [HOST], "the probe must resolve the hostname exactly once"
    assert connector.addresses == [(SAFE_IP, 8000)]
    assert all(ip != METADATA_IP for ip, _ in connector.addresses)


def test_vetted_endpoint_is_reused_without_a_second_lookup(rebinding):
    resolver, connector = rebinding
    vetted, reason, ssrf = vet_onprem_endpoint(f"http://{HOST}:8000", policy_ids=["eu-regulated"])
    assert vetted is not None, reason
    assert vetted.pinned_ips == (SAFE_IP,) and vetted.address_classes == frozenset({"private-lan"})
    # The resolver would now answer 169.254.169.254, but a vetted probe must not ask it again.
    probe_openai_compat_cluster(f"http://{HOST}:8000", policy_ids=["eu-regulated"], vetted=vetted)
    probe_openai_compat_cluster(f"http://{HOST}:8000", policy_ids=["eu-regulated"], vetted=vetted)
    assert resolver.calls == [HOST]
    assert connector.addresses == [(SAFE_IP, 8000), (SAFE_IP, 8000)]


def test_provider_generate_pins_each_call_and_refuses_rebound_answer(rebinding):
    resolver, connector = rebinding
    prov = OpenAiCompatProvider(model_id="llama4:maverick", base_url=f"http://{HOST}:8000", timeout=2.0)
    first = prov.generate("hello")
    assert first.is_valid is False
    assert connector.addresses == [(SAFE_IP, 8000)]
    second = prov.generate("hello")      # the resolver now answers the metadata IP: refused before any connect
    assert second.is_valid is False and "169.254" in (second.validation_error or "")
    assert connector.addresses == [(SAFE_IP, 8000)]
    assert resolver.calls == [HOST, HOST]


def test_mixed_resolution_with_any_blocked_address_is_refused(monkeypatch):
    connector = _ConnectRecorder()
    monkeypatch.setattr(oc.socket, "getaddrinfo", lambda h, p, *a, **k: _gai(SAFE_IP, p) + _gai(METADATA_IP, p))
    monkeypatch.setattr(oc, "_create_connection", connector)
    res = probe_openai_compat_cluster(f"http://{HOST}:8000")
    assert res["ok"] is False and res["ssrf_blocked"] is True
    assert connector.addresses == []


def test_peer_address_mismatch_after_connect_is_refused(monkeypatch):
    seen: List[str] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_a):
            return

        def do_GET(self):
            seen.append(self.path)
            self.send_response(200)
            self.end_headers()

    port, stop = _start_server(Handler)
    try:
        real_create = socket.create_connection
        # The vetted address is 10.0.0.5, but the kernel hands back a socket connected somewhere else.
        monkeypatch.setattr(oc, "_create_connection", lambda addr, timeout: real_create(("127.0.0.1", port), timeout))
        vetted = VettedEndpoint(scheme="http", host=HOST, port=port, base_url=f"http://{HOST}:{port}",
                                pinned_ips=(SAFE_IP,), address_classes=frozenset({"private-lan"}))
        with pytest.raises(ClusterConnectionRefused):
            oc._pinned_request(vetted, "GET", "/v1/models", headers={}, timeout=2.0, max_bytes=1024)
        res = probe_openai_compat_cluster(f"http://{HOST}:{port}", vetted=vetted)
        assert res["ok"] is False and res["error"] == PROBE_UNREACHABLE_ERROR
        assert seen == [], "no request may be sent over a socket whose peer is not the vetted address"
    finally:
        stop()


def test_pinned_connection_sends_original_host_header_without_dns(monkeypatch):
    seen_hosts: List[str] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_a):
            return

        def do_GET(self):
            seen_hosts.append(self.headers.get("Host", ""))
            raw = json.dumps({"object": "list", "data": [{"id": "llama4:maverick"}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    port, stop = _start_server(Handler)

    def no_dns(*_a, **_k):
        raise AssertionError("pinned transport must never resolve the hostname again")

    try:
        monkeypatch.setattr(oc.socket, "getaddrinfo", no_dns)
        vetted = VettedEndpoint(scheme="http", host=HOST, port=port, base_url=f"http://{HOST}:{port}",
                                pinned_ips=("127.0.0.1",), address_classes=frozenset({"loopback"}))
        status, _hdrs, body = oc._pinned_request(vetted, "GET", "/v1/models", headers={"Accept": "application/json"},
                                                 timeout=3.0, max_bytes=4096)
        assert status == 200 and b"llama4:maverick" in body
        assert seen_hosts == [f"{HOST}:{port}"]
    finally:
        stop()


def test_https_pinned_connection_uses_hostname_for_sni_and_verification(monkeypatch):
    a, b = socket.socketpair()
    try:
        monkeypatch.setattr(oc, "_create_connection", lambda addr, timeout: a)
        peer_ip = a.getpeername()[0] if a.family in (socket.AF_INET, socket.AF_INET6) else None
        if peer_ip is None:
            pytest.skip("socketpair is not an IP socket on this platform")
        calls: List[Any] = []

        class Ctx:
            # What http.client.HTTPSConnection reads from a context on Python 3.11 to 3.13.
            verify_mode = ssl.CERT_REQUIRED
            check_hostname = True
            post_handshake_auth = None

            def set_alpn_protocols(self, _protocols):
                pass

            def wrap_socket(self, sock, server_hostname=None):
                calls.append(server_hostname)
                return sock

        conn = oc._PinnedHTTPSConnection(HOST, 443, pinned_ip=peer_ip, timeout=2.0, context=Ctx())
        conn.connect()
        assert calls == [HOST]
    finally:
        a.close()
        b.close()


# --------------------------------------------------------------------------- address classes / zone IDs

@pytest.mark.parametrize("url", [
    "http://[fe80::1%25eth0]:8000",
    "http://[fd12::1%25eth0]:8000",
    "http://[fe80::1%eth0]:8000",
])
def test_ipv6_zone_ids_are_refused(url):
    ok, norm, reason = validate_onprem_endpoint(url, resolve_dns=False)
    assert not ok and norm is None and "zone" in reason.lower()


def test_resolved_zone_id_is_refused(monkeypatch):
    monkeypatch.setattr(oc.socket, "getaddrinfo",
                        lambda h, p, *a, **k: [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fd12::1", p, 0, 3))])
    ok, _norm, reason = validate_onprem_endpoint(f"http://{HOST}:8000")
    assert not ok and "zone" in reason.lower()


def test_hostname_resolving_to_loopback_is_refused_but_literals_are_allowed(monkeypatch):
    monkeypatch.setattr(oc.socket, "getaddrinfo", lambda h, p, *a, **k: _gai("127.0.0.1", p))
    ok, _n, reason = validate_onprem_endpoint(f"http://{HOST}:8000", allowlisted_hosts=[HOST])
    assert not ok and "loopback" in reason.lower()
    for literal in ("http://127.0.0.1:8000", "http://[::1]:8000"):
        assert validate_onprem_endpoint(literal)[0] is True


def test_localhost_is_pinned_to_ipv4_loopback_without_dns(monkeypatch):
    def no_dns(*_a, **_k):
        raise AssertionError("localhost must not be resolved through DNS or hosts files")

    monkeypatch.setattr(oc.socket, "getaddrinfo", no_dns)
    vetted, reason, _ssrf = vet_onprem_endpoint("http://localhost:8000", policy_ids=["five-eyes-gov"])
    assert vetted is not None, reason
    assert vetted.pinned_ips == ("127.0.0.1",) and vetted.address_classes == frozenset({"loopback"})


def test_cgnat_is_refused_by_default_and_allowed_only_on_explicit_opt_in():
    ok, _n, reason = validate_onprem_endpoint("http://100.100.1.2:8000", resolve_dns=False)
    assert not ok and "100.64.0.0/10" in reason
    ok2, norm2, _ = validate_onprem_endpoint("http://100.100.1.2:8000", resolve_dns=False, allow_cgnat=True)
    assert ok2 and norm2 == "http://100.100.1.2:8000"
    # The Alibaba metadata address inside 100.64.0.0/10 stays blocked even with the opt-in.
    ok3, _n3, _r3 = validate_onprem_endpoint("http://100.100.100.200:80", resolve_dns=False, allow_cgnat=True)
    assert not ok3
    # Opt-in plus a policy: five-eyes-gov lists onprem-private-lan, air-gapped never allows clusters.
    assert validate_onprem_endpoint("http://100.100.1.2:8000", allow_cgnat=True, policy_id="five-eyes-gov")[0]
    assert not validate_onprem_endpoint("http://100.100.1.2:8000", allow_cgnat=True,
                                        policy_id="air-gapped-local-only")[0]


# --------------------------------------------------------------------------- policy allowedEndpoints tokens

def test_shipped_profiles_declare_onprem_tokens():
    profiles = load_policy_profiles()
    for pid in ("unrestricted", "five-eyes-gov", "eu-regulated"):
        eps = profiles[pid].allowed_endpoints
        assert "onprem-private-lan" in eps and "onprem-loopback" in eps, pid
    air = profiles["air-gapped-local-only"]
    assert not any(e.startswith("onprem-") for e in air.allowed_endpoints)
    assert "openai_compat" not in air.allowed_providers


def test_policy_without_lan_token_refuses_lan_cluster():
    strict = PolicyProfile(id="loopback-only", name="x", description="", prohibited_origins=[], required_tags=[],
                           allowed_providers=["openai_compat"], allowed_endpoints=["onprem-loopback"])
    assert strict.onprem_endpoint_decision("http://10.0.0.5:8000", {"private-lan"})[0] is False
    assert strict.onprem_endpoint_decision("http://127.0.0.1:8000", {"loopback"})[0] is True
    assert strict.onprem_endpoint_decision("http://gpu.lan:8000", set())[0] is False   # unknown = LAN token needed
    explicit = PolicyProfile(id="exact", name="x", description="", prohibited_origins=[], required_tags=[],
                             allowed_providers=["openai_compat"], allowed_endpoints=["https://gpu.example.net:8443"])
    assert explicit.onprem_endpoint_decision("https://gpu.example.net:8443", {"public"})[0] is True
    assert explicit.onprem_endpoint_decision("https://other.example.net:8443", {"public"})[0] is False


def test_allowlisted_public_host_still_needs_an_exact_policy_url():
    url = "http://8.8.8.8:8000"
    assert validate_onprem_endpoint(url, allowlisted_hosts=["8.8.8.8"])[0] is True
    ok, _n, reason = validate_onprem_endpoint(url, allowlisted_hosts=["8.8.8.8"], policy_id="five-eyes-gov")
    assert not ok and "exact url" in reason.lower()


def test_multiple_policies_must_all_allow_the_endpoint():
    ok, _n, reason = validate_onprem_endpoint("http://10.0.0.5:8000", resolve_dns=False,
                                              policy_ids=["five-eyes-gov", "air-gapped-local-only"])
    assert not ok and "air-gapped-local-only" in reason


# --------------------------------------------------------------------------- uniform probe errors

def test_probe_errors_are_uniform_for_closed_non_http_and_non_openai_ports():
    # 1. closed port
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    closed_port = s.getsockname()[1]
    s.close()

    # 2. a non-HTTP service that writes a banner and hangs up
    banner = socket.socket()
    banner.bind(("127.0.0.1", 0))
    banner.listen(4)
    banner_port = banner.getsockname()[1]

    def serve_banner():
        for _ in range(2):
            try:
                c, _ = banner.accept()
            except OSError:
                return
            c.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
            c.close()

    threading.Thread(target=serve_banner, daemon=True).start()

    # 3. an HTTP server that is not OpenAI-compatible
    class NotFound(BaseHTTPRequestHandler):
        def log_message(self, *_a):
            return

        def do_GET(self):
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    http_port, stop = _start_server(NotFound)
    try:
        results = [
            probe_openai_compat_cluster(f"http://127.0.0.1:{p}", timeout=2.0)
            for p in (closed_port, banner_port, http_port)
        ]
    finally:
        stop()
        banner.close()
    errors = {(r["ok"], r["verified"], r["error"], r["error_key"], r["ssrf_blocked"]) for r in results}
    assert errors == {(False, False, PROBE_UNREACHABLE_ERROR, PROBE_UNREACHABLE_KEY, False)}


def test_probe_failures_are_padded_to_the_timeout_so_port_state_has_no_timing_oracle():
    import time as _time

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    closed_port = s.getsockname()[1]
    s.close()

    banner = socket.socket()
    banner.bind(("127.0.0.1", 0))
    banner.listen(4)
    banner_port = banner.getsockname()[1]

    def serve_banner():
        try:
            c, _ = banner.accept()
        except OSError:
            return
        c.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
        c.close()

    threading.Thread(target=serve_banner, daemon=True).start()
    timeout = 0.6
    elapsed = []
    try:
        for p in (closed_port, banner_port):
            t0 = _time.monotonic()
            res = probe_openai_compat_cluster(f"http://127.0.0.1:{p}", timeout=timeout)
            elapsed.append(_time.monotonic() - t0)
            assert res["error_key"] == PROBE_UNREACHABLE_KEY
    finally:
        banner.close()
    # Neither the instant RST nor the instant banner answers faster than the timeout floor.
    assert all(e >= timeout - 0.05 for e in elapsed), elapsed


def test_probe_padding_sleeps_only_the_remaining_time_and_never_on_ssrf_refusal(monkeypatch):
    clock = {"t": 100.0}
    slept: List[float] = []
    monkeypatch.setattr(oc, "_probe_clock", lambda: clock["t"])
    monkeypatch.setattr(oc, "_probe_sleep", lambda s: slept.append(s))

    def fail_after(*_a, **_k):
        clock["t"] += 0.4
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(oc, "_pinned_request", fail_after)
    res = probe_openai_compat_cluster("http://127.0.0.1:9", timeout=2.0)
    assert res["error_key"] == PROBE_UNREACHABLE_KEY
    assert slept == [pytest.approx(1.6)]

    # Validation refusals (SSRF) are not padded: they reveal nothing about the network.
    slept.clear()
    res = probe_openai_compat_cluster("http://169.254.169.254/", timeout=2.0)
    assert res["ssrf_blocked"] is True
    assert slept == []
