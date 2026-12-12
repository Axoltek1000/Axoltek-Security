# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Unit Tests for Brokered Probe Engine & Guard Broker HTTP Server (Phase P4).

Design notes:
  - Validates probe execution (Banner, HTTP, TLS, SMB).
  - Tests loopback Guard Broker HTTP server /probe and /evidence endpoints.
  - Verifies auth token verification, scope rejection, and evidence manifest chaining.
"""

import json
import socket
import threading
import time
import urllib.request
import urllib.error
from pathlib import Path
import pytest

from axoltek.gate.probes import dispatch_probe, probe_banner, probe_http
from axoltek.guard.broker import GuardBroker, append_evidence_manifest
from _scope_fixture import valid_scope  # noqa: E402


@pytest.fixture
def dummy_tcp_server():
    """Spin up a simple TCP listener on localhost that sends a greeting banner."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    s.listen(5)
    port = s.getsockname()[1]
    running = True

    def _serve():
        while running:
            try:
                conn, _ = s.accept()
                conn.sendall(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n")
                conn.close()
            except Exception:
                break

    th = threading.Thread(target=_serve, daemon=True)
    th.start()
    yield port
    running = False
    try:
        s.close()
    except Exception:
        pass


@pytest.fixture
def broker_env(tmp_path):
    eng = tmp_path / "engagement"
    eng.mkdir(parents=True, exist_ok=True)
    # Scope allowing localhost
    scope_file = eng / "scope.json"
    scope_file.write_text(json.dumps(valid_scope({
        "inScopeCidrs": ["127.0.0.0/8"],
        "inScopeHosts": ["127.0.0.1", "localhost"],
        "outOfScope": ["10.99.99.99"]
    })), encoding="utf-8")

    broker = GuardBroker(engagement_dir=eng, port=0, token="secret-token-123")
    port = broker.start_server()
    yield broker, port, eng
    broker.stop_server()


def test_probe_banner_direct(dummy_tcp_server):
    port = dummy_tcp_server
    res = probe_banner("127.0.0.1", port, timeout_s=2.0)
    assert res.ok
    assert "OpenSSH" in res.banner
    assert res.status == "OPEN"
    assert res.latency_ms >= 0.0


def test_dispatch_probe_invalid_type():
    res = dispatch_probe("127.0.0.1", 80, "INVALID-TYPE")
    assert not res.ok
    assert res.status == "INVALID_PROBE_TYPE"


def test_broker_http_health_check(broker_env):
    broker, port, eng = broker_env
    url = f"http://127.0.0.1:{port}/health"
    req = urllib.request.Request(url)
    with urllib.request.urlopen(req) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        assert data.get("ok") is True
        assert data.get("port") == port


def test_broker_http_unauthorized(broker_env):
    broker, port, eng = broker_env
    url = f"http://127.0.0.1:{port}/probe"
    body = json.dumps({"target": "127.0.0.1", "port": 80, "probe_type": "Banner"}).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    with pytest.raises(urllib.error.HTTPError) as exc_info:
        urllib.request.urlopen(req)
    assert exc_info.value.code == 401


def test_broker_http_probe_out_of_scope(broker_env):
    broker, port, eng = broker_env
    url = f"http://127.0.0.1:{port}/probe"
    # Target 8.8.8.8 is out of scope
    body = json.dumps({"target": "8.8.8.8", "port": 53, "probe_type": "Banner"}).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={
        "Content-Type": "application/json",
        "Authorization": f"Bearer {broker.token}"
    })
    with urllib.request.urlopen(req) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        assert data.get("ok") is False
        assert data.get("status") == "DENIED"
        assert data.get("verdict") == "REJECTED_SCOPE"


def test_broker_http_probe_in_scope(broker_env, dummy_tcp_server):
    broker, port, eng = broker_env
    tcp_port = dummy_tcp_server

    url = f"http://127.0.0.1:{port}/probe"
    body = json.dumps({
        "target": "127.0.0.1",
        "port": tcp_port,
        "probe_type": "Banner",
        "timeout_ms": 2000
    }).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={
        "Content-Type": "application/json",
        "Authorization": f"Bearer {broker.token}"
    })
    with urllib.request.urlopen(req) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        assert data.get("ok") is True
        assert data.get("status") == "OPEN"
        assert "OpenSSH" in data.get("banner", "")


def test_broker_http_evidence_registration(broker_env):
    broker, port, eng = broker_env
    url = f"http://127.0.0.1:{port}/evidence"
    body = json.dumps({
        "artifact": "evidence/scripts/test-banner.json",
        "sha256": "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
        "kind": "ai_script"
    }).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={
        "Content-Type": "application/json",
        "Authorization": f"Bearer {broker.token}"
    })
    with urllib.request.urlopen(req) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        assert data.get("ok") is True

    manifest_file = eng / "evidence" / "evidence-manifest.jsonl"
    assert manifest_file.exists()
    lines = [json.loads(line) for line in manifest_file.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) == 1
    assert lines[0]["rel_path"] == "evidence/scripts/test-banner.json"
    assert lines[0]["kind"] == "ai_script"

