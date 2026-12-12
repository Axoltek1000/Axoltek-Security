# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Unit tests for host socket and persistence collection (Phase P5)."""

import os
import tempfile
from pathlib import Path

from axoltek.compromise.collector import (
    DnsCacheEntry,
    HostCompromiseCollector,
    HostCompromiseSnapshot,
    PersistenceItem,
    ProcessRecord,
    SocketConnection,
    hash_file_sha256,
)


def test_socket_connection_model():
    conn = SocketConnection(
        proto="tcp",
        local_ip="192.168.1.10",
        local_port=54321,
        remote_ip="13.32.1.1",
        remote_port=443,
        state="ESTABLISHED",
        pid=1234
    )
    assert conn.is_outbound is True
    d = conn.to_dict()
    assert d["remote_port"] == 443

    listen_conn = SocketConnection(
        proto="tcp",
        local_ip="0.0.0.0",
        local_port=80,
        remote_ip="0.0.0.0",
        remote_port=0,
        state="LISTENING",
        pid=456
    )
    assert listen_conn.is_outbound is False


def test_hash_file_sha256():
    with tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8") as f:
        f.write("test executable binary content for sha256 hashing")
        temp_name = f.name

    try:
        sha = hash_file_sha256(temp_name)
        assert len(sha) == 64
        assert sha == "688b8fa32479afb80f94a2c579a1448bdb3fcae0eea73bab055d7961be6fff6c"
    finally:
        if os.path.exists(temp_name):
            os.remove(temp_name)


def test_host_snapshot_structure():
    snapshot = HostCompromiseSnapshot(
        collected_at="2026-11-01T00:00:00Z",
        hostname="test-host",
        os_family="windows"
    )
    snapshot.connections.append(SocketConnection("tcp", "127.0.0.1", 5000, "13.32.1.1", 443, "ESTABLISHED", 100))
    snapshot.processes[100] = ProcessRecord(100, "test.exe", "C:\\test.exe", "", 0, "", "abc", True, "Signer")
    snapshot.persistence.append(PersistenceItem("service", "TestSvc", "C:\\test.exe", "Auto", "LocalSystem"))
    snapshot.dns_cache.append(DnsCacheEntry("example.com", "A", "93.184.216.34", "Success"))

    d = snapshot.to_dict()
    assert d["hostname"] == "test-host"
    assert len(d["connections"]) == 1
    assert "100" in d["processes"]
    assert len(d["persistence"]) == 1
    assert len(d["dns_cache"]) == 1
