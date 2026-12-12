# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Suite-wide test hygiene: no test may write into the operator's real home directory.

Several GUI handlers persist per-user state under ``~/.axoltek`` (operator signing keys,
acceptable-use acknowledgement, RF activity log). Tests exercise those handlers directly, so
without this fixture every run left junk files (e.g. a new ``operator-*.key``) in the real
home folder. ``os.path.expanduser`` and ``Path.home`` read USERPROFILE on Windows and HOME on
POSIX, so both are pointed at a per-test temporary directory.
"""
import os

import pytest

# Session-wide (module fixtures, import-time code and background threads included, which the per-test home below
# does not cover): the audit-anchor store refuses any folder outside the temp folder while this is set, so a test
# can never write anchors into the real profile of this computer (axoltek.agent.audit_anchor.anchor_root).
os.environ["AXOLTEK_TEST_RUN"] = "1"


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path_factory, monkeypatch):
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    if os.name == "nt":
        drive, rest = os.path.splitdrive(str(home))
        monkeypatch.setenv("HOMEDRIVE", drive)
        monkeypatch.setenv("HOMEPATH", rest)
    yield home


@pytest.fixture(autouse=True)
def _aup_server_enforcement_off_by_default(request, monkeypatch):
    """The GUI's server-side AUP gate (LB-07) is covered by its own tests
    (test_release_p3_security.py, marked ``aup_enforced``); every other GUI test runs as an
    operator who has already accepted the policy."""
    import sys
    if request.node.get_closest_marker("aup_enforced"):
        return
    gs = sys.modules.get("gui_server")
    if gs is not None and hasattr(gs, "AUP_SERVER_ENFORCEMENT"):
        monkeypatch.setattr(gs, "AUP_SERVER_ENFORCEMENT", False)


@pytest.fixture(autouse=True)
def _readiness_enforcement_off_by_default(request, monkeypatch):
    """The "Ready to run?" gate on /api/run-assessment is covered by its own tests (marked
    ``readiness_enforced``, test_gui_scope_editors.py); older run tests use minimal fixture engagements."""
    import sys
    if request.node.get_closest_marker("readiness_enforced"):
        return
    gs = sys.modules.get("gui_server")
    if gs is not None and hasattr(gs, "READINESS_SERVER_ENFORCEMENT"):
        monkeypatch.setattr(gs, "READINESS_SERVER_ENFORCEMENT", False)


def pytest_configure(config):
    config.addinivalue_line("markers", "aup_enforced: run with the GUI server-side AUP gate active")
    config.addinivalue_line("markers", "readiness_enforced: run with the GUI 'Ready to run?' gate active")


@pytest.fixture(autouse=True)
def _no_real_person_notifications(monkeypatch):
    """Wave 4: a watch pass that leaves a new card notifies the first person through the alert channel. No test may
    send a real message: the default sender is replaced by one that refuses (tests that check the notice pass
    their own recording fake)."""
    try:
        from axoltek.swarm import person_notify
    except Exception:
        return
    monkeypatch.setattr(person_notify, "DEFAULT_SENDER_FACTORY", lambda eng, cfg: (lambda person, msg: False))
    try:
        from axoltek.swarm import approver_devices
    except Exception:
        return
    # Enrolment links and new-device notices go only to the approver's own channel; tests capture them with
    # fixtures_seal.LinkOutbox (send=...), never the real channel.
    monkeypatch.setattr(approver_devices, "DEFAULT_SENDER_FACTORY", lambda eng, cfg: (lambda person, msg: False))


@pytest.fixture(autouse=True)
def _wave5_no_real_execution(monkeypatch, _isolated_home):
    """Wave 5 (docs/dev/SWARM-WAVE5-CONTRACT.md 7): no test may start a real catalogue command, build the real OS
    sandbox backends or launch the real canary, write the key ceremony outside the isolated home / temp folder, or
    change file permissions with icacls. Tests use FakeExecBackend, FakeSandboxBackends and FakeCanaryLauncher."""
    import tempfile
    from pathlib import Path

    def _refuse(*_a, **_k):
        raise RuntimeError("real execution / OS sandbox backends are refused under pytest")

    try:
        from axoltek.remediation import executor
        monkeypatch.setattr(executor, "REAL_BACKEND_GUARD", _refuse)
    except Exception:
        pass
    try:
        from axoltek.swarm import os_sandbox
        monkeypatch.setattr(os_sandbox, "REAL_GUARD", _refuse)
    except Exception:
        pass
    try:
        from axoltek.trust import ceremony
        allowed = [Path(str(_isolated_home)).resolve(), Path(tempfile.gettempdir()).resolve()]

        def _root_check(root):
            r = Path(root).resolve()
            return any(r == a or a in r.parents for a in allowed)

        monkeypatch.setattr(ceremony, "WRITE_ROOT_CHECK", _root_check)
        monkeypatch.setattr(ceremony, "RESTRICT", lambda p: None)
    except Exception:
        pass


@pytest.fixture(autouse=True)
def _wave_c_no_real_connectors(monkeypatch, _isolated_home):
    """Wave C (docs/dev/MILESTONE2-WAVE-C-CONTRACT.md 8.4): no test may build the real connector transport or
    runner, call Windows DPAPI, open a non-loopback socket through the pinned HTTPS client, or write vault / seal /
    approver / cosign state outside the isolated home or the temp folder. Access tokens never leak between tests.
    Tests use MockTransport / MockRunner (fixtures_live) and the test key provider (fixtures_seal)."""
    import ipaddress
    import tempfile
    from pathlib import Path

    def _refuse(*_a, **_k):
        raise RuntimeError("real connectors / DPAPI are refused under pytest")

    allowed = [Path(str(_isolated_home)).resolve(), Path(tempfile.gettempdir()).resolve()]

    def _root_check(p):
        try:
            r = Path(p).resolve()
        except Exception:
            return False
        return any(r == a or a in r.parents for a in allowed)

    def _loopback_only(ip, port):
        try:
            if ipaddress.ip_address(str(ip)).is_loopback:
                return
        except ValueError:
            pass
        raise RuntimeError("non-loopback connections are refused under pytest")

    try:
        from axoltek.alerting.connectors import base
        monkeypatch.setattr(base, "REAL_GUARD", _refuse)
    except Exception:
        pass
    try:
        from axoltek.alerting.connectors import http_pinned
        monkeypatch.setattr(http_pinned, "CONNECT_GUARD", _loopback_only)
    except Exception:
        pass
    try:
        from axoltek.alerting import vault_bridge
        monkeypatch.setattr(vault_bridge, "DPAPI_GUARD", _refuse)
        monkeypatch.setattr(vault_bridge, "WRITE_ROOT_CHECK", _root_check)
    except Exception:
        pass
    for mod in ("session_seal", "approver_devices", "cosign"):
        try:
            m = __import__(f"axoltek.swarm.{mod}", fromlist=[mod])
            monkeypatch.setattr(m, "WRITE_ROOT_CHECK", _root_check)
        except Exception:
            pass
    try:
        from axoltek.alerting import executor
        executor._TOKEN_CACHE.clear()
    except Exception:
        pass
    try:
        from axoltek.swarm import live_executor
        monkeypatch.setattr(live_executor, "TRANSPORT_FACTORY", None)
        monkeypatch.setattr(live_executor, "RUNNER_FACTORY", None)
        monkeypatch.setattr(live_executor, "NOTIFY_HOOK", None)
        monkeypatch.setattr(live_executor, "OWN_ADDRESSES", lambda: ["127.0.0.1", "::1"])
    except Exception:
        pass
    yield
    try:
        from axoltek.alerting import executor
        executor._TOKEN_CACHE.clear()
    except Exception:
        pass

def _wave_d_markers(config):
    config.addinivalue_line("markers", "allow_socket: this test may open a TCP connection to a non-loopback address")
    config.addinivalue_line("markers", "browser: drives a local Chrome / Edge through Node (test-warroom-responsive.mjs --require-browser)")


_prev_configure = pytest_configure


def pytest_configure(config):  # noqa: F811 - extends the configure hook above (M3 Wave D markers)
    _prev_configure(config)
    _wave_d_markers(config)


@pytest.fixture(autouse=True)
def _wave_d_seams_and_no_network(request, monkeypatch):
    """M3 Wave D/E (docs/dev/MILESTONE3-WAVE-DE-CONTRACT.md 8.4): every test starts with the war-room seams reset (no
    test clock, no scripted model, a fixed fake computer with no model installed, so nothing asks a real local model
    server), empty rate-limit memories, and - unless marked ``allow_socket`` - no TCP connection to a non-loopback
    address (refused with ``ConnectionRefusedError``, so code that handles network errors keeps working)."""
    import ipaddress
    import socket

    try:
        from axoltek.swarm import warroom
        monkeypatch.setattr(warroom, "NOW_FN", None)
        warroom._RATE.clear()
        warroom._THREAD_CACHE.clear()
        warroom._SYNC_AT.clear()
    except Exception:
        pass
    try:
        from axoltek.swarm import warroom_ai
        monkeypatch.setattr(warroom_ai, "PROVIDER_FACTORY", None)
        monkeypatch.setattr(warroom_ai, "EVIDENCE_FACTORY", None)
        warroom_ai._RATE.clear()
        warroom_ai._PENDING.clear()
    except Exception:
        pass
    try:
        from axoltek.router import slots

        def _fake_profile():
            from axoltek.bootstrap.profiler import HardwareProfile
            return HardwareProfile(os_name="Windows", cpu_model="Test CPU", cpu_logical_cores=8,
                                   cpu_physical_cores=4, ram_total_gb=16.0, ram_available_gb=8.0,
                                   disk_free_gb=100.0, gpus=[])
        monkeypatch.setattr(slots, "PROFILE_FACTORY", _fake_profile)
        monkeypatch.setattr(slots, "INSTALLED_FACTORY", lambda: [])
        slots._HW.update({"at": None, "hw": None, "factory": None})
        slots._INST.update({"at": None, "names": None})
    except Exception:
        pass
    try:
        from axoltek.swarm import selfcheck
        # H9 self-check seams: no real probe of this computer's ports, no model-server version request and a fixed
        # loopback-only address list. Tests that check the probes themselves patch these again.
        monkeypatch.setattr(selfcheck, "PROBE", lambda addr, port, timeout: False)
        monkeypatch.setattr(selfcheck, "VERSION_PROBE", lambda: None)
        monkeypatch.setattr(selfcheck, "ADDRESSES", lambda: ["127.0.0.1"])
    except Exception:
        pass
    if request.node.get_closest_marker("allow_socket"):
        return

    def _loopback(address):
        try:
            host = address[0] if isinstance(address, tuple) else None
        except Exception:
            return True
        if host is None:
            return True                      # AF_UNIX and the like
        h = str(host).strip("[]").lower()
        if h in ("localhost", ""):
            return True
        try:
            return ipaddress.ip_address(h.split("%", 1)[0]).is_loopback
        except ValueError:
            return False                     # a name other than localhost would leave this computer

    real_connect, real_connect_ex = socket.socket.connect, socket.socket.connect_ex

    def _connect(self, address):
        if self.type == socket.SOCK_STREAM and not _loopback(address):
            raise ConnectionRefusedError("non-loopback TCP connections are refused under pytest (allow_socket)")
        return real_connect(self, address)

    def _connect_ex(self, address):
        if self.type == socket.SOCK_STREAM and not _loopback(address):
            return 111
        return real_connect_ex(self, address)

    monkeypatch.setattr(socket.socket, "connect", _connect)
    monkeypatch.setattr(socket.socket, "connect_ex", _connect_ex)
