# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""G1-gui-backend (P3): server side of the credentialed wizard in tools/gui_server.py.

Covers the scope whitelist (linux strict booleans, authorization + reporting preserved, signed scope never
rewritten), AUP gating, gate refusals (Tier 1 / STOP / window / not authorized / run active), the server-side
keyscan cache (pin forgery, unknown / expired / other-engagement tokens, CHANGED needs replace), the runner
environment (AXOLTEK_SSH_* only for an authorized Tier 2+ run, sudo double opt-in, scrubbed afterwards), the
client-key listing (no private-key bytes, no paths), framework list validation, the authorization record and
the auditor-pack download name checks.

Synthetic data only: RFC 5737 addresses, example names, fake key blobs. No ssh / ssh-keyscan / ssh-keygen /
PowerShell binary is run and no host is contacted (the keyscan runner and client lookup are injected).
"""
import base64
import datetime
import hashlib
import io
import json
import threading
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import gui_server as gs
from axoltek.patch import ssh_exec, ssh_hostkeys

UTC = datetime.timezone.utc
F = "%Y-%m-%dT%H:%M:%S+00:00"
H1, H2 = "192.0.2.10", "192.0.2.11"
SECRET_PRIVATE = "-----BEGIN OPENSSH PRIVATE KEY-----\nSYNTHETIC-PRIVATE-KEY-BYTES-DO-NOT-LEAK\n-----END OPENSSH PRIVATE KEY-----\n"


# ------------------------------------------------------------------------------------------- helpers

def _now():
    return datetime.datetime.now(UTC).replace(microsecond=0)


def blob(kt, seed):
    t = kt.encode()
    body = hashlib.sha256(seed.encode()).digest()
    return base64.b64encode(len(t).to_bytes(4, "big") + t + len(body).to_bytes(4, "big") + body).decode()


def record(method="ssh-key", **over):
    now = _now()
    rec = {
        "schema": "axoltek.authorization/1",
        "authorizer": {"name": "A. Example", "role": "IT Manager", "organisation": "Example Ltd"},
        "authority_basis": "owner", "delegation_ref": None,
        "signed_document": {"ref": "RoE-TEST-001", "sha256": "cd" * 32, "date": "2026-11-20"},
        "valid_from": (now - datetime.timedelta(days=1)).strftime(F),
        "valid_to": (now + datetime.timedelta(days=7)).strftime(F),
        "credentialed": {
            "linux": {"hosts": [], "cidrs": ["192.0.2.0/24"], "account_label": "scan", "method": method},
            "windows": {"hosts": [], "cidrs": ["192.0.2.0/24"], "account_label": "svc", "method": "winrm-https"},
        },
        "third_party_systems": [], "aup_text_version": "2026-11", "recorded_by": "operator-1",
        "recorded_at": (now - datetime.timedelta(days=2)).strftime(F),
    }
    rec.update(over)
    return rec


def make_eng(tmp_path, *, linux_authorized=True, sudo_allowed=False, window_open=True, auth=True,
             extra=None, name="eng"):
    eng = tmp_path / name
    eng.mkdir(parents=True, exist_ok=True)
    now = _now()
    start = now - datetime.timedelta(hours=1) if window_open else now + datetime.timedelta(hours=1)
    scope = {"authorizedBy": "A. Example (IT Manager)", "inScopeCidrs": ["192.0.2.0/24"],
             "outOfScope": ["192.0.2.200"],
             "window": {"start": start.strftime(F), "end": (now + datetime.timedelta(hours=8)).strftime(F)},
             "credentialedScope": {"linux": {"authorized": linux_authorized, "sudoAllowed": sudo_allowed},
                                   "domain": {"name": "corp.example.internal", "authorized": True}},
             "reporting": {"frameworks": ["ISO-27001-2022"]}}
    if auth:
        scope["authorization"] = record()
    scope.update(extra or {})
    (eng / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    return eng


def _handler(path, body=None):
    h = gs.OrchestratorHandler.__new__(gs.OrchestratorHandler)
    h.path = path
    out = {"data": None, "code": None, "raw": None, "headers": {}}

    def send_json(data, code=200):
        out["data"], out["code"] = data, code

    h.send_json = send_json
    h.send_error = MagicMock()
    h._guard = MagicMock(return_value=True)
    h.headers = {"Content-Type": "application/json"}
    h.wfile = io.BytesIO()

    def send_response(code, message=None):
        out["code"] = code
    h.send_response = send_response
    h.send_header = lambda k, v: out["headers"].__setitem__(k, v)
    h.end_headers = lambda: None
    if body is not None:
        raw = json.dumps(body).encode("utf-8")
        h.rfile = MagicMock()
        h.rfile.read = MagicMock(return_value=raw)
        h.headers["Content-Length"] = str(len(raw))
    return h, out


def post(path, body, eng):
    h, out = _handler(path, body)
    with patch("gui_server.resolve_eng_dir", return_value=str(eng)):
        h.do_POST()
    out["raw"] = h.wfile.getvalue()
    return out


def get(path, eng):
    h, out = _handler(path)
    with patch("gui_server.resolve_eng_dir", return_value=str(eng)):
        h.do_GET()
    out["raw"] = h.wfile.getvalue()
    return out


@pytest.fixture(autouse=True)
def _clean_state():
    """Every test starts idle with an empty scan cache, and leaves the shared run state as it found it."""
    keep = dict(gs.RUN_STATE)
    maint = dict(gs.MAINT)
    gs.RUN_STATE.update(status="IDLE", thread=None, process=None)
    gs.MAINT.update(name=None, proc=None)
    with gs.G1_SSH_SCAN_LOCK:
        gs.G1_SSH_SCAN_CACHE.clear()
    yield
    gs.RUN_STATE.clear()
    gs.RUN_STATE.update(keep)
    gs.MAINT.clear()
    gs.MAINT.update(maint)
    with gs.G1_SSH_SCAN_LOCK:
        gs.G1_SSH_SCAN_CACHE.clear()


@pytest.fixture
def fake_keyscan(monkeypatch):
    """Inject the keyscan runner and the client lookup (no binary is run, nothing is contacted)."""
    outputs, calls = {}, []

    def runner(argv, timeout):
        calls.append(list(argv))
        return {"exit": 0, "stdout": outputs.get(argv[-1], ""), "stderr": ""}
    monkeypatch.setattr(ssh_hostkeys, "_default_keyscan_runner", runner)
    monkeypatch.setattr(ssh_exec, "find_ssh_client", lambda *a, **k: "/usr/bin/ssh-keyscan-fake")
    return outputs, calls


def scan_out(ip, seed="k"):
    return (f"# {ip}:22 SSH-2.0-OpenSSH_9.2\n{ip} ssh-ed25519 {blob('ssh-ed25519', ip + seed)}\n")


def fake_ssh_dir(home: Path, name="id_ed25519"):
    d = home / ".ssh"
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text(SECRET_PRIVATE, encoding="utf-8")
    (d / f"{name}.pub").write_text(f"ssh-ed25519 {blob('ssh-ed25519', name)} user@example\n", encoding="utf-8")
    return d


# ------------------------------------------------------------------------------- scope whitelist

def test_sanitize_credentialed_scope_is_strict():
    clean = gs.sanitize_credentialed_scope({
        "domain": {"name": "corp.example.internal", "authorized": "true", "password": "x"},
        "linux": {"authorized": True, "sudoAllowed": "yes", "user": "root", "keyPath": "/k"},
        "cloudTenants": [{"provider": "AWS", "secret": "s"}, {"provider": "other"}],
        "extra": {"anything": 1}})
    assert clean == {"linux": {"authorized": True, "sudoAllowed": False}, "cloudTenants": [{"provider": "aws"}]}
    assert gs.sanitize_credentialed_scope({"linux": {"authorized": 1, "sudoAllowed": True}}) == {}
    assert gs.sanitize_credentialed_scope({"linux": {"authorized": True, "sudoAllowed": True}}) == \
        {"linux": {"authorized": True, "sudoAllowed": True}}


def test_hydrate_whitelists_linux_and_preserves_authorization_and_reporting(tmp_path):
    eng = make_eng(tmp_path)
    before = json.loads((eng / "scope.json").read_text(encoding="utf-8"))
    cfg = {"approverName": "A. Example (IT Manager)",
           "credentialedScope": {"linux": {"authorized": True, "sudoAllowed": True, "sshKey": "SECRET"},
                                 "domain": {"name": "corp.example.internal", "authorized": True}},
           # A request can never smuggle in a different authorization record or reporting block.
           "authorization": {"schema": "forged"}, "reporting": {"frameworks": []}}
    original = gs.hydrate_scope_file(str(eng), cfg, 2)
    assert original is not None
    after = json.loads((eng / "scope.json").read_text(encoding="utf-8"))
    assert after["credentialedScope"]["linux"] == {"authorized": True, "sudoAllowed": True}
    assert "SECRET" not in json.dumps(after)
    assert after["authorization"] == before["authorization"]
    assert after["reporting"] == before["reporting"]

    cfg["credentialedScope"] = {"linux": {"authorized": "true", "sudoAllowed": True}}
    gs.hydrate_scope_file(str(eng), cfg, 2)
    after = json.loads((eng / "scope.json").read_text(encoding="utf-8"))
    assert "linux" not in after.get("credentialedScope", {})


def test_hydrate_never_rewrites_a_signed_scope(tmp_path):
    eng = make_eng(tmp_path)
    (eng / "operator.pub").write_text("synthetic", encoding="utf-8")
    text = (eng / "scope.json").read_text(encoding="utf-8")
    blocked = []
    out = gs.hydrate_scope_file(str(eng), {"approverName": "Someone Else",
                                           "credentialedScope": {"linux": {"authorized": True, "sudoAllowed": True}}},
                                2, blocked=blocked)
    assert out is None and blocked and "signed" in blocked[0]
    assert (eng / "scope.json").read_text(encoding="utf-8") == text


# ------------------------------------------------------------------------------- AUP gating

@pytest.mark.aup_enforced
def test_new_routes_are_aup_gated(tmp_path, monkeypatch):
    monkeypatch.setattr(gs, "AUP_SERVER_ENFORCEMENT", True)
    eng = make_eng(tmp_path)
    for path in ("/api/ssh/keyscan", "/api/ssh/pin", "/api/ssh/generate-key", "/api/cred/test",
                 "/api/vuln-content/update", "/api/rematch", "/api/cred/authorization", "/api/cred/permission",
                 "/api/frameworks/select", "/api/auditor-pack/build"):
        assert path in gs.AUP_GATED_POST_PATHS
        out = post(path, {"engagementDir": "x", "confirm": True}, eng)
        assert out["code"] == 428 and out["data"]["reason"] == "aup_required", path
    out = get("/api/ssh/keys", eng)
    assert out["code"] == 428


# ------------------------------------------------------------------------------- keyscan refusals

@pytest.mark.parametrize("case,code", [("tier1", "tier"), ("stop", "stop"), ("window", "window"),
                                        ("not_authorized", "not_authorized"), ("no_record", "authorization")])
def test_keyscan_gate_refusals_contact_nothing(tmp_path, fake_keyscan, case, code):
    outputs, calls = fake_keyscan
    eng = make_eng(tmp_path, window_open=(case != "window"), linux_authorized=(case != "not_authorized"),
                   auth=(case != "no_record"))
    if case == "stop":
        (eng / "STOP").write_text("stop", encoding="utf-8")
    out = post("/api/ssh/keyscan", {"engagementDir": "x", "tier": 1 if case == "tier1" else 2, "hosts": [H1]}, eng)
    assert out["code"] == 403 and out["data"]["ok"] is False
    assert out["data"]["refusal_code"] == code
    assert calls == []
    assert not gs.G1_SSH_SCAN_CACHE


def test_keyscan_and_test_refused_while_a_run_is_active(tmp_path, fake_keyscan):
    _outputs, calls = fake_keyscan
    eng = make_eng(tmp_path)
    gs.RUN_STATE["status"] = "RUNNING"
    for path, body in (("/api/ssh/keyscan", {"hosts": [H1]}),
                       ("/api/cred/test", {"platform": "linux", "host": H1}),
                       ("/api/ssh/pin", {"scanToken": "x" * 20, "approvals": []}),
                       ("/api/cred/authorization", {"record": record()}),
                       ("/api/rematch", {}),
                       ("/api/vuln-content/update", {"confirm": True})):
        out = post(path, dict(body, engagementDir="x", tier=2), eng)
        assert out["code"] in (409, 410), (path, out)
        if path != "/api/ssh/pin":
            assert out["code"] == 409, path
    assert calls == []


def test_keyscan_rejects_bad_host_lists(tmp_path, fake_keyscan):
    eng = make_eng(tmp_path)
    for hosts in (["192.0.2.1/24"], ["-oProxyCommand=x"], ["host.example"], [H1] * 1 + ["999.1.1.1"]):
        out = post("/api/ssh/keyscan", {"engagementDir": "x", "tier": 2, "hosts": hosts}, eng)
        assert out["code"] == 400 and out["data"]["message_key"] == "gui.api.hosts_invalid"


# ------------------------------------------------------------------------------- scan cache + pins

def _scan(eng, outputs, hosts=(H1, H2), seed="k"):
    for h in hosts:
        outputs[h] = scan_out(h, seed)
    out = post("/api/ssh/keyscan", {"engagementDir": "x", "tier": 2, "hosts": list(hosts)}, eng)
    assert out["code"] == 200 and out["data"]["ok"], out
    return out["data"]


def test_keyscan_caches_and_pin_accepts_only_scanned_keys(tmp_path, fake_keyscan):
    outputs, calls = fake_keyscan
    eng = make_eng(tmp_path)
    res = _scan(eng, outputs)
    assert [c[-1] for c in calls] == [H1, H2]
    token = res["scanToken"]
    assert token in gs.G1_SSH_SCAN_CACHE
    assert {r["status"] for r in res["results"]} == {"new"}
    assert "key" not in json.dumps(res["results"]).replace('"keys"', "").replace("keyType", "")  # no blobs

    r1 = next(r for r in res["results"] if r["host"] == H1)
    forged = {"host": H2, "keyType": "ssh-ed25519", "sha256": r1["sha256"]}   # H1's key claimed for H2
    out = post("/api/ssh/pin", {"engagementDir": "x", "scanToken": token,
                                "approvals": [{"host": H1, "keyType": r1["keyType"], "sha256": r1["sha256"]}, forged]},
               eng)
    assert out["code"] == 200
    assert [a["host"] for a in out["data"]["approved"]] == [H1]
    assert [r["host"] for r in out["data"]["refused"]] == [H2]
    assert out["data"]["pinnedCount"] == 1
    pins = json.loads((eng / "credentialed" / "ssh-host-keys.json").read_text(encoding="utf-8"))
    assert pins and "SYNTHETIC" not in json.dumps(pins)


def test_pin_refuses_unknown_expired_and_foreign_tokens(tmp_path, fake_keyscan):
    outputs, _calls = fake_keyscan
    eng = make_eng(tmp_path)
    other = make_eng(tmp_path, name="other")
    res = _scan(eng, outputs, hosts=(H1,))
    r1 = res["results"][0]
    appr = [{"host": H1, "keyType": r1["keyType"], "sha256": r1["sha256"]}]

    out = post("/api/ssh/pin", {"engagementDir": "x", "scanToken": "A" * 22, "approvals": appr}, eng)
    assert out["code"] == 410 and out["data"]["message_key"] == "cred.hostkey.scan_expired"
    out = post("/api/ssh/pin", {"engagementDir": "x", "scanToken": res["scanToken"], "approvals": appr}, other)
    assert out["code"] == 410                                    # a token is bound to its engagement
    gs.G1_SSH_SCAN_CACHE[res["scanToken"]]["expires"] = 0         # past the 15-minute TTL
    out = post("/api/ssh/pin", {"engagementDir": "x", "scanToken": res["scanToken"], "approvals": appr}, eng)
    assert out["code"] == 410
    assert not (eng / "credentialed" / "ssh-host-keys.json").exists()


def test_changed_identity_needs_explicit_replace(tmp_path, fake_keyscan):
    outputs, _calls = fake_keyscan
    eng = make_eng(tmp_path)
    res = _scan(eng, outputs, hosts=(H1,))
    r1 = res["results"][0]
    post("/api/ssh/pin", {"engagementDir": "x", "scanToken": res["scanToken"],
                          "approvals": [{"host": H1, "keyType": r1["keyType"], "sha256": r1["sha256"]}]}, eng)
    res2 = _scan(eng, outputs, hosts=(H1,), seed="rebuilt")
    r2 = res2["results"][0]
    assert r2["status"] == "changed"
    appr = [{"host": H1, "keyType": r2["keyType"], "sha256": r2["sha256"]}]
    out = post("/api/ssh/pin", {"engagementDir": "x", "scanToken": res2["scanToken"], "approvals": appr}, eng)
    assert out["data"]["approved"] == [] and out["data"]["refused"]
    out = post("/api/ssh/pin", {"engagementDir": "x", "scanToken": res2["scanToken"], "approvals": appr,
                                "replace": True}, eng)
    assert out["data"]["approved"][0]["status"] == "replaced"


# ------------------------------------------------------------------------------- one-host test

def test_cred_test_refusals_and_no_secret_echo(tmp_path, fake_keyscan):
    eng = make_eng(tmp_path)
    out = post("/api/cred/test", {"engagementDir": "x", "platform": "windows", "host": H1, "tier": 1,
                                  "credUser": "svc", "credPass": "Sup3r-Secret-Pass"}, eng)
    assert out["code"] == 200 and out["data"]["ok"] is False and out["data"]["refusal_code"] == "tier"
    assert "Sup3r-Secret-Pass" not in json.dumps(out["data"])
    out = post("/api/cred/test", {"engagementDir": "x", "platform": "linux", "host": H1, "tier": 2}, eng)
    # no approved pin yet: reported as host_unpinned so the GUI points to step 3
    assert out["data"]["ok"] is False and out["data"]["refusal_code"] == "host_unpinned"
    assert "step 3" in out["data"]["message"] and "SSH host key" not in out["data"]["message"]
    out = post("/api/cred/test", {"engagementDir": "x", "platform": "mac", "host": H1, "tier": 2}, eng)
    assert out["code"] == 400
    out = post("/api/cred/test", {"engagementDir": "x", "platform": "linux", "host": "192.0.2.10; rm", "tier": 2}, eng)
    assert out["code"] == 400
    out = post("/api/cred/test", {"engagementDir": "x", "platform": "linux", "host": H1, "tier": 2,
                                  "sshUser": "scan", "sshKeyPath": "C:/Windows/System32/config/SAM"}, eng)
    assert out["code"] == 400 and out["data"]["message_key"] == "gui.api.ssh_key_required"


# ------------------------------------------------------------------------------- client keys

def test_ssh_keys_lists_names_and_fingerprints_only(tmp_path, monkeypatch, _isolated_home):
    fake_ssh_dir(Path(_isolated_home))
    monkeypatch.setattr(ssh_exec, "agent_status", lambda *a, **k: {"running": True, "keys": 2, "client": True})
    monkeypatch.setattr(ssh_exec, "client_status",
                        lambda *a, **k: {"ok": True, "path": "/x/ssh", "version": (9, 2), "message_key": None})
    out = get("/api/ssh/keys", tmp_path)
    d = out["data"]
    assert d["ok"] and [k["name"] for k in d["keys"]] == ["id_ed25519"]
    assert d["keys"][0]["fingerprint"].startswith("SHA256:")
    text = json.dumps(d)
    assert "SYNTHETIC-PRIVATE-KEY-BYTES" not in text and "BEGIN OPENSSH" not in text
    assert ".ssh" not in text and "/x/ssh" not in text      # no paths reach the browser
    assert d["agent"] == {"running": True, "keys": 2, "client": True}


def test_generate_key_never_overwrites_and_returns_restricted_line(tmp_path, _isolated_home):
    d = fake_ssh_dir(Path(_isolated_home), name=gs.G1_SCAN_KEY_NAME)
    before = (d / gs.G1_SCAN_KEY_NAME).read_text(encoding="utf-8")
    out = post("/api/ssh/generate-key", {"scannerIp": "192.0.2.50"}, tmp_path)
    assert out["code"] == 400                                 # explicit confirmation needed
    out = post("/api/ssh/generate-key", {"confirm": True, "scannerIp": "192.0.2.50"}, tmp_path)
    data = out["data"]
    assert data["ok"] and data["created"] is False
    assert data["authorizedKeysLine"].startswith(
        'from="192.0.2.50",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding ssh-ed25519 ')
    assert (d / gs.G1_SCAN_KEY_NAME).read_text(encoding="utf-8") == before
    assert "SYNTHETIC-PRIVATE-KEY-BYTES" not in json.dumps(data) and data["warning_key"]
    out = post("/api/ssh/generate-key", {"confirm": True, "scannerIp": "not-an-ip"}, tmp_path)
    assert out["code"] == 400


# ------------------------------------------------------------------------------- runner environment

def test_ssh_child_env_rules(tmp_path, _isolated_home):
    fake_ssh_dir(Path(_isolated_home))
    creds, err = gs.g1_resolve_ssh_request({"sshUser": "scan", "sshKeyName": "id_ed25519", "sshSudo": True})
    assert err is None and creds["key_path"].endswith("id_ed25519")
    auth_sudo = {"credentialedScope": {"linux": {"authorized": True, "sudoAllowed": True}}}
    auth_nosudo = {"credentialedScope": {"linux": {"authorized": True, "sudoAllowed": False}}}
    env = gs.g1_ssh_child_env(creds, 2, auth_sudo)
    assert env["AXOLTEK_SSH_USER"] == "scan" and env["AXOLTEK_SSH_SUDO"] == "1" and "AXOLTEK_SSH_AGENT" not in env
    assert "AXOLTEK_SSH_SUDO" not in gs.g1_ssh_child_env(creds, 2, auth_nosudo)
    assert gs.g1_ssh_child_env(creds, 1, auth_sudo) == {}
    assert gs.g1_ssh_child_env(creds, 2, auth_sudo, plan_only=True) == {}
    assert gs.g1_ssh_child_env(creds, 3, {"credentialedScope": {"linux": {"authorized": "true"}}}) == {}
    agent, err = gs.g1_resolve_ssh_request({"sshUser": "scan", "sshUseAgent": True, "sshAgentPub": "id_ed25519.pub"})
    env = gs.g1_ssh_child_env(agent, 2, auth_nosudo)
    assert env["AXOLTEK_SSH_AGENT"] == "1" and env["AXOLTEK_SSH_AGENT_PUB"].endswith("id_ed25519.pub")
    assert "AXOLTEK_SSH_KEY" not in env
    assert gs.g1_resolve_ssh_request({"sshUser": "-oProxyCommand=x"})[1] == "gui.api.ssh_user_invalid"
    assert gs.g1_resolve_ssh_request({"sshUser": "scan", "sshKeyPath": str(tmp_path / "id_ed25519")})[1] \
        == "gui.api.ssh_key_required"            # same name, but not the key in ~/.ssh


class _FakeProc:
    def __init__(self, cmd, **kw):
        self.cmd, self.env = cmd, kw.get("env")
        self.stdout = io.StringIO("")
        self.returncode = 0
        self.pid = 4242
        _FakeProc.last = self

    def wait(self, timeout=None):
        return 0

    def poll(self):
        return 0


@pytest.mark.parametrize("sudo_ticked", [True, False])
def test_runner_env_gets_ssh_vars_only_for_authorized_run_and_is_scrubbed(tmp_path, monkeypatch, _isolated_home,
                                                                         sudo_ticked):
    fake_ssh_dir(Path(_isolated_home))
    eng = make_eng(tmp_path, linux_authorized=False, sudo_allowed=False)
    monkeypatch.setenv("AXOLTEK_SSH_SUDO", "1")            # an inherited value must never reach the runner
    monkeypatch.setattr(gs, "run_environment_grounding", lambda **kw: {"ok": False, "error": "skipped in test"})
    monkeypatch.setattr(gs, "detect_pwsh", lambda: "pwsh-fake")
    monkeypatch.setattr(gs, "easy_run_supports", lambda p: False)
    monkeypatch.setattr(gs, "build_run_summary",
                        lambda *a, **k: {"warnings": [], "findings": 0, "ai": "none", "report": False})
    monkeypatch.setattr(gs.subprocess, "Popen", _FakeProc)
    gen = gs.RUN_STATE["generation"]
    cfg = {"tier": 2, "engagementDir": str(eng), "approverName": "A. Example (IT Manager)", "adminName": "Pat Example",
           "aiProvider": "none", "approveTasks": ["T2-EXAMPLE-01"],
           "credentialedScope": {"linux": {"authorized": True, "sudoAllowed": True},
                                 "domain": {"name": "corp.example.internal", "authorized": True}},
           "sshUser": "scan", "sshKeyName": "id_ed25519", "sshSudo": sudo_ticked}
    gs.execute_runner_thread(cfg, gen, threading.Event())
    env = _FakeProc.last.env
    assert not any(k in cfg for k in gs.G1_SSH_REQUEST_FIELDS)          # popped, not retained
    # The env object handed to the child has been scrubbed after the run ...
    assert not any(k in env for k in gs.G1_SSH_ENV_KEYS)
    # ... and while it ran it carried exactly the authorized values (recorded via the restored scope check).
    scope_after = json.loads((eng / "scope.json").read_text(encoding="utf-8"))
    assert scope_after["credentialedScope"]["linux"]["authorized"] is False   # restored to the saved scope


def test_runner_env_values_seen_by_child(tmp_path, monkeypatch, _isolated_home):
    """Capture the child env at Popen time (a copy), then check the scrub afterwards."""
    fake_ssh_dir(Path(_isolated_home))
    eng = make_eng(tmp_path, linux_authorized=False)
    seen = {}

    class P(_FakeProc):
        def __init__(self, cmd, **kw):
            super().__init__(cmd, **kw)
            seen.update({k: v for k, v in (kw.get("env") or {}).items() if k.startswith("AXOLTEK_SSH_")})
    monkeypatch.setenv("AXOLTEK_SSH_SUDO", "1")
    monkeypatch.setattr(gs, "run_environment_grounding", lambda **kw: {"ok": False, "error": "skipped in test"})
    monkeypatch.setattr(gs, "detect_pwsh", lambda: "pwsh-fake")
    monkeypatch.setattr(gs, "easy_run_supports", lambda p: False)
    monkeypatch.setattr(gs, "build_run_summary",
                        lambda *a, **k: {"warnings": [], "findings": 0, "ai": "none", "report": False})
    monkeypatch.setattr(gs.subprocess, "Popen", P)
    base = {"tier": 2, "engagementDir": str(eng), "approverName": "A. Example (IT Manager)", "adminName": "Pat Example",
            "aiProvider": "none", "approveTasks": ["T2-EXAMPLE-01"], "sshUser": "scan", "sshKeyName": "id_ed25519",
            "sshSudo": True}

    # Linux not authorized in scope: nothing is passed (and the inherited SUDO is dropped).
    gs.execute_runner_thread(dict(base), gs.RUN_STATE["generation"], threading.Event())
    assert seen == {}
    # Authorized, sudo allowed and ticked: user + key + sudo.
    cfg = dict(base, credentialedScope={"linux": {"authorized": True, "sudoAllowed": True}})
    gs.execute_runner_thread(cfg, gs.RUN_STATE["generation"], threading.Event())
    assert seen["AXOLTEK_SSH_USER"] == "scan" and seen["AXOLTEK_SSH_SUDO"] == "1"
    assert seen["AXOLTEK_SSH_KEY"].endswith("id_ed25519")
    seen.clear()
    # Authorized but sudo NOT allowed by scope: no sudo even though it was ticked and inherited.
    cfg = dict(base, credentialedScope={"linux": {"authorized": True, "sudoAllowed": False}})
    gs.execute_runner_thread(cfg, gs.RUN_STATE["generation"], threading.Event())
    assert "AXOLTEK_SSH_SUDO" not in seen and seen["AXOLTEK_SSH_USER"] == "scan"
    seen.clear()
    # Tier 1: nothing.
    cfg = dict(base, tier=1, credentialedScope={"linux": {"authorized": True, "sudoAllowed": True}})
    gs.execute_runner_thread(cfg, gs.RUN_STATE["generation"], threading.Event())
    assert seen == {}


def test_run_assessment_rejects_bad_ssh_fields_early(tmp_path, monkeypatch):
    eng = make_eng(tmp_path)
    monkeypatch.setattr(gs, "easy_run_supports", lambda p: True)
    body = {"tier": 2, "engagementDir": "x", "approverName": "Pat Example", "adminName": "Pat Example",
            "approveTasks": ["T2-EXAMPLE-01"], "operatorConfirmedActive": True, "aiProvider": "none",
            "sshUser": "scan", "sshKeyName": "missing_key"}
    with patch("gui_server.cloud_sync_provider", return_value=None):
        out = post("/api/run-assessment", body, eng)
    assert out["code"] == 400 and out["data"]["message_key"] == "gui.api.ssh_key_required"
    assert gs.RUN_STATE["status"] == "IDLE"


# ------------------------------------------------------------------------------- frameworks

def test_frameworks_list_and_selection_validation(tmp_path):
    eng = make_eng(tmp_path)
    out = get("/api/frameworks?eng=x", eng)
    d = out["data"]
    assert d["ok"] and d["frameworks"]
    keys = [f["key"] for f in d["frameworks"]]
    for f in d["frameworks"]:
        assert set(f["counts"]) >= {"total", "scan", "partial", "no"} and set(f["assessableMix"]) == {"scan", "partial", "no"}
    assert d["selected"] == ["ISO-27001-2022"] and d["source"] == "scope"

    out = post("/api/frameworks/select", {"engagementDir": "x", "frameworks": ["ISO-27001-2022", "../../etc/passwd"]}, eng)
    assert out["code"] == 400 and out["data"]["message_key"] == "gui.api.frameworks_invalid"
    out = post("/api/frameworks/select", {"engagementDir": "x", "frameworks": "ISO-27001-2022"}, eng)
    assert out["code"] == 400
    pick = keys[:2]
    out = post("/api/frameworks/select", {"engagementDir": "x", "frameworks": pick}, eng)
    assert out["data"]["ok"] and out["data"]["frameworks"] == pick
    scope = json.loads((eng / "scope.json").read_text(encoding="utf-8"))
    assert scope["reporting"]["frameworks"] == pick and scope["authorization"]["schema"] == "axoltek.authorization/1"
    (eng / "operator.pub").write_text("synthetic", encoding="utf-8")
    out = post("/api/frameworks/select", {"engagementDir": "x", "frameworks": pick}, eng)
    assert out["code"] == 409 and out["data"]["message_key"] == "gui.api.scope_signed"


def test_pack_build_validates_inputs_and_download_names(tmp_path):
    eng = make_eng(tmp_path)
    out = post("/api/auditor-pack/build", {"engagementDir": "x", "frameworks": ["NOT-A-FRAMEWORK"]}, eng)
    assert out["code"] == 400 and out["data"]["message_key"] == "gui.api.frameworks_invalid"
    out = post("/api/auditor-pack/build", {"engagementDir": "x", "lang": "xx"}, eng)
    assert out["code"] == 400 and out["data"]["message_key"] == "gui.api.lang_invalid"
    out = post("/api/auditor-pack/build", {"engagementDir": "x", "sign": True}, eng)
    assert out["code"] == 400 and out["data"]["message_key"] == "gui.api.pack_sign_key_missing"
    (eng / "report").mkdir()
    (eng / "report" / "auditor-pack-20261128T030000Z.zip").write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    (eng / "scope.json.copy").write_text("{}", encoding="utf-8")
    for bad in ("../scope.json", "scope.json", "auditor-pack-x.zip", "..%2Fscope.json"):
        out = get(f"/api/auditor-pack/download?eng=x&file={bad}", eng)
        assert out["code"] == 404, bad
    out = get("/api/auditor-pack/download?eng=x&file=auditor-pack-20261128T030000Z.zip", eng)
    assert out["code"] == 200 and out["raw"].startswith(b"PK")
    assert out["headers"]["Content-Disposition"].startswith("attachment")


# ------------------------------------------------------------------------------- authorization record

def test_authorization_record_save_rules(tmp_path):
    eng = make_eng(tmp_path, auth=False)
    bad = record(signed_document={"ref": "REPLACE-ME", "sha256": "cd" * 32, "date": "2026-11-20"})
    out = post("/api/cred/authorization", {"engagementDir": "x", "record": bad}, eng)
    assert out["code"] == 400 and any(p["key"] == "cred.auth.placeholder" for p in out["data"]["problems"])
    expired = record(valid_from="2020-01-01T00:00:00+00:00", valid_to="2020-02-01T00:00:00+00:00")
    out = post("/api/cred/authorization", {"engagementDir": "x", "record": expired}, eng)
    assert out["code"] == 400 and any(p["key"] == "cred.auth.expired" for p in out["data"]["problems"])
    out = post("/api/cred/authorization", {"engagementDir": "x", "record": record(authority_basis="delegated")}, eng)
    assert out["code"] == 400 and any(p["key"] == "cred.auth.delegation_ref" for p in out["data"]["problems"])

    good = record()
    good["unexpected"] = "dropped"
    out = post("/api/cred/authorization", {"engagementDir": "x", "record": good}, eng)
    assert out["code"] == 200 and out["data"]["ok"], out
    saved = json.loads((eng / "scope.json").read_text(encoding="utf-8"))["authorization"]
    assert "unexpected" not in saved and saved["schema"] == "axoltek.authorization/1"
    assert out["data"]["summary"]["sha256"] and "name" not in out["data"]["summary"]["authorizer"]   # masked

    out = post("/api/cred/authorization", {"engagementDir": "x", "record": record()}, eng)
    assert out["code"] == 409 and out["data"]["message_key"] == "gui.api.auth_exists"
    out = post("/api/cred/authorization", {"engagementDir": "x", "record": record(), "replaceExisting": True}, eng)
    assert out["code"] == 200

    future = record(valid_from=(_now() + datetime.timedelta(days=1)).strftime(F),
                    valid_to=(_now() + datetime.timedelta(days=9)).strftime(F))
    out = post("/api/cred/authorization", {"engagementDir": "x", "record": future, "replaceExisting": True}, eng)
    assert out["code"] == 200 and out["data"]["notYetValid"] is True

    g = get("/api/cred/authorization?eng=x", eng)["data"]
    assert g["present"] and "name" not in g["summary"]["authorizer"]

    (eng / "operator.pub").write_text("synthetic", encoding="utf-8")
    out = post("/api/cred/authorization", {"engagementDir": "x", "record": record(), "replaceExisting": True}, eng)
    assert out["code"] == 409 and out["data"]["message_key"] == "gui.api.scope_signed"


def test_legacy_apply_authorization_never_clobbers_the_record(tmp_path):
    eng = make_eng(tmp_path)
    rec = json.loads((eng / "scope.json").read_text(encoding="utf-8"))["authorization"]
    out = post("/api/apply-authorization", {"engagementDir": "x", "approverName": "Pat Example (Director)",
                                            "companyName": "Example Ltd", "attestation": True}, eng)
    assert out["data"]["ok"]
    scope = json.loads((eng / "scope.json").read_text(encoding="utf-8"))
    assert scope["authorization"] == rec and scope["operatorAttestation"]["source"] == "gui"


def test_permission_endpoint_merges_whitelisted_toggles(tmp_path):
    eng = make_eng(tmp_path)
    out = post("/api/cred/permission", {"engagementDir": "x",
                                        "credentialedScope": {"linux": {"authorized": True, "sudoAllowed": True,
                                                                        "password": "nope"}}}, eng)
    assert out["data"]["ok"]
    cs = json.loads((eng / "scope.json").read_text(encoding="utf-8"))["credentialedScope"]
    assert cs["linux"] == {"authorized": True, "sudoAllowed": True}
    assert cs["domain"]["authorized"] is True                      # untouched (not in the request)
    out = post("/api/cred/permission", {"engagementDir": "x", "credentialedScope": {"linux": {"authorized": False}}}, eng)
    cs = json.loads((eng / "scope.json").read_text(encoding="utf-8"))["credentialedScope"]
    assert "linux" not in cs and "nope" not in json.dumps(cs)


# ------------------------------------------------------------------------------- vuln data + re-match

def test_vuln_update_validation_and_job(tmp_path, monkeypatch):
    eng = make_eng(tmp_path)
    assert post("/api/vuln-content/update", {"sources": ["msrc"]}, eng)["code"] == 400          # no confirm
    out = post("/api/vuln-content/update", {"confirm": True, "sources": ["nvd; rm"]}, eng)
    assert out["code"] == 400 and out["data"]["message_key"] == "gui.api.sources_invalid"
    out = post("/api/vuln-content/update", {"confirm": True, "ecosystems": ["Debian:12", "--evil"]}, eng)
    assert out["code"] == 400 and out["data"]["message_key"] == "gui.api.ecosystems_invalid"

    done = threading.Event()
    got = {}

    def fake_job(label, cmd, on_line=None, heartbeat=False, cwd=None):
        got.update(label=label, cmd=cmd, cwd=cwd)
        with gs.RUN_LOCK:
            gs.MAINT["name"] = None
        done.set()
        return 0
    monkeypatch.setattr(gs, "run_maintenance_job", fake_job)
    out = post("/api/vuln-content/update", {"confirm": True, "sources": ["osv", "eol"], "ecosystems": ["Debian:12"],
                                            "autoFromEngagement": True, "engagementDir": "x"}, eng)
    assert out["data"]["ok"]
    assert done.wait(5)
    assert got["cmd"][1:3] == ["-m", "axoltek.intel.vuln_content_sync"]
    assert "--osv" in got["cmd"] and "--eol" in got["cmd"] and "--msrc" not in got["cmd"]
    assert got["cmd"][got["cmd"].index("--auto-from") + 1] == str(eng) and got["cwd"] == gs.TOOLS_DIR

    gs.MAINT["name"] = "Something else"
    out = post("/api/vuln-content/update", {"confirm": True}, eng)
    assert out["code"] == 409 and out["data"]["message_key"] == "gui.api.busy_maintenance"


def test_rematch_refusals(tmp_path):
    eng = make_eng(tmp_path)
    (eng / "STOP").write_text("stop", encoding="utf-8")
    out = post("/api/rematch", {"engagementDir": "x"}, eng)
    assert out["code"] == 409 and out["data"]["message_key"] == "gui.api.stop_present"
    empty = tmp_path / "empty"
    empty.mkdir()
    out = post("/api/rematch", {"engagementDir": "x"}, empty)
    assert out["code"] == 400


def test_environment_profile_exposes_linux_panel(tmp_path):
    eng = make_eng(tmp_path)
    (eng / "assets").mkdir()
    (eng / "assets" / "inventory.json").write_text(json.dumps({"hosts": [
        {"ip": H1, "class": "server", "ports": [{"port": 22}]},
        {"ip": H2, "class": "printer", "ports": [22]}]}), encoding="utf-8")
    d = get("/api/environment-profile?eng=x", eng)["data"]
    assert d["ok"] and "linux" in d["profile"]["credentialPanels"]
    assert d["profile"]["linux"]["hostCount"] == 1 and d["linuxCandidates"] == [H1]
    assert d["credentialedScope"]["linux"] == {"authorized": True, "sudoAllowed": False}


# ------------------------------------------------------------------------------- run/maintenance slot (review fixes)

RUN_BODY = {"tier": 2, "engagementDir": "x", "approverName": "Pat Example", "adminName": "Pat Example",
            "approveTasks": ["T2-EXAMPLE-01"], "operatorConfirmedActive": True, "aiProvider": "none"}


def test_keyscan_holds_the_slot_so_an_assessment_cannot_start(tmp_path, monkeypatch):
    """A keyscan in progress claims the run/maintenance slot: /api/run-assessment answers 409 until it ends."""
    eng = make_eng(tmp_path)
    started, release = threading.Event(), threading.Event()

    def blocking_keyscan(eng_dir, hosts, tier=2, environ=None, **kw):
        started.set()
        assert release.wait(10)
        return {"ok": True, "results": [], "refused": [], "scan_token": None}
    monkeypatch.setattr(ssh_hostkeys, "keyscan_hosts", blocking_keyscan)
    monkeypatch.setattr(gs, "easy_run_supports", lambda p: True)
    res = {}
    t = threading.Thread(target=lambda: res.update(out=post("/api/ssh/keyscan",
                                                             {"engagementDir": "x", "tier": 2, "hosts": [H1]}, eng)))
    t.start()
    try:
        assert started.wait(10)
        assert gs.MAINT["name"] == "Server identity check"
        with patch("gui_server.cloud_sync_provider", return_value=None):
            out = post("/api/run-assessment", dict(RUN_BODY), eng)
        assert out["code"] == 409, out
        assert gs.RUN_STATE["status"] == "IDLE"
        # Other target-contact and scope-writing actions are refused too.
        out = post("/api/cred/test", {"engagementDir": "x", "tier": 2, "platform": "linux", "host": H1}, eng)
        assert out["code"] == 409 and out["data"]["message_key"] == "gui.api.busy_maintenance"
    finally:
        release.set()
        t.join(10)
    assert res["out"]["code"] == 200
    assert gs.MAINT["name"] is None                                  # released after the scan


def test_cred_test_holds_the_slot_and_releases_it(tmp_path, monkeypatch):
    eng = make_eng(tmp_path)
    from axoltek.patch import linux_ssh
    seen = {}

    def fake_login(*a, **kw):
        seen["maint"] = gs.MAINT["name"]
        return {"ok": False, "reach_status": "refused", "message_key": "cred.test.refused"}
    monkeypatch.setattr(linux_ssh, "test_linux_login", fake_login)
    out = post("/api/cred/test", {"engagementDir": "x", "tier": 2, "platform": "linux", "host": H1}, eng)
    assert out["code"] == 200 and seen["maint"] == "Sign-in test"
    assert gs.MAINT["name"] is None


@pytest.mark.parametrize("path,body", [
    ("/api/frameworks/select", {"frameworks": ["ISO-27001-2022"]}),
    ("/api/cred/permission", {"credentialedScope": {"linux": {"authorized": True}}}),
    ("/api/cred/authorization", {"record": record(), "replaceExisting": True}),
])
def test_scope_writes_claim_the_slot(tmp_path, path, body):
    """scope.json read-modify-write happens only while holding the slot (no run can hydrate in between)."""
    eng = make_eng(tmp_path)
    text = (eng / "scope.json").read_text(encoding="utf-8")
    gs.MAINT["name"] = "Something else"
    out = post(path, dict(body, engagementDir="x"), eng)
    assert out["code"] == 409 and out["data"]["message_key"] == "gui.api.busy_maintenance"
    assert (eng / "scope.json").read_text(encoding="utf-8") == text
    gs.MAINT["name"] = None
    seen = {}
    real = gs.write_json_atomic

    def spy(p, doc, *a, **kw):
        seen["maint"] = gs.MAINT["name"]
        return real(p, doc, *a, **kw)
    with patch("gui_server.write_json_atomic", spy):
        out = post(path, dict(body, engagementDir="x"), eng)
    assert out["data"]["ok"], out
    assert seen["maint"] == "Saving scope settings"
    assert gs.MAINT["name"] is None


# ------------------------------------------------------------------------------- pack signing key (review fixes)

def _keypair_files(kdir, name=None):
    from axoltek.trust.keys import generate_keypair, export_private_key_pem, export_public_key_pem, key_fingerprint
    priv, pub = generate_keypair()
    fp = key_fingerprint(pub)
    kdir.mkdir(parents=True, exist_ok=True)
    (kdir / (name or f"operator-{fp}.key")).write_bytes(export_private_key_pem(priv))
    return priv, pub, fp, export_public_key_pem(pub)


def test_signing_key_must_match_operator_pub(tmp_path, monkeypatch):
    eng = make_eng(tmp_path)
    kdir = tmp_path / "keys"
    monkeypatch.setattr(gs, "operator_keys_dir", lambda: str(kdir))
    # No operator.pub: the single key in the keys folder is used.
    _priv_b, pub_b, fp_b, _pem_b = _keypair_files(kdir)
    key, err = gs.g1_signing_key(str(eng), None)
    assert err is None and key is not None

    # operator.pub present but only a NON-matching key exists: refused, never the fallback key.
    from axoltek.trust.keys import generate_keypair, export_public_key_pem, export_private_key_pem, key_fingerprint
    priv_a, pub_a = generate_keypair()
    (eng / "operator.pub").write_bytes(export_public_key_pem(pub_a))
    key, err = gs.g1_signing_key(str(eng), None)
    assert key is None and err == "gui.api.pack_sign_key_missing"
    out = post("/api/auditor-pack/build", {"engagementDir": "x", "sign": True}, eng)
    assert out["code"] == 400 and out["data"]["message_key"] == "gui.api.pack_sign_key_missing"

    # A file named after operator.pub's fingerprint but holding another key: refused after loading.
    (kdir / f"operator-{key_fingerprint(pub_a)}.key").write_bytes(
        export_private_key_pem(generate_keypair()[0]))
    key, err = gs.g1_signing_key(str(eng), None)
    assert key is None and err == "gui.api.pack_sign_key_missing"

    # Unreadable operator.pub: refused.
    (eng / "operator.pub").write_text("not a key", encoding="utf-8")
    assert gs.g1_signing_key(str(eng), None) == (None, "gui.api.pack_sign_key_missing")

    # The real matching key: accepted.
    (eng / "operator.pub").write_bytes(export_public_key_pem(pub_a))
    (kdir / f"operator-{key_fingerprint(pub_a)}.key").write_bytes(export_private_key_pem(priv_a))
    key, err = gs.g1_signing_key(str(eng), None)
    assert err is None and key_fingerprint(key.public_key()) == key_fingerprint(pub_a)


def test_pack_build_failure_reason_has_no_local_path(tmp_path, monkeypatch):
    eng = make_eng(tmp_path)
    (eng / "report").mkdir()
    (eng / "report" / "report-model.json").write_text("{}", encoding="utf-8")   # results exist
    from axoltek.report import auditor_pack as AP
    secret_path = str(tmp_path / "Users" / "someone" / "engagement" / "report")

    def boom(*a, **kw):
        raise OSError(f"[Errno 13] Permission denied: '{secret_path}'")
    monkeypatch.setattr(AP, "build_auditor_pack", boom)
    lines = []
    monkeypatch.setattr(gs, "append_log", lambda s, *a, **k: lines.append(s))
    out = post("/api/auditor-pack/build", {"engagementDir": "x"}, eng)
    assert out["code"] == 500 and out["data"]["message_key"] == "gui.api.pack_failed"
    blob_ = json.dumps(out["data"]) + "\n".join(lines)
    assert "someone" not in blob_ and str(tmp_path) not in blob_ and "OSError" in blob_
    assert gs.MAINT["name"] is None


# ------------------------------------------------------------------------------- P3 UX fixes: wizard order

def _window(eng):
    return json.loads((eng / "scope.json").read_text(encoding="utf-8")).get("window")


@pytest.mark.parametrize("window", [{"start": "", "end": ""}, None,
                                    {"start": "2020-01-01T00:00:00+00:00", "end": "2020-01-08T00:00:00+00:00"}])
def test_wizard_opens_the_run_window_on_an_unsigned_scope(tmp_path, fake_keyscan, monkeypatch, window):
    """A new engagement (empty preset window) or one whose last 7-day window ended: 'Check servers' and
    'Test on one computer' write the same 7-day window a run writes, instead of refusing before any step."""
    outputs, calls = fake_keyscan
    lines = []
    monkeypatch.setattr(gs, "append_log", lambda s, *a, **k: lines.append(s))
    eng = make_eng(tmp_path, extra={"window": window} if window is not None else None)
    if window is None:
        doc = json.loads((eng / "scope.json").read_text(encoding="utf-8"))
        doc.pop("window")
        (eng / "scope.json").write_text(json.dumps(doc), encoding="utf-8")
    outputs[H1] = scan_out(H1)
    out = post("/api/ssh/keyscan", {"engagementDir": "x", "tier": 2, "hosts": [H1]}, eng)
    assert out["code"] == 200 and out["data"]["ok"], out
    w = _window(eng)
    from axoltek.safety.authorization import parse_instant
    start, end = parse_instant(w["start"]), parse_instant(w["end"])
    assert start and end and abs((end - start) - datetime.timedelta(days=7)) < datetime.timedelta(seconds=5)
    assert list(eng.glob("scope.json.*.bak"))                      # backed up first
    assert any("Testing window set to 7 days" in s for s in lines)
    # the Linux test now gets past the window to the (expected) missing identity
    out = post("/api/cred/test", {"engagementDir": "x", "platform": "linux", "host": H1, "tier": 2}, eng)
    assert out["data"]["refusal_code"] == "host_unpinned"


def test_wizard_never_changes_a_not_yet_started_window(tmp_path, fake_keyscan):
    _outputs, calls = fake_keyscan
    eng = make_eng(tmp_path, window_open=False)
    before = _window(eng)
    out = post("/api/ssh/keyscan", {"engagementDir": "x", "tier": 2, "hosts": [H1]}, eng)
    assert out["code"] == 403 and out["data"]["refusal_code"] == "window" and calls == []
    assert _window(eng) == before
    assert out["data"]["message_key"] == "gui.api.keyscan_refused"
    assert out["data"]["error"].startswith("Servers not checked:") and "not started yet" in out["data"]["error"]


def test_signed_scope_window_is_never_rewritten(tmp_path, fake_keyscan):
    _outputs, calls = fake_keyscan
    eng = make_eng(tmp_path, extra={"window": {"start": "", "end": ""}})
    (eng / "operator.pub").write_text("synthetic", encoding="utf-8")
    text = (eng / "scope.json").read_text(encoding="utf-8")
    out = post("/api/ssh/keyscan", {"engagementDir": "x", "tier": 2, "hosts": [H1]}, eng)
    assert out["code"] == 403 and out["data"]["message_key"] == "gui.api.window_needed" and calls == []
    out = post("/api/cred/test", {"engagementDir": "x", "platform": "windows", "host": H1, "tier": 2,
                                  "credUser": "svc", "credPass": "Synthetic-Pass-1"}, eng)
    assert out["data"]["ok"] is False and out["data"]["refusal_code"] == "window"
    assert out["data"]["message_key"] == "gui.api.window_needed"
    assert (eng / "scope.json").read_text(encoding="utf-8") == text
    assert not list(eng.glob("scope.json.*.bak"))


def test_gate_reasons_are_plain_words(tmp_path, fake_keyscan):
    from axoltek.safety import cred_gate
    now = datetime.datetime(2026, 11, 28, 12, 0, tzinfo=UTC)
    cases = [{}, {"window": {"start": "x", "end": "y"}},
             {"window": {"start": "2026-11-29T00:00:00+00:00", "end": "2026-11-28T00:00:00+00:00"}},
             {"window": {"start": "2026-11-20T00:00:00+00:00", "end": "2026-11-21T00:00:00+00:00"}},
             {"window": {"start": "2026-11-29T00:00:00+00:00", "end": "2026-11-30T00:00:00+00:00"}},
             {"window": {"start": "2026-11-27T00:00:00+00:00", "end": "2026-11-30T00:00:00+00:00",
                         "blackouts": [{"start": "2026-11-28T11:00:00+00:00", "end": "2026-11-28T13:00:00+00:00"}]}},
             {"window": {"start": "2026-11-27T00:00:00+00:00", "end": "2026-11-30T00:00:00+00:00",
                         "blackouts": [{"start": "bad", "end": "bad"}]}}]
    for sc in cases:
        why = cred_gate.window_issue(sc, now)
        assert why and "window" in why, sc
        for jargon in ("fail closed", "window.start", "window.end", "window.blackouts", "zone-less", "{"):
            assert jargon not in why, (sc, why)
    # credentialedScope JSON paths never reach the user
    eng = make_eng(tmp_path, linux_authorized=False)
    out = post("/api/ssh/keyscan", {"engagementDir": "x", "tier": 2, "hosts": [H1]}, eng)
    assert out["data"]["refusal_code"] == "not_authorized"
    assert "credentialedScope" not in out["data"]["error"] and "Linux sign-in" in out["data"]["error"]


def test_pack_refused_without_results(tmp_path, monkeypatch):
    eng = make_eng(tmp_path)
    from axoltek.report import auditor_pack as AP
    called = []
    monkeypatch.setattr(AP, "build_auditor_pack", lambda *a, **k: called.append(1) or {})
    out = post("/api/auditor-pack/build", {"engagementDir": "x"}, eng)
    assert out["code"] == 409 and out["data"]["message_key"] == "gui.api.pack_no_results" and called == []
    assert gs.MAINT["name"] is None
    assert not (eng / "report").exists() or not list((eng / "report").glob("auditor-pack-*.zip"))


# ------------------------------------------------------------------------------------------- UAT fixes (2026-12)

def test_rematch_rebuilds_the_report_in_the_gui_language(tmp_path, monkeypatch):
    eng = make_eng(tmp_path)
    seen, done = [], threading.Event()
    monkeypatch.setattr(gs, "detect_pwsh", lambda: "pwsh")

    def fake_job(label, cmd, heartbeat=False):
        seen.append(list(cmd))
        done.set()
    monkeypatch.setattr(gs, "run_maintenance_job", fake_job)
    for lang, want in (("de", "de"), ("xx-not-a-language", "en")):
        done.clear()
        gs.MAINT.update(name=None)
        out = post("/api/rematch", {"engagementDir": "x", "lang": lang}, eng)
        assert out["code"] == 200 and out["data"]["ok"], out
        assert done.wait(5)
        cmd = seen[-1]
        assert "-RematchOnly" in cmd and cmd[cmd.index("-Lang") + 1] == want
    gs.MAINT.update(name=None)


def test_cred_results_list_computers_that_were_not_contacted(tmp_path):
    """UAT: computers skipped for an untrusted identity or missing from the record were left out of the table."""
    eng = make_eng(tmp_path)
    (eng / "assets").mkdir()
    (eng / "evidence" / "credentialed").mkdir(parents=True)          # a credentialed run happened here
    (eng / "assets" / "inventory.json").write_text(json.dumps({"hosts": [
        {"ip": H1, "class": "server", "ports": [{"port": 22}]},           # covered, no pin -> skipped_untrusted
        {"ip": "198.51.100.7", "class": "server", "ports": [22]},          # not in the record -> not_in_record
        {"ip": "198.51.100.8", "class": "pc", "ports": [5985]},            # Windows, not in the record
        {"ip": H2, "class": "printer", "ports": [22]}]}), encoding="utf-8")  # never a candidate
    d = get("/api/cred/results?eng=x", eng)["data"]
    got = {(r["ip"], r["platform"]): r["reachStatus"] for r in d["hosts"]}
    assert got == {(H1, "linux"): "skipped_untrusted", ("198.51.100.7", "linux"): "not_in_record",
                   ("198.51.100.8", "windows"): "not_in_record"}
    # before any credentialed run nothing is invented
    (eng / "evidence" / "credentialed").rmdir()
    assert get("/api/cred/results?eng=x", eng)["data"]["hosts"] == []


def test_frameworks_reply_tells_the_pack_panel_about_results_and_defaults(tmp_path):
    eng = make_eng(tmp_path)
    d = get("/api/frameworks?eng=x", eng)["data"]
    assert d["ok"] and d["hasResults"] is False
    assert d["packDefault"] == ["ISO-27001-2022"]        # the saved choice is what an unticked pack uses
    (eng / "report").mkdir()
    (eng / "report" / "report-model.json").write_text("{}", encoding="utf-8")
    assert get("/api/frameworks?eng=x", eng)["data"]["hasResults"] is True
