# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""patch/linux_ssh: the full gated flow with an injected executor (simulated hosts are test-only [OD-8]):
targets need 22/tcp + scope + authorization + an approved pin; a changed host key stops that host; the sudo
subset runs only with BOTH opt-ins; every command is recorded; assets merge with other collectors by ip;
no key path or agent socket leaks into any written file. Synthetic data only; nothing is contacted."""
import base64
import datetime
import hashlib
import io
import json
import re
from pathlib import Path

import pytest

from axoltek.patch import linux_commands as lc
from axoltek.patch import linux_ssh as ls
from axoltek.patch import ssh_exec as se_mod
from axoltek.patch import ssh_hostkeys as hk

UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 11, 28, 3, 0, 0, tzinfo=UTC)
F = "%Y-%m-%dT%H:%M:%S+00:00"
FX = Path(__file__).parent / "fixtures" / "ssh"
DEB, RH, UNPINNED, PRINTER, WIN = "192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13", "192.0.2.20"
KEY_SENTINEL = "C:/sentinel-keys/axoltek-test-key-SENTINEL"
SOCK_SENTINEL = "/tmp/ssh-SENTINELSOCK/agent.42"


def fx(name):
    return (FX / name).read_text(encoding="utf-8")


def blob(seed):
    t = b"ssh-ed25519"
    body = hashlib.sha256(seed.encode()).digest()
    return base64.b64encode(len(t).to_bytes(4, "big") + t + len(body).to_bytes(4, "big") + body).decode()


def make_eng(td, *, sudo_allowed=False, linux_authorized=True, window_end_h=8, method="ssh-key"):
    eng = Path(td)
    eng.mkdir(parents=True, exist_ok=True)
    rec = {
        "schema": "axoltek.authorization/1",
        "authorizer": {"name": "A. Example", "role": "IT Manager", "organisation": "Example Ltd"},
        "authority_basis": "owner", "delegation_ref": None,
        "signed_document": {"ref": "RoE-TEST-001", "sha256": "cd" * 32, "date": "2026-11-20"},
        "valid_from": (NOW - datetime.timedelta(days=1)).strftime(F),
        "valid_to": (NOW + datetime.timedelta(days=7)).strftime(F),
        "credentialed": {"linux": {"hosts": [], "cidrs": ["192.0.2.0/24"], "account_label": "scan", "method": method}},
        "third_party_systems": [], "aup_text_version": "2026-11", "recorded_by": "operator-1",
        "recorded_at": (NOW - datetime.timedelta(days=2)).strftime(F),
    }
    scope = {"authorizedBy": "A. Example (IT Manager)", "inScopeCidrs": ["192.0.2.0/24"], "outOfScope": [],
             "window": {"start": (NOW - datetime.timedelta(hours=1)).strftime(F),
                        "end": (NOW + datetime.timedelta(hours=window_end_h)).strftime(F)},
             "credentialedScope": {"linux": {"authorized": linux_authorized, "sudoAllowed": sudo_allowed}},
             "authorization": rec}
    (eng / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    (eng / "assets").mkdir(parents=True, exist_ok=True)
    inv = [{"ip": DEB, "class": "host", "hostname": "web01.example.invalid", "ports": [22, 443]},
           {"ip": RH, "class": "host", "ports": [{"port": 22}]},
           {"ip": UNPINNED, "class": "host", "ports": [22]},
           {"ip": PRINTER, "class": "printer", "ports": [22, 9100]},
           {"ip": "192.0.2.14", "class": "host", "ports": [80]}]
    (eng / "assets" / "inventory.json").write_text(json.dumps({"hosts": inv}), encoding="utf-8")
    # Pre-existing WinRM data in the shared asset file must survive (merge by ip, per collector).
    (eng / "assets" / "software-inventory.json").write_text(json.dumps({
        "schema": "axoltek.software-inventory/1", "generated_at": "2026-11-28T02:00:00Z",
        "hosts": [{"ip": WIN, "collector": "winrm", "collected_at": "2026-11-28T02:00:00Z", "packages": []}]}),
        encoding="utf-8")
    pins = []
    for h in (DEB, RH, PRINTER):
        b = blob(h)
        pins.append({"host": h, "keyType": "ssh-ed25519", "key": b, "sha256": hk.fingerprint(b),
                     "approvedAt": "2026-11-27T02:40:00Z", "approvedVia": "gui", "scanToken": "t", "replaces": None})
    hk.write_pins(eng, pins)
    return eng


DEB_OUT = {
    "os.release": fx("os-release-debian12.txt"), "os.kernel": "Linux 6.1.0-18-amd64 x86_64\n",
    "pkg.detect": "/usr/bin/dpkg-query\n/usr/bin/rpm\n", "pkg.dpkg": fx("dpkg.txt"),
    "upd.reboot": ("/run/reboot-required\n", 2), "upd.apt_auto": 'APT::Periodic::Unattended-Upgrade "1";\n',
    "cfg.sshd_dropins": fx("sshd_dropin.txt"), "cfg.sshd_main": fx("sshd_config.txt"), "cfg.listen": fx("ss.txt"),
    "cfg.passwd": fx("getent-passwd.txt"), "cfg.groups": fx("getent-group.txt"),
    "cfg.selinux": ("", 127), "cfg.apparmor": "Y\n", "cfg.fw_units": ("inactive\ninactive\ninactive\n", 3),
    "cfg.auditd": ("inactive\n", 3), "cfg.perms": fx("stat.txt"), "cfg.sysctl": "0\n2\n", "cfg.timesync": "yes\n",
    "sudo.sshd_t": "permitrootlogin without-password\npasswordauthentication no\nx11forwarding no\nmaxauthtries 3\n",
    "sudo.nft": "table inet filter {\n chain input {\n type filter hook input priority 0; policy drop;\n tcp dport 22 accept\n }\n}\n",
    "sudo.iptables": "", "sudo.ufw": "Status: inactive\n", "sudo.auditctl": "-w /etc/passwd -p wa\n",
}
RH_OUT = {
    "os.release": fx("os-release-rocky9.txt"), "os.kernel": "Linux 5.14.0-362.8.1.el9_3.x86_64 x86_64\n",
    "pkg.detect": "/usr/bin/rpm\n", "pkg.rpm": ("", 1, "error: incorrect format: unknown tag"),
    "pkg.rpm_epoch": fx("rpm.txt"), "upd.dnf_auto": ("disabled\n", 1),
}


class Exec:
    def __init__(self, outputs_by_host, special=None, leak=None):
        self.out = outputs_by_host
        self.special = special or {}
        self.calls = []
        self.leak = leak

    def __call__(self, host, cid):
        self.calls.append((host, cid))
        if (host, cid) in self.special:
            return self.special[(host, cid)]
        if cid.startswith("sudo.") and cid not in self.out.get(host, {}):
            return {"exit": 1, "stdout": "", "truncated": False, "error": "sudo_password_required"}
        v = self.out.get(host, {}).get(cid, ("", 1))
        stderr = ""
        if isinstance(v, tuple):
            v, code, *rest = v
            stderr = rest[0] if rest else ""
        else:
            code = 0
        if self.leak and cid == "os.kernel":
            v = v + self.leak
        if cid.startswith("sudo.") and cid not in self.out.get(host, {}):
            return {"exit": 1, "stdout": "", "truncated": False, "error": "sudo_password_required"}
        return {"exit": code, "stdout": v, "truncated": False, "error": None if code == 0 else "remote_error",
                "stderr_excerpt": stderr or None}


def run(eng, ex, *, tier=2, environ=None, now=NOW, **kw):
    return ls.write_linux_findings(str(eng), tier, executor=ex, resolver=lambda n: [],
                                   now_fn=(now if callable(now) else (lambda: now)),
                                   environ=environ if environ is not None else {}, **kw)


def assets(eng, name):
    return json.loads((eng / "assets" / name).read_text(encoding="utf-8"))["hosts"]


# ---------------------------------------------------------------- happy path

def test_full_flow_debian_and_rocky(tmp_path):
    eng = make_eng(tmp_path)
    ex = Exec({DEB: DEB_OUT, RH: RH_OUT})
    res = run(eng, ex)
    assert res["findings"] == [] and res["written_findings"] == []
    assert {h["ip"]: h["reach_status"] for h in res["hosts"]} == {DEB: "ok", RH: "ok"}
    skipped = {s["ip"] for s in res["skipped"]}
    assert UNPINNED in skipped and PRINTER in skipped and "192.0.2.14" not in skipped
    assert not any(cid.startswith("sudo.") for _h, cid in ex.calls)
    assert {h for h, _c in ex.calls} == {DEB, RH}
    deb_cids = [c for h, c in ex.calls if h == DEB]
    assert deb_cids[:3] == list(lc.BOOTSTRAP) and "pkg.rpm" not in deb_cids       # Debian stays on dpkg
    assert "pkg.rpm_epoch" in [c for h, c in ex.calls if h == RH]                 # EPOCHNUM fallback

    inv = {(h["ip"], h["collector"]): h for h in assets(eng, "software-inventory.json")}
    assert (WIN, "winrm") in inv                                                   # merged, not overwritten
    d = inv[(DEB, "ssh")]
    assert d["os"]["osv_ecosystem"] == "Debian:12" and d["os"]["pkg_format"] == "dpkg"
    assert d["hostname"] == "web01.example.invalid" and d["rejected"] == 2 and d["run_id"] == res["run_id"]
    assert inv[(RH, "ssh")]["os"]["osv_ecosystem"] == "Rocky Linux:9" and inv[(RH, "ssh")]["packages"]

    cfg = {h["ip"]: h for h in assets(eng, "host-config.json")}
    f = cfg[DEB]["facts"]
    assert f["os.family"] == "linux" and f["kernel.running"] == "6.1.0-18-amd64"
    assert f["kernel.rebootPending"] is True and f["updates.rebootRequired"] is True and f["updates.autoEnabled"] is True
    assert f["ssh.effectiveSource"] == "config-files"
    assert f["ssh.passwordAuthentication"] is False          # drop-in wins over the main file
    assert f["ssh.permitRootLogin"] == "yes" and f["ssh.maxAuthTries"] == 4 and f["ssh.x11Forwarding"] is True
    assert f["net.legacyServicesListening"] == ["telnet(23/tcp)", "tftp(69/udp)"]
    assert f["accounts.uid0NonRoot"] == ["toor"] and f["accounts.adminGroupCount"] == 2
    assert f["perms.shadowWorldReadable"] is True and f["perms.passwdWorldWritable"] is False
    assert f["mac.mode"] == "apparmor" and f["mac.enabled"] is True and f["fw.active"] == "unknown"
    assert f["audit.auditdActive"] is False and f["time.synchronized"] is True and f["net.ipForward"] is False
    assert "fw.ruleCount" not in f and cfg[DEB]["sudo_used"] is False
    assert cfg[RH]["facts"]["kernel.rebootPending"] is True and cfg[RH]["facts"]["updates.autoEnabled"] is False

    # Contract: only the documented fact keys.
    allowed = {"os.family", "updates.rebootRequired", "updates.autoEnabled", "os.id", "os.version_id",
               "kernel.running", "kernel.rebootPending", "kernel.aslr", "net.ipForward", "net.listenerCount",
               "net.legacyServicesListening", "ssh.effectiveSource", "ssh.permitRootLogin",
               "ssh.passwordAuthentication", "ssh.permitEmptyPasswords", "ssh.x11Forwarding", "ssh.maxAuthTries",
               "fw.active", "fw.ruleCount", "accounts.uid0Count", "accounts.uid0NonRoot", "accounts.adminGroupCount",
               "perms.shadowMode", "perms.shadowWorldReadable", "perms.passwdWorldWritable",
               "perms.sshdConfigWorldWritable", "mac.mode", "mac.enabled", "audit.auditdActive", "audit.ruleCount",
               "time.synchronized"}
    for h in cfg.values():
        assert set(h["facts"]) <= allowed and set(h["not_collected"]) <= allowed

    # Every command recorded, anchored, run-private known_hosts written from pins.
    run_dir = eng / "evidence" / "credentialed" / res["run_id"]
    lines = [json.loads(x) for x in (run_dir / "commands.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [(x["host"], x["command_id"]) for x in lines] == ex.calls
    for x in lines:
        assert x["command"] == lc.get(x["command_id"], sudo_enabled=False).cmd and x["sudo"] is False
    kh = (run_dir / "known_hosts").read_text(encoding="ascii").splitlines()
    assert {ln.split()[0] for ln in kh} == {DEB, RH}
    manifest = (eng / "evidence" / "evidence-manifest.jsonl").read_text(encoding="utf-8")
    assert '"credentialed_commands"' in manifest and '"authorization_record"' in manifest

    recs = [json.loads(x) for x in (eng / "evidence" / "check-results.jsonl").read_text(encoding="utf-8").splitlines()]
    inv_rec = [r for r in recs if r["check_id"] == "credentialed-inventory"][-1]
    assert inv_rec["result"] == "pass" and sorted(inv_rec["passed_asset_keys"]) == [DEB, RH]
    assert inv_rec["collector"] == "linux_ssh" and inv_rec["targets_total"] == 2


def test_rerun_replaces_entries_and_label_change(tmp_path):
    eng = make_eng(tmp_path, sudo_allowed=True)
    run(eng, Exec({DEB: DEB_OUT}), environ={"AXOLTEK_SSH_SUDO": "1"})
    run(eng, Exec({DEB: DEB_OUT}))
    deb = [h for h in assets(eng, "software-inventory.json") if h["ip"] == DEB]
    assert len(deb) == 1 and deb[0]["collector"] == "ssh"


# ---------------------------------------------------------------- sudo double opt-in

@pytest.mark.parametrize("scope_ok,env", [(False, {}), (True, {}), (False, {"AXOLTEK_SSH_SUDO": "1"}),
                                          (True, {"AXOLTEK_SSH_SUDO": "true"}), ("true", {"AXOLTEK_SSH_SUDO": "1"})])
def test_sudo_absent_unless_both_flags(tmp_path, scope_ok, env):
    eng = make_eng(tmp_path, sudo_allowed=scope_ok)
    ex = Exec({DEB: DEB_OUT})
    res = run(eng, ex, environ=env)
    assert res["sudo"] is False
    assert not any(c.startswith("sudo.") for _h, c in ex.calls)


def test_sudo_runs_with_both_flags(tmp_path):
    eng = make_eng(tmp_path, sudo_allowed=True)
    ex = Exec({DEB: DEB_OUT, RH: RH_OUT})
    res = run(eng, ex, environ={"AXOLTEK_SSH_SUDO": "1"})
    assert res["sudo"] is True and res["collector"] == "ssh+sudo"
    assert [c for h, c in ex.calls if h == DEB and c.startswith("sudo.")] == list(lc.SUDO_ALLOWLIST)
    cfg = {h["ip"]: h for h in assets(eng, "host-config.json")}
    f = cfg[DEB]["facts"]
    assert cfg[DEB]["sudo_used"] is True and f["ssh.effectiveSource"] == "sshd-T"
    assert f["ssh.permitRootLogin"] == "prohibit-password" and f["ssh.maxAuthTries"] == 3
    assert f["fw.active"] == "nftables" and f["fw.ruleCount"] == 1 and f["audit.ruleCount"] == 1
    inv = {(h["ip"], h["collector"]) for h in assets(eng, "software-inventory.json")}
    assert (DEB, "ssh+sudo") in inv
    # RH: sudo asked for a password -> those facts are not collected, host stays "ssh", run continues
    assert cfg[RH]["sudo_used"] is False and "audit.ruleCount" in cfg[RH]["not_collected"]
    assert (RH, "ssh") in inv
    lines = (eng / "evidence/credentialed" / res["run_id"] / "commands.jsonl").read_text(encoding="utf-8")
    assert '"sudo": true' in lines and "sudo -n /usr/sbin/nft list ruleset" in lines


# ---------------------------------------------------------------- stop conditions

def test_hostkey_mismatch_stops_that_host(tmp_path):
    eng = make_eng(tmp_path)
    ex = Exec({DEB: DEB_OUT, RH: RH_OUT}, special={
        (DEB, "os.release"): {"exit": 255, "stdout": "", "truncated": False, "error": "hostkey_mismatch"}})
    res = run(eng, ex)
    assert [c for h, c in ex.calls if h == DEB] == ["os.release"]
    assert {h["ip"]: h["reach_status"] for h in res["hosts"]} == {DEB: "hostkey_mismatch", RH: "ok"}
    d = next(h for h in assets(eng, "software-inventory.json") if h["ip"] == DEB)
    assert d["packages"] == [] and d["error"] == "hostkey_mismatch"


@pytest.mark.parametrize("err", ["auth_failed", "unreachable"])
def test_fatal_errors_stop_host(tmp_path, err):
    eng = make_eng(tmp_path)
    ex = Exec({DEB: DEB_OUT}, special={(DEB, "os.kernel"): {"exit": 255, "stdout": "", "error": err}})
    run(eng, ex)
    assert [c for h, c in ex.calls if h == DEB] == ["os.release", "os.kernel"]


def _remote_fail(stderr, code=1):
    """A failed REMOTE command as the real executor reports it (error class from ssh_exec.classify_error)."""
    from axoltek.patch import ssh_exec as se
    return {"exit": code, "stdout": "", "truncated": False, "error": se.classify_error(code, stderr),
            "stderr_excerpt": stderr}


def test_rhel_family_unreadable_sshd_config_is_not_an_auth_failure(tmp_path):
    """RHEL/Rocky/Alma/Fedora ship sshd_config (+ drop-ins) mode 0600: a non-sudo cat exits 1 with
    'Permission denied' AFTER a good login. That must never stop the host as auth_failed."""
    eng = make_eng(tmp_path)
    out = dict(RH_OUT, **{"cfg.listen": fx("ss.txt"), "cfg.sysctl": "0\n2\n", "cfg.timesync": "yes\n",
                          "cfg.passwd": fx("getent-passwd.txt")})
    ex = Exec({RH: out}, special={
        (RH, "cfg.sshd_dropins"): _remote_fail("cat: /etc/ssh/sshd_config.d/50-redhat.conf: Permission denied"),
        (RH, "cfg.sshd_main"): _remote_fail("cat: /etc/ssh/sshd_config: Permission denied")})
    res = run(eng, ex)
    assert {h["ip"]: h["reach_status"] for h in res["hosts"]}[RH] == "ok"
    rh_cids = [c for h, c in ex.calls if h == RH]
    i = rh_cids.index("cfg.sshd_dropins")
    assert len(rh_cids) > i + 2 and "cfg.listen" in rh_cids[i:] and "cfg.timesync" in rh_cids[i:]
    cfg = {h["ip"]: h for h in assets(eng, "host-config.json")}[RH]
    f = cfg["facts"]
    assert f["time.synchronized"] is True and f["net.ipForward"] is False and "net.listenerCount" in f
    assert "ssh.permitRootLogin" not in f and "ssh.permitRootLogin" in cfg["not_collected"]


def test_apt_auto_missing_file_means_auto_updates_off(tmp_path):
    eng = make_eng(tmp_path)
    ex = Exec({DEB: DEB_OUT}, special={
        (DEB, "upd.apt_auto"): _remote_fail("cat: /etc/apt/apt.conf.d/20auto-upgrades: No such file or directory")})
    run(eng, ex)
    cfg = {h["ip"]: h for h in assets(eng, "host-config.json")}[DEB]
    assert cfg["facts"]["updates.autoEnabled"] is False and "updates.autoEnabled" not in cfg["not_collected"]
    # Any other failure of that read stays "not collected" (unknown, not "off").
    eng2 = make_eng(tmp_path / "t2")
    run(eng2, Exec({DEB: DEB_OUT}, special={
        (DEB, "upd.apt_auto"): _remote_fail("cat: /etc/apt/apt.conf.d/20auto-upgrades: Permission denied")}))
    cfg2 = {h["ip"]: h for h in assets(eng2, "host-config.json")}[DEB]
    assert "updates.autoEnabled" not in cfg2["facts"] and "updates.autoEnabled" in cfg2["not_collected"]


def test_gate_refusal_contacts_nothing_and_writes_nothing(tmp_path):
    eng = make_eng(tmp_path, linux_authorized="true")
    before = sorted(p.relative_to(eng).as_posix() for p in eng.rglob("*"))
    ex = Exec({DEB: DEB_OUT})
    res = run(eng, ex)
    assert ex.calls == [] and res["refusal_code"] == "not_authorized"
    assert res["findings"] == [] and res["hosts"] == []
    assert sorted(p.relative_to(eng).as_posix() for p in eng.rglob("*")) == before
    ex2 = Exec({DEB: DEB_OUT})
    assert run(make_eng(tmp_path / "t1"), ex2, tier=1)["refusal_code"] == "tier" and ex2.calls == []


def test_pin_tamper_refuses_run(tmp_path):
    eng = make_eng(tmp_path)
    p = eng / hk.PINS_REL
    p.write_text(p.read_text(encoding="utf-8").replace('"gui"', '"cli"'), encoding="utf-8")
    ex = Exec({DEB: DEB_OUT})
    assert run(eng, ex)["refusal_code"] == "pins" and ex.calls == []


def test_window_closing_mid_run_stops_further_hosts(tmp_path):
    eng = make_eng(tmp_path, window_end_h=1)
    ex = Exec({DEB: DEB_OUT, RH: RH_OUT})

    def clock():   # the window closes once the first host's last command has run
        return NOW + datetime.timedelta(hours=2) if (DEB, "cfg.timesync") in ex.calls else NOW
    res = run(eng, ex, now=clock)
    assert RH not in {h for h, _c in ex.calls}
    assert res["hosts"] == [{"ip": DEB, "reach_status": "ok"}] and "window" in res["note"]


def test_no_credentials_means_no_contact(tmp_path):
    eng = make_eng(tmp_path)
    calls = []

    def popen(*a, **k):
        calls.append(a)
        raise AssertionError("must not spawn")
    res = ls.write_linux_findings(str(eng), 2, resolver=lambda n: [], now_fn=lambda: NOW, environ={}, popen=popen,
                                  ssh_path="/usr/bin/ssh")
    assert res["refusal_code"] == "credentials" and calls == []
    res = ls.write_linux_findings(str(eng), 2, resolver=lambda n: [], now_fn=lambda: NOW, popen=popen,
                                  ssh_path="/usr/bin/ssh", environ={"AXOLTEK_SSH_USER": "scan",
                                                                    "AXOLTEK_SSH_PASSWORD": "x"})
    assert res["refusal_code"] == "credentials" and calls == []        # no password path exists


# ---------------------------------------------------------------- real executor wiring (Popen mocked)

class _P:
    calls = []

    def __init__(self, argv, **kw):
        _P.calls.append((argv, kw))
        cmd = argv[-1]
        cid = next(c.id for c in list(lc.ALLOWLIST.values()) if c.cmd == cmd)
        v = DEB_OUT.get(cid, "")
        v = v[0] if isinstance(v, tuple) else v
        self.stdout, self.stderr = io.BytesIO(v.encode()), io.BytesIO(b"")
        self.returncode = 0

    def wait(self, timeout=None):
        return 0

    def kill(self):
        pass


def _agent_pub(tmp_path):
    d = tmp_path / "clientkeys"
    d.mkdir(exist_ok=True)
    p = d / "scan_agent_key.pub"
    p.write_text("ssh-ed25519 " + blob("agent-key") + " synthetic\n", encoding="utf-8")
    return p


def test_agent_mode_uses_hardened_argv_and_scrubbed_env(tmp_path):
    eng = make_eng(tmp_path, method="ssh-agent")
    (eng / "assets" / "inventory.json").write_text(json.dumps({"hosts": [{"ip": DEB, "class": "host", "ports": [22]}]}),
                                                   encoding="utf-8")
    pub = _agent_pub(tmp_path)
    _P.calls.clear()
    env = {"AXOLTEK_SSH_USER": "scan", "AXOLTEK_SSH_AGENT": "1", "AXOLTEK_SSH_AGENT_PUB": str(pub),
           "SSH_AUTH_SOCK": SOCK_SENTINEL, "PATH": "/usr/bin"}
    ssh = str(Path("/usr/bin/ssh").resolve())
    res = ls.write_linux_findings(str(eng), 2, resolver=lambda n: [], now_fn=lambda: NOW, environ=env, popen=_P,
                                  ssh_path=ssh)
    assert res["hosts"] == [{"ip": DEB, "reach_status": "ok"}]
    argv, kw = _P.calls[0]
    assert argv[:3] == [ssh, "-F", "none"] and "StrictHostKeyChecking=yes" in argv and argv[-2] == DEB
    kh = next(a for a in argv if a.startswith("UserKnownHostsFile="))
    assert kh.startswith("UserKnownHostsFile=") and kh.rstrip('"').endswith("known_hosts") and res["run_id"] in kh
    # ONE agent key pinned by its public half; never IdentitiesOnly=no (default ~/.ssh/id_* or other agent keys).
    assert "IdentitiesOnly=no" not in argv and "IdentitiesOnly=yes" in argv
    assert "-i" not in argv[:argv.index("--")]
    assert [x for x in argv if x.startswith("IdentityFile=")] == ["IdentityFile=" + se_mod.config_path_value(pub)]
    assert not any(k.startswith("AXOLTEK_") for k in kw["env"])


def test_agent_mode_without_public_key_is_refused_before_contact(tmp_path):
    eng = make_eng(tmp_path, method="ssh-agent")
    _P.calls.clear()
    for extra in ({}, {"AXOLTEK_SSH_AGENT_PUB": str(eng / "scope.json")}):     # missing / not a public key
        env = dict({"AXOLTEK_SSH_USER": "scan", "AXOLTEK_SSH_AGENT": "1", "PATH": "/usr/bin"}, **extra)
        res = ls.write_linux_findings(str(eng), 2, resolver=lambda n: [], now_fn=lambda: NOW, environ=env, popen=_P,
                                      ssh_path=str(Path("/usr/bin/ssh").resolve()))
        assert res["refusal_code"] == "credentials" and res["hosts"] == []
    assert _P.calls == []
    assert not (eng / "assets" / "host-config.json").exists()


@pytest.mark.parametrize("record_method,mode", [("ssh-key", "agent"), ("ssh-agent", "key")])
def test_auth_mode_must_match_record_method(tmp_path, record_method, mode):
    """OD-12: the record's credentialed.linux.method is enforced (parity with WinRM method_not_allowed)."""
    eng = make_eng(tmp_path, method=record_method)
    calls = []

    def ex(host, cid):
        calls.append((host, cid))
        return {"exit": 0, "stdout": "", "truncated": False, "error": None}
    kw = {"use_agent": True} if mode == "agent" else {"key_path": KEY_SENTINEL, "use_agent": False}
    res = run(eng, ex, user="scan", **kw)
    assert res["refusal_code"] == "credentials" and res["hosts"] == []
    assert res["note"] == ls._msg("cred.linux.method_mismatch")
    assert calls == []
    assert not (eng / "credentialed" / "runs").exists() or not any((eng / "credentialed" / "runs").iterdir())


# ---------------------------------------------------------------- secrets / simulation

def test_no_key_path_or_agent_socket_in_any_written_file(tmp_path):
    eng = make_eng(tmp_path)
    ex = Exec({DEB: DEB_OUT}, leak=f"\n{KEY_SENTINEL}\n{SOCK_SENTINEL}\n")
    res = run(eng, ex, key_path=KEY_SENTINEL, user="scan",
              environ={"AXOLTEK_SSH_KEY": KEY_SENTINEL, "SSH_AUTH_SOCK": SOCK_SENTINEL})
    assert res["hosts"]
    for p in eng.rglob("*"):
        if p.is_file():
            data = p.read_bytes()
            assert b"SENTINEL" not in data, p


def test_no_simulation_switch_in_production_modules():
    src = Path(ls.__file__).parent
    for name in ("linux_ssh.py", "ssh_exec.py", "ssh_hostkeys.py", "linux_commands.py"):
        text = (src / name).read_text(encoding="utf-8").lower()
        assert not re.search(r"add_argument\([^)]*simul", text)
        assert not re.search(r"environ[^\n]*simul|getenv\([^)]*simul", text)


# ---------------------------------------------------------------- one-host sign-in test (GUI "Test on one computer")

def _login(eng, ip, ex, *, tier=2, **kw):
    return ls.test_linux_login(str(eng), ip, tier=tier, executor=ex, resolver=lambda n: [], now_fn=lambda: NOW,
                               environ={}, **kw)


def _tree(eng):
    return {p.relative_to(eng).as_posix(): p.read_bytes() for p in eng.rglob("*") if p.is_file()}


def test_login_test_runs_only_os_release_and_writes_no_assets(tmp_path):
    eng = make_eng(tmp_path)
    before = _tree(eng)
    ex = Exec({DEB: DEB_OUT})
    res = _login(eng, DEB, ex)
    assert res["ok"] is True and res["reach_status"] == "ok" and res["error_class"] is None
    assert res["message_key"] == "cred.test.ok" and res["run_id"]
    assert ex.calls == [(DEB, "os.release")]
    after = _tree(eng)
    # Assets, findings and check results are untouched.
    for rel in ("assets/software-inventory.json", "assets/inventory.json"):
        assert after[rel] == before[rel]
    assert not (eng / "assets" / "host-config.json").exists()
    assert not (eng / "findings").exists()
    assert not any(k.startswith("evidence/check-results") for k in after)
    # The single command is recorded as evidence.
    run_dir = eng / "evidence" / "credentialed" / res["run_id"]
    lines = [json.loads(l) for l in (run_dir / "commands.jsonl").read_text(encoding="utf-8").splitlines() if l]
    assert [l["command_id"] for l in lines] == ["os.release"]
    assert all(l["sudo"] is False for l in lines)


def test_login_test_refusals_contact_nothing(tmp_path):
    ex = Exec({DEB: DEB_OUT})
    res = _login(make_eng(tmp_path / "a", linux_authorized="true"), DEB, ex)
    assert res["ok"] is False and res["refusal_code"] == "not_authorized" and res["message_key"] == "cred.test.refused"
    res = _login(make_eng(tmp_path / "b"), DEB, ex, tier=1)
    assert res["refusal_code"] == "tier"
    # Unpinned and out-of-scope hosts are refused per host.
    res = _login(make_eng(tmp_path / "c"), UNPINNED, ex)
    assert res["refusal_code"] == "host" and res["message_key"] == "cred.test.host_refused"
    res = _login(make_eng(tmp_path / "d"), "198.51.100.7", ex)
    assert res["refusal_code"] == "host"
    # The sign-in mode must match the authorization record.
    res = _login(make_eng(tmp_path / "e", method="ssh-agent"), DEB, ex)
    assert res["refusal_code"] == "credentials"
    assert ex.calls == []
    for sub in "abcde":
        assert not (tmp_path / sub / "evidence" / "credentialed").exists() or \
            not any((tmp_path / sub / "evidence" / "credentialed").glob("*/commands.jsonl"))


@pytest.mark.parametrize("err,key", [("auth_failed", "cred.test.ssh_auth_failed"),
                                     ("hostkey_mismatch", "cred.test.ssh_hostkey_mismatch"),
                                     ("unreachable", "cred.test.ssh_unreachable"),
                                     ("remote_error", "cred.test.ssh_remote_error")])
def test_login_test_reports_error_class(tmp_path, err, key):
    eng = make_eng(tmp_path)
    ex = Exec({DEB: DEB_OUT}, special={(DEB, "os.release"): {"exit": None, "stdout": "", "error": err}})
    res = _login(eng, DEB, ex)
    assert res["ok"] is False and res["reach_status"] == err and res["error_class"] == err
    assert res["message_key"] == key and ex.calls == [(DEB, "os.release")]
    assert not (eng / "assets" / "host-config.json").exists()


def test_login_test_messages_are_in_catalog():
    from axoltek.i18n import CATALOG
    for k in list(ls._TEST_ERROR_KEYS.values()) + ["cred.test.ok", "cred.test.refused", "cred.test.host_refused",
                                                   "cred.test.ssh_remote_error"]:
        assert k in CATALOG, k
