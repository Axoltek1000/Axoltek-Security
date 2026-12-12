# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""patch/ssh_exec: golden argv, input refusals, bounded output (cap kill), timeout, stderr classification,
child environment scrubbing, client discovery (never the CWD) and the GUI key helpers. Popen and every
runner are mocked: no ssh binary is executed and no host is contacted."""
import base64
import hashlib
import io
import os
import subprocess
import threading
from pathlib import Path

import pytest

from axoltek.patch import ssh_exec as se

SSH = str(Path("C:/Windows/System32/OpenSSH/ssh.exe")) if __import__("os").name == "nt" else "/usr/bin/ssh"
KH = Path(__file__).parent / "fixtures" / "ssh" / "known_hosts_unused"
_KH_RAW = str(KH).replace(chr(92), "/") if __import__("os").name == "nt" else str(KH)
KH_OPT = ('"' + _KH_RAW + '"') if any(c.isspace() for c in _KH_RAW) else _KH_RAW


def _idopt(p):
    return "IdentityFile=" + se.config_path_value(p)


def _blob(kt, seed):
    t = kt.encode()
    body = hashlib.sha256(seed.encode()).digest()
    return base64.b64encode(len(t).to_bytes(4, "big") + t + len(body).to_bytes(4, "big") + body).decode()


# ---------------------------------------------------------------- argv

AGENT_PUB = Path("/keys/axoltek_scan_ed25519.pub")


def _agent_pub(tmp_path):
    p = tmp_path / "agent_key.pub"
    p.write_text("ssh-ed25519 " + _blob("ssh-ed25519", "agent") + " synthetic\n", encoding="utf-8")
    return p


def test_argv_golden_agent():
    argv = se.build_argv(SSH, user="axoltek-scan", ip="192.0.2.10", known_hosts=KH, host_key_type="ssh-ed25519",
                         command_id="os.release", agent_public_key=AGENT_PUB)
    assert argv == [SSH, "-F", "none", "-T", "-n",
                    "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                    "-o", f"UserKnownHostsFile={KH_OPT}", "-o", "GlobalKnownHostsFile=none",
                    "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "CheckHostIP=no", "-o", "UpdateHostKeys=no",
                    "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
                    "-o", "GSSAPIAuthentication=no", "-o", "PubkeyAuthentication=yes",
                    "-o", "IdentitiesOnly=yes", "-o", _idopt(AGENT_PUB),
                    "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "ClearAllForwardings=yes",
                    "-o", "PermitLocalCommand=no", "-o", "ProxyCommand=none", "-o", "ProxyJump=none",
                    "-o", "ControlMaster=no", "-o", "ControlPath=none",
                    "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=2",
                    "-o", "LogLevel=ERROR", "-p", "22", "-l", "axoltek-scan", "--", "192.0.2.10",
                    "LC_ALL=C cat /etc/os-release"]


def test_argv_key_file_and_rsa():
    argv = se.build_argv(SSH, user="scan", ip="192.0.2.10", known_hosts=KH, host_key_type="ssh-rsa",
                         command_id="os.kernel", key_path=Path("/keys/id_scan"))
    i = argv.index(_idopt(Path("/keys/id_scan")))
    assert argv[i - 2] == "IdentitiesOnly=yes" and "-i" not in argv
    assert "HostKeyAlgorithms=rsa-sha2-512,rsa-sha2-256" in argv
    assert argv[-3:] == ["--", "192.0.2.10", "LC_ALL=C uname -srm"]


def test_argv_never_identities_only_no():
    """Agent mode pins ONE key by its .pub: never IdentitiesOnly=no (which offers every agent key and the
    operator's default ~/.ssh/id_* files); no identity at all, or both at once, is refused."""
    base = dict(user="scan", ip="192.0.2.10", known_hosts=KH, host_key_type="ssh-ed25519", command_id="os.release")
    for kw in ({"agent_public_key": AGENT_PUB}, {"key_path": Path("/keys/id_scan")}):
        argv = se.build_argv(SSH, **base, **kw)
        assert "IdentitiesOnly=no" not in argv and argv.count("IdentitiesOnly=yes") == 1 and "-i" not in argv
        assert sum(a.startswith("IdentityFile=") for a in argv) == 1
    with pytest.raises(ValueError):
        se.build_argv(SSH, **base)
    with pytest.raises(ValueError):
        se.build_argv(SSH, **base, key_path=Path("/keys/id_scan"), agent_public_key=AGENT_PUB)
    for bad in ("~/.ssh/id.pub", "-oProxyCommand=x", "/keys/%d.pub", "/keys/-x.pub", "/keys/a\n.pub"):
        with pytest.raises(ValueError):
            se.build_argv(SSH, **base, agent_public_key=bad)


def test_executor_agent_mode_requires_valid_public_key(tmp_path):
    kw = dict(user="scan", key_path=None, use_agent=True, known_hosts=tmp_path / "kh", pins={}, ssh_path=SSH)
    with pytest.raises(ValueError):
        se.make_executor(**kw)                                           # no .pub: refused
    priv = tmp_path / "not_a_pub"
    priv.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n", encoding="utf-8")
    with pytest.raises(ValueError):
        se.make_executor(**kw, agent_public_key=priv)                   # not a public key: refused
    assert se.validate_agent_public_key(priv)
    assert se.validate_agent_public_key(_agent_pub(tmp_path)) is None
    FakePopen.calls.clear()
    ex = se.make_executor(**dict(kw, pins={"192.0.2.10": {"keyType": "ssh-ed25519"}}),
                          agent_public_key=_agent_pub(tmp_path), popen=_popen(out=b"x"))
    ex("192.0.2.10", "os.release")
    argv = FakePopen.calls[-1][0]
    assert "IdentitiesOnly=no" not in argv and _idopt(_agent_pub(tmp_path)) in argv


@pytest.mark.parametrize("kw", [
    {"user": "-oProxyCommand=x"}, {"user": "root;id"}, {"user": ""}, {"ip": "-oProxyCommand=x"},
    {"ip": "host.example.invalid"}, {"ip": "010.0.0.1"}, {"ip": "192.0.2.300"}, {"host_key_type": "ssh-dss"},
    {"known_hosts": Path("-oX")}, {"known_hosts": "C:/eng%d/known_hosts"}, {"known_hosts": "~/known_hosts"},
    {"known_hosts": 'C:/a"b/known_hosts'}, {"user": "scan\n"}, {"ip": "192.0.2.10\n"},
])
def test_argv_refuses_bad_input(kw):
    base = dict(user="scan", ip="192.0.2.10", known_hosts=KH, host_key_type="ssh-ed25519", command_id="os.release",
                agent_public_key=AGENT_PUB)
    base.update(kw)
    with pytest.raises(ValueError):
        se.build_argv(SSH, **base)


def test_argv_refuses_free_text_and_sudo_without_opt_in():
    base = dict(user="scan", ip="192.0.2.10", known_hosts=KH, host_key_type="ssh-ed25519", agent_public_key=AGENT_PUB)
    for cid in ("cat /etc/shadow", "id", "os.release; id"):
        with pytest.raises(KeyError):
            se.build_argv(SSH, command_id=cid, **base)
    with pytest.raises(KeyError):
        se.build_argv(SSH, command_id="sudo.nft", **base)
    assert se.build_argv(SSH, command_id="sudo.nft", sudo_enabled=True, **base)[-1] == "sudo -n /usr/sbin/nft list ruleset"
    with pytest.raises(ValueError):
        se.build_argv("ssh", command_id="os.release", **base)        # relative client path refused
    with pytest.raises(ValueError):
        se.build_argv(SSH, command_id="os.release", **dict(base, agent_public_key=Path("-oProxyCommand=x")))


def test_known_hosts_path_with_space_is_quoted():
    """OpenSSH splits UserKnownHostsFile on whitespace: a path with a space must reach ssh as ONE file."""
    win = 'C:' + chr(92) + 'Users' + chr(92) + 'a b' + chr(92) + 'eng' + chr(92) + 'known_hosts'
    assert se.known_hosts_option_value(win, windows=True) == '"C:/Users/a b/eng/known_hosts"'
    assert se.known_hosts_option_value("/home/ab/known_hosts", windows=False) == "/home/ab/known_hosts"
    assert se.known_hosts_option_value("/home/a b/eng/known_hosts", windows=False) == '"/home/a b/eng/known_hosts"'
    with pytest.raises(ValueError):
        se.known_hosts_option_value("/home/a" + chr(92) + "b/known_hosts", windows=False)
    with pytest.raises(ValueError):
        se.known_hosts_option_value("/home/a%h/known_hosts", windows=False)   # %-token expansion
    kh = Path(__file__).parent / "fixtures" / "ssh" / "dir with space" / "known_hosts"
    argv = se.build_argv(SSH, user="scan", ip="192.0.2.10", known_hosts=kh, host_key_type="ssh-ed25519",
                         command_id="os.release", agent_public_key=AGENT_PUB)
    opt = argv[argv.index("GlobalKnownHostsFile=none") - 2]
    assert opt.startswith('UserKnownHostsFile="') and opt.endswith('known_hosts"') and "dir with space" in opt
    assert opt.count('"') == 2


def test_key_path_percent_and_tilde_refused():
    base = dict(user="scan", ip="192.0.2.10", known_hosts=KH, host_key_type="ssh-ed25519", command_id="os.release")
    for kp in ("/keys/id%u", "~/.ssh/id_scan"):
        with pytest.raises(ValueError):
            se.build_argv(SSH, key_path=Path(kp) if not kp.startswith("~") else kp, **base)
    argv = se.build_argv(SSH, key_path=Path("/keys/a b/id_scan"), **base)    # spaces: one quoted value
    assert _idopt(Path("/keys/a b/id_scan")) in argv and _idopt(Path("/keys/a b/id_scan")).endswith('id_scan"')
    for kp in ('/keys/a"b/id_scan',):
        with pytest.raises(ValueError):
            se.build_argv(SSH, key_path=kp, **base)


def test_config_path_value_quotes_only_when_needed():
    """Bare when there is no whitespace (MSYS-built ssh rejects quotes the Windows command line delivered
    without outer quotes); double-quoted when there is whitespace (OpenSSH splits on it)."""
    assert se.config_path_value("/home/a/known_hosts", windows=False) == "/home/a/known_hosts"
    win = "C:" + chr(92) + "eng" + chr(92) + "id_scan"
    assert se.config_path_value(win, windows=True) == "C:/eng/id_scan"
    assert se.config_path_value("/home/a b/k", windows=False) == '"/home/a b/k"'
    for bad in ("", "-x", "~/k", "/a%h", '/a"b', "/a	b", "/a" + chr(92) + "b"):
        with pytest.raises(ValueError):
            se.config_path_value(bad, windows=False)


def test_identity_is_config_option_never_dash_i():
    """``ssh -i <missing file>`` drops the file and falls back to every default ~/.ssh/id_* identity;
    a config-set IdentityFile never does. So build_argv never emits ``-i``."""
    base = dict(user="scan", ip="192.0.2.10", known_hosts=KH, host_key_type="ssh-ed25519", command_id="os.release")
    for kw in ({"agent_public_key": AGENT_PUB}, {"key_path": Path("/keys/id_scan")}):
        argv = se.build_argv(SSH, **base, **kw)
        assert "-i" not in argv[:argv.index("--")]
        assert [a for a in argv if a.startswith("IdentityFile=")] == [_idopt(next(iter(kw.values())))]


def test_validators():
    assert se.validate_user("Axoltek_scan.1") and not se.validate_user("-x") and not se.validate_user("a" * 33)
    assert not se.validate_user("scan\n") and not se.validate_ipv4("10.0.0.1\n")
    assert se.validate_ipv4("10.0.0.1") and not se.validate_ipv4("10.0.0.01") and not se.validate_ipv4("::1")


def test_validate_key_path(tmp_path):
    k = tmp_path / "id_scan"
    k.write_bytes(b"x" * 400)
    assert se.validate_key_path(k) is None
    assert se.validate_key_path(tmp_path / "missing")
    big = tmp_path / "big"
    big.write_bytes(b"x" * (17 * 1024))
    assert se.validate_key_path(big)
    assert se.validate_key_path("-i")
    assert se.validate_key_path(tmp_path)          # a directory


# ---------------------------------------------------------------- env

def test_child_env_strips_axoltek_and_keeps_minimum():
    env = {"PATH": "/usr/bin", "AXOLTEK_SSH_USER": "u", "AXOLTEK_SSH_KEY": "/k", "AXOLTEK_CRED_PASS": "p",
           "AXOLTEK_SSH_SUDO": "1", "SSH_AUTH_SOCK": "/tmp/agent.1", "SECRET_TOKEN": "zzz", "HOME": "/home/x"}
    out = se.child_env(env)
    assert not any(k.upper().startswith("AXOLTEK_") for k in out)
    assert "SECRET_TOKEN" not in out and out["PATH"] == "/usr/bin" and out["SSH_AUTH_SOCK"] == "/tmp/agent.1"


# ---------------------------------------------------------------- classification

@pytest.mark.parametrize("code,stderr,cls", [
    (0, "", None),
    (None, "", "timeout"),
    (255, "No ED25519 host key is known for 192.0.2.10 and you have requested strict checking.\r\nHost key verification failed.", "hostkey_unpinned"),
    (255, "@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@\nHost key verification failed.", "hostkey_mismatch"),
    (255, "Unable to negotiate with 192.0.2.10 port 22: no matching host key type found. Their offer: ssh-rsa", "hostkey_mismatch"),
    (255, "scan@192.0.2.10: Permission denied (publickey).", "auth_failed"),
    (1, "sudo: a password is required", "sudo_password_required"),
    (1, "Sorry, user scan is not allowed to execute '/usr/sbin/nft list ruleset' as root", "sudo_not_allowed"),
    (255, "ssh: connect to host 192.0.2.10 port 22: Connection timed out", "timeout"),
    (255, "ssh: connect to host 192.0.2.10 port 22: Connection refused", "unreachable"),
    (255, "", "unreachable"),
    (2, "ls: cannot access '/run/reboot-required': No such file or directory", "remote_error"),
    # A REMOTE command's own stderr (any exit but 255) never maps to an ssh transport class: RHEL-family
    # sshd_config is mode 0600, so a non-sudo cat exits 1 with "Permission denied" after a good login.
    (1, "cat: /etc/ssh/sshd_config: Permission denied", "remote_error"),
    (1, "cat: /etc/ssh/sshd_config.d/50-redhat.conf: Permission denied", "remote_error"),
    (1, "write error: Broken pipe", "remote_error"),
    (1, "upstream connection closed; operation timed out", "remote_error"),
    (1, "No ED25519 host key is known for x", "remote_error"),
    (255, "Connection closed by 192.0.2.10 port 22", "unreachable"),
])
def test_classify(code, stderr, cls):
    assert se.classify_error(code, stderr) == cls
    assert cls is None or cls in se.ERROR_CLASSES


# ---------------------------------------------------------------- run_command with a fake Popen

class _Stream:
    def __init__(self, data=b"", endless=False, proc=None):
        self._buf = io.BytesIO(data)
        self._endless = endless
        self.proc = proc

    def read(self, n):
        if self._endless:
            if self.proc is not None and self.proc.killed:
                return b""
            return b"A" * n
        return self._buf.read(n)

    def close(self):
        pass


class FakePopen:
    calls = []

    def __init__(self, argv, out=b"", err=b"", code=0, endless=False, hang=False, **kw):
        FakePopen.calls.append((argv, kw))
        self.killed = False
        self.returncode = None
        self._code = code
        self._hang = hang
        self.stdout = _Stream(out, endless, self)
        self.stderr = _Stream(err)
        self._ev = threading.Event()

    def wait(self, timeout=None):
        if self._hang and not self.killed:
            raise subprocess.TimeoutExpired("ssh", timeout)
        self.returncode = -9 if self.killed else self._code
        return self.returncode

    def kill(self):
        self.killed = True


def _popen(**behaviour):
    def factory(argv, **kw):
        return FakePopen(argv, **behaviour, **kw)
    return factory


def test_run_command_ok_and_no_shell():
    FakePopen.calls.clear()
    r = se.run_command(["/bin/ssh", "x"], cap=1024, popen=_popen(out=b"hello\n"))
    assert r["exit"] == 0 and r["stdout"] == "hello\n" and r["error"] is None and not r["truncated"]
    argv, kw = FakePopen.calls[-1]
    assert kw["shell"] is False and kw["stdin"] == subprocess.DEVNULL
    assert not any(k.startswith("AXOLTEK_") for k in kw["env"])


def test_run_command_cap_exceeded_kills():
    r = se.run_command(["/bin/ssh"], cap=100000, popen=_popen(endless=True))
    assert r["truncated"] and r["error"] == "cap_exceeded" and len(r["stdout"]) == 100000


def test_run_command_timeout():
    r = se.run_command(["/bin/ssh"], cap=100, timeout=0.01, popen=_popen(hang=True))
    assert r["error"] == "timeout" and r["exit"] is None


def test_run_command_stderr_bounded_excerpt():
    r = se.run_command(["/bin/ssh"], cap=100, popen=_popen(code=255, err=b"Permission denied (publickey).\n" + b"x" * 5000))
    assert r["error"] == "auth_failed" and len(r["stderr_excerpt"]) <= 200


def test_run_command_missing_binary():
    def boom(argv, **kw):
        raise FileNotFoundError("nope")
    assert se.run_command(["/bin/ssh"], cap=10, popen=boom)["error"] == "no_client"


# ---------------------------------------------------------------- executor

def test_executor_refuses_unpinned_and_unknown_without_spawning(tmp_path):
    FakePopen.calls.clear()
    ex = se.make_executor(user="scan", key_path=None, use_agent=True, known_hosts=tmp_path / "kh",
                          pins={"192.0.2.10": {"keyType": "ssh-ed25519"}}, popen=_popen(out=b"ID=debian\n"),
                          ssh_path=SSH, agent_public_key=_agent_pub(tmp_path))
    assert ex("192.0.2.11", "os.release")["error"] == "hostkey_unpinned"
    assert FakePopen.calls == []
    with pytest.raises(KeyError):
        ex("192.0.2.10", "cat /etc/shadow")
    with pytest.raises(KeyError):
        ex("192.0.2.10", "sudo.nft")                                   # sudo not enabled for this executor
    assert FakePopen.calls == []
    r = ex("192.0.2.10", "os.release")
    assert r["stdout"] == "ID=debian\n"
    assert FakePopen.calls[-1][0][-1] == "LC_ALL=C cat /etc/os-release"


def test_executor_requires_key_or_agent(tmp_path):
    with pytest.raises(ValueError):
        se.make_executor(user="scan", key_path=None, use_agent=False, known_hosts=tmp_path / "kh", pins={}, ssh_path=SSH)
    with pytest.raises(ValueError):
        se.make_executor(user="-bad", key_path=None, use_agent=True, known_hosts=tmp_path / "kh", pins={}, ssh_path=SSH)


def test_executor_host_budget(tmp_path):
    t = [0.0]

    def clock():
        t[0] += 300.0
        return t[0]
    ex = se.make_executor(user="scan", key_path=None, use_agent=True, known_hosts=tmp_path / "kh",
                          pins={"192.0.2.10": {"keyType": "ssh-ed25519"}}, popen=_popen(out=b"x"),
                          ssh_path=SSH, clock=clock, agent_public_key=_agent_pub(tmp_path))
    assert ex("192.0.2.10", "os.release")["error"] is None
    assert ex("192.0.2.10", "os.kernel")["error"] == "timeout"       # 240 s budget spent


# ---------------------------------------------------------------- client discovery

def test_find_client_prefers_system32_and_never_cwd(tmp_path):
    root = tmp_path / "Windows"
    exe = root / "System32" / "OpenSSH" / "ssh.exe"
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"")
    assert se.find_ssh_client(lambda n: None, system_root=str(root), cwd=str(tmp_path / "elsewhere")) == str(exe)
    cwd = tmp_path / "work"
    cwd.mkdir()
    planted = cwd / "ssh.exe"
    planted.write_bytes(b"")
    assert se.find_ssh_client(lambda n: str(planted), system_root="", cwd=str(cwd)) is None
    assert se.find_ssh_client(lambda n: "ssh", system_root="", cwd=str(cwd)) is None   # relative never used
    with pytest.raises(ValueError):
        se.find_ssh_client(lambda n: None, tool="bash")


def test_client_version_and_status():
    runner = lambda argv, t: {"exit": 0, "stdout": "", "stderr": "OpenSSH_for_Windows_9.5p1, LibreSSL 3.8.2"}
    assert se.client_version(SSH, runner) == (9, 5)
    assert se.client_version(SSH, lambda a, t: {"stderr": "OpenSSH_7.4p1"}) == (7, 4)
    st = se.client_status(lambda n: None, runner, system_root="")
    assert not st["ok"] and st["message_key"] == "cred.ssh_no_client"


# ---------------------------------------------------------------- key helpers

def test_authorized_keys_line():
    blob = _blob("ssh-ed25519", "scan")
    line = se.authorized_keys_line(f"ssh-ed25519 {blob} someone@host", "192.0.2.5")
    assert line == (f'from="192.0.2.5",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding '
                    f"ssh-ed25519 {blob} axoltek-scan")
    for bad_ip in ("192.0.2.5\",command=\"x", "*", ""):
        with pytest.raises(ValueError):
            se.authorized_keys_line(f"ssh-ed25519 {blob}", bad_ip)
    with pytest.raises(ValueError):
        se.authorized_keys_line(f"ssh-rsa {blob}", "192.0.2.5")       # blob type mismatch


def test_generate_scan_key_never_overwrites(tmp_path):
    calls = []
    blob = _blob("ssh-ed25519", "gen")

    def runner(argv, t):
        calls.append(argv)
        f = Path(argv[argv.index("-f") + 1])
        f.write_text("PRIVATE-SENTINEL", encoding="utf-8")
        Path(str(f) + ".pub").write_text(f"ssh-ed25519 {blob} axoltek-scan\n", encoding="utf-8")
        return {"exit": 0, "stdout": "", "stderr": ""}
    keygen = tmp_path / "bin" / "ssh-keygen"
    keygen.parent.mkdir()
    keygen.write_bytes(b"")
    path = tmp_path / "ssh" / "axoltek_scan_ed25519"
    res = se.generate_scan_key(path, runner, which=lambda n: str(keygen), system_root="", cwd=str(tmp_path / "x"))
    assert res["created"] and res["warning_key"] == "cred.key_unencrypted_warning"
    assert calls[0][1:] == ["-q", "-t", "ed25519", "-f", str(path), "-C", "axoltek-scan", "-N", ""]
    assert res["public_key"] == f"ssh-ed25519 {blob}" and "PRIVATE-SENTINEL" not in str(res)
    res2 = se.generate_scan_key(path, runner, which=lambda n: str(keygen), system_root="", cwd=str(tmp_path / "x"))
    assert not res2["created"] and res2["error"] == "exists" and len(calls) == 1
    assert path.read_text(encoding="utf-8") == "PRIVATE-SENTINEL"


def test_list_client_keys_never_reads_private(tmp_path, monkeypatch):
    blob = _blob("ssh-ed25519", "list")
    (tmp_path / "id_a").write_text("PRIVATE-SENTINEL", encoding="utf-8")
    (tmp_path / "id_a.pub").write_text(f"ssh-ed25519 {blob} c\n", encoding="utf-8")
    (tmp_path / "orphan.pub").write_text(f"ssh-ed25519 {blob}\n", encoding="utf-8")
    read = []
    orig = Path.read_text

    def spy(self, *a, **k):
        read.append(self.name)
        return orig(self, *a, **k)
    monkeypatch.setattr(Path, "read_text", spy)
    out = se.list_client_keys(tmp_path)
    assert [k["name"] for k in out] == ["id_a"] and out[0]["fingerprint"].startswith("SHA256:")
    assert "id_a" not in read and "PRIVATE-SENTINEL" not in str(out)


def test_agent_status():
    # The client path must be absolute on the host OS: since Python 3.13 a drive-less rooted path such as
    # "/usr/bin/ssh-add" is NOT absolute on Windows (ntpath.isabs), and find_ssh_client rightly skips it.
    # Everything machine-specific (which, runner, is_file, SystemRoot, cwd) is faked here, so the real
    # ssh-agent / OpenSSH service state of the machine running the test never matters.
    if os.name == "nt":
        add, cwd = r"C:\Program Files\OpenSSH\ssh-add.exe", r"C:\nonexistent-cwd"
    else:
        add, cwd = "/usr/bin/ssh-add", "/nonexistent-cwd"
    w = lambda n: add
    seen = []

    def runner(a, t):
        seen.append(a)
        return {"exit": 0, "stdout": "256 SHA256:abc k (ED25519)\n256 SHA256:def j (ED25519)\n"}

    st = se.agent_status(runner, which=w, system_root="", is_file=lambda p: True, cwd=cwd)
    assert st == {"running": True, "keys": 2, "client": True}
    assert seen == [[add, "-l"]]
    assert se.agent_status(lambda a, t: {"exit": 1}, which=w, system_root="", is_file=lambda p: True,
                           cwd=cwd) == {"running": True, "keys": 0, "client": True}
    assert se.agent_status(lambda a, t: {"exit": 2}, which=w, system_root="", is_file=lambda p: True,
                           cwd=cwd) == {"running": False, "keys": 0, "client": True}
    assert se.agent_status(lambda a, t: {"exit": 0}, which=lambda n: None, system_root="",
                           is_file=lambda p: True, cwd=cwd) == {"running": False, "keys": 0, "client": False}
