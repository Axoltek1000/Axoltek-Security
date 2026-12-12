# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Hardened executor around the SYSTEM OpenSSH client (no paramiko, no passwords) [OD-3].

docs/CREDENTIALED-DEPTH-DESIGN.md sections 2.8 and 5.4. Everything that reaches ``ssh`` is a fixed argv
list built only by ``build_argv``: ``-F none`` (the operator's ~/.ssh/config can add no ProxyCommand /
LocalCommand / Match exec), BatchMode, strict host-key checking against a run-private known_hosts made
from verified pins, the pinned host-key algorithm, no forwarding / proxy / control sockets, timeouts.
The remote command is ``linux_commands.get(command_id).cmd`` (a constant); free text is never accepted.

Output is read in bounded chunks (8 MiB for package lists, 512 KiB otherwise); exceeding the cap kills
the child. The child environment is minimal and has every ``AXOLTEK_*`` variable removed. Raw stderr is
reduced to an error class plus at most 200 characters for the evidence file.

Client helpers for the GUI (no target contact): agent status, public-key listing (private key bytes are
never read), scan-key generation (never overwrites) and the restricted authorized_keys line.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import os
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple, Union

from axoltek.patch import linux_commands

MIN_OPENSSH = (8, 0)
COMMAND_TIMEOUT_S = 45
HOST_BUDGET_S = 240
KEYSCAN_TIMEOUT_S = 20
STDERR_CAP = 64 * 1024
STDERR_EXCERPT_MAX = 200
KEY_FILE_MAX = 16 * 1024
DEFAULT_SCAN_KEY = Path.home() / ".ssh" / "axoltek_scan_ed25519"
SCAN_KEY_COMMENT = "axoltek-scan"
ERROR_CLASSES = ("auth_failed", "hostkey_mismatch", "hostkey_unpinned", "timeout", "unreachable",
                 "no_client", "sudo_password_required", "sudo_not_allowed", "cap_exceeded", "remote_error")
KEY_TYPES = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa")
# Host-key algorithm(s) to offer for a pinned key type. An RSA host key is verified with the SHA-2
# signature algorithms (ssh-rsa/SHA-1 signatures are disabled in OpenSSH >= 8.8); the key itself is
# still the pinned ``ssh-rsa`` key in known_hosts.
HOSTKEY_ALGORITHMS = {"ssh-ed25519": "ssh-ed25519", "ecdsa-sha2-nistp256": "ecdsa-sha2-nistp256",
                      "ecdsa-sha2-nistp384": "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521": "ecdsa-sha2-nistp521",
                      "ssh-rsa": "rsa-sha2-512,rsa-sha2-256"}

_USER_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}\Z", re.IGNORECASE)
_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}\Z")
_VERSION_RE = re.compile(r"OpenSSH[A-Za-z_]*?_(\d+)\.(\d+)")
# PROGRAMDATA / ALLUSERSPROFILE: the in-box Win32-OpenSSH client (9.x) exits 255 with no output when
# PROGRAMDATA is missing from its environment, even for ``ssh -V`` (checked on Windows 11).
_ENV_KEEP = ("PATH", "SYSTEMROOT", "SystemRoot", "WINDIR", "windir", "SYSTEMDRIVE", "USERPROFILE", "HOMEDRIVE",
             "HOMEPATH", "HOME", "USER", "USERNAME", "LOGNAME", "TEMP", "TMP", "TMPDIR", "SSH_AUTH_SOCK",
             "PROGRAMDATA", "ProgramData", "ALLUSERSPROFILE")

Runner = Callable[[List[str], float], Dict[str, Any]]


# ---------------------------------------------------------------------------- client discovery

def find_ssh_client(which: Callable[[str], Optional[str]] = shutil.which, *, tool: str = "ssh",
                    system_root: Optional[str] = None, is_file: Callable[[str], bool] = os.path.isfile,
                    cwd: Optional[str] = None) -> Optional[str]:
    """Absolute path of an OpenSSH tool (``ssh``, ``ssh-keyscan``, ``ssh-keygen``, ``ssh-add``).

    Windows: ``%SystemRoot%\\System32\\OpenSSH\\<tool>.exe`` is preferred. Otherwise ``which(tool)``.
    A candidate in (or under) the current working directory is never used."""
    if tool not in ("ssh", "ssh-keyscan", "ssh-keygen", "ssh-add"):
        raise ValueError("unknown OpenSSH tool")
    here = os.path.abspath(cwd if cwd is not None else os.getcwd())
    cands: List[str] = []
    root = system_root if system_root is not None else (os.environ.get("SystemRoot") if os.name == "nt" else None)
    if root:
        cands.append(os.path.join(root, "System32", "OpenSSH", tool + ".exe"))
    try:
        w = which(tool)
    except Exception:  # noqa: BLE001
        w = None
    if w:
        cands.append(w)
    for c in cands:
        if not c or not os.path.isabs(c):
            continue
        a = os.path.abspath(c)
        if os.path.normcase(os.path.dirname(a)) == os.path.normcase(here) or \
                os.path.normcase(a).startswith(os.path.normcase(here) + os.sep):
            continue
        if is_file(a):
            return a
    return None


def _default_runner(argv: List[str], timeout: float) -> Dict[str, Any]:
    try:
        p = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
                           env=child_env(), shell=False, check=False)
    except subprocess.TimeoutExpired:
        return {"exit": None, "stdout": "", "stderr": "", "error": "timeout"}
    except OSError:
        return {"exit": None, "stdout": "", "stderr": "", "error": "no_client"}
    return {"exit": p.returncode, "stdout": (p.stdout or b"")[:1024 * 1024].decode("utf-8", "replace"),
            "stderr": (p.stderr or b"")[:STDERR_CAP].decode("utf-8", "replace")}


def client_version(ssh_path: str, runner: Optional[Runner] = None) -> Optional[Tuple[int, int]]:
    """(major, minor) from ``ssh -V`` (the banner goes to stderr), or None."""
    r = (runner or _default_runner)([ssh_path, "-V"], 10)
    text = f"{r.get('stderr') or ''}\n{r.get('stdout') or ''}"
    m = _VERSION_RE.search(text)
    return (int(m.group(1)), int(m.group(2))) if m else None


def client_status(which: Callable[[str], Optional[str]] = shutil.which, runner: Optional[Runner] = None,
                  **kw: Any) -> Dict[str, Any]:
    """GUI helper: {"ok", "path", "version", "error", "message_key"} (``cred.ssh_no_client`` when unusable)."""
    path = find_ssh_client(which, **kw)
    if not path:
        return {"ok": False, "path": None, "version": None, "error": "no_client", "message_key": "cred.ssh_no_client"}
    ver = client_version(path, runner)
    if not ver or ver < MIN_OPENSSH:
        return {"ok": False, "path": path, "version": ver, "error": "no_client", "message_key": "cred.ssh_no_client"}
    return {"ok": True, "path": path, "version": ver, "error": None, "message_key": None}


# ---------------------------------------------------------------------------- input checks

def validate_user(user: str) -> bool:
    return isinstance(user, str) and not user.startswith("-") and bool(_USER_RE.match(user))


def validate_ipv4(ip: str) -> bool:
    if not isinstance(ip, str) or not _IPV4_RE.match(ip):
        return False
    try:
        return str(ipaddress.IPv4Address(ip)) == ip
    except ValueError:
        return False


def _msg(key: str, **params: Any) -> str:
    from axoltek.safety.authorization import message
    return message(key, **params)


def validate_key_path(path: Union[str, Path]) -> Optional[str]:
    """None = usable private key path; else a plain-language reason. Only metadata is read."""
    s = str(path or "")
    if not s or s.startswith("-") or Path(s).name.startswith("-") or "\n" in s or "\x00" in s:
        return _msg("cred.ssh.key_bad_name")
    p = Path(s)
    try:
        if p.is_symlink():
            return _msg("cred.ssh.key_symlink")
        st = p.stat()
    except OSError:
        return _msg("cred.ssh.key_missing")
    if not p.is_file():
        return _msg("cred.ssh.key_missing")
    if st.st_size <= 0 or st.st_size >= KEY_FILE_MAX:
        return _msg("cred.ssh.key_size")
    return None


def validate_agent_public_key(path: Union[str, Path]) -> Optional[str]:
    """None = ``path`` is a usable ``.pub`` file naming the ONE agent key to use; else a plain-language reason.
    It must pass ``validate_key_path`` and parse as an OpenSSH public key (only public bytes are read)."""
    why = validate_key_path(path)
    if why:
        return why
    try:
        text = Path(str(path)).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return _msg("cred.ssh.key_missing")
    if not parse_public_key(text):
        return _msg("cred.ssh.agent_pub_invalid")
    return None


def config_path_value(path: Union[str, Path], *, windows: Optional[bool] = None) -> str:
    """A file path as an OpenSSH ``-o Keyword=value`` value (UserKnownHostsFile, IdentityFile).

    OpenSSH's config-line parser splits on whitespace and expands ``~`` and ``%`` tokens. A path with
    whitespace (common on Windows profiles) is therefore emitted double-quoted. A path without whitespace
    is emitted bare, because MSYS-built clients (Git for Windows) reject a quoted value that the Windows
    command line delivered without outer quotes ("invalid quotes"). A ``%``, a double quote, a leading
    ``~``/``-`` or a control character is refused (ValueError). On Windows, backslashes become forward
    slashes, because older OpenSSH parsers (8.x ``strdelim``) and newer ones (``argv_split``, which treats
    ``\\\\`` as an escape) disagree on backslashes inside quotes; forward slashes mean the same path to
    Win32-OpenSSH under both. On POSIX a backslash is refused. Checked with ``ssh -G`` against the in-box
    Win32-OpenSSH 9.5 client and the Git for Windows OpenSSH 10.2 client."""
    v = str(path or "")
    win = (os.name == "nt") if windows is None else windows
    if win:
        v = v.replace("\\", "/")
    if not v or v.startswith(("-", "~")) or any(c in v for c in "\n\r\t\x00\"%\\"):
        raise ValueError("invalid path for an OpenSSH option")
    return f'"{v}"' if any(c.isspace() for c in v) else v


def known_hosts_option_value(known_hosts: Union[str, Path], *, windows: Optional[bool] = None) -> str:
    """The value for ``-o UserKnownHostsFile=...`` (rules in ``config_path_value``)."""
    try:
        return config_path_value(known_hosts, windows=windows)
    except ValueError:
        raise ValueError("invalid known_hosts path") from None


def build_argv(ssh_path: str, *, user: str, ip: str, known_hosts: Path, host_key_type: str,
               command_id: str, key_path: Optional[Path] = None, agent_public_key: Optional[Path] = None,
               sudo_enabled: bool = False) -> List[str]:
    """The ONLY way an ssh argv is built (contract section 5.4). Raises ValueError on any bad input and
    KeyError for a command id that is not allow-listed (or a sudo id without the double opt-in).

    Exactly one identity is pinned with ``IdentitiesOnly=yes``: ``key_path`` (a private key file) or
    ``agent_public_key`` (the ``.pub`` half of ONE key held by the SSH agent; OpenSSH then signs through the
    agent with only the matching key). ``IdentitiesOnly=no`` is never emitted."""
    if not ssh_path or not os.path.isabs(str(ssh_path)):
        raise ValueError("ssh client path must be absolute")
    if not validate_user(user):
        raise ValueError("invalid user name")
    if not validate_ipv4(ip):
        raise ValueError("target must be a literal IPv4 address")
    if host_key_type not in HOSTKEY_ALGORITHMS:
        raise ValueError("unsupported host key type")
    kh = known_hosts_option_value(known_hosts)
    cmd = linux_commands.get(command_id, sudo_enabled=sudo_enabled).cmd
    argv = [str(ssh_path), "-F", "none", "-T", "-n",
            "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={kh}", "-o", "GlobalKnownHostsFile=none",
            "-o", f"HostKeyAlgorithms={HOSTKEY_ALGORITHMS[host_key_type]}", "-o", "CheckHostIP=no",
            "-o", "UpdateHostKeys=no",
            "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
            "-o", "GSSAPIAuthentication=no", "-o", "PubkeyAuthentication=yes"]
    if (key_path is None) == (agent_public_key is None):
        raise ValueError("exactly one identity is required: a key file or the agent key's public half")
    kp = str(key_path if key_path is not None else agent_public_key)
    # IdentityFile is tilde- and %-token-expanded by OpenSSH: refuse both instead of letting ssh read a
    # different file (or refuse to start on an unknown % token).
    if not kp or kp.startswith(("-", "~")) or Path(kp).name.startswith("-") or \
            any(c in kp for c in "\n\r\x00%"):
        raise ValueError("invalid key path")
    try:
        idv = config_path_value(kp)
    except ValueError:
        raise ValueError("invalid key path") from None
    # IdentitiesOnly=yes always: only this one identity (agent mode: the agent key matching this .pub)
    # is offered; never the agent's other keys or the operator's default ~/.ssh/id_* files.
    # ``-o IdentityFile=`` rather than ``-i``: ssh silently DROPS a ``-i`` file that is missing at start-up
    # and then falls back to every default ~/.ssh/id_* file (checked with ``ssh -G``). A config-set
    # IdentityFile stays the only identity even if the file has gone, so the defaults are never added.
    argv += ["-o", "IdentitiesOnly=yes", "-o", f"IdentityFile={idv}"]
    argv += ["-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "ClearAllForwardings=yes",
             "-o", "PermitLocalCommand=no", "-o", "ProxyCommand=none", "-o", "ProxyJump=none",
             "-o", "ControlMaster=no", "-o", "ControlPath=none",
             "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=2",
             "-o", "LogLevel=ERROR", "-p", "22", "-l", user, "--", ip, cmd]
    return argv


def child_env(environ: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    """Minimal environment for an OpenSSH child: an allow-list of system variables; every AXOLTEK_*
    variable is removed (credentials, flags) whatever its name."""
    src = os.environ if environ is None else environ
    out: Dict[str, str] = {}
    for k in _ENV_KEEP:
        v = src.get(k)
        if isinstance(v, str) and v and not k.upper().startswith("AXOLTEK_"):
            out[k] = v
    return {k: v for k, v in out.items() if not k.upper().startswith("AXOLTEK_")}


# ---------------------------------------------------------------------------- running

_PATTERNS = (
    ("hostkey_unpinned", ("host key is known for",)),
    ("hostkey_mismatch", ("remote host identification has changed", "host key verification failed",
                          "offending", "host key mismatch", "no matching host key type found")),
    ("auth_failed", ("permission denied", "too many authentication failures", "no supported authentication",
                     "load key")),
    ("sudo_password_required", ("a password is required", "a terminal is required", "no tty present")),
    ("sudo_not_allowed", ("is not allowed to execute", "not in the sudoers", "may not run sudo",
                          "is not in the sudoers file")),
    ("timeout", ("connection timed out", "operation timed out", "timed out")),
    ("unreachable", ("connection refused", "no route to host", "network is unreachable", "could not resolve",
                     "connection closed", "connection reset", "kex_exchange_identification", "broken pipe")),
)
_SUDO_CLASSES = ("sudo_password_required", "sudo_not_allowed")


def classify_error(exit_code: Optional[int], stderr: str) -> Optional[str]:
    """Error class for one ssh/command run (None = success). A non-zero remote exit without a known
    pattern is ``remote_error`` (callers still parse stdout where the exit code is the signal).

    OpenSSH reserves exit 255 for its own (transport/auth/host-key) errors, so the ssh-level classes are
    mapped ONLY for 255. Any other non-zero exit is the remote command's own status: its stderr (e.g.
    ``cat: /etc/ssh/sshd_config: Permission denied`` on RPM-family hosts) is matched against the sudo
    patterns only and is otherwise ``remote_error`` - never ``auth_failed``/``unreachable``."""
    if exit_code == 0:
        return None
    if exit_code is None:
        return "timeout"
    low = " ".join(str(stderr or "").lower().split())
    if exit_code == 255:
        for cls, pats in _PATTERNS:
            if cls in _SUDO_CLASSES:
                continue
            if any(p in low for p in pats):
                if cls == "hostkey_unpinned" and "has changed" in low:
                    return "hostkey_mismatch"
                return cls
        return "unreachable"
    for cls, pats in _PATTERNS:
        if cls in _SUDO_CLASSES and any(p in low for p in pats):
            return cls
    return "remote_error"


def _excerpt(stderr: str) -> Optional[str]:
    s = " ".join(str(stderr or "").split())
    return s[:STDERR_EXCERPT_MAX] if s else None


def run_command(argv: List[str], *, cap: int, timeout: float = COMMAND_TIMEOUT_S,
                popen: Callable = subprocess.Popen, environ: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
    """Run argv (list, no shell) with bounded stdout/stderr and a wall-clock limit.
    -> {"exit", "stdout", "truncated", "error", "stderr_excerpt", "duration_ms"}"""
    start = time.monotonic()
    kwargs: Dict[str, Any] = {"stdin": subprocess.DEVNULL, "stdout": subprocess.PIPE, "stderr": subprocess.PIPE,
                              "env": child_env(environ), "shell": False}
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = popen(argv, **kwargs)
    except (OSError, ValueError):
        return {"exit": None, "stdout": "", "truncated": False, "error": "no_client", "stderr_excerpt": None,
                "duration_ms": int((time.monotonic() - start) * 1000)}
    out = bytearray()
    err = bytearray()
    over = threading.Event()

    def pump(stream: Any, buf: bytearray, limit: int, flag: Optional[threading.Event]) -> None:
        try:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                room = limit - len(buf)
                if room > 0:
                    buf.extend(chunk[:room])
                if len(chunk) > max(room, 0):
                    if flag is not None:
                        flag.set()
                        try:
                            proc.kill()
                        except Exception:  # noqa: BLE001
                            pass
                        break
        except Exception:  # noqa: BLE001
            pass

    t_out = threading.Thread(target=pump, args=(proc.stdout, out, int(cap), over), daemon=True)
    t_err = threading.Thread(target=pump, args=(proc.stderr, err, STDERR_CAP, None), daemon=True)
    t_out.start()
    t_err.start()
    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            proc.kill()
        except Exception:  # noqa: BLE001
            pass
        try:
            proc.wait(timeout=5)
        except Exception:  # noqa: BLE001
            pass
    t_out.join(timeout=5)
    t_err.join(timeout=5)
    for s in (proc.stdout, proc.stderr):
        try:
            s.close()
        except Exception:  # noqa: BLE001
            pass
    stderr = bytes(err).decode("utf-8", "replace")
    code = None if timed_out else proc.returncode
    if over.is_set():
        error: Optional[str] = "cap_exceeded"
    elif timed_out:
        error = "timeout"
    else:
        error = classify_error(code, stderr)
    return {"exit": code, "stdout": bytes(out).decode("utf-8", "replace"), "truncated": over.is_set(),
            "error": error, "stderr_excerpt": _excerpt(stderr) if error else None,
            "duration_ms": int((time.monotonic() - start) * 1000)}


def make_executor(*, user: str, key_path: Optional[Path], use_agent: bool, known_hosts: Path,
                  pins: Dict[str, Dict[str, Any]], agent_public_key: Optional[Path] = None,
                  popen: Callable = subprocess.Popen,
                  ssh_path: Optional[str] = None, sudo_enabled: bool = False,
                  timeout: float = COMMAND_TIMEOUT_S, host_budget: float = HOST_BUDGET_S,
                  clock: Callable[[], float] = time.monotonic) -> Callable[[str, str], Dict[str, Any]]:
    """executor(host, command_id) -> {"exit", "stdout", "truncated", "error", "stderr_excerpt", "duration_ms"}.

    Refuses (without spawning anything) an invalid user/key, an unpinned host, a command id that is not
    allow-listed, and a host whose 240 s budget is spent. Key-file auth or agent auth only; agent auth
    needs ``agent_public_key`` (the .pub of the one agent key to use), so no other identity is offered."""
    if not validate_user(user):
        raise ValueError("invalid user name")
    kp: Optional[Path] = None
    ap: Optional[Path] = None
    if use_agent:
        if agent_public_key is None:
            raise ValueError(_msg("cred.linux.agent_pub_required"))
        why = validate_agent_public_key(agent_public_key)
        if why:
            raise ValueError(why)
        ap = Path(agent_public_key)
    else:
        if key_path is None:
            raise ValueError("a key file or the SSH agent is required (no password authentication exists)")
        why = validate_key_path(key_path)
        if why:
            raise ValueError(why)
        kp = Path(key_path)
    path = ssh_path or find_ssh_client()
    spent: Dict[str, float] = {}

    def fail(error: str) -> Dict[str, Any]:
        return {"exit": None, "stdout": "", "truncated": False, "error": error, "stderr_excerpt": None,
                "duration_ms": 0}

    def executor(host: str, command_id: str) -> Dict[str, Any]:
        if not path:
            return fail("no_client")
        pin = pins.get(host) if isinstance(pins, dict) else None
        if not isinstance(pin, dict) or pin.get("keyType") not in HOSTKEY_ALGORITHMS:
            return fail("hostkey_unpinned")
        used = spent.get(host, 0.0)
        if used >= host_budget:
            return fail("timeout")
        argv = build_argv(path, user=user, ip=host, known_hosts=known_hosts, host_key_type=pin["keyType"],
                          command_id=command_id, key_path=kp, agent_public_key=ap, sudo_enabled=sudo_enabled)
        cap = linux_commands.get(command_id, sudo_enabled=sudo_enabled).cap
        t0 = clock()
        r = run_command(argv, cap=cap, timeout=min(timeout, max(1.0, host_budget - used)), popen=popen)
        spent[host] = used + max(0.0, clock() - t0)
        return r

    return executor


# ---------------------------------------------------------------------------- client key helpers (GUI)

def _blob_type(blob_b64: str) -> Optional[str]:
    try:
        raw = base64.b64decode(blob_b64, validate=True)
    except (ValueError, TypeError):
        return None
    if len(raw) < 4:
        return None
    n = int.from_bytes(raw[:4], "big")
    if n <= 0 or n > 64 or len(raw) < 4 + n:
        return None
    try:
        return raw[4:4 + n].decode("ascii")
    except UnicodeDecodeError:
        return None


def key_fingerprint(blob_b64: str) -> str:
    """OpenSSH SHA256 fingerprint of a base64 key blob (self-computed, no ssh-keygen)."""
    raw = base64.b64decode(blob_b64, validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")


def parse_public_key(text: str) -> Optional[Dict[str, str]]:
    """``<type> <blob> [comment]`` -> {"keyType", "key", "sha256"} when well-formed and self-consistent."""
    parts = str(text or "").strip().split()
    if len(parts) < 2 or parts[0] not in KEY_TYPES or len(parts[1]) > 4096:
        return None
    if not re.match(r"^[A-Za-z0-9+/]+={0,2}\Z", parts[1]) or _blob_type(parts[1]) != parts[0]:
        return None
    return {"keyType": parts[0], "key": parts[1], "sha256": key_fingerprint(parts[1])}


def agent_status(runner: Optional[Runner] = None, which: Callable[[str], Optional[str]] = shutil.which,
                 **kw: Any) -> Dict[str, Any]:
    """{"running": bool, "keys": int} from ``ssh-add -l`` (exit 0 = keys, 1 = agent without keys, 2 = no agent)."""
    path = find_ssh_client(which, tool="ssh-add", **kw)
    if not path:
        return {"running": False, "keys": 0, "client": False}
    r = (runner or _default_runner)([path, "-l"], 10)
    code = r.get("exit")
    if code == 0:
        n = sum(1 for ln in str(r.get("stdout") or "").splitlines() if "SHA256:" in ln or "MD5:" in ln)
        return {"running": True, "keys": n, "client": True}
    if code == 1:
        return {"running": True, "keys": 0, "client": True}
    return {"running": False, "keys": 0, "client": True}


def list_client_keys(ssh_dir: Optional[Path] = None) -> List[Dict[str, str]]:
    """[{"name", "public_key_path", "fingerprint", "keyType"}] for ``<ssh_dir>/*.pub`` that have a matching
    private key file. Only the PUBLIC key file is read; the private key is only checked for existence."""
    d = Path(ssh_dir) if ssh_dir is not None else Path.home() / ".ssh"
    out: List[Dict[str, str]] = []
    if not d.is_dir():
        return out
    for pub in sorted(d.glob("*.pub")):
        priv = pub.with_suffix("")
        try:
            if not priv.is_file() or priv.is_symlink() or pub.stat().st_size > KEY_FILE_MAX:
                continue
            info = parse_public_key(pub.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        if info:
            out.append({"name": priv.name, "public_key_path": str(pub), "fingerprint": info["sha256"],
                        "keyType": info["keyType"], "private_key_path": str(priv)})
    return out


def generate_scan_key(path: Path = DEFAULT_SCAN_KEY, runner: Optional[Runner] = None,
                      which: Callable[[str], Optional[str]] = shutil.which, **kw: Any) -> Dict[str, Any]:
    """Create a passphrase-less ed25519 scan key with ``ssh-keygen -t ed25519 -f <path> -C axoltek-scan -N ""``
    ONLY when neither the key nor its .pub exists (never overwrites). The GUI must show ``warning_key``
    (the key is unencrypted at rest) and the restricted ``authorized_keys_line`` for the admin."""
    p = Path(path)
    pub = Path(str(p) + ".pub")
    res: Dict[str, Any] = {"created": False, "path": str(p), "public_key": None, "fingerprint": None,
                           "warning_key": "cred.key_unencrypted_warning", "error": None}
    if str(p).startswith("-") or p.name.startswith("-"):
        res["error"] = "bad_path"
        return res
    if p.exists() or pub.exists() or p.is_symlink():
        if pub.is_file() and not pub.is_symlink():
            info = parse_public_key(pub.read_text(encoding="utf-8", errors="replace"))
            if info:
                res["public_key"] = f"{info['keyType']} {info['key']}"
                res["fingerprint"] = info["sha256"]
        res["error"] = "exists"
        return res
    keygen = find_ssh_client(which, tool="ssh-keygen", **kw)
    if not keygen:
        res["error"] = "no_client"
        return res
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            os.chmod(p.parent, 0o700)
    except OSError:
        res["error"] = "bad_path"
        return res
    r = (runner or _default_runner)([keygen, "-q", "-t", "ed25519", "-f", str(p), "-C", SCAN_KEY_COMMENT, "-N", ""],
                                    30)
    if r.get("exit") != 0 or not pub.is_file():
        res["error"] = "keygen_failed"
        return res
    info = parse_public_key(pub.read_text(encoding="utf-8", errors="replace"))
    if not info:
        res["error"] = "keygen_failed"
        return res
    res.update(created=True, public_key=f"{info['keyType']} {info['key']}", fingerprint=info["sha256"])
    return res


AUTHORIZED_KEYS_OPTIONS = "no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding"


def authorized_keys_line(public_key: str, scanner_ip: str) -> str:
    """``from="<scanner_ip>",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding <type> <blob> axoltek-scan``."""
    if not validate_ipv4(str(scanner_ip or "")):
        raise ValueError("scanner IP must be a literal IPv4 address")
    info = parse_public_key(public_key)
    if not info:
        raise ValueError("not a valid OpenSSH public key")
    return f'from="{scanner_ip}",{AUTHORIZED_KEYS_OPTIONS} {info["keyType"]} {info["key"]} {SCAN_KEY_COMMENT}'


__all__ = ["MIN_OPENSSH", "COMMAND_TIMEOUT_S", "HOST_BUDGET_S", "DEFAULT_SCAN_KEY", "ERROR_CLASSES", "KEY_TYPES",
           "HOSTKEY_ALGORITHMS", "find_ssh_client", "client_version", "client_status", "validate_user",
           "validate_ipv4", "validate_key_path", "validate_agent_public_key", "config_path_value", "known_hosts_option_value", "build_argv", "child_env", "classify_error", "run_command",
           "make_executor", "agent_status", "list_client_keys", "generate_scan_key", "authorized_keys_line",
           "key_fingerprint", "parse_public_key"]
