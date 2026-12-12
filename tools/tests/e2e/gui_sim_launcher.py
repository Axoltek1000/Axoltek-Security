# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""TEST-ONLY launcher: the real GUI (tools/gui_server.py) against SIMULATED hosts, for E2E runs and screenshots.

Owner decision 8 (simulated hosts by test-only injection): production code has NO flag or environment switch
that enables simulation. Everything here is import-time injection done by this file, which lives under
tools/tests and is never imported by the product. It:

  1. refuses to run unless ``AXOLTEK_E2E_SANDBOX`` names a sub-folder of the system temp directory (not the
     temp directory itself, not inside the repository) and the engagement it drives lies inside that sandbox;
  2. points HOME / USERPROFILE / LOCALAPPDATA / APPDATA and the XDG_* folders at ``<sandbox>/home`` and the offline
     vulnerability cache at ``<sandbox>/intel-cache`` (the repository's data/intel-cache is never written);
  3. builds ``local:sim-engagement`` from examples/sample-engagement plus the synthetic fixtures in
     ``fixtures/`` (Windows domain hosts 10.99.0.10-13, Windows computers that are not on a domain 10.99.0.14-15
     for the W5 workgroup sign-in test, Linux hosts 10.99.0.20-24 with synthetic SSH host keys,
     software inventories with vulnerable and patched packages) and names it "SIMULATED - ..." so every
     report generated from it carries the SIMULATED watermark in its engagement name;
  4. BEFORE gui_server is imported, replaces the WinRM executor, the ssh executor (``run_command``), ssh-keyscan /
     ssh -V / ssh-keygen / ssh-add (``_default_runner``) and the feed downloader (``feed_fetch._default_opener``)
     with fixture replayers, and seeds synthetic MSRC / OSV / endoflife.date caches through the real sync code;
  5. installs guards so nothing leaves the machine: socket connect / sendto / DNS and reverse-DNS resolution is
     refused for anything that is not loopback, proxy settings (environment and registry) are cleared so a local
     proxy cannot forward requests, PATH is reduced to the OS folders plus the simulated tools, and child
     processes are allow-listed (``python -m axoltek.*`` children are re-run through this launcher with the same
     replayers; the PowerShell runner is replaced by a simulated runner that only replays the credentialed
     collectors and renders the report; everything else is refused as "not installed");
  6. runs on a simulated clock (SIM_EPOCH plus elapsed time), so the fixtures' fixed dates give the same
     findings and screenshots whatever day the tests run (EXPECTED_SIM_FINDINGS);
  7. masks the operator's real profile folder, account and machine names in every JSON reply of the GUI (the
     sandbox lives under the profile's temp folder on Windows), restoring the masked path on the way in.
     tools/tests/lib/cdp.mjs additionally refuses to take a screenshot of a page that shows either name.

The replayers never open a socket. All data is synthetic (RFC 1918 10.99.0.0/24, invented CVE-2099-* ids,
dummy password and key strings).

Usage (normally started by tools/tests/lib/cdp.mjs startGui({script: <this file>})):

    AXOLTEK_E2E_SANDBOX=<tmp>/axoltek-e2e-xxxx  python gui_sim_launcher.py [port] --new-instance --no-browser
    ... --prepare-only      build the sandbox, seed the caches, print a JSON summary, exit
    ... --self-check        build the sandbox and drive the production backends against the replayers
    ... --fresh             rebuild the sandbox engagements even if they exist

It also builds ``local:fresh-engagement`` (scenario S12, "GUI-only first run"): the same synthetic hosts and
sample evidence, but NO scope.json, no approvals, no scope proposals and no activity log, so everything a person
must decide (targets, never-touch list, testing window, approver, Tier 3 confirmations) is done in the GUI. The
simulated runner applies the same "Ready to run?" rules as the real runner (axoltek.safety.readiness) and prints
the same ``AXOLTEK-BLOCK: <rule>`` line when one fails, and it prints the switches it received
(``SIM-SWITCHES: ...``) so a test can see what the GUI passed on.

Exit codes: 0 ok, 3 refused (sandbox checks), 1 self-check expectation failed.
"""
from __future__ import annotations

import base64
import copy
import datetime as _dt
import errno
import hashlib
import io
import json
import os
import re
import shutil
import socket
import sys
import tempfile
import types
import urllib.error
import urllib.parse
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence

HERE = Path(__file__).resolve().parent
TOOLS = HERE.parents[1]
REPO = TOOLS.parent
FIXTURES = HERE / "fixtures"
SAMPLE_ENGAGEMENT = REPO / "examples" / "sample-engagement"

SANDBOX_ENV = "AXOLTEK_E2E_SANDBOX"
EXIT_REFUSED = 3
ENGAGEMENT_SLUG = "sim-engagement"
ENGAGEMENT_REF = "local:" + ENGAGEMENT_SLUG
FRESH_SLUG = "fresh-engagement"
FRESH_REF = "local:" + FRESH_SLUG
# What a fresh engagement must NOT start with: every human decision is made in the GUI (scenario S12).
FRESH_DROP = ("scope.json", "scope.md", "approvals.json", "scope-proposals.json", "activity-log.md", "state.json",
              "state.md", "README.md")
SIM_MARK = "SIMULATED"
SIM_ENGAGEMENT_NAME = "SIMULATED - E2E sandbox engagement (synthetic hosts, not a real assessment)"
SIM_COMPANY_NAME = "SIMULATED - Example Ltd (E2E test data)"
SIM_OPERATOR_HOST = "SIM-OPERATOR-PC"
SIM_OPERATOR_USER = "sim-operator"
CONFIG_NAME = "sim-config.json"
SUMMARY_MARKER = "=== E2E-SIM-SUMMARY ==="
CALL_LOG = "sim-calls.jsonl"
PYTHON_CHILD_PREFIX = "axoltek."
RUNNER_SCRIPTS = ("easy-run.ps1", "run-engagement.ps1")
ALLOWED_EXECUTABLES = ("taskkill", "taskkill.exe")   # Emergency Stop's process-tree kill (Windows)
# The simulation's clock (install_sim_clock): the fixtures' lifecycle dates, MSRC months and patch dates are fixed
# calendar dates, so the findings, reports and screenshots are only reproducible against a fixed "now".
SIM_EPOCH = _dt.datetime(2026, 12, 1, 9, 0, 0, tzinfo=_dt.timezone.utc)
# Proxy settings would let a loopback proxy (Fiddler, a VPN or security agent) forward requests off the machine.
PROXY_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FTP_PROXY", "WS_PROXY", "WSS_PROXY")
_ORIG_GETHOSTNAME = socket.gethostname   # captured before any guard replaces it (identity masking only)


class SandboxRefusal(Exception):
    """The launcher must not run (no/unsafe sandbox, or an engagement outside it)."""


# ============================================================================ sandbox checks

def _nc(p: Any) -> str:
    return os.path.normcase(os.path.realpath(str(p)))


def _within(child: Any, parent: Any) -> bool:
    """True when ``child`` is ``parent`` or below it (real paths, case-folded where the OS folds case)."""
    c, p = _nc(child), _nc(parent)
    try:
        return os.path.commonpath([c, p]) == p
    except ValueError:   # different drives
        return False


def system_temp_dir() -> Path:
    return Path(os.path.realpath(tempfile.gettempdir()))


def windows_profile_dir() -> Optional[str]:
    """The running account's profile folder from its process token (GetUserProfileDirectoryW reads the profile
    list, NOT %USERPROFILE%, which a harness may have pointed at a sandbox). None off Windows or on failure.
    (SHGetKnownFolderPath is not used: it expands %USERPROFILE% from this process's environment.)"""
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes
        k32, adv, uenv = ctypes.WinDLL("kernel32"), ctypes.WinDLL("advapi32"), ctypes.WinDLL("userenv")
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        adv.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
        uenv.GetUserProfileDirectoryW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
        token = wintypes.HANDLE()
        if not adv.OpenProcessToken(k32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):   # TOKEN_QUERY
            return None
        try:
            size = wintypes.DWORD(0)
            uenv.GetUserProfileDirectoryW(token, None, ctypes.byref(size))
            if not size.value:
                return None
            buf = ctypes.create_unicode_buffer(size.value)
            return buf.value if uenv.GetUserProfileDirectoryW(token, buf, ctypes.byref(size)) else None
        finally:
            k32.CloseHandle(token)
    except Exception:  # noqa: BLE001 - no answer (the caller then refuses)
        return None


def platform_temp_dirs() -> List[Path]:
    """The platform's own temp locations, NOT taken from TEMP / TMP / TMPDIR: on Windows <SystemRoot>\\Temp and
    the real profile's AppData\\Local\\Temp (profile from the process token); elsewhere /tmp, /var/tmp and
    macOS's /var/folders."""
    out: List[str] = []
    if os.name == "nt":
        try:
            import ctypes
            buf = ctypes.create_unicode_buffer(520)
            if ctypes.windll.kernel32.GetSystemWindowsDirectoryW(buf, 520):
                out.append(os.path.join(buf.value, "Temp"))
        except Exception:  # noqa: BLE001
            pass
        prof = windows_profile_dir()
        if prof:
            out.append(os.path.join(prof, "AppData", "Local", "Temp"))
    else:
        out += ["/tmp", "/var/tmp", "/private/tmp", "/var/folders", "/private/var/folders"]
    return [Path(os.path.realpath(p)) for p in out]


def validate_sandbox(environ: Optional[Mapping[str, str]] = None, *, temp_dir: Optional[Any] = None,
                     platform_temps: Optional[Sequence[Any]] = None) -> Path:
    """The sandbox root from ``AXOLTEK_E2E_SANDBOX``, or SandboxRefusal. It must be an absolute path strictly
    below the system temp directory (after resolving links), must not overlap the repository, and must be a
    directory if it already exists. The system temp directory itself (tempfile.gettempdir(), which follows
    TEMP / TMP / TMPDIR) must lie inside one of the platform's own temp locations (``platform_temps``, default
    platform_temp_dirs(); not checked when a test passes ``temp_dir`` without ``platform_temps``), so a TEMP
    pointed at the user profile or anywhere else is refused."""
    env = os.environ if environ is None else environ
    raw = env.get(SANDBOX_ENV)
    if not raw or not str(raw).strip():
        raise SandboxRefusal(f"{SANDBOX_ENV} is not set: this test-only launcher runs only in a throwaway "
                             "sandbox below the system temp directory")
    raw = str(raw)
    if "\x00" in raw or "\n" in raw or "\r" in raw:
        raise SandboxRefusal(f"{SANDBOX_ENV} contains a control character")
    if not os.path.isabs(raw):
        raise SandboxRefusal(f"{SANDBOX_ENV} must be an absolute path")
    temp = Path(os.path.realpath(str(temp_dir))) if temp_dir is not None else system_temp_dir()
    if temp.parent == temp:
        raise SandboxRefusal("the system temp directory is a filesystem root; refusing to treat it as a sandbox base")
    if platform_temps is None and temp_dir is None:
        platform_temps = platform_temp_dirs()
    if platform_temps is not None:
        bases = [Path(os.path.realpath(str(p))) for p in platform_temps]
        if not any(_within(temp, b) and b.parent != b for b in bases):
            raise SandboxRefusal("the temp directory (TEMP / TMP / TMPDIR) is not inside the platform's own temp "
                                 "folder; refusing to use it as a sandbox base")
    if _within(REPO, temp):
        raise SandboxRefusal("the repository lies inside the system temp directory; refusing")
    real = Path(os.path.realpath(raw))
    if _nc(real) == _nc(temp):
        raise SandboxRefusal(f"{SANDBOX_ENV} must be a sub-folder of the system temp directory, not the temp "
                             "directory itself")
    if not _within(real, temp):
        raise SandboxRefusal(f"{SANDBOX_ENV} must point inside the system temp directory ({temp})")
    if _within(real, REPO):
        raise SandboxRefusal(f"{SANDBOX_ENV} must not be inside the repository")
    if real.exists() and not real.is_dir():
        raise SandboxRefusal(f"{SANDBOX_ENV} exists and is not a directory")
    return real


def validate_engagement(sandbox: Any, engagement: Any) -> Path:
    """The engagement path if it is strictly inside the sandbox (after resolving links); else SandboxRefusal."""
    if not engagement or not os.path.isabs(str(engagement)):
        raise SandboxRefusal("the engagement directory must be an absolute path inside the sandbox")
    real = Path(os.path.realpath(str(engagement)))
    if _nc(real) == _nc(sandbox) or not _within(real, sandbox):
        raise SandboxRefusal("the engagement directory must be inside the E2E sandbox")
    return real


def home_dir(sandbox: Path) -> Path:
    return sandbox / "home"


def sandbox_path(sandbox: Path) -> str:
    """PATH for the simulation: the simulated tool folder plus the operating system's own folders only, so the
    GUI's tool checks (shutil.which) never find, or show the path of, the operator's real installed tools."""
    dirs = [str(sandbox / "sim-bin")]
    if os.name == "nt":
        root = None
        try:
            import ctypes
            buf = ctypes.create_unicode_buffer(520)
            if ctypes.windll.kernel32.GetSystemWindowsDirectoryW(buf, 520):
                root = buf.value
        except Exception:  # noqa: BLE001
            root = None
        root = root or r"C:\Windows"
        dirs += [os.path.join(root, "System32"), root, os.path.join(root, "System32", "Wbem"),
                 os.path.join(root, "System32", "WindowsPowerShell", "v1.0")]
    else:
        dirs += ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
    return os.pathsep.join(dirs)


def sandbox_environ(sandbox: Path, base: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    """``base`` with every per-user location pointed into ``<sandbox>/home`` (and the sandbox variable set), a
    minimal PATH (sandbox_path) and no proxy settings (NO_PROXY=* so nothing is sent through a local proxy)."""
    h = home_dir(sandbox)
    env = dict(os.environ if base is None else base)
    for k in list(env):
        if k.upper() in PROXY_VARS or k.upper() == "NO_PROXY":
            env.pop(k, None)
    env.update({"NO_PROXY": "*", "no_proxy": "*"} if os.name != "nt" else {"NO_PROXY": "*"})
    env.pop("PATH", None)
    env.pop("Path", None)
    env["PATH"] = sandbox_path(sandbox)
    env.update({SANDBOX_ENV: str(sandbox), "HOME": str(h), "USERPROFILE": str(h),
                "LOCALAPPDATA": str(h / "Local"), "APPDATA": str(h / "Roaming"),
                "XDG_DATA_HOME": str(h / ".local" / "share"), "XDG_CONFIG_HOME": str(h / ".config"),
                "XDG_CACHE_HOME": str(h / ".cache"),
                # The GUI's per-user state folder on Linux ($XDG_STATE_HOME) and the legacy runtime folder it may
                # move from ($XDG_RUNTIME_DIR): never this computer's real ones (same paths as lib/cdp.mjs).
                "XDG_STATE_HOME": str(h / ".local" / "state"), "XDG_RUNTIME_DIR": str(h / ".run"),
                # Synthetic operator identity: report masking (report/mask.py) and getpass read these, so the
                # real machine and account names never reach sandbox engagement files or screenshots.
                "COMPUTERNAME": SIM_OPERATOR_HOST, "HOSTNAME": SIM_OPERATOR_HOST, "USERDOMAIN": "SIMCORP",
                "USERNAME": SIM_OPERATOR_USER, "USER": SIM_OPERATOR_USER, "LOGNAME": SIM_OPERATOR_USER})
    return env


def apply_sandbox_environ(sandbox: Path) -> None:
    """Make os.environ exactly sandbox_environ() (variables it drops, such as proxies, are removed too)."""
    new = sandbox_environ(sandbox, os.environ)
    for k in list(os.environ):
        if k not in new:
            del os.environ[k]
    os.environ.update(new)


# Operator secrets the simulated GUI must never inherit (the GUI passes its own per-run values to children).
INHERITED_SECRETS = ("AXOLTEK_CRED_USER", "AXOLTEK_CRED_PASS", "AXOLTEK_CRED_DOMAIN", "SSH_AUTH_SOCK",
                     "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "AWS_ACCESS_KEY_ID",
                     "AWS_SECRET_ACCESS_KEY", "AZURE_CLIENT_SECRET", "GOOGLE_APPLICATION_CREDENTIALS")


def engagements_root(sandbox: Path) -> Path:
    """Where gui_server.local_engagements_root() resolves under the sandbox environment."""
    h = home_dir(sandbox)
    if os.name == "nt":
        return h / "Local" / "Axoltek" / "engagements"
    if sys.platform == "darwin":
        return h / "Library" / "Application Support" / "Axoltek" / "engagements"
    return h / ".local" / "share" / "axoltek" / "engagements"


def engagement_dir(sandbox: Path) -> Path:
    return engagements_root(sandbox) / ENGAGEMENT_SLUG


def fresh_engagement_dir(sandbox: Path) -> Path:
    return engagements_root(sandbox) / FRESH_SLUG


def prepare_fresh_engagement(sandbox: Path, hosts: Dict[str, Any], *, fresh: bool = False) -> Path:
    """local:fresh-engagement: sample evidence and the synthetic inventory, but no scope and no decisions."""
    eng = fresh_engagement_dir(sandbox)
    if eng.exists():
        eng = validate_engagement(sandbox, eng)
        if not fresh:
            return eng
        _rmtree(eng)
    eng.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(SAMPLE_ENGAGEMENT, eng)
    eng = validate_engagement(sandbox, eng)
    for name in FRESH_DROP:
        p = eng / name
        if p.is_file():
            p.unlink()
    rep = eng / "report"
    if rep.is_dir():
        for p in rep.iterdir():
            if p.is_file():
                p.unlink()
    inv = [{"ip": x["ip"], "class": x["class"], "hostname": x["hostname"], "ports": x["ports"],
            "os": "Windows" if x in hosts["windows"] else "Linux", "synthetic": True}
           for x in hosts["windows"] + hosts["linux"]]
    (eng / "assets").mkdir(parents=True, exist_ok=True)
    (eng / "assets" / "inventory.json").write_text(json.dumps({"hosts": inv}, indent=2) + "\n", encoding="utf-8")
    return eng


# ============================================================================ fixtures

def load_hosts() -> Dict[str, Any]:
    return json.loads((FIXTURES / "hosts.json").read_text(encoding="utf-8"))


def _fixture_json(rel: str) -> Dict[str, Any]:
    p = (FIXTURES / rel).resolve()
    if not _within(p, FIXTURES):
        raise ValueError("fixture path escapes the fixture folder")
    doc = json.loads(p.read_text(encoding="utf-8"))
    if isinstance(doc, dict):
        doc.pop("_comment", None)
    return doc


def ed25519_blob(seed: str) -> str:
    """A syntactically valid, synthetic ssh-ed25519 public key blob (32 bytes from SHA-256 of the seed)."""
    t = b"ssh-ed25519"
    body = hashlib.sha256(seed.encode("utf-8")).digest()
    return base64.b64encode(len(t).to_bytes(4, "big") + t + len(body).to_bytes(4, "big") + body).decode("ascii")


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)


def _iso(dt: _dt.datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S+00:00")


def sim_scope(eng: Path, hosts: Dict[str, Any], sample: Dict[str, Any], now: _dt.datetime) -> Dict[str, Any]:
    # W5: the workgroup computers are covered by the record (for "Test on one computer") but are not in the
    # scan inventory, so the simulated run still contacts only the domain computers.
    win_ips = [h["ip"] for h in hosts["windows"] + (hosts.get("workgroup") or [])]
    lin_ips = [h["ip"] for h in hosts["linux"]]
    record = {
        "schema": "axoltek.authorization/1",
        "authorizer": {"name": "A. Example (SIMULATED)", "role": "IT Manager", "organisation": "Example Ltd (SIMULATED)",
                       "contact": "it@example.invalid"},
        "authority_basis": "owner", "delegation_ref": None,
        "signed_document": {"ref": "RoE-SIM-E2E-001", "sha256": "5e" * 32, "date": now.strftime("%Y-%m-%d")},
        "valid_from": _iso(now - _dt.timedelta(days=1)), "valid_to": _iso(now + _dt.timedelta(days=30)),
        "credentialed": {
            "windows": {"hosts": win_ips, "cidrs": [], "account_label": "svc-sim-read", "method": "winrm-https"},
            "linux": {"hosts": lin_ips, "cidrs": [], "account_label": "sim-scan", "method": "ssh-key"}},
        "third_party_systems": [], "aup_text_version": "2026-11", "recorded_by": "sim-operator",
        "recorded_at": _iso(now - _dt.timedelta(days=1)),
    }
    scope = {
        "$comment": "SIMULATED E2E sandbox engagement built by tools/tests/e2e/gui_sim_launcher.py. Synthetic data only.",
        "engagement": SIM_ENGAGEMENT_NAME,
        # The report title is built from companyName: the SIMULATED watermark rides on it into every report.
        "companyName": SIM_COMPANY_NAME,
        "authorizedBy": "A. Example (SIMULATED), IT Manager",
        "window": {"start": _iso(now - _dt.timedelta(days=1)), "end": _iso(now + _dt.timedelta(days=30))},
        "maxRatePps": 100,
        "inScopeCidrs": [hosts["scope_cidr"]],
        "inScopeHosts": [],
        "inScopeDomains": [],
        "outOfScope": list(hosts.get("excluded") or []),
        "prohibitedPatterns": [],
        "reporting": dict(sample.get("reporting") or {}),
        "notes": "SIMULATED engagement for automated UI tests. No real host is contacted.",
        "credentialedScope": {"domain": {"authorized": True}, "linux": {"authorized": True, "sudoAllowed": True}},
        "authorization": record,
    }
    scope["reporting"]["classification"] = "SIMULATED - TEST DATA"
    scope["reporting"].pop("frameworks", None)
    if isinstance(sample.get("tier3Governance"), dict):
        scope["tier3Governance"] = dict(sample["tier3Governance"])
    return scope


def write_client_key(sandbox: Path, hosts: Dict[str, Any]) -> Path:
    """A synthetic key pair in <sandbox>/home/.ssh: the private half is a dummy string, never a usable key."""
    ck = hosts["client_key"]
    d = home_dir(sandbox) / ".ssh"
    d.mkdir(parents=True, exist_ok=True)
    priv = d / ck["name"]
    if not priv.exists():
        priv.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nSIMULATED-E2E-DUMMY-NOT-A-KEY\n"
                        "-----END OPENSSH PRIVATE KEY-----\n", encoding="ascii")
        (d / (ck["name"] + ".pub")).write_text(f"ssh-ed25519 {ed25519_blob(ck['seed'])} sim-e2e-scan\n",
                                               encoding="ascii")
    return priv


def _rmtree(path: Path) -> None:
    """Remove a sandbox folder, clearing read-only bits (the evidence code seals some files read-only)."""
    import stat

    def onerror(func: Any, p: str, _exc: Any) -> None:
        os.chmod(p, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
        func(p)
    shutil.rmtree(path, onerror=onerror)


def prepare_sandbox(sandbox: Path, *, fresh: bool = False) -> Dict[str, Any]:
    """Create (or reuse) the sandbox: home folders, sim engagement, client key, intel cache, config file."""
    hosts = load_hosts()
    sandbox.mkdir(parents=True, exist_ok=True)
    h = home_dir(sandbox)
    for sub in ("Local", "Roaming", ".local/share", ".config", ".cache"):
        (h / sub).mkdir(parents=True, exist_ok=True)
    eng = validate_engagement(sandbox, engagement_dir(sandbox)) if engagement_dir(sandbox).exists() \
        else engagement_dir(sandbox)
    if fresh and eng.exists():
        _rmtree(eng)
    created = False
    if not eng.exists():
        created = True
        eng.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(SAMPLE_ENGAGEMENT, eng)
        eng = validate_engagement(sandbox, eng)
        # Rendered outputs of the sample would carry the sample's name; every report here is rebuilt.
        rep = eng / "report"
        if rep.is_dir():
            for p in rep.iterdir():
                if p.is_file():
                    p.unlink()
        sample = json.loads((SAMPLE_ENGAGEMENT / "scope.json").read_text(encoding="utf-8-sig"))
        scope = sim_scope(eng, hosts, sample, _now())
        (eng / "scope.json").write_text(json.dumps(scope, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        inv = [{"ip": x["ip"], "class": x["class"], "hostname": x["hostname"], "ports": x["ports"],
                "os": "Windows" if x in hosts["windows"] else "Linux", "synthetic": True}
               for x in hosts["windows"] + hosts["linux"]]
        (eng / "assets").mkdir(parents=True, exist_ok=True)
        (eng / "assets" / "inventory.json").write_text(json.dumps({"hosts": inv}, indent=2) + "\n", encoding="utf-8")
    prepare_fresh_engagement(sandbox, hosts, fresh=fresh)
    cache = sandbox / "intel-cache"
    if not cache.exists():
        cache.mkdir(parents=True)
        src = REPO / "data" / "intel-cache"
        for p in src.iterdir():
            if p.is_file():
                shutil.copy2(p, cache / p.name)
    bin_dir = sandbox / "sim-bin"
    bin_dir.mkdir(exist_ok=True)
    for tool in ("ssh", "ssh-keyscan", "ssh-keygen", "ssh-add"):
        f = bin_dir / (tool + ".exe")
        if not f.exists():
            f.write_bytes(b"")   # placeholder only: the replayers answer; nothing here is ever executed
    write_client_key(sandbox, hosts)
    cfg = {"schema": "axoltek.e2e-sim/1", "engagement": str(eng), "engagement_ref": ENGAGEMENT_REF,
           "cache_dir": str(cache), "sim_bin": str(bin_dir), "fixtures": str(FIXTURES)}
    (sandbox / CONFIG_NAME).write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    cfg["created"] = created
    return cfg


# ============================================================================ guards (no network, no stray processes)

_LOOPBACK_NAMES = {"localhost", "ip6-localhost", "ip6-loopback"}


def is_loopback_host(host: Any) -> bool:
    if host is None:
        return True   # getaddrinfo(None, ...) = passive/local bind
    h = str(host).strip().strip("[]").lower()
    if h in _LOOPBACK_NAMES or h == "::1" or h == "":
        return True
    return bool(re.match(r"^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$", h))


def install_socket_guard() -> None:
    """Refuse every outbound connection and name lookup that is not loopback (the GUI's own server and the
    browser stay on 127.0.0.1). Raised errors look like an offline network to the caller."""
    import socket
    if getattr(socket, "_axoltek_e2e_guard", False):
        return
    orig_connect, orig_connect_ex = socket.socket.connect, socket.socket.connect_ex
    orig_gai = socket.getaddrinfo
    orig_ghbn, orig_ghbn_ex = socket.gethostbyname, socket.gethostbyname_ex

    def _check(sock: Any, address: Any) -> None:
        fam = getattr(sock, "family", None)
        if getattr(socket, "AF_UNIX", None) is not None and fam == socket.AF_UNIX:
            raise OSError(errno.EACCES, "E2E sandbox: unix-socket connections are blocked")
        host = address[0] if isinstance(address, tuple) and address else address
        if not is_loopback_host(host):
            raise OSError(errno.ENETUNREACH, f"E2E sandbox: connection to {host!r} blocked (loopback only)")

    def connect(self, address):  # noqa: ANN001
        _check(self, address)
        return orig_connect(self, address)

    def connect_ex(self, address):  # noqa: ANN001
        _check(self, address)
        return orig_connect_ex(self, address)

    def getaddrinfo(host, *a, **k):  # noqa: ANN001
        if not is_loopback_host(host if not isinstance(host, bytes) else host.decode("ascii", "replace")):
            raise socket.gaierror(socket.EAI_NONAME, f"E2E sandbox: lookup of {host!r} blocked")
        return orig_gai(host, *a, **k)

    def gethostbyname(host):  # noqa: ANN001
        if not is_loopback_host(host):
            raise socket.gaierror(socket.EAI_NONAME, f"E2E sandbox: lookup of {host!r} blocked")
        return orig_ghbn(host)

    def gethostbyname_ex(host):  # noqa: ANN001
        if not is_loopback_host(host):
            raise socket.gaierror(socket.EAI_NONAME, f"E2E sandbox: lookup of {host!r} blocked")
        return orig_ghbn_ex(host)

    def gethostbyaddr(host):  # noqa: ANN001 - reverse DNS goes to the resolver too
        if not is_loopback_host(host):
            raise socket.herror(1, f"E2E sandbox: reverse lookup of {host!r} blocked")
        return orig_ghba(host)

    def sendto(self, data, *rest):  # noqa: ANN001 - unconnected UDP (a hand-rolled DNS query, for example)
        _check(self, rest[-1] if rest else None)
        return orig_sendto(self, data, *rest)

    orig_ghba, orig_sendto = socket.gethostbyaddr, socket.socket.sendto
    socket.socket.connect = connect
    socket.socket.connect_ex = connect_ex
    socket.socket.sendto = sendto
    socket.getaddrinfo = getaddrinfo
    socket.gethostbyname = gethostbyname
    socket.gethostbyname_ex = gethostbyname_ex
    socket.gethostbyaddr = gethostbyaddr
    # A loopback proxy would carry non-replayed HTTP off the machine: urllib reads proxies from the environment
    # AND (Windows) the registry / (macOS) the system configuration. Report none, whatever the source.
    import urllib.request as _ur
    _ur.getproxies = lambda: {}
    for name in ("getproxies_registry", "getproxies_macosx_sysconf", "getproxies_environment"):
        if hasattr(_ur, name):
            setattr(_ur, name, lambda: {})
    for k in list(os.environ):
        if k.upper() in PROXY_VARS:
            del os.environ[k]
    os.environ["NO_PROXY"] = "*"
    # The GUI's HTTP server calls getfqdn() on bind; answer it without asking the resolver about this machine.
    socket.getfqdn = lambda name="": "localhost"
    socket.gethostname = lambda: SIM_OPERATOR_HOST   # never the real machine name
    socket._axoltek_e2e_guard = True


CLOCK_NAME = "sim-clock.json"   # the real instant the GUI's simulated clock started (shared with every child)


def sim_clock_start(sandbox: Path, *, reset: bool = False) -> _dt.datetime:
    """The real UTC instant at which this sandbox's simulated clock reads SIM_EPOCH.

    The GUI process writes it once (``reset=True``) and every child process (``--child-module``, ``--sim-runner``)
    reads it, so all processes of one sandbox share ONE simulated clock. Without it each child restarted at
    SIM_EPOCH and ran behind the GUI: a testing window the GUI opened "now" had not started yet for the scan."""
    f = Path(sandbox) / CLOCK_NAME
    if not reset:
        try:
            t = _dt.datetime.fromisoformat(json.loads(f.read_text(encoding="utf-8"))["real_start"])
            if t.tzinfo is not None:
                return t
        except Exception:  # noqa: BLE001 - missing or unreadable: fall through and start the clock now
            pass
    t = _dt.datetime.now(_dt.timezone.utc)
    Path(sandbox).mkdir(parents=True, exist_ok=True)
    f.write_text(json.dumps({"real_start": t.isoformat(), "sim_epoch": SIM_EPOCH.isoformat()}) + "\n", encoding="utf-8")
    return t


def install_sim_clock(epoch: _dt.datetime = SIM_EPOCH, start: Optional[_dt.datetime] = None) -> None:
    """Run this process on the simulation's clock: ``datetime.datetime.now()`` / ``utcnow()`` / ``today()`` read
    ``epoch`` plus the real time elapsed since this call, so the fixtures' fixed lifecycle dates, MSRC months and
    patch dates give the same findings, reports and screenshots whatever day the test runs. Installed before any
    product module is imported (``from datetime import datetime`` then binds the simulated class). Instances of
    the real class still pass ``isinstance(x, datetime)``. ``date.today()`` is not replaced (it would break
    the date/datetime subclass relation); remote_patch's patch-age helper is pinned separately."""
    import datetime as m
    if getattr(m, "_axoltek_e2e_clock", False):
        return
    real = m.datetime
    if start is None:
        start = real.now(m.timezone.utc)

    class _Meta(type):
        def __instancecheck__(cls, obj: Any) -> bool:
            return isinstance(obj, real)

        def __subclasscheck__(cls, sub: Any) -> bool:
            return issubclass(sub, real)

    def _sim_utc() -> Any:
        return epoch + (real.now(m.timezone.utc) - start)

    class SimDatetime(real, metaclass=_Meta):  # type: ignore[misc, valid-type]
        @classmethod
        def _of(cls, t: Any) -> Any:
            return cls(t.year, t.month, t.day, t.hour, t.minute, t.second, t.microsecond, t.tzinfo, fold=t.fold)

        @classmethod
        def now(cls, tz: Any = None) -> Any:
            t = _sim_utc()
            return cls._of(t.astimezone(tz) if tz is not None else t.astimezone().replace(tzinfo=None))

        @classmethod
        def utcnow(cls) -> Any:
            return cls._of(_sim_utc().replace(tzinfo=None))

        @classmethod
        def today(cls) -> Any:
            return cls.now()

    SimDatetime.__name__ = SimDatetime.__qualname__ = "datetime"
    SimDatetime.__module__ = "datetime"
    m.datetime = SimDatetime
    m._axoltek_e2e_clock = True


def sim_today() -> _dt.date:
    return _dt.datetime.now(_dt.timezone.utc).date()


def _launcher_cmd(*args: str) -> List[str]:
    return [sys.executable, str(Path(__file__).resolve()), *args]


def route_command(args: Any, env: Optional[Mapping[str, str]] = None) -> List[str]:
    """The argv a child process really gets in the sandbox, or OSError(ENOENT) when it is not allowed.

    * ``<python> [-u] -m axoltek.<module> ...``  -> this launcher ``--child-module`` (same replayers);
    * any command running easy-run.ps1 / run-engagement.ps1 -> this launcher ``--sim-runner``;
    * taskkill (Emergency Stop) -> unchanged;
    * anything else (PowerShell scripts, nmap, winget, git, ...) -> refused as not installed."""
    if isinstance(args, (str, bytes)):
        raise FileNotFoundError(errno.ENOENT, "E2E sandbox: shell command strings are not run", str(args)[:80])
    argv = [os.fspath(a) for a in args]
    if not argv:
        raise FileNotFoundError(errno.ENOENT, "E2E sandbox: empty command")
    exe = os.path.basename(argv[0]).lower()
    if exe in ALLOWED_EXECUTABLES:
        return argv
    if exe.startswith("python") or exe in ("py", "py.exe") or _nc(argv[0]) == _nc(sys.executable):
        rest = argv[1:]
        while rest and rest[0] in ("-u", "-B", "-3"):
            rest = rest[1:]
        if len(rest) >= 2 and rest[0] == "-m" and rest[1].startswith(PYTHON_CHILD_PREFIX) \
                and re.match(r"^[A-Za-z0-9_.]+$", rest[1]):
            return _launcher_cmd("--child-module", rest[1], "--", *rest[2:])
        raise FileNotFoundError(errno.ENOENT, "E2E sandbox: only 'python -m axoltek.*' children may run", argv[0])
    if any(os.path.basename(a).lower() in RUNNER_SCRIPTS for a in argv[1:]):
        return _launcher_cmd("--sim-runner", "--", *argv[1:])
    raise FileNotFoundError(errno.ENOENT, f"E2E sandbox: '{exe}' is not available in the simulation", argv[0])


def install_process_guard(sandbox: Path) -> None:
    import subprocess
    if getattr(subprocess, "_axoltek_e2e_guard", False):
        return
    base = subprocess.Popen

    class SandboxedPopen(base):  # type: ignore[misc, valid-type]
        def __init__(self, args, *a, **kw):  # noqa: ANN001
            if kw.get("shell"):
                raise FileNotFoundError(errno.ENOENT, "E2E sandbox: shell=True is not run")
            env = kw.get("env")
            if env is not None:
                env = dict(env)
                env[SANDBOX_ENV] = str(sandbox)
                kw["env"] = env
            super().__init__(route_command(args, env), *a, **kw)

    subprocess.Popen = SandboxedPopen
    subprocess._axoltek_e2e_guard = True

    def _blocked(*_a: Any, **_k: Any) -> Any:
        raise OSError(errno.EACCES, "E2E sandbox: not available in the simulation")
    os.system = _blocked   # type: ignore[assignment]
    if hasattr(os, "startfile"):
        os.startfile = _blocked   # type: ignore[attr-defined]


# ============================================================================ replayers

class Replay:
    """Fixture replayers for WinRM, ssh / ssh-keyscan and the feed downloads. No sockets, no processes."""

    def __init__(self, sandbox: Path, cfg: Dict[str, Any]) -> None:
        self.sandbox = sandbox
        self.cfg = cfg
        self.hosts = load_hosts()
        self.win = {h["ip"]: h for h in self.hosts["windows"]}
        self.wg = {h["ip"]: h for h in self.hosts.get("workgroup") or []}   # W5: not on a domain
        self.lin = {h["ip"]: h for h in self.hosts["linux"]}
        self.sim_bin = Path(cfg["sim_bin"])
        self.log_path = sandbox / CALL_LOG

    def log(self, kind: str, host: str, what: str, result: str) -> None:
        rec = {"at": _now().strftime("%Y-%m-%dT%H:%M:%SZ"), "kind": kind, "host": host, "what": what,
               "result": result}
        try:
            with open(self.log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec) + "\n")
        except OSError:
            pass

    # ---------------------------------------------------------------- WinRM
    def powershell_executor(self, host: str, creds: Dict[str, str], timeout: float = 60.0,
                            probe_id: str = "patch", method: str = "winrm-negotiate",
                            join_type: str = "domain") -> Dict[str, Any]:
        from axoltek.patch import remote_patch as rp
        if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", str(host or "")):
            return {"host": host, "error": "target is not a literal IPv4 address; refused"}
        if probe_id not in rp.PROBE_IDS:
            return {"host": host, "error": "unknown_probe"}
        if join_type not in rp.JOIN_TYPES:
            return {"host": host, "error": "join_type_invalid"}
        if method not in rp._AUTH_ARGS:
            return {"host": host, "error": "method_not_allowed"}
        if join_type == "workgroup" and method not in rp.WORKGROUP_METHODS:
            return {"host": host, "error": "workgroup_needs_https"}
        _acct, acct_err = rp.windows_account((creds or {}).get("user"), (creds or {}).get("domain"), join_type)
        if acct_err:
            return {"host": host, "error": acct_err}
        wg = self.wg.get(host)
        if wg is not None or join_type == "workgroup":
            return self._workgroup_executor(host, wg, creds, probe_id, join_type)
        spec = self.win.get(host)
        if spec is None or spec.get("behaviour") == "unreachable":
            self.log("winrm", host, probe_id, "unreachable")
            return {"host": host, "error": "unreachable",
                    "stderr_excerpt": "SIMULATED: Connecting to remote server failed: cannot connect"}
        if spec.get("behaviour") == "auth_failed" or str((creds or {}).get("password") or "") != \
                self.hosts["dummy_password"]:
            self.log("winrm", host, probe_id, "auth_failed")
            return {"host": host, "error": "auth_failed", "stderr_excerpt": "SIMULATED: Access is denied."}
        data = copy.deepcopy(_fixture_json(spec["probes"][probe_id]))
        data["host"] = host
        self.log("winrm", host, probe_id, "ok")
        return data

    def _workgroup_executor(self, host: str, spec: Optional[Dict[str, Any]], creds: Dict[str, str], probe_id: str,
                            join_type: str) -> Dict[str, Any]:
        """W5: computers that are not on a domain (HTTPS listener, local accounts). The simulated stderr texts
        are run through the PRODUCTION classifier, so the certificate / access-denied mapping is exercised too."""
        from axoltek.patch import remote_patch as rp

        def fail(what: str, stderr: str) -> Dict[str, Any]:
            err = rp._classify_winrm_error(stderr, join_type)
            self.log("winrm", host, probe_id, err)
            return {"host": host, "error": err, "stderr_excerpt": stderr[:200]}
        if spec is None:          # a domain computer asked as a workgroup one: its local accounts are unknown
            return fail("access", "SIMULATED: Connecting to remote server failed: Access is denied.")
        if join_type != "workgroup":   # a domain account means nothing to a workgroup computer
            return fail("access", "SIMULATED: Connecting to remote server failed: Access is denied.")
        if spec.get("behaviour") == "cert_untrusted":
            return fail("cert", f"SIMULATED: The server certificate on the destination computer ({host}:5986) has "
                                "the following errors: The SSL certificate is signed by an unknown certificate "
                                "authority.")
        user = str((creds or {}).get("user") or "").split("\\")[-1].strip().lower()
        state = (spec.get("local_accounts") or {}).get(user)
        if state != "ok" or str((creds or {}).get("password") or "") != self.hosts["dummy_password"]:
            return fail("access", "SIMULATED: Connecting to remote server failed: Access is denied.")
        data = copy.deepcopy(_fixture_json(spec["probes"][probe_id])) if probe_id in (spec.get("probes") or {}) \
            else {"error": "remote_error"}
        data["host"] = host
        self.log("winrm", host, probe_id, "ok" if not data.get("error") else str(data["error"]))
        return data

    # ---------------------------------------------------------------- OpenSSH client
    def find_ssh_client(self, which: Any = None, *, tool: str = "ssh", **_kw: Any) -> Optional[str]:
        if tool not in ("ssh", "ssh-keyscan", "ssh-keygen", "ssh-add"):
            raise ValueError("unknown OpenSSH tool")
        return str(self.sim_bin / (tool + ".exe"))

    def client_status(self, which: Any = None, runner: Any = None, **_kw: Any) -> Dict[str, Any]:
        return {"ok": True, "path": self.find_ssh_client(tool="ssh"), "version": (9, 6), "error": None,
                "message_key": None}

    def _host_key_blob(self, spec: Dict[str, Any]) -> str:
        return ed25519_blob(spec["hostkey_seed"])

    def default_runner(self, argv: List[str], timeout: float) -> Dict[str, Any]:
        tool = Path(str(argv[0])).stem.lower() if argv else ""
        if tool == "ssh" and "-V" in argv:
            return {"exit": 0, "stdout": "", "stderr": "OpenSSH_9.6p1 SIMULATED, OpenSSL 3.0.0 (E2E fixture)\n"}
        if tool == "ssh-keyscan":
            ip = str(argv[-1])
            spec = self.lin.get(ip)
            if spec is None:
                self.log("keyscan", ip, "keyscan", "no_answer")
                return {"exit": 1, "stdout": "", "stderr": ""}
            self.log("keyscan", ip, "keyscan", "ok")
            return {"exit": 0, "stderr": f"# {ip}:22 SSH-2.0-OpenSSH_9.6 SIMULATED\n",
                    "stdout": f"{ip} ssh-ed25519 {self._host_key_blob(spec)}\n"}
        if tool == "ssh-keygen" and "-f" in argv:
            # A synthetic key pair, so the GUI's "create a scan key" flow completes (dummy private half).
            p = Path(argv[argv.index("-f") + 1])
            if not _within(p, self.sandbox):
                return {"exit": 1, "stdout": "", "stderr": "SIMULATED: key path outside the sandbox"}
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nSIMULATED-E2E-DUMMY-NOT-A-KEY\n"
                         "-----END OPENSSH PRIVATE KEY-----\n", encoding="ascii")
            Path(str(p) + ".pub").write_text(f"ssh-ed25519 {ed25519_blob('keygen:' + p.name)} axoltek-scan\n",
                                             encoding="ascii")
            return {"exit": 0, "stdout": "", "stderr": ""}
        if tool == "ssh-add":
            return {"exit": 2, "stdout": "", "stderr": "Could not open a connection to your authentication agent."}
        return {"exit": None, "stdout": "", "stderr": "", "error": "no_client"}

    @staticmethod
    def _command_id(cmd: str) -> Optional[str]:
        from axoltek.patch import linux_commands as lc
        for table in (lc.ALLOWLIST, lc.SUDO_ALLOWLIST):
            for cid, c in table.items():
                if c.cmd == cmd:
                    return cid
        return None

    @staticmethod
    def _option(argv: List[str], key: str) -> Optional[str]:
        for i, a in enumerate(argv[:-1]):
            if a == "-o" and argv[i + 1].startswith(key + "="):
                return argv[i + 1].split("=", 1)[1].strip('"')
        return None

    def run_command(self, argv: List[str], *, cap: int, timeout: float = 30.0, popen: Any = None,
                    environ: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
        from axoltek.patch import ssh_exec

        def done(code: Optional[int], stdout: str = "", stderr: str = "") -> Dict[str, Any]:
            truncated = len(stdout.encode("utf-8")) > cap
            if truncated:
                stdout = stdout.encode("utf-8")[:cap].decode("utf-8", "ignore")
            err = "cap_exceeded" if truncated else ssh_exec.classify_error(code, stderr)
            return {"exit": code, "stdout": stdout, "truncated": truncated, "error": err,
                    "stderr_excerpt": ssh_exec._excerpt(stderr) if err else None, "duration_ms": 5}

        if not argv or Path(str(argv[0])).stem.lower() != "ssh" or len(argv) < 3:
            return {"exit": None, "stdout": "", "truncated": False, "error": "no_client", "stderr_excerpt": None,
                    "duration_ms": 0}
        ip, cmd = str(argv[-2]), str(argv[-1])
        cid = self._command_id(cmd) or "?"
        spec = self.lin.get(ip)
        if spec is None:
            self.log("ssh", ip, cid, "unreachable")
            return done(255, "", f"ssh: connect to host {ip} port 22: Connection refused")
        kh = self._option(argv, "UserKnownHostsFile")
        try:
            known = Path(kh).read_text(encoding="ascii", errors="replace") if kh else ""
        except OSError:
            known = ""
        line = f"{ip} ssh-ed25519 {self._host_key_blob(spec)}"
        if line not in known.splitlines():
            self.log("ssh", ip, cid, "hostkey_mismatch")
            return done(255, "", "@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@\n"
                                 f"Host key for {ip} has changed. Host key verification failed.")
        if spec.get("behaviour") == "auth_failed":
            self.log("ssh", ip, cid, "auth_failed")
            return done(255, "", f"sim-scan@{ip}: Permission denied (publickey).")
        outputs = _fixture_json(spec["outputs"]).get("outputs") or {}
        if cid not in outputs:
            if cid.startswith("sudo."):
                self.log("ssh", ip, cid, "sudo_password_required")
                return done(1, "", "sudo: a password is required")
            self.log("ssh", ip, cid, "missing")
            return done(1, "", "")
        v = outputs[cid]
        if isinstance(v, list):
            stdout, code = str(v[0]), int(v[1])
            stderr = str(v[2]) if len(v) > 2 else ""
        else:
            stdout, code, stderr = str(v), 0, ""
        self.log("ssh", ip, cid, "ok" if code == 0 else f"exit {code}")
        return done(code, stdout, stderr)

    # ---------------------------------------------------------------- feeds
    def feed_bytes(self, url: str) -> Optional[bytes]:
        from axoltek.intel import eol, msrc, osv
        feeds = FIXTURES / "feeds"
        if url == msrc.UPDATES_URL:
            return (feeds / "msrc" / "updates.json").read_bytes()
        if url.startswith(msrc.BASE + "/cvrf/"):
            mid = url.rsplit("/", 1)[1]
            p = feeds / "msrc" / f"cvrf-{mid}.json"
            return p.read_bytes() if re.match(r"^\d{4}-[A-Za-z]{3}$", mid) and p.is_file() else None
        if url.startswith(osv.BASE + "/") and url.endswith("/all.zip"):
            base = urllib.parse.unquote(url[len(osv.BASE) + 1:-len("/all.zip")])
            p = feeds / "osv" / f"{base}.json"
            if "/" in base or "\\" in base or ".." in base or not p.is_file():
                return None
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                for rec in json.loads(p.read_text(encoding="utf-8"))["records"]:
                    z.writestr(f"{rec['id']}.json", json.dumps(rec))
            return buf.getvalue()
        m = re.match(re.escape(eol.BASE) + r"/products/([a-z0-9.-]+)/$", url)
        if m:
            p = feeds / "eol" / f"{m.group(1)}.json"
            return p.read_bytes() if p.is_file() else None
        return None

    def default_opener(self, allowed_hosts: Any = None) -> Any:
        replay = self

        class _Resp:
            def __init__(self, url: str, data: bytes) -> None:
                self._url, self._buf = url, io.BytesIO(data)
                self.status = 200
                self.headers = {"Content-Length": str(len(data))}

            def read(self, n: int = -1) -> bytes:
                return self._buf.read(n)

            def geturl(self) -> str:
                return self._url

            def getcode(self) -> int:
                return 200

            def close(self) -> None:
                pass

        def open_fn(req: Any, timeout: Any = None) -> Any:
            url = getattr(req, "full_url", None) or str(req)
            data = replay.feed_bytes(url)
            replay.log("feed", urllib.parse.urlsplit(url).hostname or "", urllib.parse.urlsplit(url).path,
                       "ok" if data is not None else "404")
            if data is None:
                raise urllib.error.HTTPError(url, 404, "SIMULATED: not in the E2E feed fixtures", {}, None)
            return _Resp(url, data)
        return open_fn

    # ---------------------------------------------------------------- DNS for scope exclusions
    def resolver(self, name: str) -> List[str]:
        """The fixture host names resolve to their 10.99.0.x addresses; any other name fails like a real
        resolver would (socket.gaierror), so an unresolvable out-of-scope host name fails closed as in
        production. No lookup leaves the process."""
        key = str(name or "").strip().rstrip(".").lower()
        hits = [h["ip"] for h in self.hosts["windows"] + self.hosts["linux"]
                if str(h.get("hostname") or "").lower() == key]
        if not hits:
            self.log("dns", key[:80], "resolve", "no_such_name")
            raise socket.gaierror(socket.EAI_NONAME, f"SIMULATED: {name!r} is not a fixture host name")
        self.log("dns", key[:80], "resolve", "ok")
        return hits


def install_replayers(sandbox: Path, cfg: Dict[str, Any]) -> Replay:
    """Swap the network-facing seams of the collectors for the replayers (module attributes looked up at call
    time by the production code). Called BEFORE gui_server is imported."""
    if str(TOOLS) not in sys.path:
        sys.path.insert(0, str(TOOLS))
    from axoltek.intel import feed_fetch
    from axoltek.patch import remote_patch, ssh_exec, ssh_hostkeys
    from axoltek.safety import cred_gate
    r = Replay(sandbox, cfg)
    remote_patch._powershell_executor = r.powershell_executor
    ssh_exec.find_ssh_client = r.find_ssh_client
    ssh_exec.client_status = r.client_status
    ssh_exec._default_runner = r.default_runner
    ssh_exec.run_command = r.run_command
    ssh_hostkeys._default_keyscan_runner = r.default_runner
    cred_gate.default_resolver = r.resolver
    feed_fetch._default_opener = r.default_opener
    feed_fetch._sleep = lambda _s: None   # the per-host rate limit is for real servers

    def _days_since(iso_date: str) -> Optional[int]:   # patch age on the simulation clock (date.today() is real)
        if not iso_date:
            return None
        try:
            return (sim_today() - _dt.date.fromisoformat(iso_date)).days
        except Exception:  # noqa: BLE001 - same contract as the production helper
            return None
    remote_patch._days_since = _days_since
    cache = Path(cfg["cache_dir"])
    import importlib
    for mod_name, attr in (("axoltek.intel.feed_fetch", "DEFAULT_CACHE_DIR"), ("axoltek.intel.eol", "DEFAULT_CACHE_DIR"),
                           ("axoltek.intel.vuln_content_sync", "DEFAULT_CACHE_DIR"),
                           ("axoltek.intel.host_vuln_match", "DEFAULT_CACHE_DIR"),
                           ("axoltek.intel.advisories", "DEFAULT_CACHE_DIR"), ("axoltek.intel.manager", "DEFAULT_CACHE_DIR")):
        try:
            mod = importlib.import_module(mod_name)
        except Exception:  # noqa: BLE001 - an optional module that does not import is not patched
            continue
        if hasattr(mod, attr):
            setattr(mod, attr, cache)
    return r


def install_all(sandbox: Path) -> Replay:
    cfg = json.loads((sandbox / CONFIG_NAME).read_text(encoding="utf-8"))
    validate_engagement(sandbox, cfg["engagement"])
    install_sim_clock()
    install_socket_guard()
    install_process_guard(sandbox)
    return install_replayers(sandbox, cfg)


def seed_feed_caches(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Synthetic MSRC / OSV / endoflife.date caches, built by the production sync code from the fixtures."""
    from axoltek.intel import vuln_content_sync as vcs
    return vcs.sync(Path(cfg["cache_dir"]), sources=("msrc", "osv", "eol"),
                    ecosystems=["Debian:12", "Rocky Linux:9"], msrc_months=24)


def seed_pins(cfg: Dict[str, Any]) -> None:
    """The changed-key host starts pinned with its OLD key (so the new scan shows 'changed' and is blocked)."""
    from axoltek.patch import ssh_hostkeys as hk
    eng = Path(cfg["engagement"])
    pins = []
    for spec in load_hosts()["linux"]:
        seed = spec.get("pre_pinned_seed")
        if seed:
            b = ed25519_blob(seed)
            pins.append({"host": spec["ip"], "keyType": "ssh-ed25519", "key": b, "sha256": hk.fingerprint(b),
                         "approvedAt": "2026-11-01T09:00:00Z", "approvedVia": "gui", "scanToken": "sim-seed",
                         "replaces": None})
    if pins and not hk.load_pins(eng):
        hk.write_pins(eng, pins)


# ============================================================================ child modes

def _sandbox_or_exit() -> Path:
    try:
        sb = validate_sandbox()
    except SandboxRefusal as e:
        print(f"REFUSED  {e}", file=sys.stderr)
        sys.exit(EXIT_REFUSED)
    if not (sb / CONFIG_NAME).is_file():
        print(f"REFUSED  {SANDBOX_ENV} has no {CONFIG_NAME}; start the GUI through this launcher first",
              file=sys.stderr)
        sys.exit(EXIT_REFUSED)
    apply_sandbox_environ(sb)
    install_sim_clock(start=sim_clock_start(sb))     # the GUI's clock, not a fresh one (see sim_clock_start)
    return sb


def call_module_main(module: str, args: Sequence[str]) -> int:
    """Run ``module.main()`` with ``sys.argv = [module, *args]`` on the ALREADY-IMPORTED (patched) module.

    Never runpy: ``python -m`` style execution re-runs the module source in a fresh ``__main__`` namespace,
    which would rebuild the module-level seams the replayers replaced (e.g. remote_patch._powershell_executor,
    host_vuln_match.DEFAULT_CACHE_DIR). A module without ``main()`` is not run at all."""
    import importlib
    mod = importlib.import_module(module)
    fn = getattr(mod, "main", None)
    if not callable(fn) and hasattr(mod, "__path__"):
        # A package run with ``python -m`` (e.g. axoltek.swarm): its ``__main__`` submodule's main(), imported
        # as a module (never run as ``__main__``), so the same patched seams apply.
        try:
            fn = getattr(importlib.import_module(module + ".__main__"), "main", None)
        except ImportError:
            fn = None
    if not callable(fn):
        print(f"REFUSED  {module} has no main(); not run in the simulation", file=sys.stderr)
        return EXIT_REFUSED
    saved = sys.argv
    sys.argv = [module, *args]
    try:
        rc = fn()
    except SystemExit as e:
        rc = e.code
    finally:
        sys.argv = saved
    return rc if isinstance(rc, int) else (0 if rc is None else 1)


def run_child_module(module: str, args: Sequence[str]) -> int:
    """``python -m axoltek.<module>`` re-run inside the sandbox with the replayers installed."""
    sb = _sandbox_or_exit()
    if not module.startswith(PYTHON_CHILD_PREFIX) or not re.match(r"^[A-Za-z0-9_.]+$", module):
        print(f"REFUSED  child module {module!r} is not an axoltek module", file=sys.stderr)
        return EXIT_REFUSED
    try:
        install_all(sb)
    except SandboxRefusal as e:
        print(f"REFUSED  {e}", file=sys.stderr)
        return EXIT_REFUSED
    install_defence_child_seams(sb)      # Wave C: test vault key and phone outbox (sandbox only)
    return call_module_main(module, args)


def _ps_arg(args: Sequence[str], name: str) -> Optional[str]:
    low = [a.lower() for a in args]
    key = "-" + name.lower()
    if key in low:
        i = low.index(key)
        if i + 1 < len(args):
            return args[i + 1]
    return None


def run_sim_runner(args: Sequence[str]) -> int:
    """Stands in for easy-run.ps1 / run-engagement.ps1: no discovery, no scans, no local-machine collection.
    Replays the credentialed collectors, runs the offline matching steps and renders the report."""
    sb = _sandbox_or_exit()
    try:
        install_all(sb)
        eng = validate_engagement(sb, _ps_arg(args, "EngagementDir") or "")
    except SandboxRefusal as e:
        print(f"REFUSED  {e}", flush=True)
        return EXIT_REFUSED
    tier = int(_ps_arg(args, "Tier") or "1") if (_ps_arg(args, "Tier") or "1").isdigit() else 1
    lang = _ps_arg(args, "Lang") or "en"
    plan_only = any(a.lower() == "-planonly" for a in args)
    print("=== SIMULATED runner (E2E sandbox): no discovery, no scans; credentialed collectors replay synthetic "
          "fixtures ===", flush=True)
    print(f"Scope: {SIM_ENGAGEMENT_NAME} | Tier {tier} | {'plan only' if plan_only else 'execute'}", flush=True)
    if plan_only:
        print("Plan: credentialed Windows (WinRM) and Linux (SSH) collection on the simulated hosts; matching; report.",
              flush=True)
        return 0
    # Mirrors easy-run.ps1: the GUI's per-run sudo opt-in arrives as -AllowSudoThisRun (never as a user env var);
    # the in-process linux_ssh collector still needs scope linux.sudoAllowed as well (double opt-in).
    sudo_run = any(a.lower() == "-allowsudothisrun" for a in args)
    rematch = any(a.lower() == "-rematchonly" for a in args)
    # Mirrors run-engagement.ps1 step 4d: the GUI's "Adaptive defence" run switch arrives as -AdaptiveAgent and
    # starts the real swarm (rule-based, Tier 1) on an executed run only, never on a plan or a re-match.
    adaptive = any(a.lower() == "-adaptiveagent" for a in args) and not rematch
    # Wave 2: -AdaptiveAi off|local, -AdaptiveSpeed gentle|normal|fast and -AdaptiveAttended (a person started the
    # run in the app). Unknown values fall back to off / gentle, like the ValidateSet in run-engagement.ps1 refuses them.
    ai_mode = (_ps_arg(args, "AdaptiveAi") or "off").lower()
    ai_mode = ai_mode if ai_mode in ("off", "local") else "off"
    ai_speed = (_ps_arg(args, "AdaptiveSpeed") or "gentle").lower()
    ai_speed = ai_speed if ai_speed in ("gentle", "normal", "fast") else "gentle"
    attended = any(a.lower() == "-adaptiveattended" for a in args)
    # Wave 3: -TicketKeyStdin means the app wrote ONE line (its ticket public key) to this process's stdin; the
    # in-process swarm reads it itself with --ticket-key-stdin, exactly as run-engagement.ps1 pipes it on.
    ticket_stdin = any(a.lower() == "-ticketkeystdin" for a in args)
    print(f"SIM-SWITCHES: AllowSudoThisRun={'yes' if sudo_run else 'no'} AdaptiveAgent={'yes' if adaptive else 'no'} "
          f"AdaptiveAi={ai_mode} AdaptiveSpeed={ai_speed} AdaptiveAttended={'yes' if attended else 'no'} "
          f"TicketKeyStdin={'yes' if ticket_stdin else 'no'}", flush=True)
    # The real runner refuses before any work when a "Ready to run?" rule fails (AXOLTEK-BLOCK + exit 1); the
    # simulation applies the same rules (tier task lists are checked by the GUI and by easy-run.ps1 itself).
    from axoltek.safety import readiness as _readiness
    res = _readiness.check(eng, {"tier": tier, "planOnly": plan_only, "sshSudo": sudo_run})
    for it in res.get("items", []):
        if not it.get("ok") and it.get("severity") == "block" and not str(it.get("id", "")).startswith(("tier2.", "tier3.")):
            print(f"AXOLTEK-BLOCK: {it['id']}", flush=True)
            print(f"REFUSED (simulated runner): the '{it['id']}' check failed. Fix it in the Axoltek app under "
                  "'Ready to run?'.", flush=True)
            return 1
    if sudo_run:
        os.environ["AXOLTEK_SSH_SUDO"] = "1"
    else:
        os.environ.pop("AXOLTEK_SSH_SUDO", None)
    steps: List[tuple] = []
    if tier >= 2 and not rematch:
        steps += [("cred", "axoltek.patch.remote_patch", [str(eng), "--tier", str(tier)]),
                  ("ssh", "axoltek.patch.linux_ssh", [str(eng), "--tier", str(tier)])]
    if adaptive:
        # --no-network: the simulated hosts do not exist (the socket guard would refuse them anyway), so the swarm
        # observes, triages, writes its files and verifies from files only, like a -DemoMode run.
        sw = ["run", str(eng), "--mode", "per-run", "--tier", "1", "--no-network", "--ai", ai_mode,
              "--speed", ai_speed] + (["--attended"] if attended else []) + (["--ticket-key-stdin"] if ticket_stdin else [])
        steps += [("agent", "axoltek.swarm.__main__", sw)]
    steps += [("vuln-cred", "axoltek.intel.host_vuln_match", [str(eng)]),
              ("eol", "axoltek.intel.eol", [str(eng)]),
              ("harden", "axoltek.patch.hardening_rules", [str(eng)]),
              ("report", "axoltek.report.cli", ["render", str(eng), "--html-out", str(eng / "report" / "posture-report.html"),
                                                "--md-out", str(eng / "report" / "posture-report.md"), "--lang", lang])]
    rc_all = 0
    for tag, module, margs in steps:
        print(f"  [{tag}] {module}", flush=True)
        try:
            rc = call_module_main(module, margs)
        except Exception as e:  # noqa: BLE001 - a failed step is logged; the next one still runs
            rc = 1
            print(f"  [{tag}] {module} failed: {type(e).__name__}: {e}", flush=True)
        print(f"  [{tag}] {module} exit code {rc}", flush=True)
        if tag == "report":
            rc_all = rc
    print("SIMULATED run complete." if rc_all == 0 else "SIMULATED run finished with errors.", flush=True)
    return rc_all


# ============================================================================ self-check

def real_identity() -> Dict[str, Optional[str]]:
    """The operator's real account name, machine name and profile folder, read from the operating system (not
    from USERNAME / USERPROFILE, which a harness may already have replaced). Used only in memory: to mask them
    in what the GUI sends to the browser and to prove they do not appear in sandbox files; never written."""
    user = profile = None
    if os.name == "nt":
        try:
            import ctypes
            n = ctypes.c_ulong(257)
            buf = ctypes.create_unicode_buffer(257)
            if ctypes.windll.advapi32.GetUserNameW(buf, ctypes.byref(n)):
                user = buf.value
        except Exception:  # noqa: BLE001
            user = None
        profile = windows_profile_dir()
    else:
        try:
            import pwd
            pw = pwd.getpwuid(os.getuid())
            user, profile = pw.pw_name, pw.pw_dir
        except Exception:  # noqa: BLE001
            pass
    try:
        host = _ORIG_GETHOSTNAME().split(".")[0] or None
    except OSError:
        host = None
    return {"host": host, "user": user, "profile": profile}


class IdentityMask:
    """Masks the operator's real profile folder, account name and machine name in data the simulated GUI sends
    to the browser (so no screenshot can show them), and maps the masked profile folder back on the way in.

    The sandbox lives under the system temp folder, which on Windows is inside the real profile
    (C:\\Users\\<real>\\AppData\\Local\\Temp), so the GUI's own path displays (engagement data folder, run log)
    would otherwise name the account. Outgoing: <real profile> -> <profile parent>/sim-operator, then the bare
    account / machine names (whole words, case-insensitive) -> sim-operator / SIM-OPERATOR-PC. Incoming: the
    masked profile prefix -> the real one, so a path the page sends back still resolves."""

    def __init__(self, ident: Mapping[str, Optional[str]]) -> None:
        self.ident = dict(ident)
        self._out: List[tuple] = []
        self._in: List[tuple] = []
        prof = ident.get("profile")
        if prof and len(prof) > 3 and Path(prof).name:
            real_p = os.path.normpath(prof)
            sim_p = os.path.join(os.path.dirname(real_p), SIM_OPERATOR_USER)
            self.sim_profile = sim_p
            for r, s in {(real_p, sim_p), (real_p.replace("\\", "/"), sim_p.replace("\\", "/"))}:
                self._out.append((re.compile(re.escape(r) + r"(?![A-Za-z0-9])", re.IGNORECASE), s))
                self._in.append((re.compile(re.escape(s) + r"(?![A-Za-z0-9])", re.IGNORECASE), r))
        else:
            self.sim_profile = None
        for word, repl in ((ident.get("user"), SIM_OPERATOR_USER), (ident.get("host"), SIM_OPERATOR_HOST)):
            if word and len(word) >= 3:
                self._out.append((re.compile(r"(?<![A-Za-z0-9])" + re.escape(word) + r"(?![A-Za-z0-9])",
                                             re.IGNORECASE), repl))

    @staticmethod
    def _walk(v: Any, subs: Sequence[tuple]) -> Any:
        if isinstance(v, str):
            for pat, repl in subs:
                v = pat.sub(lambda _m, _r=repl: _r, v)
            return v
        if isinstance(v, dict):
            return {IdentityMask._walk(k, subs): IdentityMask._walk(x, subs) for k, x in v.items()}
        if isinstance(v, (list, tuple)):
            return [IdentityMask._walk(x, subs) for x in v]
        return v

    def scrub(self, v: Any) -> Any:
        return self._walk(v, self._out)

    def restore(self, v: Any) -> Any:
        return self._walk(v, self._in)

    def leaks(self, text: str) -> List[str]:
        """Which real identity values (by kind, never the value) appear in ``text``."""
        out = []
        for kind in ("profile", "user", "host"):
            val = self.ident.get(kind)
            if val and len(val) >= 3 and re.search(r"(?<![A-Za-z0-9])" + re.escape(val) + r"(?![A-Za-z0-9])",
                                                    text, re.IGNORECASE):
                out.append(kind)
        return out


def install_identity_mask(gui: Any, mask: IdentityMask) -> None:
    """Test-only wrapper on the loaded gui_server module: every JSON reply is scrubbed, every JSON body read by
    gui_server restores the masked profile prefix (gui_server's own ``json`` name is replaced by a shim)."""
    handler = gui.OrchestratorHandler
    if getattr(handler, "_axoltek_e2e_mask", None) is not None:
        return
    orig_send_json = handler.send_json

    def send_json(self, data, code=200):  # noqa: ANN001
        return orig_send_json(self, mask.scrub(data), code)
    handler.send_json = send_json
    handler._axoltek_e2e_mask = mask
    real_json = gui.json

    class _JsonShim(types.ModuleType):
        def __getattr__(self, name: str) -> Any:
            return getattr(real_json, name)

    shim = _JsonShim("json")
    shim.loads = lambda s, *a, **k: mask.restore(real_json.loads(s, *a, **k))  # type: ignore[attr-defined]
    gui.json = shim


GENERIC_ACCOUNT_NAMES = frozenset({"runner", "runneradmin", "root", "user", "admin", "administrator", "ubuntu",
                                   "vagrant", "docker", "test"})


def _files_mentioning(root: Path, needle: Optional[str]) -> List[str]:
    """Relative paths of text files under ``root`` that contain ``needle`` as a word (case-insensitive)."""
    if not needle or len(needle) < 3:
        return []
    pat = re.compile(r"(?<![A-Za-z0-9])" + re.escape(needle) + r"(?![A-Za-z0-9])", re.IGNORECASE)
    hits = []
    for p in root.rglob("*"):
        if p.is_file() and p.stat().st_size < 20 * 1024 * 1024:
            try:
                if pat.search(p.read_text(encoding="utf-8", errors="ignore")):
                    hits.append(str(p.relative_to(root)))
            except OSError:
                continue
    return hits


# The credentialed findings the fixtures produce on the simulation clock (SIM_EPOCH): one end-of-life host, the
# Windows patch-age / pending-updates pair, and five synthetic CVE-2099 matches. A change here is a fixture change.
EXPECTED_SIM_FINDINGS: Dict[str, List[str]] = {
    "eol": ["10_99_0_10_eol_windows_11-23h2-e"],
    "patch-remote": ["10_99_0_10_credentialed-os-patch-age", "10_99_0_10_credentialed-pending-updates"],
    "vuln-cred": ["10_99_0_10_CVE-2099-91201", "10_99_0_20_CVE-2099-99001", "10_99_0_20_CVE-2099-99002",
                  "10_99_0_20_CVE-2099-99003", "10_99_0_21_CVE-2099-99011"],
}


def sim_finding_set(eng: Path) -> Dict[str, List[str]]:
    """The credentialed finding files in ``eng/findings`` by kind, without their sequence numbers."""
    out: Dict[str, List[str]] = {k: [] for k in EXPECTED_SIM_FINDINGS}
    for p in sorted((eng / "findings").glob("f-*.md")):
        m = re.match(r"^f-(eol|patch-remote|vuln-cred)-\d+-(.+)\.md$", p.name)
        if m:
            out[m.group(1)].append(m.group(2))
    return {k: sorted(v) for k, v in out.items()}


def gui_identity_probe(sb: Path, real_identity: Mapping[str, Optional[str]]) -> Dict[str, Any]:
    """Load gui_server with the identity mask as the GUI mode does, and check what it would send the browser:
    the engagement data folder, the sandbox path and the tool paths the GUI's own checks find on PATH."""
    gui = _load_gui_server()
    mask = IdentityMask(real_identity)
    install_identity_mask(gui, mask)
    tools = {t: gui.check_cli_tool(t)[1] for t in ("claude", "git", "node", "nmap", "pwsh", "code", "python")}
    real_tool_paths = sum(1 for p in tools.values() if p and not _within(p, sb) and mask.leaks(str(p)))

    class _Sink:
        def __init__(self) -> None:
            self.wfile = io.BytesIO()

        def send_response(self, *_a: Any) -> None:
            pass

        def send_header(self, *_a: Any) -> None:
            pass

        def end_headers(self) -> None:
            pass
    sink = _Sink()
    probe = {"dir": gui.local_engagements_root(create=False), "sandbox": str(sb), "tools": tools,
             "note": f"run by {real_identity.get('user') or ''} on {real_identity.get('host') or ''}"}
    gui.OrchestratorHandler.send_json(sink, probe)
    body = sink.wfile.getvalue().decode("utf-8")
    back = gui.json.loads(body)
    return {"leaks": mask.leaks(body), "real_tool_paths": real_tool_paths,
            "round_trip": _nc(back["sandbox"]) == _nc(sb)}


def self_check(sb: Path, cfg: Dict[str, Any], seed: Dict[str, Any],
               real_identity: Optional[Dict[str, Optional[str]]] = None) -> Dict[str, Any]:
    """Drive the production backends against the replayers and check the expected outcomes."""
    real_identity = real_identity or {}
    from axoltek.patch import linux_ssh, remote_patch, ssh_hostkeys
    eng = Path(cfg["engagement"])
    hosts = load_hosts()
    out: Dict[str, Any] = {"feeds": {k: bool(v.get("ok")) for k, v in (seed.get("results") or {}).items()}}
    lin_ips = [h["ip"] for h in hosts["linux"]]
    scan = ssh_hostkeys.keyscan_hosts(eng, lin_ips, tier=2, environ={})
    out["keyscan"] = {r["host"]: r["status"] for r in scan.get("results") or []}
    approvals = [{"host": r["host"], "keyType": r["keyType"], "sha256": r["sha256"]}
                 for r in scan.get("results") or [] if r["status"] == "new"]
    pinned = ssh_hostkeys.approve_pins(eng, scan.get("scan_token") or "", approvals)
    out["pinned_ok"] = bool(pinned.get("ok", True)) and ssh_hostkeys.pinned_count(eng) >= len(approvals)
    key = home_dir(sb) / ".ssh" / hosts["client_key"]["name"]
    out["linux_login"] = {ip: linux_ssh.test_linux_login(str(eng), ip, tier=2, user="simscan", key_path=str(key),
                                                         use_agent=False).get("reach_status")
                          for ip in ("10.99.0.20", "10.99.0.22", "10.99.0.23")}
    good = {"user": "svc-sim-read", "password": hosts["dummy_password"], "domain": "SIMCORP"}
    bad = dict(good, password="sim-wrong-password")
    out["windows_login"] = {
        "10.99.0.10": remote_patch.test_windows_login(str(eng), "10.99.0.10", tier=2, creds=good).get("reach_status"),
        "10.99.0.10-bad": remote_patch.test_windows_login(str(eng), "10.99.0.10", tier=2, creds=bad).get("reach_status"),
        "10.99.0.12": remote_patch.test_windows_login(str(eng), "10.99.0.12", tier=2, creds=good).get("reach_status")}
    # W5 (workgroup): the replayed executor with join_type="workgroup" (local accounts, HTTPS only).
    ex = remote_patch._powershell_executor
    wg = {"user": "SIM-WG01\\simscan", "password": hosts["dummy_password"], "domain": ""}

    def _wg(ip: str, c: Dict[str, str], method: str = "winrm-https") -> str:
        return str(ex(ip, c, probe_id="patch", method=method, join_type="workgroup").get("error") or "ok")
    out["workgroup"] = {"ok": _wg("10.99.0.14", wg), "dot": _wg("10.99.0.14", dict(wg, user=".\\simscan")),
                        "admin": _wg("10.99.0.14", dict(wg, user="simadmin")), "cert": _wg("10.99.0.15", wg),
                        "http": _wg("10.99.0.14", wg, "winrm-negotiate"),
                        "email": _wg("10.99.0.14", dict(wg, user="simscan@example.invalid"))}
    w = remote_patch.write_remote_patch_findings(str(eng), tier=2, creds=good)
    out["windows_findings"] = len(w.get("written_findings") or w.get("findings") or [])
    lx = linux_ssh.write_linux_findings(str(eng), 2, user="simscan", key_path=str(key), use_agent=False, environ={})
    out["linux_result"] = {k: lx.get(k) for k in ("note", "refusal") if lx.get(k)}
    inv = json.loads((eng / "assets" / "software-inventory.json").read_text(encoding="utf-8"))
    out["inventory_hosts"] = sorted(h.get("ip") for h in inv.get("hosts") or [] if h.get("reach_status") == "ok")
    out["match_rc"] = {m: call_module_main(m, [str(eng)]) for m in ("axoltek.intel.host_vuln_match",
                                                                    "axoltek.intel.eol")}
    out["finding_set"] = sim_finding_set(eng)
    html = eng / "report" / "posture-report.html"
    out["report_rc"] = call_module_main("axoltek.report.cli", ["render", str(eng), "--html-out", str(html),
                                                               "--md-out", str(eng / "report" / "posture-report.md")])
    text = html.read_text(encoding="utf-8") if html.is_file() else ""
    m = re.search(r"<title>([^<]*)</title>", text)
    out["report_title"] = m.group(1) if m else None
    out["gui"] = gui_identity_probe(sb, real_identity)
    calls = [json.loads(x) for x in (sb / CALL_LOG).read_text(encoding="utf-8").splitlines() if x.strip()]
    out["replayer_calls"] = len(calls)
    out["contacted_outside_fixtures"] = sorted({c["host"] for c in calls if c["kind"] in ("winrm", "ssh", "keyscan")
                                                and not c["host"].startswith("10.99.0.")})
    # A generic build-agent account (CI runners use "runner" / "runneradmin") is an ordinary word in report text and
    # identifies nobody, so the account-name leak check is skipped for it (and the skip is recorded).
    account = real_identity.get("user")
    account_generic = bool(account) and account.strip().lower() in GENERIC_ACCOUNT_NAMES
    out["account_name_check"] = "skipped_generic_account" if account_generic else "checked"
    checks = {
        "feeds_seeded": all(out["feeds"].get(k) for k in ("msrc", "osv", "eol")),
        "keyscan_new_and_changed": out["keyscan"].get("10.99.0.20") == "new" and out["keyscan"].get("10.99.0.22") == "changed",
        "linux_login_ok": out["linux_login"].get("10.99.0.20") == "ok",
        "linux_changed_key_blocked": out["linux_login"].get("10.99.0.22") != "ok",
        "linux_auth_failed": out["linux_login"].get("10.99.0.23") == "auth_failed",
        "windows_login_ok": out["windows_login"]["10.99.0.10"] == "ok",
        "windows_bad_password": out["windows_login"]["10.99.0.10-bad"] == "auth_failed",
        "windows_unreachable": out["windows_login"]["10.99.0.12"] == "unreachable",
        "workgroup_paths": out["workgroup"] == {"ok": "ok", "dot": "ok", "admin": "access_denied",
                                                "cert": "cert_untrusted", "http": "workgroup_needs_https",
                                                "email": "account_format"},
        "inventory_collected": {"10.99.0.10", "10.99.0.11", "10.99.0.20"} <= set(out["inventory_hosts"]),
        "no_contact_outside_fixtures": not out["contacted_outside_fixtures"],
        "scope_simulated": SIM_MARK in json.loads((eng / "scope.json").read_text(encoding="utf-8"))["engagement"],
        "report_watermarked": out["report_rc"] == 0 and SIM_MARK in str(out["report_title"] or ""),
        "no_real_machine_name": not _files_mentioning(eng, real_identity.get("host")),
        "no_real_account_name": account_generic or not _files_mentioning(eng, account),
        "matching_ran": all(rc == 0 for rc in out["match_rc"].values()),
        "expected_finding_set": out["finding_set"] == EXPECTED_SIM_FINDINGS,
        "gui_json_masked": out["gui"]["leaks"] == [],
        "gui_masked_path_round_trips": out["gui"]["round_trip"],
        "gui_sees_no_real_tools": out["gui"]["real_tool_paths"] == 0,
    }
    out["checks"] = checks
    out["ok"] = all(checks.values())
    return out


# ============================================================================ main

COSIGN_OUTBOX = "cosign-outbox.jsonl"


def install_cosign_outbox(gui: Any, sb: Path) -> bool:
    """Wave 3: the phone link for a second approver is never really sent in the simulation. The GUI's sender seam
    gets lane A's OutboxSender (writes the message to a sandbox file only) and the alert-service probe answers
    "running" (the simulated phone confirms through axoltek.swarm.fixtures.confirm_cosign_from_outbox instead of a
    real phone). Without lane A's fixtures nothing is installed and the GUI stays fail-closed."""
    try:
        from axoltek.swarm.fixtures import OutboxSender  # type: ignore
    except Exception:
        return False
    gui.APR_COSIGN_SEND = OutboxSender(str(sb / COSIGN_OUTBOX))
    gui.APR_SERVICE_PROBE = lambda eng: _sim_alert_service_running(gui, eng)
    return True


# Wave 4: the S17 approvals engagement and the S20 / S22 defence engagements keep a simulated alert service that
# "answers"; any other engagement's alert service counts as running only while this GUI holds its (fake) child, so S18
# can start and stop it from the panel.
SIM_ALERT_SERVICE_ENGAGEMENTS = ("approvals-demo", "defence-demo", "defence-d1")
WATCH_OUTBOX = "watch-launch-outbox.jsonl"
ALERT_SVC_OUTBOX = "alert-service-outbox.jsonl"
TASK_OUTBOX = "schtasks-outbox.jsonl"


def _sim_alert_service_running(gui: Any, eng: Any) -> bool:
    try:
        if Path(str(eng)).name in SIM_ALERT_SERVICE_ENGAGEMENTS:
            return True
        return bool(gui.alr_gui_child(eng))
    except Exception:
        return False


def install_watch_fakes(gui: Any, sb: Path) -> bool:
    """Wave 4: watch mode, the alert service and the Windows task never start anything real in the simulation. The
    GUI's launcher seams get lane A's FakeLauncher (records the argv to a sandbox file and returns a fake process) and
    its schtasks seam gets FakeTaskRunner (records the call, answers like schtasks.exe; no task is made). Without lane
    A's fakes the seams refuse (launch fails, schtasks answers "access denied"), so nothing real is ever started."""
    try:
        from axoltek.swarm.fixtures_watch import FakeLauncher, FakeTaskRunner  # type: ignore
    except Exception:
        def _refuse_launch(argv: Any, **_kw: Any) -> Any:
            raise OSError(errno.EACCES, "E2E sandbox: background children are not started in the simulation")
        gui.WATCH_LAUNCH = _refuse_launch
        gui.ALERT_SVC_LAUNCH = _refuse_launch
        gui.WATCH_TASK_RUNNER = lambda argv, timeout_s=30.0: (1, "", "ERROR: Access is denied.")
        return False
    gui.WATCH_LAUNCH = FakeLauncher(str(sb / WATCH_OUTBOX))
    gui.ALERT_SVC_LAUNCH = FakeLauncher(str(sb / ALERT_SVC_OUTBOX))
    gui.WATCH_TASK_RUNNER = FakeTaskRunner(str(sb / TASK_OUTBOX))
    return True


# Wave 5: the owner's fix catalogue key and the script safety box live in the sandbox's own home folder; the apply
# child records the catalogue argv to a sandbox file instead of running it.
CEREMONY_DIR = (".axoltek", "catalogue-trust")
SANDBOX_DIR = (".axoltek", "sandbox")
EXEC_OUTBOX = "exec-outbox.jsonl"


def install_wave5_fakes(gui: Any, sb: Path) -> bool:
    """Wave 5: the ceremony and the safety box check work only in sandbox folders (never the owner's key store), the
    check runs through lane A's FakeSandboxBackends("verified") and FakeCanaryLauncher (nothing is started, no
    firewall rule, service or account is touched), and "Do approved steps now" gets ``--exec-outbox`` so a catalogue
    fix is only recorded. Without lane A's fakes the safety box seams refuse (the check answers "not supported")."""
    home = home_dir(sb)
    gui.CEREMONY_ROOT = str(home.joinpath(*CEREMONY_DIR))
    gui.SANDBOX_ROOT = str(home.joinpath(*SANDBOX_DIR))
    gui.APPLY_EXTRA_ARGV = ["--exec-outbox", str(sb / EXEC_OUTBOX)]
    try:
        from axoltek.swarm.fixtures_respond import FakeCanaryLauncher, FakeSandboxBackends  # type: ignore
    except Exception:
        def _refuse(*_a: Any, **_k: Any) -> Any:
            raise OSError(errno.EACCES, "E2E sandbox: the script safety box check is not run in the simulation")
        gui.SANDBOX_BACKENDS = {}
        gui.SANDBOX_LAUNCH = _refuse
        return False
    gui.SANDBOX_BACKENDS = FakeSandboxBackends("verified")
    gui.SANDBOX_LAUNCH = FakeCanaryLauncher()
    return True


# Wave C (S20): active defence in the sandbox. The connector vault uses a fixed TEST key (never DPAPI, never the
# owner's key store), every connector call goes to the offline fake estate of axoltek.swarm.fixtures_live, and every
# message to an approver's own phone channel (enrolment links, new-device notices, live-step notices) is written to a
# sandbox outbox file that the simulated phones read. Nothing leaves the computer.
ENROL_OUTBOX = "enrol-outbox.jsonl"
LIVE_NOTICE_OUTBOX = "live-notice-outbox.jsonl"
CONNECTOR_CALLS_DIR = "connector-calls"


def install_defence_child_seams(sb: Path) -> bool:
    """The parts of the Wave C sandbox that every process needs (the GUI and its apply child): the test vault key
    and the phone-channel outbox. Returns False (and installs nothing) without lane SEAL's fixtures."""
    try:
        from axoltek.alerting import vault_bridge as vb  # type: ignore
        from axoltek.swarm import approver_devices as ad  # type: ignore
        from axoltek.swarm import live_executor  # type: ignore
        from axoltek.swarm.fixtures_approvals import OutboxSender  # type: ignore
        from axoltek.swarm.fixtures_seal import DEMO_KEK  # type: ignore
    except Exception:
        return False
    vb.KEY_PROVIDER = vb.StaticKeyProvider(DEMO_KEK)
    box = OutboxSender(str(sb / ENROL_OUTBOX))
    ad.DEFAULT_SENDER_FACTORY = lambda eng, cfg: box
    notice = sb / LIVE_NOTICE_OUTBOX

    def _notice(eng: Any, event_class: str, ref_id: str) -> bool:
        with open(notice, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"event_class": str(event_class), "ref": str(ref_id)}) + "\n")
        return True

    live_executor.NOTIFY_HOOK = _notice
    return True


def install_defence_fakes(gui: Any, sb: Path) -> bool:
    """The GUI's Wave C seams: the test vault key, the outbox, "Test connection" and the plan preview's read-only
    look-up against the fake estate, and "Run approved plan" with ``--connector-mock`` (the apply child's executor
    talks to the fake estate; every call is recorded in a sandbox folder). Without the fixtures nothing is installed
    and the GUI stays fail-closed (no vault key: the Defence cards say the vault is unavailable)."""
    if not install_defence_child_seams(sb):
        return False
    from axoltek.alerting import vault_bridge as vb  # type: ignore
    from axoltek.swarm import fixtures_live, live_executor  # type: ignore
    gui.VAULT_KEY_PROVIDER = vb.KEY_PROVIDER
    tr, rn, _estate = fixtures_live.mock_pair(tool_dir=str(sb / CONNECTOR_CALLS_DIR / "tools"))
    gui.DEFENCE_TRANSPORT, gui.DEFENCE_RUNNER = tr, rn
    live_executor.TRANSPORT_FACTORY = lambda eng: tr
    live_executor.RUNNER_FACTORY = lambda: rn
    extra = list(gui.APPLY_EXTRA_ARGV or [])
    gui.APPLY_EXTRA_ARGV = extra + ["--connector-mock", str(sb / CONNECTOR_CALLS_DIR)]
    return True


def install_sim_engagement_default(gui: Any) -> None:
    """The page preselects ``/api/engagements``' ``recommended`` folder on first load. gui_server recommends a local
    engagement only when the checkout itself sits in a cloud-synced folder, so without this the simulation's first
    page would open ./engagement on a checkout outside OneDrive / Dropbox (and every scenario that drives the
    simulated estate would test the wrong folder). The simulation always recommends its own sandboxed engagement;
    the listing itself is unchanged."""
    real = gui.list_engagements

    def _sim_list_engagements() -> Dict[str, Any]:
        res = dict(real())
        if any(e.get("value") == ENGAGEMENT_REF for e in res.get("engagements", [])):
            res["recommended"] = ENGAGEMENT_REF
        return res

    gui.list_engagements = _sim_list_engagements


def _load_gui_server() -> Any:
    import importlib.util
    spec = importlib.util.spec_from_file_location("gui_server", str(TOOLS / "gui_server.py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules["gui_server"] = mod
    spec.loader.exec_module(mod)   # type: ignore[union-attr]
    return mod


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["--child-module"]:
        rest = argv[1:]
        mod = rest[0] if rest else ""
        margs = rest[2:] if len(rest) > 1 and rest[1] == "--" else rest[1:]
        return run_child_module(mod, margs)
    if argv[:1] == ["--sim-runner"]:
        return run_sim_runner(argv[2:] if argv[1:2] == ["--"] else argv[1:])

    # Refuse BEFORE anything of the product is imported or any folder is created.
    try:
        sb = validate_sandbox()
    except SandboxRefusal as e:
        print(f"REFUSED  {e}", file=sys.stderr)
        return EXIT_REFUSED
    ident = real_identity()          # read from the OS before anything is replaced; kept in memory only
    apply_sandbox_environ(sb)
    for k in INHERITED_SECRETS:
        os.environ.pop(k, None)
    # Before prepare_sandbox (scope window) and before any product import; children share this clock.
    install_sim_clock(start=sim_clock_start(sb, reset=True))
    fresh = "--fresh" in argv
    try:
        cfg = prepare_sandbox(sb, fresh=fresh)
        replay = install_all(sb)
    except SandboxRefusal as e:
        print(f"REFUSED  {e}", file=sys.stderr)
        return EXIT_REFUSED
    seed = seed_feed_caches(cfg) if (cfg.get("created") or fresh or not (Path(cfg["cache_dir"]) / "msrc").exists()) \
        else {"ok": True, "results": {}, "reused": True}
    seed_pins(cfg)
    if "--prepare-only" in argv or "--self-check" in argv:
        summary: Dict[str, Any] = {"sandbox": str(sb), "engagement": cfg["engagement"],
                                   "engagement_ref": ENGAGEMENT_REF, "cache_dir": cfg["cache_dir"],
                                   "feeds": {k: bool(v.get("ok")) for k, v in (seed.get("results") or {}).items()},
                                   "simulated_name": SIM_ENGAGEMENT_NAME}
        rc = 0
        if "--self-check" in argv:
            summary["self_check"] = self_check(sb, cfg, seed, ident)
            rc = 0 if summary["self_check"]["ok"] else 1
        # Collectors and the report renderer print progress first; the summary follows this marker line.
        print(SUMMARY_MARKER)
        print(json.dumps(summary, indent=2, default=str), flush=True)
        return rc
    del replay
    passthrough = [a for a in argv if a not in ("--fresh",)]
    print("=" * 72)
    print("  SIMULATED E2E SANDBOX (test-only launcher). Hosts, credentials and feeds are synthetic replays.")
    print(f"  Engagement: {ENGAGEMENT_REF}  ({SIM_ENGAGEMENT_NAME})")
    print("=" * 72, flush=True)
    gui = _load_gui_server()
    install_identity_mask(gui, IdentityMask(ident))
    install_cosign_outbox(gui, sb)
    install_watch_fakes(gui, sb)
    install_wave5_fakes(gui, sb)
    install_defence_fakes(gui, sb)      # after Wave 5: it extends APPLY_EXTRA_ARGV
    install_sim_engagement_default(gui)
    sys.argv = [str(TOOLS / "gui_server.py"), *passthrough]
    gui.main()
    return 0


if __name__ == "__main__":
    sys.exit(main())
