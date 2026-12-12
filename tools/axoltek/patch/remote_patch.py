# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Credentialed Windows/domain patch scan (roadmap Phase 4).

Extends the LOCAL-only os_patch collector to the domain: ONE operator-supplied service account
authenticates (read-only) to the in-scope Windows hosts over WinRM / PowerShell remoting and reads
each host's patch posture (OS build, last hotfix, pending Windows Updates). Per-host results become
F-PATCH-REMOTE-* findings (workstream=patch) that flow into the report exactly like the local ones.
Credentialed depth adds two more constant probes per host (patch/win_inventory.PROBES): ``inventory``
(OS facts, Uninstall-key software, hotfix ids -> assets/software-inventory.json) and ``config``
(security configuration facts -> assets/host-config.json). Each probe is a separate Invoke-Command
with its own evidence entry (winrm.<probe_id>) in evidence/credentialed/<run_id>/.

Safety invariants (this is the most sensitive collector):
  * READ-ONLY. The remote scriptblocks only read (registry, Get-CimInstance, Get-HotFix, Get-Service,
    Defender/firewall status, Windows Update *search*). No Set/Install/Invoke-write command is ever
    sent, never Win32_Product, never TrustedHosts/CredSSP/Basic/unencrypted [OD-13].
  * EPHEMERAL CREDENTIALS. The service-account username/password are read from environment variables
    the run path sets for this run only (AXOLTEK_CRED_USER / AXOLTEK_CRED_PASS / AXOLTEK_CRED_DOMAIN)
    and are never written to scope.json, findings, logs, or disk. The password is handed to the
    PowerShell child on stdin (contract 5.3), never on the command line, and AXOLTEK_CRED_PASS is
    removed from the child's environment. Any remote string that echoes a secret is redacted before
    it reaches evidence, assets or findings.
  * GATED. Runs only when safety/cred_gate.CredentialGate(kind="domain") passes: tier >= 2, no STOP,
    scope.json credentialedScope.domain.authorized is true, a valid scope.json authorization record that
    covers the Windows hosts [OD-12], open testing window, retention, resolvable exclusions; and
    credentials are present. Any gate not met -> no-op with a note (fails safe/closed). The record's
    sha256 is chained into the evidence manifest before the first contact.
  * IN-SCOPE ONLY. Targets are the Windows hosts already in the in-scope scan inventory.
  * WORKGROUP (W5). Computers that are not on a domain (credentialedScope.domain.joinType "workgroup") are
    signed in to with a LOCAL account, Negotiate over HTTPS only (the record's method must be winrm-https).
    The listener certificate must be trusted by this computer and name the address used: certificate
    checks are never skipped, and TrustedHosts / LocalAccountTokenFilterPolicy are never changed.
"""
from __future__ import annotations

import datetime as _dt
import inspect
import json
import locale
import os
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from axoltek.patch.win_inventory import (PROBE_IDS, PROBES, parse_config, parse_inventory, probe_script,
                                         probe_sha256)

_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

# The read-only probes live in patch/win_inventory.PROBES (constant scriptblocks; a static test asserts no
# write cmdlet, Win32_Product, TrustedHosts or CredSSP appears in any of them). Old names kept for callers.
_REMOTE_READONLY_PS = PROBES["patch"]
_PATCH_PROBE_SHA256 = probe_sha256("patch")

_SEV_BY_DAYS = [(180, "Critical"), (90, "High"), (45, "Medium")]
_SEV_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}

# Contract 5.7 [OD-13]: Negotiate (or Kerberos), plus -UseSSL for HTTPS. Never CredSSP, Basic or
# unencrypted, and nothing here ever touches TrustedHosts or the WSMan configuration.
_AUTH_ARGS = {
    "winrm-negotiate": "-Authentication Negotiate",
    "winrm-kerberos": "-Authentication Kerberos",
    "winrm-https": "-Authentication Negotiate -UseSSL",
}
# Error classes an executor may report (plain-language text lives in CATALOG cred.winrm.<class>).
ERROR_CLASSES = ("winrm_trust_required", "auth_failed", "unreachable", "timeout", "no_powershell",
                 "remote_error", "unparseable_output", "method_not_allowed", "unknown_probe", "not_contacted",
                 "executor_failed", "cert_untrusted", "cert_name_mismatch", "cert_invalid", "access_denied",
                 "account_format", "workgroup_needs_https", "join_type_invalid")

# W5 (owner decision 2026-12-04): Windows computers that are NOT on a domain (workgroup, local accounts).
# The join type comes from scope.json credentialedScope.domain.joinType (absent = "domain"). A workgroup
# computer is signed in to with Negotiate (NTLM) over HTTPS only: the record's method must be winrm-https.
# Kerberos needs a domain, and Negotiate over HTTP to an address needs TrustedHosts, which Axoltek never
# changes. Certificate checks stay on: no -SessionOption, never SkipCACheck / SkipCNCheck.
JOIN_TYPES = ("domain", "workgroup")
WORKGROUP_METHODS = ("winrm-https",)
# Windows local user names: 1-20 characters, none of " / \ [ ] : ; | = , + * ? < > @ and no control
# characters, and not only dots and spaces. Computer (NetBIOS) names: 1-15 letters, digits, - or _.
_LOCAL_ACCOUNT_RE = re.compile(r'^[^\x00-\x1f"/\\\[\]:;|=,+*?<>@]{1,20}$')
_COMPUTER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,14}$")


def windows_join_type(scope: Any) -> Optional[str]:
    """The Windows join type saved in scope.json (``credentialedScope.domain.joinType``): "domain" when the
    key is absent, the value when it is one of JOIN_TYPES, else None (an invalid value; callers fail closed)."""
    cs = scope.get("credentialedScope") if isinstance(scope, dict) else None
    dom = cs.get("domain") if isinstance(cs, dict) else None
    if not isinstance(dom, dict) or "joinType" not in dom:
        return "domain"
    jt = dom.get("joinType")
    return jt if isinstance(jt, str) and jt in JOIN_TYPES else None


def windows_account(user: Any, domain: Any = "", join_type: str = "domain") -> tuple:
    """(account name for the PSCredential, None) or (None, error class).

    domain:    unchanged behaviour - a bare name gets the domain prefix (``DOMAIN\\user``).
    workgroup: a LOCAL account on each target. ``COMPUTERNAME\\user`` is kept; ``.\\user`` and a bare ``user``
               are sent without a domain part, so each computer checks its own local accounts (the same
               account name and password can exist on several computers). The domain field is ignored, and
               ``user@domain`` / Microsoft-account forms are refused (account_format)."""
    u = str(user or "").strip()
    if join_type == "domain":
        d = str(domain or "").strip()
        if d and "\\" not in u and "@" not in u:
            u = f"{d}\\{u}"
        return u, None
    if join_type != "workgroup":
        return None, "join_type_invalid"
    if not u or "@" in u or u.count("\\") > 1:
        return None, "account_format"
    prefix, name = u.split("\\", 1) if "\\" in u else ("", u)
    prefix, name = prefix.strip(), name.strip()
    if not _LOCAL_ACCOUNT_RE.match(name) or not name.strip(". "):
        return None, "account_format"
    if prefix in ("", "."):
        return name, None
    if not _COMPUTER_NAME_RE.match(prefix):
        return None, "account_format"
    return f"{prefix}\\{name}", None


def _creds_from_env() -> Optional[Dict[str, str]]:
    user = os.environ.get("AXOLTEK_CRED_USER", "").strip()
    pw = os.environ.get("AXOLTEK_CRED_PASS", "")
    if not user or not pw:
        return None
    return {"user": user, "password": pw, "domain": os.environ.get("AXOLTEK_CRED_DOMAIN", "").strip()}


def _classify_winrm_error(stderr: str, join_type: str = "domain") -> str:
    """Map PowerShell remoting stderr to an error class. Contract 5.7: when the client would need
    TrustedHosts (NTLM to an IP over HTTP) the class is winrm_trust_required; Axoltek changes nothing.
    Certificate problems of an HTTPS listener get their own classes (the fix is on the owner's side: trust
    the listener certificate, or issue one that names the address). For a workgroup computer "Access is
    denied" is access_denied: wrong password, an account outside Remote Management Users, or an
    administrator account whose remote sign-in Windows filters (remote UAC) all look the same to WinRM."""
    s = " ".join(str(stderr or "").split()).lower()
    if "trustedhosts" in s:
        return "winrm_trust_required"
    if "certificate" in s or "ssl" in s or "tls" in s:
        if ("common name" in s and "does not match" in s) or "does not match the hostname" in s \
                or "cn check" in s:
            return "cert_name_mismatch"
        if ("unknown certificate authority" in s or "not trusted" in s or "untrusted" in s
                or "certificate chain" in s or "trust provider" in s):
            return "cert_untrusted"
        if "expired" in s or "revoked" in s or "revocation" in s or "not yet valid" in s:
            return "cert_invalid"
    if join_type == "workgroup" and "access is denied" in s:
        return "access_denied"
    if "access is denied" in s or "logon failure" in s or "user name or password is incorrect" in s:
        return "auth_failed"
    if ("cannot connect" in s or "cannot complete the operation" in s or "network path" in s
            or "connecting to remote server" in s or "no such host" in s):
        return "unreachable"
    return "remote_error"


# Stdout cap for one probe (same as the pkg.* evidence cap): a hostile or broken target cannot make the
# collector buffer an unbounded payload; past the cap the child is killed and the probe is unparseable_output.
STDOUT_CAP = 8 * 1024 * 1024
_STDERR_CAP = 64 * 1024


class _CappedResult:
    __slots__ = ("stdout", "stderr", "returncode", "cap_exceeded")

    def __init__(self, stdout: str, stderr: str, returncode: Optional[int], cap_exceeded: bool) -> None:
        self.stdout, self.stderr, self.returncode, self.cap_exceeded = stdout, stderr, returncode, cap_exceeded


def _run_capped(argv: List[str], *, input: str, env: Dict[str, str], timeout: float,
                cap: int = STDOUT_CAP) -> _CappedResult:
    """subprocess.run(capture_output=True, text=True) with a hard stdout cap: stdout is read in chunks and the
    child is killed as soon as it exceeds ``cap`` (cap_exceeded=True); stderr keeps only its first 64 KiB.
    Raises FileNotFoundError (no such executable) and subprocess.TimeoutExpired like subprocess.run."""
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    out_buf, err_buf = bytearray(), bytearray()
    exceeded = threading.Event()

    def pump(stream: Any, buf: bytearray, limit: int, kill_on_overflow: bool) -> None:
        try:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                room = limit - len(buf)
                if len(chunk) > room:
                    buf.extend(chunk[:max(room, 0)])
                    if kill_on_overflow:
                        exceeded.set()
                        try:
                            proc.kill()
                        except OSError:
                            pass
                        break
                    continue            # stderr: keep draining (discarded) so the child never blocks
                buf.extend(chunk)
        except (OSError, ValueError):
            pass

    t_out = threading.Thread(target=pump, args=(proc.stdout, out_buf, cap, True), daemon=True)
    t_err = threading.Thread(target=pump, args=(proc.stderr, err_buf, _STDERR_CAP, False), daemon=True)
    t_out.start()
    t_err.start()
    try:
        proc.stdin.write(str(input).encode("utf-8"))
        proc.stdin.close()
    except OSError:
        pass
    deadline = time.monotonic() + float(timeout)
    for t in (t_out, t_err):
        t.join(max(0.0, deadline - time.monotonic()))
    timed_out = t_out.is_alive() or t_err.is_alive()
    if timed_out or exceeded.is_set():
        try:
            proc.kill()
        except OSError:
            pass
    try:
        rc: Optional[int] = proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        rc = None
    t_out.join(1)
    t_err.join(1)
    for st in (proc.stdout, proc.stderr):
        try:
            st.close()
        except Exception:  # noqa: BLE001
            pass
    if timed_out and not exceeded.is_set():
        raise subprocess.TimeoutExpired(argv, timeout)
    enc = locale.getpreferredencoding(False) or "utf-8"
    return _CappedResult(bytes(out_buf).decode(enc, errors="replace"), bytes(err_buf).decode(enc, errors="replace"),
                         rc, exceeded.is_set())


# Contract 5.3 / owner Q11: the password reaches PowerShell on stdin as UTF-8 and is read with an explicit
# UTF-8 StreamReader over the raw stdin stream. ``[Console]::In`` decodes with the console input code page
# (an OEM code page such as 437/850 on most systems) in BOTH Windows PowerShell 5.1 and pwsh 7, so a
# password with any non-ASCII character arrived mangled and the sign-in failed. Verified on Windows with a
# local, non-remoting harness (dummy strings, no network) against powershell.exe 5.1 and pwsh 7.
# The read and the credential build are shared by every probe; nothing secret is ever in argv.
_STDIN_CRED_PREFIX = (
    "$ErrorActionPreference='Stop';"
    "$r=New-Object System.IO.StreamReader([Console]::OpenStandardInput(),"
    "(New-Object System.Text.UTF8Encoding($false)));"
    "$p=$r.ReadLine();"
    "$r.Dispose();Remove-Variable r;"
    "$sec=ConvertTo-SecureString $p -AsPlainText -Force;"
    "Remove-Variable p;"
    "$cred=New-Object System.Management.Automation.PSCredential($env:AXOLTEK_CRED_USER,$sec);"
)


def _ps_child_env(user: str, host: str, environ: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Environment for the PowerShell child: the parent's, minus AXOLTEK_CRED_PASS (the password goes on
    stdin only) and minus PSModulePath, plus the user name and target host. PSModulePath is dropped because
    a parent started from pwsh 7 (GUI or runner) passes pwsh 7's module folders down, and Windows
    PowerShell 5.1 then fails to load Microsoft.PowerShell.Security (ConvertTo-SecureString); with it unset,
    each PowerShell edition builds its own default module path (verified locally on 5.1 and pwsh 7)."""
    env = dict(os.environ if environ is None else environ)
    for k in list(env):
        if k.upper() in ("AXOLTEK_CRED_PASS", "PSMODULEPATH"):
            env.pop(k, None)
    env["AXOLTEK_CRED_USER"] = user
    env["AXOLTEK_TARGET_HOST"] = host
    return env


def _safe_which(name: str, *, path_env: Optional[str] = None, cwd: Optional[str] = None,
                is_file: Callable[[str], bool] = os.path.isfile) -> Optional[str]:
    """Like shutil.which, but never resolves through the current directory: on Windows, shutil.which
    (Python 3.12+) puts the current directory FIRST, and a relative PATH entry (``.``, ``bin``) means the
    same thing. Only absolute PATH directories outside the current working directory are searched;
    the first existing ``<dir>/<name>[.exe]`` is returned as an absolute path."""
    here = os.path.normcase(os.path.abspath(cwd if cwd is not None else os.getcwd()))
    raw = os.environ.get("PATH", "") if path_env is None else path_env
    exts = [".exe"] if os.name == "nt" and not name.lower().endswith(".exe") else [""]
    for d in raw.split(os.pathsep):
        d = d.strip().strip('"')
        if not d or not os.path.isabs(d):
            continue
        nd = os.path.normcase(os.path.abspath(d))
        if nd == here or nd.startswith(here.rstrip("\\/") + os.sep):
            continue
        for ext in exts:
            cand = os.path.join(os.path.abspath(d), name + ext)
            if is_file(cand):
                return cand
    return None


def _find_powershell(which: Optional[Callable[[str], Optional[str]]] = None, *, system_root: Optional[str] = None,
                     is_file: Callable[[str], bool] = os.path.isfile, cwd: Optional[str] = None) -> List[str]:
    """Absolute PowerShell paths to try, in order: ``pwsh`` (PATH, via ``_safe_which``), then Windows PowerShell under
    ``%SystemRoot%\\System32\\WindowsPowerShell\\v1.0``, then ``powershell`` (PATH). The child receives the
    service-account password on stdin, so a bare name is never launched (Windows CreateProcess would search
    the application directory and the current directory before PATH), and a candidate that is relative or
    lies in or under the current working directory is never used (mirrors ssh_exec.find_ssh_client)."""
    here = os.path.normcase(os.path.abspath(cwd if cwd is not None else os.getcwd()))
    root = system_root if system_root is not None else (os.environ.get("SystemRoot") if os.name == "nt" else None)
    cands: List[Optional[str]] = []

    def w(name: str) -> Optional[str]:
        try:
            return which(name) if which is not None else _safe_which(name, cwd=here)
        except Exception:  # noqa: BLE001
            return None
    cands.append(w("pwsh"))
    if root:
        cands.append(os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"))
    cands.append(w("powershell"))
    out: List[str] = []
    for c in cands:
        if not c or not os.path.isabs(c):
            continue
        a = os.path.abspath(c)
        na = os.path.normcase(a)
        if os.path.dirname(na) == here or na.startswith(here.rstrip("\\/") + os.sep):
            continue
        if a not in out and is_file(a):
            out.append(a)
    return out


def _powershell_executor(host: str, creds: Dict[str, str], timeout: float = 60.0,
                         probe_id: str = "patch", method: str = "winrm-negotiate",
                         join_type: str = "domain") -> Dict[str, Any]:
    """Default executor: native PowerShell remoting, read-only, one constant probe per call. Nothing secret
    is on the command line (argv is world-readable to same-user/EDR): the password goes to the child on
    stdin (read once with an explicit UTF-8 StreamReader over [Console]::OpenStandardInput(),
    _STDIN_CRED_PREFIX, contract 5.3) and AXOLTEK_CRED_PASS is removed from the child environment; user and target host come via the child environment. The host is validated as a
    literal IPv4 first, so nothing attacker-shaped from inventory.json can be interpolated into the command
    (no injection). ``probe_id`` selects a constant scriptblock; ``method`` (from the authorization record)
    selects Negotiate / Kerberos / HTTPS - never CredSSP, Basic or unencrypted. ``join_type`` (a closed set,
    JOIN_TYPES) is "workgroup" for computers that are not on a domain: then only winrm-https is accepted and
    the user name is a local account (windows_account). Neither value is ever interpolated: both only pick
    constants or refuse."""
    if not _IPV4_RE.match(str(host or "")):
        return {"host": host, "error": "target is not a literal IPv4 address; refused"}
    if probe_id not in PROBE_IDS:
        return {"host": host, "error": "unknown_probe"}
    if join_type not in JOIN_TYPES:
        return {"host": host, "error": "join_type_invalid"}
    auth = _AUTH_ARGS.get(method)
    if auth is None:
        return {"host": host, "error": "method_not_allowed"}
    if join_type == "workgroup" and method not in WORKGROUP_METHODS:
        return {"host": host, "error": "workgroup_needs_https"}
    script = probe_script(probe_id)
    user, account_err = windows_account(creds.get("user"), creds.get("domain"), join_type)
    if account_err:
        return {"host": host, "error": account_err}
    # Password from stdin, user and host from $env inside PowerShell - no interpolation into argv.
    cmd = (_STDIN_CRED_PREFIX +
           f"Invoke-Command -ComputerName $env:AXOLTEK_TARGET_HOST -Credential $cred {auth} -ScriptBlock {{{script}}}")
    child_env = _ps_child_env(user, str(host))
    stdin_data = str(creds["password"]) + "\n"
    proc = None
    for exe in _find_powershell():
        try:
            proc = _run_capped([exe, "-NoProfile", "-NonInteractive", "-Command", cmd],
                               input=stdin_data, env=child_env, timeout=timeout)
            break
        except subprocess.TimeoutExpired:
            return {"host": host, "error": "timeout"}
        except Exception:  # noqa: BLE001 - this candidate cannot start; try the next
            continue
    if proc is None:
        return {"host": host, "error": "no_powershell"}
    if getattr(proc, "cap_exceeded", False) is True:
        return {"host": host, "error": "unparseable_output"}
    out = (proc.stdout or "").strip()
    excerpt = " ".join((proc.stderr or "").split())[:200] or None
    if not out:
        return {"host": host, "error": _classify_winrm_error(proc.stderr or "", join_type),
                "stderr_excerpt": excerpt}
    try:
        data = json.loads(out)
    except Exception:
        return {"host": host, "error": "unparseable_output", "stderr_excerpt": excerpt}
    if not isinstance(data, dict):
        return {"host": host, "error": "unparseable_output"}
    data["host"] = host
    return data



def _days_since(iso_date: str) -> Optional[int]:
    if not iso_date:
        return None
    try:
        import datetime
        d = datetime.date.fromisoformat(iso_date)
        return (datetime.date.today() - d).days
    except Exception:
        return None


def collect_remote_patch(hosts: List[str], creds: Dict[str, str],
                         executor: Optional[Callable[[str, Dict[str, str]], Dict[str, Any]]] = None
                         ) -> List[Dict[str, Any]]:
    """Run the read-only probe against each host; return raw per-host result dicts."""
    ex = executor or _powershell_executor
    return [ex(h, creds) for h in hosts]


def remote_findings(results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Turn raw per-host results into finding dicts (patch workstream)."""
    findings: List[Dict[str, Any]] = []
    for r in results or []:
        host = r.get("host", "?")
        caption = _one_line(str(r.get("osCaption") or "Windows"))[:120]
        if r.get("error"):
            continue  # unreachable host is not a finding (reported separately in the note)
        days = _days_since(str(r.get("lastInstalledOn") or ""))
        if days is not None:
            sev = next((s for d, s in _SEV_BY_DAYS if days >= d), "Low")
            if days >= 45:
                findings.append({
                    "host": host, "check": "credentialed-os-patch-age", "severity": sev,
                    "title": f"{host} last patched {days} days ago ({caption})",
                    "business_impact": (f"{host} has not had an operating-system update in {days} days. "
                                        "Out-of-date systems are a leading cause of breaches."),
                    "remediation": f"Apply pending Windows updates on {host} and confirm automatic updates are on.",
                    "evidence": ("credentialed WinRM read: last hotfix "
                                 f"{_kb_or_unknown(r.get('lastHotfix'))} on "
                                 f"{_one_line(str(r.get('lastInstalledOn') or ''))[:32]}"),
                })
        pending = r.get("pendingUpdates")
        if isinstance(pending, int) and pending > 0:
            sev = "High" if pending >= 10 else "Medium"
            findings.append({
                "host": host, "check": "credentialed-pending-updates", "severity": sev,
                "title": f"{host} has {pending} pending Windows update(s)",
                "business_impact": f"{pending} approved update(s) are waiting to install on {host}, leaving known holes open.",
                "remediation": f"Install the {pending} pending update(s) on {host} during the next maintenance window.",
                "evidence": f"credentialed WinRM read: Windows Update search returned {pending} not-installed update(s)",
            })
    return findings


def _one_line(s: str) -> str:
    return " ".join(str(s).split())


_KB_RE = re.compile(r"^KB\d{6,8}$")
# Contract 4.4: values that came from a target are one-lined and capped at 300 characters in findings.
_FINDING_VALUE_CAP = 300


def _kb_or_unknown(v: Any) -> str:
    s = _one_line(str(v or ""))
    return s if _KB_RE.match(s) else "unknown"


# GUARD-03: the credentialed WinRM collector does not go through Invoke-SafeScan, so the guard's time,
# stop, scope and exclusion gates are enforced by safety/cred_gate.CredentialGate (shared with the Linux
# SSH collector), together with the authorization record [OD-12]. The helpers moved there; they are
# re-exported here under their old names so existing imports and tests keep working.
from axoltek.safety.cred_gate import (  # noqa: E402,F401
    CredentialGate,
    _INSTANT_RE,
    _instant,
    default_resolver as _default_resolver,
    excluded_addresses,
    ip_in_scope as _ip_in_scope,
    retention_issue,
    stop_issue,
    window_issue,
)

COLLECTOR = "winrm"
COLLECTOR_VERSION = "1.0.0"
REMOTE_PATCH_RESULTS_SCHEMA = "axoltek.remote-patch-results/1"
_INT_MAX = 100000


def _windows_hosts_in_scope(engagement_dir: Path, scope: Dict[str, Any],
                            excluded: Optional[set] = None) -> List[str]:
    inv_path = engagement_dir / "assets" / "inventory.json"
    try:
        inv = json.loads(inv_path.read_text(encoding="utf-8"))
    except Exception:
        return []
    if isinstance(inv, dict):
        inv = inv.get("hosts", [])
    hosts = []
    for h in inv or []:
        # Windows endpoints/servers/DCs in inventory AND re-confirmed against scope.json.
        if h.get("class") in ("pc", "dc", "host"):
            ip = str(h.get("ip") or "").strip()
            if ip and _IPV4_RE.match(ip) and _ip_in_scope(ip, scope, excluded):
                hosts.append(ip)
    return hosts


def _bounded_result(r: Dict[str, Any], run_id: str, reach_status: str) -> Dict[str, Any]:
    """remote-patch-results.json host entry (contract 3.3): strings one-lined and <= 200 chars,
    integers clamped to 0..100000, nothing else carried over."""
    def s(v: Any) -> str:
        return _one_line(str(v if v is not None else ""))[:200]

    def i(v: Any) -> Optional[int]:
        if isinstance(v, bool) or not isinstance(v, int):
            return None
        return max(0, min(_INT_MAX, v))
    err = r.get("error")
    return {
        "ip": str(r.get("host") or ""), "run_id": run_id, "reach_status": reach_status,
        "osCaption": s(r.get("osCaption")), "osVersion": s(r.get("osVersion")), "osBuild": s(r.get("osBuild")),
        "hotfixCount": i(r.get("hotfixCount")), "lastHotfix": s(r.get("lastHotfix")),
        "lastInstalledOn": s(r.get("lastInstalledOn")), "pendingUpdates": i(r.get("pendingUpdates")),
        "error": _error_class(err),
    }


_REDACTED_TEXT = "[redacted: secret detected]"


def _scrub_result(r: Any, contains_secret: Callable[[Any], bool]) -> Dict[str, Any]:
    """Copy of one raw per-host result with every value that contains a run secret replaced by the
    redaction marker (a tainted nested container is replaced as a whole). ``host`` is our own IP."""
    if not isinstance(r, dict):
        return {"error": "executor returned no result"}
    out: Dict[str, Any] = {}
    for k, v in r.items():
        if k != "host" and isinstance(v, (str, bytes, dict, list)) and contains_secret(v):
            out[k] = _REDACTED_TEXT
        else:
            out[k] = v
    return out


def _check_records(run_id: str, results: List[Dict[str, Any]], findings: List[Dict[str, Any]],
                   hosts_total: int, evidence: List[str],
                   reach: Optional[Dict[str, str]] = None) -> List[Dict[str, Any]]:
    from axoltek.guard.check_results import make_record
    out = []
    ok = [r for r in results if not r.get("error")]
    reach = reach or {}
    # Contract 3.8: a run where the gate stopped every host before contact (STOP dropped, window or
    # valid_to passed mid-run) is "skipped", not "error"; "error" needs at least one attempted contact.
    contacted = [h for h, st in reach.items() if st != "not_contacted"]
    for check, evaluated in (
        ("credentialed-os-patch-age", [r for r in ok if _days_since(str(r.get("lastInstalledOn") or "")) is not None]),
        ("credentialed-pending-updates", [r for r in ok if isinstance(r.get("pendingUpdates"), int)
                                          and not isinstance(r.get("pendingUpdates"), bool)]),
    ):
        failed = sorted({f["host"] for f in findings if f.get("check") == check})
        passed = sorted({str(r.get("host")) for r in evaluated} - set(failed))
        if failed:
            result = "fail"
        elif evaluated:
            result = "pass"
        else:
            result = "error" if (hosts_total and contacted) else "skipped"
        out.append(make_record(check, run_id, COLLECTOR, result=result, targets_total=hosts_total,
                               targets_ok=len(evaluated), passed_asset_keys=passed, failed_asset_keys=failed,
                               evidence_rel_paths=evidence, collector_version=COLLECTOR_VERSION))
    return out


SOFTWARE_INVENTORY_SCHEMA = "axoltek.software-inventory/1"
HOST_CONFIG_SCHEMA = "axoltek.host-config/1"


def _deep_scrub(v: Any, contains_secret: Callable[[Any], bool], depth: int = 0) -> Any:
    """Recursive copy with every string that contains a run secret replaced by the redaction marker.
    Containers deeper than 8 levels are dropped (probe output is at most 4 deep)."""
    if isinstance(v, (str, bytes)):
        return _REDACTED_TEXT if contains_secret(v) else v
    if depth > 8:
        return None
    if isinstance(v, dict):
        return {k: _deep_scrub(x, contains_secret, depth + 1) for k, x in v.items()
                if isinstance(k, str) and not contains_secret(k)}
    if isinstance(v, list):
        return [_deep_scrub(x, contains_secret, depth + 1) for x in v]
    return v


def _error_class(err: Any) -> Optional[str]:
    """Bounded error class for asset files and evidence: a known class, or 'remote_error'."""
    if not err:
        return None
    s = str(err)
    if s in ERROR_CLASSES:
        return s
    if s.startswith("not contacted"):
        return "not_contacted"
    if s.startswith("executor failed"):
        return "executor_failed"
    return "remote_error"


def _executor_mode(ex: Callable) -> str:
    """'keyword' when the executor takes ``probe_id=``, 'positional' for (host, creds, probe_id) or *args,
    'legacy' for the original 2-parameter (host, creds) form - called only for the patch probe."""
    try:
        params = list(inspect.signature(ex).parameters.values())
    except (TypeError, ValueError):
        return "legacy"
    if any(p.name == "probe_id" and p.kind in (p.POSITIONAL_OR_KEYWORD, p.KEYWORD_ONLY) for p in params):
        return "keyword"
    if any(p.kind == p.VAR_POSITIONAL for p in params):
        return "positional"
    # Only REQUIRED positional parameters count: (host, creds, timeout=60.0) is a legacy executor whose third
    # parameter must not receive the probe id.
    positional = [p for p in params if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)
                  and p.default is p.empty]
    return "positional" if len(positional) >= 3 else "legacy"


def _empty_os() -> Dict[str, Any]:
    return {"family": "windows", "id": "windows", "version_id": None, "codename": None, "osv_ecosystem": None,
            "pkg_format": "msi", "kernel_running": None, "win": None}


def _inventory_entry(ip: str, run_id: str, reach_status: str, raw: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if reach_status == "ok" and isinstance(raw, dict):
        frag = parse_inventory(raw)
        return {"ip": ip, "hostname": frag["hostname"], "run_id": run_id, "reach_status": "ok",
                "os": frag["os"], "packages": frag["packages"], "hotfixes": frag["hotfixes"],
                "rejected": frag["rejected"], "truncated": frag["truncated"], "error": None}
    return {"ip": ip, "hostname": None, "run_id": run_id, "reach_status": reach_status, "os": _empty_os(),
            "packages": [], "hotfixes": [], "rejected": 0, "truncated": False,
            "error": _error_class((raw or {}).get("error")) or "remote_error"}


def _config_entry(ip: str, run_id: str, reach_status: str, raw: Optional[Dict[str, Any]],
                  inventory_os: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if reach_status == "ok" and isinstance(raw, dict):
        parsed = parse_config(raw, inventory_os)
        return {"ip": ip, "run_id": run_id, "reach_status": "ok", "sudo_used": False,
                "facts": parsed["facts"], "not_collected": parsed["not_collected"], "error": None}
    return {"ip": ip, "run_id": run_id, "reach_status": reach_status, "sudo_used": False, "facts": {},
            "not_collected": [], "error": _error_class((raw or {}).get("error")) or "remote_error"}


def _inventory_check_record(run_id: str, hosts: List[str], probe_reach: Dict[str, Dict[str, str]],
                            ran: bool, evidence: List[str]) -> Dict[str, Any]:
    """credentialed-inventory (contract 4.2): positive evidence only - hosts whose software inventory was
    read go in passed_asset_keys; nothing is ever 'failed' by this check."""
    from axoltek.guard.check_results import make_record
    if not ran:
        return make_record("credentialed-inventory", run_id, COLLECTOR, result="skipped",
                           targets_total=len(hosts), targets_ok=0, evidence_rel_paths=evidence,
                           note="inventory probe not run in this collection", collector_version=COLLECTOR_VERSION)
    st = {h: probe_reach.get(h, {}).get("inventory", "not_contacted") for h in hosts}
    ok = sorted(h for h, s in st.items() if s == "ok")
    contacted = any(s != "not_contacted" for s in st.values())
    result = "pass" if ok else ("error" if contacted else "skipped")
    return make_record("credentialed-inventory", run_id, COLLECTOR, result=result, targets_total=len(hosts),
                       targets_ok=len(ok), passed_asset_keys=ok, evidence_rel_paths=evidence,
                       collector_version=COLLECTOR_VERSION)


def _bind_executor(executor: Optional[Callable], gate: Any) -> tuple:
    """(call(host, creds, probe_id) -> dict, supports_all_probes). The default executor gets the sign-in method
    named in the authorization record; an injected one is called per :func:`_executor_mode`."""
    if executor is None:
        win = ((gate.record or {}).get("credentialed") or {}).get("windows") or {}
        # Passed through unchanged: an unknown method makes every probe fail closed with method_not_allowed
        # (never a silent downgrade to Negotiate over HTTP).
        method = str(win.get("method") or "")
        # W5: the join type saved in scope (closed set); an invalid value is passed through as "" so the
        # executor refuses every probe (join_type_invalid). Callers also refuse it before any contact.
        join_type = windows_join_type(getattr(gate, "scope", None) or {}) or ""

        def call(h: str, c: Dict[str, str], pid: str) -> Dict[str, Any]:
            return _powershell_executor(h, c, probe_id=pid, method=method, join_type=join_type)
        return call, True
    mode = _executor_mode(executor)
    if mode == "keyword":
        def call(h: str, c: Dict[str, str], pid: str) -> Dict[str, Any]:
            return executor(h, c, probe_id=pid)
        return call, True
    if mode == "positional":
        def call(h: str, c: Dict[str, str], pid: str) -> Dict[str, Any]:
            return executor(h, c, pid)
        return call, True

    def call(h: str, c: Dict[str, str], pid: str) -> Dict[str, Any]:
        return executor(h, c)
    return call, False


def _join_type_refusal(gate: Any) -> tuple:
    """(refusal code, plain-language reason) when the saved join type cannot be used, else (None, None).
    Runs after gate.preflight() and before any contact: an invalid joinType, or a workgroup scope whose
    authorization record names a sign-in method other than winrm-https, refuses the whole run."""
    from axoltek.safety.authorization import message
    jt = windows_join_type(gate.scope)
    if jt is None:
        return "join_type", message("cred.gate.join_type_invalid")
    if jt == "workgroup":
        win = ((gate.record or {}).get("credentialed") or {}).get("windows") or {}
        if str(win.get("method") or "") not in WORKGROUP_METHODS:
            return "workgroup_method", message("cred.gate.workgroup_needs_https")
    return None, None


def _login_test_result(ok: bool, reach_status: str, error_class: Optional[str], message_key: str,
                       **extra: Any) -> Dict[str, Any]:
    from axoltek.safety.authorization import message
    params = {k: v for k, v in extra.items() if k in ("ip", "reason", "probe")}
    out = {"ok": ok, "reach_status": reach_status, "error_class": error_class, "message_key": message_key,
           "message": message(message_key, **params)}
    out.update(extra)
    return out


def test_windows_login(engagement_dir: str, ip: str, *, tier: int,
                       executor: Optional[Callable] = None,
                       creds: Optional[Dict[str, str]] = None,
                       resolver: Optional[Callable[[str], List[str]]] = None,
                       now_fn: Optional[Callable[[], _dt.datetime]] = None) -> Dict[str, Any]:
    """Backend for the GUI's "Test on one computer" (Windows): CredentialGate preflight, then
    ``gate.host_refusal(ip)``, then exactly ONE read-only ``patch`` probe to ``ip``, recorded through
    CommandRecorder as evidence (authorization record anchored first). Writes NO assets, findings or check
    results. Returns ``{ok, reach_status, error_class, message_key, message, ...}`` (``refusal_code`` on a
    refusal; ``run_id`` once the host was contacted). Never raises for a refusal or a failed sign-in."""
    from axoltek.guard.check_results import new_run_id
    from axoltek.patch.collector_evidence import CommandRecorder

    ip = str(ip or "").strip()
    eng = Path(engagement_dir)
    gate = CredentialGate(eng, "domain", tier, resolver=resolver, now_fn=now_fn)
    why = gate.preflight()
    if why:
        return _login_test_result(False, "not_contacted", None, "cred.test.refused", reason=why,
                                  refusal_code=gate.refusal_code, ip=ip)
    code, why = _join_type_refusal(gate)
    if why:
        return _login_test_result(False, "not_contacted", None, "cred.test.refused", reason=why,
                                  refusal_code=code, ip=ip)
    why = gate.host_refusal(ip)
    if why:
        return _login_test_result(False, "not_contacted", None, "cred.test.host_refused", reason=why,
                                  refusal_code="host", ip=ip)
    if creds is None:
        creds = _creds_from_env()
    if not creds:
        return _login_test_result(False, "not_contacted", None, "cred.test.no_credentials",
                                  refusal_code="credentials", ip=ip)
    if executor is None:
        # The account form is checked before any contact (a workgroup computer needs a local account).
        _acct, aerr = windows_account(creds.get("user"), creds.get("domain"), windows_join_type(gate.scope) or "")
        if aerr:
            return _login_test_result(False, "not_contacted", aerr, f"cred.winrm.{aerr}", ip=ip)
    why = gate.check()
    if why:
        return _login_test_result(False, "not_contacted", None, "cred.test.refused", reason=why,
                                  refusal_code="gate", ip=ip)
    call, _all = _bind_executor(executor, gate)
    run_id = new_run_id(gate.now())
    gate.anchor(run_id)  # authorization record hash into the evidence chain BEFORE the contact
    recorder = CommandRecorder(eng, COLLECTOR, run_id, secrets=[str(creds.get("password") or "")])
    try:
        recorder.record_probe_script("patch", probe_script("patch"))
        t0 = time.monotonic()
        try:
            out = call(ip, creds, "patch")
        except Exception as e:  # noqa: BLE001 - a failing executor is a failed test, not a crash
            out = {"host": ip, "error": f"executor failed ({type(e).__name__})"}
        out = dict(out) if isinstance(out, dict) else {"host": ip, "error": "executor returned no result"}
        err = _error_class(out.get("error"))
        payload = {k: v for k, v in out.items() if k not in ("host", "stderr_excerpt")}
        recorder.record(ip, "winrm.patch", f"probe:patch sha256:{probe_sha256('patch')}", sudo=False,
                        result={"exit": None, "stdout": payload, "error": err,
                                "stderr_excerpt": out.get("stderr_excerpt")},
                        duration_ms=int((time.monotonic() - t0) * 1000))
    finally:
        recorder.close()
    if err:
        return _login_test_result(False, err, err, f"cred.winrm.{err}", ip=ip, run_id=run_id, probe="patch")
    return _login_test_result(True, "ok", None, "cred.test.ok", ip=ip, run_id=run_id, probe="patch")


test_windows_login.__test__ = False  # type: ignore[attr-defined]  # not a pytest test despite the name


def write_remote_patch_findings(engagement_dir: str, tier: int = 1,
                                executor: Optional[Callable] = None,
                                creds: Optional[Dict[str, str]] = None,
                                resolver: Optional[Callable[[str], List[str]]] = None,
                                now_fn: Optional[Callable[[], _dt.datetime]] = None,
                                probes: Sequence[str] = ("patch", "inventory", "config"),
                                run_id: Optional[str] = None,
                                progress: Optional[Callable[[str], None]] = None) -> Dict[str, Any]:
    """Gated entry point. No-op (safe) unless CredentialGate(kind="domain") preflight passes (Tier 2+,
    no STOP, credentialedScope.domain.authorized is True, a valid authorization record covering Windows,
    open window, retention, resolvable exclusions) and credentials are present. Every host must pass
    gate.host_refusal (scope + authorization coverage); the gate is re-checked before EACH probe of EACH
    host. Runs the constant read-only probes in ``probes`` (patch, inventory, config) per host.

    Executor contract: ``executor(host, creds, probe_id) -> dict``. A legacy 2-parameter
    ``executor(host, creds)`` is called only for the patch probe (inventory/config are then not collected).

    Writes F-PATCH-REMOTE-*.md, assets/remote-patch-results.json, assets/software-inventory.json,
    assets/host-config.json (each merged per host and collector), evidence/credentialed/<run_id>/** and
    check results for credentialed-os-patch-age / credentialed-pending-updates / credentialed-inventory."""
    from axoltek.guard.check_results import RUN_ID_RE, append_check_results, new_run_id, seal_run
    from axoltek.patch.collector_evidence import CommandRecorder, write_host_asset

    # Validate a caller-supplied run_id BEFORE the gate or any contact: a malformed one would otherwise
    # be accepted by the recorder and only fail at the check-result write, after hosts were contacted.
    if run_id is not None and (not isinstance(run_id, str) or not RUN_ID_RE.match(run_id)):
        return {"findings": [], "written_findings": [], "refusal": "run_id",
                "note": "credentialed scan refused: run_id is not in the yyyyMMddTHHmmssZ-xxxxxx format"}
    if isinstance(probes, str):
        probes = (probes,)
    probes = list(probes or ())
    requested = [p for p in PROBE_IDS if p in probes]   # constant order: patch, inventory, config
    if not requested or any(p not in PROBE_IDS for p in probes):
        return {"findings": [], "written_findings": [], "refusal": "probes",
                "note": "credentialed scan refused: unknown or empty probe list (allowed: patch, inventory, config)"}

    eng = Path(engagement_dir)
    gate = CredentialGate(eng, "domain", tier, resolver=resolver, now_fn=now_fn)
    why = gate.preflight()
    if why:
        note = why if gate.refusal_code in ("tier", "not_authorized") else f"credentialed scan refused: {why}"
        return {"findings": [], "written_findings": [], "note": note, "refusal": gate.refusal_code}
    code, why = _join_type_refusal(gate)
    if why:
        return {"findings": [], "written_findings": [], "note": f"credentialed scan refused: {why}",
                "refusal": code}

    if creds is None:
        creds = _creds_from_env()
    if not creds:
        return {"findings": [], "written_findings": [],
                "note": "no ephemeral credentials in environment (AXOLTEK_CRED_USER/PASS); skipped"}
    if executor is None:
        _acct, aerr = windows_account(creds.get("user"), creds.get("domain"), windows_join_type(gate.scope) or "")
        if aerr:
            from axoltek.safety.authorization import message
            return {"findings": [], "written_findings": [], "refusal": "credentials",
                    "note": f"credentialed scan refused: {message(f'cred.winrm.{aerr}')}"}

    candidates = _windows_hosts_in_scope(eng, gate.scope, gate.excluded)
    hosts: List[str] = []
    refused: List[Dict[str, str]] = []
    for h in candidates:
        r = gate.host_refusal(h)
        if r:
            refused.append({"ip": h, "reason": r})
        else:
            hosts.append(h)
    if not hosts:
        note = "no in-scope Windows hosts in inventory"
        if refused:
            note += f" covered by the authorization record ({len(refused)} refused)"
        return {"findings": [], "written_findings": [], "note": note, "refused_hosts": refused}

    call, all_probes = _bind_executor(executor, gate)
    run_probes = requested if all_probes else [p for p in requested if p == "patch"]
    skipped_probes = [p for p in requested if p not in run_probes]
    if not run_probes:
        return {"findings": [], "written_findings": [], "refusal": "probes",
                "note": "credentialed scan skipped: the executor supports only the patch probe"}

    run_id = run_id or new_run_id(gate.now())
    gate.anchor(run_id)  # authorization record hash into the evidence chain BEFORE the first contact
    recorder = CommandRecorder(eng, COLLECTOR, run_id, secrets=[str(creds.get("password") or "")])
    probe_reach: Dict[str, Dict[str, str]] = {h: {} for h in hosts}
    raw_out: Dict[str, Dict[str, Dict[str, Any]]] = {h: {} for h in hosts}
    evidence_ref: Dict[str, str] = {}

    def _run_probe(h: str, pid: str) -> Dict[str, Any]:
        stop = gate.check()  # re-checked before EACH authenticated connection (long runs cross window.end)
        if stop:
            probe_reach[h][pid] = "not_contacted"
            return {"host": h, "error": f"not contacted: {stop}"}
        t0 = time.monotonic()
        try:
            out = call(h, creds, pid)
        except Exception as e:  # noqa: BLE001 - one failing host must not abort the run unsealed
            out = {"host": h, "error": f"executor failed ({type(e).__name__})"}
        out = dict(out) if isinstance(out, dict) else {"host": h, "error": "executor returned no result"}
        out["host"] = h
        if pid == "inventory" and not out.get("error") and out.get("appsCollected") is not True:
            # The probe sets appsCollected only after its app loop ran; a missing flag (e.g. the collection
            # could not be created on an old PowerShell) must not read as an empty, healthy inventory.
            out["error"] = "unparseable_output"
        probe_reach[h][pid] = "error" if out.get("error") else "ok"
        payload = {k: v for k, v in out.items() if k not in ("host", "stderr_excerpt")}
        err = out.get("error")
        rec = recorder.record(h, f"winrm.{pid}", f"probe:{pid} sha256:{probe_sha256(pid)}", sudo=False,
                              result={"exit": None, "stdout": payload,
                                      "error": (_error_class(err) if err else None),
                                      "stderr_excerpt": out.get("stderr_excerpt")},
                              duration_ms=int((time.monotonic() - t0) * 1000))
        if pid == "patch":
            evidence_ref[h] = f"{recorder.run_dir_rel}/{rec['output_file']} sha256:{rec['stdout_sha256']}"
        return out

    try:
        for pid in run_probes:
            recorder.record_probe_script(pid, probe_script(pid))
        for n, h in enumerate(hosts, 1):
            if progress:
                progress(f"windows {n}/{len(hosts)}")   # counts only: no address, no account, no output
            for pid in run_probes:
                raw_out[h][pid] = _run_probe(h, pid)
    finally:
        commands_sha = recorder.close()  # commands.jsonl is anchored even when collection fails

    def _host_reach(h: str) -> str:
        sts = [probe_reach[h].get(p, "not_contacted") for p in run_probes]
        if "ok" in sts:
            return "ok"
        return "not_contacted" if all(s == "not_contacted" for s in sts) else "error"
    reach = {h: _host_reach(h) for h in hosts}

    # Contract 5.3: secrets never reach assets or findings. Remote-controlled strings (error text,
    # osCaption, lastHotfix, package names, ...) that echo a secret are redacted before anything uses them.
    for h in hosts:
        for pid in list(raw_out[h]):
            raw_out[h][pid] = _deep_scrub(raw_out[h][pid], recorder.contains_secret)
    commands_rel = [f"{recorder.run_dir_rel}/commands.jsonl"] if commands_sha else []
    check_records: List[Dict[str, Any]] = []

    findings: List[Dict[str, Any]] = []
    if "patch" in run_probes:
        results = [raw_out[h]["patch"] for h in hosts]
        # Contract 4.1: deterministic numbering - severity desc, then asset key asc.
        findings = sorted(remote_findings(results),
                          key=lambda f: (-_SEV_RANK.get(f.get("severity"), 0), str(f.get("host")),
                                         str(f.get("check"))))
        patch_reach = {h: probe_reach[h].get("patch", "not_contacted") for h in hosts}
        write_host_asset(eng, "remote-patch-results.json", REMOTE_PATCH_RESULTS_SCHEMA, COLLECTOR,
                         [_bounded_result(r, run_id, patch_reach.get(str(r.get("host")), "error")) for r in results])
        check_records += _check_records(run_id, results, findings, len(hosts),
                                        ["assets/remote-patch-results.json"] + commands_rel, patch_reach)

    inv_os: Dict[str, Optional[Dict[str, Any]]] = {}
    if "inventory" in run_probes:
        entries = [_inventory_entry(h, run_id, probe_reach[h].get("inventory", "not_contacted"),
                                    raw_out[h].get("inventory")) for h in hosts]
        inv_os = {e["ip"]: (e["os"] if e["reach_status"] == "ok" else None) for e in entries}
        write_host_asset(eng, "software-inventory.json", SOFTWARE_INVENTORY_SCHEMA, COLLECTOR, entries)
    check_records.append(_inventory_check_record(
        run_id, hosts, probe_reach, "inventory" in run_probes,
        (["assets/software-inventory.json"] if "inventory" in run_probes else []) + commands_rel))

    if "config" in run_probes:
        write_host_asset(eng, "host-config.json", HOST_CONFIG_SCHEMA, COLLECTOR,
                         [_config_entry(h, run_id, probe_reach[h].get("config", "not_contacted"),
                                        raw_out[h].get("config"), inv_os.get(h)) for h in hosts])

    append_check_results(eng, check_records)
    seal_run(eng, run_id, COLLECTOR)

    findings_dir = eng / "findings"
    findings_dir.mkdir(parents=True, exist_ok=True)
    if "patch" in run_probes:
        # Contract 4.1: this writer owns findings/f-patch-remote-[0-9]*.md and cleans them before writing, so a
        # re-run with patched hosts leaves no stale finding (and ids never collide across runs).
        for old in findings_dir.glob("f-patch-remote-[0-9]*.md"):
            try:
                old.unlink()
            except FileNotFoundError:
                pass
    written = []
    for i, f in enumerate(findings, start=1):
        fid = f"F-PATCH-REMOTE-{i:02d}"
        safe = f"{f['host']}_{f['check']}".replace(".", "_").replace(":", "_")
        ev = f.get("evidence", "credentialed WinRM read") + f" (run {run_id})"
        if evidence_ref.get(f["host"]):
            ev += f"; {evidence_ref[f['host']]}"
        fields = {
            "id": fid, "title": _one_line(f["title"])[:_FINDING_VALUE_CAP], "severity": f["severity"],
            "severity_rationale": "Credentialed (authenticated) read of the host's real patch state.",
            "cvss": "n/a (not scored)", "cvss_version": "n/a", "cve": "n/a (no CVE)",
            "workstream": "patch", "assets": _one_line(f["host"]), "status": "candidate",
            "check_id": f["check"], "asset_key": f["host"],
            "kev": "n/a (no CVE)", "epss": "not checked", "ssvc_decision": "not assessed",
            "confidence": "confirmed (credentialed)", "match_source": "winrm-patch",
            "description": _one_line(f["title"] + " - from an authenticated, read-only check.")[:_FINDING_VALUE_CAP],
            "evidence": _one_line(ev)[:_FINDING_VALUE_CAP],
            "attack_path": "An attacker exploits a known, unpatched vulnerability on this host to gain or escalate access.",
            "mitre_attack": "T1210 Exploitation of Remote Services; T1068 Exploitation for Privilege Escalation",
            "business_impact": _one_line(f["business_impact"]),
            "remediation": _one_line(f["remediation"]),
            "detection_engineering": "Monitor patch-compliance reporting (WSUS/Intune) and alert on hosts falling behind.",
            "verification_steps": f"Re-run the credentialed check on {f['host']} after patching and confirm it is current.",
            "owner": "IT / Patch management", "effort": "Low",
            "framework_refs": "CIS v8 Control 7; Essential Eight (Patch OS/applications); NIST CSF ID.RA/PR.IP",
        }
        fields = {k: (_REDACTED_TEXT if isinstance(v, str) and recorder.contains_secret(v) else v)
                  for k, v in fields.items()}
        path = eng / "findings" / f"{fid.lower()}-{safe}.md"
        path.write_text("\n".join(f"{k}: {v}" for k, v in fields.items()) + "\n", encoding="utf-8")
        written.append(str(path))
    reachable = sum(1 for h in hosts if reach[h] == "ok")
    note = f"credentialed scan: {reachable}/{len(hosts)} host(s) reachable, {len(findings)} finding(s)"
    if refused:
        note += f"; {len(refused)} host(s) not contacted (not covered by the authorization record or scope)"
    if skipped_probes:
        note += f"; not collected: {', '.join(skipped_probes)} (executor supports only the patch probe)"
    return {"findings": findings, "written_findings": written, "note": note, "run_id": run_id,
            "authorization_sha256": gate.record_sha256, "refused_hosts": refused, "probes": list(run_probes),
            "hosts": [{"ip": h, "reach_status": reach.get(h, "not_contacted"),
                       "probes": {p: probe_reach[h].get(p, "not_contacted") for p in run_probes}}
                      for h in hosts]}


def main() -> None:
    import argparse
    ap = argparse.ArgumentParser(description="Credentialed Windows/domain patch scan (read-only, Tier 2+)")
    ap.add_argument("engagement")
    ap.add_argument("--tier", type=int, default=1)
    args = ap.parse_args()
    res = write_remote_patch_findings(args.engagement, tier=args.tier, progress=_print_progress)
    hosts = res.get("hosts") or []
    if hosts:
        ok = sum(1 for h in hosts if h.get("reach_status") == "ok")
        _print_progress(f"windows done {ok}/{len(hosts)}")
    print(f"remote patch: {len(res['findings'])} finding(s) ({res.get('note','')})")


def _print_progress(text: str) -> None:
    """One machine-readable progress line for the GUI ("[cred-progress] windows 2/4"): counts only."""
    print(f"[cred-progress] {text}", flush=True)


if __name__ == "__main__":
    main()
