# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Everything in the swarm that touches the network or starts a process, behind injectable seams.

* :meth:`Executors.probe` runs one read-only Tier-1 probe (BANNER, TLS-CERT, HTTP-HEAD) against an
  address the broker already pinned and approved (default: ``axoltek.gate.probes.dispatch_probe``).
* :meth:`Executors.safescan` runs ``tools/runner/Invoke-SafeScan.ps1`` with a fixed Tier-1 profile.
  The values (target, task id, paths, tool arguments) never become script text: PowerShell receives a
  constant command that reads them as JSON from standard input, then calls the guard script with
  named parameters (``-Tool -Target -ToolArgs -Tier -TaskId -ScopePath -EngagementDir``). The guard
  itself re-checks scope, exclusions, window, STOP and the Tier-1 argument policy.
* Both honour a halt event: when STOP is pressed the step is abandoned within the Warden's polling
  interval and the WHOLE child process tree is ended (pwsh and the nmap it started: ``taskkill /T /F``
  on Windows while pwsh is still alive, a process group on other systems), also on a timeout.

Tests replace ``probe_fn`` and ``safescan_run`` with fakes; nothing here runs on import.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

TOOLS_DIR = Path(__file__).resolve().parents[2]
SAFESCAN_SCRIPT = TOOLS_DIR / "runner" / "Invoke-SafeScan.ps1"

#: Tier-1 nmap profiles. Only scripts the guard's Tier-1 script allowlist accepts
#: (default|safe|version|banner|ssl-enum-ciphers|http-title) may appear here.
SAFESCAN_PROFILES: Dict[str, List[str]] = {
    "service-version": ["-sV", "-T3", "-p", "{port}", "--max-rate", "50"],
    "tls-ciphers": ["-sV", "-T3", "-p", "{port}", "--script", "ssl-enum-ciphers", "--max-rate", "50"],
}

#: Constant PowerShell command: every value arrives as JSON on stdin, nothing is interpolated.
SAFESCAN_COMMAND = (
    "$ErrorActionPreference = 'Stop'; "
    "$a = [Console]::In.ReadToEnd() | ConvertFrom-Json; "
    "& $a.script -Tool $a.tool -Target $a.target -ToolArgs @($a.toolArgs) -Tier ([int]$a.tier) "
    "-TaskId $a.taskId -ScopePath $a.scopePath -EngagementDir $a.engagementDir; "
    "exit $LASTEXITCODE"
)

PROBE_TYPES = {"PROBE-BANNER": "Banner", "PROBE-TLS-CERT": "TLS-Cert", "PROBE-HTTP-HEAD": "HTTP-HEAD"}
#: Wave 3: the two R2 probes a person's ticket or a signed Tier-2 policy can unlock (same probe seam).
TIER2_PROBE_TYPES = {"PROBE-HTTP-GET": "HTTP-GET", "PROBE-SMB-NEGOTIATE": "SMB-NEGOTIATE"}

#: Wave 3: the read-only credential-hygiene check (T2-CRED-AUDIT-01) of the existing validation script.
CRED_AUDIT_SCRIPT = TOOLS_DIR / "Invoke-Tier2And3Validation.ps1"
CRED_AUDIT_TASK = "T2-CRED-AUDIT-01"
#: Constant PowerShell command: every value arrives as JSON on stdin, nothing is interpolated.
CRED_AUDIT_COMMAND = (
    "$ErrorActionPreference = 'Stop'; "
    "$a = [Console]::In.ReadToEnd() | ConvertFrom-Json; "
    "& $a.script -DomainTask $a.task -Tier 2 -EngagementDir $a.engagementDir -ScopePath $a.scopePath "
    "-Target $a.target; "
    "exit $LASTEXITCODE"
)


def find_pwsh() -> Optional[str]:
    return shutil.which("pwsh") or shutil.which("powershell")


def build_safescan_invocation(engagement_dir: Union[str, Path], target_ip: str, profile: str, port: int,
                              task_id: str, *, pwsh: Optional[str] = None,
                              script: Optional[Union[str, Path]] = None) -> Tuple[List[str], str]:
    """``(argv, stdin_json)`` for one Tier-1 Invoke-SafeScan.ps1 call. Raises ValueError on bad input."""
    import ipaddress
    import re
    ipaddress.IPv4Address(str(target_ip))                 # targets are IPv4 literals only
    if profile not in SAFESCAN_PROFILES:
        raise ValueError("unknown SafeScan profile")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("bad port")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", task_id or ""):
        raise ValueError("bad task id")
    eng = Path(engagement_dir).resolve()
    tool_args = [a.replace("{port}", str(port)) for a in SAFESCAN_PROFILES[profile]]
    payload = {
        "script": str(Path(script).resolve() if script else SAFESCAN_SCRIPT),
        "tool": "nmap",
        "target": str(target_ip),
        "toolArgs": tool_args,
        "tier": 1,
        "taskId": task_id,
        "scopePath": str(eng / "scope.json"),
        "engagementDir": str(eng),
    }
    exe = pwsh or find_pwsh() or "pwsh"
    argv = [exe, "-NoProfile", "-NonInteractive", "-Command", SAFESCAN_COMMAND]
    return argv, json.dumps(payload)


def build_cred_audit_invocation(engagement_dir: Union[str, Path], target_ip: str, *, pwsh: Optional[str] = None,
                                script: Optional[Union[str, Path]] = None) -> Tuple[List[str], str]:
    """``(argv, stdin_json)`` for the fixed T2-CRED-AUDIT-01 check. Raises ValueError on bad input."""
    import ipaddress
    ipaddress.IPv4Address(str(target_ip))
    eng = Path(engagement_dir).resolve()
    payload = {"script": str(Path(script).resolve() if script else CRED_AUDIT_SCRIPT), "task": CRED_AUDIT_TASK,
               "target": str(target_ip), "scopePath": str(eng / "scope.json"), "engagementDir": str(eng)}
    exe = pwsh or find_pwsh() or "pwsh"
    return [exe, "-NoProfile", "-NonInteractive", "-Command", CRED_AUDIT_COMMAND], json.dumps(payload)


def _taskkill_exe() -> str:
    root = os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows"
    exe = Path(root) / "System32" / "taskkill.exe"
    return str(exe) if exe.is_file() else "taskkill"


def kill_tree(proc: "subprocess.Popen") -> None:
    """End ``proc`` and every process it started. On Windows the tree is walked by ``taskkill /T``
    BEFORE the parent dies (once pwsh is gone its children can no longer be found); elsewhere the
    child runs in its own session, so the whole process group is killed. Never raises."""
    if proc.poll() is None:
        if os.name == "nt":
            try:
                subprocess.run([_taskkill_exe(), "/PID", str(int(proc.pid)), "/T", "/F"],
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               timeout=15, shell=False, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            except Exception:
                pass
        else:
            try:
                import signal
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except Exception:
                pass
    try:
        proc.kill()
    except Exception:
        pass


def _default_safescan_run(argv: List[str], stdin_text: str, timeout_s: float,
                          should_stop: Callable[[], bool]) -> Tuple[int, str, str]:
    kw: Dict[str, Any] = {}
    if os.name == "nt":
        kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    else:
        kw["start_new_session"] = True       # own process group: killpg ends nmap too
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            shell=False, **kw)
    box: Dict[str, Any] = {}

    def _talk() -> None:
        try:
            out, err = proc.communicate(stdin_text.encode("utf-8"))
            box["out"], box["err"] = out, err
        except Exception as exc:            # pragma: no cover - defensive
            box["exc"] = exc

    t = threading.Thread(target=_talk, daemon=True)
    t.start()
    deadline = time.monotonic() + timeout_s
    while t.is_alive():
        if should_stop() or time.monotonic() > deadline:
            kill_tree(proc)
            t.join(2.0)
            return -1, "", "stopped" if should_stop() else "timeout"
        t.join(0.1)
    out = (box.get("out") or b"").decode("utf-8", "replace")
    err = (box.get("err") or b"").decode("utf-8", "replace")
    return int(proc.returncode if proc.returncode is not None else -1), out, err


class Executors:
    """Injectable seams for the swarm's side effects."""

    def __init__(
        self,
        *,
        probe_fn: Optional[Callable[..., Any]] = None,
        safescan_run: Optional[Callable[[List[str], str, float, Callable[[], bool]], Tuple[int, str, str]]] = None,
        pwsh: Optional[str] = None,
        safescan_script: Optional[Union[str, Path]] = None,
        cred_audit_run: Optional[Callable[[List[str], str, float, Callable[[], bool]], Tuple[int, str, str]]] = None,
        cred_audit_script: Optional[Union[str, Path]] = None,
        exec_backend: Optional[Callable[[List[str], Optional[str], float], Tuple[int, str, str]]] = None,
        ceremony_root: Optional[Union[str, Path]] = None,
        catalogue_path: Optional[Union[str, Path]] = None,
        local_addresses: Optional[List[str]] = None,
        maintenance_window_open: Optional[Callable[[], bool]] = None,
        os_sandbox: Optional[Dict[str, Any]] = None,
        broker_port: Optional[int] = None,
    ):
        self._probe_fn = probe_fn
        self._safescan_run = safescan_run or _default_safescan_run
        self.pwsh = pwsh
        self.safescan_script = safescan_script
        # No real launcher by default: CRED-AUDIT is never dispatched in this release (its fixed task reads only
        # this computer, not the device a card names), and nothing may start it without an injected runner.
        self._cred_audit_run = cred_audit_run
        self.cred_audit_script = cred_audit_script
        self.calls: List[Dict[str, Any]] = []     # what was dispatched (tests and the run summary)
        # Wave 5 (docs/dev/SWARM-WAVE5-CONTRACT.md 3.2): catalogue / patch execution on THIS computer. No default
        # backend: only ``python -m axoltek.swarm apply --attended`` with an active key ceremony hands in
        # ``remediation.executor.subprocess_backend`` (tests: ``fixtures.FakeExecBackend``, runs nothing).
        self.exec_backend = exec_backend
        self.ceremony_root = Path(ceremony_root) if ceremony_root is not None else None
        self.catalogue_path = Path(catalogue_path) if catalogue_path is not None else None
        self.local_addresses = list(local_addresses) if local_addresses is not None else None
        self.maintenance_window_open = maintenance_window_open
        #: Wave 5 (contract 8.1): OS sandbox backends for AI-written scripts. None = the backends whose check
        #: passed on this computer (os_sandbox.passed_backends); {} = none. Tests pass doubles.
        self.os_sandbox = os_sandbox
        #: The guard broker's loopback port (None = os_sandbox.DEFAULT_BROKER_PORT, free port when taken).
        self.broker_port = broker_port

    def probe(self, pinned_ip: str, port: int, probe_type: str, timeout_s: float,
              halt: Optional[threading.Event] = None) -> Dict[str, Any]:
        """One read-only probe. Returns the ProbeResponse dict; ``status == "STOPPED"`` when halted."""
        self.calls.append({"kind": "probe", "target": pinned_ip, "port": port, "probe_type": probe_type})
        fn = self._probe_fn
        if fn is None:
            from axoltek.gate.probes import dispatch_probe
            fn = dispatch_probe
        box: Dict[str, Any] = {}

        def _run() -> None:
            try:
                res = fn(pinned_ip=pinned_ip, port=port, probe_type=probe_type, payload="",
                         hostname="", timeout_s=timeout_s)
                box["res"] = res.to_dict() if hasattr(res, "to_dict") else dict(res)
            except Exception as exc:
                box["res"] = {"ok": False, "status": "FAILED", "error": type(exc).__name__,
                              "target": pinned_ip, "pinned_ip": pinned_ip, "port": port, "probe_type": probe_type}

        t = threading.Thread(target=_run, daemon=True)
        t.start()
        deadline = time.monotonic() + timeout_s + 2.0
        while t.is_alive():
            if halt is not None and halt.is_set():
                return {"ok": False, "status": "STOPPED", "target": pinned_ip, "pinned_ip": pinned_ip,
                        "port": port, "probe_type": probe_type, "error": "stopped"}
            if time.monotonic() > deadline:
                return {"ok": False, "status": "FAILED", "target": pinned_ip, "pinned_ip": pinned_ip,
                        "port": port, "probe_type": probe_type, "error": "timeout"}
            t.join(0.05)
        return box.get("res") or {"ok": False, "status": "FAILED", "error": "no result"}

    def safescan(self, engagement_dir: Union[str, Path], target_ip: str, profile: str, port: int, task_id: str,
                 timeout_s: float, halt: Optional[threading.Event] = None) -> Tuple[int, str, str, List[str]]:
        argv, stdin_text = build_safescan_invocation(engagement_dir, target_ip, profile, port, task_id,
                                                     pwsh=self.pwsh, script=self.safescan_script)
        self.calls.append({"kind": "safescan", "target": target_ip, "port": port, "profile": profile,
                           "argv": list(argv), "stdin": stdin_text})
        should_stop = (lambda: bool(halt and halt.is_set()))
        rc, out, err = self._safescan_run(argv, stdin_text, timeout_s, should_stop)
        return rc, out, err, argv

    def cred_audit(self, engagement_dir: Union[str, Path], target_ip: str, timeout_s: float,
                   halt: Optional[threading.Event] = None) -> Tuple[int, str, str, List[str]]:
        """The fixed, read-only T2-CRED-AUDIT-01 check. NOT used by the swarm in this release (recommendation
        only); without an injected runner it refuses and starts nothing."""
        if self._cred_audit_run is None:
            return 1, "", "not available in this release", []
        argv, stdin_text = build_cred_audit_invocation(engagement_dir, target_ip, pwsh=self.pwsh,
                                                       script=self.cred_audit_script)
        self.calls.append({"kind": "cred_audit", "target": target_ip, "argv": list(argv), "stdin": stdin_text})
        should_stop = (lambda: bool(halt and halt.is_set()))
        rc, out, err = self._cred_audit_run(argv, stdin_text, timeout_s, should_stop)
        return rc, out, err, argv
