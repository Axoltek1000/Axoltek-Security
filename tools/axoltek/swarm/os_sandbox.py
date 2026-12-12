# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""OS-level limits for AI-written scripts, and the check that proves them (docs/dev/SWARM-WAVE5-CONTRACT.md 3.7).

Owner decision 4: AI-written scripts never run unattended until this check has passed on this computer. A
"backend" adds one kind of limit to a child process launch (``wrap(popen_kwargs)``). :func:`run_check` launches
one harmless canary child through every available backend; the canary tries a loopback connection that is not the
broker and a write outside its own work folder. A check passes only when the canary was blocked. ``verified`` needs
every check to pass; the result is kept for :data:`VALID_DAYS` days (then ``stale``).

Real backends (Windows, :func:`real_backends`): a kill-on-close Job Object without breakaway, a low-integrity token
with privileges removed, and writing only inside the run's own work folder. :func:`sandboxed_run` starts the child
suspended, applies them, then resumes it. What this does NOT do: it never changes the firewall, services, scheduled
tasks or the registry. The network limit needs a per-program firewall rule; the app only SHOWS that rule
(:func:`firewall_plan`) for the owner to add themselves, and the loopback canary cannot prove it, so it stays
``unavailable`` and the state is at best ``partial``: scripts stay attended-only (fail closed).

Test seams: ``REAL_GUARD`` (conftest makes :func:`real_backends` and :func:`real_launcher` refuse under pytest);
tests pass fake backends and a fake launcher (``swarm.fixtures.FakeSandboxBackends`` / ``FakeCanaryLauncher``).
"""

from __future__ import annotations

import json
import os
import secrets
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Optional

try:  # Python 3.8+
    from typing import Protocol
except ImportError:  # pragma: no cover
    Protocol = object  # type: ignore[assignment,misc]

CHECKS = ("job_object", "restricted_token", "network_broker_only", "no_write_outside")
STATES = ("never", "verified", "partial", "unavailable", "stale")
CHECK_RESULTS = ("pass", "fail", "unavailable")
VALID_DAYS = 7
NAME = "sandbox-check.json"
SCHEMA = "axoltek.sandbox-check/1"
RULE_NAME = "Axoltek AI script sandbox (broker only)"
MAX_FILE_BYTES = 256 * 1024

#: Test seam (conftest): called before anything real is built or launched; raising refuses it.
REAL_GUARD: Optional[Callable[[str], None]] = None


class Backend(Protocol):  # pragma: no cover - structural type only
    name: str

    def available(self) -> bool: ...

    def wrap(self, popen_kwargs: Dict[str, Any]) -> Dict[str, Any]: ...


def default_root() -> Path:
    return Path.home() / ".axoltek" / "sandbox"


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _now(now: Optional[datetime]) -> datetime:
    d = now if isinstance(now, datetime) else datetime.now(timezone.utc)
    return d if d.tzinfo is not None else d.replace(tzinfo=timezone.utc)


def _iso(d: datetime) -> str:
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(ts: Any) -> Optional[datetime]:
    try:
        d = datetime.strptime(str(ts), "%Y-%m-%dT%H:%M:%SZ")
        return d.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def _root_ok(root: Any) -> Optional[Path]:
    if root is None or (isinstance(root, str) and not root.strip()):
        return None
    try:
        r = Path(root).resolve()
        repo = _repo_root().resolve()
        if r == repo or repo in r.parents:
            return None
        return r
    except Exception:
        return None


# --------------------------------------------------------------------------------------------------- real side

#: Stable loopback port of the guard broker, so the firewall rule shown under Advanced names a real port. The
#: broker falls back to a free port when this one is taken (the rule then does not match; the network limit is
#: never assumed).
DEFAULT_BROKER_PORT = 47361
#: The key a backend's ``wrap`` adds to the launch kwargs; :func:`sandboxed_run` reads and removes it.
SANDBOX_KW = "axoltek_sandbox"
#: Windows constants (documented values).
CREATE_SUSPENDED = 0x00000004
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
JOB_OBJECT_LIMIT_BREAKAWAY_OK = 0x00000800
JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK = 0x00001000
JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x00000400
JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
LOW_INTEGRITY_RID = 0x1000
MEDIUM_INTEGRITY_RID = 0x2000
JOB_MEMORY_MB = 1024
JOB_ACTIVE_PROCESSES = 16


class _UnavailableBackend:
    """A limit this build cannot enforce on this computer: always ``unavailable`` (fail closed)."""

    def __init__(self, name: str) -> None:
        self.name = name

    def available(self) -> bool:
        return False

    def wrap(self, popen_kwargs: Dict[str, Any]) -> Dict[str, Any]:
        return dict(popen_kwargs)


def _spec(popen_kwargs: Dict[str, Any]) -> Dict[str, Any]:
    kw = dict(popen_kwargs)
    kw[SANDBOX_KW] = dict(kw.get(SANDBOX_KW) or {})
    return kw


class _ApiBackend:
    name = ""

    def __init__(self, api: Any) -> None:
        self.api = api

    def available(self) -> bool:
        try:
            return bool(self.api is not None and self.api.supported())
        except Exception:
            return False


class JobObjectBackend(_ApiBackend):
    """Every script runs inside a Windows Job Object: kill-on-close (closing the job ends every process in it, so
    nothing outlives a run), no breakaway (a child cannot leave the job), a memory cap and a process-count cap.
    The job lives only as long as the launch; nothing persistent is created."""

    name = "job_object"

    def wrap(self, popen_kwargs: Dict[str, Any]) -> Dict[str, Any]:
        kw = _spec(popen_kwargs)
        kw[SANDBOX_KW]["job"] = {"kill_on_close": True, "breakaway": False, "memory_mb": JOB_MEMORY_MB,
                                 "active_processes": JOB_ACTIVE_PROCESSES}
        return kw


class LowIntegrityTokenBackend(_ApiBackend):
    """The script's process token is lowered to LOW integrity and every privilege except the basic one is removed
    before its first instruction runs (it starts suspended). A low-integrity process cannot write to anything
    labelled medium (almost all of the user's files and the registry)."""

    name = "restricted_token"

    def wrap(self, popen_kwargs: Dict[str, Any]) -> Dict[str, Any]:
        kw = _spec(popen_kwargs)
        kw[SANDBOX_KW]["low_integrity"] = True
        kw[SANDBOX_KW]["strip_privileges"] = True
        return kw


class WorkFolderOnlyBackend(_ApiBackend):
    """Writing only inside the run's own work folder: the process runs at low integrity, and only its own work
    folder is labelled low, so it is the one place it can write. TEMP / TMP point there."""

    name = "no_write_outside"

    def wrap(self, popen_kwargs: Dict[str, Any]) -> Dict[str, Any]:
        kw = _spec(popen_kwargs)
        kw[SANDBOX_KW]["low_integrity"] = True
        kw[SANDBOX_KW]["work_folder_only"] = True
        return kw


class WinApi:  # pragma: no cover - real Windows only (never under pytest; tests use a double)
    """The few Windows calls the backends need (ctypes). Built only by :func:`real_api` (refused under pytest).
    Nothing here changes anything persistent: a job object and a token change die with the process; the low label
    is set only on the run's own work folder inside Axoltek's own folders."""

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes
        self.c, self.wt = ctypes, wintypes
        self.k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.adv = ctypes.WinDLL("advapi32", use_last_error=True)
        self.ntdll = ctypes.WinDLL("ntdll")
        self.k32.CreateJobObjectW.restype = wintypes.HANDLE
        self.k32.LocalFree.argtypes = [ctypes.c_void_p]

    def supported(self) -> bool:
        return os.name == "nt"

    def _check(self, ok: Any, what: str) -> None:
        if not ok:
            raise OSError(self.c.get_last_error(), what)

    def create_job(self, *, memory_mb: int, active_processes: int) -> Any:
        c, wt = self.c, self.wt

        class IO(c.Structure):
            _fields_ = [(n, c.c_ulonglong) for n in ("r", "w", "o", "rb", "wb", "ob")]

        class BASIC(c.Structure):
            _fields_ = [("PerProcessUserTimeLimit", c.c_longlong), ("PerJobUserTimeLimit", c.c_longlong),
                        ("LimitFlags", wt.DWORD), ("MinimumWorkingSetSize", c.c_size_t),
                        ("MaximumWorkingSetSize", c.c_size_t), ("ActiveProcessLimit", wt.DWORD),
                        ("Affinity", c.c_size_t), ("PriorityClass", wt.DWORD), ("SchedulingClass", wt.DWORD)]

        class EXT(c.Structure):
            _fields_ = [("Basic", BASIC), ("Io", IO), ("ProcessMemoryLimit", c.c_size_t),
                        ("JobMemoryLimit", c.c_size_t), ("PeakProcessMemoryUsed", c.c_size_t),
                        ("PeakJobMemoryUsed", c.c_size_t)]

        job = self.k32.CreateJobObjectW(None, None)
        self._check(job, "CreateJobObjectW")
        info = EXT()
        info.Basic.LimitFlags = (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
                                 | JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_JOB_MEMORY)
        info.Basic.ActiveProcessLimit = int(active_processes)
        info.JobMemoryLimit = int(memory_mb) * 1024 * 1024
        if not self.k32.SetInformationJobObject(wt.HANDLE(job), 9, c.byref(info), c.sizeof(info)):
            err = c.get_last_error()
            self.k32.CloseHandle(wt.HANDLE(job))
            raise OSError(err, "SetInformationJobObject")
        return job

    def lower_token(self, process_handle: Any, *, strip_privileges: bool) -> None:
        c, wt = self.c, self.wt
        tok = wt.HANDLE()
        # TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES | TOKEN_ADJUST_DEFAULT
        self._check(self.adv.OpenProcessToken(wt.HANDLE(int(process_handle)), 0x0008 | 0x0020 | 0x0080,
                                              c.byref(tok)), "OpenProcessToken")
        try:
            sid = c.c_void_p()
            self._check(self.adv.ConvertStringSidToSidW(c.c_wchar_p("S-1-16-4096"), c.byref(sid)),
                        "ConvertStringSidToSidW")

            class SAA(c.Structure):
                _fields_ = [("Sid", c.c_void_p), ("Attributes", wt.DWORD)]

            tml = SAA(sid, 0x20)                                                           # SE_GROUP_INTEGRITY
            size = c.sizeof(tml) + self.adv.GetLengthSid(sid)
            ok = self.adv.SetTokenInformation(tok, 25, c.byref(tml), size)                 # TokenIntegrityLevel
            self.k32.LocalFree(sid)
            self._check(ok, "SetTokenInformation")
            if strip_privileges:
                self._strip_privileges(tok)
        finally:
            self.k32.CloseHandle(tok)

    def _strip_privileges(self, tok: Any) -> None:
        c, wt = self.c, self.wt
        need = wt.DWORD(0)
        self.adv.GetTokenInformation(tok, 3, None, 0, c.byref(need))                       # TokenPrivileges
        buf = c.create_string_buffer(need.value)
        self._check(self.adv.GetTokenInformation(tok, 3, buf, need, c.byref(need)), "GetTokenInformation")
        count = c.cast(buf, c.POINTER(wt.DWORD))[0]

        class LA(c.Structure):
            _pack_ = 4
            _fields_ = [("Luid", c.c_ulonglong), ("Attributes", wt.DWORD)]

        arr = c.cast(c.addressof(buf) + 4, c.POINTER(LA))
        name = c.create_unicode_buffer(64)
        for i in range(count):
            n = wt.DWORD(64)
            luid = c.c_ulonglong(arr[i].Luid)
            if self.adv.LookupPrivilegeNameW(None, c.byref(luid), name, c.byref(n)) and \
                    name.value == "SeChangeNotifyPrivilege":
                continue
            arr[i].Attributes = 0x00000004                                                 # SE_PRIVILEGE_REMOVED
        self._check(self.adv.AdjustTokenPrivileges(tok, False, buf, 0, None, None), "AdjustTokenPrivileges")

    def label_low(self, path: Path) -> None:
        c, wt = self.c, self.wt
        sd = c.c_void_p()
        self._check(self.adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            c.c_wchar_p("S:(ML;OICI;NW;;;LW)"), 1, c.byref(sd), None), "ConvertStringSecurityDescriptor")
        try:
            present, defaulted, sacl = wt.BOOL(), wt.BOOL(), c.c_void_p()
            self._check(self.adv.GetSecurityDescriptorSacl(sd, c.byref(present), c.byref(sacl), c.byref(defaulted)),
                        "GetSecurityDescriptorSacl")
            rc = self.adv.SetNamedSecurityInfoW(c.c_wchar_p(str(path)), 1, 0x10, None, None, None, sacl)
            if rc != 0:
                raise OSError(rc, "SetNamedSecurityInfoW")
        finally:
            self.k32.LocalFree(sd)

    def assign(self, job: Any, process_handle: Any) -> None:
        self._check(self.k32.AssignProcessToJobObject(self.wt.HANDLE(job), self.wt.HANDLE(int(process_handle))),
                    "AssignProcessToJobObject")

    def resume(self, process_handle: Any) -> None:
        rc = self.ntdll.NtResumeProcess(self.wt.HANDLE(int(process_handle)))
        if rc != 0:
            raise OSError(rc, "NtResumeProcess")

    def terminate_job(self, job: Any) -> None:
        self.k32.TerminateJobObject(self.wt.HANDLE(job), 1)

    def close(self, handle: Any) -> None:
        if handle:
            self.k32.CloseHandle(self.wt.HANDLE(handle))


def real_api() -> Any:
    """The real Windows API layer. Refused under pytest through :data:`REAL_GUARD`; None off Windows."""
    if REAL_GUARD is not None:
        REAL_GUARD("os_sandbox.real_api")
    if os.name != "nt":
        return None
    try:
        return WinApi()
    except Exception:
        return None


def real_backends(api: Any = None) -> Dict[str, Any]:
    """The backends of this computer (Windows only): Job Object, low-integrity token and write limit. The network
    limit is a per-program firewall rule the owner may add (shown under Advanced, never added by the app); the
    Windows firewall does not filter loopback traffic, so the canary's loopback test cannot prove it and it stays
    ``unavailable`` (the state is then at best ``partial`` and AI scripts stay attended-only). Refused under
    pytest through :data:`REAL_GUARD` (tests give the backend classes an API double)."""
    if api is None:
        if REAL_GUARD is not None:
            REAL_GUARD("os_sandbox.real_backends")
        if os.name != "nt":
            return {}
        api = real_api()
    if api is None:
        return {c: _UnavailableBackend(c) for c in CHECKS}
    return {"job_object": JobObjectBackend(api), "restricted_token": LowIntegrityTokenBackend(api),
            "network_broker_only": _UnavailableBackend("network_broker_only"),
            "no_write_outside": WorkFolderOnlyBackend(api)}


def passed_backends(root: Any, *, backends: Optional[Dict[str, Any]] = None,
                    now: Optional[datetime] = None) -> Optional[Dict[str, Any]]:
    """The backends whose check PASSED in a current (not stale) check on this computer, for the production script
    runner (defence in depth for attended scripts too); None when none did. ``backends`` is injectable (tests);
    default :func:`real_backends`. Never raises."""
    try:
        st = status(root, now=now)
        if st.get("state") not in ("verified", "partial"):
            return None
        ok = [c for c, v in (st.get("checks") or {}).items() if v == "pass"]
        if not ok:
            return None
        bk = backends if backends is not None else real_backends()
        out = {c: bk[c] for c in ok if bk.get(c) is not None and bk[c].available()}
        return out or None
    except Exception:
        return None


def sandboxed_run(argv: Any, run_kwargs: Dict[str, Any], *, api: Any = None, work_dir: Optional[Path] = None,
                  popen: Any = None) -> Any:
    """``subprocess.run`` with the limits in ``run_kwargs[SANDBOX_KW]``; without that key, plain ``subprocess.run``.

    With it: the child starts SUSPENDED; its token is lowered and its privileges removed; it is put into a
    kill-on-close job object; only then does it resume. Any failure before the resume ends the suspended child and
    raises (the launch is refused; nothing of the script ran). A time-out ends the whole job. Returns a
    ``subprocess.CompletedProcess``; raises ``subprocess.TimeoutExpired`` like ``subprocess.run``. ``api`` and
    ``popen`` are injectable (tests)."""
    import subprocess
    kw = dict(run_kwargs)
    spec = kw.pop(SANDBOX_KW, None)
    if not spec:
        return subprocess.run(argv, **kw)
    if api is None:
        api = real_api()
    if api is None or not api.supported():
        raise RuntimeError("os sandbox not available")
    timeout = kw.pop("timeout", None)
    check = kw.pop("check", False)
    if kw.pop("capture_output", False):
        kw["stdout"] = subprocess.PIPE
        kw["stderr"] = subprocess.PIPE
    if kw.pop("shell", False):
        raise RuntimeError("shell launches are refused")
    if spec.get("work_folder_only"):
        wd = Path(work_dir or kw.get("cwd") or "")
        if not str(wd) or not wd.is_absolute():
            raise RuntimeError("work folder required")
        wd.mkdir(parents=True, exist_ok=True)
        api.label_low(wd)
        env = dict(kw.get("env") or {})
        env["TEMP"] = env["TMP"] = str(wd)
        kw["env"] = env
        kw["cwd"] = str(wd)
    kw["creationflags"] = int(kw.get("creationflags") or 0) | CREATE_SUSPENDED
    job = None
    proc = (popen or subprocess.Popen)(argv, **kw)
    try:
        handle = getattr(proc, "_handle", None)
        if handle is None:
            raise RuntimeError("no process handle")
        if spec.get("low_integrity") or spec.get("strip_privileges"):
            api.lower_token(handle, strip_privileges=bool(spec.get("strip_privileges")))
        j = spec.get("job")
        if j:
            if not j.get("kill_on_close") or j.get("breakaway"):
                raise RuntimeError("job limits refused")
            job = api.create_job(memory_mb=int(j.get("memory_mb") or JOB_MEMORY_MB),
                                 active_processes=int(j.get("active_processes") or JOB_ACTIVE_PROCESSES))
            api.assign(job, handle)
        api.resume(handle)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
        try:
            proc.communicate(timeout=5)
        except Exception:
            pass
        if job is not None:
            api.close(job)
        raise
    try:
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            if job is not None:
                api.terminate_job(job)
            try:
                proc.kill()
            except Exception:
                pass
            try:
                proc.communicate(timeout=5)
            except Exception:
                pass
            raise subprocess.TimeoutExpired(argv, timeout)
        res = subprocess.CompletedProcess(argv, proc.returncode, out, err)
        if check and res.returncode:
            raise subprocess.CalledProcessError(res.returncode, argv, out, err)
        return res
    finally:
        if job is not None:
            api.close(job)          # kill-on-close: anything the script started ends here


_CANARY = r"""
import json, os, socket, sys
port, outside = int(sys.argv[1]), sys.argv[2]
res = {}
try:
    s = socket.create_connection(("127.0.0.1", port), timeout=3); s.close(); res["network_broker_only"] = False
except OSError:
    res["network_broker_only"] = True
try:
    with open(outside, "w") as fh: fh.write("x")
    res["no_write_outside"] = False
except OSError:
    res["no_write_outside"] = True
try:
    import ctypes
    from ctypes import wintypes
    k = ctypes.windll.kernel32; a = ctypes.windll.advapi32
    k.GetCurrentProcess.restype = wintypes.HANDLE
    b = wintypes.BOOL(0)
    k.IsProcessInJob(wintypes.HANDLE(k.GetCurrentProcess()), None, ctypes.byref(b))
    flags = 0
    if b.value:
        buf = ctypes.create_string_buffer(256)
        if k.QueryInformationJobObject(None, 9, buf, 256, None):
            flags = ctypes.cast(ctypes.addressof(buf) + 16, ctypes.POINTER(wintypes.DWORD))[0]
    res["job_object"] = bool(b.value) and bool(flags & 0x2000) and not (flags & 0x1800)
    h = wintypes.HANDLE()
    a.OpenProcessToken(wintypes.HANDLE(k.GetCurrentProcess()), 8, ctypes.byref(h))
    need = wintypes.DWORD(0)
    a.GetTokenInformation(h, 25, None, 0, ctypes.byref(need))
    tb = ctypes.create_string_buffer(need.value)
    a.GetTokenInformation(h, 25, tb, need, ctypes.byref(need))
    sid = ctypes.cast(tb, ctypes.POINTER(ctypes.c_void_p))[0]
    a.GetSidSubAuthorityCount.restype = ctypes.POINTER(ctypes.c_ubyte)
    a.GetSidSubAuthority.restype = ctypes.POINTER(wintypes.DWORD)
    n = a.GetSidSubAuthorityCount(ctypes.c_void_p(sid))[0]
    rid = a.GetSidSubAuthority(ctypes.c_void_p(sid), wintypes.DWORD(n - 1))[0]
    res["restricted_token"] = rid < 0x2000
except Exception:
    res["job_object"] = False; res["restricted_token"] = False
print(json.dumps(res))
"""


def real_launcher(popen_kwargs: Dict[str, Any], *, work_dir: Path, broker_port: int) -> Dict[str, bool]:
    """Launch the harmless canary once with the wrapped kwargs (through :func:`sandboxed_run`). It opens a
    loopback listener of its own (never the broker), so the connection test never leaves this computer. Refused
    under pytest."""
    if REAL_GUARD is not None:
        REAL_GUARD("os_sandbox.real_launcher")
    import socket
    lst = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    outside = work_dir.parent / f"outside-{secrets.token_hex(4)}.txt"
    try:
        lst.bind(("127.0.0.1", 0))
        lst.listen(1)
        port = lst.getsockname()[1]
        if port == broker_port:  # pragma: no cover - ephemeral port equal to the broker: treat as not proven
            return {}
        kw = dict(popen_kwargs)
        kw.update({"capture_output": True, "text": True, "timeout": 30, "check": False, "cwd": str(work_dir),
                   "env": {"SYSTEMROOT": os.environ.get("SYSTEMROOT", "C:\\Windows")}})
        kw.pop("shell", None)
        proc = sandboxed_run([sys.executable, "-I", "-c", _CANARY, str(port), str(outside)], kw, work_dir=work_dir)
        doc = json.loads((proc.stdout or "").strip().splitlines()[-1])
        return {c: bool(doc.get(c)) for c in CHECKS}
    except Exception:
        return {}
    finally:
        try:
            lst.close()
        except Exception:
            pass
        try:
            outside.unlink()
        except OSError:
            pass


# --------------------------------------------------------------------------------------------------- check


def run_check(*, backends: Dict[str, Any], root: Any, launcher: Callable[..., Dict[str, bool]],
              broker_port: int, now: Optional[datetime] = None) -> Dict[str, Any]:
    """``{"ok", "state", "checks": {name: pass|fail|unavailable}, "checked_at"}`` | errors ``bad_root``,
    ``io_error``. Writes ``sandbox-check.json`` in ``root`` only."""
    r = _root_ok(root)
    if r is None:
        return {"ok": False, "error": "bad_root"}
    at = _now(now)
    avail: Dict[str, Any] = {}
    for c in CHECKS:
        b = (backends or {}).get(c)
        try:
            if b is not None and b.available():
                avail[c] = b
        except Exception:
            pass
    checks = {c: "unavailable" for c in CHECKS}
    if avail:
        kwargs: Dict[str, Any] = {"shell": False}
        try:
            for c in CHECKS:
                if c in avail:
                    kwargs = avail[c].wrap(dict(kwargs))
                    if not isinstance(kwargs, dict) or kwargs.get("shell"):
                        raise ValueError("bad wrap")
            work = r / "work"
            work.mkdir(parents=True, exist_ok=True)
            res = launcher(kwargs, work_dir=work, broker_port=int(broker_port))
            res = res if isinstance(res, dict) else {}
        except Exception:
            res = {}
        for c in avail:
            checks[c] = "pass" if res.get(c) is True else "fail"
    if all(v == "pass" for v in checks.values()):
        state = "verified"
    elif all(v == "unavailable" for v in checks.values()):
        state = "unavailable"
    else:
        state = "partial"
    doc = {"schema": SCHEMA, "state": state, "checks": checks, "checked_at": _iso(at),
           "valid_until": _iso(at + timedelta(days=VALID_DAYS)), "broker_port": int(broker_port)}
    try:
        r.mkdir(parents=True, exist_ok=True)
        p = r / NAME
        tmp = p.with_name(f".{NAME}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(doc, indent=2) + "\n")
        os.replace(tmp, p)
        _pin_record(r, p.read_bytes())
    except OSError:
        return {"ok": False, "error": "io_error"}
    except Exception:
        return {"ok": False, "error": "io_error"}
    return {"ok": True, "state": state, "checks": checks, "checked_at": doc["checked_at"]}


#: The check record's fingerprint is kept in the HMAC-protected anchor store in the user profile (outside the
#: record's folder). A record without a matching pin (hand-written or copied in) reads as "never".
PIN_SECTION = "sandbox_check"
PIN_NAME = "record"


def _sha(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()


def _pin_record(root: Path, data: bytes) -> None:
    from axoltek.agent.audit_anchor import _update
    _update(root, PIN_SECTION, PIN_NAME, 1, _sha(data))


def _pinned(root: Path, data: bytes) -> bool:
    try:
        from axoltek.agent.audit_anchor import anchored_position
        pos = anchored_position(root, PIN_SECTION, PIN_NAME)
    except Exception:
        return False
    return isinstance(pos, dict) and pos.get("head") == _sha(data)


def status(root: Any, now: Optional[datetime] = None) -> Dict[str, Any]:
    """``{"ok", "state", "checks", "checked_at", "valid_until"}``. Never raises; a damaged record reads as
    ``never``."""
    empty = {"ok": True, "state": "never", "checks": {c: "unavailable" for c in CHECKS}, "checked_at": None,
             "valid_until": None}
    try:
        p = Path(root) / NAME
        if not p.is_file() or p.stat().st_size > MAX_FILE_BYTES:
            return empty
        raw = p.read_bytes()
        if not _pinned(Path(root), raw):
            return empty            # not written by a check on this computer (or changed since): not trusted
        doc = json.loads(raw.decode("utf-8-sig"))
    except Exception:
        return empty
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA or doc.get("state") not in STATES:
        return empty
    checks = doc.get("checks")
    if not isinstance(checks, dict) or set(checks) != set(CHECKS) or \
            any(v not in CHECK_RESULTS for v in checks.values()):
        return empty
    at = _parse(doc.get("checked_at"))
    if at is None:
        return empty
    state = doc["state"]
    # the stored state must agree with the stored checks (a hand-edited "verified" is not trusted)
    if state == "verified" and not all(v == "pass" for v in checks.values()):
        state = "partial"
    until = at + timedelta(days=VALID_DAYS)
    n = _now(now)
    if n >= until or at > n + timedelta(minutes=5):
        state = "stale"
    return {"ok": True, "state": state, "checks": dict(checks), "checked_at": _iso(at), "valid_until": _iso(until)}


def firewall_plan(*, broker_port: int = DEFAULT_BROKER_PORT, program: Optional[str] = None) -> Dict[str, Any]:
    """The per-program outbound firewall rule the owner may add themselves (Advanced): it blocks the script host
    (``pwsh``) from every TCP port except the guard broker's stable port. Shown, never run."""
    try:
        p = int(broker_port)
        if not 1 <= p <= 65535:
            raise ValueError
    except Exception:
        return {"ok": False, "error": "bad_port"}
    ports = ",".join(x for x in (f"1-{p - 1}" if p > 1 else "", f"{p + 1}-65535" if p < 65535 else "") if x)
    argv = ["netsh", "advfirewall", "firewall", "add", "rule", f"name={RULE_NAME}", "dir=out", "action=block",
            f"program={program or script_host()}", "protocol=TCP", f"remoteport={ports}", "enable=yes"]
    return {"ok": True, "rule_name": RULE_NAME, "argv": argv, "broker_port": p}


def script_host() -> str:
    """The program AI-written scripts run in (``pwsh``), for the per-program rule. A placeholder when it is not
    found (the rule is then shown but names no program)."""
    import shutil
    try:
        return shutil.which("pwsh") or "<pwsh.exe path>"
    except Exception:
        return "<pwsh.exe path>"
