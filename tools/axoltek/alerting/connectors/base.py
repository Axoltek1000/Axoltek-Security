# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Transport and runner seams for the Wave C connectors (docs/dev/MILESTONE2-WAVE-C-CONTRACT.md 3.6).

* :class:`Transport` sends one HTTPS request; in normal use it is
  :class:`axoltek.alerting.connectors.http_pinned.PinnedHttpsTransport` (resolve once, vet every address, pin the
  connection, no proxy, no redirect, verified TLS, host allow-list from the signed scope).
* :class:`Runner` starts one argv list (``subprocess`` with ``shell=False``, no console window, minimal
  environment) and returns ``(rc, stdout, stderr)``.
* :class:`MockTransport` / :class:`MockRunner` answer from a scripted table and record every call. They never open a
  socket or start a process; tests, the E2E run and the hidden ``--connector-mock`` flag use them.

:func:`real_transport` and :func:`real_runner` are the only constructors of the real ones. The test suite sets
:data:`REAL_GUARD` to a function that raises, so no test can reach a real system by mistake.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Protocol, Sequence, Tuple, Union

MAX_BODY = 1024 * 1024
#: JSON keys whose values are replaced by ``[redacted]`` in :class:`MockTransport` records.
SECRET_KEY_PARTS = ("secret", "password", "token", "authorization", "signature", "credential", "key_value",
                    "api_key", "apikey", "assertion")
REDACTED = "[redacted]"

#: Seam: called by :func:`real_transport` / :func:`real_runner` before building a real one. The test suite installs
#: a function that raises (conftest guard, contract 8.4). None = no extra check.
REAL_GUARD: Optional[Callable[[str], None]] = None


@dataclass(frozen=True)
class HttpResult:
    status: int
    body: bytes
    headers: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.body, (bytes, bytearray)):
            object.__setattr__(self, "body", b"")
        elif len(self.body) > MAX_BODY:
            object.__setattr__(self, "body", bytes(self.body[:MAX_BODY]))


class Transport(Protocol):
    def request(self, method: str, url: str, *, headers: Mapping[str, str], body: Optional[bytes],
                timeout: float) -> HttpResult: ...


class Runner(Protocol):
    def __call__(self, argv: List[str], *, stdin: Optional[bytes], timeout: float) -> Tuple[int, str, str]: ...


@dataclass(frozen=True)
class Step:
    """One request (``kind == "http"``) or one argv run (``kind == "argv"``) that a connector module builds.

    ``path`` is the path TEMPLATE with placeholders (recorded as evidence; identifiers stay in the approved plan).
    ``auth`` names how :class:`axoltek.alerting.executor.ConnectorExecutor` signs the request with a vault secret
    (``graph`` / ``defender`` bearer token, ``sigv4``, ``basic``, ``hmac``, ``token_request``) or None. ``name``
    is a short fixed label the module's ``parse`` uses to find the answer. ``tool`` is the program an argv step
    needs (``powershell``, ``ssh``, ``ssh-keyscan``); argv[0] is filled in by the executor."""

    kind: str
    name: str
    method: str = ""
    url: str = ""
    host: str = ""
    path: str = ""
    body: Optional[bytes] = None
    body_keys: Tuple[str, ...] = ()
    content_type: str = ""
    auth: Optional[str] = None
    argv: Tuple[str, ...] = ()
    tool: str = ""
    template: str = ""
    accept_status: Tuple[int, ...] = ()
    changes: bool = False

    def request_evidence(self) -> Dict[str, Any]:
        if self.kind == "http":
            return {"method": self.method, "host": self.host, "path": self.path}
        return {"method": "RUN", "host": self.host or "this-computer", "path": self.template}


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def status_of(res: Any) -> int:
    """HTTP status of a result (0 when it is not an :class:`HttpResult`)."""
    try:
        return int(getattr(res, "status", 0) or 0)
    except (TypeError, ValueError):
        return 0


def json_body(res: Any, *, max_bytes: int = MAX_BODY) -> Any:
    """Parsed JSON body of a result, or None (missing, too large, not JSON). Never raises."""
    try:
        body = bytes(getattr(res, "body", b"") or b"")
        if not body or len(body) > max_bytes:
            return None
        return json.loads(body.decode("utf-8"))
    except Exception:
        return None


def rc_out(res: Any) -> Tuple[int, str]:
    """``(rc, stdout)`` of an argv result (``(-1, "")`` when it is not one)."""
    if isinstance(res, tuple) and len(res) >= 2:
        try:
            return int(res[0]), str(res[1])
        except (TypeError, ValueError):
            return -1, ""
    return -1, ""


def sha256_json(obj: Any) -> str:
    return _sha(json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8"))


def _scrub(obj: Any, depth: int = 0) -> Any:
    if depth > 8:
        return REDACTED
    if isinstance(obj, Mapping):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            if any(p in ks.lower() for p in SECRET_KEY_PARTS):
                out[ks] = REDACTED
            else:
                out[ks] = _scrub(v, depth + 1)
        return out
    if isinstance(obj, list):
        return [_scrub(x, depth + 1) for x in obj[:200]]
    return obj


def _parse_body(body: Optional[bytes]) -> Any:
    if not body:
        return None
    try:
        return _scrub(json.loads(body.decode("utf-8")))
    except Exception:
        pass
    try:
        from urllib.parse import parse_qsl
        pairs = parse_qsl(body.decode("ascii"), keep_blank_values=True, strict_parsing=True)
        return _scrub({k: v for k, v in pairs})
    except Exception:
        return None


class MockTransport:
    """Scripted transport. ``routes`` maps ``(METHOD, url_prefix_or_exact)`` to an answer: an :class:`HttpResult`,
    a ``(status, json_or_bytes)`` tuple, a list of those (answered in order, the last one repeats), a callable
    ``(method, url, headers, body) -> answer``, or an exception instance (raised). Unknown routes answer 404.

    Every call is recorded in :attr:`calls` as ``{"method", "url", "header_names", "header_sha256", "body_sha256",
    "json"}``: header VALUES are only kept as SHA-256 and secret-looking JSON / form keys are replaced, so a test
    can scan the records without ever holding a secret. Never opens a socket."""

    def __init__(self, routes: Optional[Mapping[Tuple[str, str], Any]] = None):
        self.routes: Dict[Tuple[str, str], Any] = dict(routes or {})
        self.calls: List[Dict[str, Any]] = []
        self.cache_key = "mock-" + secrets.token_hex(8)
        self._seen: Dict[Tuple[str, str], int] = {}

    def _route(self, method: str, url: str) -> Tuple[Optional[Tuple[str, str]], Any]:
        exact = (method, url)
        if exact in self.routes:
            return exact, self.routes[exact]
        best: Optional[Tuple[str, str]] = None
        for key in self.routes:
            m, prefix = key
            if m == method and url.startswith(prefix) and (best is None or len(prefix) > len(best[1])):
                best = key
        return best, (self.routes[best] if best is not None else None)

    @staticmethod
    def _to_result(ans: Any) -> HttpResult:
        if isinstance(ans, HttpResult):
            return ans
        if isinstance(ans, tuple) and len(ans) >= 2:
            status, payload = ans[0], ans[1]
            hdrs = dict(ans[2]) if len(ans) > 2 and isinstance(ans[2], Mapping) else {}
            if isinstance(payload, (bytes, bytearray)):
                return HttpResult(int(status), bytes(payload), hdrs)
            if payload is None:
                return HttpResult(int(status), b"", hdrs)
            hdrs.setdefault("Content-Type", "application/json")
            return HttpResult(int(status), json.dumps(payload).encode("utf-8"), hdrs)
        return HttpResult(404, b"", {})

    def request(self, method: str, url: str, *, headers: Mapping[str, str], body: Optional[bytes],
                timeout: float) -> HttpResult:
        method = str(method).upper()
        self.calls.append({"method": method, "url": str(url),
                           "header_names": sorted(str(k) for k in (headers or {})),
                           "header_sha256": {str(k): _sha(str(v).encode("utf-8")) for k, v in (headers or {}).items()},
                           "body_sha256": _sha(body or b""), "json": _parse_body(body)})
        key, ans = self._route(method, str(url))
        if callable(ans) and not isinstance(ans, (HttpResult, tuple, list)):
            ans = ans(method, str(url), dict(headers or {}), body)
        if isinstance(ans, list):
            i = self._seen.get(key, 0) if key is not None else 0
            if key is not None:
                self._seen[key] = i + 1
            ans = ans[min(i, len(ans) - 1)] if ans else None
        if isinstance(ans, BaseException):
            raise ans
        return self._to_result(ans)

    def change_calls(self) -> List[Dict[str, Any]]:
        """Recorded calls that could change a remote system: every method except GET, minus the token request and
        the read-only POST actions (AWS ``List*`` / ``Get*``, VPN / webhook ``status`` / ``ping``)."""
        out = []
        for c in self.calls:
            if c["method"] == "GET" or "/oauth2/v2.0/token" in c["url"]:
                continue
            j = c.get("json") if isinstance(c.get("json"), dict) else {}
            if str(j.get("Action", "")).startswith(("List", "Get")) or j.get("action") in ("status", "ping"):
                continue
            out.append(c)
        return out


class MockRunner:
    """Scripted runner. ``script`` maps a substring of the joined argv to ``(rc, stdout, stderr)`` (the longest
    matching key wins; a list answers in order, the last one repeats; a callable gets the argv). Unknown commands
    answer ``(1, "", "not scripted")``. Records every argv in :attr:`calls`. Never starts a process."""

    def __init__(self, script: Optional[Mapping[str, Any]] = None, *, tool_dir: Optional[Union[str, Path]] = None):
        self.script: Dict[str, Any] = dict(script or {})
        self.calls: List[List[str]] = []
        self._seen: Dict[str, int] = {}
        self._tool_dir = Path(tool_dir) if tool_dir else Path(tempfile.gettempdir()) / "axoltek-mock-tools"

    def tool_path(self, tool: str) -> str:
        name = {"powershell": "powershell.exe", "ssh": "ssh.exe", "ssh-keyscan": "ssh-keyscan.exe"}.get(tool, tool)
        return str(self._tool_dir / name)

    def __call__(self, argv: List[str], *, stdin: Optional[bytes] = None, timeout: float = 60.0) -> Tuple[int, str, str]:
        argv = [str(a) for a in argv]
        self.calls.append(list(argv))
        joined = " ".join(argv)
        best: Optional[str] = None
        for k in self.script:
            if k in joined and (best is None or len(k) > len(best)):
                best = k
        if best is None:
            return 1, "", "not scripted"
        ans = self.script[best]
        if callable(ans):
            ans = ans(list(argv))
        if isinstance(ans, list):
            i = self._seen.get(best, 0)
            self._seen[best] = i + 1
            ans = ans[min(i, len(ans) - 1)] if ans else (1, "", "")
        rc, out, err = ans
        return int(rc), str(out), str(err)


# ------------------------------------------------------------------------------------------ real ones ---
def _guard(what: str) -> None:
    if REAL_GUARD is not None:
        REAL_GUARD(what)


def real_transport(eng: Union[str, Path], *, ca_pem: Optional[str] = None,
                   allowed_hosts: Optional[Sequence[str]] = None):
    """The pinned HTTPS transport for one engagement: its allow-list is ``scope.activeDefence.connectorHosts``
    (``allowed_hosts`` narrows it further, never widens it). Refused under the test suite (:data:`REAL_GUARD`)."""
    _guard("transport")
    from axoltek.alerting.connectors.http_pinned import PinnedHttpsTransport, scope_hosts
    hosts = scope_hosts(eng)
    if allowed_hosts is not None:
        wanted = {str(h).strip().lower() for h in allowed_hosts}
        hosts = [h for h in hosts if h in wanted]
    return PinnedHttpsTransport(allowed_hosts=hosts, ca_pem=ca_pem)


_ENV_KEEP = ("SYSTEMROOT", "SystemRoot", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP", "USERPROFILE",
             "USERNAME", "USERDOMAIN", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA",
             "PSModulePath", "SSH_AUTH_SOCK", "HOME", "LANG")


def minimal_env(environ: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    """A small allow-listed environment for a child process; no ``AXOLTEK_*`` variable is ever passed on."""
    src = os.environ if environ is None else environ
    out: Dict[str, str] = {}
    for k in _ENV_KEEP:
        v = src.get(k)
        if isinstance(v, str) and v and not k.upper().startswith("AXOLTEK_"):
            out[k] = v
    sysroot = out.get("SYSTEMROOT") or out.get("SystemRoot")
    if sysroot:
        out["PATH"] = os.pathsep.join([os.path.join(sysroot, "System32"),
                                       os.path.join(sysroot, "System32", "WindowsPowerShell", "v1.0"),
                                       os.path.join(sysroot, "System32", "OpenSSH")])
    return out


class _SubprocessRunner:
    """``subprocess.run`` with ``shell=False``, an argv list, no console window and :func:`minimal_env`."""

    def tool_path(self, tool: str) -> Optional[str]:
        if tool == "powershell":
            root = os.environ.get("SYSTEMROOT") or os.environ.get("SystemRoot") or r"C:\Windows"
            p = os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
            return p if os.path.isfile(p) else None
        if tool in ("ssh", "ssh-keyscan"):
            from axoltek.patch import ssh_exec
            return ssh_exec.find_ssh_client(tool=tool)
        return None

    def __call__(self, argv: List[str], *, stdin: Optional[bytes] = None, timeout: float = 60.0) -> Tuple[int, str, str]:
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            raise ValueError("argv must be a non-empty list of strings")
        if any("\x00" in a for a in argv):
            raise ValueError("NUL in argv")
        kw: Dict[str, Any] = {}
        if os.name == "nt":
            kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        try:
            cp = subprocess.run(argv, shell=False, input=stdin, capture_output=True, timeout=float(timeout),
                                env=minimal_env(), check=False, **kw)
        except subprocess.TimeoutExpired:
            return 124, "", "timeout"
        except OSError:
            return 127, "", "could not start"
        return (cp.returncode, cp.stdout.decode("utf-8", "replace")[:MAX_BODY],
                cp.stderr.decode("utf-8", "replace")[:65536])


def real_runner() -> Runner:
    """The real argv runner (refused under the test suite, :data:`REAL_GUARD`)."""
    _guard("runner")
    return _SubprocessRunner()


__all__ = ["HttpResult", "Transport", "Runner", "Step", "MockTransport", "MockRunner", "real_transport",
           "real_runner", "minimal_env", "REAL_GUARD", "MAX_BODY"]
