# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""One Conductor per engagement: ``<engagement>/swarm/run.lock``.

A :class:`guard.lock.FileLock` whose body is ``{"pid": int, "run_id": str, "started_at": ts}``. A lock
left behind by a run that crashed is taken over only when its process is gone (checked read-only with
:func:`pid_alive`), or when its body cannot be read and the file is older than ``stale_age`` seconds.
A live run's lock is never taken over, however long the run takes.
"""

from __future__ import annotations

import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Union

from axoltek.guard.lock import FileLock


def pid_alive(pid: Any) -> bool:
    """Read-only check whether a process id still runs. Unknown -> True (fail safe: keep the lock)."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    if pid == os.getpid():
        return True
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.OpenProcess.restype = wintypes.HANDLE
            kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
            handle = kernel32.OpenProcess(0x1000, False, pid)   # PROCESS_QUERY_LIMITED_INFORMATION
            if not handle:
                return ctypes.get_last_error() == 5             # access denied: it exists
            try:
                code = wintypes.DWORD()
                if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                    return True
                return code.value == 259                         # STILL_ACTIVE
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return True
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return True


def read_lock(path: Union[str, Path]) -> Optional[Dict[str, Any]]:
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else None
    except Exception:
        return None


class RunLock(FileLock):
    """Exclusive per-engagement run lock with a JSON body and crash recovery."""

    def __init__(self, lock_path: Union[str, Path], run_id: str, *, timeout: float = 0.5,
                 stale_age: float = 120.0, alive: Optional[Callable[[Any], bool]] = None):
        super().__init__(lock_path, timeout=timeout, stale_age=stale_age)
        self.run_id = run_id
        self._alive = alive or pid_alive
        self.holder: Optional[Dict[str, Any]] = None

    def _is_stale(self) -> bool:
        body = read_lock(self.lock_path)
        self.holder = body
        if body is None:
            try:
                return time.time() - self.lock_path.stat().st_mtime > self.stale_age
            except OSError:
                return False
        return not self._alive(body.get("pid"))

    def acquire(self) -> bool:
        start = time.time()
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps({"pid": os.getpid(), "run_id": self.run_id,
                              "started_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}).encode("utf-8")
        while True:
            try:
                self.fd = os.open(str(self.lock_path), os.O_CREAT | os.O_EXCL | os.O_RDWR)
                os.write(self.fd, payload)
                os.close(self.fd)
                self.fd = None
                self._acquired = True
                return True
            except FileExistsError:
                if self._is_stale():
                    try:
                        self.lock_path.unlink()
                        continue
                    except OSError:
                        pass
                if time.time() - start >= self.timeout:
                    return False
                time.sleep(self.retry_delay)

    def release(self) -> None:
        if not self._acquired:
            return
        body = read_lock(self.lock_path)
        if body and body.get("pid") == os.getpid() and body.get("run_id") == self.run_id:
            try:
                self.lock_path.unlink()
            except OSError:
                pass
        self._acquired = False
