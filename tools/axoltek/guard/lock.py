# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Cross-Process File Locking & Atomic JSON Operations (Phase P3 / K2).

Design notes:
  - Eliminates race conditions between PowerShell runner child processes and
    Python servers on shared files (scope-proposals.json, broker-counters.json, ai-decisions.jsonl).
  - Cross-platform atomic file creation with PID tracking and stale lock reclamation.
  - Safe atomic JSON writes using unique PID/nonce temp files and os.replace.
"""

from __future__ import annotations

import json
import os
import random
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional, Union


class FileLock:
    """Inter-process advisory lock using exclusive file creation."""

    def __init__(
        self,
        lock_path: Union[str, Path],
        timeout: float = 10.0,
        stale_age: float = 60.0,
        retry_delay: float = 0.05
    ):
        self.lock_path = Path(lock_path)
        self.timeout = timeout
        self.stale_age = stale_age
        self.retry_delay = retry_delay
        self.fd: Optional[int] = None
        self._acquired = False

    def acquire(self) -> bool:
        start = time.time()
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        my_payload = f"{os.getpid()}:{time.time():.4f}\n".encode("utf-8")

        while True:
            try:
                # O_CREAT | O_EXCL is atomic across Windows and POSIX
                self.fd = os.open(
                    str(self.lock_path),
                    os.O_CREAT | os.O_EXCL | os.O_RDWR
                )
                os.write(self.fd, my_payload)
                self._acquired = True
                return True
            except FileExistsError:
                # Check for stale lock
                try:
                    mtime = self.lock_path.stat().st_mtime
                    if time.time() - mtime > self.stale_age:
                        # Stale lock: attempt clean recovery
                        try:
                            self.lock_path.unlink(missing_ok=True)
                            continue
                        except OSError:
                            pass
                except OSError:
                    pass

                if time.time() - start >= self.timeout:
                    return False
                time.sleep(self.retry_delay)

    def release(self) -> None:
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = None

        if self._acquired:
            try:
                # Verify we own the lock before unlinking
                if self.lock_path.exists():
                    try:
                        content = self.lock_path.read_text(encoding="utf-8").strip()
                        if content.startswith(str(os.getpid())):
                            self.lock_path.unlink(missing_ok=True)
                    except OSError:
                        self.lock_path.unlink(missing_ok=True)
            except OSError:
                pass
            self._acquired = False

    def __enter__(self) -> FileLock:
        if not self.acquire():
            raise TimeoutError(f"Could not acquire lock on {self.lock_path} within {self.timeout}s")
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.release()


def atomic_write_json(target_path: Union[str, Path], data: Any, indent: int = 2) -> Path:
    """Safely and atomically serialize JSON to disk via replace."""
    target = Path(target_path)
    target.parent.mkdir(parents=True, exist_ok=True)

    nonce = f"{os.getpid()}-{random.randint(1000, 9999)}"
    tmp = target.with_name(f"{target.name}.tmp-{nonce}")

    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=indent)
        f.flush()
        os.fsync(f.fileno())

    from axoltek.swarm.stateio import replace_retry         # Windows: a reader holding the file open for a moment
    try:
        replace_retry(tmp, target)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    return target


def read_json_locked(
    file_path: Union[str, Path],
    default: Optional[Any] = None,
    timeout: float = 5.0
) -> Any:
    """Read JSON document while holding an inter-process read lock."""
    p = Path(file_path)
    if not p.exists():
        return default

    lock_file = p.with_name(f"{p.name}.lock")
    with FileLock(lock_file, timeout=timeout):
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            return default


def update_json_locked(
    file_path: Union[str, Path],
    update_fn,
    default: Optional[Any] = None,
    timeout: float = 10.0
) -> Any:
    """Atomically read, modify via callback, and save JSON while holding file lock."""
    p = Path(file_path)
    lock_file = p.with_name(f"{p.name}.lock")

    with FileLock(lock_file, timeout=timeout):
        current = default
        if p.exists():
            try:
                current = json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                current = default

        updated = update_fn(current)
        atomic_write_json(p, updated)
        return updated

