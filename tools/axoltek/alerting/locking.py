# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Cross-process exclusive locks for the alerting state files.

``serve`` (with its background sweeper) and the CLI commands (``sweep``, ``confirm-removal``,
``provision-device``, ``test-notify``) run in separate processes against the same engagement, so an
in-process ``threading`` lock is not enough for the load-modify-save of ``blocks.json``, the
approval token/package files or the tail-read + append of the hash-chained audit log.

``xlock(path)`` takes an OS-level exclusive lock on a sibling ``<path>.lock`` file:
``msvcrt.locking`` on Windows, ``fcntl.flock`` elsewhere. The OS releases it if the process dies,
so there is no stale-lock reclamation (and no risk of stealing a lock held by a slow command).
Within one process the lock is re-entrant per thread (an ``RLock`` guards the OS lock), so a holder
may call helpers that take the same lock again.
"""

from __future__ import annotations

import os
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Dict, Iterator, List, Union

PathLike = Union[str, Path]
DEFAULT_TIMEOUT = 180.0

if os.name == "nt":  # pragma: no cover - platform branch
    import msvcrt

    def _os_try_lock(fd: int) -> bool:
        os.lseek(fd, 0, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            return True
        except OSError:
            return False

    def _os_unlock(fd: int) -> None:
        os.lseek(fd, 0, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
else:  # pragma: no cover - platform branch
    import fcntl

    def _os_try_lock(fd: int) -> bool:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            return False

    def _os_unlock(fd: int) -> None:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass


class _State:
    __slots__ = ("rlock", "depth", "fd")

    def __init__(self) -> None:
        self.rlock = threading.RLock()
        self.depth = 0
        self.fd = -1


_STATES: Dict[str, _State] = {}
_GUARD = threading.Lock()


def lock_path_for(path: PathLike) -> Path:
    p = Path(path)
    return p.with_name(p.name + ".lock")


def _state(lock_file: Path) -> _State:
    key = os.path.normcase(str(lock_file.resolve()))
    with _GUARD:
        st = _STATES.get(key)
        if st is None:
            st = _STATES[key] = _State()
        return st


class LockTimeout(TimeoutError):
    pass


@contextmanager
def xlock(path: PathLike, *, timeout: float = DEFAULT_TIMEOUT) -> Iterator[None]:
    """Exclusive cross-process lock guarding ``path`` (the lock file is ``<path>.lock``)."""
    lock_file = lock_path_for(path)
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    st = _state(lock_file)
    deadline = time.monotonic() + timeout
    if not st.rlock.acquire(timeout=max(0.0, timeout)):
        raise LockTimeout(f"could not lock {lock_file.name} within {timeout}s")
    try:
        if st.depth == 0:
            fd = os.open(str(lock_file), os.O_RDWR | os.O_CREAT, 0o600)
            delay = 0.005
            while not _os_try_lock(fd):
                if time.monotonic() >= deadline:
                    os.close(fd)
                    raise LockTimeout(f"could not lock {lock_file.name} within {timeout}s")
                time.sleep(delay)
                delay = min(delay * 2, 0.1)
            st.fd = fd
        st.depth += 1
    except BaseException:
        st.rlock.release()
        raise
    try:
        yield
    finally:
        st.depth -= 1
        if st.depth == 0:
            fd, st.fd = st.fd, -1
            _os_unlock(fd)
            try:
                os.close(fd)
            except OSError:
                pass
        st.rlock.release()


def held_paths() -> List[str]:
    """Diagnostics/tests: lock files this process currently holds."""
    with _GUARD:
        return [k for k, st in _STATES.items() if st.depth > 0]
