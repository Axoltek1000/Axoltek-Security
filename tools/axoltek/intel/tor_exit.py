# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Tor Exit Node Identifier.

Design notes:
  - Ingests offline Tor exit list.
  - Identifies client connections routing directly to Tor exit relays.
  - Tor exit hits establish a non-downgradable threat floor.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional, Set, Union


class TorExitNodes:
    """Offline lookup engine for Tor Exit Node IP addresses."""

    def __init__(self, exit_ips: Optional[Set[str]] = None):
        self._exit_ips: Set[str] = exit_ips or set()

    @classmethod
    def from_file(cls, path: Union[str, Path]) -> TorExitNodes:
        p = Path(path)
        if not p.exists():
            return cls()
        try:
            lines = p.read_text(encoding="utf-8").splitlines()
            return cls.from_lines(lines)
        except Exception:
            return cls()

    @classmethod
    def from_lines(cls, lines: list[str]) -> TorExitNodes:
        ips: Set[str] = set()
        for ln in lines:
            clean = ln.strip()
            if not clean or clean.startswith("#"):
                continue
            # If line has exit node format "ExitNode <ip>" or just "<ip>"
            parts = clean.split()
            candidate = parts[-1] if parts else ""
            if candidate:
                ips.add(candidate)
        return cls(ips)

    def is_exit_node(self, ip: str) -> bool:
        clean = (ip or "").strip()
        return clean in self._exit_ips

    @property
    def count(self) -> int:
        return len(self._exit_ips)

