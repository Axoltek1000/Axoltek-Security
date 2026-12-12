# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""The guard's scope rules for every swarm step that contacts a device (GUARD-03 parity).

The swarm's own read-only probes (banner, certificate, web headers) do not go through
``Invoke-SafeScan.ps1``, so the same rules the guard enforces are re-checked here before each one, on a
freshly read ``scope.json`` (a long run can cross ``window.end`` or enter a blackout):

* the engagement retention date (``retention.json`` ``destroyBy``) has not passed;
* the mandatory testing window is open and no blackout is active;
* the address is in scope and not excluded by address, range, host NAME or ``*.`` wildcard
  (``outOfScope`` names are matched against the device's host name and also resolved, as the guard
  does; a name that cannot be resolved fails closed, except the guard's documented placeholders);
* a malformed ``outOfScope`` entry fails closed, as in the guard.

Everything returns a ``swarm.refuse.*`` suffix (or None). Nothing here contacts a device; the only
lookup is the DNS resolution of excluded host names, behind an injectable resolver.
"""

from __future__ import annotations

import datetime as _dt
import ipaddress
import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*$")
_IP_LIKE_RE = re.compile(r"^[0-9xX.:/]+$")
# Unresolvable placeholder names the guard also ignores (Invoke-SafeScan.ps1, outOfScope step 1b).
_PLACEHOLDER_RE = re.compile(r"example\.(com|org|net|co\.nz)|company-example", re.IGNORECASE)

Resolver = Callable[[str], List[str]]


def load_scope(eng: Union[str, Path]) -> Dict[str, Any]:
    from axoltek.safety.cred_gate import load_scope as _load
    return _load(eng)


def run_issue(eng: Union[str, Path], *, now: Optional[_dt.datetime] = None,
              today: Optional[_dt.date] = None) -> Optional[str]:
    """Engagement-wide rules (no address): ``retention_ended`` / ``outside_window`` / ``out_of_scope``
    (scope unreadable), or None."""
    from axoltek.safety.cred_gate import retention_issue, window_issue
    scope = load_scope(eng)
    if not scope:
        return "out_of_scope"
    try:
        if retention_issue(eng, today):
            return "retention_ended"
    except Exception:
        return "retention_ended"
    try:
        if window_issue(scope, now):
            return "outside_window"
    except Exception:
        return "outside_window"
    return None


def split_exclusions(scope: Dict[str, Any]) -> Tuple[List[str], List[str], List[str], bool]:
    """(ip/cidr entries, exact names, wildcard suffixes, malformed). Same classes as the guard."""
    nets: List[str] = []
    names: List[str] = []
    wild: List[str] = []
    bad = False
    for ox in (scope.get("outOfScope") or []) if isinstance(scope, dict) else []:
        s = str(ox or "").strip()
        if not s:
            continue
        if ":" in s and not s.startswith("*."):
            continue                      # IPv6 entries: IPv6 targets are always refused anyway
        try:
            ipaddress.IPv4Network(s, strict=False)
            nets.append(s)
            continue
        except ValueError:
            pass
        if "/" in s or _IP_LIKE_RE.match(s):
            bad = True                    # IP-like but not canonical: would never match -> fail closed
            continue
        if s.startswith("*.") and _HOSTNAME_RE.match(s[2:]):
            wild.append(s[2:].lower().rstrip("."))
            continue
        if _HOSTNAME_RE.match(s):
            names.append(s.lower().rstrip("."))
            continue
        bad = True
    return nets, names, wild, bad


def name_excluded(hostname: Optional[str], names: List[str], wild: List[str]) -> bool:
    h = str(hostname or "").strip().lower().rstrip(".")
    if not h:
        return False
    if h in names:
        return True
    return any(h == w or h.endswith("." + w) for w in wild)


class ScopeGate:
    """One per run: caches the resolution of excluded host names (a run is short)."""

    def __init__(self, eng: Union[str, Path], *, now_fn: Optional[Callable[[], _dt.datetime]] = None,
                 today_fn: Optional[Callable[[], _dt.date]] = None, resolver: Optional[Resolver] = None):
        self.eng = Path(eng)
        self._now_fn = now_fn or (lambda: _dt.datetime.now(_dt.timezone.utc))
        self._today_fn = today_fn
        self._resolver = resolver
        self._resolved: Dict[str, Optional[List[str]]] = {}

    def now(self) -> _dt.datetime:
        return self._now_fn()

    def run_issue(self) -> Optional[str]:
        return run_issue(self.eng, now=self.now(), today=self._today_fn() if self._today_fn else None)

    def _resolve(self, name: str) -> Optional[List[str]]:
        if name not in self._resolved:
            res = self._resolver
            if res is None:
                from axoltek.safety.cred_gate import default_resolver as res
            try:
                self._resolved[name] = [str(a) for a in (res(name) or [])]
            except Exception:
                self._resolved[name] = None
        return self._resolved[name]

    def device_issue(self, ip: str, hostname: Optional[str] = None) -> Optional[str]:
        """None when ``ip`` may be contacted now; else a ``swarm.refuse.*`` suffix. Fails closed."""
        try:
            why = self.run_issue()
            if why:
                return why
            from axoltek.safety.cred_gate import ip_in_scope
            scope = load_scope(self.eng)
            try:
                addr = str(ipaddress.IPv4Address(str(ip)))
            except ValueError:
                return "out_of_scope"
            if not ip_in_scope(addr, scope):
                return "out_of_scope"
            _nets, names, wild, bad = split_exclusions(scope)
            if bad:
                return "out_of_scope"
            if name_excluded(hostname, names, wild):
                return "out_of_scope"
            for n in names:
                got = self._resolve(n)
                if got is None:
                    if _PLACEHOLDER_RE.search(n):
                        continue
                    return "out_of_scope"     # cannot prove the device is not that host
                if addr in got:
                    return "out_of_scope"
            return None
        except Exception:
            return "out_of_scope"
