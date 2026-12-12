# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""The Warden: the swarm's safety officer. Pure code, no model, it can only say no.

* A small watcher thread checks the STOP flags every 0.25 s and sets the shared ``halt`` event, so a
  running step is abandoned and nothing new is dispatched within 2 s of STOP being pressed. The same
  thread writes the heartbeat into ``status.json`` every 2 s.
* :meth:`Warden.check` is asked before every action. In order: the action must be in the fixed
  registry; STOP must not be set; the tier is computed by code (it can only go up); a network action
  needs an IPv4 device from the inventory that is inside the signed scope, passes the guard's scope
  rules on a fresh scope.json (testing window, blackouts, retention date, host-name exclusions; see
  scope_gate.py) and is owned (fail closed); a recommendation-only idea is never dispatched, so it
  skips the device checks and is written down for a person; a
  quarantined device, a never-touch device, Tier 2 and Tier 3 all become recommendations for a person
  (Wave 1 runs Tier 1 only, and no signed Tier-2 policy is ever used here).
* A circuit breaker stops the run after 3 failures in a row (errors or gate refusals).
"""

from __future__ import annotations

import ipaddress
import threading
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

from axoltek.swarm import actions
from axoltek.swarm.control import is_paused, stop_requested

POLL_S = 0.25
HEARTBEAT_S = 2.0
BREAKER_LIMIT = 3


@dataclass
class GateDecision:
    allow: bool                 # True: may run automatically now (Tier 1, all checks passed)
    status: str                 # "ALLOW" | "RECOMMENDED" | "REFUSED"
    reason: str                 # swarm.refuse.* suffix ("" when allowed)
    tier: int


class Warden:
    def __init__(self, engagement_dir, broker: Any, *, no_network: bool = False,
                 is_quarantined: Optional[Callable[[str], bool]] = None,
                 ownership_check: Optional[Callable[[str], bool]] = None,
                 heartbeat: Optional[Callable[[], None]] = None,
                 poll_s: float = POLL_S, heartbeat_s: float = HEARTBEAT_S,
                 scope_gate: Any = None, run_id: Optional[str] = None,
                 run_started_at: Optional[float] = None):
        self.engagement_dir = engagement_dir
        self.scope_gate = scope_gate
        self.run_id = run_id
        self.run_started_at = run_started_at
        self.broker = broker
        self.no_network = no_network
        self._is_quarantined = is_quarantined or (lambda ip: False)
        self._ownership_check = ownership_check
        self._heartbeat = heartbeat
        self.poll_s = poll_s
        self.heartbeat_s = heartbeat_s
        self.halt = threading.Event()
        self._done = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.failures_in_row = 0
        self.stop_seen_at: Optional[float] = None

    # -- watcher thread ----------------------------------------------------------------------------
    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._watch, name="swarm-warden", daemon=True)
        self._thread.start()

    def _watch(self) -> None:
        import time
        last_beat = 0.0
        while not self._done.is_set():
            self.poll_stop()
            now = time.monotonic()
            if self._heartbeat and now - last_beat >= self.heartbeat_s:
                last_beat = now
                try:
                    self._heartbeat()
                except Exception:
                    pass
            self._done.wait(self.poll_s)

    def poll_stop(self) -> bool:
        if not self.halt.is_set():
            try:
                hit = stop_requested(self.engagement_dir)
            except Exception:
                hit = True
            if hit:
                import time
                self.stop_seen_at = time.monotonic()
                self.halt.set()
        return self.halt.is_set()

    def paused(self) -> bool:
        """A PAUSE for THIS run (a leftover PAUSE from an earlier run is ignored, see control.py)."""
        return is_paused(self.engagement_dir, run_id=self.run_id, since=self.run_started_at)

    def shutdown(self) -> None:
        self._done.set()
        t = self._thread
        if t is not None:
            t.join(2.0)
        self._thread = None

    # -- circuit breaker ---------------------------------------------------------------------------
    def note_failure(self) -> bool:
        """Count one error / gate refusal. True when the breaker trips."""
        self.failures_in_row += 1
        return self.failures_in_row >= BREAKER_LIMIT

    def note_success(self) -> None:
        self.failures_in_row = 0

    # -- the gate ----------------------------------------------------------------------------------
    def _owned(self, ip: str) -> bool:
        if self._ownership_check is not None:
            try:
                return bool(self._ownership_check(ip))
            except Exception:
                return False
        try:
            import json
            from pathlib import Path
            from axoltek.ownership.verify import check_target, load_cache
            try:
                scope = json.loads((Path(self.engagement_dir) / "scope.json").read_text(encoding="utf-8-sig"))
            except Exception:
                scope = {}
            cache = load_cache(Path(self.engagement_dir))
            # IPv4 literals only reach here; the resolver returns nothing (no DNS, fail closed).
            return bool(check_target(ip, scope, cache, tier=1, address_resolver=lambda _n: []).ok)
        except Exception:
            return False

    def device_issue(self, ip: str, hostname: Optional[str] = None) -> Optional[str]:
        """The guard's scope rules on a fresh scope.json (window, blackouts, retention, host-name
        exclusions). Fails closed when no scope gate was given."""
        if self.scope_gate is None:
            return "out_of_scope"
        try:
            return self.scope_gate.device_issue(ip, hostname)
        except Exception:
            return "out_of_scope"

    def check(self, action_id: Any, asset_ip: Optional[str], *, inventory_ips: Optional[set] = None,
              never_touch: bool = False, hostname: Optional[str] = None,
              recommend_only: bool = False) -> GateDecision:
        if not isinstance(action_id, str) or action_id not in actions.REGISTRY:
            return GateDecision(False, "REFUSED", "unknown_action", 3)
        spec = actions.REGISTRY[action_id]
        tier = actions.computed_tier(spec, never_touch=never_touch)
        if recommend_only:
            # Nothing is dispatched: a Tier-2/3 idea is only written down for a person, so the device
            # checks do not apply (an asset-less known-exploited fix is still a recommendation).
            tier = max(tier, 2)
            if self.halt.is_set() or self.poll_stop():
                return GateDecision(False, "REFUSED", "stop", tier)
            if tier >= 3:
                return GateDecision(False, "RECOMMENDED",
                                    "never_touch" if never_touch and spec.tier < 3 else "needs_person", tier)
            if asset_ip and self._is_quarantined(str(asset_ip)):
                return GateDecision(False, "RECOMMENDED", "quarantined", tier)
            return GateDecision(False, "RECOMMENDED", "no_signed_policy" if spec.tier == 2 else "needs_person", tier)
        if self.halt.is_set() or self.poll_stop():
            return GateDecision(False, "REFUSED", "stop", tier)
        if spec.network:
            if self.no_network:
                return GateDecision(False, "REFUSED", "no_network", tier)
            try:
                ip = str(ipaddress.IPv4Address(str(asset_ip or "")))
            except ValueError:
                return GateDecision(False, "REFUSED", "out_of_scope", tier)
            if inventory_ips is not None and ip not in inventory_ips:
                return GateDecision(False, "REFUSED", "out_of_scope", tier)
            if self.broker is None or not self.broker.is_ip_in_scope(ip):
                return GateDecision(False, "REFUSED", "out_of_scope", tier)
            why = self.device_issue(ip, hostname)
            if why:
                return GateDecision(False, "REFUSED", why, tier)
            if not self._owned(ip):
                return GateDecision(False, "REFUSED", "not_owned", tier)
            if self._is_quarantined(ip):
                return GateDecision(False, "RECOMMENDED", "quarantined", tier)
        if tier >= 3:
            return GateDecision(False, "RECOMMENDED", "never_touch" if never_touch and spec.tier < 3 else "needs_person", tier)
        if tier == 2:
            return GateDecision(False, "RECOMMENDED", "no_signed_policy", tier)
        return GateDecision(True, "ALLOW", "", tier)


def never_touch_asset(host: Optional[Dict[str, Any]]) -> bool:
    """True when the inventory entry is a never-touch device (explicit flag or detected class)."""
    if not host:
        return False
    try:
        from axoltek.safety.never_touch import classify
        return bool(classify(host))
    except Exception:
        return True                 # cannot decide -> treat as never-touch (fail closed)


def inventory_ip_set(hosts: List[Dict[str, Any]]) -> set:
    out = set()
    for h in hosts:
        try:
            out.add(str(ipaddress.IPv4Address(str(h.get("ip", "")))))
        except ValueError:
            continue
    return out
