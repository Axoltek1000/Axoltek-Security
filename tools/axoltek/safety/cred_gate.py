# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Shared gate for every credentialed (authenticated) collector: Windows WinRM and Linux SSH.

Credentialed collectors do not go through Invoke-SafeScan, so this module is their guard-equivalent
(GUARD-03 parity): the same testing-window / blackout / STOP / retention / outOfScope rules the guard
enforces, plus the credentialed-specific rules (Tier 2+, ``credentialedScope.<kind>.authorized is True``,
a valid authorization record that covers the platform and each target [OD-12], and for Linux the SSH
host-key pin integrity [OD-3]). Everything fails CLOSED and nothing here contacts a target.

The helpers (``window_issue`` ... ``ip_in_scope``) were moved here from ``patch/remote_patch.py``, which
re-exports them under the old names. Gate order: docs/CREDENTIALED-DEPTH-DESIGN.md section 5.1.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import ipaddress
import json
import re
import socket
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Set, Tuple, Union

from axoltek.safety import authorization as _auth
from axoltek.safety.authorization import message as _msg

KINDS = ("domain", "linux")
PLATFORM_FOR_KIND = {"domain": "windows", "linux": "linux"}   # kind -> authorization.credentialed key
KIND_LABEL = {"domain": "Windows", "linux": "Linux"}           # kind -> word used in user-facing reasons
PINS_REL = "credentialed/ssh-host-keys.json"
PINS_MANIFEST_KIND = "ssh_hostkey_pins"

_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_INSTANT_RE = _auth.INSTANT_RE


def _instant(v: Any) -> Optional[_dt.datetime]:
    return _auth.parse_instant(v)


def load_scope(engagement_dir: Union[str, Path]) -> Dict[str, Any]:
    """scope.json as a dict (utf-8-sig); {} when missing, unreadable or not a JSON object."""
    try:
        data = json.loads((Path(engagement_dir) / "scope.json").read_text(encoding="utf-8-sig"))
    except Exception:  # noqa: BLE001
        return {}
    return data if isinstance(data, dict) else {}


def window_issue(scope: Dict[str, Any], now: Optional[_dt.datetime] = None) -> Optional[str]:
    """None when the testing window is open; otherwise the reason (same rules as the guard)."""
    now = now or _dt.datetime.now(_dt.timezone.utc)
    w = scope.get("window") if isinstance(scope, dict) else None
    # Plain-language reasons (CATALOG cred.gate.window_*); every rule still fails CLOSED.
    if not isinstance(w, dict) or not w.get("start") or not w.get("end"):
        return _msg("cred.gate.window_missing")
    ws, we = _instant(w.get("start")), _instant(w.get("end"))
    if not ws or not we:
        return _msg("cred.gate.window_unparseable")
    if we <= ws:
        return _msg("cred.gate.window_order")
    if now < ws:
        return _msg("cred.gate.window_not_started", start=w.get("start"))
    if now > we:
        return _msg("cred.gate.window_expired", end=w.get("end"))
    for b in w.get("blackouts") or []:
        if not b:
            continue
        bs, be = _instant((b or {}).get("start")), _instant((b or {}).get("end"))
        if not bs or not be:
            return _msg("cred.gate.window_blackout_bad")
        if bs <= now <= be:
            return _msg("cred.gate.window_blackout", start=b.get("start"), end=b.get("end"))
    return None


def stop_issue(eng: Union[str, Path], scope: Dict[str, Any]) -> Optional[str]:
    cands = [Path(eng) / "STOP"]
    sfp = str((scope or {}).get("stopFlagPath") or "").strip()
    if sfp:
        cands.append(Path(sfp))
    for c in cands:
        try:
            if c.exists():
                return f"STOP flag present at {c}"
        except OSError:
            return f"STOP flag path {c} cannot be checked (fail closed)"
    return None


def retention_issue(eng: Union[str, Path], today: Optional[_dt.date] = None) -> Optional[str]:
    p = Path(eng) / "retention.json"
    if not p.exists():
        return None
    try:
        raw = json.loads(p.read_text(encoding="utf-8-sig")).get("destroyBy")
        d = _dt.date.fromisoformat(str(raw).strip())
    except Exception:  # noqa: BLE001
        return "retention.json destroyBy is missing or not a yyyy-MM-dd date (fail closed)"
    if d < (today or _dt.date.today()):
        return f"engagement retention has ended (destroyBy {d.isoformat()}); no further scans are allowed"
    return None


def default_resolver(name: str) -> List[str]:
    out = []
    for fam, _t, _p, _c, sa in socket.getaddrinfo(name, None):
        if fam in (socket.AF_INET, socket.AF_INET6):
            out.append(str(sa[0]))
    return out


def excluded_addresses(scope: Dict[str, Any],
                       resolver: Optional[Callable[[str], List[str]]] = None) -> Tuple[Set[str], List[str]]:
    """(excluded IPs, problems): outOfScope HOSTNAMES are resolved and their addresses excluded,
    as the guard does (SEC-12). A name that cannot be resolved is a problem (caller fails closed)."""
    res = resolver or default_resolver
    ips: Set[str] = set()
    problems: List[str] = []
    for ox in (scope.get("outOfScope") or []):
        oxs = str(ox).strip()
        if not oxs:
            continue
        try:
            ipaddress.ip_network(oxs, strict=False)
            continue  # literal IP / CIDR: handled by ip_in_scope
        except ValueError:
            pass
        if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", oxs):
            continue  # not an address or host name (free-text note); nothing to resolve
        try:
            for a in res(oxs) or []:
                ips.add(str(a))
        except Exception:  # noqa: BLE001
            problems.append(f"outOfScope host '{oxs}' could not be resolved")
    return ips, problems


def ip_in_scope(ip: str, scope: Dict[str, Any], excluded: Optional[Set[str]] = None) -> bool:
    """Re-validate a target IP against scope.json: must be in inScopeHosts or an inScopeCidr, and
    not in outOfScope (literal, CIDR, or the resolved address of an excluded host NAME). Credentialed
    connections do not go through Invoke-SafeScan, so scope is enforced here rather than trusting
    inventory.json (unsigned generated data)."""
    try:
        addr = ipaddress.ip_address(ip)
    except Exception:  # noqa: BLE001
        return False
    if excluded and ip in excluded:
        return False
    hosts = {str(h).strip() for h in (scope.get("inScopeHosts") or [])}
    cidrs = scope.get("inScopeCidrs") or []
    included = ip in hosts
    for c in cidrs:
        try:
            if addr in ipaddress.ip_network(str(c), strict=False):
                included = True
                break
        except Exception:  # noqa: BLE001
            continue
    if not included:
        return False
    for ox in (scope.get("outOfScope") or []):
        oxs = str(ox).strip()
        if ip == oxs:
            return False
        try:
            if addr in ipaddress.ip_network(oxs, strict=False):
                return False
        except Exception:  # noqa: BLE001
            continue
    return True


def sudo_enabled(scope: Dict[str, Any], environ: Optional[Mapping[str, str]] = None) -> bool:
    """sudo double opt-in [OD-3]: scope credentialedScope.linux.sudoAllowed is True AND AXOLTEK_SSH_SUDO=1."""
    import os
    env = os.environ if environ is None else environ
    lin = ((scope or {}).get("credentialedScope") or {}).get("linux") if isinstance(scope, dict) else None
    allowed = isinstance(lin, dict) and lin.get("sudoAllowed") is True
    return bool(allowed and env.get("AXOLTEK_SSH_SUDO") == "1")


def _parse_pins(raw: bytes) -> Dict[str, Dict[str, Any]]:
    """host -> pin entry from the bytes of credentialed/ssh-host-keys.json ({} when unparseable)."""
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except Exception:  # noqa: BLE001
        return {}
    out: Dict[str, Dict[str, Any]] = {}
    for p in (data.get("pins") if isinstance(data, dict) else None) or []:
        if isinstance(p, dict) and isinstance(p.get("host"), str):
            out[p["host"].strip()] = p
    return out


def _load_pins(engagement_dir: Path) -> Dict[str, Dict[str, Any]]:
    """host -> pin entry read from disk ({} when absent or unreadable). NOT used for gating: the gate
    uses the pins it verified and parsed from one read in preflight (see CredentialGate._verified_pins)."""
    try:
        return _parse_pins((engagement_dir / PINS_REL).read_bytes())
    except OSError:
        return {}


def _verified_pins(engagement_dir: Path,
                   scope: Optional[Dict[str, Any]] = None) -> Tuple[Optional[str], Dict[str, Dict[str, Any]]]:
    """(problem, pins) from ONE read of the pin file. The full integrity check
    (``ssh_hostkeys.pins_integrity_issue_bytes``: manifest anchor, signed distributed-slice binding,
    per-pin fingerprints) runs on those exact bytes, and those same bytes are parsed, so the pins used for
    every host are the bytes that passed every check. Missing file = no pins (unless a slice binds pins)."""
    p = engagement_dir / PINS_REL
    try:
        raw: Optional[bytes] = p.read_bytes()
    except FileNotFoundError:
        raw = None
    except OSError:
        return _msg("cred.gate.pins_tampered"), {}
    try:
        from axoltek.patch import ssh_hostkeys  # type: ignore
        fn = getattr(ssh_hostkeys, "pins_integrity_issue_bytes", None)
    except Exception:  # noqa: BLE001
        fn = None
    if callable(fn):
        try:
            why = fn(engagement_dir, raw, scope=scope)
        except Exception:  # noqa: BLE001 - fail closed
            why = _msg("cred.gate.pins_tampered")
    elif raw is None:
        why = None
    else:
        from axoltek.guard.evidence import latest_entry
        ent = latest_entry(engagement_dir, PINS_MANIFEST_KIND)
        why = None if ent and ent.get("sha256") == hashlib.sha256(raw).hexdigest() \
            else _msg("cred.gate.pins_tampered")
    if why:
        return why, {}
    return None, (_parse_pins(raw) if raw is not None else {})


def _pins_integrity_fallback(engagement_dir: Path) -> Optional[str]:
    """Used only when patch/ssh_hostkeys is not importable: the live pin file's sha256 must equal the
    latest anchored ``ssh_hostkey_pins`` manifest entry. Missing pin file = no pins (not an error)."""
    p = engagement_dir / PINS_REL
    if not p.exists():
        return None
    from axoltek.guard.evidence import latest_entry
    try:
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
    except OSError:
        return _msg("cred.gate.pins_tampered")
    ent = latest_entry(engagement_dir, PINS_MANIFEST_KIND)
    if not ent or ent.get("sha256") != digest:
        return _msg("cred.gate.pins_tampered")
    return None


def pins_integrity_issue(engagement_dir: Union[str, Path]) -> Optional[str]:
    eng = Path(engagement_dir)
    try:
        from axoltek.patch import ssh_hostkeys  # type: ignore
        fn = getattr(ssh_hostkeys, "pins_integrity_issue", None)
    except Exception:  # noqa: BLE001
        fn = None
    if callable(fn):
        try:
            return fn(eng)
        except Exception:  # noqa: BLE001 - fail closed
            return _msg("cred.gate.pins_tampered")
    return _pins_integrity_fallback(eng)


class CredentialGate:
    """One gate per collector run. ``preflight()`` once before anything else (nothing is contacted),
    ``check()`` again before EACH host and EACH command, ``host_refusal(ip)`` / ``host_allowed(ip)``
    for every target, ``anchor(run_id)`` after preflight and before the first contact.

    ``refusal_code`` names the failed step (``tier``, ``stop``, ``scope``, ``kind``, ``not_authorized``,
    ``authorization``, ``window``, ``retention``, ``exclusions``, ``pins``) so callers can phrase notes."""

    def __init__(self, engagement_dir: Union[str, Path], kind: str, tier: Any, *,
                 resolver: Optional[Callable[[str], List[str]]] = None,
                 now_fn: Optional[Callable[[], _dt.datetime]] = None,
                 environ: Optional[Mapping[str, str]] = None,
                 today_fn: Optional[Callable[[], _dt.date]] = None) -> None:
        self.engagement_dir = Path(engagement_dir)
        self.kind = kind
        try:
            self.tier = int(tier)
        except Exception:  # noqa: BLE001
            self.tier = 1
        self._resolver = resolver
        self._now_fn = now_fn or (lambda: _dt.datetime.now(_dt.timezone.utc))
        self._today_fn = today_fn
        self._environ = environ
        self._scope_readable = (self.engagement_dir / "scope.json").exists()
        self.scope: Dict[str, Any] = load_scope(self.engagement_dir)
        rec = self.scope.get("authorization")
        self.record: Optional[Dict[str, Any]] = rec if isinstance(rec, dict) else None
        self.platform: Optional[str] = PLATFORM_FOR_KIND.get(kind)
        self.excluded: Set[str] = set()
        self.refusal_code: Optional[str] = None
        self.record_sha256: Optional[str] = None
        self._pins: Dict[str, Dict[str, Any]] = {}   # verified in preflight; host_refusal uses only this
        self._preflight_ok = False

    # ------------------------------------------------------------------ helpers
    def now(self) -> _dt.datetime:
        return self._now_fn()

    def _today(self) -> Optional[_dt.date]:
        return self._today_fn() if self._today_fn else None

    def _refuse(self, code: str, reason: str) -> str:
        self.refusal_code = code
        self._preflight_ok = False
        return reason

    # ------------------------------------------------------------------ gate
    def preflight(self) -> Optional[str]:
        """None = may proceed; else a plain-English reason (never a secret). First failure wins."""
        self.refusal_code = None
        if self.tier < 2:
            return self._refuse("tier", _msg("cred.gate.tier"))
        if self.kind not in KINDS:
            return self._refuse("kind", _msg("cred.gate.kind_unknown"))
        why = stop_issue(self.engagement_dir, self.scope)
        if why:
            return self._refuse("stop", why)
        if not self.scope:
            return self._refuse("scope", _msg("cred.gate.scope_unreadable"))
        sect = (self.scope.get("credentialedScope") or {}) if isinstance(self.scope.get("credentialedScope"), dict) else {}
        k = sect.get(self.kind) if isinstance(sect.get(self.kind), dict) else {}
        # Strict boolean: a truthy-but-not-True value (e.g. the string "false") must NOT authorize.
        if k.get("authorized") is not True:
            return self._refuse("not_authorized", _msg("cred.gate.not_authorized", kind=KIND_LABEL.get(self.kind, self.kind)))
        why = _auth.record_issue(self.scope, self.platform or "", self.now())
        if why:
            return self._refuse("authorization", why)
        why = window_issue(self.scope, self.now())
        if why:
            return self._refuse("window", why)
        why = retention_issue(self.engagement_dir, self._today())
        if why:
            return self._refuse("retention", why)
        excluded, problems = excluded_addresses(self.scope, self._resolver)
        if problems:
            return self._refuse("exclusions", "; ".join(problems) + " (fail closed)")
        self.excluded = excluded
        self._pins = {}
        if self.kind == "linux":
            # ONE read of the pin file: ssh_hostkeys' full check (manifest anchor, signed slice binding,
            # per-pin fingerprints) runs on those bytes and the same bytes are parsed into self._pins.
            why, pins = _verified_pins(self.engagement_dir, self.scope)
            self._pins = pins
            if why:
                self._pins = {}
                return self._refuse("pins", why)
        self._preflight_ok = True
        return None

    def check(self) -> Optional[str]:
        """Re-check before EACH host and EACH command (long runs can cross window.end / valid_to, and an
        operator can drop a STOP flag at any time). Also refuses if preflight never passed."""
        if not self._preflight_ok:
            return _msg("cred.gate.preflight_missing")
        now = self.now()
        why = (stop_issue(self.engagement_dir, self.scope) or window_issue(self.scope, now)
               or retention_issue(self.engagement_dir, self._today()))
        if why:
            return why
        vt = _auth.parse_instant((self.record or {}).get("valid_to"))
        if vt is None or now >= vt:
            return _msg("cred.auth.refused", reason=_msg("cred.auth.expired"))
        return None

    def host_refusal(self, ip: str, *, require_pin: bool = True) -> Optional[str]:
        """None when ``ip`` may be contacted: literal IPv4, in scope, not excluded, covered by the
        authorization record for this platform, not an un-consented third-party system, and (Linux,
        unless ``require_pin`` is False as for the keyscan step) has an approved host-key pin."""
        ip = str(ip or "").strip()
        if not self._preflight_ok:
            return _msg("cred.gate.preflight_missing")
        if not _IPV4_RE.match(ip):
            return _msg("cred.gate.host_not_ipv4")
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            return _msg("cred.gate.host_not_ipv4")
        if ip in self.excluded or not ip_in_scope(ip, self.scope, self.excluded):
            return _msg("cred.gate.host_out_of_scope", ip=ip)
        if not _auth.target_covered(self.record or {}, self.platform or "", ip):
            return _msg("cred.auth.target_not_covered", ip=ip, platform=self.platform or "")
        why = _auth.third_party_refusal(self.record or {}, ip)
        if why:
            return why
        if self.kind == "linux" and require_pin and ip not in self._pins:
            return _msg("cred.gate.host_unpinned", ip=ip)
        return None

    def host_allowed(self, ip: str) -> bool:
        return self.host_refusal(ip) is None

    @property
    def sudo(self) -> bool:
        return self.kind == "linux" and sudo_enabled(self.scope, self._environ)

    def anchor(self, run_id: str) -> str:
        """Write the authorization record snapshot for this run, chain it into the evidence manifest and
        add one activity-log line. Returns the record sha256. Requires a passed preflight."""
        if not self._preflight_ok or self.record is None:
            raise RuntimeError("CredentialGate.anchor() called before a successful preflight()")
        digest = _auth.anchor_record(self.engagement_dir, self.record, run_id)
        self.record_sha256 = digest
        try:
            stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            log = self.engagement_dir / "activity-log.md"
            with open(log, "a", encoding="utf-8") as f:
                f.write(f"- {stamp}  credentialed run {run_id}: authorization record sha256 {digest}\n")
        except OSError:
            pass  # the manifest entry is the authoritative anchor; the log line is a convenience
        return digest
