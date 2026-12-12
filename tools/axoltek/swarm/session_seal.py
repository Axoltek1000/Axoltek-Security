# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""War-room session seal, live / dry-run mode and active-defence scope checks (docs/dev/MILESTONE2-WAVE-C-CONTRACT.md
2.1, 2.2, 2.7, 2.8, 3.4).

* **Engagement mode** (``<eng>/swarm/live-mode.json``): ``dry_run`` (default) or ``live``. Turning live on is a
  GUI step with a typed ``LIVE`` token and a named person, and only when the vault is ready, at least one connector
  exists, two approvers each have an enrolled device and the scope's ``activeDefence`` block is valid. Missing,
  unreadable or tampered = ``dry_run``. Turning it off is always allowed and closes every live seal.
* **Settings** (``<eng>/swarm/defence-settings.json``): the approval timeout (seal inactivity expiry and the window in
  which both plan approvals must land), the counter-move watch period, the endpoint-agent silence threshold and the
  escalation thresholds (written by :mod:`axoltek.swarm.cosign`).
* **Seal** (``<eng>/swarm/incidents/<INC>/session-seal.json``): two distinct named approvers on two distinct enrolled
  devices join a handshake (:func:`open_handshake`, :func:`join`, or the phone page ``/v1/seal/<token>``); when the
  second one joins, the seal is minted. It pins the engagement mode, the scope fingerprint and the approvers, is
  protected by an HMAC with the alert service's per-engagement key, and its hash is appended to the evidence manifest.
  :func:`check` runs before every live step: MAC, seal hash, manifest anchor, inactivity and hard expiry, revocation,
  Emergency Stop, scope fingerprint and (for live steps) the live mode on both the seal and the engagement.

Joining a war room approves nothing; it only allows two people to approve a plan later. Tampering with the engagement
folder by the same Windows user is detected, not prevented (the same limit as the Wave 2 anchors).
"""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import os
import re
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple, Union

from axoltek.swarm import SWARM_DIRNAME

PathLike = Union[str, Path]

SEAL_SCHEMA = "axoltek.swarm.session-seal/1"
HANDSHAKE_SCHEMA = "axoltek.swarm.handshake/1"
MODE_SCHEMA = "axoltek.swarm.live-mode/1"
SETTINGS_SCHEMA = "axoltek.swarm.defence-settings/1"
MODES = ("dry_run", "live")
TTL_MIN, TTL_MAX, TTL_DEFAULT = 15, 120, 60
HARD_MAX_HOURS = 8
HANDSHAKE_TTL_S = 900
INVITE_TTL_S = 900
STATES = ("none", "handshake", "active", "expired", "revoked")
LIVE_TYPED_TOKEN = "LIVE"
SURFACES = ("desktop-gui", "phone")
REASONS = ("stop", "mode_dry_run", "scope_changed", "device_revoked", "closed", "expired")
NEVER_ISOLATE_CLASSES = ("domain_controller", "hypervisor", "backup_server", "ot_ics")
PERMISSIONS = ("identity.disable", "identity.sessions", "identity.mfa", "mail.rules", "oauth.grants",
               "identity.service_principals", "cloud.keys", "network.block", "endpoint.isolate", "vpn.sessions",
               "soar.webhook")
HISTORY_MAX = 200
MAX_FAILED_ATTEMPTS = 3
MANIFEST_KIND = "swarm_session_seal"
SETTINGS_DEFAULTS = {"seal_ttl_minutes": 60, "watch_minutes": 60, "edr_silent_minutes": 30}
SETTINGS_RANGES = {"seal_ttl_minutes": (15, 120), "watch_minutes": (15, 4320), "edr_silent_minutes": (10, 240)}
ESCALATION_DEFAULTS = {"remind_primary_min": 5, "page_backups_min": 10, "breakout_budget_min": 29}

#: Seam: ``check(path) -> bool`` for every file this module writes (the test suite refuses paths outside the temp
#: folder). None = no extra check.
WRITE_ROOT_CHECK: Optional[Callable[[Path], bool]] = None

_INC = re.compile(r"^INC-\d{8}-[0-9A-F]{8}$")
_SEAL_ID = re.compile(r"^SEAL-[0-9A-F]{8}$")
_HS_ID = re.compile(r"^HS-[0-9A-F]{8}$")
_TOKEN = re.compile(r"^[A-Za-z0-9_-]{40,64}$")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_DNS = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_SEAL_HASH_EXCLUDE = ("seal_sha256", "mac", "last_activity_at", "expires_at", "revoked", "revoked_at",
                      "revoked_reason", "manifest_anchor_seq", "expiry_logged")

PAGE_EN = {
    "swarm.seal.page.title": "Join the war room",
    "swarm.seal.page.intro": "Two people must join before any live step can be approved. Joining does not approve a "
                             "step.",
    "swarm.seal.page.mode_live": "Mode: LIVE. Approved steps change real systems.",
    "swarm.seal.page.mode_dry_run": "Mode: dry run. Nothing is changed; you get a report.",
    "swarm.seal.page.confirm_mode": "I understand the mode shown above",
    "swarm.seal.page.button": "Join",
    "swarm.seal.page.done": "You joined the war room.",
    "swarm.seal.page.expired": "This invitation has expired.",
    # Shared with the co-sign page (same English as axoltek.swarm.cosign.PAGE_EN).
    "swarm.cosign.page.name_label": "Type your full name (the name this link was sent to)",
    "swarm.cosign.page.device_code_label": "Code from the authenticator app on this phone",
    "swarm.cosign.page.device_required": "Open this link on the phone you enrolled for approvals.",
    "swarm.cosign.page.device_code_wrong": "That code is not valid or was already used. Wait for the next code.",
    "swarm.cosign.page.blast_radius": "Your own account is named in this alert, so you cannot approve it. A backup "
                                      "approver has been asked.",
    "swarm.cosign.page.invalid": "This link is not valid.",
    "swarm.cosign.page.used": "This link has already been used.",
    "swarm.cosign.page.wrong_name": "That name does not match the person this link was sent to.",
    "swarm.cosign.page.two_people": "Two different people must agree. The first person cannot also be the second.",
    "swarm.cosign.page.csrf": "The form expired. Open the link again.",
    "swarm.cosign.page.no_approve_on_open": "Opening this page does not approve anything.",
}


@dataclass(frozen=True)
class SealCheck:
    ok: bool
    reason_key: Optional[str]
    seal: Optional[Mapping[str, Any]]


# ------------------------------------------------------------------------------------------ helpers ---
def _now(now: Optional[datetime]) -> datetime:
    return now if isinstance(now, datetime) and now.tzinfo is not None else datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(v: Any) -> Optional[datetime]:
    from axoltek.trust import tickets as tk
    return tk.parse_ts(v)


def _swarm(eng: PathLike) -> Path:
    return Path(eng) / SWARM_DIRNAME


def mode_path(eng: PathLike) -> Path:
    return _swarm(eng) / "live-mode.json"


def settings_path(eng: PathLike) -> Path:
    return _swarm(eng) / "defence-settings.json"


def incident_dir(eng: PathLike, incident_id: str) -> Path:
    return _swarm(eng) / "incidents" / incident_id


def seal_path(eng: PathLike, incident_id: str) -> Path:
    return incident_dir(eng, incident_id) / "session-seal.json"


def handshake_path(eng: PathLike, incident_id: str) -> Path:
    return incident_dir(eng, incident_id) / "handshake.json"


def _lock(eng: PathLike, name: str = "session-seal"):
    from axoltek.guard.lock import FileLock
    d = _swarm(eng)
    d.mkdir(parents=True, exist_ok=True)
    return FileLock(d / f"{name}.lock", timeout=5.0)


def _write(p: Path, doc: Any) -> None:
    from axoltek.swarm import approver_devices as ad
    from axoltek.swarm.stateio import atomic_write
    ad.check_write_root(p, WRITE_ROOT_CHECK)
    atomic_write(p, doc)


def _read(p: Path) -> Optional[Dict[str, Any]]:
    from axoltek.swarm.stateio import read_json
    return read_json(p)


def _mac(eng: PathLike, prefix: bytes, body: Mapping[str, Any]) -> str:
    from axoltek.swarm import approver_devices as ad
    return ad.mac_of(eng, prefix, body)


def _mac_ok(eng: PathLike, prefix: bytes, doc: Mapping[str, Any]) -> bool:
    from axoltek.swarm import approver_devices as ad
    return ad.mac_ok(eng, prefix, doc)


def _signed(eng: PathLike, prefix: bytes, body: Mapping[str, Any]) -> Dict[str, Any]:
    out = {k: v for k, v in body.items() if k != "mac"}
    out["mac"] = _mac(eng, prefix, out)
    return out


def _audit(eng: PathLike, rtype: str, data: Mapping[str, Any], now: datetime, *, anchor: bool = False) -> None:
    try:
        from axoltek.alerting import audit
        audit.append(eng, rtype, dict(data), now=now)
        if anchor:
            audit.anchor(eng, rtype)
    except Exception:
        pass


def _clean_name(v: Any) -> str:
    return " ".join(str(v or "").split())[:120]


def _is_person(name: Any, eng: PathLike) -> bool:
    from axoltek.swarm import approver_devices as ad
    return ad.is_person(name, eng)


def _sha(obj: Any) -> str:
    from axoltek.trust.keys import canonical_json
    return hashlib.sha256(canonical_json(obj)).hexdigest()


def _int(v: Any) -> Optional[int]:
    if isinstance(v, bool) or not isinstance(v, int):
        return None
    return v


# ------------------------------------------------------------------------------------- engagement mode ---
def _load_mode(eng: PathLike) -> Tuple[Dict[str, Any], str]:
    p = mode_path(eng)
    if not p.exists():
        return {"mode": "dry_run", "changed_at": None, "changed_by": None, "history": []}, "absent"
    doc = _read(p)
    if not isinstance(doc, dict) or doc.get("schema") != MODE_SCHEMA or doc.get("mode") not in MODES \
            or not _mac_ok(eng, b"live-mode|", doc):
        return {"mode": "dry_run", "changed_at": None, "changed_by": None, "history": []}, "damaged"
    return doc, "ok"


def current_mode(eng: PathLike) -> str:
    """``live`` only for an intact record that says so AND is the latest mode change anchored in the evidence
    manifest (an older signed copy put back after live mode was switched off reads as ``dry_run``); anything
    else is ``dry_run``."""
    try:
        doc, state = _load_mode(eng)
        if not (state == "ok" and doc.get("mode") == "live"):
            return "dry_run"
        latest = [r for r in manifest_entries(eng, MODE_MANIFEST_KIND) if r.get("rel_path") == MODE_REL]
        if not latest or not hmac.compare_digest(str(latest[-1].get("sha256") or ""), _sha(doc)):
            return "dry_run"
        return "live"
    except Exception:
        return "dry_run"


# ------------------------------------------------------------------------- evidence-manifest anchors ---
#: Kinds of evidence-manifest lines that pin state which must never go back: the latest live-mode change, a
#: closed war room and a removed approver device. Restoring an older (validly signed) copy of the state file
#: does not undo them.
MODE_MANIFEST_KIND = "swarm_live_mode"
SEAL_REVOKED_KIND = "swarm_seal_revoked"
DEVICE_REVOKED_KIND = "swarm_device_revoked"
MODE_REL = "swarm/live-mode.json"
_MF_CACHE: Dict[str, Tuple[Tuple[int, int], List[Dict[str, Any]]]] = {}


def manifest_entries(eng: PathLike, kind: str) -> List[Dict[str, Any]]:
    """Lines of ``evidence/evidence-manifest.jsonl`` of one kind, in file order (cached by size and time)."""
    mf = Path(eng) / "evidence" / "evidence-manifest.jsonl"
    try:
        st = mf.stat()
    except OSError:
        return []
    key = str(mf)
    sig = (st.st_mtime_ns, st.st_size)
    hit = _MF_CACHE.get(key)
    if hit is None or hit[0] != sig:
        recs: List[Dict[str, Any]] = []
        try:
            for ln in mf.read_text(encoding="utf-8").splitlines():
                try:
                    r = json.loads(ln)
                except ValueError:
                    continue
                if isinstance(r, dict) and isinstance(r.get("kind"), str) and r["kind"].startswith("swarm_"):
                    recs.append(r)
        except OSError:
            return []
        if len(_MF_CACHE) > 64:
            _MF_CACHE.clear()
        _MF_CACHE[key] = (sig, recs)
        hit = _MF_CACHE[key]
    return [r for r in hit[1] if r.get("kind") == kind]


def anchor_state(eng: PathLike, rel_path: str, sha256: str, kind: str) -> bool:
    """Append one anchor line (own lock in guard.evidence). False when it could not be written."""
    try:
        from axoltek.guard.evidence import append_evidence_manifest
        append_evidence_manifest(eng, rel_path, sha256, kind=kind)
        return True
    except Exception:
        return False


def revocation_sha(*parts: str) -> str:
    return hashlib.sha256("|".join(("revoked",) + tuple(str(p) for p in parts)).encode("utf-8")).hexdigest()


def anchored_revocation(eng: PathLike, kind: str, *parts: str) -> bool:
    want = revocation_sha(*parts)
    return any(hmac.compare_digest(str(r.get("sha256") or ""), want) for r in manifest_entries(eng, kind))


def _approvers_ready(eng: PathLike) -> int:
    from axoltek.swarm import approver_devices as ad
    from axoltek.trust import tickets as tk
    keys = set()
    try:
        for aid, info in ad.registered_approvers(eng).items():
            if ad.approver_ready(eng, aid):
                keys.add(tk.name_key(info["name"]))
    except Exception:
        return 0
    return len(keys)


def _readiness(eng: PathLike) -> Dict[str, Any]:
    from axoltek.alerting import vault_bridge
    try:
        vault = vault_bridge.vault_status(eng).get("state") == "ready"
    except Exception:
        vault = False
    return {"vault": vault, "connectors": vault_bridge.connector_count(eng), "approvers_ready": _approvers_ready(eng),
            "scope": bool(active_defence(eng).get("valid")), "windows": os.name == "nt"}


def get_engagement_mode(eng: PathLike) -> Dict[str, Any]:
    try:
        doc, state = _load_mode(eng)
        mode = doc.get("mode") if state == "ok" else "dry_run"
        return {"ok": True, "mode": mode, "changed_at": doc.get("changed_at") if state == "ok" else None,
                "changed_by": doc.get("changed_by") if state == "ok" else None, "record": state,
                "ready": _readiness(eng)}
    except Exception:
        return {"ok": True, "mode": "dry_run", "changed_at": None, "changed_by": None, "record": "damaged",
                "ready": {"vault": False, "connectors": 0, "approvers_ready": 0, "scope": False,
                          "windows": os.name == "nt"}}


def set_engagement_mode(eng: PathLike, *, mode: str, by: str, typed_confirmation: str, confirm: bool,
                        now: Optional[datetime] = None) -> Dict[str, Any]:
    n = _now(now).replace(microsecond=0)
    try:
        if confirm is not True:
            return {"ok": False, "error": "confirm_required"}
        if mode not in MODES:
            return {"ok": False, "error": "bad_value"}
        if not _is_person(by, eng):
            return {"ok": False, "error": "not_real_name"}
        if mode == "live":
            if not isinstance(typed_confirmation, str) or typed_confirmation != LIVE_TYPED_TOKEN:
                return {"ok": False, "error": "typed_mismatch"}
            from axoltek.alerting import vault_bridge
            if vault_bridge.vault_status(eng).get("state") != "ready":
                return {"ok": False, "error": "vault_unavailable"}
            if vault_bridge.connector_count(eng) < 1:
                return {"ok": False, "error": "no_connectors"}
            if _approvers_ready(eng) < 2:
                return {"ok": False, "error": "approvers_not_ready"}
            if not active_defence(eng).get("valid"):
                return {"ok": False, "error": "scope_not_ready"}
        name = _clean_name(by)
        with _lock(eng, "live-mode"):
            doc, _state = _load_mode(eng)
            hist = [h for h in (doc.get("history") or []) if isinstance(h, dict)]
            hist.append({"mode": mode, "at": _iso(n), "by": name})
            body = {"schema": MODE_SCHEMA, "mode": mode, "changed_at": _iso(n), "changed_by": name,
                    "history": hist[-HISTORY_MAX:]}
            signed = _signed(eng, b"live-mode|", body)
            _write(mode_path(eng), signed)
            # pin this change: only the latest anchored record can say "live" (see current_mode)
            anchored = anchor_state(eng, MODE_REL, _sha(signed), MODE_MANIFEST_KIND)
        _audit(eng, "defence_mode_changed", {"mode": mode, "by": name}, n, anchor=True)
        if not anchored and mode == "live":
            return {"ok": False, "error": "io_error"}
        if mode == "dry_run":
            revoke_all(eng, reason="mode_dry_run", now=n, only_live=True)
        return {"ok": True, "mode": mode}
    except Exception:
        return {"ok": False, "error": "io_error"}


# ------------------------------------------------------------------------------------------- settings ---
def _load_settings_doc(eng: PathLike) -> Dict[str, Any]:
    doc = _read(settings_path(eng))
    if not isinstance(doc, dict) or doc.get("schema") != SETTINGS_SCHEMA or not _mac_ok(eng, b"defence-settings|", doc):
        return {}
    return {k: v for k, v in doc.items() if k != "mac"}


def _settings_values(doc: Mapping[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, d in SETTINGS_DEFAULTS.items():
        v = _int(doc.get(k))
        lo, hi = SETTINGS_RANGES[k]
        out[k] = v if v is not None and lo <= v <= hi else d
    esc = doc.get("escalation") if isinstance(doc.get("escalation"), Mapping) else {}
    r, p = _int(esc.get("remind_primary_min")), _int(esc.get("page_backups_min"))
    if r is None or p is None or not (2 <= r <= 20) or not (5 <= p <= 30) or p <= r:
        r, p = ESCALATION_DEFAULTS["remind_primary_min"], ESCALATION_DEFAULTS["page_backups_min"]
    out["escalation"] = {"remind_primary_min": r, "page_backups_min": p,
                         "breakout_budget_min": ESCALATION_DEFAULTS["breakout_budget_min"]}
    return out


def settings_values(eng: PathLike) -> Dict[str, Any]:
    """Current settings (defaults for a missing or damaged file)."""
    try:
        return _settings_values(_load_settings_doc(eng))
    except Exception:
        return _settings_values({})


def get_settings(eng: PathLike) -> Dict[str, Any]:
    v = settings_values(eng)
    doc = {}
    try:
        doc = _load_settings_doc(eng)
    except Exception:
        pass
    return {"ok": True, "seal_ttl_minutes": v["seal_ttl_minutes"], "watch_minutes": v["watch_minutes"],
            "edr_silent_minutes": v["edr_silent_minutes"], "escalation": dict(v["escalation"]),
            "updated_at": doc.get("updated_at"), "updated_by": doc.get("updated_by")}


def update_settings(eng: PathLike, changes: Mapping[str, Any], *, by: str, now: Optional[datetime] = None) -> None:
    """Locked read-modify-write of ``defence-settings.json`` (values already validated by the caller)."""
    n = _now(now).replace(microsecond=0)
    with _lock(eng, "defence-settings"):
        cur = _settings_values(_load_settings_doc(eng))
        for k, v in changes.items():
            if k == "escalation":
                cur["escalation"] = dict(cur["escalation"], **dict(v))
            else:
                cur[k] = v
        body = {"schema": SETTINGS_SCHEMA, **{k: cur[k] for k in SETTINGS_DEFAULTS}, "escalation": cur["escalation"],
                "updated_at": _iso(n), "updated_by": _clean_name(by)}
        _write(settings_path(eng), _signed(eng, b"defence-settings|", body))


def save_settings(eng: PathLike, *, seal_ttl_minutes: int, watch_minutes: int, edr_silent_minutes: int, by: str,
                  now: Optional[datetime] = None) -> Dict[str, Any]:
    n = _now(now).replace(microsecond=0)
    try:
        vals = {"seal_ttl_minutes": seal_ttl_minutes, "watch_minutes": watch_minutes,
                "edr_silent_minutes": edr_silent_minutes}
        for k, v in vals.items():
            lo, hi = SETTINGS_RANGES[k]
            if _int(v) is None or not lo <= v <= hi:
                return {"ok": False, "error": "bad_value", "field": k}
        if not _is_person(by, eng):
            return {"ok": False, "error": "not_real_name"}
        update_settings(eng, vals, by=by, now=n)
        _audit(eng, "defence_settings_changed", {**vals, "by": _clean_name(by)}, n)
        return {"ok": True, **vals}
    except Exception:
        return {"ok": False, "error": "io_error"}


# ------------------------------------------------------------------------------------ active defence ---
def _scope(eng: PathLike) -> Optional[Dict[str, Any]]:
    try:
        doc = json.loads((Path(eng) / "scope.json").read_text(encoding="utf-8-sig"))
        return doc if isinstance(doc, dict) else None
    except Exception:
        return None


def _host_ok(h: Any) -> bool:
    import ipaddress
    if not isinstance(h, str) or not h or h != h.strip() or h != h.lower() or len(h) > 253:
        return False
    if any(c in h for c in "*/:?#@[] ") and not _is_ipv6(h):
        return False
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return bool(_DNS.fullmatch(h))


def _is_ipv6(h: str) -> bool:
    import ipaddress
    try:
        return isinstance(ipaddress.ip_address(h), ipaddress.IPv6Address)
    except ValueError:
        return False


def _covered(domain: str, parents: Iterable[str]) -> bool:
    d = domain.lower().rstrip(".")
    for p in parents:
        s = str(p or "").strip().lower().rstrip(".")
        if s.startswith("*."):
            s = s[2:]
        if s and (d == s or d.endswith("." + s)):
            return True
    return False


def active_defence(eng: PathLike) -> Dict[str, Any]:
    """The scope's ``activeDefence`` block, validated. ``valid`` only when present and free of problems."""
    out: Dict[str, Any] = {"ok": True, "present": False, "valid": False, "problems": [], "permissions": [],
                           "connectorHosts": [], "identityDomains": [], "tenantIds": [], "awsAccountIds": [],
                           "edgeConnector": None, "confirmedBy": None, "confirmedAt": None}
    try:
        sc = _scope(eng)
        ad = (sc or {}).get("activeDefence")
        if not isinstance(ad, dict):
            out["problems"] = ["absent"]
            return out
        out["present"] = True
        probs: List[str] = []

        def strs(key: str, limit: int) -> List[str]:
            v = ad.get(key, [])
            if not isinstance(v, list) or len(v) > limit or not all(isinstance(x, str) for x in v):
                probs.append("bad_" + key)
                return []
            return list(v)

        perms = strs("permissions", len(PERMISSIONS))
        if not perms or any(p not in PERMISSIONS for p in perms) or len(set(perms)) != len(perms):
            probs.append("bad_permissions")
        hosts = strs("connectorHosts", 50)
        if any(not _host_ok(h) for h in hosts):
            probs.append("bad_connectorHosts")
        doms = strs("identityDomains", 50)
        if any(not _DNS.fullmatch(d) for d in doms):
            probs.append("bad_identityDomains")
        elif any(not _covered(d, (sc or {}).get("inScopeDomains") or []) for d in doms):
            probs.append("domain_not_in_scope")
        tenants = strs("tenantIds", 20)
        if any(not _UUID.fullmatch(t) for t in tenants):
            probs.append("bad_tenantIds")
        accts = strs("awsAccountIds", 20)
        if any(not re.fullmatch(r"\d{12}", a) for a in accts):
            probs.append("bad_awsAccountIds")
        edge = ad.get("edgeConnector")
        if edge not in (None, ""):
            from axoltek.alerting import vault_bridge
            cfg = vault_bridge.connector_config(eng, edge) if isinstance(edge, str) else None
            if cfg is None or cfg.kind not in ("opnsense", "linux_firewall"):
                probs.append("bad_edgeConnector")
        by = ad.get("confirmedBy")
        if not _is_person(by, eng) or _parse(ad.get("confirmedAt")) is None:
            probs.append("not_confirmed")
        out.update({"permissions": perms, "connectorHosts": hosts, "identityDomains": doms, "tenantIds": tenants,
                    "awsAccountIds": accts, "edgeConnector": edge or None,
                    "confirmedBy": by if isinstance(by, str) else None,
                    "confirmedAt": ad.get("confirmedAt") if isinstance(ad.get("confirmedAt"), str) else None,
                    "problems": sorted(set(probs)), "valid": not probs})
        return out
    except Exception:
        out["problems"] = ["unreadable"]
        return out


def permission_allowed(eng: PathLike, permission: str) -> bool:
    try:
        ad = active_defence(eng)
        return bool(ad["valid"]) and isinstance(permission, str) and permission in ad["permissions"]
    except Exception:
        return False


def host_allowed(eng: PathLike, host: str) -> bool:
    """Exact, case-insensitive match in ``activeDefence.connectorHosts`` (no wildcards, no subdomains)."""
    try:
        if not isinstance(host, str) or not host:
            return False
        ad = active_defence(eng)
        h = host.strip().lower().rstrip(".")
        return bool(ad["valid"]) and h in ad["connectorHosts"]
    except Exception:
        return False


def identity_allowed(eng: PathLike, identity: str) -> bool:
    """A UPN / e-mail address whose domain is covered by ``activeDefence.identityDomains`` AND ``inScopeDomains``."""
    try:
        if not isinstance(identity, str) or identity.count("@") != 1 or len(identity) > 320:
            return False
        local, dom = identity.strip().split("@")
        if not local or not _DNS.fullmatch(dom.lower()):
            return False
        ad = active_defence(eng)
        sc = _scope(eng) or {}
        return bool(ad["valid"]) and _covered(dom, ad["identityDomains"]) \
            and _covered(dom, sc.get("inScopeDomains") or [])
    except Exception:
        return False


def scope_fingerprint(eng: PathLike) -> Dict[str, str]:
    sc = _scope(eng)
    if sc is None:
        return {"scope_sha256": "", "active_defence_sha256": ""}
    return {"scope_sha256": _sha(sc), "active_defence_sha256": _sha(sc.get("activeDefence"))}


# ------------------------------------------------------------------------------------------- seals io ---
def _seal_files(eng: PathLike) -> List[Path]:
    d = _swarm(eng) / "incidents"
    try:
        return sorted(p / "session-seal.json" for p in d.iterdir() if p.is_dir() and _INC.fullmatch(p.name)
                      and (p / "session-seal.json").is_file()) if d.is_dir() else []
    except OSError:
        return []


def _handshake_files(eng: PathLike) -> List[Path]:
    d = _swarm(eng) / "incidents"
    try:
        return sorted(p / "handshake.json" for p in d.iterdir() if p.is_dir() and _INC.fullmatch(p.name)
                      and (p / "handshake.json").is_file()) if d.is_dir() else []
    except OSError:
        return []


def _find_seal(eng: PathLike, seal_id: str) -> Optional[Tuple[Path, Dict[str, Any]]]:
    for p in _seal_files(eng):
        doc = _read(p)
        if isinstance(doc, dict) and doc.get("seal_id") == seal_id:
            return p, doc
    return None


def seal_hash(seal: Mapping[str, Any]) -> str:
    return _sha({k: v for k, v in seal.items() if k not in _SEAL_HASH_EXCLUDE})


def _anchored(eng: PathLike, seal: Mapping[str, Any]) -> bool:
    mf = Path(eng) / "evidence" / "evidence-manifest.jsonl"
    rel = f"swarm/incidents/{seal.get('incident_id')}/session-seal.json"
    want = str(seal.get("seal_sha256") or "")
    if not mf.is_file() or not want:
        return False
    try:
        for ln in mf.read_text(encoding="utf-8").splitlines():
            try:
                rec = json.loads(ln)
            except ValueError:
                continue
            if isinstance(rec, dict) and rec.get("kind") == MANIFEST_KIND and rec.get("rel_path") == rel \
                    and hmac.compare_digest(str(rec.get("sha256") or ""), want):
                return True
    except OSError:
        return False
    return False


def _structurally_valid(eng: PathLike, path: Path, seal: Mapping[str, Any]) -> bool:
    from axoltek.trust import tickets as tk
    if seal.get("schema") != SEAL_SCHEMA or not _mac_ok(eng, b"session-seal|", seal):
        return False
    sid, inc = seal.get("seal_id"), seal.get("incident_id")
    if not isinstance(sid, str) or not _SEAL_ID.fullmatch(sid) or not isinstance(inc, str) or not _INC.fullmatch(inc):
        return False
    if path.parent.name != inc or path.name != "session-seal.json":
        return False
    if not hmac.compare_digest(str(seal.get("seal_sha256") or ""), seal_hash(seal)):
        return False
    if seal.get("mode") not in MODES:
        return False
    sealed, hard = _parse(seal.get("sealed_at")), _parse(seal.get("hard_expires_at"))
    if sealed is None or hard is None or hard != sealed + timedelta(hours=HARD_MAX_HOURS):
        return False
    ttl = _int(seal.get("inactivity_ttl_minutes"))
    if ttl is None or not TTL_MIN <= ttl <= TTL_MAX:
        return False
    aps = seal.get("approvers")
    if not isinstance(aps, list) or len(aps) != 2 or not all(isinstance(a, dict) for a in aps):
        return False
    if len({tk.name_key(a.get("name")) for a in aps}) != 2 or len({a.get("device_id") for a in aps}) != 2 \
            or len({a.get("approver_id") for a in aps}) != 2:
        return False
    if not all(_is_person(a.get("name"), eng) for a in aps):
        return False
    return _anchored(eng, seal)


def _evaluate(eng: PathLike, path: Path, seal: Mapping[str, Any], *, require_live: bool, now: datetime
              ) -> Tuple[Optional[str], Optional[str]]:
    """``(reason_key or None, persist)`` where persist is ``"scope_changed"`` / ``"expired_log"`` / None."""
    from axoltek.swarm import approver_devices as ad
    if not _structurally_valid(eng, path, seal):
        return "swarm.live.refuse.seal_invalid", None
    if seal.get("revoked") is True or anchored_revocation(eng, SEAL_REVOKED_KIND, str(seal.get("seal_id"))):
        return "swarm.live.refuse.seal_revoked", None
    for a in seal["approvers"]:
        if not ad.device_active(eng, str(a.get("approver_id")), str(a.get("device_id"))):
            return "swarm.live.refuse.seal_revoked", None
    try:
        from axoltek.swarm import control
        stopped = control.stop_requested(eng)
    except Exception:
        stopped = True
    if stopped:
        return "swarm.live.refuse.stopped", None
    exp, hard = _parse(seal.get("expires_at")), _parse(seal.get("hard_expires_at"))
    if exp is None or hard is None or now >= exp or now >= hard:
        return "swarm.live.refuse.seal_expired", (None if seal.get("expiry_logged") else "expired_log")
    fp = scope_fingerprint(eng)
    if not fp["scope_sha256"] or fp["scope_sha256"] != seal.get("scope_sha256") \
            or fp["active_defence_sha256"] != seal.get("active_defence_sha256"):
        return "swarm.live.refuse.scope_changed", "scope_changed"
    if require_live and not (seal.get("mode") == "live" and current_mode(eng) == "live"):
        return "swarm.live.refuse.live_off", None
    return None, None


def check(eng: PathLike, seal_id: str, *, require_live: bool = False, now: Optional[datetime] = None) -> SealCheck:
    """Verify one seal before a live step. Never raises; any doubt = not ok."""
    n = _now(now)
    try:
        if not isinstance(seal_id, str) or not _SEAL_ID.fullmatch(seal_id):
            return SealCheck(False, "swarm.live.refuse.seal_missing", None)
        hit = _find_seal(eng, seal_id)
        if hit is None:
            return SealCheck(False, "swarm.live.refuse.seal_missing", None)
        path, seal = hit
        reason, persist = _evaluate(eng, path, seal, require_live=bool(require_live), now=n)
        if persist == "scope_changed":
            # Any scope change closes the seal for good (it pinned the scope it was sealed under).
            _revoke_path(eng, path, seal_id, by="", reason="scope_changed", now=n)
        elif persist == "expired_log":
            _mark_expiry_logged(eng, path, seal_id, n)
        if reason is not None:
            return SealCheck(False, reason, None)
        return SealCheck(True, None, dict(seal))
    except Exception:
        return SealCheck(False, "swarm.live.refuse.seal_invalid", None)


def _mark_expiry_logged(eng: PathLike, path: Path, seal_id: str, now: datetime) -> None:
    try:
        with _lock(eng):
            seal = _read(path)
            if not isinstance(seal, dict) or seal.get("seal_id") != seal_id or seal.get("expiry_logged") \
                    or not _mac_ok(eng, b"session-seal|", seal):
                return
            seal["expiry_logged"] = True
            _write(path, _signed(eng, b"session-seal|", seal))
        _audit(eng, "seal_expired", {"seal_id": seal_id, "incident_id": seal.get("incident_id")}, now)
    except Exception:
        pass


def touch(eng: PathLike, seal_id: str, now: Optional[datetime] = None) -> bool:
    """Roll the inactivity expiry forward (never past the hard expiry). False when the seal is not ok."""
    n = _now(now).replace(microsecond=0)
    try:
        if not check(eng, seal_id, now=n).ok:
            return False
        with _lock(eng):
            hit = _find_seal(eng, seal_id)
            if hit is None:
                return False
            path, seal = hit
            if _evaluate(eng, path, seal, require_live=False, now=n)[0] is not None:
                return False
            hard = _parse(seal["hard_expires_at"])
            ttl = int(seal["inactivity_ttl_minutes"])
            seal["last_activity_at"] = _iso(n)
            seal["expires_at"] = _iso(min(hard, n + timedelta(minutes=ttl)))
            _write(path, _signed(eng, b"session-seal|", seal))
        return True
    except Exception:
        return False


def _revoke_path(eng: PathLike, path: Path, seal_id: str, *, by: str, reason: str, now: datetime) -> bool:
    try:
        with _lock(eng):
            seal = _read(path)
            if not isinstance(seal, dict) or seal.get("seal_id") != seal_id or seal.get("revoked") is True:
                return False
            if not _mac_ok(eng, b"session-seal|", seal):
                return False                    # a damaged seal stays damaged (it can never pass check)
            seal.update({"revoked": True, "revoked_at": _iso(now), "revoked_reason": reason})
            _write(path, _signed(eng, b"session-seal|", seal))
            _close_handshakes(eng, str(seal.get("incident_id")), now)
        # a closed war room stays closed even if an older copy of its file is put back
        anchor_state(eng, f"swarm/incidents/{seal.get('incident_id')}/session-seal.json",
                     revocation_sha(seal_id), SEAL_REVOKED_KIND)
        _audit(eng, "seal_revoked", {"seal_id": seal_id, "incident_id": seal.get("incident_id"), "reason": reason,
                                     "by": _clean_name(by) or None}, now)
        return True
    except Exception:
        return False


def revoke(eng: PathLike, seal_id: str, *, by: str, reason: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    n = _now(now).replace(microsecond=0)
    try:
        if reason not in REASONS:
            return {"ok": False, "error": "bad_value"}
        if reason == "closed" and not _is_person(by, eng):
            return {"ok": False, "error": "not_real_name"}
        if not isinstance(seal_id, str) or not _SEAL_ID.fullmatch(seal_id):
            return {"ok": False, "error": "not_found"}
        hit = _find_seal(eng, seal_id)
        if hit is None:
            return {"ok": False, "error": "not_found"}
        if hit[1].get("revoked") is True:
            return {"ok": True, "revoked": False}
        return {"ok": True, "revoked": _revoke_path(eng, hit[0], seal_id, by=by, reason=reason, now=n)}
    except Exception:
        return {"ok": False, "error": "io_error"}


def revoke_all(eng: PathLike, *, reason: str, now: Optional[datetime] = None, only_live: bool = False) -> int:
    """Close every seal (or every live seal) and every open handshake of the engagement. Returns the seal count."""
    n = _now(now).replace(microsecond=0)
    count = 0
    try:
        r = reason if reason in REASONS else "closed"
        for p in _seal_files(eng):
            seal = _read(p)
            if not isinstance(seal, dict) or seal.get("revoked") is True:
                continue
            if only_live and seal.get("mode") != "live":
                continue
            if _revoke_path(eng, p, str(seal.get("seal_id")), by="", reason=r, now=n):
                count += 1
        with _lock(eng):
            for hp in _handshake_files(eng):
                _close_handshakes(eng, hp.parent.name, n, only_live=only_live)
    except Exception:
        pass
    return count


def revoke_for_device(eng: PathLike, device_id: str, *, reason: str = "device_revoked",
                      now: Optional[datetime] = None) -> int:
    n = _now(now).replace(microsecond=0)
    count = 0
    try:
        for p in _seal_files(eng):
            seal = _read(p)
            if not isinstance(seal, dict) or seal.get("revoked") is True:
                continue
            if any(isinstance(a, dict) and a.get("device_id") == device_id for a in seal.get("approvers") or []):
                if _revoke_path(eng, p, str(seal.get("seal_id")), by="", reason=reason, now=n):
                    count += 1
        with _lock(eng):
            for hp in _handshake_files(eng):
                doc = _load_handshakes(eng, hp.parent.name)
                changed = False
                for hs in doc["handshakes"].values():
                    if hs.get("state") == "open" and any(j.get("device_id") == device_id for j in hs.get("joined") or []):
                        hs["state"] = "closed"
                        changed = True
                if changed:
                    _save_handshakes(eng, hp.parent.name, doc)
    except Exception:
        pass
    return count


def active_seal_for_incident(eng: PathLike, incident_id: str, now: Optional[datetime] = None) -> Optional[str]:
    """The seal id of the incident when it passes :func:`check`, else None."""
    try:
        if not isinstance(incident_id, str) or not _INC.fullmatch(incident_id):
            return None
        p = seal_path(eng, incident_id)
        seal = _read(p)
        if not isinstance(seal, dict):
            return None
        sid = str(seal.get("seal_id") or "")
        return sid if check(eng, sid, now=now).ok else None
    except Exception:
        return None


def approver_in_use(eng: PathLike, approver_id: str, now: Optional[datetime] = None) -> bool:
    """True while the approver is in a war room that is still active or has joined an open handshake. Their
    blast-radius identities cannot be removed then. Any doubt = True (fail closed)."""
    n = _now(now)
    try:
        for p in _seal_files(eng):
            seal = _read(p)
            if not isinstance(seal, dict):
                continue
            if not any(isinstance(a, dict) and a.get("approver_id") == approver_id for a in seal.get("approvers") or []):
                continue
            if _evaluate(eng, p, seal, require_live=False, now=n)[0] is None:
                return True
        for hp in _handshake_files(eng):
            doc = _load_handshakes(eng, hp.parent.name)
            for rec in doc["handshakes"].values():
                if isinstance(rec, dict) and _hs_open(rec, n) and any(
                        isinstance(j, dict) and j.get("approver_id") == approver_id for j in rec.get("joined") or []):
                    return True
        return False
    except Exception:
        return True


def load_seal(eng: PathLike, seal_id: str) -> Optional[Dict[str, Any]]:
    """The seal record (MAC verified), whatever its state, or None."""
    try:
        hit = _find_seal(eng, seal_id) if isinstance(seal_id, str) and _SEAL_ID.fullmatch(seal_id) else None
        if hit is None or not _structurally_valid(eng, hit[0], hit[1]):
            return None
        return dict(hit[1])
    except Exception:
        return None


# ----------------------------------------------------------------------------------------- handshakes ---
def _load_handshakes(eng: PathLike, incident_id: str) -> Dict[str, Any]:
    doc = _read(handshake_path(eng, incident_id))
    if not isinstance(doc, dict) or doc.get("schema") != HANDSHAKE_SCHEMA or not isinstance(doc.get("handshakes"), dict) \
            or not _mac_ok(eng, b"handshake|", doc):
        return {"schema": HANDSHAKE_SCHEMA, "handshakes": {}}
    return {k: v for k, v in doc.items() if k != "mac"}


def _save_handshakes(eng: PathLike, incident_id: str, doc: Mapping[str, Any]) -> None:
    body = {"schema": HANDSHAKE_SCHEMA, "handshakes": dict(doc.get("handshakes") or {})}
    _write(handshake_path(eng, incident_id), _signed(eng, b"handshake|", body))


def _close_handshakes(eng: PathLike, incident_id: str, now: datetime, *, only_live: bool = False) -> None:
    """Close open handshakes of one incident (caller holds the seal lock)."""
    if not _INC.fullmatch(str(incident_id)) or not handshake_path(eng, incident_id).is_file():
        return
    doc = _load_handshakes(eng, incident_id)
    changed = False
    for hs in doc["handshakes"].values():
        if isinstance(hs, dict) and hs.get("state") == "open" and (not only_live or hs.get("requested_mode") == "live"):
            hs["state"] = "closed"
            changed = True
    if changed:
        _save_handshakes(eng, incident_id, doc)


def _find_handshake(eng: PathLike, handshake_id: str) -> Optional[Tuple[str, Dict[str, Any], Dict[str, Any]]]:
    """``(incident_id, doc, record)``."""
    for hp in _handshake_files(eng):
        doc = _load_handshakes(eng, hp.parent.name)
        rec = doc["handshakes"].get(handshake_id)
        if isinstance(rec, dict) and rec.get("incident_id") == hp.parent.name:
            return hp.parent.name, doc, rec
    return None


def _hs_open(rec: Mapping[str, Any], now: datetime) -> bool:
    exp = _parse(rec.get("expires_at"))
    return rec.get("state") == "open" and exp is not None and now < exp


def open_handshake(eng: PathLike, incident_id: str, *, requested_mode: str, opened_by: str,
                   now: Optional[datetime] = None) -> Dict[str, Any]:
    n = _now(now).replace(microsecond=0)
    try:
        if not isinstance(incident_id, str) or not _INC.fullmatch(incident_id) or requested_mode not in MODES:
            return {"ok": False, "error": "bad_value"}
        if not _is_person(opened_by, eng):
            return {"ok": False, "error": "not_real_name"}
        if requested_mode == "live" and current_mode(eng) != "live":
            return {"ok": False, "error": "mode_not_allowed"}
        with _lock(eng):
            sp = seal_path(eng, incident_id)
            seal = _read(sp)
            if isinstance(seal, dict) and _evaluate(eng, sp, seal, require_live=False, now=n)[0] is None:
                return {"ok": False, "error": "busy"}
            doc = _load_handshakes(eng, incident_id)
            for hs in doc["handshakes"].values():
                if isinstance(hs, dict) and hs.get("state") == "open":
                    hs["state"] = "closed"          # a newer handshake replaces an older one
            for hid in [h for h, r in doc["handshakes"].items()
                        if isinstance(r, dict) and r.get("state") != "open"][:-20]:
                doc["handshakes"].pop(hid, None)    # keep the file small
            hid = "HS-" + secrets.token_hex(4).upper()
            exp = n + timedelta(seconds=HANDSHAKE_TTL_S)
            doc["handshakes"][hid] = {"incident_id": incident_id, "requested_mode": requested_mode,
                                      "opened_by": _clean_name(opened_by), "opened_at": _iso(n),
                                      "expires_at": _iso(exp), "state": "open", "joined": [], "invites": {},
                                      "seal_id": None}
            _save_handshakes(eng, incident_id, doc)
        _audit(eng, "seal_handshake_opened", {"handshake_id": hid, "incident_id": incident_id,
                                              "mode": requested_mode, "by": _clean_name(opened_by)}, n)
        return {"ok": True, "handshake_id": hid, "expires_at": _iso(exp)}
    except Exception:
        return {"ok": False, "error": "io_error"}


def incident_targets(eng: PathLike, incident_id: str) -> List[str]:
    """Target identities and addresses of every plan of an incident (plan files, read-only)."""
    out: List[str] = []
    d = _swarm(eng) / "live" / "plans"
    try:
        if not d.is_dir():
            return out
        for p in sorted(d.glob("LP-*.json")):
            plan = _read(p)
            if not isinstance(plan, dict) or plan.get("incident_id") != incident_id:
                continue
            for key in ("target_identities", "target_addresses"):
                for t in plan.get(key) or []:
                    if isinstance(t, str) and t not in out:
                        out.append(t)
    except Exception:
        return out
    return out


ANCHOR_ATTEMPTS = 4
ANCHOR_RETRY_DELAY_S = 0.25


def _anchor_seal(eng: PathLike, inc: str, seal_sha256: str, *, attempts: int = ANCHOR_ATTEMPTS,
                 delay_s: float = ANCHOR_RETRY_DELAY_S) -> bool:
    """Append the seal's manifest anchor, retrying a busy manifest lock or a momentary file error. Before a retry
    the manifest is checked, so the same seal is never anchored twice. True when the anchor is in the manifest."""
    from axoltek.guard.evidence import append_evidence_manifest
    rel = f"swarm/incidents/{inc}/session-seal.json"
    manifest = Path(eng) / "evidence" / "evidence-manifest.jsonl"
    for i in range(max(1, int(attempts))):
        if i:
            try:
                if seal_sha256 in manifest.read_text(encoding="utf-8"):
                    return True
            except OSError:
                pass
            time.sleep(delay_s)
        try:
            append_evidence_manifest(eng, rel, seal_sha256, kind=MANIFEST_KIND)
            return True
        except Exception:
            continue
    return False


def join(eng: PathLike, handshake_id: str, *, approver_id: str, typed_name: str, device_code: str,
         confirmed_mode: str, surface: str, device_cookie: Optional[str] = None,
         client: Optional[Mapping[str, Any]] = None, targets: Iterable[str] = (),
         now: Optional[datetime] = None) -> Dict[str, Any]:
    """One approver joins a handshake with a code from their enrolled device. When the second distinct approver
    joins, the seal is minted, anchored and returned."""
    n = _now(now).replace(microsecond=0)
    events: List[Tuple[str, Dict[str, Any], bool]] = []
    try:
        res = _join(eng, handshake_id, approver_id=approver_id, typed_name=typed_name, device_code=device_code,
                    confirmed_mode=confirmed_mode, surface=surface, device_cookie=device_cookie, client=client,
                    targets=list(targets or []), now=n, events=events)
        return res
    except Exception:
        return {"ok": False, "error": "io_error"}
    finally:
        for rtype, data, anchor in events:
            _audit(eng, rtype, data, n, anchor=anchor)


def _join(eng: PathLike, handshake_id: Any, *, approver_id: Any, typed_name: Any, device_code: Any,
          confirmed_mode: Any, surface: Any, device_cookie: Optional[str], client: Optional[Mapping[str, Any]],
          targets: List[str], now: datetime, events: List[Tuple[str, Dict[str, Any], bool]]) -> Dict[str, Any]:
    from axoltek.swarm import approver_devices as ad
    from axoltek.swarm import cosign
    from axoltek.trust import tickets as tk
    if not isinstance(handshake_id, str) or not _HS_ID.fullmatch(handshake_id):
        return {"ok": False, "error": "not_found"}
    if surface not in SURFACES:
        return {"ok": False, "error": "bad_value"}
    if surface == "phone" and isinstance(client, Mapping) and client.get("gui_session"):
        return {"ok": False, "error": "gui_session"}
    typed = _clean_name(typed_name)
    if not _is_person(typed, eng):
        return {"ok": False, "error": "not_real_name"}
    reg = ad.registered_approvers(eng)
    if not isinstance(approver_id, str) or approver_id not in reg:
        return {"ok": False, "error": "not_found"}
    if tk.name_key(typed) != tk.name_key(reg[approver_id]["name"]):
        return {"ok": False, "error": "wrong_name"}
    with _lock(eng):
        hit = _find_handshake(eng, handshake_id)
        if hit is None:
            return {"ok": False, "error": "not_found"}
        inc, doc, rec = hit
        if not _hs_open(rec, now):
            if rec.get("state") == "open":
                rec["state"] = "expired"
                _save_handshakes(eng, inc, doc)
            return {"ok": False, "error": "expired"}
        mode = rec.get("requested_mode")
        if confirmed_mode != mode:
            return {"ok": False, "error": "mode_mismatch"}
        if mode == "live" and current_mode(eng) != "live":
            return {"ok": False, "error": "mode_not_allowed"}
        if not ad.approver_ready(eng, approver_id):
            return {"ok": False, "error": "device_not_enrolled"}
        if surface == "phone":
            owner = ad.cookie_device(eng, device_cookie)
            if owner is None:
                return {"ok": False, "error": "device_not_enrolled"}
            if owner[0] != approver_id:
                return {"ok": False, "error": "device_mismatch"}
        joined = [j for j in rec.get("joined") or [] if isinstance(j, dict)]
        for j in joined:
            if j.get("approver_id") == approver_id or tk.name_key(j.get("name")) == tk.name_key(typed):
                return {"ok": False, "error": "same_person"}
        all_targets = list(targets) + [t for t in incident_targets(eng, inc) if t not in targets]
        why = cosign.blast_radius_conflict(eng, approver_id, targets=all_targets, now=now)
        if why is not None:
            events.append(("approver_excluded", {"approver_id": approver_id, "handshake_id": handshake_id,
                                                 "reason": why, "stage": "seal_join"}, False))
            return {"ok": False, "error": "in_blast_radius"}
        proof = ad.verify_code(eng, approver_id, str(device_code or "").strip(), purpose=f"seal:{handshake_id}",
                               bind=handshake_id, device_cookie=device_cookie if surface == "phone" else None, now=now)
        if proof is None:
            locked = ad.code_locked(eng, approver_id, phone=surface == "phone", now=now)
            return {"ok": False, "error": "device_code_locked" if locked else "device_code_invalid"}
        for j in joined:
            if j.get("device_id") == proof.device_id:
                return {"ok": False, "error": "same_device"}
        entry: Dict[str, Any] = {"approver_id": approver_id, "name": proof.name, "device_id": proof.device_id,
                                 "surface": surface, "confirmed_mode": mode, "authenticated_at": _iso(now),
                                 "totp_step": proof.totp_step}
        if surface == "phone" and isinstance(client, Mapping) and isinstance(client.get("join_token_sha256"), str):
            entry["join_token_sha256"] = client["join_token_sha256"]
        joined.append(entry)
        rec["joined"] = joined
        events.append(("seal_joined", {"handshake_id": handshake_id, "incident_id": inc, "approver_id": approver_id,
                                       "device_id": proof.device_id, "surface": surface}, False))
        if len(joined) < 2:
            _save_handshakes(eng, inc, doc)
            return {"ok": True, "joined": 1, "seal_id": None}
        seal = _mint(eng, inc, handshake_id, rec, joined, now)
        rec["state"] = "sealed"
        rec["seal_id"] = seal["seal_id"]
        _save_handshakes(eng, inc, doc)
    # Anchor outside the seal lock (the manifest has its own lock); an unanchored seal never passes check, so a
    # manifest lock that is busy for a moment (another process anchoring) is retried instead of leaving a minted
    # seal that can never become active (E2E S20 under load).
    if not _anchor_seal(eng, inc, seal["seal_sha256"]):
        return {"ok": False, "error": "io_error"}
    events.append(("seal_minted", {"seal_id": seal["seal_id"], "incident_id": inc, "mode": seal["mode"],
                                   "approver_ids": [a["approver_id"] for a in seal["approvers"]]}, True))
    return {"ok": True, "joined": 2, "seal_id": seal["seal_id"]}


def _manifest_lines(eng: PathLike) -> int:
    mf = Path(eng) / "evidence" / "evidence-manifest.jsonl"
    try:
        return sum(1 for ln in mf.read_text(encoding="utf-8").splitlines() if ln.strip()) if mf.is_file() else 0
    except OSError:
        return 0


def _mint(eng: PathLike, inc: str, hid: str, rec: Mapping[str, Any], joined: List[Dict[str, Any]], now: datetime
          ) -> Dict[str, Any]:
    ttl = settings_values(eng)["seal_ttl_minutes"]
    hard = now + timedelta(hours=HARD_MAX_HOURS)
    fp = scope_fingerprint(eng)
    seal: Dict[str, Any] = {
        "schema": SEAL_SCHEMA, "incident_id": inc, "seal_id": "SEAL-" + secrets.token_hex(4).upper(),
        "mode": rec.get("requested_mode"), "engagement_mode_at_seal": current_mode(eng),
        "sealed_at": _iso(now), "inactivity_ttl_minutes": ttl, "last_activity_at": _iso(now),
        "expires_at": _iso(min(hard, now + timedelta(minutes=ttl))), "hard_expires_at": _iso(hard),
        "approvers": [dict(j) for j in joined[:2]], "never_isolate_classes": list(NEVER_ISOLATE_CLASSES),
        "scope_sha256": fp["scope_sha256"], "active_defence_sha256": fp["active_defence_sha256"],
        "handshake_id": hid, "manifest_anchor_seq": _manifest_lines(eng) + 1,
        "revoked": False, "revoked_at": None, "revoked_reason": None}
    seal["seal_sha256"] = seal_hash(seal)
    _write(seal_path(eng, inc), _signed(eng, b"session-seal|", seal))
    return seal


# ------------------------------------------------------------------------------------------ invites ---
def request_join_link(eng: PathLike, handshake_id: str, *, approver_id: str,
                      send: Optional[Callable[[Mapping[str, Any], Mapping[str, str]], Any]] = None,
                      now: Optional[datetime] = None) -> Dict[str, Any]:
    """Send one single-use phone link for joining the handshake to ``approver_id``'s own channel."""
    n = _now(now).replace(microsecond=0)
    try:
        from axoltek.alerting import config as acfg
        from axoltek.alerting import notify
        from axoltek.swarm import approver_devices as ad
        from axoltek.swarm import cosign
        if not isinstance(handshake_id, str) or not _HS_ID.fullmatch(handshake_id):
            return {"ok": False, "error": "not_found"}
        reg = ad.registered_approvers(eng)
        if not isinstance(approver_id, str) or approver_id not in reg or not reg[approver_id]["channels"]:
            return {"ok": False, "error": "no_second_approver"}
        cfg = acfg.load(eng)
        base = str((cfg.get("service") or {}).get("publicBaseUrl") or "").strip().rstrip("/")
        if not base:
            return {"ok": False, "error": "service_not_set_up"}
        token = secrets.token_urlsafe(32)
        th = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with _lock(eng):
            hit = _find_handshake(eng, handshake_id)
            if hit is None:
                return {"ok": False, "error": "not_found"}
            inc, doc, rec = hit
            if not _hs_open(rec, n):
                return {"ok": False, "error": "expired"}
            from axoltek.trust import tickets as tk
            for j in rec.get("joined") or []:
                if j.get("approver_id") == approver_id or tk.name_key(j.get("name")) == tk.name_key(reg[approver_id]["name"]):
                    return {"ok": False, "error": "same_person"}
            why = cosign.blast_radius_conflict(eng, approver_id, targets=incident_targets(eng, inc), now=n)
            if why is not None:
                exclusion = {"approver_id": approver_id, "handshake_id": handshake_id, "reason": why,
                             "stage": "seal_invite"}
            else:
                exclusion = None
                exp = min(_parse(rec["expires_at"]), n + timedelta(seconds=INVITE_TTL_S))
                invites = rec.setdefault("invites", {})
                for inv in invites.values():
                    if isinstance(inv, dict) and inv.get("approver_id") == approver_id and inv.get("state") == "sent":
                        inv["state"] = "superseded"
                invites[th] = {"approver_id": approver_id, "expires_at": _iso(exp), "state": "sent",
                               "failed_attempts": 0, "created_at": _iso(n)}
                _save_handshakes(eng, inc, doc)
        if exclusion is not None:
            _audit(eng, "approver_excluded", exclusion, n)
            return {"ok": False, "error": "in_blast_radius"}
        short = acfg.short_id(cfg, _scope(eng))
        msg = notify.build_message(short, "high", "seal_invite", handshake_id, f"{base}/v1/seal/{token}")
        approver = next((dict(a) for a in cfg.get("approvers") or []
                         if isinstance(a, Mapping) and str(a.get("id")) == approver_id), None)
        sender = send or cosign._default_send(eng, cfg)
        try:
            ok = bool(sender(approver, msg)) if approver else False
        except Exception:
            ok = False
        if not ok:
            with _lock(eng):
                hit = _find_handshake(eng, handshake_id)
                if hit is not None:
                    inv = (hit[2].get("invites") or {}).get(th)
                    if isinstance(inv, dict):
                        inv["state"] = "refused"
                        _save_handshakes(eng, hit[0], hit[1])
            return {"ok": False, "error": "send_failed"}
        return {"ok": True, "expires_at": _iso(exp), "channel_kind": cosign._channel_kind(cfg, approver)}
    except Exception:
        return {"ok": False, "error": "send_failed"}


def _find_invite(eng: PathLike, token: Any) -> Optional[Tuple[str, Dict[str, Any], str, Dict[str, Any], str,
                                                              Dict[str, Any]]]:
    """``(incident_id, doc, handshake_id, handshake, token_hash, invite)``."""
    if not isinstance(token, str) or not _TOKEN.fullmatch(token):
        return None
    th = hashlib.sha256(token.encode("utf-8")).hexdigest()
    for hp in _handshake_files(eng):
        doc = _load_handshakes(eng, hp.parent.name)
        for hid, rec in doc["handshakes"].items():
            if not isinstance(rec, dict):
                continue
            for k, inv in (rec.get("invites") or {}).items():
                if isinstance(inv, dict) and hmac.compare_digest(str(k), th):
                    return hp.parent.name, doc, hid, rec, th, inv
    return None


def _join_csrf(eng: PathLike, th: str, hid: str) -> str:
    from axoltek.alerting import approvals
    return hmac.new(approvals._service_key(eng), f"seal-join|{th}|{hid}".encode(), hashlib.sha256).hexdigest()


def _t(lang: str):
    from axoltek.swarm import approver_devices as ad
    return ad.page_translator(lang, PAGE_EN)


def _msg_page(key: str, lang: str) -> str:
    from axoltek.swarm import approver_devices as ad
    t = _t(lang)
    return ad.page_html(t("swarm.seal.page.title"),
                        f"<h1>{html.escape(t('swarm.seal.page.title'))}</h1><p>{html.escape(t(key))}</p>", lang)


def _invite_state_page(rec: Mapping[str, Any], inv: Mapping[str, Any], now: datetime, lang: str) -> Optional[str]:
    if inv.get("state") == "used":
        return _msg_page("swarm.cosign.page.used", lang)
    if inv.get("state") != "sent":
        return _msg_page("swarm.cosign.page.invalid", lang)
    exp = _parse(inv.get("expires_at"))
    if exp is None or now >= exp or not _hs_open(rec, now):
        return _msg_page("swarm.seal.page.expired", lang)
    return None


def render_join_get(eng: PathLike, token: str, *, lang: str = "en", device_cookie: Optional[str] = None,
                    now: Optional[datetime] = None) -> str:
    """The phone page for joining a war room. Opening it joins nothing."""
    from axoltek.swarm import approver_devices as ad
    n = _now(now)
    try:
        hit = _find_invite(eng, token)
        if hit is None:
            return _msg_page("swarm.cosign.page.invalid", lang)
        inc, _doc, hid, rec, th, inv = hit
        page = _invite_state_page(rec, inv, n, lang)
        if page is not None:
            return page
        owner = ad.cookie_device(eng, device_cookie)
        if owner is None or owner[0] != inv.get("approver_id"):
            return _msg_page("swarm.cosign.page.device_required", lang)
        t = _t(lang)
        mode_key = "swarm.seal.page.mode_live" if rec.get("requested_mode") == "live" else "swarm.seal.page.mode_dry_run"
        form = ("<form method=\"post\">"
                f"<input type=\"hidden\" name=\"csrf\" value=\"{_join_csrf(eng, th, hid)}\">"
                f"<label>{html.escape(t('swarm.cosign.page.name_label'))}"
                "<input name=\"typed_name\" autocomplete=\"off\" required maxlength=\"120\"></label>"
                f"<label>{html.escape(t('swarm.cosign.page.device_code_label'))}"
                "<input name=\"device_code\" autocomplete=\"one-time-code\" inputmode=\"numeric\" pattern=\"[0-9]{6}\" "
                "required maxlength=\"6\"></label>"
                f"<label><input type=\"checkbox\" name=\"confirm_mode\" value=\"on\" required> "
                f"{html.escape(t('swarm.seal.page.confirm_mode'))}</label>"
                f"<button type=\"submit\">{html.escape(t('swarm.seal.page.button'))}</button></form>")
        body = (f"<h1>{html.escape(t('swarm.seal.page.title'))}</h1>"
                f"<p>{html.escape(t('swarm.seal.page.intro'))}</p>"
                f"<p class=\"warn\">{html.escape(t(mode_key))}</p>"
                f"<p>{html.escape(t('swarm.cosign.page.no_approve_on_open'))}</p>{form}")
        return ad.page_html(t("swarm.seal.page.title"), body, lang)
    except Exception:
        return _msg_page("swarm.cosign.page.invalid", lang)


_JOIN_ERROR_PAGES = {
    "not_real_name": "swarm.cosign.page.wrong_name", "wrong_name": "swarm.cosign.page.wrong_name",
    "device_code_invalid": "swarm.cosign.page.device_code_wrong",
    "device_code_locked": "swarm.cosign.page.device_code_wrong", "device_not_enrolled":
        "swarm.cosign.page.device_required", "device_mismatch": "swarm.cosign.page.device_required",
    "gui_session": "swarm.cosign.page.device_required", "same_person": "swarm.cosign.page.two_people",
    "same_device": "swarm.cosign.page.two_people", "in_blast_radius": "swarm.cosign.page.blast_radius",
    "expired": "swarm.seal.page.expired", "mode_not_allowed": "swarm.seal.page.expired",
    "mode_mismatch": "swarm.cosign.page.csrf"}


def join_post(eng: PathLike, token: str, form: Mapping[str, str], *, device_cookie: Optional[str],
              client: Mapping[str, Any], lang: str = "en", now: Optional[datetime] = None) -> str:
    n = _now(now).replace(microsecond=0)
    if isinstance(client, Mapping) and client.get("gui_session"):
        return _msg_page("swarm.cosign.page.device_required", lang)
    form = form if isinstance(form, Mapping) else {}
    try:
        hit = _find_invite(eng, token)
        if hit is None:
            return _msg_page("swarm.cosign.page.invalid", lang)
        inc, _doc, hid, rec, th, inv = hit
        page = _invite_state_page(rec, inv, n, lang)
        if page is not None:
            return page
        if not hmac.compare_digest(str(form.get("csrf") or ""), _join_csrf(eng, th, hid)):
            return _msg_page("swarm.cosign.page.csrf", lang)
        if str(form.get("confirm_mode") or "") != "on":
            return _msg_page("swarm.cosign.page.csrf", lang)
        res = join(eng, hid, approver_id=str(inv.get("approver_id")), typed_name=str(form.get("typed_name") or ""),
                   device_code=str(form.get("device_code") or ""), confirmed_mode=str(rec.get("requested_mode")),
                   surface="phone", device_cookie=device_cookie,
                   client={"gui_session": False, "join_token_sha256": th}, now=n)
        with _lock(eng):
            again = _find_invite(eng, token)
            if again is not None:
                inc2, doc2, _hid2, _rec2, _th2, inv2 = again
                if res.get("ok"):
                    inv2["state"] = "used"
                elif res.get("error") in ("not_real_name", "wrong_name", "device_code_invalid", "device_code_locked"):
                    inv2["failed_attempts"] = int(inv2.get("failed_attempts") or 0) + 1
                    if inv2["failed_attempts"] >= MAX_FAILED_ATTEMPTS:
                        inv2["state"] = "refused"
                _save_handshakes(eng, inc2, doc2)
        if res.get("ok"):
            return _msg_page("swarm.seal.page.done", lang)
        return _msg_page(_JOIN_ERROR_PAGES.get(str(res.get("error")), "swarm.cosign.page.invalid"), lang)
    except Exception:
        return _msg_page("swarm.cosign.page.invalid", lang)


# -------------------------------------------------------------------------------------------- status ---
def status(eng: PathLike, incident_id: Optional[str] = None, now: Optional[datetime] = None) -> Dict[str, Any]:
    n = _now(now)
    try:
        seals = []
        for p in _seal_files(eng):
            if incident_id is not None and p.parent.name != incident_id:
                continue
            seal = _read(p)
            if not isinstance(seal, dict):
                continue
            reason, _persist = _evaluate(eng, p, seal, require_live=False, now=n)
            if reason is None:
                state = "active"
            elif reason == "swarm.live.refuse.seal_expired":
                state = "expired"
            else:
                state = "revoked"
            exp = _parse(seal.get("expires_at"))
            valid = reason not in ("swarm.live.refuse.seal_invalid",)
            seals.append({"incident_id": p.parent.name, "seal_id": seal.get("seal_id"), "state": state,
                          "reason_key": reason, "valid": valid,
                          "mode": seal.get("mode") if seal.get("mode") in MODES else None,
                          "revoked_reason": seal.get("revoked_reason") if valid else None,
                          "approvers": [{"name": str(a.get("name") or ""), "surface": a.get("surface")}
                                        for a in (seal.get("approvers") or []) if isinstance(a, dict)][:2]
                          if valid else [],
                          "expires_at": seal.get("expires_at") if valid else None,
                          "remaining_s": max(0, int((exp - n).total_seconds())) if exp and state == "active" else 0})
        handshakes = []
        for hp in _handshake_files(eng):
            if incident_id is not None and hp.parent.name != incident_id:
                continue
            doc = _load_handshakes(eng, hp.parent.name)
            for hid, rec in doc["handshakes"].items():
                if isinstance(rec, dict) and _hs_open(rec, n):
                    handshakes.append({"handshake_id": hid, "incident_id": hp.parent.name,
                                       "requested_mode": rec.get("requested_mode"),
                                       "joined": [str(j.get("name") or "") for j in rec.get("joined") or []
                                                  if isinstance(j, dict)],
                                       "expires_at": rec.get("expires_at")})
        return {"ok": True, "seals": seals, "handshakes": handshakes}
    except Exception:
        return {"ok": False, "error": "io_error", "seals": [], "handshakes": []}


__all__ = [
    "SEAL_SCHEMA", "MODES", "TTL_MIN", "TTL_MAX", "TTL_DEFAULT", "HARD_MAX_HOURS", "HANDSHAKE_TTL_S", "STATES",
    "LIVE_TYPED_TOKEN", "SealCheck", "get_engagement_mode", "set_engagement_mode", "get_settings", "save_settings",
    "active_defence", "permission_allowed", "host_allowed", "identity_allowed", "scope_fingerprint",
    "open_handshake", "join", "request_join_link", "render_join_get", "join_post", "check", "touch", "revoke",
    "revoke_all", "revoke_for_device", "status", "current_mode", "active_seal_for_incident", "load_seal",
]
