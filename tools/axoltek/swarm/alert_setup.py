# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Alerts and second person, set up in the app (Wave 4, docs/dev/SWARM-WAVE4-CONTRACT.md 3.5).

Everything a person needs for the phone link (Wave 3 co-sign) and the alert service, without editing a file or
setting an environment variable:

* two named approvers (``first`` / ``second`` slot), each with their own ntfy topic (phone push; a topic is a long
  random secret, so no token or environment variable is needed). The topic is never returned by :func:`get_setup`.
  The first person's topic is shown on request (:func:`phone_setup`). The **second** person's topic is shown only
  while a short pairing window is open (``PAIRING_S`` after it was created by :func:`save_approver` or
  :func:`new_code`), because the co-sign link for a Tier 3 step is delivered to that topic: if the first person could
  read it again later, they could confirm the "second person" step alone. :func:`new_code` makes a fresh topic (the old
  one stops working and co-sign links already sent to it are withdrawn);
* the public address the phone opens (https, or http on this computer / a private network address);
* the command that starts the alert service on this computer only (never a network-wide bind).

``alerting.json`` is created from the shipped template when missing; the template's example approvers and channels
are always replaced, never kept. ``execution.live`` and ``deception.autoResponse`` (the decoy carve-out) are never
changed here. Nothing is sent unless :func:`send_test` is called, and then only through the ``send`` the caller
passes (the GUI passes its own; tests pass a fake).
"""

from __future__ import annotations

import ipaddress
import json
import secrets
from pathlib import Path
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Union
from urllib.parse import urlsplit

CHANNEL_KINDS = ("ntfy",)
#: Wave C adds up to three backup approvers (paged by the escalation timer, swarm/cosign.py).
SLOTS = ("first", "second", "backup_1", "backup_2", "backup_3")
DEFAULT_SERVER = "https://ntfy.sh"
LOOPBACK_BIND = "127.0.0.1"
_TEMPLATE_IDS = ("approver-1", "approver-2")
_RFC1918 = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
#: How long the second person's phone code may be shown after it was made (seconds).
PAIRING_S = 10 * 60
PAIRING_SCHEMA = "axoltek.swarm.alert-pairing/1"
#: Problems the "reset alert settings" action repairs (fixed safe values from the shipped template).
RESETTABLE = ("service_setting", "source_setting", "device_key", "block_adapter")

#: alerting.config.validate / blocking_problems English text -> swarm.alertsetup.problem.<code>
_PROBLEM_PATTERNS = (
    ("approver id '", "approver_id"),
    ("name must be a real person", "approver_name"),
    ("share channel", "shared_channel"),
    ("deliver to the same destination", "shared_channel"),
    ("references unknown channel", "unknown_channel"),
    (".type must be one of", "channel_type"),
    ("service.trustedProxies", "service_setting"),
    ("source '", "source_setting"),
    ("device entry", "device_key"),
    ("blockAdapter", "block_adapter"),
    ("not two distinct, real named people", "same_person"),
)


def _err(code: str, **kw: Any) -> Dict[str, Any]:
    out = {"ok": False, "error": code}
    out.update(kw)
    return out


def _cfg_path(eng: Union[str, Path]) -> Path:
    return Path(eng) / "alerting.json"


def _scope(eng: Union[str, Path]) -> Optional[Dict[str, Any]]:
    try:
        doc = json.loads((Path(eng) / "scope.json").read_text(encoding="utf-8-sig"))
        return doc if isinstance(doc, dict) else None
    except Exception:
        return None


def problem_code(text: str, approvers: int = 2) -> str:
    t = str(text or "")
    # Both the validate() and blocking_problems() wordings depend on how many people are set up: with fewer than two
    # the honest problem is "add a (second) person", not "the two must be different" (integration fix, contract 8.3).
    if "at least two distinct named approvers" in t or "not two distinct, real named people" in t:
        return "no_approvers" if approvers == 0 else ("one_approver" if approvers == 1 else "same_person")
    for pat, code in _PROBLEM_PATTERNS:
        if pat in t:
            return code
    return "other"


def url_ok(url: Any) -> bool:
    """https anywhere, or http only on this computer or a private (RFC 1918 / loopback) address."""
    try:
        s = str(url or "").strip()
        if not s or len(s) > 300 or any(c.isspace() for c in s):
            return False
        u = urlsplit(s)
        if u.username or u.password or not u.hostname:
            return False
        if u.scheme == "https":
            return True
        if u.scheme != "http":
            return False
        host = u.hostname
        if host == "localhost":
            return True
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or any(ip in n for n in _RFC1918)
    except ValueError:
        return False


def _server_ok(url: Any) -> bool:
    try:
        u = urlsplit(str(url or "").strip())
        return u.scheme == "https" and bool(u.hostname) and not u.username and not u.password \
            and len(str(url)) <= 200 and not any(c.isspace() for c in str(url).strip())
    except ValueError:
        return False


def _load(eng: Union[str, Path]) -> Dict[str, Any]:
    from axoltek.alerting import config as acfg
    return acfg.load(eng)


def _template_raw() -> Dict[str, Any]:
    from axoltek.alerting import config as acfg
    try:
        doc = json.loads(Path(acfg.TEMPLATE_PATH).read_text(encoding="utf-8-sig"))
    except Exception:
        doc = {"schema": "axoltek.alerting-config/1"}
    doc = doc if isinstance(doc, dict) else {}
    doc["approvers"] = []                         # the template's examples are never kept
    doc["channels"] = {}
    doc.setdefault("execution", {"live": False})
    return doc


def _ensure(raw: Dict[str, Any]) -> None:
    """Turn an empty raw config into the template (placeholders removed) and drop template examples."""
    if not raw:
        raw.update(_template_raw())
    raw["approvers"] = [a for a in (raw.get("approvers") or []) if isinstance(a, dict)
                        and not (str(a.get("id")) in _TEMPLATE_IDS and str(a.get("name", "")).startswith("REPLACE"))]
    chans = raw.get("channels") if isinstance(raw.get("channels"), dict) else {}
    raw["channels"] = {k: v for k, v in chans.items()
                       if not (isinstance(v, dict) and str(v.get("topic", "")).startswith("REPLACE"))}


def _pairing_path(eng: Union[str, Path]) -> Path:
    from axoltek.swarm import SWARM_DIRNAME
    return Path(eng) / SWARM_DIRNAME / "alert-pairing.json"


def _now(now: Optional[datetime]) -> datetime:
    n = now or datetime.now(timezone.utc)
    return n if n.tzinfo else n.replace(tzinfo=timezone.utc)


def _open_pairing(eng: Union[str, Path], approver_id: str, now: Optional[datetime] = None) -> None:
    from axoltek.swarm.stateio import atomic_write, iso, read_json
    p = _pairing_path(eng)
    doc = read_json(p) or {}
    win = doc.get("windows") if isinstance(doc.get("windows"), dict) else {}
    win[str(approver_id)] = iso(_now(now) + timedelta(seconds=PAIRING_S))
    p.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(p, {"schema": PAIRING_SCHEMA, "windows": win})


def _close_pairing(eng: Union[str, Path], approver_id: str) -> None:
    from axoltek.swarm.stateio import atomic_write, read_json
    p = _pairing_path(eng)
    doc = read_json(p)
    if not isinstance(doc, dict) or not isinstance(doc.get("windows"), dict):
        return
    doc["windows"].pop(str(approver_id), None)
    atomic_write(p, {"schema": PAIRING_SCHEMA, "windows": doc["windows"]})


def pairing_open(eng: Union[str, Path], approver_id: str, now: Optional[datetime] = None) -> bool:
    from axoltek.swarm.stateio import parse_ts, read_json
    try:
        doc = read_json(_pairing_path(eng))
        until = parse_ts(((doc or {}).get("windows") or {}).get(str(approver_id)))
        return until is not None and _now(now) < until
    except Exception:
        return False


def _approver_id(slot: str) -> str:
    return f"approver-{slot}"


def _channel_name(slot: str) -> str:
    return f"ntfy-approver-{slot}"


def _slot_of(a: Mapping[str, Any]) -> Optional[str]:
    aid = str(a.get("id") or "")
    for s in SLOTS:
        if aid == _approver_id(s):
            return s
    return None


# ------------------------------------------------------------------------------------------ read ----
def get_setup(eng: Union[str, Path]) -> Dict[str, Any]:
    try:
        from axoltek.alerting import config as acfg
        exists = _cfg_path(eng).is_file()
        cfg = _load(eng)
        scope = _scope(eng)
        approvers: List[Dict[str, Any]] = []
        chans = cfg.get("channels") or {}
        raw_approvers = [a for a in cfg.get("approvers") or [] if isinstance(a, Mapping)] if exists else []
        for i, a in enumerate(raw_approvers):
            ch = chans.get((a.get("channels") or [None])[0]) if a.get("channels") else None
            approvers.append({"id": str(a.get("id") or ""),
                              "slot": _slot_of(a) or ("first" if i == 0 else "second"),
                              "name": str(a.get("name") or ""),
                              "channel_kind": str((ch or {}).get("type") or "") if isinstance(ch, Mapping) else "",
                              "server_url": str((ch or {}).get("url") or "") if isinstance(ch, Mapping) else ""})
        svc = cfg.get("service") or {}
        public = str(svc.get("publicBaseUrl") or "")
        problems: List[str] = []
        if exists:
            for p in acfg.validate(cfg, scope):
                code = problem_code(p, len(raw_approvers))
                if code not in problems:
                    problems.append(code)
        else:
            problems.append("no_approvers")
        pub_ok = url_ok(public)
        if not pub_ok and "public_url" not in problems:
            problems.append("public_url")
        blocking = acfg.blocking_problems(cfg, scope) if exists else []
        return {"ok": True, "exists": exists, "approvers": approvers, "public_base_url": public,
                "public_base_url_ok": pub_ok, "bind": LOOPBACK_BIND,
                "port": int(svc.get("port") or acfg.DEFAULT_PORT),
                "problems": ["swarm.alertsetup.problem." + c for c in problems],
                "can_start": exists and not blocking}
    except Exception:
        return _err("io_error")


# ----------------------------------------------------------------------------------------- write ----
def save_approver(eng: Union[str, Path], *, slot: str, name: str, server_url: str = DEFAULT_SERVER,
                  now: Optional[datetime] = None) -> Dict[str, Any]:
    from axoltek.trust import tickets as tk
    if slot not in SLOTS:
        return _err("bad_slot")
    nm = str(name or "").strip()
    if not nm:
        return _err("name_required")
    if not tk.is_real_name(nm):
        return _err("not_real_name")
    server = str(server_url or DEFAULT_SERVER).strip().rstrip("/")
    if not _server_ok(server):
        return _err("bad_url")
    result: Dict[str, Any] = {}

    def mutate(raw: Dict[str, Any]) -> None:
        before = json.loads(json.dumps(raw)) if raw else {}
        _ensure(raw)
        for a in raw["approvers"]:
            # One person holds one slot only: the same name in any other slot is refused.
            if _slot_of(a) not in (None, slot) and tk.name_key(a.get("name")) == tk.name_key(nm):
                result["error"] = "same_person"
                return
        aid, cname = _approver_id(slot), _channel_name(slot)
        old = raw["channels"].get(cname) if isinstance(raw["channels"].get(cname), dict) else None
        old_a = next((a for a in raw["approvers"] if _slot_of(a) == slot), None)
        same = (old is not None and old_a is not None and str(old.get("url", "")).rstrip("/") == server
                and tk.name_key(old_a.get("name")) == tk.name_key(nm) and old.get("topic"))
        topic = str(old["topic"]) if same else secrets.token_urlsafe(24)
        raw["channels"][cname] = {"type": "ntfy", "url": server, "topic": topic}
        raw["approvers"] = [a for a in raw["approvers"] if _slot_of(a) != slot] + \
            [{"id": aid, "name": nm, "channels": [cname]}]
        raw["approvers"].sort(key=lambda a: (SLOTS.index(_slot_of(a)) if _slot_of(a) else 9, str(a.get("id"))))
        result.update(approver_id=aid, topic=topic, new_topic=not same, before=before)
        if old_a is None:
            result["change"] = "added"
        elif tk.name_key(old_a.get("name")) != tk.name_key(nm):
            result.update(change="replaced", old_name=str(old_a.get("name") or ""))
        elif not same:
            result["change"] = "channel"

    try:
        _apply(eng, mutate, result)
    except Exception:
        return _err("io_error")
    if result.get("error"):
        return _err(result["error"])
    aid = result["approver_id"]
    if result.get("change"):
        _approver_changed(eng, aid, result["change"], result.get("before"), result.get("old_name"), now)
    if slot != "first":
        # Every person other than the first (second and backups) gets the second-person rule.
        # Saving the same person again keeps their topic but does not show it again (see phone_setup).
        if result.get("new_topic"):
            _open_pairing(eng, aid, now)
            _revoke_links(eng, aid)
        elif not pairing_open(eng, aid, now):
            return {"ok": True, "approver_id": aid, "phone_setup": None, "shown_once": True}
    return {"ok": True, "approver_id": aid, "phone_setup": {"server_url": server, "topic": result["topic"]}}


def _approver_changed(eng: Union[str, Path], approver_id: str, change: str, before: Optional[Mapping[str, Any]],
                      old_name: Optional[str], now: Optional[datetime]) -> None:
    """Tell the devices store (``approver_devices.approver_changed``): the previous person's phones are revoked, a
    later "first phone" waits for the change hold, and the other approvers are told."""
    try:
        from axoltek.swarm import approver_devices
        approver_devices.approver_changed(eng, approver_id, change=change, old_name=old_name, before_cfg=before,
                                          now=now)
    except Exception:
        pass


def _revoke_links(eng: Union[str, Path], approver_id: str) -> None:
    try:
        from axoltek.swarm import cosign
        cosign.revoke_for_approver(eng, approver_id, reason="new_code")
    except Exception:
        pass


def _apply(eng: Union[str, Path], mutate: Callable[[Dict[str, Any]], None], result: Dict[str, Any]) -> None:
    """Locked read-modify-write; ``execution.live`` and ``deception.autoResponse`` are put back exactly as they were
    (or as the template has them) whatever the mutation did, and a refused change writes nothing new."""
    from axoltek.alerting import config as acfg

    def guarded(raw: Dict[str, Any]) -> None:
        before = json.loads(json.dumps(raw)) if raw else None
        keep_exec = json.loads(json.dumps(raw.get("execution"))) if "execution" in raw else None
        keep_dec = json.loads(json.dumps((raw.get("deception") or {}).get("autoResponse"))) \
            if isinstance(raw.get("deception"), dict) and "autoResponse" in raw["deception"] else None
        mutate(raw)
        if result.get("error"):
            raw.clear()
            if before:
                raw.update(before)
            else:
                raw.update(_template_raw())
            return
        if keep_exec is not None:
            raw["execution"] = keep_exec
        if keep_dec is not None:
            raw.setdefault("deception", {})["autoResponse"] = keep_dec

    acfg.update_raw(eng, guarded)


def phone_setup(eng: Union[str, Path], approver_id: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    """The server and topic to enter in the ntfy app. For the second person only while their pairing window is
    open (``shown_once`` otherwise: make a new code with them present)."""
    try:
        cfg = _load(eng) if _cfg_path(eng).is_file() else {}
        for a in cfg.get("approvers") or []:
            if isinstance(a, Mapping) and str(a.get("id") or "") == str(approver_id or ""):
                if _slot_of(a) != "first" and not pairing_open(eng, str(approver_id), now):
                    return _err("shown_once")
                for cname in a.get("channels") or []:
                    ch = (cfg.get("channels") or {}).get(cname)
                    if isinstance(ch, Mapping) and ch.get("type") == "ntfy" and ch.get("topic"):
                        return {"ok": True, "server_url": str(ch.get("url") or DEFAULT_SERVER),
                                "topic": str(ch["topic"])}
        return _err("not_found")
    except Exception:
        return _err("io_error")


def new_code(eng: Union[str, Path], approver_id: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    """A fresh private topic for one person (do it with that person present). The old topic stops getting messages,
    co-sign links already sent to it are withdrawn, and for the second person a new pairing window opens."""
    if not _cfg_path(eng).is_file():
        return _err("not_found")
    result: Dict[str, Any] = {}

    def mutate(raw: Dict[str, Any]) -> None:
        aps = [a for a in raw.get("approvers") or [] if isinstance(a, dict)]
        hit = next((a for a in aps if str(a.get("id") or "") == str(approver_id or "")), None)
        chans = raw.get("channels") if isinstance(raw.get("channels"), dict) else {}
        cname = next((c for c in (hit or {}).get("channels") or []
                      if isinstance(chans.get(c), dict) and chans[c].get("type") == "ntfy"), None)
        if hit is None or cname is None:
            result["error"] = "not_found"
            return
        result["before"] = json.loads(json.dumps(raw))
        topic = secrets.token_urlsafe(24)
        chans[cname] = dict(chans[cname], topic=topic)
        raw["channels"] = chans
        result.update(topic=topic, server_url=str(chans[cname].get("url") or DEFAULT_SERVER),
                      slot=_slot_of(hit))

    try:
        _apply(eng, mutate, result)
    except Exception:
        return _err("io_error")
    if result.get("error"):
        return _err(result["error"])
    _revoke_links(eng, str(approver_id))
    _approver_changed(eng, str(approver_id), "channel", result.get("before"), None, now)
    if result.get("slot") != "first":
        _open_pairing(eng, str(approver_id), now)
    return {"ok": True, "approver_id": str(approver_id),
            "phone_setup": {"server_url": result["server_url"], "topic": result["topic"]}}


def reset_settings(eng: Union[str, Path]) -> Dict[str, Any]:
    """Put the alert settings that the app has no form for back to the safe values of the shipped template: where
    alerts come from (``sources``), the trusted proxy list, device links without a valid key, and an unknown blocking
    adapter. When the blocking adapter is reset, automatic blocking is switched off (a person turns it on again in its
    own panel). People, channels, the public address and ``execution.live`` are not touched."""
    if not _cfg_path(eng).is_file():
        return _err("not_found")
    from axoltek.alerting import config as acfg
    import re as _re
    tpl = _template_raw()
    fixed: List[str] = []

    def mutate(raw: Dict[str, Any]) -> None:
        keep_exec = json.loads(json.dumps(raw.get("execution"))) if "execution" in raw else None
        probs = [problem_code(p) for p in acfg.validate(raw, _scope(eng))]
        if "source_setting" in probs or any(str(p).startswith("source name") for p in acfg.validate(raw, None)):
            raw["sources"] = json.loads(json.dumps(tpl.get("sources") or {}))
            fixed.append("source_setting")
        if "service_setting" in probs:
            svc = raw.get("service") if isinstance(raw.get("service"), dict) else {}
            svc["trustedProxies"] = []
            raw["service"] = svc
            fixed.append("service_setting")
        if "device_key" in probs:
            raw["devices"] = [d for d in raw.get("devices") or [] if isinstance(d, dict)
                              and _re.fullmatch(r"[0-9a-f]{64}", str(d.get("key_hex") or ""))]
            fixed.append("device_key")
        if "block_adapter" in probs:
            dec = raw.get("deception") if isinstance(raw.get("deception"), dict) else {}
            ar = dec.get("autoResponse") if isinstance(dec.get("autoResponse"), dict) else {}
            tar = ((tpl.get("deception") or {}).get("autoResponse") or {})
            ar["blockAdapter"] = tar.get("blockAdapter", "windows_firewall")
            ar["enabled"] = False
            dec["autoResponse"] = ar
            raw["deception"] = dec
            fixed.append("block_adapter")
        if keep_exec is not None:
            raw["execution"] = keep_exec

    try:
        acfg.update_raw(eng, mutate)
    except Exception:
        return _err("io_error")
    return {"ok": True, "fixed": ["swarm.alertsetup.problem." + c for c in fixed]}


def remove_approver(eng: Union[str, Path], approver_id: str) -> Dict[str, Any]:
    if not _cfg_path(eng).is_file():
        return _err("not_found")
    result: Dict[str, Any] = {}

    def mutate(raw: Dict[str, Any]) -> None:
        aps = [a for a in raw.get("approvers") or [] if isinstance(a, dict)]
        hit = next((a for a in aps if str(a.get("id") or "") == str(approver_id or "")), None)
        if hit is None:
            result["error"] = "not_found"
            return
        result.update(before=json.loads(json.dumps(raw)), old_name=str(hit.get("name") or ""))
        raw["approvers"] = [a for a in aps if a is not hit]
        chans = raw.get("channels") if isinstance(raw.get("channels"), dict) else {}
        still = {c for a in raw["approvers"] for c in (a.get("channels") or [])}
        for c in hit.get("channels") or []:
            if c not in still:
                chans.pop(c, None)
        raw["channels"] = chans

    try:
        _apply(eng, mutate, result)
    except Exception:
        return _err("io_error")
    if result.get("error"):
        return _err(result["error"])
    _revoke_links(eng, str(approver_id))
    _approver_changed(eng, str(approver_id), "removed", result.get("before"), result.get("old_name"), None)
    try:
        _close_pairing(eng, str(approver_id))
    except Exception:
        pass
    return {"ok": True}


def set_public_url(eng: Union[str, Path], url: str) -> Dict[str, Any]:
    u = str(url or "").strip().rstrip("/")
    if not url_ok(u):
        return _err("bad_url")

    def mutate(raw: Dict[str, Any]) -> None:
        _ensure(raw)
        svc = raw.get("service") if isinstance(raw.get("service"), dict) else {}
        svc["publicBaseUrl"] = u
        svc["bind"] = LOOPBACK_BIND                 # never a network-wide bind from the app
        svc["allowNonLoopbackBind"] = False
        raw["service"] = svc

    try:
        _apply(eng, mutate, {})
    except Exception:
        return _err("io_error")
    return {"ok": True, "public_base_url": u}


# ---------------------------------------------------------------------------------- service + test ----
def service_argv(eng: Union[str, Path], *, python: str, parent_pid: Optional[int] = None) -> Dict[str, Any]:
    """The command that starts the alert service on this computer. ``parent_pid`` (the app's process id) makes the
    service stop by itself when the app is gone."""
    try:
        from axoltek.alerting import config as acfg
        if not _cfg_path(eng).is_file():
            return _err("not_ready", problems=["swarm.alertsetup.problem.no_approvers"])
        cfg = _load(eng)
        scope = _scope(eng)
        blocking = acfg.blocking_problems(cfg, scope)
        if blocking:
            n = len([a for a in cfg.get("approvers") or [] if isinstance(a, Mapping)])
            codes: List[str] = []
            for p in blocking:
                c = "swarm.alertsetup.problem." + problem_code(p, n)
                if c not in codes:
                    codes.append(c)
            return _err("not_ready", problems=codes)
        port = int((cfg.get("service") or {}).get("port") or acfg.DEFAULT_PORT)
        argv = [str(python), "-m", "axoltek.alerting", "serve", "--engagement", str(eng)]
        if isinstance(parent_pid, int) and not isinstance(parent_pid, bool) and parent_pid > 0:
            argv += ["--parent-pid", str(parent_pid)]
        return {"ok": True, "argv": argv, "bind": LOOPBACK_BIND, "port": port}
    except Exception:
        return _err("io_error")


def send_test(eng: Union[str, Path], approver_id: str, *,
              send: Optional[Callable[[Mapping[str, Any], Mapping[str, str]], Any]] = None) -> Dict[str, Any]:
    """One fixed "test" message to one approver's own channel. ``send(approver, message)``; the GUI passes its
    sender (the same one the Wave 3 phone link uses)."""
    try:
        from axoltek.alerting import config as acfg
        from axoltek.alerting import notify
        if not _cfg_path(eng).is_file():
            return _err("not_found")
        cfg = _load(eng)
        approver = next((dict(a) for a in cfg.get("approvers") or []
                         if isinstance(a, Mapping) and str(a.get("id") or "") == str(approver_id or "")), None)
        if approver is None or not approver.get("channels"):
            return _err("not_found")
        pkg = "TEST-" + "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(8))
        msg = notify.build_message(acfg.short_id(cfg, _scope(eng)), "info", "test", pkg)
        if send is None:
            from axoltek.swarm.cosign import _default_send
            send = _default_send(eng, cfg)
        ok = bool(send(approver, msg))
        return {"ok": True} if ok else _err("send_failed")
    except Exception:
        return _err("send_failed")
