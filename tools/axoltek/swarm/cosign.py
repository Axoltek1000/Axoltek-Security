# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Second person by phone link, device-bound plan approvals, approver exclusion and escalation
(docs/dev/SWARM-WAVE3-CONTRACT.md 3.5, docs/dev/MILESTONE2-WAVE-C-CONTRACT.md 3.3).

**Phone link.** After a first person approves a Tier-3 card in the GUI, the GUI asks for a **different** registered
approver (alerting.json ``approvers``). This module mints one single-use link for that person only (only the SHA-256
hash of the token is stored, in ``<eng>/swarm/cosign.json``), sends it to that person's own channel, and serves the
phone page through the alert service (``GET``/``POST /v1/cosign/<token>``). Opening the page never confirms anything;
the person must type their own registered name. Three wrong attempts burn the link. When one link of a card is
confirmed, every other link still open for that card stops working.

**Live plans (Wave C).** For a card whose action is a live plan (``LIVE-CONTAINMENT`` / ``LIVE-ROLLBACK``) the phone
page additionally needs the approver's enrolled phone (its device cookie), a current code from the authenticator app
on it, a valid war-room seal that this approver joined, and (for a device on the never-isolate list) the typed word
``ISOLATE``. Each approval is stored with its device proof in ``<eng>/swarm/device-approvals.json`` (one MAC per
record); :func:`verify_plan_approvals` checks both before a plan may run.

**Exclusion.** An approver whose own sign-in names (set in the app) are a target of the plan, or are named by an
alert in the last 24 hours (structured alert fields only), cannot approve or join (:func:`blast_radius_conflict`).

**Escalation.** :func:`escalation_tick` (called by the alert service sweep) reminds the primary approvers after a few
minutes and then pages the backup approvers who have an enrolled phone. Messages are the fixed five-field notices of
:mod:`axoltek.alerting.notify`; they never approve anything.

No network except the notifications sent through the injectable ``send``.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple, Union

from axoltek.swarm import SWARM_DIRNAME
from axoltek.trust import tickets as tk

COSIGN_SCHEMA = "axoltek.swarm.cosign/1"
COSIGN_NAME = "cosign.json"
APPROVAL_SCHEMA = "axoltek.swarm.device-approvals/1"
APPROVALS_NAME = "device-approvals.json"
ESCALATION_SCHEMA = "axoltek.swarm.escalation/1"
ESCALATION_NAME = "escalation.json"
MAX_FAILED_ATTEMPTS = 3
#: A phone link works for this many minutes by default (``packages.cosignLinkTtlMinutes`` in alerting.json may
#: shorten it, never lengthen it beyond COSIGN_TTL_MAX_MIN).
COSIGN_TTL_MIN = 15
COSIGN_TTL_MAX_MIN = 60
STATES = ("none", "sent", "confirmed", "expired", "refused")
ERRORS = ("not_found", "not_tier3", "not_waiting", "no_second_approver", "same_person", "service_not_set_up",
          "send_failed", "expired", "in_blast_radius")
LIVE_ACTIONS_DEFAULT = ("LIVE-CONTAINMENT", "LIVE-ROLLBACK")
OVERRIDE_PHRASE = "ISOLATE"
PRIMARY_SLOTS = ("first", "second")
BACKUP_SLOTS = ("backup_1", "backup_2", "backup_3")
ESCALATION_STAGES = ("waiting", "reminded", "backups_paged", "decided", "expired")
ALERT_LOOKBACK_H = 24
_COSIGN_ID = re.compile(r"^CS-[A-Z0-9]{8}$")
_CARD_ID = re.compile(r"^C-[0-9a-f]{8}$")
_PLAN_ID = re.compile(r"^LP-[0-9a-f]{8}$")
_SEAL_ID = re.compile(r"^SEAL-[0-9A-F]{8}$")
_DA_ID = re.compile(r"^DA-[0-9a-f]{8}$")
_TOKEN = re.compile(r"^[A-Za-z0-9_-]{40,64}$")
_SHORT = re.compile(r"[^A-Za-z0-9-]")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")

#: English page text (the GUI catalogue owns the translations; these are the fallbacks).
PAGE_EN = {
    "swarm.cosign.page.title": "Second approval needed",
    "swarm.cosign.page.intro": "Adaptive defence asked for a careful step. One person has already approved it. "
                               "A second, different person must agree before anything can happen.",
    "swarm.cosign.page.what": "What: {action}",
    "swarm.cosign.page.asset": "Device: {asset}",
    "swarm.cosign.page.first": "First approval by: {name}",
    "swarm.cosign.page.expires": "This link stops working at {expires} (UTC).",
    "swarm.cosign.page.name_label": "Type your full name (the name this link was sent to)",
    "swarm.cosign.page.button": "I agree",
    "swarm.cosign.page.done_live": "Thank you. Your approval is recorded. The plan runs only when both approvals "
                                   "check out, the war room is sealed and live mode is on; otherwise a dry-run report "
                                   "is made.",
    "swarm.cosign.page.done_record": "Thank you. Your approval is recorded. A person carries out this step; it does "
                                     "not run by itself.",
    "swarm.cosign.page.device_code_label": "Code from the authenticator app on this phone",
    "swarm.cosign.page.device_required": "Open this link on the phone you enrolled for approvals.",
    "swarm.cosign.page.device_code_wrong": "That code is not valid or was already used. Wait for the next code.",
    "swarm.cosign.page.plan_title": "What will happen",
    "swarm.cosign.page.override_label": "This device is on the never-isolate list. Type ISOLATE to confirm you accept "
                                        "the risk.",
    "swarm.cosign.page.blast_radius": "Your own account is named in this alert, so you cannot approve it. A backup "
                                      "approver has been asked.",
    "swarm.cosign.page.no_seal": "The war room is not sealed or has expired. Nothing was recorded.",
    "swarm.cosign.page.invalid": "This link is not valid.",
    "swarm.cosign.page.used": "This link has already been used.",
    "swarm.cosign.page.expired": "This link has expired. Ask for a new one in the app.",
    "swarm.cosign.page.wrong_name": "That name does not match the person this link was sent to.",
    "swarm.cosign.page.two_people": "Two different people must agree. The first person cannot also be the second.",
    "swarm.cosign.page.no_approve_on_open": "Opening this page does not approve anything.",
    "swarm.cosign.page.csrf": "The form expired. Open the link again.",
    "swarm.cosign.page.other_device": "Open this link on the second person's own phone, not in the browser where "
                                      "the app is open. Nothing was recorded.",
}

#: Seam: ``check(path) -> bool`` for every file this module writes (the test suite refuses paths outside the temp
#: folder). None = no extra check.
WRITE_ROOT_CHECK: Optional[Callable[[Path], bool]] = None


class CosignError(ValueError):
    def __init__(self, page_key: str):
        super().__init__(page_key)
        self.page_key = page_key


@dataclass(frozen=True)
class ApprovalCheck:
    ok: bool
    reason_key: Optional[str]          # swarm.live.refuse.* when not ok
    approvers: tuple                   # ((name, approver_id, device_id, role, at_iso), ...) exactly 2 when ok
    override_confirmed: bool


# ------------------------------------------------------------------------------------------ helpers ---
def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _now(now: Optional[datetime]) -> datetime:
    return now if isinstance(now, datetime) and now.tzinfo is not None else datetime.now(timezone.utc)


def cosign_path(eng: Union[str, Path]) -> Path:
    return Path(eng) / SWARM_DIRNAME / COSIGN_NAME


def approvals_path(eng: Union[str, Path]) -> Path:
    return Path(eng) / SWARM_DIRNAME / APPROVALS_NAME


def escalation_path(eng: Union[str, Path]) -> Path:
    return Path(eng) / SWARM_DIRNAME / ESCALATION_NAME


def _lock(eng: Union[str, Path], name: str = COSIGN_NAME):
    from axoltek.guard.lock import FileLock
    d = Path(eng) / SWARM_DIRNAME
    d.mkdir(parents=True, exist_ok=True)
    return FileLock(d / (name + ".lock"), timeout=5.0)


def token_hash(token: str) -> str:
    return hashlib.sha256(str(token).encode("utf-8")).hexdigest()


def _check_root(p: Path) -> None:
    if WRITE_ROOT_CHECK is not None and not WRITE_ROOT_CHECK(p):
        raise PermissionError("write outside the allowed folder refused")


def _load(eng: Union[str, Path]) -> Dict[str, Any]:
    from axoltek.response import governance as gov
    data = gov.load_json(cosign_path(eng), default=None)
    if not isinstance(data, dict) or data.get("schema") != COSIGN_SCHEMA or not isinstance(data.get("requests"), dict):
        return {"schema": COSIGN_SCHEMA, "requests": {}}
    return data


def _save(eng: Union[str, Path], data: Mapping[str, Any]) -> None:
    from axoltek.response import governance as gov
    _check_root(cosign_path(eng))
    gov.write_json(cosign_path(eng), dict(data))


def _alert_cfg(eng: Union[str, Path]) -> Dict[str, Any]:
    from axoltek.alerting import config as acfg
    try:
        return acfg.load(eng)
    except Exception:
        return {}


def _channel_kind(cfg: Mapping[str, Any], approver: Mapping[str, Any]) -> str:
    chans = cfg.get("channels") or {}
    for ch in approver.get("channels") or []:
        c = chans.get(ch) if isinstance(chans, Mapping) else None
        if isinstance(c, Mapping) and c.get("type"):
            return str(c.get("type"))
    return "none"


def _service_info(cfg: Mapping[str, Any]) -> Dict[str, bool]:
    base = str((cfg.get("service") or {}).get("publicBaseUrl") or "").strip()
    return {"configured": bool(cfg.get("approvers")), "public_base_url_set": bool(base)}


def _state_of(rec: Mapping[str, Any], now: datetime) -> str:
    st = rec.get("state")
    if st == "sent":
        exp = tk.parse_ts(rec.get("expires_at"))
        if exp is None or now >= exp:
            return "expired"
    return st if st in STATES else "refused"


def _latest_for_card(data: Mapping[str, Any], card_id: str) -> Optional[Dict[str, Any]]:
    """The confirmed link of a card when there is one (only one link of a card can be confirmed), else the latest."""
    best = None
    confirmed = None
    for cid, rec in (data.get("requests") or {}).items():
        if isinstance(rec, dict) and rec.get("card_id") == card_id:
            if best is None or str(rec.get("created_at") or "") >= str(best.get("created_at") or ""):
                best = dict(rec, cosign_id=cid)
            if rec.get("state") == "confirmed" and (
                    confirmed is None or str(rec.get("confirmed_at") or "") >= str(confirmed.get("confirmed_at") or "")):
                confirmed = dict(rec, cosign_id=cid)
    return confirmed or best


def _card(eng: Union[str, Path], card_id: str, now: datetime) -> Optional[Dict[str, Any]]:
    from axoltek.swarm import hitl_queue
    res = hitl_queue.list_items(eng, signer_key_id=None, now=now, include_done=True)
    for c in res.get("cards") or []:
        if c.get("card_id") == card_id:
            return c
    return None


def _engagement_short(eng: Union[str, Path]) -> str:
    try:
        from axoltek.trust.t2policy import read_scope
        eid = _SHORT.sub("", str(read_scope(Path(eng)).get("engagementId") or ""))[:16]
    except Exception:
        eid = ""
    return eid or "swarm"


def live_actions() -> Tuple[str, ...]:
    try:
        from axoltek.swarm import hitl_queue
        acts = getattr(hitl_queue, "LIVE_ACTIONS", None)
        if isinstance(acts, (tuple, list)) and acts:
            return tuple(str(a) for a in acts)
    except Exception:
        pass
    return LIVE_ACTIONS_DEFAULT


def is_live_card(card: Optional[Mapping[str, Any]]) -> bool:
    return isinstance(card, Mapping) and str(card.get("action_id") or "") in live_actions()


def _mac(eng: Union[str, Path], prefix: bytes, body: Mapping[str, Any]) -> str:
    from axoltek.swarm import approver_devices as ad
    return ad.mac_of(eng, prefix, body)


def _mac_ok(eng: Union[str, Path], prefix: bytes, doc: Mapping[str, Any]) -> bool:
    from axoltek.swarm import approver_devices as ad
    return ad.mac_ok(eng, prefix, doc)


def _audit(eng: Union[str, Path], rtype: str, data: Mapping[str, Any], now: datetime) -> None:
    try:
        from axoltek.alerting import audit
        audit.append(eng, rtype, dict(data), now=now)
    except Exception:
        pass


def _seal_ttl_minutes(eng: Union[str, Path]) -> int:
    try:
        from axoltek.swarm import session_seal
        return int(session_seal.settings_values(eng)["seal_ttl_minutes"])
    except Exception:
        return 60


# ------------------------------------------------------------------------------------------- plans ---
def plan_sha256(plan: Mapping[str, Any]) -> str:
    """sha256 of the canonical JSON of the plan without its ``plan_sha256`` field (contract 2.9)."""
    from axoltek.trust.keys import canonical_json
    return hashlib.sha256(canonical_json({k: v for k, v in plan.items() if k != "plan_sha256"})).hexdigest()


def load_plan(eng: Union[str, Path], plan_id: Any) -> Optional[Dict[str, Any]]:
    """A plan file whose stored ``plan_sha256`` matches its content, else None (read-only)."""
    try:
        if not isinstance(plan_id, str) or not _PLAN_ID.fullmatch(plan_id):
            return None
        p = Path(eng) / SWARM_DIRNAME / "live" / "plans" / f"{plan_id}.json"
        if not p.is_file():
            return None
        plan = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(plan, dict) or plan.get("plan_id") != plan_id:
            return None
        stored = str(plan.get("plan_sha256") or "")
        if not _HEX64.fullmatch(stored) or not hmac.compare_digest(stored, plan_sha256(plan)):
            return None
        return plan
    except Exception:
        return None


def _plan_targets(plan: Optional[Mapping[str, Any]]) -> List[str]:
    out: List[str] = []
    if not isinstance(plan, Mapping):
        return out
    for key in ("target_identities", "target_addresses"):
        for t in plan.get(key) or []:
            if isinstance(t, str) and t not in out:
                out.append(t)
    return out


def _card_plan(card: Mapping[str, Any]) -> Dict[str, Any]:
    d = card.get("detail") if isinstance(card.get("detail"), Mapping) else {}
    return {"plan_id": d.get("plan_id"), "plan_sha256": d.get("plan_sha256"), "incident_id": d.get("incident_id"),
            "needs_override": d.get("needs_override")}


# --------------------------------------------------------------------------------------- blast radius ---
def _ident_forms(value: Any) -> set:
    """Lower-case comparison forms of one identity: itself, a UPN's local part, a ``DOMAIN\\sam`` SAM name."""
    if not isinstance(value, str):
        return set()
    v = value.strip().lower()
    if not v or len(v) > 320:
        return set()
    out = {v}
    if "@" in v:
        local = v.split("@", 1)[0]
        if local:
            out.add(local)
    if "\\" in v:
        sam = v.rsplit("\\", 1)[1]
        if sam:
            out.add(sam)
    return out


def _alert_values(ev: Mapping[str, Any]) -> List[str]:
    """Structured fields of one stored alert that can name an account (never free-text ``detail``)."""
    vals: List[str] = []
    tgt = ev.get("target")
    if isinstance(tgt, Mapping):
        for k in ("name", "hostname", "id"):
            if isinstance(tgt.get(k), str):
                vals.append(tgt[k])
    cont = ev.get("containment")
    if isinstance(cont, Mapping) and isinstance(cont.get("params"), Mapping):
        vals.extend(str(v) for v in cont["params"].values() if isinstance(v, str))
    for k in ("user", "account", "upn"):
        if isinstance(ev.get(k), str):
            vals.append(ev[k])
    return vals


def _recent_alert_values(eng: Union[str, Path], now: datetime) -> List[str]:
    out: List[str] = []
    d = Path(eng) / "alerts"
    if not d.is_dir():
        return out
    since = now - timedelta(hours=ALERT_LOOKBACK_H)
    days = {(now - timedelta(days=i)).strftime("%Y%m%d") for i in range(0, 3)}
    for day in sorted(days):
        p = d / f"events-{day}.jsonl"
        if not p.is_file():
            continue
        try:
            with open(p, "r", encoding="utf-8") as fh:
                for i, ln in enumerate(fh):
                    if i > 50000:
                        break
                    try:
                        ev = json.loads(ln)
                    except ValueError:
                        continue
                    if not isinstance(ev, dict):
                        continue
                    at = tk.parse_ts(ev.get("received_at"))
                    if at is None or at < since or at > now + timedelta(minutes=5):
                        continue
                    out.extend(_alert_values(ev))
        except OSError:
            continue
    return out


def blast_radius_conflict(eng: Union[str, Path], approver_id: str, *, targets: Iterable[str],
                          now: Optional[datetime] = None) -> Optional[str]:
    """``"target_identity"`` | ``"open_alert"`` | None. Only the approver's own listed sign-in names are compared;
    an unreadable identity list counts as no identities (the check then cannot exclude anyone)."""
    n = _now(now)
    try:
        from axoltek.swarm import approver_devices as ad
        # current names plus names removed in the last 30 days (removing one's own account first does not help)
        idents = ad.blast_identities(eng, str(approver_id), now=n)
    except Exception:
        idents = []
    mine: set = set()
    for i in idents:
        mine |= _ident_forms(i)
    if not mine:
        return None
    for t in targets or ():
        if _ident_forms(t) & mine:
            return "target_identity"
    try:
        for v in _recent_alert_values(eng, n):
            if _ident_forms(v) & mine:
                return "open_alert"
    except Exception:
        pass
    return None


# ------------------------------------------------------------------------------------- public API ---
def list_second_approvers(eng: Union[str, Path], *, first_approver: Any, card_id: Optional[str] = None,
                          now: Optional[datetime] = None) -> Dict[str, Any]:
    """Registered approvers whose name differs from the first person (no network). With ``card_id`` of a live card,
    approvers in the blast radius of its plan are left out."""
    n = _now(now)
    try:
        cfg = _alert_cfg(eng)
        targets: Optional[List[str]] = None
        if isinstance(card_id, str) and _CARD_ID.fullmatch(card_id):
            card = _card(eng, card_id, n)
            if is_live_card(card):
                targets = _plan_targets(load_plan(eng, _card_plan(card)["plan_id"]))
        out: List[Dict[str, Any]] = []
        for a in cfg.get("approvers") or []:
            if not isinstance(a, Mapping) or not a.get("id") or not tk.is_real_name(str(a.get("name") or "")):
                continue
            if tk.name_key(a.get("name")) == tk.name_key(first_approver):
                continue
            if targets is not None and blast_radius_conflict(eng, str(a["id"]), targets=targets, now=n) is not None:
                continue
            out.append({"id": str(a["id"]), "name": str(a["name"]), "channel_kind": _channel_kind(cfg, a)})
        return {"ok": True, "approvers": out, "service": _service_info(cfg)}
    except Exception:
        return {"ok": False, "error": "not_found", "approvers": [], "service": {"configured": False,
                                                                                "public_base_url_set": False}}


def _default_send(eng: Union[str, Path], cfg: Mapping[str, Any]) -> Callable[[Mapping[str, Any], Mapping[str, str]], bool]:
    def send(approver: Mapping[str, Any], msg: Mapping[str, str]) -> bool:
        from axoltek.alerting import notify
        res = notify.Notifier(cfg).notify_approver(approver, msg)
        return any(isinstance(r, Mapping) and r.get("ok") for r in res)
    return send


def request_cosign(eng: Union[str, Path], card_id: Any, *, approver_id: Any,
                   send: Optional[Callable[[Mapping[str, Any], Mapping[str, str]], Any]] = None,
                   now: Optional[datetime] = None, supersede: bool = True,
                   event_class: str = "cosign_request") -> Dict[str, Any]:
    """Mint one single-use link for ``approver_id`` and send it only to that person's channel.

    ``send(approver, message)`` returns truthy on success; the message is built by
    ``alerting.notify.build_message`` (fixed vocabulary). The link is never returned. ``supersede`` (default) withdraws
    older open links of the card; escalation keeps them (several backups may be asked at once, the first answer
    wins)."""
    n = _now(now).replace(microsecond=0)
    try:
        if not isinstance(card_id, str) or not _CARD_ID.fullmatch(card_id):
            return {"ok": False, "error": "not_found"}
        card = _card(eng, card_id, n)
        if card is None:
            return {"ok": False, "error": "not_found"}
        if int(card.get("tier") or 0) < 3:
            return {"ok": False, "error": "not_tier3"}
        if card.get("state") == "expired":
            return {"ok": False, "error": "expired"}
        if card.get("state") != "waiting_second" or not card.get("first_approver"):
            return {"ok": False, "error": "not_waiting"}
        cfg = _alert_cfg(eng)
        approver = None
        for a in cfg.get("approvers") or []:
            if isinstance(a, Mapping) and str(a.get("id") or "") == str(approver_id or ""):
                approver = dict(a)
        if approver is None or not tk.is_real_name(str(approver.get("name") or "")) or not approver.get("channels"):
            return {"ok": False, "error": "no_second_approver"}
        if tk.name_key(approver.get("name")) == tk.name_key(card["first_approver"]):
            return {"ok": False, "error": "same_person"}
        live = is_live_card(card)
        plan_info: Dict[str, Any] = {}
        if live:
            plan_info = _card_plan(card)
            plan = load_plan(eng, plan_info["plan_id"])
            if plan is None or plan_info.get("plan_sha256") != plan.get("plan_sha256"):
                return {"ok": False, "error": "not_found"}
            why = blast_radius_conflict(eng, str(approver["id"]), targets=_plan_targets(plan), now=n)
            if why is not None:
                _audit(eng, "approver_excluded", {"approver_id": str(approver["id"]), "card_id": card_id,
                                                  "reason": why, "stage": "cosign_request"}, n)
                return {"ok": False, "error": "in_blast_radius"}
        base = str((cfg.get("service") or {}).get("publicBaseUrl") or "").strip().rstrip("/")
        if not base:
            return {"ok": False, "error": "service_not_set_up"}
        card_exp = tk.parse_ts(card.get("expires_at"))
        if card_exp is None or n >= card_exp:
            return {"ok": False, "error": "expired"}
        try:
            ttl = int((cfg.get("packages") or {}).get("cosignLinkTtlMinutes") or COSIGN_TTL_MIN)
        except (TypeError, ValueError):
            ttl = COSIGN_TTL_MIN
        exp = min(card_exp, n + timedelta(minutes=min(COSIGN_TTL_MAX_MIN, max(1, ttl))))
        token = secrets.token_urlsafe(32)
        cosign_id = "CS-" + secrets.token_hex(4).upper()
        link = f"{base}/v1/cosign/{token}"
        from axoltek.alerting import notify
        try:
            msg = notify.build_message(_engagement_short(eng), "high", event_class, cosign_id, link)
        except Exception:
            return {"ok": False, "error": "service_not_set_up"}
        item = (card.get("items") or [{}])[0]
        fa = _first_approval(eng, str(item.get("item_id") or ""))
        if fa is None or tk.name_key((fa.get("approvers") or [{}])[0].get("name")) != tk.name_key(card["first_approver"]):
            return {"ok": False, "error": "not_waiting"}
        with _lock(eng):
            data = _load(eng)
            if any(isinstance(r, dict) and r.get("card_id") == card_id and r.get("state") == "confirmed"
                   and r.get("first_ticket_id") == str(fa.get("ticket_id")) for r in data["requests"].values()):
                return {"ok": False, "error": "not_waiting"}      # already answered
            if supersede:
                for rec in data["requests"].values():
                    if isinstance(rec, dict) and rec.get("card_id") == card_id and rec.get("state") == "sent":
                        rec["state"] = "refused"          # a newer link replaces an older one
                        rec["reason"] = "superseded"
            rec_new = {
                "card_id": card_id, "item_id": item.get("item_id"), "action_id": card.get("action_id"),
                "asset": item.get("asset"), "first_approver": card["first_approver"],
                "first_ticket_id": str(fa.get("ticket_id")), "first_key_id": str(fa.get("key_id")),
                "first_issued_at": str(fa.get("issued_at")),
                "approver_id": str(approver["id"]), "approver_name": str(approver["name"]),
                "token_hash": token_hash(token), "created_at": _iso(n), "expires_at": _iso(exp), "state": "sent",
                "failed_attempts": 0, "confirmed_at": None}
            if live:
                rec_new.update({"live": True, "plan_id": plan_info["plan_id"],
                                "plan_sha256": plan_info["plan_sha256"], "incident_id": plan_info.get("incident_id"),
                                "needs_override": plan_info.get("needs_override")})
            data["requests"][cosign_id] = rec_new
            _save(eng, data)
        sender = send or _default_send(eng, cfg)
        try:
            ok = bool(sender(approver, msg))
        except Exception:
            ok = False
        if not ok:
            with _lock(eng):
                data = _load(eng)
                rec = data["requests"].get(cosign_id)
                if rec:
                    rec["state"] = "refused"
                    rec["reason"] = "send_failed"
                    _save(eng, data)
            return {"ok": False, "error": "send_failed"}
        return {"ok": True, "cosign_id": cosign_id, "expires_at": _iso(exp),
                "channel_kind": _channel_kind(cfg, approver)}
    except Exception:
        return {"ok": False, "error": "send_failed"}


def revoke_for_approver(eng: Union[str, Path], approver_id: Any, reason: str = "new_code") -> Dict[str, Any]:
    """Withdraw every co-sign link still waiting for ``approver_id`` (their phone code was replaced, their device was
    removed or they were removed): the link then shows "no longer valid" and can never confirm anything."""
    try:
        if not cosign_path(eng).is_file():
            return {"ok": True, "revoked": 0}
        n = 0
        with _lock(eng):
            data = _load(eng)
            for rec in data["requests"].values():
                if isinstance(rec, dict) and rec.get("approver_id") == str(approver_id) and rec.get("state") == "sent":
                    rec["state"] = "refused"
                    rec["reason"] = str(reason)[:40]
                    n += 1
            if n:
                _save(eng, data)
        return {"ok": True, "revoked": n}
    except Exception:
        return {"ok": False, "error": "io_error"}


def cosign_status(eng: Union[str, Path], card_id: Any, now: Optional[datetime] = None) -> Dict[str, Any]:
    try:
        rec = _latest_for_card(_load(eng), str(card_id))
        if rec is None:
            return {"ok": True, "state": "none", "approver_name": None}
        return {"ok": True, "state": _state_of(rec, _now(now)), "approver_name": rec.get("approver_name"),
                "first_ticket_id": rec.get("first_ticket_id")}
    except Exception:
        return {"ok": False, "state": "none", "approver_name": None}


def _first_approval(eng: Union[str, Path], item_id: str, ticket_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """The latest first-approval ticket of a queue item (or the one with ``ticket_id``), else None."""
    try:
        from axoltek.swarm import hitl_queue
        snap = hitl_queue.snapshot(eng)
        for t in reversed(snap["tickets"].get(item_id) or []):
            if t.get("kind") == "first_approval" and (ticket_id is None or t.get("ticket_id") == ticket_id):
                return t
    except Exception:
        return None
    return None


_MAC_FIELDS = ("card_id", "item_id", "first_ticket_id", "first_approver", "approver_id", "approver_name",
               "confirmed_name", "confirmed_at", "expires_at")


def _confirm_mac(eng: Union[str, Path], cosign_id: str, rec: Mapping[str, Any]) -> str:
    """MAC over a confirmation with the alert service's local key: a hand-written cosign.json entry (without
    that key) is not accepted as a phone confirmation."""
    from axoltek.alerting import approvals
    from axoltek.trust.keys import canonical_json
    body = {"cosign_id": cosign_id, **{k: rec.get(k) for k in _MAC_FIELDS}}
    return hmac.new(approvals._service_key(eng), b"cosign-confirm|" + canonical_json(body), hashlib.sha256).hexdigest()


def verify_confirmation(eng: Union[str, Path], cosign_id: Any, *, card_id: Any,
                        first_ticket_id: Optional[str] = None) -> bool:
    """True only for a confirmed link of exactly this card AND exactly the first approval it was sent for,
    confirmed by its registered (different) person before the link expired and after that first approval.
    ``first_ticket_id`` (finalising) must equal the first approval the link was minted for."""
    try:
        if not isinstance(cosign_id, str) or not _COSIGN_ID.fullmatch(cosign_id):
            return False
        rec = _load(eng)["requests"].get(cosign_id)
        if not isinstance(rec, dict) or rec.get("card_id") != card_id or rec.get("state") != "confirmed":
            return False
        mac = str(rec.get("mac") or "")
        if not mac or not hmac.compare_digest(mac, _confirm_mac(eng, cosign_id, rec)):
            return False
        ftid = rec.get("first_ticket_id")
        if not isinstance(ftid, str) or not ftid or (first_ticket_id is not None and ftid != first_ticket_id):
            return False
        fa = _first_approval(eng, str(rec.get("item_id") or ""), ftid)
        if fa is None or fa.get("card_id") != card_id:
            return False
        if tk.name_key((fa.get("approvers") or [{}])[0].get("name")) != tk.name_key(rec.get("first_approver")):
            return False
        at, exp = tk.parse_ts(rec.get("confirmed_at")), tk.parse_ts(rec.get("expires_at"))
        issued = tk.parse_ts(fa.get("issued_at"))
        if at is None or exp is None or issued is None or at > exp or at < issued:
            return False
        if tk.name_key(rec.get("confirmed_name")) != tk.name_key(rec.get("approver_name")):
            return False
        if tk.name_key(rec.get("approver_name")) == tk.name_key(rec.get("first_approver")):
            return False
        return tk.is_real_name(str(rec.get("approver_name") or ""))
    except Exception:
        return False


def confirmed_record(eng: Union[str, Path], card_id: str, now: Optional[datetime] = None) -> Optional[Dict[str, Any]]:
    """The confirmed phone agreement of a card (for hitl_queue.finalize_cosigned), else None."""
    try:
        rec = _latest_for_card(_load(eng), card_id)
        if rec is None or rec.get("state") != "confirmed":
            return None
        return {"cosign_id": rec["cosign_id"], "name": str(rec.get("approver_name")),
                "approver_id": str(rec.get("approver_id")), "at": str(rec.get("confirmed_at")),
                "first_ticket_id": rec.get("first_ticket_id"), "first_approver": rec.get("first_approver")}
    except Exception:
        return None


# ------------------------------------------------------------------------------- device approvals ---
def _load_approvals(eng: Union[str, Path]) -> Dict[str, Dict[str, Any]]:
    """Records whose MAC verifies (a record with a bad MAC reads as absent)."""
    from axoltek.swarm.stateio import read_json
    doc = read_json(approvals_path(eng))
    if not isinstance(doc, dict) or doc.get("schema") != APPROVAL_SCHEMA or not isinstance(doc.get("approvals"), dict):
        return {}
    out = {}
    for aid, rec in doc["approvals"].items():
        if isinstance(rec, dict) and _DA_ID.fullmatch(str(aid)) and _mac_ok(eng, b"device-approval|",
                                                                             dict(rec, approval_id=aid)):
            out[aid] = rec
    return out


def _approval_mac(eng: Union[str, Path], approval_id: str, rec: Mapping[str, Any]) -> str:
    body = {k: v for k, v in rec.items() if k != "mac"}
    body["approval_id"] = approval_id
    return _mac(eng, b"device-approval|", body)


def record_device_approval(eng: Union[str, Path], proof: Any, *, role: str, card_id: str, item_id: str,
                           ticket_id: Optional[str], cosign_id: Optional[str], plan_id: str, plan_sha256: str,
                           seal_id: str, typed_name: str, surface: str, override_never_isolate: bool = False,
                           now: Optional[datetime] = None) -> Dict[str, Any]:
    """Store one plan approval together with its device proof. ``{"ok": True, "approval_id"}`` or an error."""
    n = _now(now).replace(microsecond=0)
    from axoltek.swarm import approver_devices as ad
    from axoltek.swarm import session_seal

    def refuse(err: str) -> Dict[str, Any]:
        _audit(eng, "plan_approval_refused", {"plan_id": str(plan_id)[:16], "card_id": str(card_id)[:16],
                                              "role": str(role)[:8], "reason": err,
                                              "approver_id": getattr(proof, "approver_id", None)}, n)
        return {"ok": False, "error": err}

    try:
        if role not in ("first", "second") or surface not in ("desktop-gui", "phone") \
                or not isinstance(card_id, str) or not _CARD_ID.fullmatch(card_id) \
                or not isinstance(plan_id, str) or not _PLAN_ID.fullmatch(plan_id) \
                or not isinstance(seal_id, str) or not _SEAL_ID.fullmatch(seal_id) \
                or not isinstance(item_id, str) or not item_id:
            return refuse("io_error")
        if role == "first" and not (isinstance(ticket_id, str) and ticket_id):
            return refuse("io_error")
        if role == "second" and not (isinstance(cosign_id, str) and _COSIGN_ID.fullmatch(cosign_id)):
            return refuse("io_error")
        if not isinstance(proof, ad.DeviceProof) or not ad.proof_fresh(proof, n) \
                or proof.purpose != f"plan:{plan_id}" or proof.bind != plan_sha256:
            return refuse("proof_expired")
        if not ad.device_active(eng, proof.approver_id, proof.device_id):
            return refuse("proof_expired")
        if not tk.is_real_name(" ".join(str(typed_name or "").split())) \
                or tk.name_key(typed_name) != tk.name_key(proof.name):
            return refuse("wrong_name")
        plan = load_plan(eng, plan_id)
        if plan is None or plan.get("plan_sha256") != plan_sha256:
            return refuse("plan_changed")
        chk = session_seal.check(eng, seal_id, now=n)
        if not chk.ok or chk.seal is None:
            return refuse("seal_invalid")
        seal = chk.seal
        if plan.get("incident_id") != seal.get("incident_id"):
            return refuse("seal_invalid")
        if proof.approver_id not in {a.get("approver_id") for a in seal.get("approvers") or []}:
            return refuse("not_in_seal")
        if blast_radius_conflict(eng, proof.approver_id, targets=_plan_targets(plan), now=n) is not None:
            _audit(eng, "approver_excluded", {"approver_id": proof.approver_id, "card_id": card_id,
                                              "reason": "in_blast_radius", "stage": "plan_approval"}, n)
            return refuse("in_blast_radius")
        with _lock(eng, APPROVALS_NAME):
            recs = _load_approvals(eng)
            same_plan = [r for r in recs.values() if r.get("plan_id") == plan_id and r.get("seal_id") == seal_id
                         and r.get("item_id") == item_id]
            for r in recs.values():
                if r.get("device_id") == proof.device_id and r.get("totp_step") == proof.totp_step:
                    return refuse("duplicate")
            if role == "first":
                if any(r.get("role") == "first" and r.get("ticket_id") == ticket_id for r in same_plan):
                    return refuse("duplicate")
            else:
                if any(r.get("role") == "second" and r.get("cosign_id") == cosign_id for r in same_plan):
                    return refuse("duplicate")
                firsts = [r for r in same_plan if r.get("role") == "first"]
                if firsts:
                    f = max(firsts, key=lambda r: str(r.get("at") or ""))
                    if tk.name_key(f.get("name")) == tk.name_key(proof.name) or f.get("approver_id") == proof.approver_id:
                        return refuse("same_person")
                    if f.get("device_id") == proof.device_id:
                        return refuse("same_device")
            aid = "DA-" + secrets.token_hex(4)
            rec = {"plan_id": plan_id, "plan_sha256": plan_sha256, "seal_id": seal_id, "card_id": card_id,
                   "item_id": item_id, "role": role, "ticket_id": ticket_id if role == "first" else None,
                   "cosign_id": cosign_id if role == "second" else None, "approver_id": proof.approver_id,
                   "name": proof.name, "device_id": proof.device_id, "totp_step": proof.totp_step,
                   "surface": surface, "override_never_isolate": bool(override_never_isolate is True),
                   "at": _iso(n)}
            rec["mac"] = _approval_mac(eng, aid, rec)
            from axoltek.swarm.stateio import atomic_write, read_json
            raw = read_json(approvals_path(eng))
            allrecs = raw.get("approvals") if isinstance(raw, dict) and raw.get("schema") == APPROVAL_SCHEMA \
                and isinstance(raw.get("approvals"), dict) else {}
            allrecs = {k: v for k, v in allrecs.items() if k in recs}      # records with a bad MAC are dropped
            allrecs[aid] = rec
            _check_root(approvals_path(eng))
            atomic_write(approvals_path(eng), {"schema": APPROVAL_SCHEMA, "approvals": allrecs})
        session_seal.touch(eng, seal_id, now=n)
        _audit(eng, "plan_approval_recorded", {"approval_id": aid, "plan_id": plan_id, "card_id": card_id,
                                               "role": role, "approver_id": proof.approver_id,
                                               "device_id": proof.device_id, "surface": surface,
                                               "override_never_isolate": rec["override_never_isolate"]}, n)
        return {"ok": True, "approval_id": aid}
    except Exception:
        return {"ok": False, "error": "io_error"}


def first_recorded(eng: Union[str, Path], item_id: str, ticket_id: Any) -> bool:
    """True when the device-bound first approval of this first-approval ticket was recorded (MAC verified)."""
    try:
        return isinstance(ticket_id, str) and any(
            r.get("role") == "first" and r.get("item_id") == item_id and r.get("ticket_id") == ticket_id
            for r in _load_approvals(eng).values())
    except Exception:
        return False


def precheck_first(eng: Union[str, Path], *, approver_id: str, typed_name: str, plan_id: str, plan_sha256: str,
                   seal_id: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    """The checks of :func:`record_device_approval` that do not need the code, run BEFORE the person's device code
    is checked and the queue decision is written: a refusal here consumes no code and leaves the card untouched.
    ``{"ok": True}`` or ``{"ok": False, "error"}`` (``wrong_name`` / ``not_found`` / ``plan_changed`` /
    ``seal_invalid`` / ``not_in_seal`` / ``in_blast_radius`` / ``io_error``)."""
    n = _now(now)
    try:
        from axoltek.swarm import approver_devices as ad
        from axoltek.swarm import session_seal
        reg = ad.registered_approvers(eng)
        if not isinstance(approver_id, str) or approver_id not in reg:
            return {"ok": False, "error": "not_found"}
        if not tk.is_real_name(" ".join(str(typed_name or "").split())) \
                or tk.name_key(typed_name) != tk.name_key(reg[approver_id]["name"]):
            return {"ok": False, "error": "wrong_name"}
        plan = load_plan(eng, plan_id)
        if plan is None or plan.get("plan_sha256") != plan_sha256:
            return {"ok": False, "error": "plan_changed"}
        chk = session_seal.check(eng, seal_id, now=n)
        if not chk.ok or chk.seal is None or plan.get("incident_id") != chk.seal.get("incident_id"):
            return {"ok": False, "error": "seal_invalid"}
        if approver_id not in {a.get("approver_id") for a in chk.seal.get("approvers") or []}:
            return {"ok": False, "error": "not_in_seal"}
        if blast_radius_conflict(eng, approver_id, targets=_plan_targets(plan), now=n) is not None:
            return {"ok": False, "error": "in_blast_radius"}
        return {"ok": True}
    except Exception:
        return {"ok": False, "error": "io_error"}


def verify_plan_approvals(eng: Union[str, Path], *, plan_id: str, plan_sha256: str, seal_id: str, item_id: str,
                          first_ticket_id: str, needs_override: bool, now: Optional[datetime] = None) -> ApprovalCheck:
    """Both device-bound approvals of a plan, checked together (contract 3.3). Never raises."""
    n = _now(now)

    def no(key: str) -> ApprovalCheck:
        return ApprovalCheck(False, "swarm.live.refuse." + key, (), False)

    try:
        from axoltek.swarm import approver_devices as ad
        from axoltek.swarm import session_seal
        plan = load_plan(eng, plan_id)
        if plan is None or plan.get("plan_sha256") != plan_sha256:
            return no("plan_changed")
        chk = session_seal.check(eng, seal_id, now=n)
        if not chk.ok or chk.seal is None:
            return ApprovalCheck(False, chk.reason_key or "swarm.live.refuse.seal_invalid", (), False)
        seal = chk.seal
        if plan.get("incident_id") != seal.get("incident_id"):
            return no("seal_invalid")
        recs = [r for r in _load_approvals(eng).values()
                if r.get("plan_id") == plan_id and r.get("seal_id") == seal_id and r.get("item_id") == item_id
                and r.get("plan_sha256") == plan_sha256]
        firsts = [r for r in recs if r.get("role") == "first" and r.get("ticket_id") == first_ticket_id]
        if len(firsts) != 1:
            return no("approvals_invalid")
        first = firsts[0]
        card_id = first.get("card_id")
        seconds = [r for r in recs if r.get("role") == "second" and r.get("card_id") == card_id
                   and verify_confirmation(eng, r.get("cosign_id"), card_id=card_id, first_ticket_id=first_ticket_id)]
        if len(seconds) != 1:
            return no("approvals_invalid")
        second = seconds[0]
        cos = _load(eng)["requests"].get(second.get("cosign_id")) or {}
        if cos.get("approver_id") != second.get("approver_id"):
            return no("approvals_invalid")
        if tk.name_key(first.get("name")) == tk.name_key(second.get("name")) \
                or first.get("approver_id") == second.get("approver_id"):
            return no("same_person")
        if first.get("device_id") == second.get("device_id"):
            return no("same_device")
        seal_ids = {a.get("approver_id") for a in seal.get("approvers") or []}
        if first.get("approver_id") not in seal_ids or second.get("approver_id") not in seal_ids:
            return no("approvals_invalid")
        for r in (first, second):
            if not ad.device_active(eng, str(r.get("approver_id")), str(r.get("device_id"))):
                return no("seal_revoked")
        t1, t2 = tk.parse_ts(first.get("at")), tk.parse_ts(second.get("at"))
        sealed, hard = tk.parse_ts(seal.get("sealed_at")), tk.parse_ts(seal.get("hard_expires_at"))
        if None in (t1, t2, sealed, hard):
            return no("approvals_invalid")
        if abs((t2 - t1).total_seconds()) > _seal_ttl_minutes(eng) * 60:
            return no("approvals_invalid")
        for t in (t1, t2):
            if t < sealed or t > hard or t > n + timedelta(minutes=1):
                return no("approvals_invalid")
        targets = _plan_targets(plan)
        for r in (first, second):
            if blast_radius_conflict(eng, str(r.get("approver_id")), targets=targets, now=n) is not None:
                return no("in_blast_radius")
        override = bool(first.get("override_never_isolate") is True and second.get("override_never_isolate") is True)
        if needs_override and not override:
            return no("override_missing")
        ordered = (first, second)
        return ApprovalCheck(True, None, tuple((str(r.get("name")), str(r.get("approver_id")), str(r.get("device_id")),
                                                str(r.get("role")), str(r.get("at"))) for r in ordered), override)
    except Exception:
        return no("approvals_invalid")


# ---------------------------------------------------------------------------------------- escalation ---
def get_escalation(eng: Union[str, Path]) -> Dict[str, Any]:
    try:
        from axoltek.swarm import session_seal
        esc = session_seal.settings_values(eng)["escalation"]
    except Exception:
        esc = {"remind_primary_min": 5, "page_backups_min": 10, "breakout_budget_min": 29}
    return {"ok": True, "remind_primary_min": esc["remind_primary_min"], "page_backups_min": esc["page_backups_min"],
            "breakout_budget_min": esc["breakout_budget_min"]}


def save_escalation(eng: Union[str, Path], *, remind_primary_min: int, page_backups_min: int, by: str,
                    now: Optional[datetime] = None) -> Dict[str, Any]:
    n = _now(now).replace(microsecond=0)
    try:
        for k, v, lo, hi in (("remind_primary_min", remind_primary_min, 2, 20),
                             ("page_backups_min", page_backups_min, 5, 30)):
            if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
                return {"ok": False, "error": "bad_value", "field": k}
        if page_backups_min <= remind_primary_min:
            return {"ok": False, "error": "bad_value", "field": "page_backups_min"}
        from axoltek.swarm import approver_devices as ad
        from axoltek.swarm import session_seal
        if not ad.is_person(by, eng):
            return {"ok": False, "error": "not_real_name"}
        session_seal.update_settings(eng, {"escalation": {"remind_primary_min": remind_primary_min,
                                                          "page_backups_min": page_backups_min}}, by=by, now=n)
        _audit(eng, "defence_settings_changed", {"remind_primary_min": remind_primary_min,
                                                 "page_backups_min": page_backups_min,
                                                 "by": " ".join(str(by).split())[:120]}, n)
        return {"ok": True, **{k: v for k, v in get_escalation(eng).items() if k != "ok"}}
    except Exception:
        return {"ok": False, "error": "io_error"}


def _load_escalation(eng: Union[str, Path]) -> Dict[str, Any]:
    from axoltek.swarm.stateio import read_json
    doc = read_json(escalation_path(eng))
    if not isinstance(doc, dict) or doc.get("schema") != ESCALATION_SCHEMA or not isinstance(doc.get("cards"), dict) \
            or not _mac_ok(eng, b"escalation|", doc):
        return {"schema": ESCALATION_SCHEMA, "cards": {}}
    return {k: v for k, v in doc.items() if k != "mac"}


def _save_escalation(eng: Union[str, Path], doc: Mapping[str, Any]) -> None:
    from axoltek.swarm.stateio import atomic_write
    body = {"schema": ESCALATION_SCHEMA, "cards": dict(doc.get("cards") or {})}
    body["mac"] = _mac(eng, b"escalation|", body)
    _check_root(escalation_path(eng))
    atomic_write(escalation_path(eng), body)


def _card_decided(card: Mapping[str, Any]) -> bool:
    return str(card.get("state") or "") not in ("pending", "waiting_second", "expired")


def escalation_state(eng: Union[str, Path], card_id: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    n = _now(now)
    try:
        if not isinstance(card_id, str) or not _CARD_ID.fullmatch(card_id):
            return {"ok": False, "error": "not_found"}
        card = _card(eng, card_id, n)
        if card is None:
            return {"ok": False, "error": "not_found"}
        esc = get_escalation(eng)
        started = tk.parse_ts(card.get("created_at")) or n
        rec = _load_escalation(eng)["cards"].get(card_id) or {}
        if card.get("state") == "expired":
            stage = "expired"
        elif _card_decided(card):
            stage = "decided"
        elif rec.get("backups_paged_at"):
            stage = "backups_paged"
        elif rec.get("reminded_at"):
            stage = "reminded"
        else:
            stage = "waiting"
        return {"ok": True, "started_at": _iso(started), "elapsed_s": max(0, int((n - started).total_seconds())),
                "breakout_budget_s": int(esc["breakout_budget_min"]) * 60, "stage": stage,
                "backups_paged": [str(x) for x in rec.get("backups_paged") or []]}
    except Exception:
        return {"ok": False, "error": "io_error"}


def _approver_records(cfg: Mapping[str, Any], slots: Iterable[str]) -> List[Dict[str, Any]]:
    from axoltek.swarm import alert_setup
    want = set(slots)
    return [dict(a) for a in cfg.get("approvers") or []
            if isinstance(a, Mapping) and alert_setup._slot_of(a) in want and tk.is_real_name(str(a.get("name") or ""))
            and a.get("channels")]


def escalation_tick(eng: Union[str, Path], *, send: Optional[Callable[[Mapping[str, Any], Mapping[str, str]], Any]] = None,
                    now: Optional[datetime] = None) -> Dict[str, Any]:
    """Remind, then page backups, for every LIVE card still waiting for a decision. Never approves anything."""
    n = _now(now).replace(microsecond=0)
    reminded = paged = 0
    try:
        from axoltek.swarm import hitl_queue
        from axoltek.swarm import approver_devices as ad
        from axoltek.alerting import notify
        res = hitl_queue.list_items(eng, signer_key_id=None, now=n, include_done=False)
        cards = [c for c in res.get("cards") or [] if is_live_card(c) and c.get("state") in ("pending", "waiting_second")
                 and int(c.get("expires_in_s") or 0) > 0]
        if not cards:
            return {"ok": True, "reminded": 0, "paged_backups": 0}
        cfg = _alert_cfg(eng)
        esc = get_escalation(eng)
        sender = send or _default_send(eng, cfg)
        short = _engagement_short(eng)
        for card in cards:
            cid = str(card.get("card_id"))
            if not _CARD_ID.fullmatch(cid):
                continue
            started = tk.parse_ts(card.get("created_at"))
            if started is None:
                continue
            elapsed_min = (n - started).total_seconds() / 60.0
            with _lock(eng, ESCALATION_NAME):
                doc = _load_escalation(eng)
                rec = doc["cards"].setdefault(cid, {"started_at": _iso(started), "reminded_at": None,
                                                    "backups_paged_at": None, "backups_paged": []})
                do_remind = elapsed_min >= esc["remind_primary_min"] and not rec.get("reminded_at")
                do_page = elapsed_min >= esc["page_backups_min"] and not rec.get("backups_paged_at")
                if do_remind:
                    rec["reminded_at"] = _iso(n)
                if do_page:
                    rec["backups_paged_at"] = _iso(n)
                if do_remind or do_page:
                    _save_escalation(eng, doc)
            if not (do_remind or do_page):
                continue
            plan = load_plan(eng, _card_plan(card)["plan_id"])
            targets = _plan_targets(plan)
            if do_remind:
                try:
                    msg = notify.build_message(short, "high", "escalation_reminder", cid, "")
                except Exception:
                    msg = None
                first_key = tk.name_key(card.get("first_approver")) if card.get("first_approver") else None
                for a in _approver_records(cfg, PRIMARY_SLOTS):
                    if msg is None or (first_key and tk.name_key(a.get("name")) == first_key):
                        continue            # the first person already decided
                    if blast_radius_conflict(eng, str(a.get("id")), targets=targets, now=n) is not None:
                        continue
                    try:
                        if sender(a, msg):
                            reminded += 1
                    except Exception:
                        pass
                _audit(eng, "escalation_reminder_sent", {"card_id": cid, "count": reminded}, n)
            if do_page:
                paged_ids: List[str] = []
                for a in _approver_records(cfg, BACKUP_SLOTS):
                    aid = str(a.get("id"))
                    if not ad.approver_ready(eng, aid):
                        continue            # a backup without an enrolled phone cannot approve a live plan
                    if card.get("first_approver") and tk.name_key(a.get("name")) == tk.name_key(card["first_approver"]):
                        continue
                    if blast_radius_conflict(eng, aid, targets=targets, now=n) is not None:
                        continue
                    ok = False
                    if card.get("state") == "waiting_second":
                        r = request_cosign(eng, cid, approver_id=aid, send=sender, now=n, supersede=False,
                                           event_class="escalation_backup")
                        ok = bool(r.get("ok"))
                    else:
                        try:
                            ok = bool(sender(a, notify.build_message(short, "high", "escalation_backup", cid, "")))
                        except Exception:
                            ok = False
                    if ok:
                        paged_ids.append(aid)
                        paged += 1
                with _lock(eng, ESCALATION_NAME):
                    doc = _load_escalation(eng)
                    r2 = doc["cards"].setdefault(cid, {})
                    r2["backups_paged"] = sorted(set(list(r2.get("backups_paged") or []) + paged_ids))
                    r2.setdefault("backups_paged_at", _iso(n))
                    _save_escalation(eng, doc)
                _audit(eng, "escalation_backup_paged", {"card_id": cid, "approver_ids": paged_ids}, n)
        return {"ok": True, "reminded": reminded, "paged_backups": paged}
    except Exception:
        return {"ok": False, "error": "io_error", "reminded": reminded, "paged_backups": paged}


# ------------------------------------------------------------------------------------- phone page ---
def _t(lang: str):
    from axoltek.swarm import approver_devices as ad
    return ad.page_translator(lang, PAGE_EN)


def _page(title: str, body: str, lang: str = "en") -> str:
    from axoltek.swarm import approver_devices as ad
    return ad.page_html(title, body, lang)


def _message_page(key: str, lang: str = "en") -> str:
    t = _t(lang)
    return _page(t("swarm.cosign.page.title"),
                 f"<h1>{html.escape(t('swarm.cosign.page.title'))}</h1><p>{html.escape(t(key))}</p>", lang)


def _csrf(eng: Union[str, Path], th: str, cosign_id: str) -> str:
    from axoltek.alerting import approvals
    return hmac.new(approvals._service_key(eng), f"cosign|{th}|{cosign_id}".encode(), hashlib.sha256).hexdigest()


def _lookup(data: Mapping[str, Any], token: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(token, str) or not _TOKEN.fullmatch(token):
        return None
    th = token_hash(token)
    for cid, rec in (data.get("requests") or {}).items():
        if isinstance(rec, dict) and hmac.compare_digest(str(rec.get("token_hash") or ""), th):
            return dict(rec, cosign_id=cid)
    return None


def _action_text(action_id: Any) -> str:
    """Plain description from the fixed action registry (never free text from a proposal)."""
    try:
        from axoltek.swarm import actions
        spec = actions.REGISTRY.get(str(action_id))
        return str(spec.what) if spec else str(action_id)
    except Exception:
        return str(action_id)


def _verb_label(t: Callable[..., str], verb: Any) -> str:
    key = "swarm.verb." + re.sub(r"[^a-z0-9_]", "_", str(verb).lower().replace(".", "_")) + ".label"
    got = t(key)
    return got if got != key else str(verb)


def _plan_rows(t: Callable[..., str], plan: Mapping[str, Any]) -> List[str]:
    rows = []
    for s in (plan.get("steps") or [])[:8]:
        if not isinstance(s, Mapping):
            continue
        params = s.get("params") if isinstance(s.get("params"), Mapping) else {}
        tgt = ", ".join(str(v) for v in list(params.values())[:3] if isinstance(v, (str, int)))[:200]
        ttl = s.get("ttl_minutes")
        rows.append(f"{s.get('step')}. {_verb_label(t, s.get('verb'))}: {tgt}"
                    + (f" ({ttl} min)" if isinstance(ttl, int) and not isinstance(ttl, bool) else ""))
    return rows


def _stale_by_other(data: Mapping[str, Any], rec: Mapping[str, Any], cosign_id: str) -> bool:
    """Another link of the same card (same first approval) is already confirmed."""
    for cid, r in (data.get("requests") or {}).items():
        if cid != cosign_id and isinstance(r, dict) and r.get("card_id") == rec.get("card_id") \
                and r.get("state") == "confirmed" and r.get("first_ticket_id") == rec.get("first_ticket_id"):
            return True
    return False


def render_get(eng: Union[str, Path], token: Any, lang: str = "en", now: Optional[datetime] = None,
               device_cookie: Optional[str] = None) -> str:
    """The phone page. Never confirms anything (opening a link is not an agreement)."""
    t = _t(lang)
    n = _now(now)
    try:
        data = _load(eng)
        rec = _lookup(data, token)
    except Exception:
        data, rec = {}, None
    if rec is None:
        return _message_page("swarm.cosign.page.invalid", lang)
    st = _state_of(rec, n)
    if st == "confirmed" or (st == "refused" and rec.get("reason") != "superseded"):
        return _message_page("swarm.cosign.page.used", lang)
    if st != "sent":
        return _message_page("swarm.cosign.page.expired" if st == "expired" else "swarm.cosign.page.invalid", lang)
    if _stale_by_other(data, rec, rec["cosign_id"]):
        return _message_page("swarm.cosign.page.used", lang)
    live = rec.get("live") is True
    plan = None
    if live:
        from axoltek.swarm import approver_devices as ad
        owner = ad.cookie_device(eng, device_cookie)
        if owner is None or owner[0] != rec.get("approver_id"):
            return _message_page("swarm.cosign.page.device_required", lang)
        plan = load_plan(eng, rec.get("plan_id"))
        if plan is None or plan.get("plan_sha256") != rec.get("plan_sha256"):
            return _message_page("swarm.cosign.page.invalid", lang)
    csrf = _csrf(eng, rec["token_hash"], rec["cosign_id"])
    rows = [t("swarm.cosign.page.what", action=_action_text(rec.get("action_id"))),
            t("swarm.cosign.page.asset", asset=rec.get("asset") or ""),
            t("swarm.cosign.page.first", name=rec.get("first_approver") or ""),
            t("swarm.cosign.page.expires", expires=rec.get("expires_at") or "")]
    lis = "".join(f"<li>{html.escape(r)}</li>" for r in rows)
    extra_fields = ""
    plan_html = ""
    if live and plan is not None:
        plan_html = (f"<h2>{html.escape(t('swarm.cosign.page.plan_title'))}</h2><ol>"
                     + "".join(f"<li>{html.escape(r)}</li>" for r in _plan_rows(t, plan)) + "</ol>")
        extra_fields = (f"<label>{html.escape(t('swarm.cosign.page.device_code_label'))}"
                        "<input name=\"device_code\" autocomplete=\"one-time-code\" inputmode=\"numeric\" "
                        "pattern=\"[0-9]{6}\" required maxlength=\"6\"></label>")
        if rec.get("needs_override"):
            extra_fields += (f"<label><input type=\"checkbox\" name=\"override\" value=\"on\" required> "
                             f"{html.escape(t('swarm.cosign.page.override_label'))}</label>"
                             "<input name=\"override_phrase\" autocomplete=\"off\" required maxlength=\"16\">")
    form = ("<form method=\"post\">"
            f"<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">"
            f"<label>{html.escape(t('swarm.cosign.page.name_label'))}"
            "<input name=\"typed_name\" autocomplete=\"off\" required maxlength=\"120\"></label>"
            f"{extra_fields}"
            f"<button type=\"submit\">{html.escape(t('swarm.cosign.page.button'))}</button></form>")
    body = (f"<h1>{html.escape(t('swarm.cosign.page.title'))}</h1>"
            f"<p>{html.escape(t('swarm.cosign.page.intro'))}</p>"
            f"<p class=\"warn\">{html.escape(t('swarm.cosign.page.no_approve_on_open'))}</p>"
            f"<ul>{lis}</ul>{plan_html}"
            f"<p>{html.escape(t('swarm.cosign.page.two_people'))}</p>{form}")
    return _page(t("swarm.cosign.page.title"), body, lang)


def confirm(eng: Union[str, Path], token: Any, form: Mapping[str, Any], now: Optional[datetime] = None,
            lang: str = "en", client: Optional[Mapping[str, Any]] = None) -> str:
    """Record the second person's agreement: the typed name must equal the registered approver the link was
    sent to (and differ from the first person); CSRF must match; three wrong tries burn the link.

    ``client`` (from the alert service): ``{"gui_session": True}`` when the request carries the app's own
    session cookie, i.e. it comes from the browser where the first person approved. That is refused: the
    second agreement must come from a different device. ``client["device_cookie"]`` is the enrolled-phone cookie
    (needed for live plans)."""
    n = _now(now).replace(microsecond=0)
    if isinstance(client, Mapping) and client.get("gui_session"):
        return _message_page("swarm.cosign.page.other_device", lang)
    form = form if isinstance(form, Mapping) else {}
    cookie = client.get("device_cookie") if isinstance(client, Mapping) else None
    events: List[Tuple[str, Dict[str, Any]]] = []
    try:
        with _lock(eng):
            data = _load(eng)
            found = _lookup(data, token)
            if found is None:
                return _message_page("swarm.cosign.page.invalid", lang)
            cid = found["cosign_id"]
            rec = data["requests"][cid]
            st = _state_of(rec, n)
            if st == "confirmed" or (st == "refused" and rec.get("reason") != "superseded"):
                return _message_page("swarm.cosign.page.used", lang)
            if st != "sent":
                if st == "expired" and rec.get("state") == "sent":
                    rec["state"] = "expired"
                    _save(eng, data)
                return _message_page("swarm.cosign.page.expired" if st == "expired" else
                                     "swarm.cosign.page.invalid", lang)
            if _stale_by_other(data, rec, cid):
                rec["state"] = "refused"
                rec["reason"] = "answered_by_other"
                _save(eng, data)
                return _message_page("swarm.cosign.page.used", lang)
            csrf = str(form.get("csrf") or "")
            if not hmac.compare_digest(csrf, _csrf(eng, rec["token_hash"], cid)):
                return _message_page("swarm.cosign.page.csrf", lang)
            typed = " ".join(str(form.get("typed_name") or "").split())[:120]
            if not tk.is_real_name(typed) or tk.name_key(typed) != tk.name_key(rec.get("approver_name")):
                rec["failed_attempts"] = int(rec.get("failed_attempts") or 0) + 1
                if rec["failed_attempts"] >= MAX_FAILED_ATTEMPTS:
                    rec["state"] = "refused"
                    rec["reason"] = "too_many_attempts"
                _save(eng, data)
                return _message_page("swarm.cosign.page.wrong_name", lang)
            if tk.name_key(typed) == tk.name_key(rec.get("first_approver")):
                return _message_page("swarm.cosign.page.two_people", lang)
            live = rec.get("live") is True
            if live:
                page = _confirm_live(eng, cid, rec, data, form, cookie, typed, n, lang, events)
                if page is not None:
                    return page
            rec["state"] = "confirmed"
            rec["confirmed_at"] = _iso(n)
            rec["confirmed_name"] = str(rec.get("approver_name"))
            rec["mac"] = _confirm_mac(eng, cid, rec)
            for ocid, other in data["requests"].items():
                if ocid != cid and isinstance(other, dict) and other.get("card_id") == rec.get("card_id") \
                        and other.get("state") == "sent":
                    other["state"] = "refused"
                    other["reason"] = "answered_by_other"
            _save(eng, data)
        events.append(("cosign_confirmed", {"cosign_id": cid, "card_id": rec.get("card_id"),
                                            "approver_id": rec.get("approver_id")}))
        return _message_page("swarm.cosign.page.done_live" if live else "swarm.cosign.page.done_record", lang)
    except Exception:
        return _message_page("swarm.cosign.page.invalid", lang)
    finally:
        for rtype, d in events:
            _audit(eng, rtype, d, n)


def _confirm_live(eng: Union[str, Path], cid: str, rec: Dict[str, Any], data: Dict[str, Any], form: Mapping[str, Any],
                  cookie: Any, typed: str, n: datetime, lang: str, events: List[Tuple[str, Dict[str, Any]]]
                  ) -> Optional[str]:
    """Device, seal, exclusion and override checks of a live-plan link (caller holds the cosign lock). Returns an
    error page, or None after the second approval was recorded."""
    from axoltek.swarm import approver_devices as ad
    from axoltek.swarm import session_seal
    aid = str(rec.get("approver_id") or "")
    owner = ad.cookie_device(eng, cookie if isinstance(cookie, str) else None)
    if owner is None or owner[0] != aid:
        return _message_page("swarm.cosign.page.device_required", lang)
    plan = load_plan(eng, rec.get("plan_id"))
    if plan is None or plan.get("plan_sha256") != rec.get("plan_sha256"):
        return _message_page("swarm.cosign.page.invalid", lang)
    seal_id = session_seal.active_seal_for_incident(eng, str(plan.get("incident_id") or ""), now=n)
    seal = session_seal.load_seal(eng, seal_id) if seal_id else None
    if seal is None or aid not in {a.get("approver_id") for a in seal.get("approvers") or []}:
        return _message_page("swarm.cosign.page.no_seal", lang)
    why = blast_radius_conflict(eng, aid, targets=_plan_targets(plan), now=n)
    if why is not None:
        rec["state"] = "refused"
        rec["reason"] = "in_blast_radius"
        _save(eng, data)
        events.append(("approver_excluded", {"approver_id": aid, "card_id": rec.get("card_id"), "reason": why,
                                             "stage": "cosign_confirm"}))
        return _message_page("swarm.cosign.page.blast_radius", lang)
    override = False
    if rec.get("needs_override"):
        if str(form.get("override") or "") != "on" or str(form.get("override_phrase") or "").strip() != OVERRIDE_PHRASE:
            return _message_page("swarm.cosign.page.csrf", lang)
        override = True
    proof = ad.verify_code(eng, aid, str(form.get("device_code") or "").strip(), purpose=f"plan:{plan['plan_id']}",
                           bind=str(plan["plan_sha256"]), device_cookie=cookie, now=n)
    if proof is None:
        rec["failed_attempts"] = int(rec.get("failed_attempts") or 0) + 1
        if rec["failed_attempts"] >= MAX_FAILED_ATTEMPTS:
            rec["state"] = "refused"
            rec["reason"] = "too_many_attempts"
        _save(eng, data)
        return _message_page("swarm.cosign.page.device_code_wrong", lang)
    res = record_device_approval(eng, proof, role="second", card_id=str(rec.get("card_id")),
                                 item_id=str(rec.get("item_id")), ticket_id=None, cosign_id=cid,
                                 plan_id=str(plan["plan_id"]), plan_sha256=str(plan["plan_sha256"]),
                                 seal_id=str(seal_id), typed_name=typed, surface="phone",
                                 override_never_isolate=override, now=n)
    if not res.get("ok"):
        err = res.get("error")
        if err == "in_blast_radius":
            return _message_page("swarm.cosign.page.blast_radius", lang)
        if err in ("same_person", "same_device"):
            return _message_page("swarm.cosign.page.two_people", lang)
        if err in ("seal_invalid", "not_in_seal"):
            return _message_page("swarm.cosign.page.no_seal", lang)
        return _message_page("swarm.cosign.page.invalid", lang)
    rec["approval_id"] = res["approval_id"]
    return None


# ------------------------------------------------------------------------- war room (M3 Wave D, 3.6) ---
def confirm_device(eng: Union[str, Path], *, card_id: str, approver_id: str, typed_name: str, device_code: str,
                   device_cookie: str, override_phrase: Optional[str] = None, surface: str = "phone",
                   now: Optional[datetime] = None) -> Dict[str, Any]:
    """The phone war room's Go: the checks and records of the phone co-sign confirmation of a LIVE card
    (:func:`confirm` / :func:`_confirm_live`) without a link. It writes the same confirmed cosign record and the
    same role-"second" device approval, so :func:`verify_plan_approvals` and ``hitl_queue.finalize_cosigned``
    accept it unchanged. A phone is never the first approver: a recorded desktop first approval is required.
    ``{"ok": True, "approval_id", "cosign_id"}`` or ``{"ok": False, "error"}``."""
    n = _now(now).replace(microsecond=0)
    from axoltek.swarm import approver_devices as ad
    from axoltek.swarm import session_seal
    events: List[Tuple[str, Dict[str, Any]]] = []
    try:
        if surface != "phone":
            return {"ok": False, "error": "bad_value"}
        if not isinstance(card_id, str) or not _CARD_ID.fullmatch(card_id):
            return {"ok": False, "error": "not_found"}
        card = _card(eng, card_id, n)
        if card is None or not is_live_card(card):
            return {"ok": False, "error": "not_found"}
        reg = ad.registered_approvers(eng)
        if not isinstance(approver_id, str) or approver_id not in reg:
            return {"ok": False, "error": "not_found"}
        owner = ad.cookie_device(eng, device_cookie if isinstance(device_cookie, str) else None)
        if owner is None or owner[0] != approver_id:
            return {"ok": False, "error": "device_not_enrolled"}
        name = reg[approver_id]["name"]
        typed = " ".join(str(typed_name or "").split())[:120]
        if not tk.is_real_name(typed) or tk.name_key(typed) != tk.name_key(name):
            return {"ok": False, "error": "wrong_name"}
        if card.get("state") == "expired":
            return {"ok": False, "error": "expired"}
        item = (card.get("items") or [{}])[0]
        item_id = str(item.get("item_id") or "")
        fa = _first_approval(eng, item_id) if item_id else None
        if card.get("state") not in ("pending", "waiting_second"):
            return {"ok": False, "error": "not_waiting"}
        if card.get("state") != "waiting_second" or not card.get("first_approver") or fa is None \
                or not first_recorded(eng, item_id, fa.get("ticket_id")):
            return {"ok": False, "error": "first_missing"}
        if tk.name_key((fa.get("approvers") or [{}])[0].get("name")) != tk.name_key(card["first_approver"]):
            return {"ok": False, "error": "not_waiting"}
        if tk.name_key(name) == tk.name_key(card["first_approver"]):
            return {"ok": False, "error": "same_person"}
        plan_info = _card_plan(card)
        plan = load_plan(eng, plan_info.get("plan_id"))
        if plan is None or plan_info.get("plan_sha256") != plan.get("plan_sha256"):
            return {"ok": False, "error": "plan_changed"}
        seal_id = session_seal.active_seal_for_incident(eng, str(plan.get("incident_id") or ""), now=n)
        seal = session_seal.load_seal(eng, seal_id) if seal_id else None
        if seal is None:
            return {"ok": False, "error": "seal_invalid"}
        if approver_id not in {a.get("approver_id") for a in seal.get("approvers") or []}:
            return {"ok": False, "error": "not_in_seal"}
        why = blast_radius_conflict(eng, approver_id, targets=_plan_targets(plan), now=n)
        if why is not None:
            _audit(eng, "approver_excluded", {"approver_id": approver_id, "card_id": card_id, "reason": why,
                                              "stage": "warroom_confirm"}, n)
            return {"ok": False, "error": "in_blast_radius"}
        override = False
        if plan.get("needs_override"):
            if str(override_phrase or "").strip() != OVERRIDE_PHRASE:
                return {"ok": False, "error": "override_missing"}
            override = True
        card_exp = tk.parse_ts(card.get("expires_at"))
        if card_exp is None or n >= card_exp:
            return {"ok": False, "error": "expired"}
        proof = ad.verify_code(eng, approver_id, str(device_code or "").strip(), purpose=f"plan:{plan['plan_id']}",
                               bind=str(plan["plan_sha256"]), device_cookie=device_cookie, now=n)
        if proof is None:
            locked = ad.code_locked(eng, approver_id, phone=True, now=n)
            return {"ok": False, "error": "device_code_locked" if locked else "device_code_invalid"}
        with _lock(eng):
            data = _load(eng)
            if any(isinstance(r, dict) and r.get("card_id") == card_id and r.get("state") == "confirmed"
                   and r.get("first_ticket_id") == str(fa.get("ticket_id")) for r in data["requests"].values()):
                return {"ok": False, "error": "not_waiting"}
            cid = "CS-" + secrets.token_hex(4).upper()
            rec = {"card_id": card_id, "item_id": item_id, "action_id": card.get("action_id"),
                   "asset": item.get("asset"), "first_approver": card["first_approver"],
                   "first_ticket_id": str(fa.get("ticket_id")), "first_key_id": str(fa.get("key_id")),
                   "first_issued_at": str(fa.get("issued_at")), "approver_id": approver_id, "approver_name": name,
                   "token_hash": token_hash(secrets.token_urlsafe(32)), "created_at": _iso(n),
                   "expires_at": _iso(card_exp), "state": "sent", "failed_attempts": 0, "confirmed_at": None,
                   "live": True, "plan_id": plan_info["plan_id"], "plan_sha256": plan_info["plan_sha256"],
                   "incident_id": plan_info.get("incident_id"), "needs_override": plan_info.get("needs_override"),
                   "surface": "phone-warroom"}
            res = record_device_approval(eng, proof, role="second", card_id=card_id, item_id=item_id, ticket_id=None,
                                         cosign_id=cid, plan_id=str(plan["plan_id"]),
                                         plan_sha256=str(plan["plan_sha256"]), seal_id=str(seal_id), typed_name=typed,
                                         surface="phone", override_never_isolate=override, now=n)
            if not res.get("ok"):
                return {"ok": False, "error": str(res.get("error") or "io_error")}
            rec["state"] = "confirmed"
            rec["confirmed_at"] = _iso(n)
            rec["confirmed_name"] = name
            rec["approval_id"] = res["approval_id"]
            rec["mac"] = _confirm_mac(eng, cid, rec)
            for other in data["requests"].values():
                if isinstance(other, dict) and other.get("card_id") == card_id and other.get("state") == "sent":
                    other["state"] = "refused"
                    other["reason"] = "answered_by_other"
            data["requests"][cid] = rec
            _save(eng, data)
        events.append(("cosign_confirmed", {"cosign_id": cid, "card_id": card_id, "approver_id": approver_id,
                                            "surface": "phone-warroom"}))
        return {"ok": True, "approval_id": res["approval_id"], "cosign_id": cid}
    except Exception:
        return {"ok": False, "error": "io_error"}
    finally:
        for rtype, d in events:
            _audit(eng, rtype, d, n)


def decline_device(eng: Union[str, Path], *, card_id: str, approver_id: str, typed_name: str, device_cookie: str,
                   now: Optional[datetime] = None) -> Dict[str, Any]:
    """The phone war room's No-Go: a participating approver (registered name + active device cookie) marks the
    LIVE card REJECTED (``hitl_queue.write_status``) and every pending co-sign link of the card is withdrawn. No
    device code: declining never runs anything. ``{"ok": True, "status_id", "plan_id"}`` or an error."""
    n = _now(now).replace(microsecond=0)
    try:
        from axoltek.swarm import approver_devices as ad
        from axoltek.swarm import hitl_queue
        if not isinstance(card_id, str) or not _CARD_ID.fullmatch(card_id):
            return {"ok": False, "error": "not_found"}
        card = _card(eng, card_id, n)
        if card is None or not is_live_card(card):
            return {"ok": False, "error": "not_found"}
        reg = ad.registered_approvers(eng)
        if not isinstance(approver_id, str) or approver_id not in reg:
            return {"ok": False, "error": "not_found"}
        typed = " ".join(str(typed_name or "").split())[:120]
        if not tk.is_real_name(typed) or tk.name_key(typed) != tk.name_key(reg[approver_id]["name"]):
            return {"ok": False, "error": "not_real_name"}
        owner = ad.cookie_device(eng, device_cookie if isinstance(device_cookie, str) else None)
        if owner is None or owner[0] != approver_id:
            return {"ok": False, "error": "device_not_enrolled"}
        if card.get("state") not in ("pending", "waiting_second"):
            return {"ok": False, "error": "not_waiting"}
        snap = hitl_queue.snapshot(eng)
        status_id = None
        for it in card.get("items") or []:
            iid = str((it or {}).get("item_id") or "")
            if not iid or (snap.get("status") or {}).get(iid) is not None:
                continue
            res = hitl_queue.write_status(eng, iid, "REJECTED", reason_key="swarm.cosign.declined_phone", now=n)
            if not res.get("ok"):
                return {"ok": False, "error": "not_waiting" if res.get("error") == "not_pending" else "io_error"}
            status_id = status_id or res.get("id")
        if status_id is None:
            return {"ok": False, "error": "not_waiting"}
        if cosign_path(eng).is_file():
            with _lock(eng):
                data = _load(eng)
                changed = False
                for rec in data["requests"].values():
                    if isinstance(rec, dict) and rec.get("card_id") == card_id and rec.get("state") == "sent":
                        rec["state"] = "refused"
                        rec["reason"] = "declined"
                        changed = True
                if changed:
                    _save(eng, data)
        plan_id = _card_plan(card).get("plan_id")
        _audit(eng, "plan_declined", {"card_id": card_id, "plan_id": plan_id, "approver_id": approver_id,
                                      "name": reg[approver_id]["name"], "surface": "phone"}, n)
        return {"ok": True, "status_id": status_id, "plan_id": plan_id}
    except Exception:
        return {"ok": False, "error": "io_error"}


__all__ = [
    "COSIGN_SCHEMA", "APPROVAL_SCHEMA", "PAGE_EN", "ApprovalCheck", "CosignError", "list_second_approvers",
    "request_cosign", "revoke_for_approver", "cosign_status", "verify_confirmation", "confirmed_record",
    "render_get", "confirm", "record_device_approval", "verify_plan_approvals", "blast_radius_conflict",
    "get_escalation", "save_escalation", "escalation_state", "escalation_tick", "load_plan", "plan_sha256",
    "confirm_device", "decline_device",
]
