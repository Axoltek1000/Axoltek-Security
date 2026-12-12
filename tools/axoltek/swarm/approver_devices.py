# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Approver devices for Wave C live approvals (docs/dev/MILESTONE2-WAVE-C-CONTRACT.md 2.5, 3.2).

Each registered approver (``alerting.json`` ``approvers``, set up in the app) enrols up to three of their own phones.
Enrolment runs on the approver's phone through the alert service (``GET``/``POST /v1/enrol/<token>``):

1. The approver starts it in the app (:func:`start_enrolment`, typing their OWN registered name). The one-time
   link is sent ONLY to that approver's own alert channel (the phone app they set up in "Alerts and second
   person"); the app shows just the 6-digit pairing code. The person at the desktop never sees the link, so they
   cannot enrol a phone of their own under another approver's name. Only hashes of the link token and of the
   pairing code are stored.
2. On the phone the approver types their registered full name and the pairing code. When the approver already has
   an enrolled phone, a current code from that phone is needed too (so nobody can add a device behind an enrolled
   approver's back). Three wrong tries burn the enrolment; a request that carries the app's own session cookie (the
   desktop browser) is refused. On success the
   phone gets a random 256-bit device cookie (``HttpOnly; SameSite=Strict``) and a new 160-bit TOTP seed, sealed with
   the connector vault, shown once as an ``otpauth://`` link and as key text.
3. The approver adds the key to an authenticator app on that phone and types the current code: the device becomes
   ``active``.

Approval codes (:func:`verify_code`) are RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30 s, one step of clock skew). A code is
accepted once per device (the accepted time steps are remembered). With a device cookie (the phone surface) the code
must come from that exact device of that approver.

Every new device is announced on the approver's own alert channel (no link, no device detail).

Approver-set changes (Milestone 3 close-out red team): once any phone has been enrolled in the engagement, a person
who is added, replaced by someone else, given a new alert channel, or whose last phone is removed is put on a
:data:`CHANGE_HOLD` (24 hours) before a phone can be enrolled for them without a code from a phone they already
have. The hold is recorded in the devices file and anchored in the evidence manifest (putting back an older file does
not lift it), and every other approver plus the person's previous channel get an ``approver_changed`` notice. Without
it one person at this computer could remove a colleague's phone, make a new phone-app code for that colleague (shown
on this screen), enrol a second phone of their own under the colleague's name, or add a made-up backup approver, and
then give both approvals alone. Phones belong to the person, not the slot: a phone enrolled by one person never
approves for someone else put into the same slot, and a person's sign-in names follow them to another slot for the
blast-radius check.

What this gives, honestly: a stolen link, a hijacked chat or a convincing voice call alone cannot approve, because an
approval also needs the enrolled phone's current code (and, on the phone page, its cookie). It is device-bound, not
WebAuthn: a person who copies their own seed to a second phone is still one person, and someone holding the
approver's unlocked phone can approve as that person. The FIRST phone of an approver is bound to that approver's
alert channel: whoever can read that channel (for example someone who copied the channel's setup code when it was
shown once) could enrol it. Set up each approver's channel on their own phone.

Every record is protected by an HMAC with the alert service's per-engagement key (prefix ``approver-devices|``); a file
whose MAC does not verify reads as empty (fail closed).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple, Union
from urllib.parse import quote

from axoltek.swarm import SWARM_DIRNAME

PathLike = Union[str, Path]

SCHEMA = "axoltek.swarm.approver-devices/1"
FILE_NAME = "approver-devices.json"
ENROL_TTL_S = 600
MAX_DEVICES = 3
MAX_IDENTITIES = 10
MAX_FAILED_ATTEMPTS = 3
TOTP_DIGITS, TOTP_PERIOD_S, TOTP_SKEW_STEPS = 6, 30, 1
USED_STEPS_KEEP = 20
PROOF_TTL_S = 120
COOKIE_NAME = "axo_dev"
COOKIE_MAX_AGE_S = 400 * 86400
ENROL_STATES = ("waiting", "opened", "code_ok", "done", "expired", "refused")
DEVICE_STATES = ("active", "revoked")
ERRORS = ("not_found", "not_real_name", "service_not_set_up", "too_many_devices", "io_error", "confirm_required",
          "bad_value", "approver_busy", "not_the_approver", "channel_missing", "send_failed", "too_many",
          "approver_on_hold")
#: How long a changed approver waits before a phone can be enrolled for them without a code from a phone they already
#: have (see the module docstring). Long enough for the other approvers to see the notice and react.
CHANGE_HOLD = timedelta(hours=24)
#: Approver-set changes passed to :func:`approver_changed`.
CHANGES = ("added", "replaced", "channel", "removed", "last_device_removed")
HOLD_KIND = "swarm_approver_hold"
ENROLLED_KIND = "swarm_device_enrolled"
#: Removed sign-in names kept for the blast-radius check: no count cap inside the keep window. More removals than
#: this inside the window are refused (``too_many``) instead of pushing older names out.
IDENTITY_REMOVED_MAX = 200

#: Seam: ``check(path) -> bool`` for every file this module writes (the test suite refuses paths outside the temp
#: folder). None = no extra check.
WRITE_ROOT_CHECK: Optional[Callable[[Path], bool]] = None

_APPROVER_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_DEVICE_ID = re.compile(r"^DEV-[0-9a-f]{8}$")
_ENROL_ID = re.compile(r"^EN-[0-9a-f]{8}$")
_TOKEN = re.compile(r"^[A-Za-z0-9_-]{40,64}$")
_COOKIE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_CODE = re.compile(r"^\d{6}$")
_PURPOSE = re.compile(r"^(?:seal|plan|enrol):[A-Za-z0-9-]{1,40}$")
_IDENTITY = re.compile(r"^[A-Za-z0-9._%+=,'-]{1,64}(?:@[A-Za-z0-9.-]{1,253})?$")

PAGE_EN = {
    "swarm.enrol.page.title": "Enrol this phone for approvals",
    "swarm.enrol.page.intro": "This phone becomes one of your approval devices. Only you should do this, on your own "
                              "phone.",
    "swarm.enrol.page.name_label": "Type your full name",
    "swarm.enrol.page.code_label": "Pairing code shown in the app",
    "swarm.enrol.page.existing_label": "Code from the approval phone you already enrolled",
    "swarm.enrol.page.button": "Continue",
    "swarm.enrol.page.add_authenticator": "Add this key to the authenticator app on this phone, then type the code "
                                          "it shows.",
    "swarm.enrol.page.add_link": "Add to authenticator app",
    "swarm.enrol.page.key_label": "Key (type it in if the button does not work): {key}",
    "swarm.enrol.page.totp_label": "Code from the authenticator app",
    "swarm.enrol.page.finish": "Finish",
    "swarm.enrol.page.done": "This phone is enrolled. You can close this page.",
    "swarm.enrol.page.wrong": "The name or the pairing code does not match.",
    "swarm.enrol.page.existing_wrong": "The code from your already-enrolled phone is not valid. Use the newest code.",
    "swarm.enrol.page.expired": "This enrolment link has expired. Start again in the app.",
    "swarm.enrol.page.used": "This enrolment link has already been used.",
    "swarm.enrol.page.already": "This phone is already enrolled for someone. One phone belongs to one approver.",
    "swarm.enrol.page.other_device": "Open this link on the approver's own phone, not in the browser where the app "
                                     "is open.",
    # Fallbacks for page states the contract table does not name (same wording family; lane GUI may translate).
    "swarm.enrol.page.invalid": "This enrolment link is not valid.",
    "swarm.enrol.page.code_wrong": "That code is not valid or was already used. Wait for the next code.",
    "swarm.enrol.page.form_expired": "The form expired. Open the link again.",
    "swarm.enrol.page.on_hold": "The approvers were changed recently, so a phone can be enrolled for this person only "
                                "after a 24-hour wait. Try again later.",
}


@dataclass(frozen=True)
class DeviceProof:
    approver_id: str
    name: str
    device_id: str
    totp_step: int
    purpose: str
    bind: str
    cookie_matched: bool
    at: datetime


@dataclass(frozen=True)
class PageResult:
    html: str
    set_cookie: Optional[str]


# ------------------------------------------------------------------------------------------ helpers ---
def _now(now: Optional[datetime]) -> datetime:
    return now if isinstance(now, datetime) and now.tzinfo is not None else datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(v: Any) -> Optional[datetime]:
    from axoltek.trust import tickets as tk
    return tk.parse_ts(v)


def devices_path(eng: PathLike) -> Path:
    return Path(eng) / SWARM_DIRNAME / FILE_NAME


def _lock(eng: PathLike):
    from axoltek.guard.lock import FileLock
    p = devices_path(eng)
    p.parent.mkdir(parents=True, exist_ok=True)
    return FileLock(p.with_name(FILE_NAME + ".lock"), timeout=5.0)


def mac_of(eng: PathLike, prefix: bytes, body: Mapping[str, Any]) -> str:
    """HMAC-SHA256 with the alert service's per-engagement key over ``prefix + canonical_json(body)``."""
    from axoltek.alerting import approvals
    from axoltek.trust.keys import canonical_json
    return hmac.new(approvals._service_key(eng), prefix + canonical_json(dict(body)), hashlib.sha256).hexdigest()


def mac_ok(eng: PathLike, prefix: bytes, doc: Mapping[str, Any]) -> bool:
    try:
        body = {k: v for k, v in doc.items() if k != "mac"}
        return hmac.compare_digest(str(doc.get("mac") or ""), mac_of(eng, prefix, body))
    except Exception:
        return False


def check_write_root(p: Path, check: Optional[Callable[[Path], bool]]) -> None:
    if check is not None and not check(p):
        raise PermissionError("write outside the allowed folder refused")


def _empty() -> Dict[str, Any]:
    return {"schema": SCHEMA, "approvers": {}, "enrolments": {}, "retired": []}


def _load(eng: PathLike) -> Tuple[Dict[str, Any], str]:
    """``(doc, state)``: state ``ok`` | ``absent`` | ``damaged``; absent / damaged read as empty."""
    from axoltek.swarm.stateio import read_json
    p = devices_path(eng)
    if not p.exists():
        return _empty(), "absent"
    doc = read_json(p)
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA or not isinstance(doc.get("approvers"), dict) \
            or not isinstance(doc.get("enrolments"), dict) or not isinstance(doc.get("retired", []), list) \
            or not mac_ok(eng, b"approver-devices|", doc):
        return _empty(), "damaged"
    out = {k: v for k, v in doc.items() if k != "mac"}
    out.setdefault("retired", [])
    return out, "ok"


def _save(eng: PathLike, doc: Mapping[str, Any]) -> None:
    from axoltek.swarm.stateio import atomic_write
    p = devices_path(eng)
    check_write_root(p, WRITE_ROOT_CHECK)
    body = {"schema": SCHEMA, "approvers": dict(doc.get("approvers") or {}),
            "enrolments": dict(doc.get("enrolments") or {}),
            "retired": [r for r in (doc.get("retired") or []) if isinstance(r, dict)]}
    body["mac"] = mac_of(eng, b"approver-devices|", body)
    atomic_write(p, body)


def _audit(eng: PathLike, rtype: str, data: Mapping[str, Any], now: datetime) -> None:
    try:
        from axoltek.alerting import audit
        audit.append(eng, rtype, dict(data), now=now)
    except Exception:
        pass


def _clean_name(v: Any) -> str:
    return " ".join(str(v or "").split())[:120]


def is_person(name: Any, eng: Optional[PathLike] = None) -> bool:
    """A real, named human: ``trust.tickets.is_real_name`` plus the scope's detector names refused."""
    from axoltek.trust import tickets as tk
    if not isinstance(name, str) or not tk.is_real_name(_clean_name(name)):
        return False
    try:
        from axoltek.response import governance as gov
        scope = gov.load_scope(eng) if eng is not None else None
        return bool(gov.is_human_name(_clean_name(name), scope))
    except Exception:
        return False


def registered_approvers(eng: PathLike) -> Dict[str, Dict[str, Any]]:
    """``{approver_id: {"name", "slot", "channels"}}`` from alerting.json (real named people only)."""
    out: Dict[str, Dict[str, Any]] = {}
    try:
        if not (Path(eng) / "alerting.json").is_file():
            return out
        from axoltek.alerting import config as acfg
        from axoltek.swarm import alert_setup
        cfg = acfg.load(eng)
        for a in cfg.get("approvers") or []:
            if not isinstance(a, Mapping):
                continue
            aid = str(a.get("id") or "")
            if not _APPROVER_ID.fullmatch(aid) or not is_person(a.get("name"), eng):
                continue
            out[aid] = {"name": _clean_name(a.get("name")), "slot": alert_setup._slot_of(a),
                        "channels": list(a.get("channels") or [])}
    except Exception:
        return {}
    return out


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def cookie_hash(cookie: str) -> str:
    return hashlib.sha256(("axo-dev|" + cookie).encode("utf-8")).hexdigest()


def _pair_hash(eng: PathLike, enrolment_id: str, code: str) -> str:
    from axoltek.alerting import approvals
    return hmac.new(approvals._service_key(eng), f"pair|{enrolment_id}|{code}".encode(), hashlib.sha256).hexdigest()


def _csrf(eng: PathLike, th: str, enrolment_id: str, step: str) -> str:
    from axoltek.alerting import approvals
    return hmac.new(approvals._service_key(eng), f"enrol|{th}|{enrolment_id}|{step}".encode(),
                    hashlib.sha256).hexdigest()


def _approver_cfg(eng: PathLike, approver_id: str) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
    """``(alerting.json, the approver's entry with at least one channel or None)``."""
    from axoltek.alerting import config as acfg
    cfg = acfg.load(eng)
    for a in cfg.get("approvers") or []:
        if isinstance(a, Mapping) and str(a.get("id") or "") == approver_id:
            chans = [c for c in (a.get("channels") or []) if isinstance(c, str)
                     and isinstance((cfg.get("channels") or {}).get(c), Mapping)]
            return cfg, (dict(a, channels=chans) if chans else None)
    return cfg, None


def _default_sender(eng: PathLike, cfg: Mapping[str, Any]) -> Callable[[Mapping[str, Any], Mapping[str, str]], Any]:
    from axoltek.swarm.cosign import _default_send
    return _default_send(eng, cfg)


#: Seam: ``factory(eng, cfg) -> send(approver, message)``. Enrolment links and new-device notices go through it,
#: only to the approver's own channel. The test suite and the E2E launcher install recording fakes.
DEFAULT_SENDER_FACTORY: Callable[[PathLike, Mapping[str, Any]], Callable[[Mapping[str, Any], Mapping[str, str]], Any]] \
    = _default_sender


def _send_to_approver(eng: PathLike, approver_id: str, event_class: str, package_id: str, link: str = "",
                      send: Optional[Callable[[Mapping[str, Any], Mapping[str, str]], Any]] = None) -> bool:
    try:
        from axoltek.alerting import config as acfg
        from axoltek.alerting import notify
        cfg, appr = _approver_cfg(eng, approver_id)
        if appr is None:
            return False
        msg = notify.build_message(acfg.short_id(cfg), "medium", event_class, package_id, link)
        sender = send or DEFAULT_SENDER_FACTORY(eng, cfg)
        return bool(sender(appr, msg))
    except Exception:
        return False


def _base_url(eng: PathLike) -> str:
    try:
        from axoltek.alerting import config as acfg
        cfg = acfg.load(eng)
        return str((cfg.get("service") or {}).get("publicBaseUrl") or "").strip().rstrip("/")
    except Exception:
        return ""


# --------------------------------------------------------------------------------------------- TOTP ---
def hotp(key: bytes, counter: int, digits: int = TOTP_DIGITS) -> str:
    """RFC 4226 HOTP with HMAC-SHA1."""
    mac = hmac.new(bytes(key), int(counter).to_bytes(8, "big"), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    code = (int.from_bytes(mac[off:off + 4], "big") & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp_step(at: datetime) -> int:
    return int(at.timestamp()) // TOTP_PERIOD_S


def totp(key: bytes, at: datetime, digits: int = TOTP_DIGITS) -> str:
    """RFC 6238 TOTP (SHA-1, 30-second steps)."""
    return hotp(key, totp_step(at), digits)


def _match_step(seed: bytes, code: str, now: datetime, used: Iterable[int]) -> Optional[int]:
    if not isinstance(code, str) or not _CODE.fullmatch(code):
        return None
    base = totp_step(now)
    used_set = {int(u) for u in used if isinstance(u, int) and not isinstance(u, bool)}
    hit = None
    for d in range(-TOTP_SKEW_STEPS, TOTP_SKEW_STEPS + 1):
        step = base + d
        if hmac.compare_digest(hotp(seed, step), code):
            hit = step
    if hit is None or hit in used_set:
        return None
    # A code older than a step already accepted on this device is a replay of an older window.
    if used_set and hit <= max(used_set):
        return None
    return hit


def _seed(eng: PathLike, blob_id: str) -> Optional[bytes]:
    try:
        from axoltek.alerting import vault_bridge
        seed = vault_bridge.open_blob(eng, "totp", str(blob_id))
        return seed if len(seed) >= 16 else None
    except Exception:
        return None


def otpauth_uri(seed: bytes, approver_id: str) -> str:
    key = base64.b32encode(seed).decode("ascii").rstrip("=")
    label = quote(f"Axoltek:{approver_id}", safe=":")
    return (f"otpauth://totp/{label}?secret={key}&issuer=Axoltek&algorithm=SHA1&digits={TOTP_DIGITS}"
            f"&period={TOTP_PERIOD_S}")


# -------------------------------------------------------------------------------------------- pages ---
def page_translator(lang: str, page_en: Mapping[str, str]):
    try:
        from axoltek import i18n
        tr = i18n.translator(lang if lang in i18n.LANGUAGES else "en")
    except Exception:
        tr = None

    def t(msg_key: str, /, **params: Any) -> str:
        text = page_en.get(msg_key, msg_key)
        if tr is not None:
            try:
                got = tr(msg_key, page_en.get(msg_key, ""))
                if isinstance(got, str) and got and got != msg_key:
                    text = got
            except Exception:
                pass
        for k, v in params.items():
            text = text.replace("{" + k + "}", str(v))
        return text
    return t


def page_html(title: str, body: str, lang: str = "en") -> str:
    from axoltek.alerting import approvals
    safe_lang = lang if isinstance(lang, str) and re.fullmatch(r"[A-Za-z-]{2,10}", lang) else "en"
    return approvals._page(title, body).replace('<html lang="en">', f'<html lang="{html.escape(safe_lang)}">', 1)


def _msg_page(key: str, lang: str) -> str:
    t = page_translator(lang, PAGE_EN)
    return page_html(t("swarm.enrol.page.title"),
                     f"<h1>{html.escape(t('swarm.enrol.page.title'))}</h1><p>{html.escape(t(key))}</p>", lang)


# ------------------------------------------------------------------------------------------ lookups ---
def _active_devices(doc: Mapping[str, Any], approver_id: str,
                    eng: Optional[PathLike] = None) -> Dict[str, Dict[str, Any]]:
    """Active devices of one approver. With ``eng``, a device whose removal is anchored in the evidence manifest
    is never active again (an older copy of the devices file put back does not bring it back)."""
    a = (doc.get("approvers") or {}).get(approver_id) or {}
    out = {did: d for did, d in (a.get("devices") or {}).items()
           if isinstance(d, dict) and d.get("state") == "active" and _DEVICE_ID.fullmatch(str(did))}
    if eng is not None and out:
        out = {did: d for did, d in out.items() if not _revocation_anchored(eng, approver_id, did)}
        # A phone belongs to the person who enrolled it, not to the slot: when someone else now holds this
        # approver id, the old person's phones never approve for them.
        if out:
            info = registered_approvers(eng).get(approver_id)
            if info is None:
                return {}
            key = _name_key(info["name"])
            out = {did: d for did, d in out.items() if not d.get("owner_key") or d.get("owner_key") == key}
    return out


def _name_key(name: Any) -> str:
    from axoltek.trust import tickets as tk
    return str(tk.name_key(_clean_name(name)))


def _revocation_anchored(eng: PathLike, approver_id: str, device_id: str) -> bool:
    try:
        from axoltek.swarm import session_seal
        return session_seal.anchored_revocation(eng, session_seal.DEVICE_REVOKED_KIND, str(approver_id),
                                                str(device_id))
    except Exception:
        return True


def _cookie_owner(doc: Mapping[str, Any], cookie: Optional[str]) -> Optional[Tuple[str, str, Dict[str, Any]]]:
    """``(approver_id, device_id, record)`` of the device whose cookie this is (any state), else None."""
    if not isinstance(cookie, str) or not _COOKIE.fullmatch(cookie):
        return None
    ch = cookie_hash(cookie)
    for aid, a in (doc.get("approvers") or {}).items():
        for did, d in ((a or {}).get("devices") or {}).items():
            if isinstance(d, dict) and hmac.compare_digest(str(d.get("cookie_sha256") or ""), ch):
                return aid, did, d
    for en in (doc.get("enrolments") or {}).values():
        pend = (en or {}).get("pending") if isinstance(en, dict) else None
        if isinstance(pend, dict) and en.get("state") == "code_ok" \
                and hmac.compare_digest(str(pend.get("cookie_sha256") or ""), ch):
            return str(en.get("approver_id")), str(pend.get("device_id")), pend
    return None


def device_owner(eng: PathLike, device_id: str) -> Optional[str]:
    """Approver id an ACTIVE device belongs to, else None."""
    doc, _ = _load(eng)
    for aid, a in doc["approvers"].items():
        d = ((a or {}).get("devices") or {}).get(device_id)
        if isinstance(d, dict) and d.get("state") == "active":
            return aid
    return None


def device_active(eng: PathLike, approver_id: str, device_id: str) -> bool:
    doc, _ = _load(eng)
    return device_id in _active_devices(doc, approver_id, eng)


def cookie_device(eng: PathLike, cookie: Optional[str]) -> Optional[Tuple[str, str]]:
    """``(approver_id, device_id)`` of the ACTIVE device this cookie belongs to, else None."""
    doc, _ = _load(eng)
    hit = _cookie_owner(doc, cookie)
    if hit is None or hit[2].get("state") != "active" or _revocation_anchored(eng, hit[0], hit[1]):
        return None
    return hit[0], hit[1]


def approver_identities(eng: PathLike, approver_id: str) -> List[str]:
    doc, _ = _load(eng)
    a = doc["approvers"].get(approver_id) or {}
    return [str(x) for x in (a.get("identities") or []) if isinstance(x, str)][:MAX_IDENTITIES]


def approver_ready(eng: PathLike, approver_id: str) -> bool:
    doc, _ = _load(eng)
    return bool(_active_devices(doc, approver_id, eng))


# ---------------------------------------------------------------------------- approver-set changes ---
_HOLD_REL = re.compile(r"^swarm/approver-devices\.json#hold:([a-z0-9][a-z0-9_-]{0,31}):(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)$")


def _anchor_hold(eng: PathLike, approver_id: str, until: datetime) -> bool:
    try:
        from axoltek.swarm import session_seal
        u = _iso(until)
        return session_seal.anchor_state(eng, f"swarm/{FILE_NAME}#hold:{approver_id}:{u}",
                                         session_seal.revocation_sha("hold", approver_id, u), HOLD_KIND)
    except Exception:
        return False


def _anchored_holds(eng: PathLike, approver_id: str) -> List[datetime]:
    from axoltek.swarm import session_seal
    out: List[datetime] = []
    for r in session_seal.manifest_entries(eng, HOLD_KIND):
        m = _HOLD_REL.fullmatch(str(r.get("rel_path") or ""))
        if not m or m.group(1) != approver_id or not hmac.compare_digest(
                str(r.get("sha256") or ""), session_seal.revocation_sha("hold", approver_id, m.group(2))):
            continue
        t = _parse(m.group(2))
        if t is not None:
            out.append(t)
    return out


def hold_until(eng: PathLike, approver_id: str, now: Optional[datetime] = None,
               doc: Optional[Mapping[str, Any]] = None) -> Optional[datetime]:
    """End of the approver-change hold of ``approver_id`` while it is still running, else None. Reads the devices
    file and the evidence manifest (an older devices file put back does not lift an anchored hold)."""
    n = _now(now)
    if doc is None:
        doc, _ = _load(eng)
    found: List[datetime] = []
    rec = (doc.get("approvers") or {}).get(approver_id)
    if isinstance(rec, dict):
        t = _parse(rec.get("hold_until"))
        if t is not None:
            found.append(t)
    try:
        found += _anchored_holds(eng, approver_id)
    except Exception:
        return n + CHANGE_HOLD             # the manifest cannot be read: fail closed
    best = max(found) if found else None
    return best if best is not None and n < best else None


def _ever_enrolled(eng: PathLike, doc: Mapping[str, Any]) -> bool:
    """True once any phone has been enrolled in this engagement (devices file or evidence manifest)."""
    for a in (doc.get("approvers") or {}).values():
        if isinstance(a, dict) and any(isinstance(d, dict) for d in (a.get("devices") or {}).values()):
            return True
    try:
        from axoltek.swarm import session_seal
        return bool(session_seal.manifest_entries(eng, ENROLLED_KIND)
                    or session_seal.manifest_entries(eng, session_seal.DEVICE_REVOKED_KIND))
    except Exception:
        return True


def _retire_names(doc: Dict[str, Any], rec: Dict[str, Any], old_key: str, n: datetime) -> None:
    """Keep a person's sign-in names (current and recently removed) for the blast-radius check when they leave a
    slot: they still count for that person, in any slot, for :data:`IDENTITY_REMOVED_KEEP`."""
    values = [str(x) for x in (rec.get("identities") or []) if isinstance(x, str)]
    for h in rec.get("identities_removed") or []:
        if isinstance(h, dict) and isinstance(h.get("value"), str) and h["value"] not in values:
            values.append(h["value"])
    if values and old_key:
        doc.setdefault("retired", []).append({"name_key": old_key, "values": values, "retired_at": _iso(n)})
    doc["retired"] = [r for r in doc.get("retired") or [] if isinstance(r, dict)
                      and (_parse(r.get("retired_at")) or n) > n - IDENTITY_REMOVED_KEEP]
    rec["identities"] = []
    rec["identities_removed"] = []


def _after_revoke(eng: PathLike, approver_id: str, device_id: str, blob: Any, n: datetime) -> None:
    """Everything that follows marking a device revoked: anchor, seed deleted, links withdrawn, seals closed."""
    try:
        from axoltek.swarm import session_seal
        session_seal.anchor_state(eng, f"swarm/{FILE_NAME}", session_seal.revocation_sha(str(approver_id), device_id),
                                  session_seal.DEVICE_REVOKED_KIND)
    except Exception:
        pass
    if blob:
        try:
            from axoltek.alerting import vault_bridge
            vault_bridge.drop_blob(eng, str(blob))
        except Exception:
            pass
    try:
        from axoltek.swarm import cosign
        cosign.revoke_for_approver(eng, str(approver_id), reason="device_revoked")
    except Exception:
        pass
    try:
        from axoltek.swarm import session_seal
        session_seal.revoke_for_device(eng, device_id, reason="device_revoked", now=n)
    except Exception:
        pass


def _notify_change(eng: PathLike, approver_id: str, package_id: str, before_cfg: Optional[Mapping[str, Any]],
                   send: Optional[Callable[[Mapping[str, Any], Mapping[str, str]], Any]]) -> int:
    """``approver_changed`` notice (no link, no name) to every other approver and to the changed person's own channel
    as it was before the change (so a person whose channel was replaced still hears about it)."""
    sent = 0
    try:
        from axoltek.alerting import config as acfg
        from axoltek.alerting import notify
        cfg = acfg.load(eng)
        msg = notify.build_message(acfg.short_id(cfg), "high", "approver_changed", package_id, "")
    except Exception:
        return 0
    targets: List[Tuple[Mapping[str, Any], Mapping[str, Any]]] = []
    for c in (cfg, before_cfg):
        if not isinstance(c, Mapping):
            continue
        for a in c.get("approvers") or []:
            if not isinstance(a, Mapping) or not _APPROVER_ID.fullmatch(str(a.get("id") or "")):
                continue
            mine = str(a.get("id")) == approver_id
            if (c is cfg and mine) or (c is before_cfg and not mine):
                continue
            chans = [x for x in (a.get("channels") or []) if isinstance(x, str)
                     and isinstance((c.get("channels") or {}).get(x), Mapping)]
            if chans:
                targets.append((c, dict(a, channels=chans)))
    if not any(c is before_cfg for c, _ in targets):
        try:
            _, own = _approver_cfg(eng, approver_id)     # no "before" (e.g. last phone removed): current channel
            if own is not None:
                targets.append((cfg, own))
        except Exception:
            pass
    seen = set()
    for c, a in targets:
        dest = _dest_key(c, a)
        if dest in seen:
            continue
        seen.add(dest)
        try:
            sender = send or DEFAULT_SENDER_FACTORY(eng, c)
            sent += 1 if sender(a, msg) else 0
        except Exception:
            continue
    return sent


def _dest_key(cfg: Mapping[str, Any], approver: Mapping[str, Any]) -> str:
    """A stable key for one approver's delivery destination (to send each notice once)."""
    import json as _json
    chans = cfg.get("channels") or {}
    return _json.dumps([chans.get(c) for c in approver.get("channels") or []], sort_keys=True, default=str)


def approver_changed(eng: PathLike, approver_id: str, *, change: str, old_name: Optional[str] = None,
                     before_cfg: Optional[Mapping[str, Any]] = None, now: Optional[datetime] = None,
                     send: Optional[Callable[[Mapping[str, Any], Mapping[str, str]], Any]] = None) -> Dict[str, Any]:
    """Record one approver-set change (called by ``swarm.alert_setup`` and :func:`revoke_device`).

    ``replaced`` / ``removed``: the previous person's phones are revoked and their sign-in names retired (they keep
    counting for that person). ``added`` / ``replaced`` / ``channel`` / ``last_device_removed``: once any phone has
    been enrolled in the engagement, the approver is put on :data:`CHANGE_HOLD`. Open enrolments of the approver are
    cancelled. Every other approver, and the changed person's previous channel, get an ``approver_changed`` notice."""
    n = _now(now).replace(microsecond=0)
    if change not in CHANGES or not isinstance(approver_id, str) or not _APPROVER_ID.fullmatch(approver_id):
        return {"ok": False, "error": "bad_value"}
    revoked: List[Tuple[str, Any]] = []
    hold: Optional[datetime] = None
    try:
        with _lock(eng):
            doc, state = _load(eng)
            ever = _ever_enrolled(eng, doc)
            if state != "damaged":
                rec = doc["approvers"].get(approver_id)
                if change in ("replaced", "removed") and isinstance(rec, dict):
                    for did, d in (rec.get("devices") or {}).items():
                        if isinstance(d, dict) and d.get("state") == "active":
                            revoked.append((did, d.get("seed_blob")))
                            d["state"] = "revoked"
                            d["seed_blob"] = None
                            d["revoked_at"] = _iso(n)
                    _retire_names(doc, rec, _name_key(old_name) if old_name else "", n)
                for en in doc["enrolments"].values():
                    if isinstance(en, dict) and en.get("approver_id") == approver_id \
                            and en.get("state") in ("waiting", "opened", "code_ok"):
                        _expire_enrolment(eng, en, "refused")
            if ever and change != "removed":
                hold = n + CHANGE_HOLD
                if state != "damaged":
                    rec = doc["approvers"].setdefault(approver_id, {"identities": [], "devices": {}})
                    old = _parse(rec.get("hold_until"))
                    rec["hold_until"] = _iso(max(hold, old) if old else hold)
            if state != "damaged":
                _save(eng, doc)
        if hold is not None:
            _anchor_hold(eng, approver_id, hold)
        for did, blob in revoked:
            _after_revoke(eng, approver_id, did, blob, n)
        pkg = "AC-" + secrets.token_hex(4)
        notified = _notify_change(eng, approver_id, pkg, before_cfg, send)
        _audit(eng, "approver_changed", {"approver_id": approver_id, "change": change, "notice_id": pkg,
                                         "hold_until": _iso(hold) if hold else None,
                                         "devices_revoked": [d for d, _ in revoked], "notified": notified}, n)
        return {"ok": True, "hold_until": _iso(hold) if hold else None, "devices_revoked": len(revoked)}
    except Exception:
        return {"ok": False, "error": "io_error"}


# ------------------------------------------------------------------------------------- public API ---
def start_enrolment(eng: PathLike, approver_id: str, *, started_by: str, now: Optional[datetime] = None,
                    send: Optional[Callable[[Mapping[str, Any], Mapping[str, str]], Any]] = None) -> Dict[str, Any]:
    """Start enrolling one phone for ``approver_id``.

    ``started_by`` must be the approver's own registered name (one person cannot start an enrolment for someone
    else). The one-time link is sent only to the approver's own alert channel (``send``, default the channel
    itself) and is never returned; the pairing code is returned once. Both are stored only as hashes."""
    n = _now(now).replace(microsecond=0)
    try:
        if not is_person(started_by, eng):
            return {"ok": False, "error": "not_real_name"}
        reg = registered_approvers(eng)
        if not isinstance(approver_id, str) or approver_id not in reg:
            return {"ok": False, "error": "not_found"}
        from axoltek.trust import tickets as tk
        if tk.name_key(_clean_name(started_by)) != tk.name_key(reg[approver_id]["name"]):
            _audit(eng, "device_enrol_refused", {"approver_id": approver_id, "reason": "not_the_approver",
                                                 "by": _clean_name(started_by)}, n)
            return {"ok": False, "error": "not_the_approver"}
        base = _base_url(eng)
        from axoltek.swarm import alert_setup
        if not base or not alert_setup.url_ok(base):
            return {"ok": False, "error": "service_not_set_up"}
        if _approver_cfg(eng, approver_id)[1] is None:
            return {"ok": False, "error": "channel_missing"}
        token = secrets.token_urlsafe(32)
        code = f"{secrets.randbelow(1_000_000):06d}"
        with _lock(eng):
            doc, state = _load(eng)
            if state == "damaged":
                return {"ok": False, "error": "io_error"}
            if len(_active_devices(doc, approver_id)) >= MAX_DEVICES:
                return {"ok": False, "error": "too_many_devices"}
            if not _active_devices(doc, approver_id, eng):
                held = hold_until(eng, approver_id, n, doc)
                if held is not None:
                    _audit(eng, "device_enrol_refused", {"approver_id": approver_id, "reason": "approver_on_hold",
                                                         "hold_until": _iso(held)}, n)
                    return {"ok": False, "error": "approver_on_hold", "hold_until": _iso(held)}
            _prune(eng, doc, n)
            for en in doc["enrolments"].values():
                if isinstance(en, dict) and en.get("approver_id") == approver_id \
                        and en.get("state") in ("waiting", "opened", "code_ok"):
                    _expire_enrolment(eng, en)      # a newer enrolment replaces an older one
            eid = "EN-" + secrets.token_hex(4)
            exp = n + timedelta(seconds=ENROL_TTL_S)
            doc["enrolments"][eid] = {"approver_id": approver_id, "token_sha256": _token_hash(token),
                                      "pairing_code_sha256": _pair_hash(eng, eid, code), "created_at": _iso(n),
                                      "expires_at": _iso(exp), "state": "waiting", "failed_attempts": 0,
                                      "device_id": None, "started_by": _clean_name(started_by)}
            doc["approvers"].setdefault(approver_id, {"identities": [], "devices": {}})
            _save(eng, doc)
        if not _send_to_approver(eng, approver_id, "device_enrol", eid, f"{base}/v1/enrol/{token}", send):
            with _lock(eng):
                doc, state = _load(eng)
                en = doc["enrolments"].get(eid) if state == "ok" else None
                if isinstance(en, dict):
                    _expire_enrolment(eng, en, "refused")
                    _save(eng, doc)
            _audit(eng, "device_enrol_refused", {"enrolment_id": eid, "approver_id": approver_id,
                                                 "reason": "send_failed"}, n)
            return {"ok": False, "error": "send_failed"}
        _audit(eng, "device_enrol_started", {"enrolment_id": eid, "approver_id": approver_id,
                                             "by": _clean_name(started_by)}, n)
        return {"ok": True, "enrolment_id": eid, "pairing_code": code, "expires_at": _iso(exp), "link_sent": True}
    except Exception:
        return {"ok": False, "error": "io_error"}


def _expire_enrolment(eng: PathLike, en: Dict[str, Any], state: str = "expired") -> None:
    pend = en.pop("pending", None)
    if isinstance(pend, dict) and pend.get("seed_blob"):
        try:
            from axoltek.alerting import vault_bridge
            vault_bridge.drop_blob(eng, str(pend["seed_blob"]))
        except Exception:
            pass
    en["state"] = state


def _prune(eng: PathLike, doc: Dict[str, Any], now: datetime) -> None:
    for eid in list(doc["enrolments"]):
        en = doc["enrolments"][eid]
        if not isinstance(en, dict):
            doc["enrolments"].pop(eid, None)
            continue
        exp = _parse(en.get("expires_at"))
        if en.get("state") in ("waiting", "opened", "code_ok") and (exp is None or now >= exp):
            _expire_enrolment(eng, en)
        made = _parse(en.get("created_at"))
        if en.get("state") in ("done", "expired", "refused") and (made is None or now - made > timedelta(days=1)):
            doc["enrolments"].pop(eid, None)


def enrolment_status(eng: PathLike, enrolment_id: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    n = _now(now)
    try:
        if not isinstance(enrolment_id, str) or not _ENROL_ID.fullmatch(enrolment_id):
            return {"ok": False, "error": "not_found"}
        doc, _ = _load(eng)
        en = doc["enrolments"].get(enrolment_id)
        if not isinstance(en, dict):
            return {"ok": False, "error": "not_found"}
        st = en.get("state") if en.get("state") in ENROL_STATES else "refused"
        exp = _parse(en.get("expires_at"))
        if st in ("waiting", "opened", "code_ok") and (exp is None or n >= exp):
            st = "expired"
        return {"ok": True, "state": st, "device_id": en.get("device_id") if st == "done" else None}
    except Exception:
        return {"ok": False, "error": "io_error"}


def _find_enrolment(doc: Mapping[str, Any], token: Any) -> Optional[Tuple[str, Dict[str, Any]]]:
    if not isinstance(token, str) or not _TOKEN.fullmatch(token):
        return None
    th = _token_hash(token)
    for eid, en in (doc.get("enrolments") or {}).items():
        if isinstance(en, dict) and hmac.compare_digest(str(en.get("token_sha256") or ""), th):
            return eid, en
    return None


def _state_page(en: Mapping[str, Any], now: datetime, lang: str) -> Optional[str]:
    st = en.get("state")
    exp = _parse(en.get("expires_at"))
    if st in ("waiting", "opened", "code_ok") and (exp is None or now >= exp):
        return _msg_page("swarm.enrol.page.expired", lang)
    if st == "expired":
        return _msg_page("swarm.enrol.page.expired", lang)
    if st in ("done", "refused"):
        return _msg_page("swarm.enrol.page.used", lang)
    if st not in ("waiting", "opened", "code_ok"):
        return _msg_page("swarm.enrol.page.invalid", lang)
    return None


def _step1_form(eng: PathLike, th: str, eid: str, lang: str, note_key: Optional[str] = None, *,
                need_existing: bool = False) -> str:
    t = page_translator(lang, PAGE_EN)
    note = f"<p class=\"warn\">{html.escape(t(note_key))}</p>" if note_key else ""
    body = (f"<h1>{html.escape(t('swarm.enrol.page.title'))}</h1>"
            f"<p>{html.escape(t('swarm.enrol.page.intro'))}</p>{note}"
            "<form method=\"post\">"
            f"<input type=\"hidden\" name=\"csrf\" value=\"{_csrf(eng, th, eid, 'name')}\">"
            f"<label>{html.escape(t('swarm.enrol.page.name_label'))}"
            "<input name=\"typed_name\" autocomplete=\"off\" required maxlength=\"120\"></label>"
            f"<label>{html.escape(t('swarm.enrol.page.code_label'))}"
            "<input name=\"pairing_code\" autocomplete=\"off\" inputmode=\"numeric\" pattern=\"[0-9]{6}\" "
            "required maxlength=\"6\"></label>"
            + (f"<label>{html.escape(t('swarm.enrol.page.existing_label'))}"
               "<input name=\"existing_code\" autocomplete=\"one-time-code\" inputmode=\"numeric\" "
               "pattern=\"[0-9]{6}\" required maxlength=\"6\"></label>" if need_existing else "")
            + f"<button type=\"submit\">{html.escape(t('swarm.enrol.page.button'))}</button></form>")
    return page_html(t("swarm.enrol.page.title"), body, lang)


def _step2_form(eng: PathLike, th: str, eid: str, lang: str, *, seed: Optional[bytes], approver_id: str,
                note_key: Optional[str] = None) -> str:
    t = page_translator(lang, PAGE_EN)
    parts = [f"<h1>{html.escape(t('swarm.enrol.page.title'))}</h1>"]
    if note_key:
        parts.append(f"<p class=\"warn\">{html.escape(t(note_key))}</p>")
    parts.append(f"<p>{html.escape(t('swarm.enrol.page.add_authenticator'))}</p>")
    if seed is not None:
        key = base64.b32encode(seed).decode("ascii").rstrip("=")
        grouped = " ".join(key[i:i + 4] for i in range(0, len(key), 4))
        parts.append(f"<p><a href=\"{html.escape(otpauth_uri(seed, approver_id))}\">"
                     f"{html.escape(t('swarm.enrol.page.add_link'))}</a></p>")
        parts.append(f"<p><code>{html.escape(t('swarm.enrol.page.key_label', key=grouped))}</code></p>")
    parts.append("<form method=\"post\">"
                 f"<input type=\"hidden\" name=\"csrf\" value=\"{_csrf(eng, th, eid, 'totp')}\">"
                 f"<label>{html.escape(t('swarm.enrol.page.totp_label'))}"
                 "<input name=\"totp_code\" autocomplete=\"one-time-code\" inputmode=\"numeric\" pattern=\"[0-9]{6}\" "
                 "required maxlength=\"6\"></label>"
                 f"<button type=\"submit\">{html.escape(t('swarm.enrol.page.finish'))}</button></form>")
    return page_html(t("swarm.enrol.page.title"), "".join(parts), lang)


def render_enrol_get(eng: PathLike, token: str, *, lang: str = "en", device_cookie: Optional[str] = None,
                     now: Optional[datetime] = None) -> str:
    """The phone page. Opening it changes nothing but the state ``waiting`` -> ``opened``."""
    n = _now(now).replace(microsecond=0)
    try:
        with _lock(eng):
            doc, state = _load(eng)
            hit = _find_enrolment(doc, token) if state == "ok" else None
            if hit is None:
                return _msg_page("swarm.enrol.page.invalid", lang)
            eid, en = hit
            page = _state_page(en, n, lang)
            if page is not None:
                return page
            if en.get("state") == "code_ok":
                pend = en.get("pending") or {}
                if not isinstance(device_cookie, str) or not hmac.compare_digest(
                        cookie_hash(device_cookie) if _COOKIE.fullmatch(device_cookie) else "",
                        str(pend.get("cookie_sha256") or "")):
                    return _msg_page("swarm.enrol.page.other_device", lang)
                # The key was shown once (with the step-1 answer); only the code form is shown again.
                return _step2_form(eng, str(en["token_sha256"]), eid, lang, seed=None,
                                   approver_id=str(en.get("approver_id")))
            if en.get("state") == "waiting":
                en["state"] = "opened"
                _save(eng, doc)
            return _step1_form(eng, str(en["token_sha256"]), eid, lang,
                               need_existing=bool(_active_devices(doc, str(en.get("approver_id") or ""), eng)))
    except Exception:
        return _msg_page("swarm.enrol.page.invalid", lang)


def _cookie_header(cookie: str, secure: bool) -> str:
    return (f"{COOKIE_NAME}={cookie}; Path=/v1/; HttpOnly; SameSite=Strict; Max-Age={COOKIE_MAX_AGE_S}"
            + ("; Secure" if secure else ""))


def enrol_post(eng: PathLike, token: str, form: Mapping[str, str], *, device_cookie: Optional[str],
               client: Mapping[str, Any], lang: str = "en", now: Optional[datetime] = None) -> PageResult:
    """Step 1 ``{csrf, typed_name, pairing_code}``; step 2 ``{csrf, totp_code}`` (see module docstring)."""
    n = _now(now).replace(microsecond=0)
    if isinstance(client, Mapping) and client.get("gui_session"):
        return PageResult(_msg_page("swarm.enrol.page.other_device", lang), None)
    form = form if isinstance(form, Mapping) else {}
    audit_ev: Optional[Tuple[str, Dict[str, Any]]] = None
    try:
        with _lock(eng):
            doc, state = _load(eng)
            hit = _find_enrolment(doc, token) if state == "ok" else None
            if hit is None:
                return PageResult(_msg_page("swarm.enrol.page.invalid", lang), None)
            eid, en = hit
            page = _state_page(en, n, lang)
            if page is not None:
                if en.get("state") in ("waiting", "opened", "code_ok"):
                    _expire_enrolment(eng, en)
                    _save(eng, doc)
                return PageResult(page, None)
            th = str(en["token_sha256"])
            aid = str(en.get("approver_id") or "")
            reg = registered_approvers(eng)
            if aid not in reg:
                _expire_enrolment(eng, en, "refused")
                _save(eng, doc)
                return PageResult(_msg_page("swarm.enrol.page.invalid", lang), None)
            if "totp_code" in form:
                res, audit_ev = _enrol_step2(eng, doc, eid, en, th, aid, form, device_cookie, lang, n)
                return res
            if en.get("state") == "code_ok":
                return PageResult(_msg_page("swarm.enrol.page.used", lang), None)
            csrf = str(form.get("csrf") or "")
            if not hmac.compare_digest(csrf, _csrf(eng, th, eid, "name")):
                return PageResult(_msg_page("swarm.enrol.page.form_expired", lang), None)
            if _cookie_owner(doc, device_cookie) is not None:
                audit_ev = ("device_enrol_failed", {"enrolment_id": eid, "approver_id": aid,
                                                    "reason": "device_already_enrolled"})
                return PageResult(_msg_page("swarm.enrol.page.already", lang), None)
            typed = _clean_name(form.get("typed_name"))
            code = str(form.get("pairing_code") or "").strip()
            from axoltek.trust import tickets as tk
            name_ok = is_person(typed, eng) and tk.name_key(typed) == tk.name_key(reg[aid]["name"])
            code_ok = bool(_CODE.fullmatch(code)) and hmac.compare_digest(
                _pair_hash(eng, eid, code), str(en.get("pairing_code_sha256") or ""))
            # An approver who already has an enrolled phone must confirm the new one with a code from it: nobody
            # else can add a device behind their back, even with the link and the pairing code.
            existing_ok = True
            if name_ok and code_ok and not _active_devices(doc, aid, eng) and hold_until(eng, aid, n, doc):
                # The approver's last phone was removed (or the person / channel changed) after the page was
                # opened: no "first phone" enrolment until the hold ends.
                _expire_enrolment(eng, en, "refused")
                _save(eng, doc)
                audit_ev = ("device_enrol_failed", {"enrolment_id": eid, "approver_id": aid,
                                                    "reason": "approver_on_hold"})
                return PageResult(_msg_page("swarm.enrol.page.on_hold", lang), None)
            if name_ok and code_ok and _active_devices(doc, aid, eng):
                existing_ok = _consume_existing_code(eng, doc, aid, str(form.get("existing_code") or "").strip(), n)
                if not existing_ok:
                    en["failed_attempts"] = int(en.get("failed_attempts") or 0) + 1
                    if en["failed_attempts"] >= MAX_FAILED_ATTEMPTS:
                        _expire_enrolment(eng, en, "refused")
                    _save(eng, doc)
                    audit_ev = ("device_enrol_failed", {"enrolment_id": eid, "approver_id": aid,
                                                        "reason": "wrong_existing_device_code",
                                                        "failed_attempts": en.get("failed_attempts")})
                    if en.get("state") == "refused":
                        return PageResult(_msg_page("swarm.enrol.page.used", lang), None)
                    return PageResult(_step1_form(eng, th, eid, lang, "swarm.enrol.page.existing_wrong",
                                                  need_existing=True), None)
            if not (name_ok and code_ok):
                en["failed_attempts"] = int(en.get("failed_attempts") or 0) + 1
                if en["failed_attempts"] >= MAX_FAILED_ATTEMPTS:
                    _expire_enrolment(eng, en, "refused")
                _save(eng, doc)
                audit_ev = ("device_enrol_failed", {"enrolment_id": eid, "approver_id": aid,
                                                    "reason": "wrong_name_or_code",
                                                    "failed_attempts": en.get("failed_attempts")})
                return PageResult(_msg_page("swarm.enrol.page.wrong", lang), None)
            if len(_active_devices(doc, aid)) >= MAX_DEVICES:
                _expire_enrolment(eng, en, "refused")
                _save(eng, doc)
                return PageResult(_msg_page("swarm.enrol.page.used", lang), None)
            from axoltek.alerting import vault_bridge
            seed = secrets.token_bytes(20)
            try:
                blob = vault_bridge.seal_blob(eng, "totp", seed)
            except Exception:
                return PageResult(_msg_page("swarm.enrol.page.invalid", lang), None)
            cookie = secrets.token_urlsafe(32)
            did = "DEV-" + secrets.token_hex(4)
            page2 = _step2_form(eng, th, eid, lang, seed=seed, approver_id=aid)   # built before anything is saved
            en["pending"] = {"device_id": did, "cookie_sha256": cookie_hash(cookie), "seed_blob": blob,
                             "label": "Phone"}
            en["state"] = "code_ok"
            en["failed_attempts"] = 0
            _save(eng, doc)
            secure = _base_url(eng).lower().startswith("https://")
            return PageResult(page2, _cookie_header(cookie, secure))
    except Exception:
        return PageResult(_msg_page("swarm.enrol.page.invalid", lang), None)
    finally:
        if audit_ev is not None:
            _audit(eng, audit_ev[0], audit_ev[1], n)
            if audit_ev[0] == "device_enrolled":
                # Every new device is announced on the approver's own channel (no link, no device detail).
                _send_to_approver(eng, str(audit_ev[1].get("approver_id")), "approver_device_added",
                                  str(audit_ev[1].get("enrolment_id")))


def _consume_existing_code(eng: PathLike, doc: Dict[str, Any], aid: str, code: str, n: datetime) -> bool:
    """A current code from one of ``aid``'s already-active devices (checked on the loaded, locked ``doc``; the
    accepted step is consumed and wrong codes count toward the approver's wrong-code lock)."""
    rec = doc["approvers"].get(aid)
    if not isinstance(rec, dict) or _guard_locked(rec, n, phone=False):
        return False
    if not _CODE.fullmatch(code):
        _guard_failure(rec, n)
        return False
    for did, d in sorted(_active_devices(doc, aid, eng).items()):
        seed = _seed(eng, str(d.get("seed_blob") or ""))
        step = _match_step(seed, code, n, d.get("used_steps") or []) if seed else None
        if step is None:
            continue
        used = [int(s) for s in (d.get("used_steps") or []) if isinstance(s, int)] + [step]
        d["used_steps"] = used[-USED_STEPS_KEEP:]
        d["last_used_at"] = _iso(n)
        _guard_success(rec, phone=False)
        return True
    _guard_failure(rec, n)
    return False


def _enrol_step2(eng: PathLike, doc: Dict[str, Any], eid: str, en: Dict[str, Any], th: str, aid: str,
                 form: Mapping[str, Any], device_cookie: Optional[str], lang: str, n: datetime
                 ) -> Tuple[PageResult, Optional[Tuple[str, Dict[str, Any]]]]:
    if en.get("state") != "code_ok":
        return PageResult(_msg_page("swarm.enrol.page.invalid", lang), None), None
    pend = en.get("pending") or {}
    if not isinstance(device_cookie, str) or not _COOKIE.fullmatch(device_cookie) or not hmac.compare_digest(
            cookie_hash(device_cookie), str(pend.get("cookie_sha256") or "")):
        return PageResult(_msg_page("swarm.enrol.page.other_device", lang), None), None
    if not hmac.compare_digest(str(form.get("csrf") or ""), _csrf(eng, th, eid, "totp")):
        return PageResult(_msg_page("swarm.enrol.page.form_expired", lang), None), None
    seed = _seed(eng, str(pend.get("seed_blob") or ""))
    step = _match_step(seed, str(form.get("totp_code") or "").strip(), n, ()) if seed else None
    if step is None:
        en["failed_attempts"] = int(en.get("failed_attempts") or 0) + 1
        refused = en["failed_attempts"] >= MAX_FAILED_ATTEMPTS
        if refused:
            _expire_enrolment(eng, en, "refused")
        _save(eng, doc)
        ev = ("device_enrol_failed", {"enrolment_id": eid, "approver_id": aid, "reason": "wrong_totp",
                                      "failed_attempts": en.get("failed_attempts")})
        if refused:
            return PageResult(_msg_page("swarm.enrol.page.used", lang), None), ev
        return PageResult(_step2_form(eng, th, eid, lang, seed=None, approver_id=aid,
                                      note_key="swarm.enrol.page.code_wrong"), None), ev
    a = doc["approvers"].setdefault(aid, {"identities": [], "devices": {}})
    a.setdefault("devices", {})
    if len(_active_devices(doc, aid)) >= MAX_DEVICES:
        _expire_enrolment(eng, en, "refused")
        _save(eng, doc)
        return PageResult(_msg_page("swarm.enrol.page.used", lang), None), None
    if not _active_devices(doc, aid, eng) and hold_until(eng, aid, n, doc) is not None:
        _expire_enrolment(eng, en, "refused")
        _save(eng, doc)
        return (PageResult(_msg_page("swarm.enrol.page.on_hold", lang), None),
                ("device_enrol_failed", {"enrolment_id": eid, "approver_id": aid, "reason": "approver_on_hold"}))
    reg = registered_approvers(eng)
    if aid not in reg:
        _expire_enrolment(eng, en, "refused")
        _save(eng, doc)
        return PageResult(_msg_page("swarm.enrol.page.invalid", lang), None), None
    did = str(pend["device_id"])
    a["devices"][did] = {"label": str(pend.get("label") or "Phone"), "cookie_sha256": pend["cookie_sha256"],
                         "seed_blob": pend["seed_blob"], "enrolled_at": _iso(n), "last_used_at": None,
                         "used_steps": [step], "state": "active", "owner_key": _name_key(reg[aid]["name"])}
    en.pop("pending", None)
    en["state"] = "done"
    en["device_id"] = did
    _save(eng, doc)
    try:
        from axoltek.swarm import session_seal
        session_seal.anchor_state(eng, f"swarm/{FILE_NAME}", session_seal.revocation_sha("enrolled", aid, did),
                                  ENROLLED_KIND)
    except Exception:
        pass
    return (PageResult(_msg_page("swarm.enrol.page.done", lang), None),
            ("device_enrolled", {"enrolment_id": eid, "approver_id": aid, "device_id": did}))


def list_devices(eng: PathLike) -> Dict[str, Any]:
    try:
        doc, state = _load(eng)
        reg = registered_approvers(eng)
        out = []
        for aid, info in reg.items():
            a = doc["approvers"].get(aid) or {}
            devs = []
            for did, d in sorted((a.get("devices") or {}).items()):
                if not isinstance(d, dict) or not _DEVICE_ID.fullmatch(str(did)):
                    continue
                devs.append({"device_id": did, "label": str(d.get("label") or ""), "enrolled_at": d.get("enrolled_at"),
                             "last_used_at": d.get("last_used_at"),
                             "state": d.get("state") if d.get("state") in DEVICE_STATES else "revoked"})
            out.append({"approver_id": aid, "name": info["name"], "slot": info.get("slot"),
                        "identities": [str(x) for x in (a.get("identities") or [])][:MAX_IDENTITIES],
                        "devices": devs, "ready": any(d["state"] == "active" for d in devs)})
        return {"ok": True, "record": state, "approvers": out}
    except Exception:
        return {"ok": False, "error": "io_error", "approvers": []}


def revoke_device(eng: PathLike, approver_id: str, device_id: str, *, by: str, confirm: bool,
                  now: Optional[datetime] = None) -> Dict[str, Any]:
    """Remove one device: its seed is deleted, its co-sign links are withdrawn and every seal it joined is closed."""
    n = _now(now).replace(microsecond=0)
    try:
        if confirm is not True:
            return {"ok": False, "error": "confirm_required"}
        if not is_person(by, eng):
            return {"ok": False, "error": "not_real_name"}
        if not isinstance(device_id, str) or not _DEVICE_ID.fullmatch(device_id):
            return {"ok": False, "error": "not_found"}
        with _lock(eng):
            doc, state = _load(eng)
            if state != "ok":
                return {"ok": False, "error": "not_found" if state == "absent" else "io_error"}
            d = ((doc["approvers"].get(str(approver_id)) or {}).get("devices") or {}).get(device_id)
            if not isinstance(d, dict):
                return {"ok": False, "error": "not_found"}
            blob = d.get("seed_blob")
            was_active = d.get("state") == "active"
            d["state"] = "revoked"
            d["seed_blob"] = None
            d["revoked_at"] = _iso(n)
            last = was_active and not _active_devices(doc, str(approver_id))
            _save(eng, doc)
        _after_revoke(eng, str(approver_id), device_id, blob, n)
        _audit(eng, "device_revoked", {"approver_id": str(approver_id), "device_id": device_id,
                                       "by": _clean_name(by)}, n)
        out: Dict[str, Any] = {"ok": True}
        if last:
            # The approver has no phone left: a new "first phone" waits for the change hold (one person at this
            # computer must not be able to remove a colleague's phone and enrol their own in its place).
            ch = approver_changed(eng, str(approver_id), change="last_device_removed", now=n)
            out["hold_until"] = ch.get("hold_until")
        return out
    except Exception:
        return {"ok": False, "error": "io_error"}


def _valid_identity(v: Any) -> bool:
    if not isinstance(v, str):
        return False
    s = v.strip()
    return bool(s) and len(s) <= 254 and s.count("@") <= 1 and bool(_IDENTITY.fullmatch(s)) \
        and not s.startswith(("-", ".", "@"))


#: A removed sign-in name still counts for the blast-radius check for this long (removing your own account
#: from the list just before approving a plan against it does not work).
IDENTITY_REMOVED_KEEP = timedelta(days=30)


def set_identities(eng: PathLike, approver_id: str, identities: List[str], *, by: str, confirm: bool = False,
                   now: Optional[datetime] = None) -> Dict[str, Any]:
    """The approver's own sign-in names (UPNs, e-mail addresses, SAM names, AWS user names), used only for the
    blast-radius check. Removing a name needs ``confirm=True``, is refused while the approver is in an active war
    room or an open handshake (``approver_busy``), and the removed name keeps counting for
    :data:`IDENTITY_REMOVED_KEEP`."""
    n = _now(now).replace(microsecond=0)
    try:
        if not is_person(by, eng):
            return {"ok": False, "error": "not_real_name"}
        if not isinstance(identities, (list, tuple)) or len(identities) > MAX_IDENTITIES:
            return {"ok": False, "error": "bad_value"}
        clean: List[str] = []
        for v in identities:
            if not _valid_identity(v):
                return {"ok": False, "error": "bad_value"}
            s = v.strip()
            if s.lower() not in {c.lower() for c in clean}:
                clean.append(s)
        if not isinstance(approver_id, str) or approver_id not in registered_approvers(eng):
            return {"ok": False, "error": "not_found"}
        old_now = approver_identities(eng, approver_id)
        removed_now = [o for o in old_now if o.lower() not in {c.lower() for c in clean}]
        if removed_now:
            if confirm is not True:
                return {"ok": False, "error": "confirm_required"}
            from axoltek.swarm import session_seal
            if session_seal.approver_in_use(eng, approver_id, now=n):
                return {"ok": False, "error": "approver_busy"}
        with _lock(eng):
            doc, state = _load(eng)
            if state == "damaged":
                return {"ok": False, "error": "io_error"}
            a = doc["approvers"].setdefault(approver_id, {"identities": [], "devices": {}})
            old = [str(x) for x in (a.get("identities") or []) if isinstance(x, str)]
            hist = [h for h in (a.get("identities_removed") or []) if isinstance(h, dict)
                    and isinstance(h.get("value"), str) and (_parse(h.get("removed_at")) or n) > n - IDENTITY_REMOVED_KEEP]
            for o in old:
                if o.lower() not in {c.lower() for c in clean}:
                    hist.append({"value": o, "removed_at": _iso(n), "by": _clean_name(by)})
            hist = [h for h in hist if h["value"].lower() not in {c.lower() for c in clean}]
            # No count cap inside the keep window: trimming the oldest entries would let someone push their own
            # sign-in name out with junk names. Past the limit, further removals are refused instead.
            if len(hist) > IDENTITY_REMOVED_MAX:
                return {"ok": False, "error": "too_many"}
            a["identities"] = clean
            a["identities_removed"] = hist
            _save(eng, doc)
        _audit(eng, "approver_identities_changed", {"approver_id": approver_id, "count": len(clean),
                                                    "removed": len(removed_now), "by": _clean_name(by)}, n)
        return {"ok": True, "identities": clean}
    except Exception:
        return {"ok": False, "error": "io_error"}


def blast_identities(eng: PathLike, approver_id: str, now: Optional[datetime] = None) -> List[str]:
    """The names the blast-radius check compares: the current list plus names removed in the last
    :data:`IDENTITY_REMOVED_KEEP`."""
    n = _now(now)
    doc, _ = _load(eng)
    a = doc["approvers"].get(approver_id) or {}
    out = [str(x) for x in (a.get("identities") or []) if isinstance(x, str)][:MAX_IDENTITIES]
    for h in a.get("identities_removed") or []:
        if isinstance(h, dict) and isinstance(h.get("value"), str):
            at = _parse(h.get("removed_at"))
            if at is not None and at > n - IDENTITY_REMOVED_KEEP and h["value"] not in out:
                out.append(h["value"])
    # Names the same person had in another slot (or before being removed and added again) still count.
    info = registered_approvers(eng).get(approver_id)
    key = _name_key(info["name"]) if info else ""
    for r in doc.get("retired") or []:
        if not isinstance(r, dict) or not key or r.get("name_key") != key:
            continue
        at = _parse(r.get("retired_at"))
        if at is None or at <= n - IDENTITY_REMOVED_KEEP:
            continue
        for v in r.get("values") or []:
            if isinstance(v, str) and v not in out:
                out.append(v)
    return out


def verify_code(eng: PathLike, approver_id: str, code: str, *, purpose: str, bind: str,
                device_cookie: Optional[str] = None, now: Optional[datetime] = None) -> Optional[DeviceProof]:
    """Check one authenticator code and consume its time step. ``None`` on any doubt.

    With ``device_cookie`` (phone surface) the cookie must belong to an active device of THIS approver and the code
    must verify against THAT device's seed. Without it (desktop GUI surface) the code must verify against one of the
    approver's active devices."""
    n = _now(now).replace(microsecond=0)
    try:
        if not isinstance(purpose, str) or not _PURPOSE.fullmatch(purpose) or not isinstance(bind, str) \
                or not bind or len(bind) > 128:
            return None
        if not isinstance(code, str) or not _CODE.fullmatch(code.strip()):
            return None
        code = code.strip()
        reg = registered_approvers(eng)
        if not isinstance(approver_id, str) or approver_id not in reg:
            return None
        with _lock(eng):
            doc, state = _load(eng)
            if state != "ok":
                return None
            rec = doc["approvers"].get(approver_id)
            if not isinstance(rec, dict):
                return None
            if _guard_locked(rec, n, phone=device_cookie is not None):
                _audit(eng, "device_code_refused", {"approver_id": approver_id, "reason": "locked",
                                                    "surface": "phone" if device_cookie is not None else "desktop"}, n)
                return None
            active = _active_devices(doc, approver_id, eng)
            if device_cookie is not None:
                hit = _cookie_owner(doc, device_cookie)
                if hit is None or hit[0] != approver_id or hit[1] not in active:
                    return None
                candidates = {hit[1]: active[hit[1]]}
            else:
                candidates = active
            for did in sorted(candidates):
                d = candidates[did]
                seed = _seed(eng, str(d.get("seed_blob") or ""))
                if seed is None:
                    continue
                step = _match_step(seed, code, n, d.get("used_steps") or [])
                if step is None:
                    continue
                used = [int(s) for s in (d.get("used_steps") or []) if isinstance(s, int)] + [step]
                d["used_steps"] = used[-USED_STEPS_KEEP:]
                d["last_used_at"] = _iso(n)
                _guard_success(rec, phone=device_cookie is not None)
                _save(eng, doc)
                return DeviceProof(approver_id=approver_id, name=reg[approver_id]["name"], device_id=did,
                                   totp_step=step, purpose=purpose, bind=bind,
                                   cookie_matched=device_cookie is not None, at=n)
            if candidates:
                g = _guard_failure(rec, n)
                _save(eng, doc)
                _audit(eng, "device_code_refused", {"approver_id": approver_id, "reason": "wrong_code",
                                                    "failures": g["fails"],
                                                    "surface": "phone" if device_cookie is not None else "desktop"}, n)
                if g["fails"] % CODE_FAILS_LOCK == 0:
                    _audit(eng, "device_code_locked", {"approver_id": approver_id, "failures": g["fails"],
                                                       "until": g.get("locked_until"),
                                                       "needs_phone": bool(g.get("hard_locked"))}, n)
        return None
    except Exception:
        return None


# ----------------------------------------------------------------------------- wrong-code lockout ---
#: After this many wrong codes in a row an approver's codes are refused for a while (15 min, then longer).
CODE_FAILS_LOCK = 5
CODE_LOCK_S = 15 * 60
#: After this many wrong codes in a row, codes typed into this computer are refused until the approver has
#: entered one correct code on their own enrolled phone (device cookie): six digits cannot be guessed here.
CODE_FAILS_HARD = 10


def _lock_span(fails: int) -> timedelta:
    return timedelta(seconds=CODE_LOCK_S * max(1, fails // CODE_FAILS_LOCK))


def _guard(rec: Dict[str, Any]) -> Dict[str, Any]:
    g = rec.get("code_guard")
    if not isinstance(g, dict):
        g = {}
    fails = g.get("fails")
    g = {"fails": fails if isinstance(fails, int) and not isinstance(fails, bool) and fails >= 0 else 0,
         "locked_until": g.get("locked_until") if isinstance(g.get("locked_until"), str) else None,
         "hard_locked": g.get("hard_locked") is True}
    rec["code_guard"] = g
    return g


def _guard_locked(rec: Dict[str, Any], now: datetime, *, phone: bool) -> bool:
    g = _guard(rec)
    until = _parse(g.get("locked_until"))
    if until is not None and now < until:
        return True
    return bool(g.get("hard_locked")) and not phone


def _guard_failure(rec: Dict[str, Any], now: datetime) -> Dict[str, Any]:
    g = _guard(rec)
    g["fails"] = min(g["fails"] + 1, 10_000)
    if g["fails"] % CODE_FAILS_LOCK == 0:
        g["locked_until"] = _iso(now + _lock_span(g["fails"]))
    if g["fails"] >= CODE_FAILS_HARD:
        g["hard_locked"] = True
    return g


def _guard_success(rec: Dict[str, Any], *, phone: bool) -> None:
    g = _guard(rec)
    if g.get("hard_locked") and not phone:
        return
    rec["code_guard"] = {"fails": 0, "locked_until": None, "hard_locked": False}


def code_locked(eng: PathLike, approver_id: str, *, phone: bool = False, now: Optional[datetime] = None) -> bool:
    """True while this approver's codes are refused after repeated wrong codes (the GUI then says so instead of
    "wrong code"). Never raises; an unreadable file reads as not locked (verify_code refuses it anyway)."""
    try:
        doc, state = _load(eng)
        rec = doc["approvers"].get(approver_id) if state == "ok" else None
        if not isinstance(rec, dict):
            return False
        return _guard_locked(dict(rec), _now(now), phone=phone)
    except Exception:
        return False


def proof_fresh(proof: Any, now: Optional[datetime] = None) -> bool:
    """True for a :class:`DeviceProof` made at most ``PROOF_TTL_S`` seconds ago (and not in the future)."""
    if not isinstance(proof, DeviceProof) or not isinstance(proof.at, datetime) or proof.at.tzinfo is None:
        return False
    age = (_now(now) - proof.at).total_seconds()
    return -5 <= age <= PROOF_TTL_S


def parse_cookie_header(value: Any) -> Optional[str]:
    """The ``axo_dev`` device cookie from a ``Cookie`` request header, or None."""
    if not isinstance(value, str) or len(value) > 8192:
        return None
    for part in value.split(";"):
        k, _, v = part.strip().partition("=")
        if k == COOKIE_NAME and _COOKIE.fullmatch(v.strip()):
            return v.strip()
    return None


__all__ = [
    "SCHEMA", "ENROL_TTL_S", "MAX_DEVICES", "TOTP_DIGITS", "TOTP_PERIOD_S", "TOTP_SKEW_STEPS", "COOKIE_NAME",
    "DeviceProof", "PageResult", "start_enrolment", "enrolment_status", "render_enrol_get", "enrol_post",
    "list_devices", "revoke_device", "set_identities", "verify_code", "hotp", "totp", "totp_step",
    "parse_cookie_header", "proof_fresh", "CHANGE_HOLD", "approver_changed", "hold_until",
]
