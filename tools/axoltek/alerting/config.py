# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Per-engagement alerting configuration: ``<engagement>/alerting.json``.

Template: ``data/alerting/alerting.template.json``; JSON schema: ``data/alerting/alerting.schema.json``.
The file lives in the (gitignored) engagement folder because it holds device HMAC keys. Other
secrets (SIEM HMAC secrets, ntfy tokens, webhook URLs, Graph tokens) should be referenced through
``*Env`` keys so they stay in the environment; literal values are accepted but never logged.

Defaults are fail-safe: loopback bind, dry-run execution, decoy auto-response OFF.
"""

from __future__ import annotations

import copy
import ipaddress
import re
import secrets
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple, Union

from axoltek.alerting import SCHEMA_CONFIG
from axoltek.alerting.locking import xlock
from axoltek.response import governance as gov

PathLike = Union[str, Path]
_REPO_ROOT = Path(__file__).resolve().parents[3]
TEMPLATE_PATH = _REPO_ROOT / "data" / "alerting" / "alerting.template.json"
SCHEMA_PATH = _REPO_ROOT / "data" / "alerting" / "alerting.schema.json"

# Fixed limits from the threat model (section 4 / MUST rules). Config may tighten, never loosen.
MAX_BODY_BYTES = 64 * 1024
REPLAY_WINDOW_SECONDS = 300
PACKAGE_TTL_HOURS = 4
BLOCK_SECONDS = 3600
BLOCK_MAX_TOTAL_SECONDS = 7200
# After an address has had its automatic block (+ at most one renewal), any later hit within this
# window goes to the two-person path instead of a fresh automatic block (MUST rule 11).
REPEAT_LOOKBACK_HOURS = 24
DEFAULT_MAX_CONCURRENT_BLOCKS = 20
DEFAULT_MAX_BLOCKS_PER_HOUR = 30
DEFAULT_PORT = 8711
DEVICE_SOURCE = "axoltek-device"
MIN_SECRET_BYTES = 32

DEFAULTS: Dict[str, Any] = {
    "schema": SCHEMA_CONFIG,
    "engagementShortId": "",
    "service": {
        "bind": "127.0.0.1",
        "port": DEFAULT_PORT,
        "allowNonLoopbackBind": False,
        "publicBaseUrl": "",
        "trustedProxies": [],
        "maxBodyBytes": MAX_BODY_BYTES,
        "replayWindowSeconds": REPLAY_WINDOW_SECONDS,
        "rateLimit": {"perSourcePerMinute": 60, "globalPerMinute": 600},
        "queueSize": 256,
        "workerCap": 32,
    },
    "sources": {},
    "devices": [],
    "approvers": [],
    "channels": {},
    "protected": {"gateways": [], "dnsServers": [], "domainControllers": [], "neverTouchHosts": [],
                  "allowList": [], "approverNetworks": [], "ownAddresses": []},
    "deception": {"autoResponse": {"enabled": False, "approvedBy": "", "approvedAt": "",
                                   "blockAdapter": "windows_firewall",
                                   "maxConcurrentBlocks": DEFAULT_MAX_CONCURRENT_BLOCKS,
                                   "maxBlocksPerHour": DEFAULT_MAX_BLOCKS_PER_HOUR}},
    "adapters": {},
    "execution": {"live": False},
    "packages": {"ttlHours": PACKAGE_TTL_HOURS, "linkTtlMinutes": 120, "maxOpen": 50},
}


class ConfigError(ValueError):
    pass


def config_path(eng: PathLike) -> Path:
    return Path(eng) / "alerting.json"


def _merge(base: Dict[str, Any], over: Mapping[str, Any]) -> Dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if isinstance(v, Mapping) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def load(eng: PathLike) -> Dict[str, Any]:
    raw = gov.load_json(config_path(eng), default={})
    cfg = _merge(DEFAULTS, raw if isinstance(raw, dict) else {})
    _clamp(cfg)
    return cfg


def config_lock(eng: PathLike):
    """Cross-process lock for alerting.json read-modify-write (WEB-3): the serve process (TOFU
    device binding) and the GUI/CLI (provisioning, rollback) must not overwrite each other."""
    return xlock(Path(eng) / "alerts" / "state" / "config")


def save(eng: PathLike, cfg: Mapping[str, Any]) -> Path:
    with config_lock(eng):
        return gov.write_json(config_path(eng), dict(cfg))


def update_raw(eng: PathLike, mutate: Callable[[Dict[str, Any]], None]) -> Dict[str, Any]:
    """Locked read-modify-write of the raw alerting.json; ``mutate(raw)`` edits it in place."""
    with config_lock(eng):
        raw = gov.load_json(config_path(eng), default={})
        raw = raw if isinstance(raw, dict) else {}
        mutate(raw)
        gov.write_json(config_path(eng), raw)
        return raw


def bind_device_id(eng: PathLike, key_hex: str, device_id: str) -> None:
    """TOFU: bind ``device_id`` to the provisioned key that has none yet (locked)."""
    def _m(raw: Dict[str, Any]) -> None:
        for d in raw.get("devices") or []:
            if isinstance(d, dict) and key_hex and d.get("key_hex") == key_hex and not d.get("device_id"):
                d["device_id"] = device_id
    update_raw(eng, _m)


def remove_device_key(eng: PathLike, key_hex: str) -> None:
    """Remove the device entry holding ``key_hex`` (locked; used to roll back a failed link)."""
    def _m(raw: Dict[str, Any]) -> None:
        raw["devices"] = [d for d in (raw.get("devices") or [])
                          if not (isinstance(d, dict) and d.get("key_hex") == key_hex)]
    update_raw(eng, _m)


def _clamp(cfg: Dict[str, Any]) -> None:
    """Config may tighten the fixed limits but never loosen them."""
    svc = cfg["service"]
    svc["maxBodyBytes"] = max(1024, min(int(svc.get("maxBodyBytes") or MAX_BODY_BYTES), MAX_BODY_BYTES))
    svc["replayWindowSeconds"] = max(30, min(int(svc.get("replayWindowSeconds") or REPLAY_WINDOW_SECONDS), REPLAY_WINDOW_SECONDS))
    svc["queueSize"] = max(1, min(int(svc.get("queueSize") or 256), 4096))
    svc["workerCap"] = max(1, min(int(svc.get("workerCap") or 32), 128))
    pk = cfg["packages"]
    pk["ttlHours"] = PACKAGE_TTL_HOURS  # fixed by MUST rule 16
    pk["linkTtlMinutes"] = max(5, min(int(pk.get("linkTtlMinutes") or 120), PACKAGE_TTL_HOURS * 60))
    ar = cfg["deception"]["autoResponse"]
    ar["maxConcurrentBlocks"] = max(0, min(int(ar.get("maxConcurrentBlocks", DEFAULT_MAX_CONCURRENT_BLOCKS)),
                                           DEFAULT_MAX_CONCURRENT_BLOCKS))
    ar["maxBlocksPerHour"] = max(0, min(int(ar.get("maxBlocksPerHour", DEFAULT_MAX_BLOCKS_PER_HOUR)), DEFAULT_MAX_BLOCKS_PER_HOUR))


def short_id(cfg: Mapping[str, Any], scope: Optional[Mapping[str, Any]] = None) -> str:
    """Engagement short id used in notifications: [A-Za-z0-9-]{1,16}, never a hostname."""
    raw = str(cfg.get("engagementShortId") or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9-]{1,16}", raw):
        raw = "ENG"
    return raw


# ---------------------------------------------------------------------------
# Secrets resolution (values never logged)
# ---------------------------------------------------------------------------

def resolve_secret(spec: Mapping[str, Any], key: str, env: Optional[Mapping[str, str]] = None) -> str:
    """Return a secret from ``spec[key + 'Env']`` (environment) or the literal ``spec[key]``."""
    import os

    env = env if env is not None else os.environ
    env_name = spec.get(key + "Env")
    if env_name:
        return str(env.get(str(env_name), "") or "")
    return str(spec.get(key) or "")


def secret_bytes(value: str) -> bytes:
    """Interpret a configured secret: 64+ hex chars -> raw bytes, otherwise UTF-8 bytes."""
    v = str(value or "").strip()
    if re.fullmatch(r"(?:[0-9a-fA-F]{2}){32,}", v):
        return bytes.fromhex(v)
    return v.encode("utf-8")


# ---------------------------------------------------------------------------
# Decoy auto-response opt-in (maintainer-approved carve-out, MUST rule 9)
# ---------------------------------------------------------------------------

def decoy_opt_in(cfg: Mapping[str, Any], scope: Optional[Mapping[str, Any]],
                 now: Optional[datetime] = None) -> Tuple[bool, List[str]]:
    """Opt-in is valid only when enabled is true AND a named human approved it (approvedBy/approvedAt).

    Accepted locations: ``scope.alerting.decoyAutoResponse`` (threat-model spelling) or
    ``alerting.json deception.autoResponse``. Either must carry the approval fields itself.
    """
    now = now or gov.utcnow()
    cands: List[Tuple[str, Mapping[str, Any]]] = []
    if isinstance(scope, Mapping) and isinstance(scope.get("alerting"), Mapping):
        s = scope["alerting"].get("decoyAutoResponse")
        if isinstance(s, Mapping):
            cands.append(("scope.alerting.decoyAutoResponse", s))
    ar = (cfg.get("deception") or {}).get("autoResponse") if isinstance(cfg.get("deception"), Mapping) else None
    if isinstance(ar, Mapping):
        cands.append(("alerting.json deception.autoResponse", ar))
    reasons: List[str] = []
    for where, c in cands:
        if c.get("enabled") is not True:
            reasons.append(f"{where}.enabled is not true")
            continue
        r: List[str] = []
        if not gov.is_human_name(c.get("approvedBy"), scope):
            r.append(f"{where}.approvedBy must name a real person (not a placeholder, detector or AI model)")
        at = gov.parse_instant(c.get("approvedAt"))
        if at is None:
            r.append(f"{where}.approvedAt missing or not zone-qualified")
        elif at > now + timedelta(minutes=5):
            r.append(f"{where}.approvedAt is in the future")
        exp = c.get("expiresAt")
        if exp:
            e = gov.parse_instant(exp)
            if e is None or now >= e:
                r.append(f"{where}.expiresAt has passed or is invalid")
        if not r:
            return True, []
        reasons.extend(r)
    if not cands:
        reasons.append("decoy auto-response is not enabled for this engagement (opt-in missing)")
    return False, reasons


# ---------------------------------------------------------------------------
# Validation (programmatic; the JSON schema in data/alerting mirrors it)
# ---------------------------------------------------------------------------

_CHANNEL_TYPES = ("ntfy", "teams", "slack", "smtp", "webhook")
_BLOCK_ADAPTERS = ("windows_firewall", "opnsense", "webhook", "none")


def validate(cfg: Mapping[str, Any], scope: Optional[Mapping[str, Any]] = None) -> List[str]:
    problems: List[str] = []
    svc = cfg.get("service") or {}
    for p in svc.get("trustedProxies") or []:
        try:
            ipaddress.ip_network(str(p), strict=False)
        except ValueError:
            problems.append(f"service.trustedProxies entry '{p}' is not an IP or CIDR")
    for name, src in (cfg.get("sources") or {}).items():
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", str(name)):
            problems.append(f"source name '{name}' must match [a-z0-9][a-z0-9_-]{{0,31}}")
        if not isinstance(src, Mapping):
            problems.append(f"source '{name}' must be an object")
            continue
        if src.get("auth", "hmac") not in ("hmac", "bearer"):
            problems.append(f"source '{name}'.auth must be hmac or bearer")
        if src.get("auth") == "bearer" and src.get("bearerAcknowledged") is not True:
            problems.append(f"source '{name}' uses bearer auth: set bearerAcknowledged true (bearer does not meet MUST rule 2)")
        det = str(src.get("detector") or name)
        if gov.llm_model_tag(det):
            problems.append(f"source '{name}' detector '{det}' names an AI model; refused")
    for d in cfg.get("devices") or []:
        kh = str((d or {}).get("key_hex") or "")
        if not re.fullmatch(r"[0-9a-f]{64}", kh):
            problems.append("a device entry has no valid 32-byte key_hex")
    ids = set()
    names: List[str] = []
    for a in cfg.get("approvers") or []:
        aid = str((a or {}).get("id") or "")
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", aid):
            problems.append(f"approver id '{aid}' must match [a-z0-9][a-z0-9_-]{{0,31}}")
        if aid in ids:
            problems.append(f"approver id '{aid}' is duplicated")
        ids.add(aid)
        if not gov.is_human_name((a or {}).get("name"), scope):
            problems.append(f"approver '{aid}' name must be a real person (not a placeholder, detector or AI model)")
        names.append(str((a or {}).get("name") or ""))
        for ch in (a or {}).get("channels") or []:
            if ch not in (cfg.get("channels") or {}):
                problems.append(f"approver '{aid}' references unknown channel '{ch}'")
    ok2, _ = gov.check_two_person(names)
    if not ok2:
        # Also reported with ZERO approvers: proposals would otherwise expire unseen after 4 h.
        problems.append("at least two distinct named approvers are required for containment proposals")
    problems.extend(channel_separation_problems(cfg))
    for cname, ch in (cfg.get("channels") or {}).items():
        if not isinstance(ch, Mapping) or ch.get("type") not in _CHANNEL_TYPES:
            problems.append(f"channel '{cname}'.type must be one of {', '.join(_CHANNEL_TYPES)}")
    ar = ((cfg.get("deception") or {}).get("autoResponse") or {})
    if ar.get("blockAdapter", "windows_firewall") not in _BLOCK_ADAPTERS:
        problems.append(f"deception.autoResponse.blockAdapter must be one of {', '.join(_BLOCK_ADAPTERS)}")
    if (cfg.get("execution") or {}).get("live") not in (True, False, None):
        problems.append("execution.live must be a boolean")
    return problems


def _destination(ch: Mapping[str, Any]) -> Optional[str]:
    """Normalised delivery destination of a channel (who actually receives the link)."""
    if not isinstance(ch, Mapping):
        return None
    t = ch.get("type")
    if t == "ntfy":
        base = str(ch.get("url") or "https://ntfy.sh").strip().rstrip("/").lower()
        return f"ntfy:{base}/{str(ch.get('topic') or '').strip()}"
    if t in ("teams", "slack", "webhook"):
        if ch.get("urlEnv"):
            return f"url-env:{str(ch.get('urlEnv')).strip()}"
        return f"url:{str(ch.get('url') or '').strip().rstrip('/').lower()}"
    if t == "smtp":
        return f"smtp:{str(ch.get('to') or '').strip().lower()}"
    return None


def channel_separation_problems(cfg: Mapping[str, Any]) -> List[str]:
    """MUST rule 13 depends on each approver's link reaching ONLY that approver.

    Two approvers must not share a channel name, nor two channels that resolve to the same
    destination (same ntfy url+topic, same webhook url / urlEnv, same SMTP recipient): otherwise one
    person holding that destination receives both single-use links and can pass the two-person gate.
    """
    problems: List[str] = []
    chans = cfg.get("channels") or {}
    by_channel: Dict[str, str] = {}
    by_dest: Dict[str, str] = {}
    for a in cfg.get("approvers") or []:
        aid = str((a or {}).get("id") or "")
        for ch in (a or {}).get("channels") or []:
            other = by_channel.get(ch)
            if other is not None and other != aid:
                problems.append(f"approvers '{other}' and '{aid}' share channel '{ch}': each approver needs their own "
                                "channel (two-person rule)")
                continue
            by_channel[ch] = aid
            dest = _destination(chans.get(ch))
            if not dest:
                continue
            other = by_dest.get(dest)
            if other is not None and other != aid:
                problems.append(f"approvers '{other}' and '{aid}' have channels that deliver to the same destination "
                                f"('{ch}'): each approver needs their own destination (two-person rule)")
                continue
            by_dest[dest] = aid
    return problems


def blocking_problems(cfg: Mapping[str, Any], scope: Optional[Mapping[str, Any]] = None) -> List[str]:
    """Problems that make ``serve`` refuse to start: anything that would let one person pass the
    two-person gate (shared approver channel/destination, approvers that are not two distinct real
    people when approvers ARE configured). Zero approvers is reported by validate() and warned about,
    because the service still has useful work (device events, decoy carve-out, notifications)."""
    out = list(channel_separation_problems(cfg))
    approvers = cfg.get("approvers") or []
    if approvers:
        names = [str((a or {}).get("name") or "") for a in approvers]
        ok2, _ = gov.check_two_person(names)
        if not ok2 or not all(gov.is_human_name(n, scope) for n in names):
            out.append("approvers are configured but are not two distinct, real named people")
    return out


# ---------------------------------------------------------------------------
# Device provisioning
# ---------------------------------------------------------------------------

def provision_device(eng: PathLike, *, label: str = "handheld", device_id: str = "") -> Tuple[str, str]:
    """Create a fresh 32-byte key, store it in alerting.json and return (key_hex, sink_url).

    The key is returned once so the caller can hand it to the device over the paired serial link
    (RPC ``set_alert_sink``); it is never logged.
    """
    key_hex = secrets.token_bytes(32).hex()
    did = str(device_id or "").strip().lower()
    if did and not re.fullmatch(r"[0-9a-f]{12}", did.replace(":", "")):
        raise ConfigError("device_id must be the chip MAC as 12 hex digits")
    entry = {"label": re.sub(r"[^A-Za-z0-9 _.-]", "", label)[:40] or "handheld",
             "device_id": did.replace(":", "") or None,
             "key_hex": key_hex,
             "key_id": secrets.token_hex(4),
             "created": gov.iso(gov.utcnow())}

    def _m(cfg_raw: Dict[str, Any]) -> None:  # WEB-3: locked read-modify-write
        cfg_raw.setdefault("schema", SCHEMA_CONFIG)
        cfg_raw.setdefault("devices", []).append(entry)
    update_raw(eng, _m)
    cfg = load(eng)
    return key_hex, sink_url(cfg)


def sink_warning(cfg: Mapping[str, Any]) -> str:
    """Non-empty when the sink URL cannot be reached FROM the handheld (loopback host).

    On the ESP32, 127.0.0.1 / localhost is the device itself, so HTTP delivery would fail silently;
    only the tethered serial bridge would carry events. Set service.publicBaseUrl to a LAN/VPN
    address of this host (and bind the service there) for HTTP delivery.
    """
    from urllib.parse import urlsplit

    host = (urlsplit(sink_url(cfg)).hostname or "").strip("[]").lower()
    loop = host in ("localhost", "")
    if not loop:
        try:
            loop = ipaddress.ip_address(host).is_loopback or ipaddress.ip_address(host).is_unspecified
        except ValueError:
            loop = False
    if loop:
        return ("sink URL host is loopback/unspecified: the handheld cannot reach it over HTTP (only the serial "
                "bridge will deliver events). Set service.publicBaseUrl to this host's LAN/VPN address.")
    return ""


def sink_url(cfg: Mapping[str, Any]) -> str:
    svc = cfg.get("service") or {}
    base = str(svc.get("publicBaseUrl") or "").rstrip("/")
    if not base:
        base = f"http://{svc.get('bind', '127.0.0.1')}:{svc.get('port', DEFAULT_PORT)}"
    return base + "/v1/device-events"
