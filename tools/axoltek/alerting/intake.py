# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Intake building blocks: authentication, replay protection, limits and schema validation.

MUST rules 2-6. Everything here is pure / in-memory and bounded so it can be tested without a
socket. ``service.py`` wires it into the HTTP server.

Signed requests (``/v1/siem``, ``/v1/decoy``)::

    X-Axoltek-Source:    <source name in alerting.json sources>
    X-Axoltek-Timestamp: <unix seconds>
    X-Axoltek-Nonce:     <16-128 chars [A-Za-z0-9_-]>
    X-Axoltek-Signature: hex(HMAC-SHA256(secret, timestamp + "." + nonce + "." + raw body))

Device events (``/v1/device-events``, firmware contract v1)::

    X-Axoltek-Signature: hex(HMAC-SHA256(device_key, raw body))
    replay protection: (device_id, boot, seq) must be new (seq strictly increasing per boot) and the
    body ``ts`` (when the device clock is set) must be within +/- 300 s.
    A device that also sends X-Axoltek-Timestamp + X-Axoltek-Nonce is verified with the signed-request
    formula above instead (stronger; same key).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

from axoltek.alerting import config as acfg
from axoltek.alerting import netguard
from axoltek.response import governance as gov

DEVICE_TYPES = ("canary_hit", "new_device", "arp_spoof", "dns_hijack", "captive_change", "test")
#: v2.9.3 (timing audit P2-12): "sent_at" is stamped by the device at each POST attempt. Freshness is
#: judged on it (the send), not on "ts" (when the event happened), so an event queued while the sink
#: was unreachable is no longer rejected 401 as a replay and silently dropped.
_DEVICE_KEYS = {"v", "device_id", "seq", "boot", "ts", "sent_at", "type", "src_ip", "src_mac", "dst_port", "detail"}
_HEX = re.compile(r"^[0-9a-fA-F]{64}$")
_NONCE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_MAC = re.compile(r"^(?:[0-9a-fA-F]{2}[:-]?){5}[0-9a-fA-F]{2}$")
_DECOY_ID = re.compile(r"^DC-[0-9A-F]{8}$")
_SEVERITIES = ("info", "low", "medium", "high", "critical")
U32 = 2 ** 32 - 1


class Reject(Exception):
    """Request rejected: ``status`` is the HTTP code, ``reason`` is for the audit log only."""

    def __init__(self, status: int, reason: str, public: str = ""):
        super().__init__(reason)
        self.status = status
        self.reason = reason
        self.public = public or {400: "bad request", 401: "unauthorized", 404: "not found", 411: "length required",
                                 413: "payload too large", 429: "too many requests", 503: "busy"}.get(status, "error")


# ---------------------------------------------------------------------------
# Bounded rate limiting / replay caches (MUST rules 3, 5)
# ---------------------------------------------------------------------------

class TokenBucket:
    def __init__(self, per_minute: int, clock: Callable[[], float] = time.monotonic):
        self.rate = max(1, int(per_minute)) / 60.0
        self.capacity = float(max(1, int(per_minute)))
        self.tokens = self.capacity
        self.clock = clock
        self.last = clock()

    def take(self) -> bool:
        now = self.clock()
        self.tokens = min(self.capacity, self.tokens + (now - self.last) * self.rate)
        self.last = now
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False


class RateLimiter:
    """Global bucket + one bucket per source key, with a hard cap on tracked keys (LRU eviction)."""

    def __init__(self, per_source: int, global_: int, *, max_keys: int = 4096,
                 clock: Callable[[], float] = time.monotonic):
        self.per_source = per_source
        self.clock = clock
        self.global_bucket = TokenBucket(global_, clock)
        self.buckets: "OrderedDict[str, TokenBucket]" = OrderedDict()
        self.max_keys = max_keys
        self.lock = threading.Lock()

    def allow(self, key: str) -> bool:
        with self.lock:
            b = self.buckets.get(key)
            if b is None:
                b = TokenBucket(self.per_source, self.clock)
                self.buckets[key] = b
                while len(self.buckets) > self.max_keys:
                    self.buckets.popitem(last=False)
            else:
                self.buckets.move_to_end(key)
            if not b.take():
                return False
            return self.global_bucket.take()


class NonceCache:
    """Seen nonces with TTL >= replay window; bounded. When full of live nonces it refuses (fail closed)."""

    def __init__(self, ttl_seconds: int, max_items: int = 50000, clock: Callable[[], float] = time.time):
        self.ttl = ttl_seconds
        self.max_items = max_items
        self.clock = clock
        self.items: "OrderedDict[str, float]" = OrderedDict()
        self.lock = threading.Lock()

    def add(self, nonce: str) -> str:
        """Return "ok", "replay" or "full"."""
        now = self.clock()
        with self.lock:
            while self.items:
                k, exp = next(iter(self.items.items()))
                if exp > now:
                    break
                self.items.popitem(last=False)
            if nonce in self.items:
                return "replay"
            if len(self.items) >= self.max_items:
                return "full"
            self.items[nonce] = now + self.ttl
            return "ok"


class DeviceSeqStore:
    """Highest seq seen per (device_id, boot); persisted so a restart does not reopen replays."""

    MAX_BOOTS_PER_DEVICE = 512

    def __init__(self, path: Optional[Path] = None):
        self.path = path
        self.lock = threading.Lock()
        data = gov.load_json(path, default={}) if path else {}
        self.data: Dict[str, "OrderedDict[str, int]"] = {
            d: OrderedDict((str(b), int(s)) for b, s in (v or {}).items()) for d, v in (data or {}).items()
            if isinstance(v, dict)}

    def check_and_set(self, device_id: str, boot: int, seq: int) -> bool:
        with self.lock:
            boots = self.data.setdefault(device_id, OrderedDict())
            key = str(boot)
            last = boots.get(key)
            if last is not None and seq <= last:
                return False
            boots[key] = seq
            boots.move_to_end(key)
            while len(boots) > self.MAX_BOOTS_PER_DEVICE:
                boots.popitem(last=False)
            if self.path:
                gov.write_json(self.path, {d: dict(b) for d, b in self.data.items()})
            return True


# ---------------------------------------------------------------------------
# Authentication (MUST rule 2)
# ---------------------------------------------------------------------------

def _hget(headers: Mapping[str, str], name: str) -> str:
    low = name.lower()
    for k, v in (headers or {}).items():
        if str(k).lower() == low:
            return str(v).strip()
    return ""


def sign(secret: bytes, timestamp: str, nonce: str, body: bytes) -> str:
    return hmac.new(secret, timestamp.encode() + b"." + nonce.encode() + b"." + body, hashlib.sha256).hexdigest()


def sign_device(key: bytes, body: bytes) -> str:
    return hmac.new(key, body, hashlib.sha256).hexdigest()


def check_window(ts: int, now: float, window: int) -> None:
    if abs(now - ts) > window:
        raise Reject(401, "replay: timestamp outside the allowed window")


def verify_signed(headers: Mapping[str, str], body: bytes, cfg: Mapping[str, Any], nonces: NonceCache,
                  now: float, env: Optional[Mapping[str, str]] = None) -> Tuple[str, Mapping[str, Any]]:
    """Authenticate a SIEM/decoy request. Returns (source_name, source_cfg)."""
    name = _hget(headers, "X-Axoltek-Source").lower()
    src = (cfg.get("sources") or {}).get(name)
    if not name or not isinstance(src, Mapping):
        raise Reject(401, "unknown or missing source")
    ts_s, nonce = _hget(headers, "X-Axoltek-Timestamp"), _hget(headers, "X-Axoltek-Nonce")
    if not re.fullmatch(r"\d{9,11}", ts_s) or not _NONCE.fullmatch(nonce):
        raise Reject(401, "missing or malformed timestamp/nonce")
    auth = src.get("auth", "hmac")
    secret = acfg.secret_bytes(acfg.resolve_secret(src, "secret", env))
    if len(secret) < acfg.MIN_SECRET_BYTES:
        raise Reject(401, f"source '{name}' secret missing or shorter than 32 bytes")
    if auth == "hmac":
        sig = _hget(headers, "X-Axoltek-Signature").lower()
        if not _HEX.fullmatch(sig) or not hmac.compare_digest(sig, sign(secret, ts_s, nonce, body)):
            raise Reject(401, "bad signature")
    elif auth == "bearer" and src.get("bearerAcknowledged") is True:
        given = _hget(headers, "Authorization")
        tok = given[7:].strip().encode() if given.lower().startswith("bearer ") else b""
        if not hmac.compare_digest(hashlib.sha256(tok).digest(), hashlib.sha256(secret).digest()):
            raise Reject(401, "bad bearer token")
    else:
        raise Reject(401, "source auth mode not allowed")
    window = int((cfg.get("service") or {}).get("replayWindowSeconds") or acfg.REPLAY_WINDOW_SECONDS)
    check_window(int(ts_s), now, window)
    state = nonces.add(f"{name}:{nonce}")
    if state == "replay":
        raise Reject(401, "replay: nonce already seen")
    if state == "full":
        raise Reject(429, "nonce cache full")
    return name, src


def verify_device(headers: Mapping[str, str], body: bytes, cfg: Mapping[str, Any], nonces: NonceCache,
                  now: float) -> Dict[str, Any]:
    """Authenticate a device event against the provisioned keys. Returns the matching device entry."""
    sig = _hget(headers, "X-Axoltek-Signature").lower()
    if not _HEX.fullmatch(sig):
        raise Reject(401, "missing or malformed device signature")
    ts_s, nonce = _hget(headers, "X-Axoltek-Timestamp"), _hget(headers, "X-Axoltek-Nonce")
    strong = bool(ts_s or nonce)
    if strong and (not re.fullmatch(r"\d{9,11}", ts_s) or not _NONCE.fullmatch(nonce)):
        raise Reject(401, "malformed device timestamp/nonce")
    match = None
    for d in cfg.get("devices") or []:
        kh = str((d or {}).get("key_hex") or "")
        if not re.fullmatch(r"[0-9a-f]{64}", kh):
            continue
        key = bytes.fromhex(kh)
        expect = sign(key, ts_s, nonce, body) if strong else sign_device(key, body)
        if hmac.compare_digest(sig, expect):
            match = d
            break
    if match is None:
        raise Reject(401, "device signature does not match any provisioned device")
    if strong:
        window = int((cfg.get("service") or {}).get("replayWindowSeconds") or acfg.REPLAY_WINDOW_SECONDS)
        check_window(int(ts_s), now, window)
        state = nonces.add(f"device:{nonce}")
        if state != "ok":
            raise Reject(401 if state == "replay" else 429, f"device nonce {state}")
    return match


# ---------------------------------------------------------------------------
# Parsing + schema validation (MUST rule 4)
# ---------------------------------------------------------------------------

def parse_json(body: bytes) -> Dict[str, Any]:
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise Reject(400, "malformed JSON") from None
    if not isinstance(data, dict):
        raise Reject(400, "JSON body must be an object")
    return data


def _str(v: Any, n: int, field: str, required: bool = False) -> str:
    if v is None or v == "":
        if required:
            raise Reject(400, f"{field} is required")
        return ""
    if not isinstance(v, str) or len(v) > n or any(ord(c) < 32 for c in v):
        raise Reject(400, f"{field} must be a printable string of at most {n} characters")
    return v


def _int(v: Any, lo: int, hi: int, field: str) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise Reject(400, f"{field} must be an integer in [{lo}, {hi}]")
    return v


def _ip_or_empty(v: Any, field: str) -> str:
    s = _str(v, 45, field)
    if s and netguard.parse_ip(s) is None:
        raise Reject(400, f"{field} is not a valid IP address")
    return str(netguard.parse_ip(s)) if s else ""


def validate_device(data: Mapping[str, Any], now: float, window: int) -> Dict[str, Any]:
    extra = set(data) - _DEVICE_KEYS
    if extra:
        raise Reject(400, "unexpected fields in device event")
    if data.get("v") != 1:
        raise Reject(400, "unsupported device event version")
    did = _str(data.get("device_id"), 17, "device_id", True).lower().replace(":", "")
    if not re.fullmatch(r"[0-9a-f]{12}", did):
        raise Reject(400, "device_id must be the chip MAC (12 hex digits)")
    ev = {
        "device_id": did,
        "seq": _int(data.get("seq"), 0, U32, "seq"),
        "boot": _int(data.get("boot"), 0, U32, "boot"),
        "ts": _str(data.get("ts"), 40, "ts"),
        "type": _str(data.get("type"), 20, "type", True),
        "src_ip": _ip_or_empty(data.get("src_ip"), "src_ip"),
        "src_mac": _str(data.get("src_mac"), 17, "src_mac").lower(),
        "dst_port": _int(data.get("dst_port", 0), 0, 65535, "dst_port"),
        "detail": _str(data.get("detail"), 200, "detail"),
    }
    sent_at = _str(data.get("sent_at"), 40, "sent_at")
    if ev["type"] not in DEVICE_TYPES:
        raise Reject(400, "unknown device event type")
    if ev["src_mac"] and not _MAC.fullmatch(ev["src_mac"]):
        raise Reject(400, "src_mac is not a MAC address")
    if sent_at:
        st = gov.parse_instant(sent_at)
        if st is None:
            raise Reject(400, "sent_at must be ISO 8601 with a zone, or empty")
        check_window(int(st.timestamp()), now, window)     # the SEND must be fresh
        ev["sent_at"] = sent_at
    if ev["ts"]:
        t = gov.parse_instant(ev["ts"])
        if t is None:
            raise Reject(400, "ts must be ISO 8601 with a zone, or empty")
        if sent_at:
            # A queued event may be older than the window; it may not come from the future,
            # and it may not be newer than its own send stamp.
            if int(t.timestamp()) - now > window or (st is not None and t.timestamp() - st.timestamp() > window):
                raise Reject(401, "replay: event timestamp after its send time")
        else:
            check_window(int(t.timestamp()), now, window)   # older firmware: ts is the only stamp
    return ev


def validate_siem(data: Mapping[str, Any]) -> Dict[str, Any]:
    allowed = {"id", "source", "kind", "severity", "src_ip", "decoy_id", "target", "origin", "detail",
               "containment", "ts"}
    if set(data) - allowed:
        raise Reject(400, "unexpected fields in SIEM event")
    sev = _str(data.get("severity") or "medium", 10, "severity").lower()
    if sev not in _SEVERITIES:
        raise Reject(400, "severity must be one of info/low/medium/high/critical")
    ev = {
        "ext_id": _str(data.get("id"), 128, "id"),
        "source": _str(data.get("source"), 64, "source").lower(),
        "kind": _str(data.get("kind"), 64, "kind", True),
        "severity": sev,
        "src_ip": _ip_or_empty(data.get("src_ip"), "src_ip"),
        "decoy_id": _str(data.get("decoy_id"), 11, "decoy_id"),
        "origin": _str(data.get("origin"), 64, "origin"),
        "detail": _str(data.get("detail"), 500, "detail"),
        "ts": _str(data.get("ts"), 40, "ts"),
    }
    if ev["decoy_id"] and not _DECOY_ID.fullmatch(ev["decoy_id"]):
        raise Reject(400, "decoy_id must look like DC-XXXXXXXX")
    tgt = data.get("target")
    if tgt is not None:
        if not isinstance(tgt, Mapping) or set(tgt) - {"name", "hostname", "ip", "id", "role", "tags"}:
            raise Reject(400, "target must be an object with name/hostname/ip/id/role/tags")
        clean: Dict[str, Any] = {}
        for k, v in tgt.items():
            if k == "tags":
                if not isinstance(v, list) or len(v) > 10:
                    raise Reject(400, "target.tags must be a short list")
                clean[k] = [_str(x, 64, "target.tags[]") for x in v]
            elif k == "ip":
                clean[k] = _ip_or_empty(v, "target.ip")
            else:
                clean[k] = _str(v, 253, f"target.{k}")
        ev["target"] = clean
    c = data.get("containment")
    if c is not None:
        if not isinstance(c, Mapping) or set(c) - {"runbook_id", "params"} or not isinstance(c.get("params", {}), Mapping):
            raise Reject(400, "containment must be {runbook_id, params}")
        ev["containment"] = {"runbook_id": _str(c.get("runbook_id"), 64, "containment.runbook_id", True),
                             "params": {str(k)[:32]: _str(v, 200, "containment.params") for k, v in
                                        list((c.get("params") or {}).items())[:8]}}
    return ev


def validate_decoy(data: Mapping[str, Any]) -> Dict[str, Any]:
    if set(data) - {"decoy_id", "src_ip", "kind", "detail", "ts", "severity"}:
        raise Reject(400, "unexpected fields in decoy event")
    did = _str(data.get("decoy_id"), 11, "decoy_id", True)
    if not _DECOY_ID.fullmatch(did):
        raise Reject(400, "decoy_id must look like DC-XXXXXXXX")
    sev = _str(data.get("severity") or "high", 10, "severity").lower()
    if sev not in _SEVERITIES:
        raise Reject(400, "invalid severity")
    return {"decoy_id": did, "src_ip": _ip_or_empty(data.get("src_ip"), "src_ip"),
            "kind": _str(data.get("kind") or "decoy_used", 64, "kind"), "detail": _str(data.get("detail"), 500, "detail"),
            "ts": _str(data.get("ts"), 40, "ts"), "severity": sev}


def event_digest(*parts: Any) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()


class SeenSet:
    """Bounded dedupe set (LRU)."""

    def __init__(self, max_items: int = 10000):
        self.items: "OrderedDict[str, None]" = OrderedDict()
        self.max_items = max_items
        self.lock = threading.Lock()

    def add(self, key: str) -> bool:
        with self.lock:
            if key in self.items:
                self.items.move_to_end(key)
                return False
            self.items[key] = None
            while len(self.items) > self.max_items:
                self.items.popitem(last=False)
            return True

