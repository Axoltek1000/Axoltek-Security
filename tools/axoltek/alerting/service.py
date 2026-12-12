# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Alert intake service: routing, classification and the stdlib HTTP server.

Endpoints
  POST /v1/device-events   Axoltek handheld events (firmware contract v1, device HMAC key)
  POST /v1/siem            generic SIEM JSON (per-source HMAC; bearer only if acknowledged)
  POST /v1/decoy           honeytoken hit reports (per-source HMAC)
  GET  /v1/health          {"status":"ok"}
  GET  /v1/approve/<token> confirmation page (never approves)
  POST /v1/approve/<token> typed-name + CSRF approval

Processing: ``source -> intake (size, rate, auth, replay, schema, dedupe) -> bounded queue ->
classify -> {decoy carve-out | two-person proposal | notify-only} -> notify -> audit``.

The service never executes containment against a real asset. Two approvals hand the request to
``response/containment.py`` (existing gates) which only writes an execution package.
"""

from __future__ import annotations

import io
import ipaddress
import json
import logging
import queue
import re
import secrets
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Union
from urllib.parse import parse_qs

from axoltek.alerting import SCHEMA_EVENT, approvals, audit, auto_response, intake, netguard, notify
from axoltek.alerting import config as acfg
from axoltek.alerting.executor import Executor
from axoltek.response import governance as gov

PathLike = Union[str, Path]
log = logging.getLogger("axoltek.alerting")

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
                               "frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
MAX_FORM_BYTES = 8192
DEVICE_CLASS = {"canary_hit": ("device_canary_hit", "high", True), "arp_spoof": ("device_arp_spoof", "high", True),
                "dns_hijack": ("device_dns_hijack", "high", True), "new_device": ("device_new_device", "medium", False),
                "captive_change": ("device_captive_change", "medium", False), "test": ("test", "info", False)}


BODY_READ_DEADLINE_SECONDS = 5.0
MAX_CONNS_PER_PEER = 8


def prefetch_body(headers: Mapping[str, str], rfile: Any, sock: Any, limit: int,
                  deadline: float = BODY_READ_DEADLINE_SECONDS,
                  mono: Callable[[], float] = time.monotonic) -> Callable[[int], bytes]:
    """Read a request body up front under an OVERALL deadline (WEB-1).

    ``BaseHTTPRequestHandler.timeout`` is per-recv, so a peer trickling one byte every few seconds
    could hold a read open forever. This reads at most ``limit`` declared bytes and raises
    ``TimeoutError`` once ``deadline`` seconds have passed in total. Requests that ``Service._read``
    rejects without reading (chunked, no/invalid/oversized Content-Length) are not read here either:
    an empty reader is returned and ``_read`` produces the proper 4xx."""
    low = {str(k).lower(): str(v) for k, v in headers.items()}
    cl = (low.get("content-length") or "").strip()
    if "chunked" in low.get("transfer-encoding", "").lower() or not cl.isdigit():
        return io.BytesIO(b"").read
    n = int(cl)
    if n == 0 or n > limit:
        return io.BytesIO(b"").read
    end = mono() + max(0.05, float(deadline))
    buf = bytearray()
    orig = sock.gettimeout() if sock is not None else None
    try:
        while len(buf) < n:
            rem = end - mono()
            if rem <= 0:
                raise TimeoutError("body read deadline exceeded")
            if sock is not None:
                sock.settimeout(rem)
            try:
                chunk = rfile.read1(n - len(buf)) if hasattr(rfile, "read1") else rfile.read(n - len(buf))
            except (TimeoutError, OSError) as exc:
                if isinstance(exc, TimeoutError) or "timed out" in str(exc):
                    raise TimeoutError("body read deadline exceeded") from None
                raise
            if not chunk:
                break  # peer closed early: Service._read reports "short body"
            buf.extend(chunk)
    finally:
        if sock is not None:
            try:
                sock.settimeout(orig)
            except OSError:
                pass
    return io.BytesIO(bytes(buf)).read


class BindError(ValueError):
    pass


def check_bind(bind: str, cfg: Mapping[str, Any], explicit: bool) -> str:
    """MUST rule 1: loopback by default; non-loopback needs --bind AND service.allowNonLoopbackBind."""
    host = str(bind or "127.0.0.1").strip()
    try:
        is_loop = ipaddress.ip_address(host).is_loopback
    except ValueError:
        is_loop = host.lower() == "localhost"
    if is_loop:
        return host
    if not explicit or (cfg.get("service") or {}).get("allowNonLoopbackBind") is not True:
        raise BindError("non-loopback bind refused: pass --bind explicitly AND set service.allowNonLoopbackBind true")
    log.warning("alert service bound to non-loopback address %s: expose it on LAN/VPN only, never the internet", host)
    return host


#: Extra response headers a handler may set (Wave C: the enrolled-phone cookie). Everything else is dropped.
EXTRA_HEADER_ALLOW = ("Set-Cookie",)
_SET_COOKIE_OK = re.compile(r"^[A-Za-z0-9_]{1,32}=[A-Za-z0-9_-]{0,64}(?:; [A-Za-z-]{1,16}(?:=[A-Za-z0-9/]{1,16})?){0,8}$")


class Response:
    def __init__(self, status: int, body: Union[bytes, str, Mapping[str, Any]], ctype: str = "application/json",
                 headers: Optional[Mapping[str, str]] = None):
        self.status = status
        if isinstance(body, Mapping):
            body = json.dumps(body)
        self.body = body.encode("utf-8") if isinstance(body, str) else body
        self.headers = {"Content-Type": ctype + ("; charset=utf-8" if "charset" not in ctype else ""), **SECURITY_HEADERS}
        for k, v in (headers or {}).items():
            # Allow-list: only a well-formed Set-Cookie (no CR/LF, no header injection) is ever added.
            if k in EXTRA_HEADER_ALLOW and isinstance(v, str) and _SET_COOKIE_OK.fullmatch(v):
                self.headers[k] = v
            # M3 Wave D: the war-room page's CSP, exactly as warroom_csp() builds it, and the long cache of the
            # war-room assets (the only two other overrides).
            elif k == "Content-Security-Policy" and isinstance(v, str) and _WARROOM_CSP_RE.fullmatch(v):
                self.headers[k] = v
            elif k == "Cache-Control" and v == ASSET_CACHE_CONTROL:
                self.headers[k] = v


# ------------------------------------------------------------------ M3 Wave D: phone war room (contract 3.5)
_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")
_WARROOM_CSP_TMPL = ("default-src 'none'; script-src 'nonce-{n}'; style-src 'self'; img-src 'self' data:; "
                     "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
_WARROOM_CSP_RE = re.compile("^" + re.escape(_WARROOM_CSP_TMPL).replace(re.escape("{n}"), "[A-Za-z0-9_-]{22}") + "$")
#: Cache header of ``/v1/warroom-assets/<name>`` (the URL carries ``?v=<sha8>``, so a new build is a new URL).
ASSET_CACHE_CONTROL = "public, max-age=31536000, immutable"
WARROOM_CSRF_PREFIX = b"warroom-csrf|"
HEARTBEAT_KINDS = ("edr_heartbeat", "edge_heartbeat")
HEARTBEATS_SCHEMA = "axoltek.alerts.heartbeats/1"
HEARTBEATS_PREFIX = b"heartbeats|"
MAX_HEARTBEAT_SENSORS = 500
#: Per-stream socket timeout for writes: a phone that stops reading frees its stream within this time.
STREAM_WRITE_TIMEOUT_S = 20.0
_WR_PATH = re.compile(r"^/v1/warroom/([A-Za-z0-9_-]{40,64})(?:/(state|stream|note|ask|decide))?$")
_HB_SUBJECT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,252}$")
_WR_STATUS = {"not_found": 404, "no_cookie": 401, "csrf": 403, "gui_session": 403, "wrong_device": 403,
              "wrong_approver": 403, "device_revoked": 403, "expired": 403, "link_revoked": 403,
              "incident_closed": 409, "thread_damaged": 409, "thread_full": 409, "not_waiting": 409,
              "first_missing": 409, "plan_running": 409, "rate_limited": 429, "busy": 503, "stream_limit": 503,
              "io_error": 500, "unavailable": 503}
#: Routes whose next path segment is a secret link token (contract 2.2: a token is never logged).
_TOKEN_ROUTES = ("/v1/warroom/", "/v1/approve/", "/v1/cosign/", "/v1/enrol/", "/v1/seal/")


def redact_path(path: Any) -> str:
    """The request path as it may appear in audit / log lines: no query string, and the secret segment of every
    token route replaced by ``<token>`` (``/v1/warroom/<token>/state``). At most 64 characters."""
    p = str(path or "").split("?", 1)[0].split("#", 1)[0]
    for prefix in _TOKEN_ROUTES:
        if p.startswith(prefix):
            rest = p[len(prefix):]
            tail = rest.split("/", 1)[1] if "/" in rest else None
            p = prefix + "<token>" + ("/" + re.sub(r"[^a-z_/-]", "", tail.lower())[:20] if tail is not None else "")
            break
    return p[:64]


def new_nonce() -> str:
    """128 random bits, base64url (22 characters), one per war-room page response."""
    return secrets.token_urlsafe(16)


def warroom_csp(nonce: str) -> str:
    """The Content-Security-Policy of the phone war-room page (contract 3.5); the only CSP a response may carry."""
    if not isinstance(nonce, str) or not _NONCE_RE.fullmatch(nonce):
        raise ValueError("bad nonce")
    return _WARROOM_CSP_TMPL.replace("{n}", nonce)


class StreamResponse:
    """A server-sent-events response: headers first, then each frame flushed as it comes. The worker slot is already
    released when the handler starts streaming; ``close`` runs exactly once (frees the stream slots, audits)."""

    status = 200
    body = b""

    def __init__(self, frames: Any, *, on_close: Optional[Callable[[str], None]] = None):
        self.frames = frames
        self._on_close = on_close
        self._closed = False
        self._lock = threading.Lock()
        self.headers = {"Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store",
                        "X-Accel-Buffering": "no", "X-Content-Type-Options": "nosniff",
                        "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"}

    def close(self, reason: str = "done") -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
        try:
            close = getattr(self.frames, "close", None)
            if close is not None:
                close()
        except Exception:  # noqa: BLE001
            pass
        if self._on_close is not None:
            try:
                self._on_close(reason)
            except Exception:  # noqa: BLE001
                pass


class Service:
    def __init__(self, engagement: PathLike, *, cfg: Optional[Mapping[str, Any]] = None,
                 scope: Optional[Mapping[str, Any]] = None, executor: Optional[Executor] = None,
                 notifier: Optional[notify.Notifier] = None, clock: Callable[[], float] = time.time,
                 mono: Callable[[], float] = time.monotonic, own_addresses: Optional[List[str]] = None,
                 now_fn: Optional[Callable[[], datetime]] = None):
        self.eng = Path(engagement)
        self.cfg = dict(cfg) if cfg is not None else acfg.load(self.eng)
        self.scope = dict(scope) if scope is not None else gov.load_scope(self.eng)
        self.executor = executor or Executor(self.cfg)
        self.notifier = notifier or notify.Notifier(self.cfg)
        self.clock = clock
        self.now_fn = now_fn or gov.utcnow
        self.own_addresses = own_addresses
        svc = self.cfg["service"]
        rl = svc.get("rateLimit") or {}
        self.limiter = intake.RateLimiter(int(rl.get("perSourcePerMinute") or 60), int(rl.get("globalPerMinute") or 600),
                                          clock=mono)
        self.nonces = intake.NonceCache(2 * int(svc["replayWindowSeconds"]), clock=clock)
        self.seqs = intake.DeviceSeqStore(self.eng / "alerts" / "state" / "device-seq.json")
        self.seen = intake.SeenSet()
        self.queue: "queue.Queue[Dict[str, Any]]" = queue.Queue(maxsize=int(svc["queueSize"]))
        self.workers = threading.BoundedSemaphore(int(svc["workerCap"]))
        # WEB-1: overall wall-clock budget for reading a request body (not per-recv), and a cap on
        # concurrent connections from one peer, so slow-body clients cannot starve genuine events.
        self.body_deadline = float(svc.get("bodyReadDeadlineSeconds") or BODY_READ_DEADLINE_SECONDS)
        self.max_conns_per_peer = max(1, int(svc.get("maxConnectionsPerSource") or MAX_CONNS_PER_PEER))
        self._conns: Dict[str, int] = {}
        self._clock_lock = threading.Lock()
        self._overflow = {"count": 0, "last": 0.0}
        self._olock = threading.Lock()
        # Non-429 rejections are coalesced per (status, reason) per minute (bounded audit growth).
        self._rejects: Dict[tuple, Dict[str, Any]] = {}
        self._mono = mono
        self._cfg_mtime = self._config_mtime()
        self._stop = threading.Event()
        self._threads: List[threading.Thread] = []
        self.short = acfg.short_id(self.cfg, self.scope)
        # M3 Wave D: war-room streams have their own slots (never the request workers).
        try:
            from axoltek.swarm import warroom as _wr
            total, per_dev = int(_wr.MAX_STREAMS_TOTAL), int(_wr.MAX_STREAMS_PER_DEVICE)
        except Exception:  # noqa: BLE001
            total, per_dev = 16, 2
        self.streams = threading.BoundedSemaphore(total)
        self.max_streams_per_device = per_dev
        self._stream_dev: Dict[str, int] = {}
        self._slock = threading.Lock()
        self._hb_lock = threading.Lock()

    # ------------------------------------------------------------------ connection accounting (WEB-1)
    def prefetch_limit(self) -> int:
        return max(int(self.cfg["service"]["maxBodyBytes"]), MAX_FORM_BYTES)

    def conn_enter(self, peer: str) -> bool:
        with self._clock_lock:
            n = self._conns.get(peer, 0)
            if n >= self.max_conns_per_peer:
                return False
            self._conns[peer] = n + 1
            return True

    def conn_exit(self, peer: str) -> None:
        with self._clock_lock:
            n = self._conns.get(peer, 0) - 1
            if n <= 0:
                self._conns.pop(peer, None)
            else:
                self._conns[peer] = n

    # ------------------------------------------------------------------ helpers
    def _audit(self, rtype: str, data: Mapping[str, Any]) -> None:
        audit.append(self.eng, rtype, data, now=self.now_fn())

    def _coalesced_reject(self, reason: str, peer: str) -> None:
        """Rate-limit / overflow rejections: one summary record per minute (bounded log growth)."""
        with self._olock:
            self._overflow["count"] += 1
            now = time.monotonic()
            if self._overflow["count"] == 1 or now - self._overflow["last"] >= 60:
                n = self._overflow["count"]
                self._overflow = {"count": 0, "last": now}
            else:
                return
        self._audit("request_rejected_summary", {"reason": reason, "count": n, "last_peer": peer})

    REJECT_KEYS_MAX = 64
    REJECT_WINDOW_SECONDS = 60.0

    def _coalesced_error_reject(self, status: int, reason: str, path: str, peer: str) -> None:
        """400/401/404/411/413...: the first rejection per (status, reason) in a minute is written in
        full; repeats in that minute only bump a counter, flushed as ``suppressed_since_last`` on the
        next write (or by the sweeper as a ``request_rejected_summary``). An unauthenticated flood
        therefore adds at most one record per reason per minute instead of one per request."""
        norm = re.sub(r"\d+", "N", str(reason))[:80]
        now = self._mono()
        with self._olock:
            key = (int(status), norm)
            if key not in self._rejects and len(self._rejects) >= self.REJECT_KEYS_MAX:
                key = (int(status), "other")
            st = self._rejects.get(key)
            if st is not None and now - st["last"] < self.REJECT_WINDOW_SECONDS:
                st["pending"] += 1
                st["last_peer"] = peer
                return
            suppressed = st["pending"] if st else 0
            self._rejects[key] = {"last": now, "pending": 0, "last_peer": peer}
        safe = redact_path(path)
        data: Dict[str, Any] = {"status": status, "reason": reason, "path": safe, "peer": peer}
        if suppressed:
            data["suppressed_since_last"] = suppressed
        self._audit("request_rejected", data)
        log.info("rejected %s from %s: %s", safe, peer, status)

    def flush_reject_summaries(self, *, force: bool = False) -> int:
        """Write one summary record per (status, reason) that has suppressed rejections."""
        now = self._mono()
        out = []
        with self._olock:
            for key, st in list(self._rejects.items()):
                if st["pending"] and (force or now - st["last"] >= self.REJECT_WINDOW_SECONDS):
                    out.append((key, st["pending"], st["last_peer"]))
                    st["pending"] = 0
                if not st["pending"] and now - st["last"] >= self.REJECT_WINDOW_SECONDS:
                    self._rejects.pop(key, None)
        for (status, reason), n, peer in out:
            self._audit("request_rejected_summary", {"status": status, "reason": reason, "count": n, "last_peer": peer})
        return len(out)

    def _reject(self, exc: intake.Reject, path: str, peer: str) -> Response:
        if exc.status == 429:
            self._coalesced_reject(exc.reason, peer)
        else:
            self._coalesced_error_reject(exc.status, exc.reason, path, peer)
        return Response(exc.status, {"error": exc.public})

    # ------------------------------------------------------------------ device key reload
    def _config_mtime(self) -> float:
        try:
            return acfg.config_path(self.eng).stat().st_mtime
        except OSError:
            return 0.0

    def reload_devices(self) -> bool:
        """Pick up devices provisioned by another process (CLI/GUI ``provision-device``) after start.

        Only the ``devices`` list is reloaded, and only when alerting.json changed on disk, so a flood
        of bad signatures costs one stat() per request. Returns True when the list changed."""
        m = self._config_mtime()
        if m == self._cfg_mtime:
            return False
        self._cfg_mtime = m
        try:
            fresh = acfg.load(self.eng).get("devices") or []
        except (OSError, ValueError):
            return False
        if fresh == (self.cfg.get("devices") or []):
            return False
        self.cfg["devices"] = fresh
        self._audit("devices_reloaded", {"count": len(fresh)})
        return True

    def _verify_device(self, headers: Mapping[str, str], body: bytes, now: float) -> Dict[str, Any]:
        try:
            return intake.verify_device(headers, body, self.cfg, self.nonces, now)
        except intake.Reject as exc:
            if exc.status == 401 and "does not match any provisioned device" in exc.reason and self.reload_devices():
                return intake.verify_device(headers, body, self.cfg, self.nonces, now)
            raise

    # ------------------------------------------------------------------ HTTP entry point
    def handle(self, method: str, path: str, headers: Mapping[str, str], peer: str,
               reader: Callable[[int], bytes]) -> Response:
        """Route one request. Never raises; never returns a stack trace."""
        try:
            return self._handle(method, path.split("?", 1)[0], headers, peer, reader)
        except intake.Reject as exc:
            return self._reject(exc, path, str(peer))
        except Exception:  # noqa: BLE001
            log.exception("internal error handling %s", redact_path(path))
            try:
                self._audit("internal_error", {"path": redact_path(path)})
            except Exception:  # noqa: BLE001
                pass
            return Response(500, {"error": "internal error"})

    def _read(self, headers: Mapping[str, str], reader: Callable[[int], bytes], limit: int) -> bytes:
        low = {str(k).lower(): str(v) for k, v in headers.items()}
        if "chunked" in low.get("transfer-encoding", "").lower():
            raise intake.Reject(411, "chunked bodies are not accepted")
        cl = low.get("content-length")
        if cl is None:
            raise intake.Reject(411, "content-length required")
        if not cl.strip().isdigit():
            raise intake.Reject(400, "invalid content-length")
        n = int(cl)
        if n > limit:
            raise intake.Reject(413, f"body of {n} bytes exceeds {limit}")
        body = reader(n) if n else b""
        if len(body) != n:
            raise intake.Reject(400, "short body")
        return body

    def _handle(self, method: str, path: str, headers: Mapping[str, str], peer: str,
                reader: Callable[[int], bytes]) -> Response:
        svc = self.cfg["service"]
        src_ip = netguard.client_ip(peer, headers, svc.get("trustedProxies") or [])
        if method == "GET" and path == "/v1/health":
            return Response(200, {"status": "ok"})
        if not self.limiter.allow(src_ip):
            raise intake.Reject(429, "rate limit")
        if path.startswith("/v1/approve/"):
            token = path[len("/v1/approve/"):]
            if method == "GET":
                return self._approve_get(token)
            if method == "POST":
                body = self._read(headers, reader, MAX_FORM_BYTES)
                return self._approve_post(token, body)
            raise intake.Reject(404, "method not allowed")
        if path.startswith("/v1/cosign/"):
            # Wave 3: second person for a Tier-3 swarm card (swarm/cosign.py). Same bind, netguard and rate
            # limit as /v1/approve; the GET page never confirms anything.
            token = path[len("/v1/cosign/"):]
            if method == "GET":
                return self._cosign_get(token, headers)
            if method == "POST":
                body = self._read(headers, reader, MAX_FORM_BYTES)
                return self._cosign_post(token, body, headers)
            raise intake.Reject(404, "method not allowed")
        if path.startswith("/v1/enrol/") or path.startswith("/v1/seal/"):
            # Wave C: phone enrolment (swarm/approver_devices.py) and war-room join (swarm/session_seal.py). Same
            # bind, netguard, rate limit and form size as /v1/approve; opening a page never changes an approval.
            if method == "GET":
                return self._phone_get(path, headers)
            if method == "POST":
                body = self._read(headers, reader, MAX_FORM_BYTES)
                return self._phone_post(path, body, headers)
            raise intake.Reject(404, "method not allowed")
        if path.startswith("/v1/warroom-assets/"):
            # M3 Wave D: the war-room page's CSS / JS (no data, no token; only the fixed asset names).
            if method != "GET":
                raise intake.Reject(404, "method not allowed")
            return self._warroom_asset(path[len("/v1/warroom-assets/"):])
        if path.startswith("/v1/warroom/"):
            # M3 Wave D: the phone war room (bearer link + the enrolled phone's cookie; same bind, netguard and rate
            # limit as /v1/approve).
            return self._warroom(method, path, headers, reader)
        if method != "POST" or path not in ("/v1/device-events", "/v1/siem", "/v1/decoy"):
            raise intake.Reject(404, "unknown endpoint")
        body = self._read(headers, reader, int(svc["maxBodyBytes"]))
        now = self.clock()
        window = int(svc["replayWindowSeconds"])
        if path == "/v1/device-events":
            dev = self._verify_device(headers, body, now)
            data = intake.parse_json(body)
            ev = intake.validate_device(data, now, window)
            if dev.get("device_id") and dev["device_id"] != ev["device_id"]:
                raise intake.Reject(401, "device_id does not match the provisioned key")
            if not self.seqs.check_and_set(ev["device_id"], ev["boot"], ev["seq"]):
                raise intake.Reject(401, "replay: device (boot, seq) already seen")
            event = self._normalise_device(ev, src_ip, dev)
            dedupe = intake.event_digest("device", ev["device_id"], ev["boot"], ev["seq"])
        else:
            name, src = intake.verify_signed(headers, body, self.cfg, self.nonces, now)
            data = intake.parse_json(body)
            if path == "/v1/siem":
                ev = intake.validate_siem(data)
                if ev.get("kind") in HEARTBEAT_KINDS:
                    # M3 Wave E (contract 2.7): a sensor's "still alive" signal is recorded, never stored as an
                    # alert, proposed or broadcast.
                    return self._heartbeat(ev, name, src)
            else:
                ev = intake.validate_decoy(data)
            event = self._normalise_signed(path, ev, name, src, src_ip)
            dedupe = intake.event_digest(name, ev.get("ext_id") or "", intake.event_digest(body))
        if not self.seen.add(dedupe):
            self._audit("event_duplicate", {"event_id": event["id"], "channel": event["channel"]})
            return Response(200, {"status": "duplicate"})
        self._store(event)
        self._audit("event_received", {k: event.get(k) for k in ("id", "channel", "source", "type", "severity",
                                                                   "src_ip", "decoy_id", "body_sha256")})
        try:
            self.queue.put_nowait(event)
        except queue.Full:
            self._coalesced_reject("queue full", src_ip)
            return Response(429, {"error": "too many requests"})
        return Response(202, {"status": "accepted", "id": event["id"]})

    # ------------------------------------------------------------------ normalisation + store
    def _new_event(self, channel: str) -> Dict[str, Any]:
        return {"schema": SCHEMA_EVENT, "id": "EVT-" + secrets.token_hex(4).upper(), "channel": channel,
                "received_at": gov.iso(self.now_fn())}

    def _normalise_device(self, ev: Mapping[str, Any], peer_ip: str, dev: Mapping[str, Any]) -> Dict[str, Any]:
        e = self._new_event("device")
        cls, sev, _ = DEVICE_CLASS[ev["type"]]
        e.update({"source": acfg.DEVICE_SOURCE, "type": ev["type"], "event_class": cls, "severity": sev,
                  "src_ip": ev["src_ip"], "src_mac": ev["src_mac"], "dst_port": ev["dst_port"],
                  "detail": ev["detail"], "device_id": ev["device_id"], "boot": ev["boot"], "seq": ev["seq"],
                  "device_ts": ev["ts"], "peer_ip": peer_ip, "decoy_id": "",
                  "body_sha256": intake.event_digest(ev["device_id"], ev["boot"], ev["seq"])})
        if not dev.get("device_id"):
            self._bind_device(dev, ev["device_id"])
        return e

    def _bind_device(self, dev: Mapping[str, Any], device_id: str) -> None:
        """First valid event from a key provisioned without a device id binds that id (TOFU)."""
        acfg.bind_device_id(self.eng, str(dev.get("key_hex") or ""), device_id)  # WEB-3: locked RMW
        for d in self.cfg.get("devices") or []:
            if d.get("key_hex") == dev.get("key_hex"):
                d["device_id"] = device_id
        self._audit("device_bound", {"device_id": device_id, "key_id": dev.get("key_id")})

    def _normalise_signed(self, path: str, ev: Mapping[str, Any], name: str, src: Mapping[str, Any],
                          peer_ip: str) -> Dict[str, Any]:
        e = self._new_event("siem" if path == "/v1/siem" else "decoy")
        detector = str(src.get("detector") or name).lower()
        e.update({"source": detector, "source_name": name, "type": ev.get("kind"), "severity": ev.get("severity"),
                  # The attacker IP of a relayed alert comes from the SIGNED body, never from headers.
                  "src_ip": ev.get("src_ip") or "", "decoy_id": ev.get("decoy_id") or "",
                  "target": ev.get("target"), "origin": ev.get("origin") or "", "detail": ev.get("detail") or "",
                  "containment": ev.get("containment"), "peer_ip": peer_ip,
                  "event_class": "decoy_hit" if ev.get("decoy_id") else "siem_alert",
                  "body_sha256": intake.event_digest(json.dumps(ev, sort_keys=True))})
        return e

    def _store(self, event: Mapping[str, Any]) -> None:
        day = event["received_at"][:10].replace("-", "")
        p = self.eng / "alerts" / f"events-{day}.jsonl"
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(event, ensure_ascii=False) + "\n")

    # ------------------------------------------------------------------ processing
    def drain(self, max_items: int = 1000) -> List[Dict[str, Any]]:
        """Process queued events synchronously (tests / single-thread mode)."""
        out = []
        for _ in range(max_items):
            try:
                ev = self.queue.get_nowait()
            except queue.Empty:
                break
            out.append(self.process(ev))
        return out

    def process(self, event: Mapping[str, Any]) -> Dict[str, Any]:
        now = self.now_fn()
        outcome: Dict[str, Any] = {"event_id": event["id"], "actions": []}
        # MUST rule 14: nothing is built from LLM-originated input.
        if gov.llm_model_tag(event.get("source")) or gov.llm_origin(event.get("origin")):
            self._audit("event_refused", {"event_id": event["id"], "reason": "llm_origin"})
            outcome["classification"] = "refused_llm_origin"
            return outcome
        if event.get("channel") == "siem" and event.get("type") in HEARTBEAT_KINDS and not event.get("decoy_id"):
            outcome["classification"] = "heartbeat"          # recorded at intake; never proposed or broadcast
            return outcome
        if event.get("decoy_id"):
            return self._process_decoy(event, outcome, now)
        if event["channel"] == "device":
            cls, sev, proposal = DEVICE_CLASS[event["type"]]
            if proposal:
                return self._propose(event, outcome, sev, cls, [f"handheld reported {event['type']}"],
                                     target={"ip": event["src_ip"]} if event.get("src_ip") else None)
            self._audit("event_classified", {"event_id": event["id"], "classification": "notify_only"})
            outcome["classification"] = "notify_only"
            self._broadcast(sev, cls, event["id"])
            return outcome
        # SIEM without a decoy: proposal only for high/critical with a target, else notify-only.
        if event.get("severity") in ("high", "critical") and (event.get("target") or event.get("src_ip")):
            tgt = event.get("target") or {"ip": event["src_ip"]}
            return self._propose(event, outcome, event["severity"], "containment_proposal",
                                 [f"SIEM '{event['source']}' reported {event.get('type')}"], target=tgt)
        self._audit("event_classified", {"event_id": event["id"], "classification": "notify_only"})
        outcome["classification"] = "notify_only"
        self._broadcast(event.get("severity") or "medium", "siem_alert", event["id"])
        return outcome

    def _process_decoy(self, event: Mapping[str, Any], outcome: Dict[str, Any], now: datetime) -> Dict[str, Any]:
        entry = auto_response.find_entry(self.eng, event["decoy_id"])
        ok_entry, why_entry = auto_response.entry_qualifies(entry, now)
        opt_in, why_opt = acfg.decoy_opt_in(self.cfg, self.scope, now)
        reasons = ([why_entry] if not ok_entry else []) + ([] if opt_in else why_opt)
        if not (ok_entry and opt_in):
            # MUST rule 9: fall back to the normal two-person proposal.
            self._audit("event_classified", {"event_id": event["id"], "classification": "decoy_fallback_proposal",
                                             "decoy_id": event["decoy_id"], "reasons": reasons})
            return self._propose(event, outcome, "high", "decoy_hit", ["decoy used: auto-response not allowed"] + reasons,
                                 target={"ip": event["src_ip"]} if event.get("src_ip") else None)
        self._audit("event_classified", {"event_id": event["id"], "classification": "decoy_auto_response",
                                         "decoy_id": entry["id"], "rule": auto_response.RULE_VERSION})
        outcome["classification"] = "decoy_auto_response"
        ar_id = "AR-" + secrets.token_hex(4).upper()
        outcome["auto_response_id"] = ar_id
        # MUST rule 10: act on the decoy object from the REGISTER ENTRY only.
        dis = auto_response.disable_decoy(self.eng, self.cfg, self.scope, entry, self.executor, event_id=event["id"], now=now)
        outcome["actions"].append({"decoy": dis})
        if dis.get("status") == "refused_never_touch":
            self._broadcast("high", "manual_action_required", ar_id)
            outcome["classification"] = "refused_never_touch"
            return outcome
        if dis.get("status") in ("failed", "disable_unverified"):
            # The decoy may still be usable: a human must check it now.
            self._broadcast("critical", "manual_action_required", ar_id)
        ip = event.get("src_ip") or ""
        blk = auto_response.block_ip(self.eng, self.cfg, self.scope, ip, self.executor, decoy_id=entry["id"],
                                     event_id=event["id"], now=now, own_addresses=self.own_addresses) if ip else \
            {"status": "refused", "kind": "no_ip", "reasons": ["event carries no source IP"]}
        outcome["actions"].append({"block": {k: blk.get(k) for k in ("status", "kind", "reasons")}})
        if blk.get("kind") == "failed" and blk.get("rollback_verified") is False:
            bid = str((blk.get("block") or {}).get("block_id") or "")
            if bid:
                self._broadcast("critical", "block_removal_unverified", "BLK-" + bid[-8:])
        self._broadcast("high", "decoy_auto_response", ar_id)
        if blk["status"] == "refused" and blk.get("kind") != "no_ip":
            # MUST rules 8, 11, 12: internal/protected source, renewal exhausted or cap -> two-person path.
            res = self._propose(event, {"event_id": event["id"], "actions": []}, "critical", "containment_proposal",
                                ["decoy used; source not auto-blocked: " + "; ".join(blk.get("reasons") or [])],
                                target={"ip": ip})
            outcome["proposal"] = res.get("package_id")
        audit.anchor(self.eng, "decoy auto-response")
        return outcome

    def _propose(self, event: Mapping[str, Any], outcome: Dict[str, Any], severity: str, event_class: str,
                 reasons: List[str], target: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
        outcome["classification"] = outcome.get("classification") or "proposal"
        key = intake.event_digest(event.get("decoy_id") or event.get("type"), (target or {}).get("ip") or
                                  (target or {}).get("name") or "")
        for p in approvals.list_packages(self.eng):
            if p.get("status") == approvals.STATUS_PENDING and p.get("content", {}).get("coalesce_key") == key:
                exp = gov.parse_instant(p.get("expires_at"))
                if exp and exp > self.now_fn():
                    self._audit("event_coalesced", {"event_id": event["id"], "package_id": p["id"]})
                    outcome["package_id"] = p["id"]
                    outcome["coalesced"] = True
                    return outcome
        cont = event.get("containment") or {}
        content = {
            "engagement": self.short, "severity": severity, "event_class": event_class, "reasons": reasons,
            "event_ids": [event["id"]], "coalesce_key": key, "target_asset": dict(target) if target else None,
            "runbook_id": cont.get("runbook_id") or None, "params": dict(cont.get("params") or {}),
            "signals": [{"id": event["id"], "source": event.get("source"), "kind": event.get("type") or event_class}],
            "origin": event.get("origin") or "",
        }
        try:
            pkg = approvals.create_package(self.eng, self.cfg, self.scope, content, now=self.now_fn())
        except approvals.PackageRefused as exc:
            outcome["classification"] = "proposal_refused"
            outcome["refused"] = str(exc)
            if "never-touch" in str(exc):
                self._broadcast("high", "manual_action_required", event["id"])
            return outcome
        outcome["package_id"] = pkg["id"]
        links = approvals.mint_links(self.eng, self.cfg, pkg, now=self.now_fn())
        if len(links) < 2:
            # Nobody (or only one person) can approve: say so loudly instead of expiring unseen.
            log.warning("package %s has %d approver link(s); configure two approvers", pkg["id"], len(links))
            self._audit("package_unrouted", {"package_id": pkg["id"], "links": len(links)})
            self._broadcast("high", "manual_action_required", pkg["id"])
            outcome["unrouted"] = True
        for approver, link in links:
            msg = notify.build_message(self.short, severity, event_class, pkg["id"], link)
            for r in self.notifier.notify_approver(approver, msg):
                self._audit("notification", {"package_id": pkg["id"], "approver_id": approver.get("id"),
                                             "channel": r.get("channel"), "ok": r.get("ok"), "skipped": r.get("skipped")})
        return outcome

    def _broadcast(self, severity: str, event_class: str, ref_id: str) -> None:
        try:
            msg = notify.build_message(self.short, severity, event_class, ref_id, "")
        except notify.NotifyError:
            return
        for r in self.notifier.broadcast(msg):
            self._audit("notification", {"ref_id": ref_id, "event_class": event_class, "channel": r.get("channel"),
                                         "ok": r.get("ok"), "skipped": r.get("skipped")})

    # ------------------------------------------------------------------ approvals over HTTP
    def _approve_get(self, token: str) -> Response:
        try:
            page = approvals.render_get(self.eng, self.cfg, token, now=self.now_fn())
        except approvals.ApprovalError as exc:
            self._audit("approval_link_rejected", {"why": str(exc), "token_hash": approvals.token_hash(token)})
            return Response(404, approvals.error_page(exc.public), "text/html")
        return Response(200, page, "text/html")

    def _approve_post(self, token: str, body: bytes) -> Response:
        try:
            form = {k: v[0] for k, v in parse_qs(body.decode("utf-8", errors="replace"), max_num_fields=10).items()}
        except ValueError:
            raise intake.Reject(400, "malformed form") from None
        try:
            res = approvals.approve(self.eng, self.cfg, self.scope, token, form, now=self.now_fn())
        except approvals.ApprovalError as exc:
            return Response(403, approvals.error_page(exc.public), "text/html")
        if res.get("status") == approvals.STATUS_APPROVED:
            self._broadcast("high", "package_approved", res["package_id"])
            text = "Approval recorded. Two different people have now approved; the operator has been notified."
        else:
            text = "Approval recorded. A second, different approver is still required."
        return Response(200, approvals.error_page(text), "text/html")

    @staticmethod
    def _client(headers: Optional[Mapping[str, str]]) -> Dict[str, Any]:
        """``{"gui_session", "device_cookie"}`` from the ``Cookie`` header only. The app's own session cookie
        (cookies are shared across ports of one host) means the request comes from the browser where the app is
        open; the enrolled-phone cookie is ``approver_devices.COOKIE_NAME``."""
        from axoltek.swarm import approver_devices
        low = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        raw = low.get("cookie", "")
        gui = bool(re.search(r"(?:^|;)\s*axoltek_session(?:_\d+)?=", raw))
        return {"gui_session": gui, "device_cookie": approver_devices.parse_cookie_header(raw)}

    @staticmethod
    def _page_lang(headers: Optional[Mapping[str, str]]) -> str:
        low = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        first = low.get("accept-language", "").split(",")[0].split(";")[0].strip()
        try:
            from axoltek import i18n
            for cand in (first, first.split("-")[0]):
                if cand and cand in i18n.LANGUAGES:
                    return cand
        except Exception:  # noqa: BLE001
            pass
        return "en"

    @staticmethod
    def _form(body: bytes) -> Dict[str, str]:
        try:
            return {k: v[0] for k, v in parse_qs(body.decode("utf-8", errors="replace"), max_num_fields=10).items()}
        except ValueError:
            raise intake.Reject(400, "malformed form") from None

    def _cosign_get(self, token: str, headers: Optional[Mapping[str, str]] = None) -> Response:
        from axoltek.swarm import cosign
        client = self._client(headers)
        return Response(200, cosign.render_get(self.eng, token, lang=self._page_lang(headers), now=self.now_fn(),
                                               device_cookie=client["device_cookie"]), "text/html")

    def _cosign_post(self, token: str, body: bytes, headers: Optional[Mapping[str, str]] = None) -> Response:
        from axoltek.swarm import cosign
        form = self._form(body)
        # The second agreement must come from a different device than the browser where the first person approved.
        return Response(200, cosign.confirm(self.eng, token, form, now=self.now_fn(), lang=self._page_lang(headers),
                                            client=self._client(headers)), "text/html")

    def _phone_get(self, path: str, headers: Mapping[str, str]) -> Response:
        client, lang = self._client(headers), self._page_lang(headers)
        if path.startswith("/v1/enrol/"):
            from axoltek.swarm import approver_devices
            page = approver_devices.render_enrol_get(self.eng, path[len("/v1/enrol/"):], lang=lang,
                                                     device_cookie=client["device_cookie"], now=self.now_fn())
        else:
            from axoltek.swarm import session_seal
            page = session_seal.render_join_get(self.eng, path[len("/v1/seal/"):], lang=lang,
                                                device_cookie=client["device_cookie"], now=self.now_fn())
        return Response(200, page, "text/html")

    def _phone_post(self, path: str, body: bytes, headers: Mapping[str, str]) -> Response:
        client, lang = self._client(headers), self._page_lang(headers)
        form = self._form(body)
        if path.startswith("/v1/enrol/"):
            from axoltek.swarm import approver_devices
            res = approver_devices.enrol_post(self.eng, path[len("/v1/enrol/"):], form,
                                              device_cookie=client["device_cookie"], client=client, lang=lang,
                                              now=self.now_fn())
            extra = {"Set-Cookie": res.set_cookie} if res.set_cookie else None
            return Response(200, res.html, "text/html", headers=extra)
        from axoltek.swarm import session_seal
        page = session_seal.join_post(self.eng, path[len("/v1/seal/"):], form, device_cookie=client["device_cookie"],
                                      client=client, lang=lang, now=self.now_fn())
        return Response(200, page, "text/html")

    # ------------------------------------------------------------------ M3 Wave D: phone war room
    def _wr_i18n(self, lang: str) -> Dict[str, str]:
        """The war-room strings for the page (``wr.*`` and ``help.wr_*``), English where a locale lacks one."""
        try:
            from axoltek import i18n
            en = i18n.load_catalog("en")
            loc = i18n.load_catalog(lang) if lang in i18n.LANGUAGES else en
            return {k: str(loc.get(k) or v) for k, v in en.items()
                    if isinstance(k, str) and (k.startswith("wr.") or k.startswith("help.wr_"))}
        except Exception:  # noqa: BLE001
            return {}

    def _wr_csrf(self, token: str, cookie: Optional[str]) -> str:
        import hashlib
        import hmac as _hmac
        th = hashlib.sha256(token.encode("utf-8")).hexdigest().encode("ascii")
        ch = hashlib.sha256(str(cookie or "").encode("utf-8")).hexdigest().encode("ascii")
        return _hmac.new(approvals._service_key(self.eng), WARROOM_CSRF_PREFIX + th + b"|" + ch,
                         hashlib.sha256).hexdigest()

    def _wr_origin_ok(self, headers: Mapping[str, str]) -> bool:
        """``Origin`` present and equal to the service's public origin (or this request's own Host when no public
        base URL is set); ``Sec-Fetch-Site``, when sent, must be ``same-origin``."""
        from urllib.parse import urlsplit
        low = {str(k).lower(): str(v) for k, v in headers.items()}
        origin = low.get("origin", "").strip().rstrip("/").lower()
        sfs = low.get("sec-fetch-site", "").strip().lower()
        if not origin or (sfs and sfs != "same-origin"):
            return False
        base = str((self.cfg.get("service") or {}).get("publicBaseUrl") or "").strip()
        if base:
            u = urlsplit(base)
            return bool(u.scheme and u.netloc) and origin == f"{u.scheme}://{u.netloc}".lower()
        host = low.get("host", "").strip().lower()
        return bool(host) and origin in (f"http://{host}", f"https://{host}")

    @staticmethod
    def _wr_json(res: Mapping[str, Any]) -> Response:
        if res.get("ok"):
            return Response(200, dict(res))
        err = str(res.get("error") or "io_error")
        err = err if re.fullmatch(r"[a-z_]{1,40}", err) else "io_error"
        body = {k: v for k, v in res.items() if k in ("ok", "error", "field")}
        body.update({"ok": False, "error": err, "error_key": f"wr.api.{err}"})
        return Response(_WR_STATUS.get(err, 400), body)

    def _wr_refuse(self, why: str, *, page: bool, lang: str) -> Response:
        why = why if re.fullmatch(r"[a-z_]{1,40}", str(why or "")) else "not_found"
        status = _WR_STATUS.get(why, 403)
        if not page:
            return Response(status, {"ok": False, "error": why, "error_key": f"wr.api.{why}"})
        key = "wr.unavailable" if why == "unavailable" else f"wr.api.{why}"
        try:
            from axoltek import warroom_ui
            html_page = warroom_ui.render_refusal_page(lang=lang, reason_key=key, i18n=self._wr_i18n(lang))
        except Exception:  # noqa: BLE001
            import html as _html
            text = self._wr_i18n(lang).get(key) or "This link does not work here."
            html_page = ("<!DOCTYPE html><html lang=\"" + _html.escape(lang) + "\"><head><meta charset=\"utf-8\">"
                         "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>Axoltek"
                         "</title></head><body><p>" + _html.escape(text) + "</p></body></html>")
        return Response(status, html_page, "text/html")

    def _warroom_asset(self, name: str) -> Response:
        try:
            from axoltek import warroom_ui
        except Exception:  # noqa: BLE001
            return Response(503, {"error": "unavailable", "error_key": "wr.unavailable"})
        if name not in tuple(getattr(warroom_ui, "ASSET_NAMES", ())):
            raise intake.Reject(404, "unknown asset")
        try:
            data, ctype = warroom_ui.asset(name)
        except KeyError:
            raise intake.Reject(404, "unknown asset") from None
        return Response(200, data, str(ctype).split(";")[0], headers={"Cache-Control": ASSET_CACHE_CONTROL})

    def _stream_take(self, key: str) -> bool:
        with self._slock:
            if self._stream_dev.get(key, 0) >= self.max_streams_per_device:
                return False
            if not self.streams.acquire(blocking=False):
                return False
            self._stream_dev[key] = self._stream_dev.get(key, 0) + 1
            return True

    def _stream_release(self, key: str, incident_id: str, reason: str) -> None:
        with self._slock:
            n = self._stream_dev.get(key, 0) - 1
            if n <= 0:
                self._stream_dev.pop(key, None)
            else:
                self._stream_dev[key] = n
            try:
                self.streams.release()
            except ValueError:
                pass
        try:
            self._audit("warroom_stream_closed", {"incident_id": incident_id, "surface": "phone",
                                                  "reason": reason if reason in ("done", "client_gone") else "done"})
        except Exception:  # noqa: BLE001
            pass

    def _warroom(self, method: str, path: str, headers: Mapping[str, str], reader: Callable[[int], bytes]) -> Response:
        m = _WR_PATH.fullmatch(path)
        if not m:
            raise intake.Reject(404, "unknown endpoint")
        token, sub = m.group(1), m.group(2) or ""
        if (sub in ("", "state", "stream") and method != "GET") or (sub in ("note", "ask", "decide")
                                                                    and method != "POST"):
            raise intake.Reject(404, "method not allowed")
        body = self._read(headers, reader, MAX_FORM_BYTES) if method == "POST" else b""
        client, lang = self._client(headers), self._page_lang(headers)
        try:
            from axoltek.swarm import warroom as wr
        except Exception:  # noqa: BLE001
            return self._wr_refuse("unavailable", page=(sub == ""), lang=lang)
        now = self.now_fn()
        access, why = wr.phone_access(self.eng, token, client["device_cookie"], gui_session=client["gui_session"],
                                      now=now)
        if access is None:
            return self._wr_refuse(why or "not_found", page=(sub == ""), lang=lang)
        viewer = wr.Viewer(surface="phone", name=access.name, approver_id=access.approver_id,
                           device_id=access.device_id, lang=lang)
        csrf = self._wr_csrf(token, client["device_cookie"])
        if sub == "":
            try:
                from axoltek import warroom_ui
            except Exception:  # noqa: BLE001
                return self._wr_refuse("unavailable", page=True, lang=lang)
            nonce = new_nonce()
            page = warroom_ui.render_phone_page(lang=lang, nonce=nonce, i18n=self._wr_i18n(lang),
                                                base_path=f"/v1/warroom/{token}", csrf=csrf)
            return Response(200, page, "text/html", headers={"Content-Security-Policy": warroom_csp(nonce)})
        if sub == "state":
            try:
                wr.maybe_sync(self.eng, access.incident_id, now=now)
            except Exception:  # noqa: BLE001
                pass
            return self._wr_json(wr.state(self.eng, access.incident_id, viewer=viewer, now=now))
        if sub == "stream":
            low = {str(k).lower(): str(v) for k, v in headers.items()}
            try:
                after = wr.parse_last_event_id(low.get("last-event-id"), access.incident_id)
            except wr.BadLastEventId:
                return self._wr_json({"ok": False, "error": "bad_last_event_id"})
            if after > int(wr.verify_thread(self.eng, access.incident_id).get("head_seq") or 0):
                return self._wr_json({"ok": False, "error": "bad_last_event_id"})        # beyond the head
            key = "dev:" + access.device_id
            if not self._stream_take(key):
                return self._wr_json({"ok": False, "error": "busy"})
            try:
                phone_ok = wr.phone_alive(self.eng, access)

                def alive() -> Optional[str]:
                    return "server_stop" if self._stop.is_set() else phone_ok()
                frames = wr.stream(self.eng, access.incident_id, after_seq=after, viewer=viewer, alive=alive)
            except Exception:  # noqa: BLE001
                self._stream_release(key, access.incident_id, "done")
                raise
            inc = access.incident_id
            return StreamResponse(frames, on_close=lambda reason: self._stream_release(key, inc, reason))
        form = self._form(body)
        import hmac as _hmac
        if not self._wr_origin_ok(headers) or not _hmac.compare_digest(str(form.get("csrf") or ""), csrf):
            self._coalesced_error_reject(403, "warroom csrf", "/v1/warroom/", "phone")
            return self._wr_json({"ok": False, "error": "csrf"})
        if sub == "note":
            return self._wr_json(wr.post_note(self.eng, access.incident_id, form.get("text", ""), viewer=viewer,
                                              now=now))
        if sub == "ask":
            from axoltek.swarm import warroom_ai
            return self._wr_json(warroom_ai.ask(self.eng, access.incident_id, form.get("question", ""),
                                                viewer=viewer, now=now))
        return self._wr_json(wr.decide_phone(
            self.eng, access, card_id=form.get("card_id", ""), decision=form.get("decision", ""),
            typed_name=form.get("typed_name", ""), device_code=form.get("device_code", ""),
            device_cookie=client["device_cookie"] or "", override_phrase=form.get("override_phrase") or None,
            now=now))

    # ------------------------------------------------------------------ M3 Wave E: sensor heartbeats (2.7)
    def heartbeats_path(self) -> Path:
        return self.eng / "alerts" / "state" / "heartbeats.json"

    def _heartbeat(self, ev: Mapping[str, Any], name: str, src: Mapping[str, Any]) -> Response:
        from axoltek.guard.lock import FileLock, atomic_write_json
        from axoltek.swarm import approver_devices as ad
        tgt = ev.get("target") if isinstance(ev.get("target"), Mapping) else {}
        subject = ""
        for k in ("hostname", "ip", "id"):
            v = tgt.get(k)
            if isinstance(v, str) and v.strip():
                subject = v.strip()
                break
        if not _HB_SUBJECT.fullmatch(subject):
            raise intake.Reject(400, "heartbeat needs target.hostname, target.ip or target.id")
        # The heartbeat's self-reported address is kept only when it is a valid single host address; it is display
        # data and never a containment target (D7 takes host_ip from the inventory only, contract 5.1).
        sip = ""
        if isinstance(tgt.get("ip"), str) and tgt.get("ip").strip():
            from axoltek.detections.live.base import validate_target
            sip = validate_target("host_ip", tgt.get("ip").strip()) or ""
        source = re.sub(r"[^a-z0-9._-]", "", str(src.get("detector") or name).lower())[:60] or "siem"
        now = gov.iso(self.now_fn())
        p = self.heartbeats_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        with self._hb_lock, FileLock(p.parent / "heartbeats.lock", timeout=5.0):
            sensors: List[Dict[str, Any]] = []
            try:
                if p.is_file() and p.stat().st_size < 4 * 1024 * 1024:
                    doc = json.loads(p.read_text(encoding="utf-8"))
                    if isinstance(doc, dict) and doc.get("schema") == HEARTBEATS_SCHEMA \
                            and ad.mac_ok(self.eng, HEARTBEATS_PREFIX, doc):
                        sensors = [s for s in doc.get("sensors") or [] if isinstance(s, dict)]
                    else:
                        self._audit("heartbeats_reset", {"reason": "damaged"})
            except (OSError, ValueError):
                self._audit("heartbeats_reset", {"reason": "unreadable"})
            hit = None
            for s in sensors:
                if (s.get("kind"), s.get("source"), s.get("subject")) == (ev["kind"], source, subject):
                    hit = s
                    break
            if hit is None:
                hit = {"kind": ev["kind"], "source": source, "subject": subject, "subject_ip": sip,
                       "first_seen": now, "last_seen": now, "count": 0}
                sensors.append(hit)
            hit["last_seen"] = now
            hit["subject_ip"] = sip or hit.get("subject_ip") or ""
            hit["count"] = int(hit.get("count") or 0) + 1
            sensors.sort(key=lambda s: str(s.get("last_seen") or ""))
            body = {"schema": HEARTBEATS_SCHEMA, "sensors": sensors[-MAX_HEARTBEAT_SENSORS:]}
            body["mac"] = ad.mac_of(self.eng, HEARTBEATS_PREFIX, body)
            atomic_write_json(p, body)
        return Response(200, {"stored": "heartbeat"})

    # ------------------------------------------------------------------ background work + server
    def sweep_once(self) -> Dict[str, Any]:
        now = self.now_fn()
        res = auto_response.sweep(self.eng, self.cfg, self.executor, now=now)
        for bid in res["unverified"]:
            self._broadcast("critical", "block_removal_unverified", "BLK-" + bid[-8:])
        res["expired_packages"] = approvals.expire_packages(self.eng, now=now)
        # Wave C: escalation reminders, plan expiry and counter-move watches; each in its own try so one failing
        # step never stops the sweep.
        try:
            from axoltek.swarm import cosign
            res["escalation"] = cosign.escalation_tick(self.eng, now=now)
        except Exception:  # noqa: BLE001
            log.exception("escalation tick failed")
        # Block expiry and the counter-move watch (live_executor never raises; only the exception type is logged,
        # since a connector error text is never written to the log).
        # Containment plans from signed alerts: two independent detectors, same known detection class, same
        # target -> one plan card for two people (nothing runs from here).
        try:
            from axoltek.swarm import live_executor
            res["live_plans"] = live_executor.propose_from_alerts(self.eng, run_id="alert-service", now=now)
        except Exception as exc:  # noqa: BLE001
            log.error("live plan proposal failed (%s)", type(exc).__name__)
        try:
            from axoltek.swarm import live_executor
            res["live_expiry"] = live_executor.expire_due(self.eng, now=now)
        except Exception as exc:  # noqa: BLE001
            log.error("live plan expiry failed (%s)", type(exc).__name__)
        try:
            from axoltek.swarm import live_executor
            res["live_watch"] = live_executor.watch_tick(self.eng, now=now)
        except Exception as exc:  # noqa: BLE001
            log.error("watch tick failed (%s)", type(exc).__name__)
        # M3 Wave D/E: the war room follows the M2 records, the live detectors' time-based checks run, and expired
        # phone links are marked.
        try:
            from axoltek.swarm import warroom
            res["warroom_sync"] = warroom.sync_sources(self.eng, now=now)
            res["warroom_links_expired"] = warroom.revoke_links(self.eng, reason="expired", now=now).get("revoked", 0)
        except Exception as exc:  # noqa: BLE001
            log.error("war room sync failed (%s)", type(exc).__name__)
        try:
            from axoltek.detections.live import runner as live_runner
        except Exception:  # noqa: BLE001
            live_runner = None
        if live_runner is not None and hasattr(live_runner, "tick"):
            try:
                res["live_detect"] = live_runner.tick(self.eng, now=now)
            except Exception as exc:  # noqa: BLE001
                log.error("live detector tick failed (%s)", type(exc).__name__)
        self.flush_reject_summaries()
        if res["checked"] or res["expired_packages"]:
            audit.anchor(self.eng, "sweep")
        return res

    def _worker(self) -> None:
        while not self._stop.is_set():
            try:
                ev = self.queue.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                self.process(ev)
            except Exception:  # noqa: BLE001
                log.exception("processing failed for %s", ev.get("id"))
                self._audit("processing_error", {"event_id": ev.get("id")})

    def _sweeper(self, interval: float) -> None:
        while not self._stop.wait(interval):
            try:
                self.sweep_once()
            except Exception:  # noqa: BLE001
                log.exception("sweep failed")

    def start_background(self, *, workers: int = 2, sweep_interval: float = 60.0) -> None:
        for _ in range(workers):
            t = threading.Thread(target=self._worker, daemon=True)
            t.start()
            self._threads.append(t)
        t = threading.Thread(target=self._sweeper, args=(sweep_interval,), daemon=True)
        t.start()
        self._threads.append(t)

    def stop(self) -> None:
        # War-room streams see the stop within one poll tick and send "bye: server_stop".
        self._stop.set()
        self.flush_reject_summaries(force=True)
        audit.anchor(self.eng, "service stop")

    def make_server(self, bind: str, port: int, *, explicit_bind: bool = False) -> ThreadingHTTPServer:
        host = check_bind(bind, self.cfg, explicit_bind)
        if host != "127.0.0.1" and host not in ("::1", "localhost"):
            self._audit("non_loopback_bind", {"bind": host})
        service = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "axoltek-alerting"
            sys_version = ""
            timeout = 10

            def log_message(self, fmt, *args):  # noqa: D401 - silence default stderr logging (may echo paths)
                return

            def _go(self, method: str) -> None:
                peer = self.client_address[0]
                headers = dict(self.headers.items())
                if not service.conn_enter(peer):
                    resp = Response(503, {"error": "busy"})
                else:
                    try:
                        resp = self._serve(method, peer, headers)
                    finally:
                        service.conn_exit(peer)
                if isinstance(resp, StreamResponse):
                    self._stream(resp)
                    return
                self.send_response(resp.status)
                for k, v in resp.headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(resp.body)))
                if resp.status >= 400:
                    self.send_header("Connection", "close")
                    self.close_connection = True
                self.end_headers()
                self.wfile.write(resp.body)

            def _stream(self, resp: StreamResponse) -> None:
                """SSE (contract 2.5): headers, then each frame flushed; the worker slot was released already. Any
                write error (client gone, 20 s write timeout) ends the stream."""
                reason = "done"
                try:
                    self.close_connection = True
                    self.send_response(resp.status)
                    for k, v in resp.headers.items():
                        self.send_header(k, v)
                    self.send_header("Connection", "close")
                    self.end_headers()
                    try:
                        self.connection.settimeout(STREAM_WRITE_TIMEOUT_S)
                    except OSError:
                        pass
                    self.wfile.flush()
                    for frame in resp.frames:
                        self.wfile.write(frame)
                        self.wfile.flush()
                except Exception:  # noqa: BLE001
                    reason = "client_gone"
                finally:
                    resp.close(reason)

            def _serve(self, method: str, peer: str, headers: Dict[str, str]) -> Response:
                # WEB-1: the body is read (bounded by size AND an overall wall-clock deadline) BEFORE a
                # worker slot is taken, so slow-body peers cannot hold every slot.
                try:
                    reader = prefetch_body(headers, self.rfile, self.connection, service.prefetch_limit(),
                                           service.body_deadline)
                except TimeoutError:
                    service._coalesced_error_reject(408, "body read deadline exceeded", self.path, str(peer))
                    return Response(408, {"error": "request timeout"})
                if not service.workers.acquire(blocking=False):
                    return Response(503, {"error": "busy"})
                try:
                    return service.handle(method, self.path, headers, peer, reader)
                finally:
                    service.workers.release()

            def do_GET(self):  # noqa: N802
                self._go("GET")

            def do_POST(self):  # noqa: N802
                self._go("POST")

            def do_PUT(self):  # noqa: N802
                self._go("PUT")

            def do_DELETE(self):  # noqa: N802
                self._go("DELETE")

        import socket as _s
        import socketserver as _ss

        class _Srv(ThreadingHTTPServer):
            # Not HTTPServer.server_bind: it asks the resolver for this machine's full name (socket.getfqdn),
            # which on a Mac with slow reverse DNS stalls start-up by ~30 s, and the name is never used here.
            def server_bind(self):
                _ss.TCPServer.server_bind(self)
                self.server_name, self.server_port = str(self.server_address[0]), int(self.server_address[1])

        cls = _Srv
        if ":" in host:
            class V6(_Srv):
                address_family = _s.AF_INET6
            cls = V6
        srv = cls((host, int(port)), Handler)
        srv.daemon_threads = True
        return srv


def body_reader(body: bytes) -> Callable[[int], bytes]:
    return io.BytesIO(body).read


def status(eng: PathLike) -> Dict[str, Any]:
    cfg = acfg.load(eng)
    blocks = auto_response.load_blocks(eng)
    pkgs = approvals.list_packages(eng)
    opt, why = acfg.decoy_opt_in(cfg, gov.load_scope(eng))
    return {
        "bind": cfg["service"]["bind"], "port": cfg["service"]["port"],
        "execution_live": cfg["execution"].get("live") is True,
        "decoy_auto_response": opt, "decoy_auto_response_reasons": why,
        "devices": len(cfg.get("devices") or []), "approvers": len(cfg.get("approvers") or []),
        "channels": sorted((cfg.get("channels") or {}).keys()),
        "blocks": {s: sum(1 for b in blocks if b.get("status") == s)
                   for s in ("active", "removal_unverified", "removed", "applying", "failed")},
        "packages": {s: sum(1 for p in pkgs if p.get("status") == s) for s in ("PENDING", "APPROVED", "EXPIRED")},
        "audit": audit.verify(eng),
        "config_problems": acfg.validate(cfg, gov.load_scope(eng)),
        "blocking_problems": acfg.blocking_problems(cfg, gov.load_scope(eng)),
        "sink_warning": acfg.sink_warning(cfg) if cfg.get("devices") else "",
    }
