# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Notification channels with minimal content (MUST rules 20-21).

A notification carries exactly five fields: engagement short id, severity, event class, package id
and a link. ``build_message`` validates each against a closed vocabulary or strict pattern, so a
hostname, user name, IP address, decoy value or raw payload cannot reach a third-party channel even
by mistake. The only sensitive item is the approval link itself, which goes only to that approver's
own channels, is single-use and expires with the package.

Channels (per-channel config in ``alerting.json channels``):
  ntfy    {"type":"ntfy","url":"https://ntfy.example.org","topic":"<long random>","tokenEnv":"..."}
  teams   {"type":"teams","urlEnv":"AXO_TEAMS_WEBHOOK"}          (incoming webhook / workflow URL)
  slack   {"type":"slack","urlEnv":"AXO_SLACK_WEBHOOK"}
  webhook {"type":"webhook","urlEnv":"AXO_GENERIC_WEBHOOK","tokenEnv":"..."}
  smtp    {"type":"smtp","host":"smtp.example.org","port":587,"from":"...","to":"...",
           "userEnv":"...","passwordEnv":"..."}   (STARTTLS always; plain SMTP is refused)
"""

from __future__ import annotations

import json
import os
import re
import smtplib
import ssl
import threading
import time
from email.message import EmailMessage
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from axoltek.alerting.executor import _default_http

SEVERITIES = ("info", "low", "medium", "high", "critical")
EVENT_CLASSES = (
    "decoy_hit", "decoy_auto_response", "containment_proposal", "manual_action_required",
    "block_removal_unverified", "device_canary_hit", "device_new_device", "device_arp_spoof",
    "device_dns_hijack", "device_captive_change", "siem_alert", "package_approved", "test",
    "cosign_request",  # Wave 3: second-person phone link for a Tier-3 swarm card (swarm/cosign.py)
    # Wave C (docs/dev/MILESTONE2-WAVE-C-CONTRACT.md 3.9): still the same five fields, never a host, address,
    # identity or secret.
    "escalation_reminder", "escalation_backup", "seal_invite", "counter_move", "expiry_due", "verify_failed",
    # Milestone 2 hardening: an approver's own enrolment link, and the notice that a device was added for them.
    "device_enrol", "approver_device_added",
    # Milestone 3 Wave D (docs/dev/MILESTONE3-WAVE-DE-CONTRACT.md 3.5): an approver's own war-room phone link, and the
    # minimal "the war room has a new card" notice (no link).
    "warroom_invite", "warroom_update",
    # Milestone 3 close-out: an approver was added, replaced, given a new channel or lost their last phone (sent to
    # every other approver and to the changed person's previous channel; no link, no name).
    "approver_changed",
)
#: Package ids: the Wave 1-3 upper-case ids, a war-room handshake (HS-), and the Wave C lower-case hex ids of queue
#: cards (C-), live plans (LP-), live runs (LR-), counter-move watches (W-) and device enrolments (EN-); M3: war-room
#: phone links (WL-) and war-room cards (WC-); approver-change notices (AC-). None of them names a host or person.
_PKG_ID = re.compile(r"^(?:(?:PKG|AR|BLK|TEST|EVT|CS|HS)-[A-Z0-9]{8}|(?:C|LP|LR|W|EN|WL|WC|AC)-[0-9a-f]{8})$")
_LINK = re.compile(r"^https?://[A-Za-z0-9.\-\[\]:]{1,260}/v1/(?:approve/[A-Za-z0-9_-]{20,64}|cosign/[A-Za-z0-9_-]{40,64}"
                   r"|seal/[A-Za-z0-9_-]{40,64}|enrol/[A-Za-z0-9_-]{40,64}|warroom/[A-Za-z0-9_-]{40,64}|health)$")
_SHORT = re.compile(r"^[A-Za-z0-9-]{1,16}$")
FIELDS = ("engagement", "severity", "event_class", "package_id", "link")
PER_CHANNEL_PER_MINUTE = 20
DEDUPE_SECONDS = 600


class NotifyError(ValueError):
    pass


def build_message(engagement: str, severity: str, event_class: str, package_id: str, link: str = "") -> Dict[str, str]:
    """The only constructor for notification content; everything else is refused."""
    if not _SHORT.fullmatch(str(engagement or "")):
        raise NotifyError("engagement short id is invalid")
    if severity not in SEVERITIES:
        raise NotifyError("severity is not in the fixed vocabulary")
    if event_class not in EVENT_CLASSES:
        raise NotifyError("event class is not in the fixed vocabulary")
    if not _PKG_ID.fullmatch(str(package_id or "")):
        raise NotifyError("package id is invalid")
    if link and not _LINK.fullmatch(str(link)):
        raise NotifyError("link is not an approval/health link of this service")
    # An enrolment link goes only with the "device_enrol" message (sent to the approver's own channel), and that
    # message always carries one.
    if (event_class == "device_enrol") != bool(link and "/v1/enrol/" in str(link)):
        raise NotifyError("enrolment links go only with the device_enrol message")
    # A war-room link goes only with "warroom_invite" (to the approver's own channel), which always carries one.
    if (event_class == "warroom_invite") != bool(link and "/v1/warroom/" in str(link)):
        raise NotifyError("war-room links go only with the warroom_invite message")
    return {"engagement": engagement, "severity": severity, "event_class": event_class,
            "package_id": package_id, "link": link or ""}


def render_text(msg: Mapping[str, str]) -> Tuple[str, str]:
    title = f"[Axoltek {msg['engagement']}] {msg['severity'].upper()} {msg['event_class']}"
    body = f"{title}\nPackage: {msg['package_id']}"
    if msg.get("link"):
        body += f"\nReview: {msg['link']}"
    return title, body


class Notifier:
    def __init__(self, cfg: Mapping[str, Any], *, http: Optional[Callable] = None,
                 smtp_factory: Optional[Callable[..., Any]] = None, env: Optional[Mapping[str, str]] = None,
                 clock: Callable[[], float] = time.monotonic):
        self.cfg = cfg
        self.http = http or _default_http
        self.smtp_factory = smtp_factory or smtplib.SMTP
        self.env = env if env is not None else os.environ
        self.clock = clock
        self._lock = threading.Lock()
        self._sent: Dict[str, List[float]] = {}
        self._dedupe: Dict[Tuple[str, str, str, str], float] = {}

    # -- helpers ---------------------------------------------------------------------------------
    def _secret(self, ch: Mapping[str, Any], key: str) -> str:
        env_name = ch.get(key + "Env")
        if env_name:
            return str(self.env.get(str(env_name), "") or "")
        return str(ch.get(key) or "")

    def _allow(self, channel: str, msg: Mapping[str, str], recipient: str) -> Optional[str]:
        now = self.clock()
        with self._lock:
            key = (channel, recipient, msg["package_id"], msg["event_class"] + msg["link"][-8:])
            last = self._dedupe.get(key)
            if last is not None and now - last < DEDUPE_SECONDS:
                return "duplicate suppressed"
            hist = [t for t in self._sent.get(channel, []) if now - t < 60]
            if len(hist) >= PER_CHANNEL_PER_MINUTE:
                self._sent[channel] = hist
                return "channel rate limit"
            hist.append(now)
            self._sent[channel] = hist
            self._dedupe[key] = now
            if len(self._dedupe) > 5000:
                for k in sorted(self._dedupe, key=self._dedupe.get)[:1000]:
                    self._dedupe.pop(k, None)
        return None

    # -- channels --------------------------------------------------------------------------------
    def send(self, channel: str, msg: Mapping[str, str], recipient: str = "") -> Dict[str, Any]:
        msg = build_message(*(msg[f] for f in FIELDS))  # re-validate whatever the caller passed
        chans = self.cfg.get("channels") or {}
        ch = chans.get(channel)
        if not isinstance(ch, Mapping):
            return {"channel": channel, "ok": False, "error": "unknown channel"}
        why = self._allow(channel, msg, recipient)
        if why:
            return {"channel": channel, "ok": False, "skipped": why}
        title, text = render_text(msg)
        urgent = msg["severity"] in ("high", "critical")
        typ = ch.get("type")
        try:
            if typ == "ntfy":
                base = str(ch.get("url") or "https://ntfy.sh").rstrip("/")
                topic = str(ch.get("topic") or "")
                if not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", topic) or not base.startswith("https://"):
                    return {"channel": channel, "ok": False, "error": "ntfy needs https url and a long random topic"}
                headers = {"Title": title, "Priority": "5" if urgent else "3", "Tags": "rotating_light" if urgent else "bell"}
                if msg.get("link"):
                    headers["Click"] = msg["link"]
                tok = self._secret(ch, "token")
                if tok:
                    headers["Authorization"] = "Bearer " + tok
                status, _ = self.http("POST", f"{base}/{topic}", headers, text.encode("utf-8"))
            elif typ in ("teams", "slack", "webhook"):
                url = self._secret(ch, "url")
                if not url.startswith("https://"):
                    return {"channel": channel, "ok": False, "error": "webhook url must be https"}
                headers = {"Content-Type": "application/json"}
                if typ == "webhook":
                    payload: Dict[str, Any] = dict(msg)
                    tok = self._secret(ch, "token")
                    if tok:
                        headers["Authorization"] = "Bearer " + tok
                else:
                    payload = {"text": text}
                status, _ = self.http("POST", url, headers, json.dumps(payload).encode("utf-8"))
            elif typ == "smtp":
                status = self._smtp(ch, title, text)
            else:
                return {"channel": channel, "ok": False, "error": "unsupported channel type"}
        except Exception:  # noqa: BLE001 - never leak transport details (may include URLs)
            return {"channel": channel, "ok": False, "error": "delivery failed"}
        ok = 200 <= int(status or 0) < 300
        return {"channel": channel, "ok": ok, "status": int(status or 0)}

    def _smtp(self, ch: Mapping[str, Any], subject: str, text: str) -> int:
        host = str(ch.get("host") or "")
        port = int(ch.get("port") or 587)
        to = str(ch.get("to") or "")
        frm = str(ch.get("from") or "")
        if not host or not re.fullmatch(r"[^@\s]+@[^@\s]+", to) or not re.fullmatch(r"[^@\s]+@[^@\s]+", frm):
            return 0
        em = EmailMessage()
        em["Subject"] = subject
        em["From"] = frm
        em["To"] = to
        em.set_content(text)
        server = self.smtp_factory(host, port, timeout=20)
        try:
            server.ehlo()
            server.starttls(context=ssl.create_default_context())
            server.ehlo()
            user, pw = self._secret(ch, "user"), self._secret(ch, "password")
            if user and pw:
                server.login(user, pw)
            server.send_message(em)
        finally:
            try:
                server.quit()
            except Exception:  # noqa: BLE001
                pass
        return 200  # send_message raised nothing: accepted by the relay

    def notify_approver(self, approver: Mapping[str, Any], msg: Mapping[str, str]) -> List[Dict[str, Any]]:
        return [self.send(ch, msg, recipient=str(approver.get("id", ""))) for ch in approver.get("channels") or []]

    def broadcast(self, msg: Mapping[str, str]) -> List[Dict[str, Any]]:
        """Send a link-less message to every approver's channels (after-the-fact / urgent notices)."""
        out: List[Dict[str, Any]] = []
        seen = set()
        for a in self.cfg.get("approvers") or []:
            for ch in a.get("channels") or []:
                if ch in seen:
                    continue
                seen.add(ch)
                out.append(self.send(ch, msg, recipient="*"))
        return out
