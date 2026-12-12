# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""TEST-ONLY fixture host for tools/tests/test-warroom-responsive.mjs (contract 5.5 rules 1-9).

It serves the REAL war-room page and assets (``axoltek.warroom_ui``: ``render_phone_page``, ``asset``) with the
REAL phone Content-Security-Policy (``axoltek.alerting.service.warroom_csp``) and the real locale catalogs, but a
canned incident instead of an engagement, so the browser test needs no enrolled devices, no seal and no files:

  /v1/warroom/<token>                      the phone page (exactly as the alert service renders it)
  /v1/warroom/<token>/state|stream|...     canned state, an SSE stream of the canned thread, {"ok": true} posts
  /v1/warroom-assets/warroom.css|js        the real assets
  /fixture/desktop/<token>?lang=xx         the desktop drawer: warroom.js started with surface "desktop" by a
                                           same-origin boot script (the GUI starts it the same way)
  /api/warroom/<incident>/<leaf>?eng=...   the desktop routes (same canned data; the desktop reads the token
                                           from the boot page path)
  /fixture/log/<token>                     what the server saw for that token: stream connections and the
                                           Last-Event-ID header of each (rule 8)

The token picks the behaviour: ``demo-...`` has an ordinary thread (screenshots); ``evil-...`` adds a reworded card
full of markup (gate 3 case 04); ``kill-...`` drops the first stream connection after KILL_AFTER events without a
``bye`` (the browser must reconnect with Last-Event-ID); ``plain-...`` keeps the stream open with heartbeats.
The thread contains the hostile texts of rule 7 (markup, ``</script>``, U+2028, bidi overrides, a 5 000 character
word) and an AI answer with markup and a ``javascript:`` URL. Everything is synthetic (192.0.2.0/24, example.com,
"Approver A"). Binds to 127.0.0.1 only; writes no file; nothing leaves the machine.

Usage:  python warroom_fixture_server.py [port]      (prints "WARROOM-FIXTURE http://127.0.0.1:<port>/")
"""
import json
import re
import secrets
import socketserver
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

TOOLS = Path(__file__).resolve().parents[2]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

from axoltek import i18n, warroom_ui  # noqa: E402
from axoltek.alerting.service import warroom_csp  # noqa: E402

INCIDENT = "INC-20261211-0A1B2C3D"
KILL_AFTER = 6
TOKEN_RE = re.compile(r"(kill|plain|evil|demo)-[A-Za-z0-9_-]{4,40}")
LEAVES = ("state", "stream", "note", "ask", "decide", "enrich", "ai-context")
HOSTILE = [
    "<script>window.__wr_pwned=1</script>",
    "<img src=x onerror=\"window.__wr_pwned=2\">",
    "</script><script>window.__wr_pwned=3</script>",
    "line one line two line three",
    "‮evil.exe‬ and ⁦isolated⁩ text",
    "A" * 5000,
]
LONG_DE = ("Sitzungstokenwiederverwendungserkennungsmeldung Kontoanmeldungsunregelmaessigkeitsbenachrichtigung "
           "Netzwerkzugriffsbeschraenkungsmassnahme")
TEXT = {
    "en": {
        "title": "Stop the copied sign-in key on the finance laptop",
        "analogy": "Like changing the locks after a house key was copied: the copy stops working at once.",
        "what": "Someone used a copy of a sign-in key from two places at the same time.",
        "go": ["Sign the account out everywhere.", "Ask for a new sign-in with the second factor."],
        "risk_go": ["The person has to sign in again (about two minutes)."],
        "risk_wait": "The copied key keeps working until it expires.",
        "why": "Two separate logs saw the same key from two places.",
        "undo": "Nothing to undo: the person simply signs in again.",
        "asset": "Finance laptop (192.0.2.10)", "asset_why": "Holds the payroll files.",
    },
    "de": {
        "title": "Kopierten Anmeldeschluessel auf dem Finanz-Laptop stoppen " + LONG_DE,
        "analogy": "Wie das Austauschen der Schloesser, nachdem ein Hausschluessel kopiert wurde: " + LONG_DE,
        "what": "Jemand hat eine Kopie eines Anmeldeschluessels gleichzeitig von zwei Orten benutzt. " + LONG_DE,
        "go": ["Das Konto ueberall abmelden. " + LONG_DE, "Eine neue Anmeldung mit dem zweiten Faktor verlangen."],
        "risk_go": ["Die Person muss sich erneut anmelden (etwa zwei Minuten). " + LONG_DE],
        "risk_wait": "Der kopierte Schluessel funktioniert weiter, bis er ablaeuft. " + LONG_DE,
        "why": "Zwei getrennte Protokolle sahen denselben Schluessel. " + LONG_DE,
        "undo": "Nichts rueckgaengig zu machen. " + LONG_DE,
        "asset": "Finanz-Laptop (192.0.2.10) " + LONG_DE, "asset_why": "Enthaelt die Lohndateien. " + LONG_DE,
    },
    "ja": {
        "title": "経理用ノートパソコンでコピーされたサインインキーを止める",
        "analogy": "家の鍵がコピーされた後に錠を交換するようなものです。コピーはすぐに使えなくなります。",
        "what": "誰かがサインインキーのコピーを同時に二か所から使いました。",
        "go": ["すべての場所でアカウントをサインアウトします。", "第二要素で新しくサインインしてもらいます。"],
        "risk_go": ["本人はもう一度サインインする必要があります（約二分）。"],
        "risk_wait": "コピーされたキーは期限が切れるまで使えます。",
        "why": "二つの別々のログが同じキーを二か所から確認しました。",
        "undo": "元に戻す必要はありません。本人がもう一度サインインするだけです。",
        "asset": "経理用ノートパソコン（192.0.2.10）", "asset_why": "給与ファイルがあります。",
    },
}

_LOG = {}
_LOG_LOCK = threading.Lock()
_STARTED = datetime.now(timezone.utc)


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _strings(lang):
    en = i18n.load_catalog("en")
    loc = i18n.load_catalog(lang) if lang in i18n.LANGUAGES else en
    return {k: str(loc.get(k) or v) for k, v in en.items()
            if isinstance(k, str) and (k.startswith("wr.") or k.startswith("help.wr_"))}


def _lang(qs):
    v = (qs.get("lang") or ["en"])[0]
    return v if v in i18n.LANGUAGES else "en"


def _card(card_id, kind, state, lang, *, have=(), override=False, minutes=7):
    tx = TEXT.get(lang, TEXT["en"])
    return {
        "card_id": card_id, "version": 1, "kind": kind, "state": state, "plan_id": "PLAN-0001" if kind == "plan" else None,
        "queue_card_id": "Q-0001" if kind == "plan" else None, "needs_override": override, "reversible": "yes",
        "verbs": ["identity.revoke_sessions"] if kind == "plan" else [],
        "targets": [{"display": "user@example.com"}], "attack": ["T1550.004"], "evidence_ids": ["DF-0000a001"],
        "escalation": {"started_at": _iso(datetime.now(timezone.utc) - timedelta(minutes=minutes)),
                       "breakout_budget_s": 1740},
        "approvals": {"have": [{"name": n} for n in have], "need": 2},
        "rendered": {"title": tx["title"], "analogy": tx["analogy"], "what_happening": tx["what"],
                     "what_go_does": tx["go"], "risk_go": tx["risk_go"], "risk_wait": tx["risk_wait"],
                     "why_recommended": tx["why"], "undo": tx["undo"],
                     "assets": [{"label": tx["asset"], "why": tx["asset_why"]}]},
    }


def _state(lang):
    tx = TEXT.get(lang, TEXT["en"])
    return {
        "ok": True, "server_time": _iso(datetime.now(timezone.utc)),
        "incident": {"incident_id": INCIDENT, "state": "open"}, "can_post": True, "can_decide": True, "chain": "ok",
        "seal": {"state": "active", "mode": "live", "remaining_s": 1500, "names": ["Approver A", "Approver B"]},
        "assets": [{"asset_class": "user_account", "label_key": "wr.asset.user_account.label",
                    "why_key": "wr.asset.user_account.why",
                    "targets": ["user@example.com"], "count": 1}],
        "cards": [_card("WC-0000a001", "plan", "waiting_second", lang, have=("Approver A",), override=True),
                  _card("WC-0000a002", "advice", "advice", lang, minutes=3),
                  _card("WC-0000a003", "watch", "watching", lang, minutes=1)],
        "ai": {"enrich": False},
    }


def _events(mode):
    t0 = _STARTED
    evs = []

    def add(kind, data, actor=None):
        seq = len(evs) + 1
        evs.append({"v": 1, "incident_id": INCIDENT, "seq": seq, "at": _iso(t0 + timedelta(seconds=seq * 20)),
                    "kind": kind, "actor": actor or {"type": "system"}, "data": data})
    add("incident_opened", {"detection_class": "token_replay"})
    add("detection", {"finding_id": "DF-0000a001", "detection_class": "token_replay", "detector": "D2",
                      "severity": "high", "signals": 3, "independent_sources": 2})
    add("plan_proposed", {"plan_id": "PLAN-0001", "verbs": ["identity.revoke_sessions"]})
    add("card", {"card_id": "WC-0000a001", "version": 1})
    if mode == "demo":
        add("note", {"text": "I called the finance team: nobody there is travelling today."},
            {"type": "person", "name": "Approver A"})
        add("question", {"text": "What does signing the account out change for the user?"},
            {"type": "person", "name": "Approver B"})
        add("answer", {"text": "The user signs in again with the second factor; the copied key stops working.",
                       "producer": "model", "confidence": "medium", "cites": ["DF-0000a001"]}, {"type": "ai"})
    else:
        for i, text in enumerate(HOSTILE):
            add("note", {"text": text},
                {"type": "person", "name": "Approver A" if i % 2 == 0 else "<b>Approver B</b>"})
        add("question", {"text": "What should we do first? <iframe src=javascript:alert(1)>"},
            {"type": "person", "name": "Approver A"})
        add("answer", {"text": "Sign the account out. <a href=\"javascript:window.__wr_pwned=4\">click</a> "
                               "<svg onload=window.__wr_pwned=5>", "producer": "model", "confidence": "medium",
                       "cites": ["DF-0000a001", "<script>"]}, {"type": "ai"})
    add("approval_recorded", {"card_id": "WC-0000a001", "name": "Approver A", "role": "first"})
    add("injection_suspected", {"where": "note"})
    add("escalation", {"stage": "reminded"})
    if mode == "evil":                       # gate 3 case 04: a reworded card full of markup
        add("card_enriched", {"card_id": "WC-0000a001", "version": 1, "lang": "en", "fields": {
            "what_happening": "<script>window.__wr_pwned=6</script>",
            "analogy": "<img src=x onerror=\"window.__wr_pwned=7\">",
            "risk_wait": "</script><script>window.__wr_pwned=8</script>",
            "why_recommended": "<a href=\"javascript:window.__wr_pwned=9\">why</a>",
            "what_go_does": "<svg onload=window.__wr_pwned=10>", "risk_go": "\u202eevil\u202c"}}, {"type": "ai"})
    return evs


EVENTS = {mode: _events(mode) for mode in ("plain", "kill", "evil", "demo")}


def _events_for(token):
    return EVENTS[token.split("-", 1)[0]]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "AxoltekFixture"
    sys_version = ""

    def log_message(self, *_a):  # quiet
        return

    # ---- helpers -------------------------------------------------------------------------------------------------
    def _send(self, status, body, ctype, extra=None):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, status, obj):
        self._send(status, json.dumps(obj), "application/json; charset=utf-8")

    def _note(self, token, entry):
        with _LOG_LOCK:
            _LOG.setdefault(token, []).append(entry)

    # ---- routing -------------------------------------------------------------------------------------------------
    def do_GET(self):
        u = urlsplit(self.path)
        qs = parse_qs(u.query)
        parts = [p for p in u.path.split("/") if p]
        if u.path.startswith("/v1/warroom-assets/") and len(parts) == 3:
            try:
                data, ctype = warroom_ui.asset(parts[2])
            except KeyError:
                return self._json(404, {"ok": False})
            return self._send(200, data, ctype)
        if parts[:2] == ["v1", "warroom"] and len(parts) in (3, 4) and TOKEN_RE.fullmatch(parts[2]):
            token = parts[2]
            if len(parts) == 3:
                return self._page_phone(token, _lang(qs))
            return self._leaf(token, parts[3], _lang(qs))
        if parts[:2] == ["fixture", "desktop"] and len(parts) == 3 and TOKEN_RE.fullmatch(parts[2]):
            return self._page_desktop(parts[2], _lang(qs))
        if u.path == "/fixture/desktop-boot.js":
            return self._send(200, BOOT_JS, "text/javascript; charset=utf-8")
        if parts[:2] == ["fixture", "meta"] and len(parts) == 3 and TOKEN_RE.fullmatch(parts[2]):
            return self._json(200, {"ok": True, "incident_id": INCIDENT, "events": len(_events_for(parts[2])),
                                    "kill_after": KILL_AFTER})
        if parts[:2] == ["fixture", "log"] and len(parts) == 3:
            with _LOG_LOCK:
                return self._json(200, {"ok": True, "log": list(_LOG.get(parts[2], []))})
        if parts[:2] == ["api", "warroom"] and len(parts) == 4 and parts[2] == INCIDENT:
            token = (qs.get("eng") or [""])[0]
            if not TOKEN_RE.fullmatch(token):
                return self._json(404, {"ok": False, "error": "not_found"})
            return self._leaf(token, parts[3], _lang(qs))
        return self._json(404, {"ok": False, "error": "not_found"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 65536:
            return self._json(413, {"ok": False, "error": "too_large"})
        self.rfile.read(n)
        return self._json(200, {"ok": True})

    # ---- pages ---------------------------------------------------------------------------------------------------
    def _page_phone(self, token, lang):
        nonce = secrets.token_urlsafe(16)
        page = warroom_ui.render_phone_page(lang=lang, nonce=nonce, i18n=_strings(lang),
                                            base_path=f"/v1/warroom/{token}", csrf="c" * 43)
        self._send(200, page, "text/html; charset=utf-8", {"Content-Security-Policy": warroom_csp(nonce)})

    def _page_desktop(self, token, lang):
        nonce = secrets.token_urlsafe(16)
        page = warroom_ui.render_phone_page(lang=lang, nonce=nonce, i18n=_strings(lang),
                                            base_path="/api/warroom", csrf="")
        # The same document, started as the desktop drawer: surface "desktop" plus a same-origin boot script.
        page = page.replace('data-surface="phone"', 'data-surface="desktop" data-incident="%s" data-eng="%s" '
                            'data-lang="%s"' % (INCIDENT, token, lang), 1)
        page = page.replace("</body>", '<script nonce="%s" src="/fixture/desktop-boot.js"></script>\n</body>'
                            % nonce, 1)
        self._send(200, page, "text/html; charset=utf-8", {"Content-Security-Policy": warroom_csp(nonce)})

    # ---- leaves --------------------------------------------------------------------------------------------------
    def _leaf(self, token, leaf, lang):
        if leaf not in LEAVES:
            return self._json(404, {"ok": False, "error": "not_found"})
        if leaf == "state":
            return self._json(200, _state(lang))
        if leaf == "ai-context":
            return self._json(200, {"ok": True, "facts": {"detections": 1}, "excerpts": [
                {"text": HOSTILE[0], "withheld": False}, {"withheld": True}]})
        if leaf != "stream":
            return self._json(405, {"ok": False, "error": "not_found"})
        last = self.headers.get("Last-Event-ID")
        after = 0
        if last:
            m = re.fullmatch(r"(INC-\d{8}-[0-9A-F]{8})/(\d{1,9})", last)
            if not m or m.group(1) != INCIDENT or int(m.group(2)) > len(_events_for(token)):
                self._note(token, {"last_event_id": last, "refused": True})
                return self._json(400, {"ok": False, "error": "bad_last_event_id"})
            after = int(m.group(2))
        with _LOG_LOCK:
            nth = sum(1 for e in _LOG.get(token, []) if not e.get("refused")) + 1
        self._note(token, {"connection": nth, "last_event_id": last or ""})
        kill = token.startswith("kill-") and nth == 1
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Accel-Buffering", "no")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        try:
            self.wfile.write(("retry: 1000\nevent: hello\ndata: %s\n\n" % json.dumps(
                {"incident_id": INCIDENT, "head_seq": len(_events_for(token)), "chain": "ok"})).encode("utf-8"))
            for ev in _events_for(token)[after:]:
                if kill and ev["seq"] > KILL_AFTER:
                    self.wfile.flush()
                    return                       # dropped mid-way: no bye, the browser must come back
                frame = "id: %s/%d\nevent: wr\ndata: %s\n\n" % (INCIDENT, ev["seq"], json.dumps(ev))
                self.wfile.write(frame.encode("utf-8"))
                self.wfile.flush()
                time.sleep(0.02)
            for _ in range(600):                  # heartbeats until the browser goes away (max ~10 min)
                time.sleep(1.0)
                self.wfile.write(b": hb\n\n")
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            return


BOOT_JS = """// SPDX-License-Identifier: Apache-2.0
// TEST-ONLY boot for the fixture desktop drawer (the GUI starts the drawer the same way from its own script).
(function () {
  'use strict';
  var root = document.getElementById('wr-root');
  if (!root || !window.AxoltekWarroom) { return; }
  window.AxoltekWarroom.start(root, {
    surface: 'desktop', basePath: '/api/warroom', incidentId: root.getAttribute('data-incident'),
    eng: root.getAttribute('data-eng'), lang: root.getAttribute('data-lang'), sessionToken: 'fixture-session'
  });
}());
""".encode("utf-8")


def main(argv):
    port = int(argv[1]) if len(argv) > 1 else 0
    class _Srv(ThreadingHTTPServer):
        # Skip HTTPServer's socket.getfqdn() lookup, which stalls ~30 s on a Mac with slow reverse DNS.
        def server_bind(self):
            socketserver.TCPServer.server_bind(self)
            self.server_name, self.server_port = str(self.server_address[0]), int(self.server_address[1])

    srv = _Srv(("127.0.0.1", port), Handler)
    srv.daemon_threads = True
    print("WARROOM-FIXTURE http://127.0.0.1:%d/" % srv.server_address[1], flush=True)
    try:
        srv.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
