# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave-4 alert service: tests for the MUST rules in docs/THREAT-MODEL-alert-service.md.

No network: notification channels, executors and HTTP adapters are fakes; requests go straight to
``Service.handle`` (no socket is opened).
"""

import hashlib
import hmac
import io
import json
import logging
import secrets
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlencode

import pytest

from axoltek.alerting import approvals, audit, auto_response, intake, netguard, notify
from axoltek.alerting import config as acfg
from axoltek.alerting.__main__ import main as alerting_main
from axoltek.alerting.executor import Executor, ExecutorError, build_plan
from axoltek.alerting.service import BindError, Service, check_bind
from axoltek.deception import register as reg
from axoltek.response import governance as gov

FIX = Path(__file__).parent / "fixtures" / "respond"
REPO = Path(__file__).resolve().parents[3]
OWNER, APPROVER, ROUTE = "Aroha Ngata (Identity)", "Ben Lee (CISO)", "Sentinel rule AXO-HONEY to SOC on-call"
PUBLIC_IP = "81.2.69.160"
PUBLIC_IP2 = "81.2.69.161"
INTERNAL_IP = "10.50.10.20"


# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------

class Calls:
    def __init__(self):
        self.http = []
        self.argv = []
        self.runner_out = "ABSENT"

    def fake_http(self, method, url, headers, body):
        self.http.append({"method": method, "url": url, "headers": dict(headers), "body": body or b""})
        return 200, "{}"

    def fake_runner(self, argv):
        self.argv.append(list(argv))
        return 0, self.runner_out


class World:
    pass


def _make(tmp_path, *, opt_in=True, overrides=None, scope_extra=None, status="deployed", live=False):
    w = World()
    w.eng = tmp_path / "eng"
    w.eng.mkdir()
    scope = json.loads((FIX / "scope.sample.json").read_text(encoding="utf-8"))
    now = gov.utcnow()
    if opt_in:
        scope["alerting"] = {"decoyAutoResponse": {"enabled": True, "approvedBy": "Aroha Ngata",
                                                   "approvedAt": gov.iso(now - timedelta(hours=1))}}
    scope.update(scope_extra or {})
    (w.eng / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    w.secret = secrets.token_hex(32)
    cfg = {
        "schema": "axoltek.alerting-config/1",
        "engagementShortId": "ENG-7781",
        "service": {"publicBaseUrl": "http://127.0.0.1:8711", "rateLimit": {"perSourcePerMinute": 1000, "globalPerMinute": 5000}},
        "sources": {"sentinel": {"auth": "hmac", "secret": w.secret, "detector": "sentinel"},
                    "canary": {"auth": "hmac", "secret": w.secret, "detector": "canary"}},
        "approvers": [{"id": "aroha", "name": "Aroha Ngata", "channels": ["ntfy-aroha"]},
                      {"id": "ben", "name": "Ben Lee", "channels": ["ntfy-ben"]}],
        "channels": {"ntfy-aroha": {"type": "ntfy", "url": "https://ntfy.example.org", "topic": "aroha_topic_0123456789abcdef"},
                     "ntfy-ben": {"type": "ntfy", "url": "https://ntfy.example.org", "topic": "ben_topic_0123456789abcdef0"}},
        "protected": {"gateways": ["81.2.69.1"], "allowList": ["81.2.69.200/30"]},
        "execution": {"live": live},
    }
    for k, v in (overrides or {}).items():
        cfg[k] = v
    (w.eng / "alerting.json").write_text(json.dumps(cfg), encoding="utf-8")
    w.key_hex, w.sink = acfg.provision_device(w.eng, label="bench", device_id="")
    w.cfg = acfg.load(w.eng)
    w.scope = gov.load_scope(w.eng)
    w.calls = Calls()
    w.now = [None]
    w.svc = _service(w)
    entry = reg.plan_token(w.eng, "honey_spn", {"sam": "svc_sqlrpt7", "spn": "MSSQLSvc/sqlrpt7.corp.example.internal:1433"},
                           owner=OWNER, approver=APPROVER, alert_route=ROUTE)
    w.decoy_id = entry["id"]
    _set_status(w.eng, w.decoy_id, status)
    return w


def _service(w, **kw):
    ex = Executor(w.cfg, runner=w.calls.fake_runner, http=w.calls.fake_http, env={"AXOLTEK_GRAPH_TOKEN": "graph-secret"})
    nt = notify.Notifier(w.cfg, http=w.calls.fake_http)
    return Service(w.eng, cfg=w.cfg, scope=w.scope, executor=ex, notifier=nt, own_addresses=["127.0.0.1", "::1"],
                   now_fn=(lambda: w.now[0] or gov.utcnow()), **kw)


def _set_status(eng, entry_id, status):
    r = reg.load_register(eng)
    for e in r["entries"]:
        if e["id"] == entry_id:
            e["status"] = status
    reg.save_register(eng, r)


def _signed(svc, path, payload, secret, *, source="sentinel", ts=None, nonce=None, raw=None, headers=None, peer="127.0.0.1"):
    body = raw if raw is not None else json.dumps(payload).encode()
    ts = str(int(time.time()) if ts is None else ts)
    nonce = nonce or secrets.token_urlsafe(16)
    sig = hmac.new(bytes.fromhex(secret), ts.encode() + b"." + nonce.encode() + b"." + body, hashlib.sha256).hexdigest()
    h = {"X-Axoltek-Source": source, "X-Axoltek-Timestamp": ts, "X-Axoltek-Nonce": nonce,
         "X-Axoltek-Signature": sig, "Content-Length": str(len(body))}
    h.update(headers or {})
    return svc.handle("POST", path, h, peer, io.BytesIO(body).read)


def _device(svc, key_hex, *, seq=1, boot=7, typ="canary_hit", src_ip="192.168.1.50", ts="", did="a0b1c2d3e4f5",
            forge=False, peer="192.168.1.9"):
    ev = {"v": 1, "device_id": did, "seq": seq, "boot": boot, "ts": ts, "type": typ, "src_ip": src_ip,
          "src_mac": "aa:bb:cc:dd:ee:ff", "dst_port": 445, "detail": "smb canary touched"}
    body = json.dumps(ev).encode()
    key = bytes.fromhex(key_hex) if not forge else secrets.token_bytes(32)
    sig = hmac.new(key, body, hashlib.sha256).hexdigest()
    return svc.handle("POST", "/v1/device-events", {"X-Axoltek-Signature": sig, "Content-Length": str(len(body))},
                      peer, io.BytesIO(body).read)


def _audit_text(eng):
    p = audit.audit_path(eng)
    return p.read_text(encoding="utf-8") if p.exists() else ""


def _audit_types(eng):
    return [json.loads(ln)["type"] for ln in _audit_text(eng).splitlines() if ln.strip()]


def _links(w):
    return [c["headers"]["Click"] for c in w.calls.http if "Click" in c["headers"]]


# ---------------------------------------------------------------------------
# Rule 1: bind
# ---------------------------------------------------------------------------

def test_bind_loopback_default_and_lan_needs_option_and_config(caplog):
    cfg = acfg._merge(acfg.DEFAULTS, {})
    assert cfg["service"]["bind"] == "127.0.0.1"
    assert check_bind("127.0.0.1", cfg, explicit=False) == "127.0.0.1"
    with pytest.raises(BindError):
        check_bind("0.0.0.0", cfg, explicit=True)          # option without config opt-in
    cfg["service"]["allowNonLoopbackBind"] = True
    with pytest.raises(BindError):
        check_bind("0.0.0.0", cfg, explicit=False)         # config opt-in without the explicit option
    with caplog.at_level(logging.WARNING, logger="axoltek.alerting"):
        assert check_bind("192.168.1.10", cfg, explicit=True) == "192.168.1.10"
    assert any("non-loopback" in r.message for r in caplog.records)


def test_cli_serve_refuses_lan_bind_without_config(tmp_path, capsys):
    w = _make(tmp_path)
    assert alerting_main(["serve", "--engagement", str(w.eng), "--bind", "0.0.0.0", "--port", "0"]) == 2
    assert "non-loopback bind refused" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# Rules 2-4: auth, replay, size, malformed JSON
# ---------------------------------------------------------------------------

def test_signed_siem_event_accepted_and_stored(tmp_path):
    w = _make(tmp_path)
    r = _signed(w.svc, "/v1/siem", {"kind": "impossible_travel", "severity": "low"}, w.secret)
    assert r.status == 202
    assert list((w.eng / "alerts").glob("events-*.jsonl"))
    assert "event_received" in _audit_types(w.eng)


@pytest.mark.parametrize("mutate", ["missing", "bad", "unknown_source", "wrong_secret"])
def test_bad_or_missing_signature_rejected_401_and_logged(tmp_path, mutate):
    w = _make(tmp_path)
    body = json.dumps({"kind": "x", "severity": "low"}).encode()
    ts, nonce = str(int(time.time())), secrets.token_urlsafe(16)
    secret = w.secret if mutate != "wrong_secret" else secrets.token_hex(32)
    sig = hmac.new(bytes.fromhex(secret), ts.encode() + b"." + nonce.encode() + b"." + body, hashlib.sha256).hexdigest()
    h = {"X-Axoltek-Source": "sentinel", "X-Axoltek-Timestamp": ts, "X-Axoltek-Nonce": nonce,
         "X-Axoltek-Signature": sig, "Content-Length": str(len(body))}
    if mutate == "missing":
        h.pop("X-Axoltek-Signature")
    if mutate == "bad":
        h["X-Axoltek-Signature"] = "0" * 64
    if mutate == "unknown_source":
        h["X-Axoltek-Source"] = "nosuch"
    r = w.svc.handle("POST", "/v1/siem", h, "127.0.0.1", io.BytesIO(body).read)
    assert r.status == 401
    assert "request_rejected" in _audit_types(w.eng)
    assert w.svc.queue.qsize() == 0


def test_signature_uses_constant_time_compare(monkeypatch, tmp_path):
    w = _make(tmp_path)
    seen = []
    real = hmac.compare_digest
    monkeypatch.setattr(intake.hmac, "compare_digest", lambda a, b: seen.append(1) or real(a, b))
    _signed(w.svc, "/v1/siem", {"kind": "x"}, w.secret)
    assert seen


def test_replayed_nonce_and_stale_timestamp_rejected(tmp_path):
    w = _make(tmp_path)
    nonce = secrets.token_urlsafe(16)
    assert _signed(w.svc, "/v1/siem", {"kind": "a"}, w.secret, nonce=nonce).status == 202
    assert _signed(w.svc, "/v1/siem", {"kind": "b"}, w.secret, nonce=nonce).status == 401
    assert _signed(w.svc, "/v1/siem", {"kind": "c"}, w.secret, ts=int(time.time()) - 301).status == 401
    assert _signed(w.svc, "/v1/siem", {"kind": "d"}, w.secret, ts=int(time.time()) + 301).status == 401
    reasons = [json.loads(ln)["data"].get("reason", "") for ln in _audit_text(w.eng).splitlines()]
    assert any("replay" in r for r in reasons)


def test_oversized_body_413_without_reading(tmp_path):
    w = _make(tmp_path)

    def reader(n):
        raise AssertionError("body must not be read")
    h = {"X-Axoltek-Source": "sentinel", "Content-Length": str(64 * 1024 + 1)}
    assert w.svc.handle("POST", "/v1/siem", h, "127.0.0.1", reader).status == 413
    assert w.svc.handle("POST", "/v1/siem", {"Transfer-Encoding": "chunked"}, "127.0.0.1", reader).status == 411


def test_malformed_json_400_without_stack_trace(tmp_path):
    w = _make(tmp_path)
    r = _signed(w.svc, "/v1/siem", None, w.secret, raw=b'{"kind": "x", ')
    assert r.status == 400
    assert b"Traceback" not in r.body and b"File " not in r.body
    assert json.loads(r.body) == {"error": "bad request"}
    r2 = _signed(w.svc, "/v1/siem", {"kind": "x", "unexpected": 1}, w.secret)
    assert r2.status == 400


def test_internal_error_never_returns_trace(tmp_path, monkeypatch):
    w = _make(tmp_path)
    monkeypatch.setattr(w.svc, "_handle", lambda *a, **k: 1 / 0)
    r = w.svc.handle("POST", "/v1/siem", {}, "127.0.0.1", io.BytesIO(b"").read)
    assert r.status == 500 and b"ZeroDivision" not in r.body


# ---------------------------------------------------------------------------
# Rule 5: rate limits and bounded queue
# ---------------------------------------------------------------------------

def test_per_source_and_global_rate_limits_return_429(tmp_path):
    w = _make(tmp_path, overrides={"service": {"rateLimit": {"perSourcePerMinute": 3, "globalPerMinute": 5}}})
    w.svc = _service(w)
    codes = [_signed(w.svc, "/v1/siem", {"kind": f"k{i}"}, w.secret, peer="198.51.100.7").status for i in range(4)]
    assert codes[:3] == [202, 202, 202] and codes[3] == 429
    codes2 = [_signed(w.svc, "/v1/siem", {"kind": f"j{i}"}, w.secret, peer="198.51.100.8").status for i in range(3)]
    assert 429 in codes2  # global bucket (5/min) exhausted across sources
    # coalesced: 429s produce summary records, not one record per request
    assert _audit_types(w.eng).count("request_rejected_summary") <= 2


def test_rate_limiter_and_caches_are_bounded():
    t = [0.0]
    rl = intake.RateLimiter(1, 10 ** 9, max_keys=100, clock=lambda: t[0])
    for i in range(1000):
        rl.allow(f"10.0.{i // 250}.{i % 250}")
    assert len(rl.buckets) == 100
    nc = intake.NonceCache(600, max_items=10, clock=lambda: 0.0)
    assert [nc.add(f"n{i}") for i in range(10)] == ["ok"] * 10
    assert nc.add("n10") == "full" and len(nc.items) == 10
    ss = intake.SeenSet(max_items=5)
    for i in range(50):
        ss.add(str(i))
    assert len(ss.items) == 5


def test_queue_overflow_returns_429_and_does_not_grow(tmp_path):
    w = _make(tmp_path, overrides={"service": {"queueSize": 2, "rateLimit": {"perSourcePerMinute": 100, "globalPerMinute": 100}}})
    w.svc = _service(w)
    codes = [_signed(w.svc, "/v1/siem", {"kind": f"q{i}"}, w.secret).status for i in range(5)]
    assert codes[:2] == [202, 202] and set(codes[2:]) == {429}
    assert w.svc.queue.qsize() == 2


# ---------------------------------------------------------------------------
# Rule 6: client IP from TCP peer
# ---------------------------------------------------------------------------

def test_forwarding_headers_ignored_unless_trusted_proxy():
    h = {"X-Forwarded-For": "8.8.8.8", "Forwarded": "for=9.9.9.9", "X-Real-IP": "1.1.1.1"}
    assert netguard.client_ip("203.0.113.9", h, []) == "203.0.113.9"
    assert netguard.client_ip("203.0.113.9", h, ["10.0.0.0/8"]) == "203.0.113.9"
    # trusted proxy: right-most untrusted hop
    assert netguard.client_ip("10.0.0.5", {"X-Forwarded-For": "6.6.6.6, 81.2.69.160, 10.0.0.7"}, ["10.0.0.0/8"]) == PUBLIC_IP
    assert netguard.client_ip("10.0.0.5", {"Forwarded": 'for="[2001:4860::1]:443"'}, ["10.0.0.0/8"]) == "2001:4860::1"
    assert netguard.client_ip("10.0.0.5", {"X-Forwarded-For": "garbage"}, ["10.0.0.0/8"]) == "10.0.0.5"


def test_rate_limit_key_is_peer_not_spoofed_header(tmp_path):
    w = _make(tmp_path, overrides={"service": {"rateLimit": {"perSourcePerMinute": 2, "globalPerMinute": 100}}})
    w.svc = _service(w)
    codes = [_signed(w.svc, "/v1/siem", {"kind": f"x{i}"}, w.secret, peer="198.51.100.20",
                     headers={"X-Forwarded-For": f"9.9.9.{i}"}).status for i in range(3)]
    assert codes == [202, 202, 429]


# ---------------------------------------------------------------------------
# Device event contract
# ---------------------------------------------------------------------------

def test_device_event_valid_forged_replayed(tmp_path):
    w = _make(tmp_path)
    assert _device(w.svc, w.key_hex, seq=1).status == 202
    assert _device(w.svc, w.key_hex, seq=2, forge=True).status == 401        # forged signature
    assert _device(w.svc, w.key_hex, seq=1).status == 401                    # replay (boot, seq)
    assert _device(w.svc, w.key_hex, seq=0).status == 401                    # older seq
    assert _device(w.svc, w.key_hex, seq=2).status == 202
    assert _device(w.svc, w.key_hex, seq=1, boot=8).status == 202            # new boot restarts seq
    stale = gov.iso(gov.utcnow() - timedelta(seconds=400))
    assert _device(w.svc, w.key_hex, seq=3, ts=stale).status == 401          # clock set but outside window
    fresh = gov.iso(gov.utcnow())
    assert _device(w.svc, w.key_hex, seq=4, ts=fresh).status == 202
    # key bound to the first device id (TOFU); another device id with the same key is refused
    assert _device(w.svc, w.key_hex, seq=9, did="ffffffffffff").status == 401
    assert acfg.load(w.eng)["devices"][0]["device_id"] == "a0b1c2d3e4f5"


def test_device_replay_survives_restart(tmp_path):
    w = _make(tmp_path)
    assert _device(w.svc, w.key_hex, seq=5).status == 202
    w.cfg = acfg.load(w.eng)
    svc2 = _service(w)
    assert _device(svc2, w.key_hex, seq=5).status == 401


def test_device_event_schema_and_strong_mode(tmp_path):
    w = _make(tmp_path)
    bad = {"v": 1, "device_id": "a0b1c2d3e4f5", "seq": 1, "boot": 1, "ts": "", "type": "rm -rf", "src_ip": "",
           "src_mac": "", "dst_port": 0, "detail": ""}
    body = json.dumps(bad).encode()
    sig = hmac.new(bytes.fromhex(w.key_hex), body, hashlib.sha256).hexdigest()
    r = w.svc.handle("POST", "/v1/device-events", {"X-Axoltek-Signature": sig, "Content-Length": str(len(body))},
                     "192.168.1.9", io.BytesIO(body).read)
    assert r.status == 400
    good = dict(bad, type="test", seq=2)
    body = json.dumps(good).encode()
    ts, nonce = str(int(time.time())), secrets.token_urlsafe(16)
    sig = intake.sign(bytes.fromhex(w.key_hex), ts, nonce, body)
    h = {"X-Axoltek-Signature": sig, "X-Axoltek-Timestamp": ts, "X-Axoltek-Nonce": nonce, "Content-Length": str(len(body))}
    assert w.svc.handle("POST", "/v1/device-events", h, "192.168.1.9", io.BytesIO(body).read).status == 202


def test_device_canary_hit_creates_proposal_with_device_detector(tmp_path):
    w = _make(tmp_path)
    assert _device(w.svc, w.key_hex, seq=1, src_ip="192.168.1.50").status == 202
    out = w.svc.drain()
    assert out[0]["classification"] == "proposal"
    pkg = approvals.load_package(w.eng, out[0]["package_id"])
    assert pkg["content"]["signals"][0]["source"] == "axoltek-device"
    assert auto_response.load_blocks(w.eng) == []


# ---------------------------------------------------------------------------
# Rules 7-12: decoy carve-out
# ---------------------------------------------------------------------------

def _decoy_hit(w, ip=PUBLIC_IP, decoy_id=None, extra=None, path="/v1/decoy"):
    payload = {"decoy_id": decoy_id or w.decoy_id, "src_ip": ip, "kind": "kerberos_tgs_request",
               "detail": "hit " + secrets.token_hex(4)}
    payload.update(extra or {})
    r = _signed(w.svc, path, payload, w.secret, source="canary")
    assert r.status == 202, r.body
    return w.svc.drain()[0]


def test_decoy_auto_response_registered_active_decoy_dry_run(tmp_path):
    w = _make(tmp_path)
    out = _decoy_hit(w)
    assert out["classification"] == "decoy_auto_response"
    dis = out["actions"][0]["decoy"]
    assert dis["status"] == "dry_run"
    assert "Disable-ADAccount -Identity 'svc_sqlrpt7'" in json.dumps(dis["actions"])
    blocks = auto_response.load_blocks(w.eng)
    assert len(blocks) == 1 and blocks[0]["ip"] == PUBLIC_IP and blocks[0]["dry_run"] is True
    created, exp = gov.parse_instant(blocks[0]["created_at"]), gov.parse_instant(blocks[0]["expires_at"])
    assert (exp - created).total_seconds() == 3600
    assert w.calls.argv == []  # dry-run default: nothing executed
    hist = [h["action"] for e in reg.load_register(w.eng)["entries"] for h in e.get("history", [])]
    assert "auto_disable_dry_run" in hist
    assert "decoy_disable_dry_run" in _audit_types(w.eng) and "block_dry_run" in _audit_types(w.eng)


@pytest.mark.parametrize("status", ["planned", "verification_failed", "retired", "retire_pending", "expired"])
def test_decoy_not_deployed_or_verified_falls_back_to_proposal(tmp_path, status):
    w = _make(tmp_path, status=status)
    out = _decoy_hit(w)
    assert out["classification"] == "proposal"
    assert auto_response.load_blocks(w.eng) == []
    assert approvals.load_package(w.eng, out["package_id"])["status"] == "PENDING"


def test_expired_decoy_and_unregistered_decoy_fall_back(tmp_path):
    w = _make(tmp_path)
    r = reg.load_register(w.eng)
    r["entries"][0]["expires_at"] = gov.iso(gov.utcnow() - timedelta(minutes=1))
    reg.save_register(w.eng, r)
    assert _decoy_hit(w)["classification"] == "proposal"
    assert _decoy_hit(w, decoy_id="DC-DEADBEEF", ip=PUBLIC_IP2)["classification"] == "proposal"
    assert auto_response.load_blocks(w.eng) == []


@pytest.mark.parametrize("optin", [
    None,
    {"enabled": True},                                                    # no approver
    {"enabled": True, "approvedBy": "REPLACE ME", "approvedAt": "2026-11-18T00:00:00Z"},
    {"enabled": True, "approvedBy": "llama3.2:3b", "approvedAt": "2026-11-18T00:00:00Z"},
    {"enabled": True, "approvedBy": "sentinel", "approvedAt": "2026-11-18T00:00:00Z"},
    {"enabled": True, "approvedBy": "Aroha Ngata", "approvedAt": "2099-01-01T00:00:00Z"},
    {"enabled": False, "approvedBy": "Aroha Ngata", "approvedAt": "2026-11-18T00:00:00Z"},
])
def test_auto_response_requires_valid_human_opt_in(tmp_path, optin):
    extra = {"alerting": {"decoyAutoResponse": optin}} if optin is not None else {}
    w = _make(tmp_path, opt_in=False, scope_extra=extra)
    out = _decoy_hit(w)
    assert out["classification"] == "proposal"
    assert auto_response.load_blocks(w.eng) == []


def test_auto_response_acts_only_on_register_decoy_not_alert_accounts(tmp_path):
    w = _make(tmp_path)
    payload = {"kind": "decoy_logon", "severity": "high", "decoy_id": w.decoy_id, "src_ip": PUBLIC_IP,
               "target": {"name": "fin-ceo-laptop", "id": "realuser"},
               "containment": {"runbook_id": "disable-account-ad", "params": {"sam": "realuser"}}}
    assert _signed(w.svc, "/v1/siem", payload, w.secret).status == 202
    out = w.svc.drain()[0]
    assert out["classification"] == "decoy_auto_response"
    dumped = json.dumps(out)
    assert "realuser" not in dumped and "fin-ceo-laptop" not in dumped
    assert "svc_sqlrpt7" in dumped
    assert [b["ip"] for b in auto_response.load_blocks(w.eng)] == [PUBLIC_IP]


@pytest.mark.parametrize("ip,why", [
    ("10.1.2.3", "private"), ("192.168.0.4", "private"), ("172.16.9.9", "private"), ("127.0.0.1", "loopback"),
    ("169.254.10.10", "link-local"), ("100.64.1.1", "CGNAT"), ("224.0.0.9", "multicast"), ("0.0.0.0", "unspecified"),
    ("fd00::1", "ULA"), ("fe80::1", "link-local"), ("::1", "loopback"), ("::ffff:10.0.0.1", "private"),
    ("81.2.69.1", "gateway"), ("81.2.69.201", "allow-list"), ("10.50.10.7", "in-scope"),
    ("", "missing"), ("not-an-ip", "missing"),
])
def test_never_block_deny_list(tmp_path, ip, why):
    w = _make(tmp_path)
    reasons = netguard.never_block_reasons(ip, w.cfg, w.scope, ["127.0.0.1"])
    assert reasons, f"{ip} must be on the never-block list ({why})"


def test_never_block_configured_infra_trusted_proxy_own_host_and_scope_never_touch(tmp_path):
    w = _make(tmp_path, scope_extra={"neverTouchAssets": ["81.2.69.50"]})
    cfg = acfg._merge(w.cfg, {"protected": {"dnsServers": ["81.2.69.53"], "domainControllers": ["81.2.69.54"],
                                            "neverTouchHosts": ["81.2.69.55"], "approverNetworks": ["81.2.69.64/28"]},
                              "service": {"trustedProxies": ["81.2.69.56"]}})
    for ip in ("81.2.69.53", "81.2.69.54", "81.2.69.55", "81.2.69.56", "81.2.69.70", "81.2.69.50"):
        assert netguard.never_block_reasons(ip, cfg, w.scope, ["127.0.0.1"]), ip
    assert netguard.never_block_reasons("81.2.69.99", cfg, w.scope, ["81.2.69.99"])  # own host
    assert netguard.never_block_reasons(PUBLIC_IP, cfg, w.scope, ["127.0.0.1"]) == []


@pytest.mark.parametrize("ip", [INTERNAL_IP, "81.2.69.1", "81.2.69.201"])
def test_internal_or_protected_source_gets_proposal_not_block(tmp_path, ip):
    w = _make(tmp_path)
    out = _decoy_hit(w, ip=ip)
    assert out["classification"] == "decoy_auto_response"
    assert out["actions"][0]["decoy"]["status"] == "dry_run"           # the decoy itself is still disabled
    assert out["actions"][1]["block"]["status"] == "refused"
    assert out.get("proposal") and approvals.load_package(w.eng, out["proposal"])["status"] == "PENDING"
    assert auto_response.load_blocks(w.eng) == []


def test_never_touch_decoy_location_refused(tmp_path):
    w = _make(tmp_path)
    r = reg.load_register(w.eng)
    r["entries"][0]["location"] = r"\\dc01.corp.example.internal\share"
    reg.save_register(w.eng, r)
    out = _decoy_hit(w)
    assert out["classification"] == "refused_never_touch"
    assert auto_response.load_blocks(w.eng) == []


def test_block_renewal_once_never_past_two_hours_then_proposal(tmp_path):
    w = _make(tmp_path)
    t0 = datetime(2026, 11, 18, 3, 0, tzinfo=timezone.utc)
    ex = Executor(w.cfg)
    a = auto_response.block_ip(w.eng, w.cfg, w.scope, PUBLIC_IP, ex, decoy_id=w.decoy_id, event_id="E1", now=t0,
                               own_addresses=[])
    assert a["status"] == "blocked"
    b = auto_response.block_ip(w.eng, w.cfg, w.scope, PUBLIC_IP, ex, decoy_id=w.decoy_id, event_id="E2",
                               now=t0 + timedelta(minutes=50), own_addresses=[])
    assert b["status"] == "renewed"
    assert gov.parse_instant(b["block"]["expires_at"]) == t0 + timedelta(minutes=110)
    c = auto_response.block_ip(w.eng, w.cfg, w.scope, PUBLIC_IP, ex, decoy_id=w.decoy_id, event_id="E3",
                               now=t0 + timedelta(minutes=100), own_addresses=[])
    assert c["status"] == "refused" and c["kind"] == "renewal_exhausted"
    # renewal late in the window is capped at first_hit + 2 h
    d = auto_response.block_ip(w.eng, w.cfg, w.scope, PUBLIC_IP2, ex, decoy_id=w.decoy_id, event_id="E4", now=t0,
                               own_addresses=[])
    e = auto_response.block_ip(w.eng, w.cfg, w.scope, PUBLIC_IP2, ex, decoy_id=w.decoy_id, event_id="E5",
                               now=t0 + timedelta(minutes=59, seconds=59) + timedelta(minutes=61), own_addresses=[])
    assert d["status"] == "blocked"
    assert e["status"] in ("renewed", "refused")
    if e["status"] == "renewed":
        assert gov.parse_instant(e["block"]["expires_at"]) <= t0 + timedelta(hours=2)


def test_identical_signed_body_is_deduplicated(tmp_path):
    w = _make(tmp_path)
    payload = {"decoy_id": w.decoy_id, "src_ip": PUBLIC_IP, "kind": "kerberos_tgs_request", "detail": "same"}
    assert _signed(w.svc, "/v1/decoy", payload, w.secret, source="canary").status == 202
    r = _signed(w.svc, "/v1/decoy", payload, w.secret, source="canary")
    assert r.status == 200 and json.loads(r.body) == {"status": "duplicate"}
    assert "event_duplicate" in _audit_types(w.eng)


def test_repeat_hits_go_to_two_person_path(tmp_path):
    w = _make(tmp_path)
    o1 = _decoy_hit(w)
    o2 = _decoy_hit(w)
    o3 = _decoy_hit(w)
    assert o1["actions"][1]["block"]["status"] == "blocked"
    assert o2["actions"][1]["block"]["status"] == "renewed"
    assert o3["actions"][1]["block"]["status"] == "refused" and o3.get("proposal")


def test_concurrent_block_cap_then_proposal(tmp_path):
    w = _make(tmp_path, overrides={"deception": {"autoResponse": {"maxConcurrentBlocks": 2}}})
    w.svc = _service(w)
    outs = [_decoy_hit(w, ip=f"81.2.69.{150 + i}") for i in range(3)]
    assert [o["actions"][1]["block"]["status"] for o in outs] == ["blocked", "blocked", "refused"]
    assert outs[2].get("proposal")
    assert len(auto_response.load_blocks(w.eng)) == 2


def test_cap_cannot_be_loosened_by_config(tmp_path):
    w = _make(tmp_path, overrides={"deception": {"autoResponse": {"maxConcurrentBlocks": 500, "maxBlocksPerHour": 999}}})
    assert w.cfg["deception"]["autoResponse"]["maxConcurrentBlocks"] == 20
    assert w.cfg["deception"]["autoResponse"]["maxBlocksPerHour"] == 30


def test_sweep_removes_after_exactly_one_hour_and_verifies(tmp_path):
    w = _make(tmp_path)
    t0 = datetime(2026, 11, 18, 3, 0, tzinfo=timezone.utc)
    auto_response.block_ip(w.eng, w.cfg, w.scope, PUBLIC_IP, Executor(w.cfg), decoy_id=w.decoy_id, event_id="E1",
                           now=t0, own_addresses=[])
    w.now[0] = t0 + timedelta(minutes=59, seconds=59)
    assert w.svc.sweep_once()["removed"] == []
    w.now[0] = t0 + timedelta(hours=1)
    res = w.svc.sweep_once()
    assert len(res["removed"]) == 1
    assert auto_response.load_blocks(w.eng)[0]["status"] == "removed"
    assert "expiry_check" in _audit_types(w.eng) and "block_removed" in _audit_types(w.eng)


def test_unverified_removal_alerts_and_stays_open(tmp_path):
    w = _make(tmp_path, live=True)
    w.svc = _service(w)
    t0 = gov.utcnow()
    w.now[0] = t0
    out = _decoy_hit(w)
    assert out["actions"][1]["block"]["status"] == "blocked"
    assert any("New-NetFirewallRule" in " ".join(a) for a in w.calls.argv)
    assert all(isinstance(a, list) for a in w.calls.argv)
    w.calls.runner_out = "PRESENT"          # read-back still sees the rule
    w.now[0] = t0 + timedelta(hours=1, seconds=1)
    res = w.svc.sweep_once()
    assert len(res["unverified"]) == 1
    assert auto_response.load_blocks(w.eng)[0]["status"] == "removal_unverified"
    titles = [c["headers"].get("Title", "") for c in w.calls.http]
    assert any("block_removal_unverified" in t and "CRITICAL" in t for t in titles)
    w.calls.runner_out = "ABSENT"
    res2 = w.svc.sweep_once()
    assert len(res2["removed"]) == 1


def test_human_confirms_unverified_removal(tmp_path):
    w = _make(tmp_path)
    auto_response._save_blocks(w.eng, [{"block_id": "AXO-AB-0000ABCD", "ip": PUBLIC_IP, "status": "removal_unverified",
                                        "adapter": "windows_firewall", "dry_run": False}])
    with pytest.raises(ValueError):
        auto_response.confirm_removal(w.eng, "AXO-AB-0000ABCD", by="claude")
    b = auto_response.confirm_removal(w.eng, "AXO-AB-0000ABCD", by="Ben Lee")
    assert b["status"] == "removed"


# ---------------------------------------------------------------------------
# Rules 13-19: packages and approvals
# ---------------------------------------------------------------------------

def _proposal(w, payload=None):
    payload = payload or {"kind": "ransomware_precursor", "severity": "high", "target": {"name": "ws042", "ip": INTERNAL_IP}}
    assert _signed(w.svc, "/v1/siem", payload, w.secret).status == 202
    out = w.svc.drain()[0]
    return out, approvals.load_package(w.eng, out["package_id"])


def _token(link):
    return link.rsplit("/", 1)[1]


def _form(w, token, typed, reason="confirmed by phone with SOC"):
    page = w.svc.handle("GET", f"/v1/approve/{token}", {}, "127.0.0.1", io.BytesIO(b"").read)
    import re as _re
    m = _re.search(rb'name="csrf" value="([0-9a-f]{64})"', page.body)
    csrf = m.group(1).decode() if m else ""
    body = urlencode({"csrf": csrf, "typed_name": typed, "reason": reason}).encode()
    return w.svc.handle("POST", f"/v1/approve/{token}", {"Content-Length": str(len(body))}, "127.0.0.1",
                        io.BytesIO(body).read)


def test_package_expires_after_four_hours_and_links_no_later(tmp_path):
    w = _make(tmp_path)
    out, pkg = _proposal(w)
    created, exp = gov.parse_instant(pkg["created_at"]), gov.parse_instant(pkg["expires_at"])
    assert exp - created == timedelta(hours=4)
    toks = json.loads((w.eng / "alerts" / "approvals" / "tokens.json").read_text())
    assert len(toks) == 2
    for rec in toks.values():
        assert gov.parse_instant(rec["expires_at"]) <= exp
        assert rec["package_sha256"] == pkg["sha256"]
    links = _links(w)
    assert len(links) == 2
    w.now[0] = exp + timedelta(seconds=1)
    r = _form(w, _token(links[0]), "Aroha Ngata")
    assert r.status in (403, 404)
    assert approvals.load_package(w.eng, pkg["id"])["approvals"] == []
    assert pkg["id"] in approvals.expire_packages(w.eng, now=exp + timedelta(seconds=1))


def test_get_never_approves_and_post_needs_csrf_and_typed_name(tmp_path):
    w = _make(tmp_path)
    _, pkg = _proposal(w)
    tok = _token(_links(w)[0])
    for _ in range(3):
        page = w.svc.handle("GET", f"/v1/approve/{tok}", {}, "127.0.0.1", io.BytesIO(b"").read)
        assert page.status == 200
        assert "default-src 'none'" in page.headers["Content-Security-Policy"]
        assert b"<script" not in page.body and b"src=" not in page.body and b"<link" not in page.body
    assert approvals.load_package(w.eng, pkg["id"])["approvals"] == []
    body = urlencode({"typed_name": "Aroha Ngata", "reason": "x y z"}).encode()
    r = w.svc.handle("POST", f"/v1/approve/{tok}", {"Content-Length": str(len(body))}, "127.0.0.1", io.BytesIO(body).read)
    assert r.status == 403                                  # no CSRF token
    assert _form(w, tok, "Someone Else").status == 403     # typed name mismatch
    assert approvals.load_package(w.eng, pkg["id"])["approvals"] == []


def test_links_are_single_use_and_per_approver(tmp_path):
    w = _make(tmp_path)
    _, pkg = _proposal(w)
    links = _links(w)
    tok_a = _token(links[0])
    tok_b = _token(links[1])
    assert _form(w, tok_b, "Aroha Ngata").status == 403    # Aroha cannot use Ben's link
    assert _form(w, tok_a, "aroha  NGATA").status == 200   # same_person normalisation
    assert _form(w, tok_a, "Aroha Ngata").status in (403, 404)  # single use
    p = approvals.load_package(w.eng, pkg["id"])
    assert len(p["approvals"]) == 1 and p["status"] == "PENDING"   # one approver is not enough


def test_two_distinct_humans_approve_then_existing_gates_decide(tmp_path):
    w = _make(tmp_path)
    payload = {"kind": "ransomware_precursor", "severity": "critical", "target": {"name": "ws042", "ip": INTERNAL_IP},
               "containment": {"runbook_id": "disable-account-ad", "params": {"sam": "jdoe"}}}
    _, pkg = _proposal(w, payload)
    links = _links(w)
    assert _form(w, _token(links[0]), "Aroha Ngata").status == 200
    assert _form(w, _token(links[1]), "Ben Lee").status == 200
    p = approvals.load_package(w.eng, pkg["id"])
    assert p["status"] == "APPROVED"
    assert p["completion"]["decision"] == "EXECUTION_PACKAGE_APPROVED"
    written = list((w.eng / "response" / "approved").glob("*.json"))
    assert written and json.loads(written[0].read_text())["executed"] is False
    assert w.calls.argv == []                               # nothing executed against the real asset


def test_same_person_twice_does_not_satisfy_two_person_rule(tmp_path):
    w = _make(tmp_path, overrides={"approvers": [
        {"id": "aroha", "name": "Aroha Ngata", "channels": ["ntfy-aroha"]},
        {"id": "aroha2", "name": "aroha.ngata", "channels": ["ntfy-ben"]}]})
    assert any("two distinct" in p for p in acfg.validate(w.cfg, w.scope))
    _, pkg = _proposal(w)
    links = _links(w)
    assert _form(w, _token(links[0]), "Aroha Ngata").status == 200
    assert _form(w, _token(links[1]), "aroha.ngata").status == 403
    assert approvals.load_package(w.eng, pkg["id"])["status"] == "PENDING"


@pytest.mark.parametrize("name", ["claude", "llama3.2:3b", "sentinel", "REPLACE ME", "operator"])
def test_detector_llm_or_placeholder_identity_cannot_approve(tmp_path, name):
    w = _make(tmp_path, overrides={"approvers": [
        {"id": "aroha", "name": "Aroha Ngata", "channels": ["ntfy-aroha"]},
        {"id": "bot", "name": name, "channels": ["ntfy-ben"]}]})
    assert acfg.validate(w.cfg, w.scope)
    _, pkg = _proposal(w)
    links = _links(w)
    assert _form(w, _token(links[0]), "Aroha Ngata").status == 200
    assert _form(w, _token(links[1]), name).status == 403
    assert approvals.load_package(w.eng, pkg["id"])["status"] == "PENDING"


def test_package_change_changes_hash_and_voids_approvals(tmp_path):
    w = _make(tmp_path)
    _, pkg = _proposal(w)
    links = _links(w)
    assert _form(w, _token(links[0]), "Aroha Ngata").status == 200
    p2 = approvals.update_package(w.eng, pkg["id"], {"runbook_id": "revoke-sessions-entra"}, by="Ben Lee")
    assert p2["sha256"] != pkg["sha256"] and p2["approvals"] == []
    assert _form(w, _token(links[1]), "Ben Lee").status in (403, 404)
    # tampering on disk without update_package is also detected
    p3 = approvals.load_package(w.eng, pkg["id"])
    new_links = approvals.mint_links(w.eng, w.cfg, p3)
    p3["content"]["target_asset"] = {"name": "other"}
    gov.write_json(approvals.package_path(w.eng, pkg["id"]), p3)
    assert _form(w, _token(new_links[1][1]), "Ben Lee").status in (403, 404)


def test_llm_origin_never_creates_package(tmp_path):
    w = _make(tmp_path)
    out, _ = None, None
    assert _signed(w.svc, "/v1/siem", {"kind": "x", "severity": "critical", "origin": "llama3.2:3b",
                                       "target": {"name": "ws042"}}, w.secret).status == 202
    out = w.svc.drain()[0]
    assert out["classification"] == "refused_llm_origin"
    assert approvals.list_packages(w.eng) == []
    with pytest.raises(approvals.PackageRefused):
        approvals.create_package(w.eng, w.cfg, w.scope, {"signals": [{"id": "s", "source": "claude", "kind": "x"}],
                                                          "target_asset": {"name": "ws1"}})
    with pytest.raises(approvals.PackageRefused):
        approvals.create_package(w.eng, w.cfg, w.scope, {"origin": "gpt-4o", "target_asset": {"name": "ws1"}})


def test_single_signal_alone_never_reaches_execution(tmp_path):
    """A single SIEM signal on its own (no named humans) never passes the existing containment gates.

    Note: create_package evaluates with execute=False, which is DRY_RUN for any non-refused input, so
    the meaningful check is an execute=True evaluation of the same request WITHOUT approvals/trigger.
    """
    from axoltek.response import containment
    w = _make(tmp_path)
    payload = {"kind": "x", "severity": "critical", "target": {"name": "ws042"},
               "containment": {"runbook_id": "disable-account-ad", "params": {"sam": "jdoe"}}}
    _, pkg = _proposal(w, payload)
    assert any("independent signals" in g for g in pkg["evaluation"]["gate_failures"])
    ev = containment.evaluate_request(approvals._draft_request(pkg["content"]),  # noqa: SLF001
                                      scope=approvals.scope_for_eval(w.scope), execute=True)
    assert ev["decision"] != "EXECUTION_PACKAGE_APPROVED"
    assert any("independent signals" in g for g in ev["gate_failures"])
    assert not (w.eng / "response" / "approved").exists()


def test_after_two_approvals_the_first_approvers_reason_is_the_named_human_trigger(tmp_path):
    """Documented behaviour: with one signal, the gate is passed by the NAMED HUMANS, not the signal.
    _complete turns the first approver's typed reason into human_trigger (origin human)."""
    w = _make(tmp_path)
    payload = {"kind": "x", "severity": "critical", "target": {"name": "ws042"},
               "containment": {"runbook_id": "disable-account-ad", "params": {"sam": "jdoe"}}}
    _, pkg = _proposal(w, payload)
    links = _links(w)
    assert _form(w, _token(links[0]), "Aroha Ngata", reason="phoned the user, account compromised").status == 200
    assert _form(w, _token(links[1]), "Ben Lee").status == 200
    p = approvals.load_package(w.eng, pkg["id"])
    assert p["completion"]["decision"] == "EXECUTION_PACKAGE_APPROVED"
    decision = json.loads(next((w.eng / "response" / "decisions").glob("*.json")).read_text())
    trig = (decision.get("request") or {}).get("human_trigger") or {}
    assert trig.get("by") == "Aroha Ngata" and trig.get("origin") == "human"
    assert "phoned the user" in trig.get("reason", "")


def test_never_touch_target_refused_for_package(tmp_path):
    w = _make(tmp_path)
    assert _signed(w.svc, "/v1/siem", {"kind": "x", "severity": "critical", "target": {"name": "dc01"}}, w.secret).status == 202
    out = w.svc.drain()[0]
    assert out["classification"] == "proposal_refused"
    assert approvals.list_packages(w.eng) == []
    assert any("manual_action_required" in c["headers"].get("Title", "") for c in w.calls.http)


def test_tier3_governance_still_required_after_two_approvals(tmp_path):
    w = _make(tmp_path, scope_extra={"tier3Governance": {"enabled": False}})
    payload = {"kind": "x", "severity": "critical", "target": {"name": "ws042"},
               "containment": {"runbook_id": "disable-account-ad", "params": {"sam": "jdoe"}}}
    _, pkg = _proposal(w, payload)
    links = _links(w)
    _form(w, _token(links[0]), "Aroha Ngata")
    _form(w, _token(links[1]), "Ben Lee")
    p = approvals.load_package(w.eng, pkg["id"])
    assert p["completion"]["decision"] == "REFUSED"
    assert not (w.eng / "response" / "approved").exists()


# ---------------------------------------------------------------------------
# Rules 20-21: notification content and secrets
# ---------------------------------------------------------------------------

def test_notifications_carry_only_minimal_fields(tmp_path):
    w = _make(tmp_path)
    _decoy_hit(w)
    _decoy_hit(w, ip=INTERNAL_IP)
    _proposal(w)
    _device(w.svc, w.key_hex, seq=1)
    w.svc.drain()
    assert w.calls.http
    forbidden = [PUBLIC_IP, INTERNAL_IP, "192.168.1.50", "svc_sqlrpt7", "ws042", "corp.example.internal", w.secret,
                 w.key_hex, w.decoy_id, "kerberos", "MSSQLSvc", "aa:bb:cc"]
    for c in w.calls.http:
        blob = json.dumps({"h": c["headers"], "u": c["url"]}) + c["body"].decode()
        for f in forbidden:
            assert f not in blob, f"{f!r} leaked into a notification"
        title = c["headers"]["Title"]
        assert title.startswith("[Axoltek ENG-7781] ")


@pytest.mark.parametrize("args", [
    ("ENG-1", "high", "decoy_hit", "PKG-1.2.3.4", ""),
    ("ENG-1", "high", "svc_sqlrpt7 used", "PKG-ABCDEF12", ""),
    ("host.corp.example", "high", "decoy_hit", "PKG-ABCDEF12", ""),
    ("ENG-1", "urgent", "decoy_hit", "PKG-ABCDEF12", ""),
    ("ENG-1", "high", "decoy_hit", "PKG-ABCDEF12", "https://evil.example/steal?ip=10.0.0.1"),
])
def test_build_message_refuses_anything_outside_the_vocabulary(args):
    with pytest.raises(notify.NotifyError):
        notify.build_message(*args)


def test_notification_channels_smtp_teams_slack_webhook(tmp_path):
    sent = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            sent.append(("connect", host, port))

        def ehlo(self):
            pass

        def starttls(self, context=None):
            sent.append(("starttls",))

        def login(self, u, p):
            sent.append(("login",))

        def send_message(self, em):
            sent.append(("msg", em["Subject"], em.get_content()))

        def quit(self):
            pass
    calls = Calls()
    cfg = {"channels": {"mail": {"type": "smtp", "host": "smtp.example.org", "port": 587, "from": "a@example.org",
                                 "to": "b@example.org", "userEnv": "U", "passwordEnv": "P"},
                        "teams": {"type": "teams", "urlEnv": "T"}, "slack": {"type": "slack", "url": "https://hooks.example/x"},
                        "hook": {"type": "webhook", "urlEnv": "W"}}}
    n = notify.Notifier(cfg, http=calls.fake_http, smtp_factory=FakeSMTP,
                        env={"U": "user", "P": "pw-secret", "T": "https://teams.example/h", "W": "https://hook.example/w"})
    msg = notify.build_message("ENG-1", "high", "decoy_hit", "PKG-ABCDEF12", "")
    for ch in ("mail", "teams", "slack", "hook"):
        assert n.send(ch, msg)["ok"], ch
    assert ("starttls",) in sent
    assert all("pw-secret" not in json.dumps(str(s)) for s in sent)
    assert json.loads(calls.http[-1]["body"]) == msg
    assert n.send("mail", msg)["skipped"] == "duplicate suppressed"


def test_secrets_never_in_logs_responses_or_stored_files(tmp_path):
    w = _make(tmp_path)
    responses = []
    responses.append(_signed(w.svc, "/v1/decoy", {"decoy_id": w.decoy_id, "src_ip": PUBLIC_IP}, w.secret, source="canary"))
    w.svc.drain()
    _proposal(w)
    links = _links(w)
    responses.append(w.svc.handle("GET", f"/v1/approve/{_token(links[0])}", {}, "127.0.0.1", io.BytesIO(b"").read))
    _form(w, _token(links[0]), "Aroha Ngata")
    responses.append(_device(w.svc, w.key_hex, seq=1))
    tokens = [_token(x) for x in links]
    stored = ""
    for p in (w.eng / "alerts").rglob("*"):
        if p.is_file() and "service-key" not in p.name:
            stored += p.read_text(encoding="utf-8")
    for s in [w.secret, w.key_hex] + tokens:
        assert s not in stored, "secret or approval token stored in alerts/"
        for r in responses:
            assert s.encode() not in r.body
    assert hashlib.sha256(tokens[0].encode()).hexdigest() in stored  # only hashes are kept


def test_provision_device_prints_key_once_and_never_logs_it(tmp_path, capsys):
    eng = tmp_path / "e2"
    eng.mkdir()
    assert alerting_main(["provision-device", "--engagement", str(eng), "--label", "bench"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert len(bytes.fromhex(out["key_hex"])) == 32
    assert out["sink_url"].endswith("/v1/device-events")
    assert out["key_hex"] in (eng / "alerting.json").read_text()
    assert out["key_hex"] not in _audit_text(eng)


# ---------------------------------------------------------------------------
# Rules 22-23: executor
# ---------------------------------------------------------------------------

def test_executor_refuses_unknown_actions_and_bad_params():
    cfg = acfg._merge(acfg.DEFAULTS, {})
    with pytest.raises(ExecutorError):
        build_plan("shell.run", {"cmd": "whoami"}, cfg)
    for bad in ("x'; Remove-Item C:\\ -Recurse #", "a b", "", "abcdefghijklmnopqrstuvwxyz"):
        with pytest.raises(ExecutorError):
            build_plan("ad.disable_account", {"sam": bad}, cfg)
    for ip in ("10.0.0.1", "8.8.8.8; rm -rf /", "127.0.0.1", "", "fd00::1"):
        with pytest.raises(ExecutorError):
            build_plan("windows_firewall.block_ip", {"ip": ip, "block_id": "AXO-AB-0000ABCD"}, cfg)
    with pytest.raises(ExecutorError):
        build_plan("windows_firewall.block_ip", {"ip": PUBLIC_IP, "block_id": "AXO-AB-0000ABCD'; x"}, cfg)
    with pytest.raises(ExecutorError):
        build_plan("ad.disable_account", {"sam": "svc_a", "extra": "1"}, cfg)
    plan = build_plan("aws.deactivate_access_key", {"user_name": "axo-ci-1", "access_key_id": "AKIAABCDEFGHIJKLMNOP"}, cfg)
    assert plan[0]["argv"] == ["aws", "iam", "update-access-key", "--user-name", "axo-ci-1", "--access-key-id",
                               "AKIAABCDEFGHIJKLMNOP", "--status", "Inactive"]


def test_executor_dry_run_default_and_live_needs_engagement_flag():
    calls = Calls()
    cfg = acfg._merge(acfg.DEFAULTS, {})
    ex = Executor(cfg, live=True, runner=calls.fake_runner, http=calls.fake_http)
    res = ex.run("ad.disable_account", {"sam": "svc_sqlrpt7"})
    assert res["dry_run"] is True and calls.argv == []           # caller cannot force live
    cfg_live = acfg._merge(acfg.DEFAULTS, {"execution": {"live": True}})
    ex2 = Executor(cfg_live, runner=calls.fake_runner, http=calls.fake_http, env={"AXOLTEK_GRAPH_TOKEN": "tok-123"})
    res2 = ex2.run("ad.disable_account", {"sam": "svc_sqlrpt7"})
    assert res2["dry_run"] is False and isinstance(calls.argv[0], list)
    res3 = ex2.run("entra.disable_user", {"user": "decoy@corp.example.org"})
    assert calls.http[-1]["method"] == "PATCH" and json.loads(calls.http[-1]["body"]) == {"accountEnabled": False}
    assert "tok-123" not in json.dumps(res3)                     # token never in the returned plan
    assert Executor(cfg_live, live=False).live is False


def test_decoy_actions_for_cloud_keys_use_register_entry_only():
    aws = {"type": "canary_cloud_key", "params": {"provider": "aws", "name": "axo-ci-1"},
           "decoy_object": {"access_key_id": "AKIAABCDEFGHIJKLMNOP"}}
    assert auto_response.decoy_actions(aws)[0] == [("aws.deactivate_access_key",
                                                    {"user_name": "axo-ci-1", "access_key_id": "AKIAABCDEFGHIJKLMNOP"})]
    assert auto_response.decoy_actions({"type": "canary_cloud_key", "params": {"provider": "aws", "name": "x"}})[0] == []
    az = {"type": "canary_cloud_key", "params": {"provider": "azure"},
          "decoy_object": {"service_principal_id": "11111111-2222-3333-4444-555555555555"}}
    assert auto_response.decoy_actions(az)[0][0][0] == "entra.disable_service_principal"
    assert auto_response.decoy_actions({"type": "decoy_url", "params": {}})[0] == []


# ---------------------------------------------------------------------------
# Rule 24: audit chain
# ---------------------------------------------------------------------------

def test_audit_chain_anchored_and_tamper_detected(tmp_path):
    w = _make(tmp_path)
    _decoy_hit(w)
    res = audit.verify(w.eng)
    assert res["ok"], res
    mf = (w.eng / "evidence" / "evidence-manifest.jsonl").read_text()
    assert "alert_audit_head" in mf
    types = set(_audit_types(w.eng))
    for t in ("event_received", "event_classified", "decoy_disable_dry_run", "block_dry_run", "notification",
              "audit_anchored"):
        assert t in types, t
    p = audit.audit_path(w.eng)
    lines = p.read_text().splitlines()
    rec = json.loads(lines[1])
    rec["data"]["src_ip"] = "1.2.3.4"
    lines[1] = json.dumps(rec)
    p.write_text("\n".join(lines) + "\n")
    assert not audit.verify(w.eng)["ok"]


def test_audit_truncation_after_anchor_detected(tmp_path):
    w = _make(tmp_path)
    for i in range(3):
        audit.append(w.eng, "x", {"i": i})
    audit.anchor(w.eng, "t")
    p = audit.audit_path(w.eng)
    lines = p.read_text().splitlines()
    p.write_text("\n".join(lines[:2]) + "\n")
    v = audit.verify(w.eng)
    assert not v["ok"] and any("missing" in x for x in v["problems"])
    assert alerting_main(["verify", "--engagement", str(w.eng)]) == 1


def test_audit_scrubs_secret_keys(tmp_path):
    rec = audit.append(tmp_path, "t", {"token": "abc", "key_hex": "def", "token_hash": "h", "nested": {"secret": "s"}})
    assert rec["data"]["token"] == "[redacted]" and rec["data"]["key_hex"] == "[redacted]"
    assert rec["data"]["token_hash"] == "h" and rec["data"]["nested"]["secret"] == "[redacted]"


# ---------------------------------------------------------------------------
# Config, schema, CLI and rule 25
# ---------------------------------------------------------------------------

def test_template_validates_against_schema():
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((REPO / "data" / "alerting" / "alerting.schema.json").read_text(encoding="utf-8"))
    tmpl = json.loads((REPO / "data" / "alerting" / "alerting.template.json").read_text(encoding="utf-8"))
    jsonschema.validate(tmpl, schema)
    assert tmpl["execution"]["live"] is False and tmpl["deception"]["autoResponse"]["enabled"] is False
    assert tmpl["service"]["bind"] == "127.0.0.1"
    cfg = acfg._merge(acfg.DEFAULTS, tmpl)
    assert any("real person" in p for p in acfg.validate(cfg))   # placeholders flagged until edited


def test_cli_status_sweep_and_test_notify(tmp_path, capsys, monkeypatch):
    w = _make(tmp_path)
    assert alerting_main(["status", "--engagement", str(w.eng)]) == 0
    st = json.loads(capsys.readouterr().out)
    assert st["decoy_auto_response"] is True and st["execution_live"] is False
    assert alerting_main(["sweep", "--engagement", str(w.eng)]) == 0
    capsys.readouterr()
    calls = Calls()
    import axoltek.alerting.service as service_mod
    real = service_mod.notify.Notifier

    class N(real):
        def __init__(self, cfg, **kw):
            super().__init__(cfg, http=calls.fake_http)
    monkeypatch.setattr(service_mod.notify, "Notifier", N)
    assert alerting_main(["test-notify", "--engagement", str(w.eng)]) == 0
    assert len(calls.http) == 2 and all("test" in c["headers"]["Title"] for c in calls.http)


def test_health_and_unknown_endpoints(tmp_path):
    w = _make(tmp_path)
    assert w.svc.handle("GET", "/v1/health", {}, "127.0.0.1", io.BytesIO(b"").read).status == 200
    assert w.svc.handle("GET", "/v1/siem", {}, "127.0.0.1", io.BytesIO(b"").read).status == 404
    assert w.svc.handle("GET", "/v1/approve/short", {}, "127.0.0.1", io.BytesIO(b"").read).status == 404


def test_existing_modules_unchanged_behaviour(tmp_path):
    """Rule 25: the slice adds code paths only; existing helpers keep their contracts."""
    from axoltek.response import containment
    scope = json.loads((FIX / "scope.sample.json").read_text(encoding="utf-8"))
    req = {"runbook_id": "disable-account-ad", "params": {"sam": "jdoe"}, "target_asset": {"name": "ws042"},
           "origin": "llama3.2:3b", "signals": [], "approvals": [], "ticket": "INC-1"}
    assert containment.evaluate_request(req, scope=scope)["decision"] == "REFUSED"
    assert reg.ACTIVE_STATES == ("planned", "deployed", "verified", "verification_failed")
    assert "axoltek-device" not in gov.DEFAULT_DETECTOR_SOURCES       # extended per evaluation only
    assert "axoltek-device" in approvals.scope_for_eval(scope)["containmentSignalSources"]
    assert "containmentSignalSources" not in scope
