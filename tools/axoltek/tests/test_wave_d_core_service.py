# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""M3 Wave D/E lane CORE: the alert service's phone war-room routes, CSP, streams and heartbeats (3.5, 2.7)."""

from __future__ import annotations

import json
import sys
from datetime import timedelta
from urllib.parse import urlencode

import pytest

from axoltek.alerting import config as acfg
from axoltek.alerting import intake
from axoltek.alerting import service as svcmod
from axoltek.swarm import approver_devices as ad
from axoltek.swarm import fixtures_warroom as fw
from axoltek.swarm import warroom as wr

HOST = "127.0.0.1:8443"


@pytest.fixture()
def h(tmp_path):
    return fw.WarroomHarness(tmp_path / "eng")


@pytest.fixture()
def linked(h, monkeypatch):
    res, token, _box = h.phone_link(monkeypatch)
    assert res["ok"]
    svc = svcmod.Service(h.eng, cfg=acfg.load(h.eng), scope={"engagementId": "DEMO-WAVED"}, now_fn=lambda: h.now)
    svc.cfg["service"]["publicBaseUrl"] = ""                 # Origin is then checked against the request's Host
    return h, svc, token, h.auth("second")


def _cookie(a):
    return {"Cookie": f"{ad.COOKIE_NAME}={a.cookie}"}


def _get(svc, path, headers=None):
    return svc._handle("GET", path, dict(headers or {}), "127.0.0.1", lambda n: b"")


def _post(svc, path, form, headers=None, origin=True):
    body = urlencode(form).encode("ascii")
    hdr = {"Content-Length": str(len(body)), "Content-Type": "application/x-www-form-urlencoded", "Host": HOST}
    if origin:
        hdr["Origin"] = f"http://{HOST}"
    hdr.update(headers or {})
    return svc._handle("POST", path, hdr, "127.0.0.1", lambda n: body[:n])


def _json(resp):
    return json.loads(resp.body.decode("utf-8"))


# ------------------------------------------------------------------------------------------ CSP / headers ---
def test_csp_is_built_only_from_a_fresh_nonce():
    n = svcmod.new_nonce()
    assert len(n) == 22 and n != svcmod.new_nonce()
    csp = svcmod.warroom_csp(n)
    assert f"script-src 'nonce-{n}'" in csp and "default-src 'none'" in csp and "frame-ancestors 'none'" in csp
    assert "unsafe" not in csp and "http" not in csp                       # no CDN, no inline
    for bad in ("", "x" * 21, "abc'; script-src *", None):
        with pytest.raises(ValueError):
            svcmod.warroom_csp(bad)                                       # type: ignore[arg-type]


def test_response_header_allow_list():
    r = svcmod.Response(200, "x", "text/html", headers={
        "Content-Security-Policy": "default-src *", "Cache-Control": "public, max-age=1", "X-Evil": "1",
        "Set-Cookie": "a=b\r\nX-Injected: 1"})
    assert r.headers.get("Content-Security-Policy") != "default-src *" and "X-Evil" not in r.headers
    assert r.headers.get("Cache-Control") != "public, max-age=1" and "Set-Cookie" not in r.headers
    ok = svcmod.Response(200, "x", headers={"Content-Security-Policy": svcmod.warroom_csp(svcmod.new_nonce()),
                                             "Cache-Control": svcmod.ASSET_CACHE_CONTROL})
    assert ok.headers["Cache-Control"] == svcmod.ASSET_CACHE_CONTROL and "nonce-" in ok.headers[
        "Content-Security-Policy"]


# ------------------------------------------------------------------------------------------ access ---
def test_state_needs_the_enrolled_phone(linked):
    h, svc, token, a2 = linked
    assert _get(svc, f"/v1/warroom/{token}/state").status == 401                         # no cookie
    r = _get(svc, f"/v1/warroom/{token}/state", _cookie(h.auth("first")))
    assert r.status == 403 and _json(r)["error"] == "wrong_approver"
    gui = {"Cookie": f"axoltek_session=abc; {ad.COOKIE_NAME}={a2.cookie}"}
    assert _json(_get(svc, f"/v1/warroom/{token}/state", gui))["error"] == "gui_session"
    r = _get(svc, f"/v1/warroom/{token}/state", _cookie(a2))
    body = _json(r)
    assert r.status == 200 and body["ok"] and body["can_decide"] is True and body["incident"]["incident_id"] == \
        h.incident_id
    assert _get(svc, "/v1/warroom/" + "A" * 43 + "/state", _cookie(a2)).status == 404
    with pytest.raises(intake.Reject):
        _get(svc, "/v1/warroom/short/state", _cookie(a2))
    with pytest.raises(intake.Reject):
        _get(svc, f"/v1/warroom/{token}/note", _cookie(a2))                            # wrong method
    with pytest.raises(intake.Reject):
        _get(svc, f"/v1/warroom/{token}/../../alerts", _cookie(a2))


def test_page_without_the_gui_lane_is_a_plain_refusal(linked, monkeypatch):
    h, svc, token, a2 = linked
    monkeypatch.setitem(sys.modules, "axoltek.warroom_ui", None)
    # "from axoltek import warroom_ui" reads the package attribute first: once another test has imported the GUI
    # lane, the attribute must go too or the import still succeeds (the test then depended on test order).
    import axoltek
    monkeypatch.delattr(axoltek, "warroom_ui", raising=False)
    r = _get(svc, f"/v1/warroom/{token}", _cookie(a2))
    assert r.status == 503 and r.headers["Content-Type"].startswith("text/html")
    assert b"<script" not in r.body
    r = _get(svc, f"/v1/warroom/{'A' * 43}", _cookie(a2))
    assert r.status == 404 and b"<script" not in r.body
    assert _get(svc, "/v1/warroom-assets/warroom.js").status == 503


def test_page_and_assets_with_the_gui_lane(linked):
    ui = pytest.importorskip("axoltek.warroom_ui")
    h, svc, token, a2 = linked
    r = _get(svc, f"/v1/warroom/{token}", _cookie(a2))
    assert r.status == 200 and "nonce-" in r.headers["Content-Security-Policy"]
    nonce = r.headers["Content-Security-Policy"].split("nonce-", 1)[1].split("'", 1)[0]
    assert f'nonce="{nonce}"'.encode() in r.body and b"http://" not in r.body and b"https://" not in r.body
    for name in ui.ASSET_NAMES:
        a = _get(svc, f"/v1/warroom-assets/{name}")
        assert a.status == 200 and a.headers["Cache-Control"] == svcmod.ASSET_CACHE_CONTROL
    with pytest.raises(intake.Reject):
        _get(svc, "/v1/warroom-assets/../service.py")


# ------------------------------------------------------------------------------------------ CSRF / Origin ---
def test_posts_need_csrf_and_same_origin(linked):
    h, svc, token, a2 = linked
    csrf = svc._wr_csrf(token, a2.cookie)
    path = f"/v1/warroom/{token}/note"
    r = _post(svc, path, {"text": "hello", "csrf": "0" * 64}, _cookie(a2))
    assert r.status == 403 and _json(r)["error"] == "csrf"
    r = _post(svc, path, {"text": "hello", "csrf": csrf}, _cookie(a2), origin=False)
    assert _json(r)["error"] == "csrf"
    r = _post(svc, path, {"text": "hello", "csrf": csrf}, dict(_cookie(a2), Origin="https://evil.example.com"))
    assert _json(r)["error"] == "csrf"
    r = _post(svc, path, {"text": "hello", "csrf": csrf}, dict(_cookie(a2), **{"Sec-Fetch-Site": "cross-site"}))
    assert _json(r)["error"] == "csrf"
    assert csrf != svc._wr_csrf(token, h.auth("first").cookie)          # bound to the phone's cookie
    r = _post(svc, path, {"text": "hello from the phone", "csrf": csrf}, _cookie(a2))
    assert r.status == 200 and _json(r)["ok"]
    last = wr.read_since(h.eng, h.incident_id, 0)["events"][-1]
    assert last["kind"] == "note" and last["actor"]["surface"] == "phone" and last["actor"]["name"] == "Approver B"


def test_public_base_url_origin(linked):
    h, svc, token, a2 = linked
    svc.cfg["service"]["publicBaseUrl"] = "https://axo.example.com:9443/x"
    csrf = svc._wr_csrf(token, a2.cookie)
    path = f"/v1/warroom/{token}/note"
    assert _json(_post(svc, path, {"text": "x", "csrf": csrf}, _cookie(a2)))["error"] == "csrf"
    ok = _post(svc, path, {"text": "x", "csrf": csrf}, dict(_cookie(a2), Origin="https://axo.example.com:9443"))
    assert _json(ok)["ok"]


def test_ask_and_decide_routes(linked):
    h, svc, token, a2 = linked
    csrf = svc._wr_csrf(token, a2.cookie)
    r = _post(svc, f"/v1/warroom/{token}/ask", {"question": "What happens if we wait?", "csrf": csrf}, _cookie(a2))
    assert _json(r)["ok"]
    r = _post(svc, f"/v1/warroom/{token}/decide", {"card_id": h.card_id, "decision": "go", "typed_name": "Approver B",
                                                   "device_code": a2.code(h.now), "csrf": csrf}, _cookie(a2))
    assert r.status == 409 and _json(r)["error"] == "first_missing"
    assert h.first_approval()["ok"]
    at = h.now + timedelta(seconds=80)
    svc.now_fn = lambda: at
    r = _post(svc, f"/v1/warroom/{token}/decide", {"card_id": h.card_id, "decision": "go", "typed_name": "Approver B",
                                                   "device_code": a2.code(at), "csrf": csrf}, _cookie(a2))
    assert _json(r) == {"ok": True, "result": "second_recorded"}
    assert h.verify_approvals(at).ok


def test_errors_never_echo_input(linked):
    h, svc, token, a2 = linked
    csrf = svc._wr_csrf(token, a2.cookie)
    r = _post(svc, f"/v1/warroom/{token}/decide", {"card_id": "<script>", "decision": "go", "csrf": csrf},
              _cookie(a2))
    assert b"<script>" not in r.body and set(_json(r)) == {"ok", "error", "error_key"}


# ------------------------------------------------------------------------------------------ streams ---
def test_stream_route_and_limits(linked):
    h, svc, token, a2 = linked
    path = f"/v1/warroom/{token}/stream"
    bad = _get(svc, path, dict(_cookie(a2), **{"Last-Event-ID": "INC-20260101-00000000/1"}))
    assert _json(bad)["error"] == "bad_last_event_id"
    far = _get(svc, path, dict(_cookie(a2), **{"Last-Event-ID": f"{h.incident_id}/999"}))
    assert _json(far)["error"] == "bad_last_event_id"
    s1 = _get(svc, path, _cookie(a2))
    assert isinstance(s1, svcmod.StreamResponse) and s1.headers["Content-Type"].startswith("text/event-stream")
    frames = [next(s1.frames).decode("utf-8") for _ in range(3)]
    assert frames[0].startswith("retry:") and frames[1].startswith("event: hello") and frames[2].startswith("id: ")
    s2 = _get(svc, path, _cookie(a2))
    assert isinstance(s2, svcmod.StreamResponse)
    s3 = _get(svc, path, _cookie(a2))                                    # a third stream of the same phone
    assert s3.status == 503 and _json(s3)["error"] == "busy"
    s1.close("client_gone")
    s1.close("client_gone")                                              # closing twice frees one slot only
    s4 = _get(svc, path, _cookie(a2))
    assert isinstance(s4, svcmod.StreamResponse)
    for s in (s2, s4):
        s.close()
    assert svc._stream_dev == {}
    audit = (h.eng / "alerts" / "audit.jsonl").read_text(encoding="utf-8")
    assert audit.count("warroom_stream_closed") == 3


def test_stream_stops_with_the_service(linked):
    h, svc, token, a2 = linked
    s = _get(svc, f"/v1/warroom/{token}/stream", dict(_cookie(a2), **{"Last-Event-ID": f"{h.incident_id}/"
                                                                       f"{wr.verify_thread(h.eng, h.incident_id)['head_seq']}"}))
    import axoltek.swarm.warroom as wmod
    assert next(s.frames).startswith(b"retry")
    assert next(s.frames).startswith(b"event: hello")
    svc._stop.set()
    orig = wmod.POLL_S
    try:
        rest = b"".join(s.frames)
    finally:
        s.close()
        wmod.POLL_S = orig
    assert b'"reason":"server_stop"' in rest or b'"reason":"stop"' in rest


# ------------------------------------------------------------------------------------------ heartbeats ---
def _hb(svc, kind="edr_heartbeat", host="host-01.example.com", ip="192.0.2.10", det="edr-a"):
    return svc._heartbeat({"kind": kind, "target": {"hostname": host, "ip": ip}}, "siem", {"detector": det})


def test_heartbeats_are_recorded_signed_and_bounded(h, monkeypatch):
    svc = svcmod.Service(h.eng, cfg=acfg.load(h.eng), scope={"engagementId": "DEMO-WAVED"}, now_fn=lambda: h.now)
    assert _hb(svc).status == 200
    assert _hb(svc).status == 200
    _hb(svc, kind="edge_heartbeat", host="fw-01", ip="192.0.2.1", det="Edge FW!")
    doc = json.loads(svc.heartbeats_path().read_text(encoding="utf-8"))
    assert doc["schema"] == svcmod.HEARTBEATS_SCHEMA and ad.mac_ok(h.eng, svcmod.HEARTBEATS_PREFIX, doc)
    s = {(x["kind"], x["subject"]): x for x in doc["sensors"]}
    assert s[("edr_heartbeat", "host-01.example.com")]["count"] == 2
    assert s[("edge_heartbeat", "fw-01")]["source"] == "edgefw"
    with pytest.raises(intake.Reject):
        svc._heartbeat({"kind": "edr_heartbeat", "target": {"hostname": "<bad host>"}}, "siem", {})
    with pytest.raises(intake.Reject):
        svc._heartbeat({"kind": "edr_heartbeat", "target": {}}, "siem", {})
    # tampering resets the file (audited) instead of trusting it
    doc["sensors"][0]["count"] = 999
    svc.heartbeats_path().write_text(json.dumps(doc), encoding="utf-8")
    _hb(svc)
    doc2 = json.loads(svc.heartbeats_path().read_text(encoding="utf-8"))
    assert len(doc2["sensors"]) == 1 and doc2["sensors"][0]["count"] == 1
    assert "heartbeats_reset" in (h.eng / "alerts" / "audit.jsonl").read_text(encoding="utf-8")
    monkeypatch.setattr(svcmod, "MAX_HEARTBEAT_SENSORS", 5)
    for i in range(9):
        _hb(svc, host=f"host-{i:02d}")
    assert len(json.loads(svc.heartbeats_path().read_text(encoding="utf-8"))["sensors"]) == 5


# ------------------------------------------------------------------------------------------ sweep ---
def test_sweep_syncs_the_war_room_and_expires_links(linked):
    h, svc, token, a2 = linked
    later = h.now + timedelta(seconds=wr.PHONE_LINK_TTL_S + 5)
    svc.now_fn = lambda: later
    res = svc.sweep_once()
    assert "warroom_sync" in res and res["warroom_links_expired"] == 1
    ldoc, st = wr._load_links(h.eng, h.incident_id)
    assert st == "ok" and ldoc["links"][-1]["state"] == "expired"
