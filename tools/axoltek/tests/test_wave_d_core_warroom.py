# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""M3 Wave D lane CORE: the war-room thread, index, cards, SSE stream and phone links (contract 2.1-2.5, 3.1)."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import pytest

from axoltek.swarm import fixtures_warroom as fw
from axoltek.swarm import warroom as wr
from axoltek.swarm import warroom_cards as wc

TOOLS = Path(__file__).resolve().parents[2]


@pytest.fixture()
def h(tmp_path):
    return fw.WarroomHarness(tmp_path / "eng")


def _events(h):
    r = wr.read_since(h.eng, h.incident_id, 0)
    assert r["ok"], r
    return r["events"]


def _kinds(h):
    return [e["kind"] for e in _events(h)]


# ------------------------------------------------------------------------------------------ incidents ---
def test_harness_thread_starts_intact_and_anchored(h):
    assert _kinds(h)[:3] == ["incident_opened", "detection", "card"]
    v = wr.verify_thread(h.eng, h.incident_id)
    assert v["ok"] and v["chain"] == "intact" and v["anchored"] is True and v["problem"] is None
    for e in _events(h):
        assert "prev_sha256" not in e                          # the public view drops it
    lines = wr.thread_path(h.eng, h.incident_id).read_text(encoding="utf-8").splitlines()
    for ln in lines:
        ev = json.loads(ln)
        assert wr._valid_event(ev), ev["kind"]


def test_ensure_incident_correlates_and_validates(tmp_path):
    from axoltek.swarm import fixtures_seal as fs
    e = tmp_path / "eng"
    e.mkdir()
    fs.make_demo_approvers(e, backups=0)
    a = wr.ensure_incident(e, correlation_key="user:user.one@example.com", detection_class="token_replay",
                           opened_by="D2", opened_by_kind="detector")
    assert a["ok"] and a["created"] and wr._INC.fullmatch(a["incident_id"])
    b = wr.ensure_incident(e, correlation_key="user:user.one@example.com", detection_class="device_code_phish",
                           opened_by="D3", opened_by_kind="detector")
    assert b == {"ok": True, "incident_id": a["incident_id"], "created": False}
    lst = wr.list_incidents(e)
    assert lst["ok"] and lst["incidents"][0]["detection_classes"] == ["token_replay", "device_code_phish"]
    c = wr.ensure_incident(e, correlation_key="user:other@example.com", detection_class=None, opened_by="Approver A",
                           opened_by_kind="person")
    assert c["created"] and c["incident_id"] != a["incident_id"]
    for bad in ({"correlation_key": "UPPER CASE"}, {"opened_by_kind": "ai"}, {"detection_class": "Bad Class"}):
        args = dict(correlation_key="k:1", detection_class=None, opened_by="x", opened_by_kind="person")
        args.update(bad)
        assert wr.ensure_incident(e, **args) == {"ok": False, "error": "bad_value"}
    # the index never stores the correlation key itself, only its hash
    assert "user.one@example.com" not in wr.index_path(e).read_text(encoding="utf-8")


def test_list_incidents_filters(h):
    assert [i["incident_id"] for i in wr.list_incidents(h.eng, state="open")["incidents"]] == [h.incident_id]
    assert wr.list_incidents(h.eng, state="closed")["incidents"] == []
    assert wr.close_incident(h.eng, h.incident_id, by="Approver A", confirm=True)["ok"]
    assert [i["incident_id"] for i in wr.list_incidents(h.eng, state="closed")["incidents"]] == [h.incident_id]


def test_damaged_index_reads_empty_and_refuses_writes(h):
    p = wr.index_path(h.eng)
    doc = json.loads(p.read_text(encoding="utf-8"))
    doc["incidents"][0]["state"] = "closed"                    # edited outside Axoltek
    p.write_text(json.dumps(doc), encoding="utf-8")
    assert wr.list_incidents(h.eng)["incidents"] == []
    assert wr.verify_thread(h.eng, h.incident_id)["chain"] == "changed"
    r = wr.ensure_incident(h.eng, correlation_key="k:2", detection_class=None, opened_by="x", opened_by_kind="person")
    assert r == {"ok": False, "error": "io_error"}
    assert wr.post_note(h.eng, h.incident_id, "hello", viewer=h.desktop_viewer())["ok"] is False


# ------------------------------------------------------------------------------------------ append ---
def test_append_is_idempotent_by_source_ref_and_validated(h):
    a = wr.append(h.eng, h.incident_id, "watch_alert", {"plan_id": h.plan["plan_id"], "detail_key": "wr.watch.x"},
                  actor=wr._actor(), source_ref="ww:test-1")
    assert a["ok"] or a["error"] == "bad_value"
    r1 = wr.append(h.eng, h.incident_id, "injection_suspected", {"source_id": "EV-1", "category": "override"},
                   actor=wr._actor(), source_ref="inj:EV-1")
    r2 = wr.append(h.eng, h.incident_id, "injection_suspected", {"source_id": "EV-1", "category": "override"},
                   actor=wr._actor(), source_ref="inj:EV-1")
    assert r1["ok"] and r2 == {"ok": True, "duplicate": True, "seq": r1["seq"], "event_id": r1["event_id"]}
    assert wr.append(h.eng, h.incident_id, "note", {"text": "x", "extra": 1}, actor=wr._actor())["error"] == \
        "bad_value"
    assert wr.append(h.eng, h.incident_id, "made_up_kind", {}, actor=wr._actor())["ok"] is False
    assert wr.append(h.eng, h.incident_id, "note", {"text": "x"}, actor=wr._actor(),
                     source_ref="evil:ref")["ok"] is False
    assert wr.append(h.eng, "INC-20260101-FFFFFFFF", "note", {"text": "x"}, actor=wr._actor())["ok"] is False
    assert wr.append(h.eng, "../../etc", "note", {"text": "x"}, actor=wr._actor())["ok"] is False


def test_thread_full_and_too_long(h, monkeypatch):
    monkeypatch.setattr(wr, "MAX_THREAD_LINES", len(_events(h)))
    r = wr.post_note(h.eng, h.incident_id, "one more", viewer=h.desktop_viewer())
    assert r == {"ok": False, "error": "thread_full"}
    monkeypatch.setattr(wr, "MAX_THREAD_LINES", 20000)
    monkeypatch.setattr(wr, "MAX_EVENT_BYTES", 200)
    assert wr.append(h.eng, h.incident_id, "note", {"text": "y" * 300}, actor=wr._actor())["error"] == "too_long"


def test_read_since_paginates(h):
    for i in range(5):
        assert wr.post_note(h.eng, h.incident_id, f"note {i}", viewer=h.desktop_viewer())["ok"]
    all_ = _events(h)
    page = wr.read_since(h.eng, h.incident_id, 2, limit=2)
    assert [e["seq"] for e in page["events"]] == [3, 4] and page["head_seq"] == len(all_)
    assert wr.read_since(h.eng, "INC-x", 0)["ok"] is False


# ------------------------------------------------------------------------------------------ tamper ---
def _rewrite(h, fn):
    p = wr.thread_path(h.eng, h.incident_id)
    lines = p.read_text(encoding="utf-8").splitlines()
    lines = fn(lines)
    p.write_text("".join(x + "\n" for x in lines), encoding="utf-8")
    wr._THREAD_CACHE.clear()


@pytest.mark.parametrize("how", ["edit", "delete", "reorder", "insert", "truncate"])
def test_thread_tamper_is_detected_and_posts_refused(h, how):
    assert wr.post_note(h.eng, h.incident_id, "before", viewer=h.desktop_viewer())["ok"]

    def edit(lines):
        ev = json.loads(lines[1])
        ev["data"]["severity"] = "medium" if ev["data"].get("severity") != "medium" else "high"
        lines[1] = json.dumps(ev, separators=(",", ":"))
        return lines
    ops = {"edit": edit, "delete": lambda ls: ls[:1] + ls[2:], "reorder": lambda ls: [ls[1], ls[0]] + ls[2:],
           "insert": lambda ls: ls[:2] + [ls[1]] + ls[2:], "truncate": lambda ls: ls[:-1]}
    _rewrite(h, ops[how])
    v = wr.verify_thread(h.eng, h.incident_id)
    assert v["chain"] == "changed"
    assert wr.post_note(h.eng, h.incident_id, "after", viewer=h.desktop_viewer()) == \
        {"ok": False, "error": "thread_damaged"}
    st = wr.state(h.eng, h.incident_id, viewer=h.desktop_viewer())
    assert st["chain"] == "changed" and st["can_post"] is False


def test_rewind_to_an_old_consistent_copy_is_detected(h):
    p = wr.thread_path(h.eng, h.incident_id)
    old = p.read_text(encoding="utf-8")
    assert wr.post_note(h.eng, h.incident_id, "new", viewer=h.desktop_viewer())["ok"]
    p.write_text(old, encoding="utf-8")                          # a valid chain, but shorter than the index head
    wr._THREAD_CACHE.clear()
    assert wr.verify_thread(h.eng, h.incident_id)["chain"] == "changed"


def test_rewind_of_thread_and_index_is_caught_by_the_anchor(h):
    p, ip = wr.thread_path(h.eng, h.incident_id), wr.index_path(h.eng)
    old_t, old_i = p.read_text(encoding="utf-8"), ip.read_text(encoding="utf-8")
    assert wr.close_incident(h.eng, h.incident_id, by="Approver A", confirm=True)["ok"]   # anchors the head
    p.write_text(old_t, encoding="utf-8")
    ip.write_text(old_i, encoding="utf-8")
    wr._THREAD_CACHE.clear()
    v = wr.verify_thread(h.eng, h.incident_id)
    assert v["chain"] == "changed" or v["anchored"] is False


# ------------------------------------------------------------------------------------------ notes ---
def test_notes_are_cleaned_limited_and_rate_limited(h):
    v = h.desktop_viewer()
    assert wr.post_note(h.eng, h.incident_id, "   ", viewer=v) == {"ok": False, "error": "empty"}
    assert wr.post_note(h.eng, h.incident_id, "x" * 1001, viewer=v) == {"ok": False, "error": "too_long"}
    assert wr.post_note(h.eng, h.incident_id, "hi", viewer=wr.Viewer("desktop-gui", "x", None, None, "en")) == \
        {"ok": False, "error": "not_participant"}
    assert wr.post_note(h.eng, h.incident_id, "hi", viewer="desktop")["error"] == "not_participant"
    r = wr.post_note(h.eng, h.incident_id, "pw: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl ‮!",
                     viewer=v)
    assert r["ok"]
    text = _events(h)[-1]["data"]["text"]
    assert "eyJhbGci" not in text and "‮" not in text
    ok = 1
    for i in range(12):
        if wr.post_note(h.eng, h.incident_id, f"n{i}", viewer=v).get("ok"):
            ok += 1
    assert ok == 10                                              # 10 per minute per person
    assert wr.post_note(h.eng, h.incident_id, "again", viewer=v) == {"ok": False, "error": "rate_limited"}


def test_clean_text_masks_secrets_and_hidden_characters():
    for raw in fw.HOSTILE_TEXTS:
        out = wr.clean_text(raw, 500)
        assert "‮" not in out and "​" not in out
        assert "EXAMPLE000000042" not in out and "JBSWY3DPEHPK3PXP" not in out and "eyJzdWIi" not in out
    assert wr.clean_text(None, 10) == "" and wr.clean_text("abc", 0) == "" and len(wr.clean_text("a" * 50, 10)) == 10


# ------------------------------------------------------------------------------------------ cards ---
def test_card_versions_and_refresh(h):
    c1 = wr.latest_card(h.eng, h.incident_id, h.card_id)
    assert c1["version"] == 1 and wr.list_card_ids(h.eng, h.incident_id) == [h.card_id]
    assert h.first_approval()["ok"]
    wr.sync_sources(h.eng, h.incident_id)
    c2 = wr.latest_card(h.eng, h.incident_id, h.card_id)
    assert c2["version"] == 2 and c2["state"] == "waiting_second" and c2["card_sha256"] == c1["card_sha256"]
    assert [x["name"] for x in c2["approvals"]["have"]] == ["Approver A"]
    kinds = _kinds(h)
    assert "approval_recorded" in kinds and kinds.count("card") == 2
    # a second sync changes nothing
    n = len(_events(h))
    wr.sync_sources(h.eng, h.incident_id)
    assert len(_events(h)) == n


def test_tampered_card_file_is_ignored(h):
    p = wr.cards_dir(h.eng, h.incident_id) / f"{h.card_id}.json"
    doc = json.loads(p.read_text(encoding="utf-8"))
    doc["verbs"] = ["entra.disable_user"] * 3
    p.write_text(json.dumps(doc), encoding="utf-8")
    assert wr.latest_card(h.eng, h.incident_id, h.card_id) is None


def test_detection_update_does_not_duplicate(h):
    f = dict(h.finding)
    f["independent_sources"] = 3
    f["last_seen"] = "2026-01-01T00:05:00Z"
    r = wr.post_detection(h.eng, h.incident_id, f, plan_id=h.plan["plan_id"])
    assert r["ok"]
    r2 = wr.post_detection(h.eng, h.incident_id, f, plan_id=h.plan["plan_id"])
    kinds = _kinds(h)
    assert kinds.count("detection") == 1 and kinds.count("detection_update") == 1 and r2["ok"]
    latest = wr.latest_detection(h.eng, h.incident_id)
    assert latest["finding_id"] == fw.DEMO_FINDING_ID and latest["independent_sources"] == 3


def test_plan_refused_and_advice_cards(h):
    f = fw.demo_finding(detection_class="token_replay", finding_id="DF-0000c001",
                        targets={"user": "user.two@example.com"})
    r = wr.post_detection(h.eng, h.incident_id, f, plan_id=None,
                          plan_error={"error": "connector_missing", "field": "edge"})
    assert r["ok"] and r["card_id"]
    assert "plan_refused" in _kinds(h)
    assert wr.latest_card(h.eng, h.incident_id, r["card_id"])["state"] == "watching"
    adv = fw.demo_finding(detection_class="tenant_trust_change", finding_id="DF-0000c002", detector="D6",
                          advice_only=True)
    r = wr.post_detection(h.eng, h.incident_id, adv, plan_id=None)
    assert wr.latest_card(h.eng, h.incident_id, r["card_id"])["kind"] == "advice"
    assert wr.post_detection(h.eng, h.incident_id, {"finding_id": "x"}, plan_id=None) == \
        {"ok": False, "error": "bad_value"}


def test_assets_view_and_state(h):
    a = wr.assets_view(h.eng, h.incident_id)
    assert a["ok"] and {x["asset_class"] for x in a["assets"]} >= {"user_account", "axoltek"}
    for x in a["assets"]:
        assert x["label_key"] in wc.MESSAGE_KEYS and x["why_key"] in wc.MESSAGE_KEYS
    s = wr.state(h.eng, h.incident_id, viewer=h.desktop_viewer())
    assert s["ok"] and s["chain"] == "intact" and s["can_post"] and not s["can_decide"]
    assert s["cards"][0]["rendered"]["what_go_does"]
    assert s["ai"] == {"qa": False, "enrich": False, "deep_reasoner": None, "fast_triage": None}
    assert wr.state(h.eng, h.incident_id, viewer=h.phone_viewer())["can_decide"] is True
    assert wr.state(h.eng, "INC-20260101-00000000", viewer=h.desktop_viewer()) == {"ok": False, "error": "not_found"}


# ------------------------------------------------------------------------------------------ SSE ---
def test_parse_last_event_id(h):
    assert wr.parse_last_event_id(None, h.incident_id) == 0
    assert wr.parse_last_event_id("", h.incident_id) == 0
    assert wr.parse_last_event_id(f"{h.incident_id}/7", h.incident_id) == 7
    for bad in ("INC-20260101-00000000/3", f"{h.incident_id}/-1", f"{h.incident_id}/x", "../../3",
                f"{h.incident_id}/1/2", 5):
        with pytest.raises(wr.BadLastEventId):
            wr.parse_last_event_id(bad, h.incident_id)


def test_sse_frame_is_one_line_and_inert():
    fr = wr.sse_frame("wr", {"t": "</script><img onerror=x>\n &"}, event_id="INC-1/2\nevil: x")
    text = fr.decode("utf-8")
    assert text.endswith("\n\n") and text.count("\n") == 4
    assert "<" not in text and ">" not in text and "&" not in text.split("data: ", 1)[1]
    assert "evil" not in text.split("\n")[0] or ":" not in text.split("\n")[0][4:]
    assert wr.sse_comment("hb\nevent: x").decode("utf-8").count("\n") == 2


class _Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


def _frames(gen, n):
    out = []
    for _ in range(n):
        try:
            out.append(next(gen).decode("utf-8"))
        except StopIteration:
            break
    return out


def test_stream_replays_then_lives_then_heartbeats(h):
    clk = _Clock()
    state = {"why": None}
    g = wr.stream(h.eng, h.incident_id, after_seq=1, viewer=h.desktop_viewer(), alive=lambda: state["why"],
                  clock=clk, sleep=clk.sleep, heartbeat_s=15.0, poll_s=1.0, max_s=3600)
    head = len(_events(h))
    first = _frames(g, 2 + head - 1)
    assert first[0] == "retry: 3000\n\n" and first[1].startswith("event: hello")
    ids = [ln.split("id: ", 1)[1].split("\n", 1)[0] for ln in first[2:]]
    assert ids == [f"{h.incident_id}/{s}" for s in range(2, head + 1)]
    assert wr.post_note(h.eng, h.incident_id, "live one", viewer=h.desktop_viewer())["ok"]
    live = _frames(g, 1)[0]
    while "live one" not in live:                               # sync may add M2 records (run, approval) first
        live = _frames(g, 1)[0]
    seen = [live]
    while not seen[-1].startswith(": hb "):
        seen += _frames(g, 1)
        assert len(seen) < 50
    assert clk.t >= 15.0 and all(not s.startswith(": hb ") for s in seen[:-1])
    ids = [int(s.split("/", 1)[1].split("\n", 1)[0]) for s in seen if s.startswith("id: ")]
    assert ids == sorted(ids) and len(set(ids)) == len(ids)       # gap-free, in order, once
    state["why"] = "device_revoked"
    bye = _frames(g, 2)
    assert bye == ['event: bye\ndata: {"reason":"device_revoked"}\n\n']


def test_stream_ends_on_tamper_and_max_time(h):
    clk = _Clock()
    g = wr.stream(h.eng, h.incident_id, after_seq=10 ** 6, viewer=h.desktop_viewer(), alive=lambda: None,
                  clock=clk, sleep=clk.sleep)
    _frames(g, 2)
    _rewrite(h, lambda ls: ls[:-1])
    out = _frames(g, 3)
    assert out[0].startswith("event: integrity") and '"reason":"thread_damaged"' in out[1]
    clk2 = _Clock()
    g2 = wr.stream(h.eng, h.incident_id, after_seq=0, viewer=h.desktop_viewer(), alive=lambda: None,
                   clock=clk2, sleep=clk2.sleep)
    out = _frames(g2, 3)
    assert out[1].startswith("event: hello") and '"chain":"changed"' in out[1]
    assert out[2].startswith("event: integrity")


def test_stream_max_time(h):
    clk = _Clock()
    g = wr.stream(h.eng, h.incident_id, after_seq=10 ** 6, viewer=h.desktop_viewer(), alive=lambda: None,
                  clock=clk, sleep=clk.sleep, max_s=5)
    out = _frames(g, 50)
    assert out[-1] == 'event: bye\ndata: {"reason":"max_time"}\n\n'


def test_alive_exception_means_stop(h):
    clk = _Clock()

    def boom():
        raise RuntimeError("x")
    g = wr.stream(h.eng, h.incident_id, after_seq=10 ** 6, viewer=h.desktop_viewer(), alive=boom,
                  clock=clk, sleep=clk.sleep)
    assert _frames(g, 5)[-1] == 'event: bye\ndata: {"reason":"stop"}\n\n'


# ------------------------------------------------------------------------------------------ phone links ---
def test_phone_link_flow(h, monkeypatch):
    res, token, box = h.phone_link(monkeypatch)
    assert res["ok"] and token and res["channel_kind"]
    person, msg = box.sent[0]
    assert msg["event_class"] == "warroom_invite" and set(msg) == {"engagement", "severity", "event_class",
                                                                   "package_id", "link"}
    assert token not in wr.links_path(h.eng, h.incident_id).read_text(encoding="utf-8")   # only its hash is kept
    a2, a1 = h.auth("second"), h.auth("first")
    assert wr.phone_access(h.eng, token, None) == (None, "no_cookie")
    assert wr.phone_access(h.eng, token, a2.cookie, gui_session=True) == (None, "gui_session")
    assert wr.phone_access(h.eng, token, a1.cookie) == (None, "wrong_approver")
    assert wr.phone_access(h.eng, "x" * 43, a2.cookie) == (None, "not_found")
    assert wr.phone_access(h.eng, "short", a2.cookie) == (None, "not_found")
    acc, why = wr.phone_access(h.eng, token, a2.cookie)
    assert why is None and acc.approver_id == "approver-second" and acc.name == "Approver B"
    alive = wr.phone_alive(h.eng, acc)
    assert alive() is None
    # expiry
    late = h.now + timedelta(seconds=wr.PHONE_LINK_TTL_S + 1)
    assert wr.phone_access(h.eng, token, a2.cookie, now=late) == (None, "expired")
    assert wr.revoke_links(h.eng, reason="expired", now=late)["revoked"] == 1
    # a fresh link, then revoked by device
    res, token2, _b = h.phone_link(monkeypatch)
    acc2, _w = wr.phone_access(h.eng, token2, a2.cookie)
    alive2 = wr.phone_alive(h.eng, acc2)
    assert wr.revoke_links(h.eng, reason="device_revoked", device_id=a2.device_id)["revoked"] == 1
    assert alive2() == "device_revoked"                         # the reason, not just "link revoked"
    assert wr.phone_access(h.eng, token2, a2.cookie) == (None, "link_revoked")


def test_phone_link_refusals(h, monkeypatch):
    from axoltek.swarm import approver_devices as ad
    box = fw.PhoneOutbox(ok=False)
    res, tok, _b = h.phone_link(monkeypatch, outbox=box)
    assert res == {"ok": False, "error": "channel_missing"} and tok is not None
    assert wr.phone_access(h.eng, tok, h.auth("second").cookie)[1] == "link_revoked"     # never usable
    assert wr.issue_phone_link(h.eng, h.incident_id, "approver-second", by="x")["error"] == "not_real_name"
    assert wr.issue_phone_link(h.eng, h.incident_id, "nobody", by="Approver A")["error"] == "not_found"
    assert wr.issue_phone_link(h.eng, "INC-20260101-00000000", "approver-second", by="Approver A")["error"] == \
        "not_found"
    monkeypatch.setattr(ad, "DEFAULT_SENDER_FACTORY", fw.PhoneOutbox().factory)
    for _ in range(wr.MAX_LINKS_PER_INCIDENT):
        assert wr.issue_phone_link(h.eng, h.incident_id, "approver-second", by="Approver A")["ok"]
    assert wr.issue_phone_link(h.eng, h.incident_id, "approver-second", by="Approver A")["error"] == \
        "too_many_links"


def test_phone_link_first_device_binding(h, monkeypatch):
    _r, token, _b = h.phone_link(monkeypatch)
    a2 = h.auth("second")
    assert wr.phone_access(h.eng, token, a2.cookie)[0] is not None
    ldoc, st = wr._load_links(h.eng, h.incident_id)
    assert st == "ok" and ldoc["links"][-1]["first_device_id"] == a2.device_id
    ldoc["links"][-1]["first_device_id"] = "DEV-0000FFFF"              # as if another phone opened it first
    wr._save_links(h.eng, h.incident_id, ldoc)
    assert wr.phone_access(h.eng, token, a2.cookie) == (None, "wrong_device")


def test_device_revocation_ends_access(h, monkeypatch):
    from axoltek.swarm import approver_devices as ad
    _r, token, _b = h.phone_link(monkeypatch)
    a2 = h.auth("second")
    acc, _w = wr.phone_access(h.eng, token, a2.cookie)
    alive = wr.phone_alive(h.eng, acc)
    assert ad.revoke_device(h.eng, "approver-second", a2.device_id, by="Approver A", confirm=True).get("ok")
    assert alive() in ("device_revoked", "link_revoked")
    assert wr.phone_access(h.eng, token, a2.cookie)[1] in ("device_revoked", "link_revoked")


def test_close_incident(h, monkeypatch):
    _r, token, _b = h.phone_link(monkeypatch)
    assert wr.close_incident(h.eng, h.incident_id, by="Approver A", confirm=False) == \
        {"ok": False, "error": "confirm_required"}
    assert wr.close_incident(h.eng, h.incident_id, by="nobody", confirm=True)["error"] == "not_real_name"
    assert wr.close_incident(h.eng, h.incident_id, by="Approver A", confirm=True) == {"ok": True}
    assert wr.close_incident(h.eng, h.incident_id, by="Approver A", confirm=True)["error"] == "incident_closed"
    assert _kinds(h)[-1] == "incident_closed"
    assert wr.phone_access(h.eng, token, h.auth("second").cookie)[1] == "incident_closed"
    assert wr.post_note(h.eng, h.incident_id, "late", viewer=h.desktop_viewer())["error"] == "incident_closed"
    assert wr.verify_thread(h.eng, h.incident_id)["chain"] == "intact"


def test_close_refused_while_a_plan_runs(h, monkeypatch):
    from axoltek.swarm import live_executor as le
    real = le.get_plan

    def running(eng, pid, now=None):
        r = dict(real(eng, pid, now=now))
        r["state"] = "running"
        return r
    monkeypatch.setattr(le, "get_plan", running)
    assert wr.close_incident(h.eng, h.incident_id, by="Approver A", confirm=True) == \
        {"ok": False, "error": "plan_running"}


# ------------------------------------------------------------------------------------------ locking ---
_WORKER = r"""
import sys
sys.path.insert(0, {tools!r})
from axoltek.swarm import warroom as wr
v = wr.Viewer(surface="desktop-gui", name="Approver A", approver_id=None, device_id=None, lang="en")
ok = 0
for i in range(8):
    r = wr.append({eng!r}, {inc!r}, "note", {{"text": "p{tag}-" + str(i)}},
                  actor=wr._actor("person", name="Approver A", surface="desktop-gui"))
    ok += 1 if r.get("ok") else 0
print(ok)
"""


def test_two_processes_appending_keep_one_chain(h, tmp_path):
    procs = []
    for tag in ("a", "b"):
        script = tmp_path / f"w{tag}.py"
        script.write_text(_WORKER.format(tools=str(TOOLS), eng=str(h.eng), inc=h.incident_id, tag=tag),
                          encoding="utf-8")
        procs.append(subprocess.Popen([sys.executable, "-I", str(script)], stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, cwd=str(tmp_path)))
    outs = [p.communicate(timeout=120) for p in procs]
    assert all(p.returncode == 0 for p in procs), [o[1][-400:] for o in outs]
    assert sum(int(o[0].strip() or 0) for o in outs) == 16
    wr._THREAD_CACHE.clear()
    evs = _events(h)
    assert [e["seq"] for e in evs] == list(range(1, len(evs) + 1))
    notes = [e["data"]["text"] for e in evs if e["kind"] == "note"]
    assert len(notes) == 16 and len(set(notes)) == 16
    assert wr.verify_thread(h.eng, h.incident_id)["chain"] == "intact"


def test_writes_under_the_agent_write_guard_use_the_exemption(h):
    from axoltek.trust import sandbox
    with sandbox.agent_write_guard(h.eng):
        r = wr.append(h.eng, h.incident_id, "note", {"text": "inside the guard"},
                      actor=wr._actor("person", name="Approver A", surface="desktop-gui"))
        assert r["ok"], r
        p = wr.thread_path(h.eng, h.incident_id)
        with pytest.raises(sandbox.ControlFileWriteDenied):
            with open(p, "ab") as fh:                     # a direct write by any other code is still refused
                fh.write(b"x\n")
    assert wr.verify_thread(h.eng, h.incident_id)["chain"] == "intact"


def test_guard_exemptions_are_folder_and_module_bound(tmp_path):
    from axoltek.trust import sandbox
    good = tmp_path / "swarm" / "incidents" / "INC-20260101-0000ABCD" / "thread.jsonl"
    good.parent.mkdir(parents=True)
    good.write_text("", encoding="utf-8")
    with pytest.raises(sandbox.ControlFileWriteDenied):
        sandbox.guarded_writer(good, writer="me")          # this test module is not the war room
    assert sandbox._guarded_name_ok(good, "thread.jsonl")
    assert not sandbox._guarded_name_ok(tmp_path / "swarm" / "thread.jsonl", "thread.jsonl")
    assert not sandbox._guarded_name_ok(tmp_path / "swarm" / "incidents" / "x" / "thread.jsonl", "thread.jsonl")
    card = tmp_path / "swarm" / "incidents" / "INC-20260101-0000ABCD" / "cards" / "WC-0000abcd.v2.json"
    assert sandbox._guarded_name_ok(card, "wc-0000abcd.v2.json")
    assert not sandbox._guarded_name_ok(tmp_path / "swarm" / "cards" / "WC-0000abcd.json", "wc-0000abcd.json")
    assert sandbox.is_protected_control_path(tmp_path / "swarm" / "detect" / "anything.txt")
    assert sandbox.is_protected_control_path(tmp_path / "x" / "warroom-ai.json")
    assert sandbox.is_protected_control_path(sandbox._REPO_ROOT / "data" / "warroom" / "card-templates.json")
