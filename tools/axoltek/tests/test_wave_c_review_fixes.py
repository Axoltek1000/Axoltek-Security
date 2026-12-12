# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Regression tests for the Milestone 2 (Wave C) red-team and review findings.

R1 forged block entries, R2 device-code lockout, R3 identity removal, R4 secrets re-entry on rebinding, R5
anchored mode / seal / device state, R6 extra SSRF ranges, V1 plans from signed alerts, V2 slow EDR isolation,
V3 first-approval pre-check and ``waiting_second``, V4 "who uses it", V5 watch end after undo / block expiry,
V6 connector CA, V8 ``apply --plan``, V10 seal mode.

Everything runs against the offline fake estate in temporary folders (RFC 5737 / example.com values only)."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from axoltek.alerting import vault_bridge as vb
from axoltek.alerting.connectors import http_pinned
from axoltek.swarm import approver_devices as ad
from axoltek.swarm import cosign, execution, hitl_queue
from axoltek.swarm import fixtures_live as fl
from axoltek.swarm import live_executor as le
from axoltek.swarm import session_seal as ss

NOW = datetime.now(timezone.utc).replace(microsecond=0)
A_ID, B_ID = "approver-first", "approver-second"


@pytest.fixture()
def h(tmp_path):
    return fl.LiveHarness(tmp_path / "eng", now=NOW)


@pytest.fixture()
def notes(monkeypatch):
    sent = []
    monkeypatch.setattr(le, "NOTIFY_HOOK", lambda eng, cls, ref: sent.append((cls, ref)) or True)
    return sent


def _auth(h, aid):
    return h.demo["authenticators"][aid]


def _changes(tr, rn):
    return fl.change_count(tr, rn)


# ------------------------------------------------------------------------------- R1 forged blocks ---
def _block_run(h, ttl=15):
    r = h.propose("external_attack_source", ttl_minutes=ttl)
    res, _tr, _rn, est = h.run(r)
    assert res["outcome"] == "verified_success" and est.alias == [fl.BLOCK_IP]
    return r, est


def test_legitimate_block_still_expires(h, notes):
    _r, est = _block_run(h)
    tr, rn, _ = fl.mock_pair(est)
    out = le.expire_due(h.eng, transport=tr, runner=rn, now=NOW + timedelta(minutes=16))
    assert out["expired"] == 1 and out["needs_people"] == 0 and est.alias == []


def test_hand_edited_block_file_is_damaged_and_never_acted_on(h, notes):
    _r, est = _block_run(h)
    p = le.blocks_path(h.eng)
    doc = json.loads(p.read_text(encoding="utf-8"))
    forged = dict(doc["blocks"][0], verb="entra.disable_user", params={"user": fl.USER},
                  block_id="BLK-" + "f" * 8, expires_at=(NOW - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    doc["blocks"].append(forged)                          # MAC not updated: the file no longer verifies
    p.write_text(json.dumps(doc), encoding="utf-8")
    tr, rn, _ = fl.mock_pair(est)
    out = le.expire_due(h.eng, transport=tr, runner=rn, now=NOW + timedelta(minutes=16))
    assert out["ok"] is False and out.get("error") == "damaged"
    assert tr.calls == [] and rn.calls == [] and est.alias == [fl.BLOCK_IP]
    assert le.watchlist(h.eng)["damaged"] is True
    # the watch keeps reading (read-only) but nothing is changed from a damaged block list
    le.watch_tick(h.eng, transport=tr, runner=rn, now=NOW + timedelta(minutes=2))
    assert _changes(tr, rn) == 0 and est.alias == [fl.BLOCK_IP]


def test_signed_block_not_backed_by_a_verified_run_needs_people(h, notes):
    """Even a correctly signed entry is only acted on when the run chain proves a verified step with the same
    verb, connector and settings."""
    _r, est = _block_run(h, ttl=60)
    doc = le._load_blocks(h.eng)
    exp = (NOW - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    real = dict(doc["blocks"][0])
    doc["blocks"] = [
        dict(real, run_id="LR-00000000", block_id="BLK-aaaaaaaa", expires_at=exp),                 # no such run
        dict(real, block_id="BLK-bbbbbbbb", verb="entra.disable_user", params={"user": fl.USER},  # not a block verb
             expires_at=exp),
        dict(real, block_id="BLK-cccccccc", params=dict(real["params"], ip="198.51.100.99"), expires_at=exp),
    ]
    le._save_blocks(h.eng, doc)
    tr, rn, _ = fl.mock_pair(est)
    out = le.expire_due(h.eng, transport=tr, runner=rn, now=NOW)
    assert out["expired"] == 0 and out["needs_people"] == 3
    assert _changes(tr, rn) == 0 and est.alias == [fl.BLOCK_IP]
    states = {b["block_id"]: b["state"] for b in le.watchlist(h.eng)["blocks"]}
    assert set(states.values()) == {"expiry_needs_people"}


# ------------------------------------------------------------------------------- R2 code lockout ---
def test_wrong_codes_lock_then_phone_unlocks(h):
    t = NOW + timedelta(minutes=5)
    good = _auth(h, A_ID).code(t)
    wrong = "000000" if good != "000000" else "111111"
    for k in range(ad.CODE_FAILS_LOCK):
        assert ad.verify_code(h.eng, A_ID, wrong, purpose="seal:x", bind="b", now=t + timedelta(seconds=k)) is None
    assert ad.code_locked(h.eng, A_ID, now=t + timedelta(seconds=10))
    # a correct code is refused while locked (desktop and phone alike)
    t2 = t + timedelta(seconds=40)
    assert ad.verify_code(h.eng, A_ID, _auth(h, A_ID).code(t2), purpose="seal:x", bind="b", now=t2) is None
    # after the pause a correct code works again
    t3 = t + timedelta(seconds=ad.CODE_LOCK_S + 60)
    assert ad.verify_code(h.eng, A_ID, _auth(h, A_ID).code(t3), purpose="seal:x", bind="b", now=t3) is not None
    # ten wrong codes: only the phone (device cookie) unlocks
    t4 = t3 + timedelta(minutes=1)
    for k in range(ad.CODE_FAILS_HARD):
        at = t4 + timedelta(seconds=ad.CODE_LOCK_S * (k // ad.CODE_FAILS_LOCK) + k + 1)
        ad.verify_code(h.eng, A_ID, wrong, purpose="seal:x", bind="b", now=at)
    t5 = t4 + timedelta(seconds=ad.CODE_LOCK_S * 4)          # past the longer pause after ten wrong codes
    assert ad.verify_code(h.eng, A_ID, _auth(h, A_ID).code(t5), purpose="seal:x", bind="b", now=t5) is None
    assert ad.code_locked(h.eng, A_ID, now=t5) and not ad.code_locked(h.eng, A_ID, phone=True, now=t5)
    t6 = t5 + timedelta(seconds=40)
    a = _auth(h, A_ID)
    assert ad.verify_code(h.eng, A_ID, a.code(t6), purpose="seal:x", bind="b", device_cookie=a.cookie,
                          now=t6) is not None
    t7 = t6 + timedelta(seconds=40)
    assert ad.verify_code(h.eng, A_ID, a.code(t7), purpose="seal:x", bind="b", now=t7) is not None


# ------------------------------------------------------------------------------ R3 identity removal ---
def test_removing_a_name_refused_while_in_a_war_room(h):
    before = ad.approver_identities(h.eng, A_ID)
    assert ad.set_identities(h.eng, A_ID, before + ["a.user@example.com"], by="Approver B", now=NOW)["ok"]
    res = ad.set_identities(h.eng, A_ID, [], by="Approver B", confirm=True, now=NOW)
    assert res == {"ok": False, "error": "approver_busy"}           # A sits in the demo's active war room
    assert "a.user@example.com" in ad.blast_identities(h.eng, A_ID, now=NOW)


# ----------------------------------------------------------------------- R4 rebinding needs secrets ---
def test_changing_where_a_secret_goes_needs_the_secret_again(h):
    cid = h.connectors["opnsense"]
    cfg = vb.connector_config(h.eng, cid)
    settings = dict(cfg.settings, base_url="https://fw2.example.com")
    res = vb.save_connector(h.eng, connector_id=cid, kind="opnsense", label="Demo opnsense", settings=settings,
                            secrets={}, by="Approver A", confirm=True, now=NOW)
    assert res["ok"] is False and res["error"] == "secrets_again"
    assert vb.connector_config(h.eng, cid).settings["base_url"] == "https://fw.example.com"
    # the label alone may change without the secrets
    same = vb.save_connector(h.eng, connector_id=cid, kind="opnsense", label="Edge firewall",
                             settings=dict(cfg.settings), secrets={}, by="Approver A", confirm=True, now=NOW)
    assert same["ok"], same
    # with every secret typed again the new address is accepted
    ok = vb.save_connector(h.eng, connector_id=cid, kind="opnsense", label="Edge firewall", settings=settings,
                           secrets={"api_key": "test-secret-not-real-0104", "api_secret": "test-secret-not-real-0105"},
                           by="Approver A", confirm=True, now=NOW)
    assert ok["ok"], ok


# ------------------------------------------------------------------------- R5 anchored state files ---
def test_old_live_mode_file_put_back_reads_as_dry_run(h):
    assert ss.current_mode(h.eng) == "live"
    p = ss.mode_path(h.eng)
    old = p.read_bytes()
    assert ss.set_engagement_mode(h.eng, mode="dry_run", by="Approver A", typed_confirmation="", confirm=True,
                                  now=NOW)["ok"]
    p.write_bytes(old)
    assert ss.current_mode(h.eng) == "dry_run"


def test_closed_war_room_file_put_back_stays_closed(h):
    p = ss.seal_path(h.eng, h.incident_id)
    old = p.read_bytes()
    assert ss.check(h.eng, h.seal_id, now=NOW).ok
    assert ss.revoke(h.eng, h.seal_id, by="Approver A", reason="closed", now=NOW)["ok"]
    p.write_bytes(old)
    assert not ss.check(h.eng, h.seal_id, now=NOW).ok


def test_removed_device_file_put_back_stays_removed(h):
    a = _auth(h, A_ID)
    p = ad.devices_path(h.eng)
    old = p.read_bytes()
    assert ad.device_active(h.eng, A_ID, a.device_id)
    assert ad.revoke_device(h.eng, A_ID, a.device_id, by="Approver B", confirm=True, now=NOW)["ok"]
    p.write_bytes(old)
    assert not ad.device_active(h.eng, A_ID, a.device_id)
    t = NOW + timedelta(minutes=2)
    assert ad.verify_code(h.eng, A_ID, a.code(t), purpose="seal:x", bind="b", now=t) is None


# ---------------------------------------------------------------------------------- R6 SSRF ranges ---
@pytest.mark.parametrize("ip", ["168.63.129.16", "198.18.0.1", "2002:c000:20a::1", "2001:0:4136:e378::1",
                                "::c000:20a", "fec0::1", "64:ff9b::c000:20a"])
def test_connector_refuses_cloud_service_and_embedded_ipv4_addresses(ip):
    with pytest.raises(http_pinned.SsrfRefused):
        http_pinned.vet_host("fw.example.com", 443, allowed_hosts=["fw.example.com"], resolver=lambda _h: [ip])
    if ":" not in ip:
        with pytest.raises(http_pinned.SsrfRefused):
            http_pinned.vet_host(ip, 443, allowed_hosts=[ip])


def test_connector_still_accepts_a_public_address():
    ep = http_pinned.vet_host("fw.example.com", 443, allowed_hosts=["fw.example.com"],
                              resolver=lambda _h: ["203.0.113.7"])
    assert ep.pinned_ips == ("203.0.113.7",)


# ------------------------------------------------------------------------- V1 plans from signed alerts ---
def _alert(eng, ev_id, source, kind, *, ip=None, user=None, at=None, origin=""):
    d = eng / "alerts"
    d.mkdir(parents=True, exist_ok=True)
    when = at or NOW
    ev = {"schema": "x", "id": ev_id, "channel": "siem", "received_at": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
          "source": source, "type": kind, "severity": "high", "src_ip": ip or "", "decoy_id": "",
          "target": None, "origin": origin, "event_class": "siem_alert",
          "containment": {"params": {"user": user}} if user else None}
    with open(d / f"events-{when.strftime('%Y%m%d')}.jsonl", "a", encoding="utf-8") as fh:
        fh.write(json.dumps(ev) + "\n")


def _scope_detectors(eng, names):
    p = eng / "scope.json"
    doc = json.loads(p.read_text(encoding="utf-8"))
    doc["containmentSignalSources"] = list(names)
    p.write_text(json.dumps(doc), encoding="utf-8")


def test_two_independent_detectors_make_one_plan(h):
    _scope_detectors(h.eng, ["siem-one", "edr-two"])
    _alert(h.eng, "EVT-0000AAA1", "siem-one", "external_attack_source", ip=fl.BLOCK_IP)
    one = le.propose_from_alerts(h.eng, run_id="alert-service", now=NOW)
    assert one["ok"] and one["proposed"] == []                      # one detector is never enough
    _alert(h.eng, "EVT-0000AAA2", "edr-two", "external_attack_source", ip=fl.BLOCK_IP)
    two = le.propose_from_alerts(h.eng, run_id="alert-service", now=NOW)
    assert len(two["proposed"]) == 1, two
    plan = le.get_plan(h.eng, two["proposed"][0])["plan"]
    assert set(plan["source_event_ids"]) == {"EVT-0000AAA1", "EVT-0000AAA2"}
    assert plan["steps"][0]["params"]["ip"] == fl.BLOCK_IP
    # the same alerts never start a second plan
    assert le.propose_from_alerts(h.eng, run_id="alert-service", now=NOW)["proposed"] == []


def test_alerts_that_do_not_qualify_make_no_plan(h):
    _scope_detectors(h.eng, ["siem-one", "edr-two"])
    _alert(h.eng, "EVT-0000BBB1", "siem-one", "external_attack_source", ip=fl.BLOCK_IP)
    _alert(h.eng, "EVT-0000BBB2", "siem-one", "external_attack_source", ip=fl.BLOCK_IP)   # same detector twice
    _alert(h.eng, "EVT-0000BBB3", "unknown-tool", "external_attack_source", ip=fl.BLOCK_IP)  # not on the list
    _alert(h.eng, "EVT-0000BBB4", "edr-two", "external_attack_source", ip=fl.BLOCK_IP,
           at=NOW - timedelta(hours=30))                                                    # too old
    _alert(h.eng, "EVT-0000BBB5", "edr-two", "not_a_playbook", ip=fl.BLOCK_IP)              # unknown kind
    _alert(h.eng, "EVT-0000BBB6", "edr-two", "external_attack_source", ip="198.51.100.200")  # other target
    out = le.propose_from_alerts(h.eng, run_id="alert-service", now=NOW)
    assert out["proposed"] == [] and le.list_plans(h.eng)["plans"] == []


# ------------------------------------------------------------------------- V2 slow EDR isolation ---
def test_pending_isolation_is_checked_again_until_confirmed(h, monkeypatch):
    est = fl.FakeEstate(NOW)
    est.action_status = "Pending"
    sleeps = []

    def fake_sleep(s):
        sleeps.append(s)
        for a in est.actions.values():
            a["status"] = "Succeeded"

    monkeypatch.setattr(le, "SLEEP", fake_sleep)
    r = h.propose("edr_heartbeat_lost")
    res, tr, rn, est = h.run(r, estate=est)
    assert res["outcome"] == "verified_success", res
    assert len(sleeps) >= 1
    assert "defender.unisolate" not in est.change_log


def test_isolation_never_confirmed_is_not_undone_on_its_own(h, monkeypatch):
    est = fl.FakeEstate(NOW)
    est.action_status = "Pending"
    sleeps = []
    monkeypatch.setattr(le, "SLEEP", lambda s: sleeps.append(s))
    r = h.propose("edr_heartbeat_lost")
    res, tr, rn, est = h.run(r, estate=est)
    total, gap = le.VERIFY_WAIT["defender"]
    assert len(sleeps) == total // gap
    assert res["outcome"] != "verified_success"
    assert est.change_log == ["defender.isolate"]                    # no unisolate, no fallback ran on its own
    steps = le.timeline(h.eng, res["run_id"])["runs"][0]["steps"]
    assert any(p.get("detail_key") == "swarm.live.step.verify_failed" for s in steps for p in s["phases"])


# --------------------------------------------------------------- V3 first approval and waiting_second ---
def test_precheck_first_refuses_before_any_code_is_used(h):
    r = h.propose("token_replay", user="approver.a@example.com")
    plan = le.get_plan(h.eng, r["plan_id"])["plan"]
    kw = dict(plan_id=r["plan_id"], plan_sha256=plan["plan_sha256"], seal_id=h.seal_id, now=NOW)
    assert cosign.precheck_first(h.eng, approver_id=A_ID, typed_name="Approver A", **kw) == \
        {"ok": False, "error": "in_blast_radius"}
    assert cosign.precheck_first(h.eng, approver_id=B_ID, typed_name="Approver A", **kw)["error"] == "wrong_name"
    assert cosign.precheck_first(h.eng, approver_id=B_ID, typed_name="Approver B",
                                 **dict(kw, plan_sha256="0" * 64))["error"] == "plan_changed"
    assert cosign.precheck_first(h.eng, approver_id=B_ID, typed_name="Approver B", **kw) == {"ok": True}


def test_plan_shows_waiting_second_only_after_a_recorded_first_approval(h):
    from axoltek.trust import tickets as tk
    r = h.propose("external_attack_source")
    plan = le.get_plan(h.eng, r["plan_id"])["plan"]
    s = tk.SessionSigner.generate()
    d = hitl_queue.decide(h.eng, r["card_id"], "APPROVE", approver="Approver A", signer=s)
    assert d["ok"], d
    # no device approval recorded yet: the first person may approve again
    assert le.get_plan(h.eng, r["plan_id"])["state"] == "proposed"
    t = NOW + timedelta(seconds=30)
    proof = ad.verify_code(h.eng, A_ID, _auth(h, A_ID).code(t), purpose=f"plan:{r['plan_id']}",
                           bind=plan["plan_sha256"], now=t)
    tid = (hitl_queue.snapshot(h.eng)["state"].latest_ticket(r["item_id"]) or {}).get("ticket_id")
    rec = cosign.record_device_approval(h.eng, proof, role="first", card_id=r["card_id"], item_id=r["item_id"],
                                        ticket_id=tid, cosign_id=None, plan_id=r["plan_id"],
                                        plan_sha256=plan["plan_sha256"], seal_id=h.seal_id, typed_name="Approver A",
                                        surface="desktop-gui", now=t)
    assert rec["ok"], rec
    assert le.get_plan(h.eng, r["plan_id"], now=t)["state"] == "waiting_second"


# ------------------------------------------------------------------------------- V4 who uses it ---
def test_who_uses_it_is_a_read_only_lookup_in_live_mode_only(h):
    r = h.propose("cloud_key_anomaly")
    assert r["ok"], r
    tr, rn, est = fl.mock_pair(fl.FakeEstate(NOW))
    out = le.get_plan(h.eng, r["plan_id"], lookup=True, transport=tr)
    who = out["preview"][0]["who_uses_it"]
    assert who == {"service": "s3", "region": "us-east-1", "last_used": "2026-01-01T00:00:00Z"}
    assert _changes(tr, rn) == 0 and est.change_log == []
    assert le.get_plan(h.eng, r["plan_id"])["preview"][0]["who_uses_it"] is None
    assert ss.set_engagement_mode(h.eng, mode="dry_run", by="Approver A", typed_confirmation="", confirm=True,
                                  now=NOW)["ok"]
    tr2, rn2, _ = fl.mock_pair(fl.FakeEstate(NOW))
    assert le.get_plan(h.eng, r["plan_id"], lookup=True, transport=tr2)["preview"][0]["who_uses_it"] is None
    assert tr2.calls == []


# ----------------------------------------------------------------- V5 watches end with undo / expiry ---
def test_undo_ends_the_watch_of_that_step(h, notes):
    r = h.propose("token_replay")
    res, _tr, _rn, est = h.run(r)
    assert res["outcome"] == "verified_success"
    assert [w["state"] for w in le.watchlist(h.eng)["items"]] == ["watching"]
    rb = le.propose_rollback(h.eng, res["run_id"], steps=None, by="Approver A", now=NOW)
    assert rb["ok"], rb
    res2, _tr, _rn, est = h.run(rb, estate=est)
    assert est.users[fl.USER]["accountEnabled"] is True
    items = le.watchlist(h.eng)["items"]
    assert items and all(w["state"] == "ended" and w.get("ended_reason") == "undone" for w in items)
    tr, rn, _ = fl.mock_pair(est)
    le.watch_tick(h.eng, transport=tr, runner=rn, now=NOW + timedelta(minutes=5))
    assert not any(c == "counter_move" for c, _ in notes)            # the undo is not a counter-move


def test_watch_never_outlives_its_block(h):
    r = h.propose("external_attack_source", ttl_minutes=15)
    h.run(r)
    blocks = le.watchlist(h.eng)["blocks"]
    items = le.watchlist(h.eng)["items"]
    assert items and all(w["until"] <= blocks[0]["expires_at"] for w in items)
    assert all(w.get("block_id") == blocks[0]["block_id"] for w in items)


# ------------------------------------------------------------------------------- V6 connector CA ---
def test_connector_ca_is_passed_to_the_pinned_client(h, monkeypatch):
    from axoltek.alerting.connectors import base
    seen = []

    def fake_real(eng, *, ca_pem=None, allowed_hosts=None):
        seen.append(ca_pem)
        return fl.mock_pair(fl.FakeEstate(NOW))[0]

    monkeypatch.setattr(base, "real_transport", fake_real)
    monkeypatch.setattr(le, "TRANSPORT_FACTORY", None, raising=False)
    cfg = SimpleNamespace(settings={"ca_pem": "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n"},
                          kind="opnsense")
    le._resolve_transport(h.eng, None, cfg)
    assert seen and seen[-1] == cfg.settings["ca_pem"]
    le._resolve_transport(h.eng, None, SimpleNamespace(settings={}, kind="opnsense"))
    assert seen[-1] is None


# -------------------------------------------------------------------------- V8 / V10 apply path ---
def test_apply_plan_flag_is_validated():
    from axoltek.swarm import __main__ as cli
    assert cli.main(["apply", "C:/nonexistent-engagement", "--plan", "../x"]) == 2


def test_only_plan_skips_every_other_card(tmp_path):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_wave3_core_consumer import apply_run, card_for, first_run, smb_calls, FILES
    from axoltek.swarm.fixtures_approvals import FIRST_PERSON
    from axoltek.swarm.orchestrator import RunConfig
    from axoltek.trust import tickets as tk
    import test_wave1_core_conductor as w1
    e = first_run(tmp_path)
    s = tk.SessionSigner.generate()
    card = card_for(e, "PROBE-SMB-NEGOTIATE", FILES)
    assert hitl_queue.decide(e, card["card_id"], "APPROVE", approver=FIRST_PERSON, signer=s)["ok"]
    probe = w1.FakeProbe()
    c = w1.conductor(e, tmp_path, probe=probe, cfg=RunConfig(attended=True, apply_only=True, only_plan="LP-0000abcd"),
                     presence_fn=lambda: True, ticket_key=tk.parse_stdin_key(s.stdin_line()))
    assert c.run() == 0
    assert smb_calls(probe) == []                                    # the approved Tier 2 card waits
    _c, code, probe2 = apply_run(e, tmp_path, s)
    assert code == 0 and smb_calls(probe2) == [(FILES, 445)]


def test_war_room_sealed_for_a_dry_run_stays_a_dry_run(h, monkeypatch):
    est = fl.FakeEstate(NOW)
    calls = []

    def tr_factory(eng):
        tr = fl.mock_pair(est)[0]
        calls.append(tr)
        return tr

    monkeypatch.setattr(le, "TRANSPORT_FACTORY", tr_factory)
    monkeypatch.setattr(le, "RUNNER_FACTORY", lambda: fl.mock_pair(est)[1])
    monkeypatch.setattr(cosign, "verify_plan_approvals", lambda eng, **k: fl.approvals_for())
    real = ss.load_seal
    monkeypatch.setattr(ss, "load_seal", lambda eng, sid: dict(real(eng, sid) or {}, mode="dry_run"))
    r = h.propose("external_attack_source")
    out = {"done": 0, "refused": 0, "later": 0, "expired": 0, "waiting": 0}
    added = []
    c = SimpleNamespace(eng=h.eng, config=SimpleNamespace(apply_only=True, attended=True),
                        warden=SimpleNamespace(poll_stop=lambda: False, halt=threading.Event()),
                        ctx=SimpleNamespace(add=lambda **k: added.append(k), counts={}))
    execution.handle(c, h.item(r["item_id"]), {"ticket_id": "T-0001"}, ["Approver A", "Approver B"], "X", NOW, out,
                     {"tickets": {}})
    assert est.change_log == [] and est.alias == []
    runs = le.timeline(h.eng)["runs"]
    assert runs and runs[0]["mode"] == "dry_run"


def test_saved_settings_copy_is_deleted_after_a_verified_restore(h, monkeypatch):
    """V10: the sealed copy of the settings an undo restores is dropped from the vault once the restore reads
    back as done (it would otherwise stay for ever)."""
    dropped = []
    real = vb.drop_blob
    monkeypatch.setattr(vb, "drop_blob", lambda eng, ref: dropped.append(ref) or real(eng, ref))
    r = h.propose("oauth_consent_abuse")
    res, _tr, _rn, est = h.run(r)
    assert res["outcome"] == "verified_success", res
    rb = le.propose_rollback(h.eng, res["run_id"], steps=None, by="Approver A", now=NOW)
    assert rb["ok"], rb
    ref = le.get_plan(h.eng, rb["plan_id"])["plan"]["steps"][0]["params"].get("snapshot_ref")
    res2, _tr, _rn, est = h.run(rb, estate=est)
    assert res2["outcome"] == "verified_success", res2
    assert ref and dropped == [ref]
    with pytest.raises(Exception):
        vb.open_blob(h.eng, "snapshot", ref)
