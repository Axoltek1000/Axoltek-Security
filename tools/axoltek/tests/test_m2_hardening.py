# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Regression tests for the second Milestone 2 skeptic pass (red team and refutation).

X1 one person enrolling a spare phone as another approver, X2 evicting a removed sign-in name from the 30-day
history, X3 a re-signed blocks.json lifting a block early, D1 Defender ``lastSeen`` used as a heartbeat, A1 alert plans
one-shot per target for 24 h, A2 outside attacks grouped by the victim, W1 a false counter-move during the team's own
undo, C1 a CA chain in ``ca_pem``, Q1 an orphan plan when the approval queue is full.

Temporary folders, the offline fake estate and example values only (Approver A / B, example.com, RFC 5737)."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from axoltek.alerting import notify
from axoltek.alerting import vault_bridge as vb
from axoltek.alerting.connectors import defender
from axoltek.alerting.connectors.base import HttpResult
from axoltek.swarm import approver_devices as ad
from axoltek.swarm import cosign
from axoltek.swarm import fixtures_live as fl
from axoltek.swarm import fixtures_seal as fs
from axoltek.swarm import live_executor as le
from axoltek.trust.keys import canonical_json

NOW = datetime.now(timezone.utc).replace(microsecond=0)
A_ID, B_ID = "approver-first", "approver-second"
_CSRF = re.compile(r'name="csrf" value="([0-9a-f]{64})"')


@pytest.fixture()
def h(tmp_path):
    return fl.LiveHarness(tmp_path / "eng", now=NOW)


@pytest.fixture()
def notes(monkeypatch):
    sent = []
    monkeypatch.setattr(le, "NOTIFY_HOOK", lambda eng, cls, ref: sent.append((cls, ref)) or True)
    return sent


def _step1(eng, token, *, name, code, existing=None, at=NOW):
    page = ad.render_enrol_get(eng, token, now=at)
    form = {"csrf": _CSRF.search(page).group(1), "typed_name": name, "pairing_code": code}
    if existing is not None:
        form["existing_code"] = existing
    return page, ad.enrol_post(eng, token, form, device_cookie=None, client={"gui_session": False}, now=at)


# -------------------------------------------------------------------- X1 enrolment takeover ---
def test_another_person_cannot_start_an_enrolment_for_an_approver(h):
    box = fs.LinkOutbox()
    res = ad.start_enrolment(h.eng, B_ID, started_by="Approver A", now=NOW, send=box)
    assert res == {"ok": False, "error": "not_the_approver"} and box.sent == []


def test_the_link_goes_only_to_the_approvers_own_channel(h):
    box = fs.LinkOutbox()
    res = ad.start_enrolment(h.eng, B_ID, started_by="Approver B", now=NOW, send=box)
    assert res["ok"] and "enrol_url" not in res and re.fullmatch(r"\d{6}", res["pairing_code"])
    assert [aid for aid, _m in box.sent] == [B_ID]
    msg = box.sent[0][1]
    assert msg["event_class"] == "device_enrol" and "/v1/enrol/" in msg["link"] and msg["package_id"] == \
        res["enrolment_id"]
    # nothing else in the message: no name, no code
    assert res["pairing_code"] not in json.dumps(msg) and "Approver" not in json.dumps(msg)


def test_enrolment_fails_closed_without_a_channel_or_when_sending_fails(h):
    assert ad.start_enrolment(h.eng, B_ID, started_by="Approver B", now=NOW,
                              send=lambda a, m: False)["error"] == "send_failed"
    cfg = json.loads((h.eng / "alerting.json").read_text(encoding="utf-8"))
    for a in cfg["approvers"]:
        if a["id"] == B_ID:
            a["channels"] = []
    (h.eng / "alerting.json").write_text(json.dumps(cfg), encoding="utf-8")
    assert ad.start_enrolment(h.eng, B_ID, started_by="Approver B", now=NOW,
                              send=fs.LinkOutbox())["error"] == "channel_missing"


def test_enrolment_link_only_travels_with_the_enrolment_message():
    link = "https://alerts.example.org/v1/enrol/" + "a" * 43
    assert notify.build_message("DEMO", "medium", "device_enrol", "EN-0123abcd", link)["link"] == link
    with pytest.raises(notify.NotifyError):
        notify.build_message("DEMO", "medium", "device_enrol", "EN-0123abcd", "")
    with pytest.raises(notify.NotifyError):
        notify.build_message("DEMO", "high", "seal_invite", "HS-ABCDEFGH", link)


def test_a_second_phone_needs_a_code_from_the_phone_already_enrolled(h):
    """The red-team scenario: even with the link and the pairing code, a spare phone cannot be added for an
    approver who already has a phone, without a current code from that phone."""
    legit_b = h.demo["authenticators"][B_ID]
    t = NOW + timedelta(minutes=3)
    st, token = fs.start_demo_enrolment(h.eng, B_ID, now=t)
    page, res = _step1(h.eng, token, name="Approver B", code=st["pairing_code"], at=t)
    assert 'name="existing_code"' in page
    assert res.set_cookie is None                                      # no existing-phone code: refused
    _p, res = _step1(h.eng, token, name="Approver B", code=st["pairing_code"], existing="000000"
                     if legit_b.code(t) != "000000" else "111111", at=t)
    assert res.set_cookie is None and "already-enrolled phone" in res.html
    _p, res = _step1(h.eng, token, name="Approver B", code=st["pairing_code"], existing=legit_b.code(t), at=t)
    assert res.set_cookie                                              # the real approver, with their phone


def test_spare_phone_takeover_is_refused_end_to_end(h):
    """Approver A obtains B's enrolment (pretending to be B at the desktop) and somehow also the link: without B's
    enrolled phone, the spare phone never becomes one of B's devices."""
    t = NOW + timedelta(minutes=4)
    st, token = fs.start_demo_enrolment(h.eng, B_ID, now=t)
    for k in range(ad.MAX_FAILED_ATTEMPTS):
        _step1(h.eng, token, name="Approver B", code=st["pairing_code"], existing=f"{k:06d}",
               at=t + timedelta(seconds=k))
    assert ad.enrolment_status(h.eng, st["enrolment_id"], now=t)["state"] == "refused"
    devs = next(a for a in ad.list_devices(h.eng)["approvers"] if a["approver_id"] == B_ID)["devices"]
    assert [d["device_id"] for d in devs] == [h.demo["authenticators"][B_ID].device_id]


def test_every_new_device_is_announced_to_the_approver(h, monkeypatch):
    sent = []
    monkeypatch.setattr(ad, "DEFAULT_SENDER_FACTORY", lambda eng, cfg: (lambda a, m: sent.append((a["id"], m))
                                                                        or True))
    fs.enrol_demo_device(h.eng, B_ID, now=NOW + timedelta(minutes=6), existing=h.demo["authenticators"][B_ID])
    notices = [m for aid, m in sent if aid == B_ID and m["event_class"] == "approver_device_added"]
    assert len(notices) == 1 and notices[0]["link"] == ""


# ---------------------------------------------------------------- X2 identity history eviction ---
def test_removed_name_cannot_be_pushed_out_of_the_history(tmp_path):
    eng = tmp_path / "eng"
    fs.make_demo_approvers(eng, backups=0, now=NOW)
    real = "approver.b@example.com"
    assert ad.set_identities(eng, B_ID, [], by="Approver B", confirm=True, now=NOW)["ok"]
    for r in range(6):
        junk = [f"junk{r}x{i}@example.com" for i in range(10)]
        assert ad.set_identities(eng, B_ID, junk, by="Approver B", confirm=True, now=NOW)["ok"]
    assert ad.set_identities(eng, B_ID, [], by="Approver B", confirm=True, now=NOW)["ok"]
    assert real in ad.blast_identities(eng, B_ID, now=NOW)
    assert cosign.blast_radius_conflict(eng, B_ID, targets=[real], now=NOW) == "target_identity"


def test_too_many_removals_inside_the_window_are_refused(tmp_path, monkeypatch):
    eng = tmp_path / "eng"
    fs.make_demo_approvers(eng, backups=0, now=NOW)
    monkeypatch.setattr(ad, "IDENTITY_REMOVED_MAX", 12)
    assert ad.set_identities(eng, B_ID, [f"x{i}@example.com" for i in range(10)], by="Approver B", confirm=True,
                            now=NOW)["ok"]
    assert ad.set_identities(eng, B_ID, [], by="Approver B", confirm=True, now=NOW)["ok"]          # 11 kept
    assert ad.set_identities(eng, B_ID, ["y0@example.com", "y1@example.com"], by="Approver B", now=NOW)["ok"]
    assert ad.set_identities(eng, B_ID, [], by="Approver B", confirm=True, now=NOW)["error"] == "too_many"
    assert "approver.b@example.com" in ad.blast_identities(eng, B_ID, now=NOW)


# ------------------------------------------------------------------- X3 re-signed blocks.json ---
def _resign_blocks(eng, mutate):
    keyfile = next(Path(eng).rglob("service-key.json"))
    key = bytes.fromhex(json.loads(keyfile.read_text(encoding="utf-8"))["key_hex"])
    bp = le.blocks_path(eng)
    doc = json.loads(bp.read_text(encoding="utf-8"))
    for b in doc["blocks"]:
        mutate(b)
    body = {k: v for k, v in doc.items() if k != "mac"}
    doc["mac"] = hmac.new(key, b"live-blocks|" + canonical_json(body), hashlib.sha256).hexdigest()
    bp.write_text(json.dumps(doc), encoding="utf-8")


def test_resigned_block_file_cannot_lift_an_approved_block_early(h, notes):
    r = h.propose("external_attack_source", ttl_minutes=1440)
    res, _tr, _rn, est = h.run(r)
    assert res["outcome"] == "verified_success" and est.alias == [fl.BLOCK_IP]
    _resign_blocks(h.eng, lambda b: b.update(expires_at=(NOW - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")))
    tr, rn, _ = fl.mock_pair(est)
    out = le.expire_due(h.eng, transport=tr, runner=rn, now=NOW + timedelta(minutes=3))
    assert out["expired"] == 0 and est.alias == [fl.BLOCK_IP] and fl.change_count(tr, rn) == 0
    assert ("expiry_due", "blocks") in notes                             # a person is told
    # at the time two people approved (verified step + 24 h) it ends as normal
    tr, rn, _ = fl.mock_pair(est)
    out = le.expire_due(h.eng, transport=tr, runner=rn, now=NOW + timedelta(hours=24, minutes=1))
    assert out["expired"] == 1 and est.alias == []


# ------------------------------------------------------------------ D1 Defender health, not lastSeen ---
def _machine(**doc):
    return HttpResult(200, json.dumps(dict({"id": fl.MACHINE_ID}, **doc)).encode())


def test_defender_precheck_uses_health_status_not_last_full_report():
    ctx = {"now": NOW, "edr_silent_minutes": 30}
    hours_old = (NOW - timedelta(hours=9)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ok = defender.parse("defender.isolate_machine", "precheck",
                        {"machine": _machine(lastSeen=hours_old, healthStatus="Active")}, {}, dict(ctx))
    assert ok.ok and ok.observed["edr_silent"] is False
    for bad in ("Inactive", "NoSensorData", "ImpairedCommunication", None):
        doc = {"lastSeen": NOW.strftime("%Y-%m-%dT%H:%M:%SZ")}
        if bad is not None:
            doc["healthStatus"] = bad
        r = defender.parse("defender.isolate_machine", "precheck", {"machine": _machine(**doc)}, {}, dict(ctx))
        assert not r.ok and r.detail_key == defender.EDR_SILENT_KEY


def test_defender_isolation_is_confirmed_by_the_succeeded_action_alone():
    assert defender.steps("defender.isolate_machine", "verify", {"machine_id": fl.MACHINE_ID}, None,
                          {"action_id": "00000001-0000-4000-8000-000000000001"})[0].name == "action"
    assert len(defender.steps("defender.isolate_machine", "verify", {"machine_id": fl.MACHINE_ID}, None,
                              {"action_id": "00000001-0000-4000-8000-000000000001"})) == 1
    act = HttpResult(200, json.dumps({"status": "Succeeded"}).encode())
    r = defender.parse("defender.isolate_machine", "verify", {"action": act}, {}, {"now": NOW, "action_at": NOW})
    assert r.ok


def test_defender_isolation_verifies_against_a_realistic_estate(h, monkeypatch):
    monkeypatch.setattr(le, "SLEEP", lambda s: None)
    r = h.propose("edr_heartbeat_lost")
    assert r["ok"], r
    res, *_rest, est = h.run(r)
    assert res["outcome"] == "verified_success"
    assert "defender.isolate" in est.change_log and any(w["kind"] for w in le.watchlist(h.eng)["items"])


# ----------------------------------------------------------- A1 / A2 plans from signed alerts ---
def _alert(eng, ev_id, source, kind, *, ip=None, target_ip=None, at=None):
    d = eng / "alerts"
    d.mkdir(parents=True, exist_ok=True)
    when = at or NOW
    ev = {"schema": "x", "id": ev_id, "channel": "siem", "received_at": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
          "source": source, "type": kind, "severity": "high", "src_ip": ip or "", "decoy_id": "",
          "target": {"ip": target_ip} if target_ip else None, "origin": "", "event_class": "siem_alert",
          "containment": None}
    with open(d / f"events-{when.strftime('%Y%m%d')}.jsonl", "a", encoding="utf-8") as fh:
        fh.write(json.dumps(ev) + "\n")


def _detectors(eng):
    p = eng / "scope.json"
    doc = json.loads(p.read_text(encoding="utf-8"))
    doc["containmentSignalSources"] = ["siem-one", "edr-two"]
    p.write_text(json.dumps(doc), encoding="utf-8")


def test_new_alerts_after_a_refused_plan_start_a_new_plan(h):
    from axoltek.swarm import hitl_queue
    from axoltek.trust import tickets as tk
    _detectors(h.eng)
    _alert(h.eng, "EVT-0000CCC1", "siem-one", "external_attack_source", ip=fl.BLOCK_IP)
    _alert(h.eng, "EVT-0000CCC2", "edr-two", "external_attack_source", ip=fl.BLOCK_IP)
    first = le.propose_from_alerts(h.eng, run_id="alert-service", now=NOW)["proposed"]
    assert len(first) == 1
    # while that plan waits, more alerts about the same address do not make a second plan
    _alert(h.eng, "EVT-0000CCC3", "siem-one", "external_attack_source", ip=fl.BLOCK_IP)
    _alert(h.eng, "EVT-0000CCC4", "edr-two", "external_attack_source", ip=fl.BLOCK_IP)
    assert le.propose_from_alerts(h.eng, run_id="alert-service", now=NOW)["proposed"] == []
    card = le.get_plan(h.eng, first[0], now=NOW)["card_id"]
    assert hitl_queue.decide(h.eng, card, "REJECT", approver="gui", signer=tk.SessionSigner.generate(),
                             now=NOW + timedelta(seconds=30))["ok"]
    later = NOW + timedelta(minutes=30)
    _alert(h.eng, "EVT-0000CCC5", "siem-one", "external_attack_source", ip=fl.BLOCK_IP, at=later)
    _alert(h.eng, "EVT-0000CCC6", "edr-two", "external_attack_source", ip=fl.BLOCK_IP, at=later)
    second = le.propose_from_alerts(h.eng, run_id="alert-service", now=later)["proposed"]
    assert len(second) == 1 and second != first
    used = set(le.get_plan(h.eng, second[0])["plan"]["source_event_ids"])
    assert not used & set(le.get_plan(h.eng, first[0])["plan"]["source_event_ids"])


def test_outside_attack_is_grouped_by_the_attacker_not_the_victim(h):
    _detectors(h.eng)
    _alert(h.eng, "EVT-0000DDD1", "siem-one", "external_attack_source", ip=fl.BLOCK_IP, target_ip="192.0.2.20")
    _alert(h.eng, "EVT-0000DDD2", "edr-two", "external_attack_source", ip=fl.BLOCK_IP, target_ip="192.0.2.21")
    out = le.propose_from_alerts(h.eng, run_id="alert-service", now=NOW)
    assert len(out["proposed"]) == 1, out
    assert le.get_plan(h.eng, out["proposed"][0])["plan"]["steps"][0]["params"]["ip"] == fl.BLOCK_IP


def test_one_victim_hit_from_two_addresses_is_not_merged(h):
    _detectors(h.eng)
    _alert(h.eng, "EVT-0000EEE1", "siem-one", "external_attack_source", ip=fl.BLOCK_IP, target_ip="192.0.2.20")
    _alert(h.eng, "EVT-0000EEE2", "edr-two", "external_attack_source", ip="198.51.100.77", target_ip="192.0.2.20")
    assert le.propose_from_alerts(h.eng, run_id="alert-service", now=NOW)["proposed"] == []


# ------------------------------------------------------------------- W1 undo is not a counter-move ---
def test_no_counter_move_while_the_teams_own_undo_is_still_running(h, notes, monkeypatch):
    monkeypatch.setattr(le, "SLEEP", lambda s: None)
    r = h.propose("edr_heartbeat_lost")
    res, _tr, _rn, est = h.run(r)
    assert res["outcome"] == "verified_success"
    rb = le.propose_rollback(h.eng, res["run_id"], steps=None, by="Approver A", now=NOW)
    assert rb["ok"], rb
    est.action_status = "Pending"
    calls = {"n": 0}

    def sleep_and_sweep(_s):
        calls["n"] += 1
        if calls["n"] == 1:
            for a in est.actions.values():
                a["status"] = "Succeeded"
            tr, rn, _ = fl.mock_pair(est)         # the alert service's own sweep, while the undo still checks
            le.watch_tick(h.eng, transport=tr, runner=rn, now=NOW + timedelta(minutes=2))

    monkeypatch.setattr(le, "SLEEP", sleep_and_sweep)
    res2, *_ = h.run(rb, estate=est)
    assert res2["outcome"] == "verified_success" and calls["n"] >= 1
    assert not any(c == "counter_move" for c, _ in notes)
    items = le.watchlist(h.eng)["items"]
    assert items and all(w["state"] == "ended" and w.get("ended_reason") == "undone" for w in items)


# ---------------------------------------------------------------------------- C1 CA chain ---
def test_ca_pem_accepts_a_root_plus_intermediate_chain():
    one = "-----BEGIN CERTIFICATE-----\n" + "A" * 64 + "\n-----END CERTIFICATE-----"
    assert vb._PEM.fullmatch(one + "\n")
    assert vb._PEM.fullmatch(one + "\n" + one + "\n")
    assert not vb._PEM.fullmatch(one + "\nrubbish\n" + one + "\n")
    assert not vb._PEM.fullmatch("\n".join([one] * 9) + "\n")


# ----------------------------------------------------------------------- Q1 queue full ---
def test_a_plan_that_could_not_be_queued_leaves_no_orphan(h, monkeypatch):
    monkeypatch.setattr(le, "_queue", lambda *a, **k: {"ok": False, "error": "queue_full"})
    r = h.propose("token_replay")
    assert r == {"ok": False, "error": "queue_full", "plan_id": r["plan_id"]}
    assert not le.plan_path(h.eng, r["plan_id"]).exists()
    assert all(p["plan_id"] != r["plan_id"] for p in le.list_plans(h.eng)["plans"])


# ---- E2E S20 findings: a plan is named after the alert that led to it, never a raw template id ----
def test_plans_carry_the_alert_kind_and_the_undo_plan_keeps_it(h):
    r = h.propose("cloud_key_anomaly")
    assert r["ok"]
    listed = {p["plan_id"]: p for p in le.list_plans(h.eng)["plans"]}
    assert listed[r["plan_id"]]["detection_class"] == "cloud_key_anomaly"
    assert listed[r["plan_id"]]["playbook_id"] == "single_verb"          # the template id stays internal
    res, _tr, _rn, _est = h.run(r)
    assert res.get("run_id")
    u = le.propose_rollback(h.eng, res["run_id"], steps=None, by="Approver A", now=NOW)
    assert u["ok"]
    listed = {p["plan_id"]: p for p in le.list_plans(h.eng)["plans"]}
    assert listed[u["plan_id"]]["kind"] == "rollback" and listed[u["plan_id"]]["detection_class"] == "cloud_key_anomaly"


def test_gui_plan_title_uses_the_alert_kind_and_live_card_note_stays_while_waiting():
    page = (Path(__file__).resolve().parents[2] / "gui_server.py").read_text(encoding="utf-8")
    title = page[page.index("function adfPlanTitle(p)"):page.index("function adfPlansRender()")]
    assert 'p.detection_class' in title and 't("adf.playbook." + dc' in title
    assert "p.playbook_id" not in title                                   # "single_verb" never reaches the page
    assert 'st === "pending" || st === "waiting_second" || st === "approved")) note("apr.live_go"' in page
    assert 'md.dataset.chosen ? (cur === "live" ? "live" : "dry_run") : (adfModeState && adfModeState.mode === "live" ? "live" : "dry_run")' in page
