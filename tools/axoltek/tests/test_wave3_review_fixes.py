# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 3 review fixes: regression tests for the reviewed approval-path issues.

Synthetic engagement only (RFC 5737 addresses, example names), throwaway in-memory session keys, fake probes
and a fake phone (OutboxSender). Nothing leaves the process and nothing touches the operating system."""

import inspect
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlencode

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))

from test_wave1_core_conductor import FakeCredAudit, FakeProbe, conductor, make_eng, records  # noqa: E402

from axoltek.guard import broker as broker_mod  # noqa: E402
from axoltek.guard.broker import ActionProposal, BrokerVerdict, GuardBroker, RiskClass  # noqa: E402
from axoltek.swarm import consumer, cosign, hitl_queue  # noqa: E402
from axoltek.swarm.fixtures_approvals import (FIRST_PERSON, SECOND_PERSON, OutboxSender,  # noqa: E402
                                              confirm_cosign_from_outbox, make_demo_alerting, make_demo_policy)
from axoltek.swarm.orchestrator import RunConfig  # noqa: E402
from axoltek.trust import t2policy  # noqa: E402
from axoltek.trust import tickets as tk  # noqa: E402

FILES = "192.0.2.20"      # files01: SMB + LDAP, owned, not never-touch
DC = "192.0.2.30"         # dc01: domain controller -> never-touch
SMB = {"port": 445, "probe_type": "SMB-NEGOTIATE"}


def by_key(recs, key):
    return [r for r in recs if (r.get("msg") or {}).get("key") == key]


def first_run(tmp_path):
    e = make_eng(tmp_path)
    c = conductor(e, tmp_path, cfg=RunConfig(attended=True), presence_fn=lambda: True)
    assert c.run() == 0
    return e


def card_for(e, aid, asset, key_id=None):
    for c in hitl_queue.list_items(e, signer_key_id=key_id, include_done=True)["cards"]:
        if c["action_id"] == aid and any(i["asset"] == asset for i in c["items"]):
            return c
    raise AssertionError(f"no card for {aid} {asset}")


def run(e, tmp_path, signer, *, apply_only=True, probe=None, **kw):
    probe = probe or FakeProbe()
    key = tk.parse_stdin_key(signer.stdin_line()) if signer else None
    c = conductor(e, tmp_path, probe=probe, cfg=RunConfig(attended=True, apply_only=apply_only, **kw),
                  presence_fn=lambda: True, ticket_key=key)
    code = c.run()
    return c, code, probe


def calls_to(probe, ip):
    return [(i, p, t) for _t, i, p, t in probe.calls if i == ip]


def prop(e, aid="PROBE-SMB-NEGOTIATE", asset=FILES, args=None, tier=2, path="person", run_id="", now=None):
    args = SMB if args is None else args
    return hitl_queue.propose(e, run_id=run_id, source="swarm", action_id=aid, asset=asset, args=args, tier=tier,
                              risk="R3" if tier >= 3 else "R2", approval_path=path, executable=True,
                              not_executable_key=None, now=now,
                              card=hitl_queue.build_card(aid, asset, port=args.get("port"), approval_path=path))


# ------------------------------------------------------------ a ticket never runs twice (claim first) ---
def test_lost_status_line_never_reruns_the_same_ticket_across_processes(tmp_path, monkeypatch):
    e = first_run(tmp_path)
    s = tk.SessionSigner.generate()
    card = card_for(e, "PROBE-SMB-NEGOTIATE", FILES)
    assert hitl_queue.decide(e, card["card_id"], "APPROVE", approver=FIRST_PERSON, signer=s)["ok"]
    real = hitl_queue.write_status

    def lose_final_line(eng, item_id, status, **kw):
        if status in ("DONE", "FAILED"):
            return {"ok": False, "error": "io_error"}       # disk full / killed before the final line
        return real(eng, item_id, status, **kw)

    monkeypatch.setattr(hitl_queue, "write_status", lose_final_line)
    runs = [calls_to(run(e, tmp_path, s)[2], FILES) for _ in range(3)]
    assert runs[0] == [(FILES, 445, "SMB-NEGOTIATE")] and runs[1] == [] and runs[2] == []
    c = card_for(e, "PROBE-SMB-NEGOTIATE", FILES, s.key_id)
    assert c["state"] == "interrupted"
    assert not by_key(records(e), "swarm.msg.ticket_refused")    # a step that ran is never called "refused"


def test_nothing_runs_when_the_claim_cannot_be_saved(tmp_path, monkeypatch):
    e = first_run(tmp_path)
    s = tk.SessionSigner.generate()
    hitl_queue.decide(e, card_for(e, "PROBE-SMB-NEGOTIATE", FILES)["card_id"], "APPROVE", approver=FIRST_PERSON,
                      signer=s)
    monkeypatch.setattr(hitl_queue, "claim", lambda *a, **k: {"ok": False, "error": "io_error"})
    _c, _code, probe = run(e, tmp_path, s)
    assert calls_to(probe, FILES) == []
    assert card_for(e, "PROBE-SMB-NEGOTIATE", FILES, s.key_id)["state"] == "approved"


def test_status_lines_always_fit_when_the_queue_is_nearly_full(tmp_path, monkeypatch):
    e = make_eng(tmp_path)
    monkeypatch.setattr(hitl_queue, "MAX_LINES", 12)
    monkeypatch.setattr(hitl_queue, "STATUS_HEADROOM", 4)
    ids = []
    for i in range(20):
        r = prop(e, asset=f"192.0.2.{40 + i}")
        if not r["ok"]:
            assert r["error"] == "queue_full"
            break
        ids.append(r["item_id"])
    assert len(ids) == 8                                           # 12 - 4 lines kept for status lines
    for iid in ids[:4]:
        assert hitl_queue.write_status(e, iid, "SKIPPED")["ok"]
    assert hitl_queue.snapshot(e)["ok"]


def test_write_retries_a_replace_blocked_by_a_reader(tmp_path, monkeypatch):
    import os
    real = os.replace
    fails = {"n": 2}

    def flaky(a, b):
        if fails["n"]:
            fails["n"] -= 1
            raise PermissionError(5, "Access is denied")
        return real(a, b)

    monkeypatch.setattr(hitl_queue.os, "replace", flaky)
    e = make_eng(tmp_path)
    assert prop(e)["ok"] and fails["n"] == 0


# ------------------------------------------------------------------- Tier 3 never unlocks the broker ---
def _cosigned_dc(e, tmp_path, s):
    make_demo_alerting(e)
    card = card_for(e, "PROBE-SMB-NEGOTIATE", DC)
    assert card["tier"] == 3
    hitl_queue.decide(e, card["card_id"], "APPROVE", approver=FIRST_PERSON, signer=s)
    box = OutboxSender(tmp_path / "outbox.jsonl")
    assert cosign.request_cosign(e, card["card_id"], approver_id="a2", send=box)["ok"]
    confirm_cosign_from_outbox(e, box, SECOND_PERSON)
    assert hitl_queue.finalize_cosigned(e, signer=s)["finalized"] == [card["card_id"]]
    return card, box


def test_a_two_person_ticket_never_unlocks_a_probe_in_the_broker(tmp_path):
    e = first_run(tmp_path)
    s = tk.SessionSigner.generate()
    card, _box = _cosigned_dc(e, tmp_path, s)
    c = conductor(e, tmp_path, cfg=RunConfig(attended=True, apply_only=True), presence_fn=lambda: True,
                  ticket_key=tk.parse_stdin_key(s.stdin_line()))
    snap = hitl_queue.snapshot(e)
    iid = card["items"][0]["item_id"]
    ticket = snap["state"].latest_ticket(iid)
    assert ticket["kind"] == "decision" and len(ticket["approvers"]) == 2
    b = GuardBroker(e, ticket_verifier=consumer.make_ticket_verifier(c))
    for rc, tier in ((RiskClass.R2, 2), (RiskClass.R3, 3)):
        p = ActionProposal(id="PROP-T-9", tool="swarm:PROBE-SMB-NEGOTIATE", target=DC,
                           args={"Action": "PROBE-SMB-NEGOTIATE", "port": 445}, tier=tier, risk_class=rc,
                           kind="catalog", hypothesis_id="Q", rationale="test")
        res = b.authorize(p, args_sha256=snap["items"][iid]["argsSha256"], ticket=ticket)
        assert res.verdict == BrokerVerdict.NEEDS_HITL, (rc, res.reason)


def test_the_http_probe_route_ignores_tickets():
    src = inspect.getsource(broker_mod._create_broker_handler)
    assert 'data.get("ticket")' not in src and "allowance_id" not in src
    assert not hasattr(GuardBroker, "grant_allowance")


# ------------------------------------------------------------------- phone link: one person, one approval ---
def test_look_alike_letters_are_the_same_person_and_mixed_scripts_are_refused():
    assert tk.name_key("Аlex Example") == tk.name_key("Alex Example")      # Cyrillic A
    assert not tk.is_real_name("Аlex Example")
    assert tk.is_real_name("山田 太郎") and tk.is_real_name("José Example")


def test_a_confirmation_from_the_apps_own_browser_is_refused(tmp_path):
    from axoltek.alerting import config as acfg
    from axoltek.alerting.service import Service
    e = first_run(tmp_path)
    make_demo_alerting(e)
    s = tk.SessionSigner.generate()
    card = card_for(e, "PROBE-SMB-NEGOTIATE", DC)
    hitl_queue.decide(e, card["card_id"], "APPROVE", approver=FIRST_PERSON, signer=s)
    box = OutboxSender(tmp_path / "outbox.jsonl")
    assert cosign.request_cosign(e, card["card_id"], approver_id="a2", send=box)["ok"]
    token = box.messages()[-1]["message"]["link"].rsplit("/", 1)[1]
    svc = Service(e, cfg=acfg.load(e), scope={"engagementId": "ENG-EXAMPLE"})
    page = svc._handle("GET", "/v1/cosign/" + token, {}, "127.0.0.1", lambda n: b"").body.decode("utf-8")
    csrf = re.search(r'name="csrf" value="([0-9a-f]{64})"', page).group(1)
    body = urlencode({"csrf": csrf, "typed_name": SECOND_PERSON}).encode("ascii")
    hdr = {"Content-Length": str(len(body)), "Cookie": "theme=dark; axoltek_session_8765=abc"}
    post = svc._handle("POST", "/v1/cosign/" + token, hdr, "127.0.0.1", lambda n: body[:n])
    assert post.status == 200 and cosign.cosign_status(e, card["card_id"])["state"] == "sent"
    ok = svc._handle("POST", "/v1/cosign/" + token, {"Content-Length": str(len(body))}, "127.0.0.1",
                     lambda n: body[:n])
    assert ok.status == 200 and cosign.cosign_status(e, card["card_id"])["state"] == "confirmed"


def test_phone_links_are_short_lived_by_default(tmp_path):
    e = first_run(tmp_path)
    make_demo_alerting(e)
    s = tk.SessionSigner.generate()
    card = card_for(e, "PROBE-SMB-NEGOTIATE", DC)
    hitl_queue.decide(e, card["card_id"], "APPROVE", approver=FIRST_PERSON, signer=s)
    n = datetime.now(timezone.utc).replace(microsecond=0)
    req = cosign.request_cosign(e, card["card_id"], approver_id="a2", send=OutboxSender(tmp_path / "o.jsonl"),
                                now=n)
    assert tk.parse_ts(req["expires_at"]) <= n + timedelta(minutes=cosign.COSIGN_TTL_MIN)


def test_an_old_phone_confirmation_is_not_reused_for_a_new_first_approval(tmp_path):
    e = first_run(tmp_path)
    make_demo_alerting(e)
    s1 = tk.SessionSigner.generate()
    card = card_for(e, "PROBE-SMB-NEGOTIATE", DC)
    hitl_queue.decide(e, card["card_id"], "APPROVE", approver=FIRST_PERSON, signer=s1)
    box = OutboxSender(tmp_path / "outbox.jsonl")
    assert cosign.request_cosign(e, card["card_id"], approver_id="a2", send=box)["ok"]
    confirm_cosign_from_outbox(e, box, SECOND_PERSON)
    s2 = tk.SessionSigner.generate()                               # the app was restarted before finalising
    c2 = card_for(e, "PROBE-SMB-NEGOTIATE", DC, s2.key_id)
    assert c2["state"] == "pending" and c2["needs_reapproval"]
    assert hitl_queue.decide(e, card["card_id"], "APPROVE", approver="Robin Other", signer=s2)["state"] \
        == "waiting_second"
    assert hitl_queue.finalize_cosigned(e, signer=s2)["finalized"] == []
    assert card_for(e, "PROBE-SMB-NEGOTIATE", DC, s2.key_id)["cosign"]["state"] == "none"


def test_a_hand_written_confirmation_is_not_accepted(tmp_path):
    e = first_run(tmp_path)
    make_demo_alerting(e)
    s = tk.SessionSigner.generate()
    card = card_for(e, "PROBE-SMB-NEGOTIATE", DC)
    hitl_queue.decide(e, card["card_id"], "APPROVE", approver=FIRST_PERSON, signer=s)
    assert cosign.request_cosign(e, card["card_id"], approver_id="a2",
                                 send=OutboxSender(tmp_path / "o.jsonl"))["ok"]
    p = cosign.cosign_path(e)
    doc = json.loads(p.read_text(encoding="utf-8"))
    for rec in doc["requests"].values():                           # "confirmed" by editing the file
        rec.update(state="confirmed", confirmed_at=rec["created_at"], confirmed_name=rec["approver_name"])
    p.write_text(json.dumps(doc), encoding="utf-8")
    assert hitl_queue.finalize_cosigned(e, signer=s)["finalized"] == []


# --------------------------------------------------------------------------- engagement binding ---
def test_a_ticket_from_another_engagement_does_not_verify(tmp_path):
    e = first_run(tmp_path)
    s = tk.SessionSigner.generate()
    card = card_for(e, "PROBE-SMB-NEGOTIATE", FILES)
    hitl_queue.decide(e, card["card_id"], "APPROVE", approver=FIRST_PERSON, signer=s)
    snap = hitl_queue.snapshot(e)
    iid = card["items"][0]["item_id"]
    item, ticket = snap["items"][iid], snap["state"].latest_ticket(iid)
    trusted = {s.key_id: s.public_key()}
    assert tk.verify_ticket(ticket, trusted=trusted, item=item, used=set(), engagement_id="ENG-EXAMPLE") \
        == (True, "ok")
    other = tk.build_ticket(s, seq=1, kind="decision", item=item, decision="APPROVE",
                            approvers=ticket["approvers"], engagement_id="other-eng")
    assert tk.verify_ticket(other, trusted=trusted, item=item, used=set(), engagement_id="ENG-EXAMPLE") \
        == (False, "item_mismatch")


# --------------------------------------------------------------------------------- never-touch ---
def test_an_approved_tier2_item_on_a_never_touch_device_is_refused_in_cycle_one(tmp_path):
    e = first_run(tmp_path)
    s = tk.SessionSigner.generate()
    # An older queue item that (wrongly) put the domain controller at Tier 2: the gates must still refuse it.
    r = prop(e, asset=DC, args={"port": 80, "probe_type": "HTTP-GET"}, aid="PROBE-HTTP-GET")
    assert r["ok"]
    assert hitl_queue.decide(e, r["card_id"], "APPROVE", approver=FIRST_PERSON, signer=s)["ok"]
    c, _code, probe = run(e, tmp_path, s, apply_only=False)
    assert calls_to(probe, DC) == []
    assert c.ctx.never_touch(DC) is True


def test_legacy_submission_for_a_domain_controller_needs_two_people(tmp_path):
    e = make_eng(tmp_path)
    res = hitl_queue.submit_external(e, {"id": "PROP-DC-1", "tool": "pwsh", "target": DC, "risk_class": "R2",
                                         "args": {"ProbeType": "HTTP-GET", "Port": 80}})
    assert res["ok"] and res["needs_two"] is True


# ---------------------------------------------------------------------------------- CRED-AUDIT ---
def test_cred_audit_is_a_recommendation_only_and_never_dispatched(tmp_path):
    assert "CRED-AUDIT" not in hitl_queue.EXECUTABLE_ACTIONS and "CRED-AUDIT" not in t2policy.EXECUTABLE_CLASSES
    assert hitl_queue.classify("CRED-AUDIT", 2)["executable"] is False
    e = first_run(tmp_path)
    s = tk.SessionSigner.generate()
    # Even a forged executable CRED-AUDIT item with a valid ticket never reaches the runner.
    r = prop(e, aid="CRED-AUDIT", args={"port": 636, "task": "T2-CRED-AUDIT-01"})
    assert hitl_queue.decide(e, r["card_id"], "APPROVE", approver=FIRST_PERSON, signer=s)["ok"]
    fake = FakeCredAudit()
    key = tk.parse_stdin_key(s.stdin_line())
    c = conductor(e, tmp_path, cfg=RunConfig(attended=True, apply_only=True), presence_fn=lambda: True,
                  ticket_key=key, cred_audit_run=fake)
    c.run()
    assert fake.calls == [] and not [x for x in c.executors.calls if x["kind"] == "cred_audit"]
    wiz = t2policy.wizard_choices(e)
    cred = [x for x in wiz["classes"] if x["id"] == "CRED-AUDIT"][0]
    assert cred["executable"] is False and cred["reason_key"] == "swarm.refuse.later_wave"


# ----------------------------------------------------------------------- rejected steps stay rejected ---
def test_a_rejected_step_is_not_asked_again_on_the_next_run(tmp_path):
    e = first_run(tmp_path)
    card = card_for(e, "PROBE-SMB-NEGOTIATE", FILES)
    assert hitl_queue.decide(e, card["card_id"], "REJECT", approver=FIRST_PERSON,
                             signer=tk.SessionSigner.generate())["ok"]
    c = conductor(e, tmp_path, cfg=RunConfig(attended=True), presence_fn=lambda: True)
    assert c.run() == 0
    again = [x for x in hitl_queue.list_items(e, signer_key_id=None)["cards"]
             if x["action_id"] == "PROBE-SMB-NEGOTIATE" and any(i["asset"] == FILES for i in x["items"])]
    assert again == []


# --------------------------------------------------------------------------------- counts ---
def test_pending_count_only_counts_cards_that_need_a_decision(tmp_path):
    e = make_eng(tmp_path)
    s = tk.SessionSigner.generate()
    a, b = prop(e, asset="192.0.2.41", run_id="r1"), prop(e, asset="192.0.2.42", run_id="r2")
    hitl_queue.decide(e, a["card_id"], "APPROVE", approver=FIRST_PERSON, signer=s)
    res = hitl_queue.list_items(e, signer_key_id=s.key_id)
    assert res["pending_cards"] == 1 and {c["state"] for c in res["cards"]} == {"approved", "pending"}
    assert hitl_queue.counts(e)["pending_cards"] == 1
    assert b["ok"]


def test_expiries_written_by_the_gui_are_recorded_by_the_run(tmp_path):
    e = first_run(tmp_path)
    # The GUI's list expires items while it is open (here: a day later).
    hitl_queue.list_items(e, signer_key_id=None, now=datetime.now(timezone.utc) + timedelta(hours=25))
    s = tk.SessionSigner.generate()
    run(e, tmp_path, s)
    assert by_key(records(e), "swarm.msg.expired")


# ------------------------------------------------------------------------------- apply + pause ---
def test_apply_paused_past_the_wall_clock_ends_as_wall_clock(tmp_path, monkeypatch):
    from axoltek.swarm.warden import Warden
    e = first_run(tmp_path)
    monkeypatch.setattr(Warden, "paused", lambda self: True)       # the owner pressed Pause during this run
    c, code, _p = run(e, tmp_path, tk.SessionSigner.generate(), wall_clock_max_s=0.3, pause_poll_s=0.05)
    assert c.stop_reason == "wall_clock"
    assert by_key(records(e), "swarm.msg.run_finished")


# ------------------------------------------------------------------------------ policy "ask" limit ---
def test_the_ask_limit_of_a_signed_policy_is_enforced(tmp_path):
    e = make_eng(tmp_path)
    assert make_demo_policy(e, classes={"PROBE-SMB-NEGOTIATE": {"mode": "ask", "limit": 1}},
                            targets=["192.0.2.16/28"])["ok"]
    s = tk.SessionSigner.generate()
    a = prop(e, asset=FILES, path="policy_ask")
    b = prop(e, asset=FILES, args={"port": 139, "probe_type": "SMB-NEGOTIATE"}, path="policy_ask", run_id="r2")
    for r in (a, b):
        assert hitl_queue.decide(e, r["card_id"], "APPROVE", approver=FIRST_PERSON, signer=s)["ok"]
    _c, _code, probe = run(e, tmp_path, s)
    assert len(calls_to(probe, FILES)) == 1
    refused = by_key(records(e), "swarm.msg.ticket_refused")
    assert any(r["data"]["reason_key"] == "swarm.refuse.policy_limit" for r in refused)


# ---- GUI and texts (static checks over the single-file GUI and the catalogue) ----
ROOT = TESTS.parents[2]
GUI = (ROOT / "tools" / "gui_server.py").read_text(encoding="utf-8")
LOCALES = ("de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant")
NEW_KEYS = ("apr.state.approved_later", "apr.state.interrupted", "apr.note.approved_later", "apr.note.interrupted",
            "apr.read_error", "swarm.cosign.page.other_device")


def test_gui_reason_keys_may_contain_digits():
    # swarm.* reason / label keys may contain digits (e.g. a later "t2" key): the old [a-z_.] check dropped them
    assert r"/^swarm\\.[a-z_.]+$/" not in GUI
    assert GUI.count(r"/^swarm\\.[a-z0-9_.]+$/") >= 6


def test_gui_new_card_states_and_read_error():
    assert "approved_later:" in GUI and "interrupted:" in GUI                 # pill + order for both final states
    assert 'id="apr-read-error"' in GUI and "aprReadError(true)" in GUI      # a read error is never "Nothing waiting"
    assert "Number(d.pending_cards) ||" not in GUI                             # the count pill is computed from cards
    assert '"notExecutableKey"' in GUI and "hitl-noapprove" in GUI            # legacy panel hides Approve with reason
    assert 'x.value + " (" + String(x.label)' not in GUI                       # device label shown once


def test_new_texts_are_translated_everywhere():
    from axoltek.i18n import CATALOG
    for k in NEW_KEYS:
        assert CATALOG.get(k), k
    for loc in LOCALES:
        d = json.loads((ROOT / "tools" / "axoltek" / "locales" / f"{loc}.json").read_text(encoding="utf-8"))
        for k in NEW_KEYS:
            assert d.get(k) and d[k] != CATALOG[k], (loc, k)
    # the cosign page text matches the catalogue (one English source)
    assert cosign.PAGE_EN["swarm.cosign.page.other_device"] == CATALOG["swarm.cosign.page.other_device"]
    # honest wording: Tier 3 is never run, the password-settings check is not offered
    assert "not run" in CATALOG["swarm.msg.approved_later"]
    assert "password" not in CATALOG["help.t2w_wizard.when"].lower()
