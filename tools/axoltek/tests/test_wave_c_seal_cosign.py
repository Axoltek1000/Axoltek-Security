# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave C lane SEAL: device-bound plan approvals, approver exclusion, backup approvers and the escalation timer
(axoltek.swarm.cosign).

The card is a real ``LIVE-CONTAINMENT`` card queued through lane EXEC's own queue helper
(``live_executor._queue``), so ``cosign.live_actions`` and ``cosign._card_plan`` read exactly what EXEC writes; the
plan file is written exactly as contract section 2.9 describes (fixed id, so the tests can tamper with it). Temp
folders, example names and example.com / RFC 5737 data only; messages go to an in-memory list."""

import html
import json
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone

import pytest

from axoltek.alerting import notify
from axoltek.alerting import vault_bridge as vb
from axoltek.swarm import approver_devices as ad
from axoltek.swarm import cosign, hitl_queue
from axoltek.swarm import fixtures_seal as fx
from axoltek.swarm import session_seal as ss
from axoltek.trust import tickets as tk

INC = "INC-20261210-A1B2C3D4"
PLAN_ID = "LP-1a2b3c4d"
_CSRF = re.compile(r'name="csrf" value="([0-9a-f]{64})"')


@pytest.fixture(autouse=True)
def _seal_guards(monkeypatch):
    root = os.path.normcase(os.path.realpath(tempfile.gettempdir()))

    def check(p):
        return os.path.normcase(os.path.realpath(str(p))).startswith(root + os.sep)

    def no_dpapi():
        raise RuntimeError("DPAPI refused under pytest")

    monkeypatch.setattr(vb, "KEY_PROVIDER", vb.StaticKeyProvider(bytes(range(32))))
    monkeypatch.setattr(vb, "DPAPI_GUARD", no_dpapi)
    for m in (vb, ad, ss, cosign):
        monkeypatch.setattr(m, "WRITE_ROOT_CHECK", check)


class Outbox:
    def __init__(self):
        self.sent = []

    def __call__(self, approver, msg):
        self.sent.append((approver.get("id"), dict(msg)))
        return True

    def links(self, to=None):
        return [m["link"] for a, m in self.sent if m.get("link") and (to is None or a == to)]


def write_plan(e, *, targets=("user1@example.com",), needs_override=None, connector_id="CN-00000000"):
    plan = {"schema": "axoltek.swarm.live-plan/1", "plan_id": PLAN_ID, "kind": "containment",
            "created_at": "2026-12-10T04:00:00Z", "incident_id": INC, "response_id": "RSP-1a2b3c4d",
            "playbook_id": "single_verb", "source_event_ids": ["EV-1"], "rollback_of": None, "on_failure": "hold",
            "needs_override": needs_override,
            "steps": [{"step": 1, "verb": "entra.disable_user", "connector_id": connector_id,
                       "params": {"user": targets[0]}, "ttl_minutes": None, "review_after_minutes": 240,
                       "fallback": None}],
            "target_identities": list(targets), "target_addresses": []}
    plan["plan_sha256"] = cosign.plan_sha256(plan)
    p = e / "swarm" / "live" / "plans" / f"{PLAN_ID}.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(plan), encoding="utf-8")
    return plan


class World:
    """One engagement in live mode with a sealed war room (Approver A + B), a backup (Approver C) and a Tier-3
    card that the local stub marks as live plan ``LP-1a2b3c4d``."""

    def __init__(self, tmp_path, monkeypatch, *, targets=("user1@example.com",), needs_override=None, backups=1,
                 enrol_backup=True):
        self.now = datetime.now(timezone.utc).replace(microsecond=0)
        self.e = tmp_path / "eng"
        fx.make_demo_approvers(self.e, backups=backups, now=self.now)
        ids = ["approver-first", "approver-second"] + (["approver-backup_1"] if enrol_backup and backups else [])
        self.phones = {aid: fx.enrol_demo_device(self.e, aid, now=self.now) for aid in ids}
        conns = fx.make_demo_vault(self.e, now=self.now)
        assert ss.set_engagement_mode(self.e, mode="live", by="Approver A", typed_confirmation="LIVE", confirm=True,
                                      now=self.now)["ok"]
        self.seal_id = fx.make_demo_seal(self.e, INC, now=self.now, authenticators=self.phones)
        self.plan = write_plan(self.e, targets=targets, needs_override=needs_override, connector_id=conns["graph"])
        from axoltek.swarm import live_executor
        self.signer = tk.SessionSigner.generate()
        r = live_executor._queue(self.e, self.plan, run_id="run-example", action_id="LIVE-CONTAINMENT",
                                 evidence_ids=["EV-1"], now=self.now)
        assert r["ok"], r
        assert cosign.is_live_card(cosign._card(self.e, r["card_id"], self.now))
        assert cosign._card_plan(cosign._card(self.e, r["card_id"], self.now)) == {
            "plan_id": PLAN_ID, "plan_sha256": self.plan["plan_sha256"], "incident_id": INC,
            "needs_override": needs_override}
        self.card_id = r["card_id"]
        self.item_id = None

    def first_approval(self, at=None, override=False):
        at = at or self.now + timedelta(seconds=40)
        assert hitl_queue.decide(self.e, self.card_id, "APPROVE", approver="Approver A", signer=self.signer)["ok"]
        card = cosign._card(self.e, self.card_id, at)
        self.item_id = card["items"][0]["item_id"]
        self.first_ticket = cosign._first_approval(self.e, self.item_id)["ticket_id"]
        proof = ad.verify_code(self.e, "approver-first", self.phones["approver-first"].code(at),
                               purpose=f"plan:{PLAN_ID}", bind=self.plan["plan_sha256"], now=at)
        assert proof is not None
        return cosign.record_device_approval(
            self.e, proof, role="first", card_id=self.card_id, item_id=self.item_id, ticket_id=self.first_ticket,
            cosign_id=None, plan_id=PLAN_ID, plan_sha256=self.plan["plan_sha256"], seal_id=self.seal_id,
            typed_name="Approver A", surface="desktop-gui", override_never_isolate=override, now=at)

    def phone_page(self, token, approver_id, at):
        return cosign.render_get(self.e, token, now=at, device_cookie=self.phones[approver_id].cookie)

    def phone_confirm(self, token, approver_id, name, at, extra=None, cookie=None, code=None):
        page = self.phone_page(token, approver_id, at)
        m = _CSRF.search(page)
        form = {"csrf": m.group(1) if m else "0" * 64, "typed_name": name,
                "device_code": code or self.phones[approver_id].code(at)}
        form.update(extra or {})
        return cosign.confirm(self.e, token, form, now=at, client={
            "gui_session": False, "device_cookie": cookie if cookie is not None else self.phones[approver_id].cookie})

    def verify(self, at, needs_override=False):
        return cosign.verify_plan_approvals(self.e, plan_id=PLAN_ID, plan_sha256=self.plan["plan_sha256"],
                                            seal_id=self.seal_id, item_id=self.item_id,
                                            first_ticket_id=self.first_ticket, needs_override=needs_override, now=at)


def token_of(link):
    return link.rsplit("/", 1)[1]


# ---------------------------------------------------------------------------------------- round trip ---
def test_live_plan_needs_two_device_bound_approvals(tmp_path, monkeypatch):
    w = World(tmp_path, monkeypatch)
    assert w.first_approval()["ok"]
    t1 = w.now + timedelta(seconds=60)
    assert not w.verify(t1).ok and w.verify(t1).reason_key == "swarm.live.refuse.approvals_invalid"
    box = Outbox()
    r = cosign.request_cosign(w.e, w.card_id, approver_id="approver-second", send=box, now=t1)
    assert r["ok"] and len(box.links("approver-second")) == 1
    token = token_of(box.links()[0])
    t2 = w.now + timedelta(seconds=80)
    page = w.phone_page(token, "approver-second", t2)
    assert "device_code" in page and "What will happen" in page and "user1@example.com" in page
    done = w.phone_confirm(token, "approver-second", "Approver B", t2)
    assert html.escape(cosign.PAGE_EN["swarm.cosign.page.done_live"]) in done
    chk = w.verify(t2)
    assert chk.ok and chk.reason_key is None and not chk.override_confirmed
    assert [(a[0], a[3]) for a in chk.approvers] == [("Approver A", "first"), ("Approver B", "second")]
    assert len({a[2] for a in chk.approvers}) == 2
    recs = json.loads(cosign.approvals_path(w.e).read_text(encoding="utf-8"))["approvals"]
    assert len(recs) == 2 and all(len(r["mac"]) == 64 for r in recs.values())
    audit = (w.e / "alerts" / "audit.jsonl").read_text(encoding="utf-8")
    assert "plan_approval_recorded" in audit and "cosign_confirmed" in audit
    # the finished approvals stop counting when the seal ends or a device is revoked
    assert not w.verify(w.now + timedelta(hours=9)).ok
    ad.revoke_device(w.e, "approver-second", w.phones["approver-second"].device_id, by="Approver A", confirm=True)
    assert not w.verify(t2).ok


def test_phone_page_needs_the_enrolled_phone_its_code_and_not_the_desktop(tmp_path, monkeypatch):
    w = World(tmp_path, monkeypatch)
    assert w.first_approval()["ok"]
    t = w.now + timedelta(seconds=80)
    box = Outbox()
    assert cosign.request_cosign(w.e, w.card_id, approver_id="approver-second", send=box, now=t)["ok"]
    token = token_of(box.links()[0])
    need_phone = html.escape(cosign.PAGE_EN["swarm.cosign.page.device_required"])
    assert need_phone in cosign.render_get(w.e, token, now=t)
    assert need_phone in w.phone_page(token, "approver-first", t)           # A's phone is not B's
    csrf = _CSRF.search(w.phone_page(token, "approver-second", t)).group(1)
    assert cosign.confirm(w.e, token, {"csrf": csrf, "typed_name": "Approver B", "device_code": "123456"}, now=t,
                          client={"gui_session": True, "device_cookie": w.phones["approver-second"].cookie}) == \
        cosign._message_page("swarm.cosign.page.other_device")
    assert need_phone in w.phone_confirm(token, "approver-second", "Approver B", t,
                                         cookie=w.phones["approver-first"].cookie)
    wrong = "000000" if w.phones["approver-second"].code(t) != "000000" else "111111"
    assert html.escape(cosign.PAGE_EN["swarm.cosign.page.device_code_wrong"]) in \
        w.phone_confirm(token, "approver-second", "Approver B", t, code=wrong)
    assert cosign.cosign_status(w.e, w.card_id, now=t)["state"] == "sent"
    assert not cosign.approvals_path(w.e).exists() or len(json.loads(
        cosign.approvals_path(w.e).read_text(encoding="utf-8"))["approvals"]) == 1


def test_no_seal_no_second_approval(tmp_path, monkeypatch):
    w = World(tmp_path, monkeypatch)
    assert w.first_approval()["ok"]
    t = w.now + timedelta(seconds=80)
    box = Outbox()
    assert cosign.request_cosign(w.e, w.card_id, approver_id="approver-second", send=box, now=t)["ok"]
    ss.revoke(w.e, w.seal_id, by="Approver A", reason="closed", now=t)
    page = w.phone_confirm(token_of(box.links()[0]), "approver-second", "Approver B", t)
    assert html.escape(cosign.PAGE_EN["swarm.cosign.page.no_seal"]) in page
    assert cosign.cosign_status(w.e, w.card_id, now=t)["state"] == "sent"


def test_never_isolate_override_needs_isolate_typed_by_both(tmp_path, monkeypatch):
    w = World(tmp_path, monkeypatch, needs_override="domain_controller")
    assert w.first_approval(override=False)["ok"]
    t = w.now + timedelta(seconds=80)
    box = Outbox()
    assert cosign.request_cosign(w.e, w.card_id, approver_id="approver-second", send=box, now=t)["ok"]
    token = token_of(box.links()[0])
    page = w.phone_page(token, "approver-second", t)
    assert "override_phrase" in page and "ISOLATE" in page
    refused = w.phone_confirm(token, "approver-second", "Approver B", t, extra={"override": "on",
                                                                             "override_phrase": "isolate"})
    assert html.escape(cosign.PAGE_EN["swarm.cosign.page.done_live"]) not in refused
    t2 = t + timedelta(seconds=30)
    ok = w.phone_confirm(token, "approver-second", "Approver B", t2, extra={"override": "on",
                                                                         "override_phrase": "ISOLATE"})
    assert html.escape(cosign.PAGE_EN["swarm.cosign.page.done_live"]) in ok
    chk = w.verify(t2, needs_override=True)
    assert not chk.ok and chk.reason_key == "swarm.live.refuse.override_missing"     # the first did not confirm it
    assert w.verify(t2, needs_override=False).ok


# ------------------------------------------------------------------------------------ blast radius ---
def test_approver_named_in_the_plan_is_excluded_and_a_backup_is_paged(tmp_path, monkeypatch):
    w = World(tmp_path, monkeypatch, targets=("approver.b@example.com",))
    assert w.first_approval()["ok"]
    t = w.now + timedelta(seconds=60)
    box = Outbox()
    assert cosign.request_cosign(w.e, w.card_id, approver_id="approver-second", send=box, now=t)["error"] == \
        "in_blast_radius"
    names = [a["id"] for a in cosign.list_second_approvers(w.e, first_approver="Approver A", card_id=w.card_id,
                                                           now=t)["approvers"]]
    assert "approver-second" not in names and "approver-backup_1" in names
    # without card_id (older GUI) nobody is filtered
    assert "approver-second" in [a["id"] for a in cosign.list_second_approvers(w.e, first_approver="Approver A")
                                 ["approvers"]]
    st = cosign.escalation_state(w.e, w.card_id, now=t)
    assert st["stage"] == "waiting" and st["breakout_budget_s"] == 29 * 60
    t5 = w.now + timedelta(minutes=6)
    r = cosign.escalation_tick(w.e, send=box, now=t5)
    assert r["ok"] and r["reminded"] == 0            # B is in the blast radius, A already decided
    assert cosign.escalation_state(w.e, w.card_id, now=t5)["stage"] == "reminded"
    t10 = w.now + timedelta(minutes=11)
    r = cosign.escalation_tick(w.e, send=box, now=t10)
    assert r["paged_backups"] == 1
    st = cosign.escalation_state(w.e, w.card_id, now=t10)
    assert st["stage"] == "backups_paged" and st["backups_paged"] == ["approver-backup_1"]
    backup_msgs = [m for a, m in box.sent if a == "approver-backup_1"]
    assert backup_msgs[-1]["event_class"] == "escalation_backup" and "/v1/cosign/" in backup_msgs[-1]["link"]
    assert cosign.escalation_tick(w.e, send=box, now=t10 + timedelta(minutes=1))["paged_backups"] == 0  # once only
    # the backup (in the seal? no) cannot approve until a seal includes them
    token = token_of(backup_msgs[-1]["link"])
    t11 = t10 + timedelta(seconds=30)
    page = w.phone_confirm(token, "approver-backup_1", "Approver C", t11)
    assert html.escape(cosign.PAGE_EN["swarm.cosign.page.no_seal"]) in page
    audit = (w.e / "alerts" / "audit.jsonl").read_text(encoding="utf-8")
    assert "approver_excluded" in audit and "escalation_backup_paged" in audit


def test_backup_in_a_new_seal_can_complete_the_approval(tmp_path, monkeypatch):
    w = World(tmp_path, monkeypatch, targets=("approver.b@example.com",))
    # war room re-sealed with A and the backup C (B is named in the alert)
    ss.revoke(w.e, w.seal_id, by="Approver A", reason="closed", now=w.now)
    t0 = w.now + timedelta(seconds=35)
    hs = ss.open_handshake(w.e, INC, requested_mode="live", opened_by="Approver A", now=t0)["handshake_id"]
    for aid, name in (("approver-first", "Approver A"), ("approver-backup_1", "Approver C")):
        r = ss.join(w.e, hs, approver_id=aid, typed_name=name, device_code=w.phones[aid].code(t0),
                    confirmed_mode="live", surface="desktop-gui", now=t0)
        assert r["ok"], r
    w.seal_id = r["seal_id"]
    assert w.first_approval(at=w.now + timedelta(seconds=70))["ok"]
    box = Outbox()
    t = w.now + timedelta(seconds=100)
    assert cosign.request_cosign(w.e, w.card_id, approver_id="approver-backup_1", send=box, now=t)["ok"]
    done = w.phone_confirm(token_of(box.links()[0]), "approver-backup_1", "Approver C", t)
    assert html.escape(cosign.PAGE_EN["swarm.cosign.page.done_live"]) in done
    assert w.verify(t).ok


def test_blast_radius_matching_rules(tmp_path):
    e = tmp_path / "eng"
    fx.make_demo_approvers(e, backups=0)
    assert ad.set_identities(e, "approver-second", ["b.user@example.com", "buser"], by="Approver A",
                             confirm=True)["ok"]
    f = cosign.blast_radius_conflict
    assert f(e, "approver-second", targets=["B.USER@example.com"]) == "target_identity"
    assert f(e, "approver-second", targets=["b.user@other.example.org"]) == "target_identity"   # UPN local part
    assert f(e, "approver-second", targets=["CORP\\buser"]) == "target_identity"                # SAM name
    assert f(e, "approver-second", targets=["c.user@example.com", "192.0.2.10"]) is None
    assert f(e, "approver-first", targets=["b.user@example.com"]) is None
    # Removing a name needs confirmation, and a removed name keeps counting for 30 days (R3).
    assert ad.set_identities(e, "approver-second", [], by="Approver A")["error"] == "confirm_required"
    assert ad.set_identities(e, "approver-second", [], by="Approver A", confirm=True)["ok"]
    assert f(e, "approver-second", targets=["b.user@example.com"]) == "target_identity"
    later = datetime.now(timezone.utc) + ad.IDENTITY_REMOVED_KEEP + timedelta(days=1)
    assert f(e, "approver-second", targets=["b.user@example.com"], now=later) is None


# ------------------------------------------------------------------------------ approval records ---
def test_record_device_approval_refusals(tmp_path, monkeypatch):
    w = World(tmp_path, monkeypatch)
    assert hitl_queue.decide(w.e, w.card_id, "APPROVE", approver="Approver A", signer=w.signer)["ok"]
    card = cosign._card(w.e, w.card_id, w.now)
    item = card["items"][0]["item_id"]
    at = w.now + timedelta(seconds=40)
    sha = w.plan["plan_sha256"]

    def proof(aid, when=at, purpose=f"plan:{PLAN_ID}", bind=sha):
        p = ad.verify_code(w.e, aid, w.phones[aid].code(when), purpose=purpose, bind=bind, now=when)
        assert p is not None
        return p

    def rec(p, **kw):
        args = dict(role="first", card_id=w.card_id, item_id=item, ticket_id="T-1", cosign_id=None, plan_id=PLAN_ID,
                    plan_sha256=sha, seal_id=w.seal_id, typed_name=p.name, surface="desktop-gui", now=at)
        args.update(kw)
        return cosign.record_device_approval(w.e, p, **args)

    pa = proof("approver-first")
    assert rec(pa, now=at + timedelta(minutes=5))["error"] == "proof_expired"
    assert rec(pa, plan_sha256="0" * 64)["error"] == "proof_expired"             # proof is bound to the plan hash
    assert rec(pa, typed_name="Approver B")["error"] == "wrong_name"
    assert rec(pa, seal_id="SEAL-00000000")["error"] == "seal_invalid"
    assert rec(pa, role="third")["error"] == "io_error"
    pc = proof("approver-backup_1")
    assert rec(pc)["error"] == "not_in_seal"
    assert rec(pa)["ok"]
    assert rec(pa, ticket_id="T-2")["error"] == "duplicate"                       # one code, one approval
    at2 = at + timedelta(seconds=30)
    pa2 = proof("approver-first", when=at2)
    assert rec(pa2, ticket_id="T-1", now=at2)["error"] == "duplicate"
    assert rec(pa2, role="second", ticket_id=None, cosign_id="CS-ABCDEFGH", now=at2)["error"] == "same_person"
    # a plan file edited after the proof was made
    p = w.e / "swarm" / "live" / "plans" / f"{PLAN_ID}.json"
    doc = json.loads(p.read_text(encoding="utf-8"))
    doc["steps"][0]["params"]["user"] = "user2@example.com"
    p.write_text(json.dumps(doc), encoding="utf-8")
    at3 = at2 + timedelta(seconds=30)
    assert rec(proof("approver-second", when=at3), role="second", ticket_id=None, cosign_id="CS-ABCDEFGH",
               now=at3)["error"] == "plan_changed"


def test_tampered_approval_record_is_ignored(tmp_path, monkeypatch):
    w = World(tmp_path, monkeypatch)
    assert w.first_approval()["ok"]
    t = w.now + timedelta(seconds=80)
    box = Outbox()
    assert cosign.request_cosign(w.e, w.card_id, approver_id="approver-second", send=box, now=t)["ok"]
    w.phone_confirm(token_of(box.links()[0]), "approver-second", "Approver B", t)
    assert w.verify(t).ok
    p = cosign.approvals_path(w.e)
    doc = json.loads(p.read_text(encoding="utf-8"))
    first = next(k for k, v in doc["approvals"].items() if v["role"] == "first")
    doc["approvals"][first]["override_never_isolate"] = True
    p.write_text(json.dumps(doc), encoding="utf-8")
    chk = w.verify(t)
    assert not chk.ok and chk.reason_key == "swarm.live.refuse.approvals_invalid"


def test_plan_changed_after_approval(tmp_path, monkeypatch):
    w = World(tmp_path, monkeypatch)
    assert w.first_approval()["ok"]
    p = w.e / "swarm" / "live" / "plans" / f"{PLAN_ID}.json"
    doc = json.loads(p.read_text(encoding="utf-8"))
    doc["target_identities"] = ["user9@example.com"]
    p.write_text(json.dumps(doc), encoding="utf-8")
    assert w.verify(w.now + timedelta(seconds=60)).reason_key == "swarm.live.refuse.plan_changed"


# -------------------------------------------------------------------------------- links / escalation ---
def test_first_answer_wins_between_parallel_links(tmp_path, monkeypatch):
    w = World(tmp_path, monkeypatch, backups=1)
    assert w.first_approval()["ok"]
    t = w.now + timedelta(seconds=80)
    box = Outbox()
    assert cosign.request_cosign(w.e, w.card_id, approver_id="approver-second", send=box, now=t)["ok"]
    assert cosign.request_cosign(w.e, w.card_id, approver_id="approver-backup_1", send=box, now=t,
                                 supersede=False)["ok"]
    tb, tc = token_of(box.links("approver-second")[0]), token_of(box.links("approver-backup_1")[0])
    assert html.escape(cosign.PAGE_EN["swarm.cosign.page.done_live"]) in w.phone_confirm(tb, "approver-second",
                                                                                         "Approver B", t)
    late = w.phone_confirm(tc, "approver-backup_1", "Approver C", t + timedelta(seconds=30))
    assert cosign.PAGE_EN["swarm.cosign.page.done_live"] not in late
    assert cosign.confirmed_record(w.e, w.card_id)["approver_id"] == "approver-second"
    data = json.loads(cosign.cosign_path(w.e).read_text(encoding="utf-8"))
    assert {r["reason"] for r in data["requests"].values() if r["state"] == "refused"} == {"answered_by_other"}


def test_escalation_reminds_primary_then_pages_backups_with_devices_only(tmp_path, monkeypatch):
    w = World(tmp_path, monkeypatch, backups=2, enrol_backup=True)
    box = Outbox()
    # the card is still pending (nobody approved yet): reminders go to both primary approvers
    assert cosign.escalation_tick(w.e, send=box, now=w.now + timedelta(minutes=2)) == \
        {"ok": True, "reminded": 0, "paged_backups": 0}
    r = cosign.escalation_tick(w.e, send=box, now=w.now + timedelta(minutes=6))
    assert r["reminded"] == 2 and {a for a, _ in box.sent} == {"approver-first", "approver-second"}
    assert all(m["event_class"] == "escalation_reminder" and m["link"] == "" and m["package_id"] == w.card_id
               for _, m in box.sent)
    r = cosign.escalation_tick(w.e, send=box, now=w.now + timedelta(minutes=11))
    assert r["paged_backups"] == 1                    # backup_2 has no enrolled phone and is not paged
    paged = [a for a, m in box.sent if m["event_class"] == "escalation_backup"]
    assert paged == ["approver-backup_1"]
    for _, m in box.sent:
        assert set(m) == set(notify.FIELDS)
        assert "example.com" not in json.dumps(m) and "192.0.2" not in json.dumps(m)


def test_escalation_settings(tmp_path):
    e = tmp_path / "eng"
    fx.make_demo_approvers(e, backups=0)
    assert cosign.get_escalation(e) == {"ok": True, "remind_primary_min": 5, "page_backups_min": 10,
                                        "breakout_budget_min": 29}
    assert cosign.save_escalation(e, remind_primary_min=1, page_backups_min=10, by="Approver A")["error"] == \
        "bad_value"
    assert cosign.save_escalation(e, remind_primary_min=10, page_backups_min=10, by="Approver A")["field"] == \
        "page_backups_min"
    assert cosign.save_escalation(e, remind_primary_min=5, page_backups_min=31, by="Approver A")["error"] == \
        "bad_value"
    assert cosign.save_escalation(e, remind_primary_min=3, page_backups_min=8, by="gpt-4o")["error"] == \
        "not_real_name"
    r = cosign.save_escalation(e, remind_primary_min=3, page_backups_min=8, by="Approver A")
    assert r["ok"] and r["remind_primary_min"] == 3 and r["page_backups_min"] == 8
    assert ss.get_settings(e)["escalation"]["remind_primary_min"] == 3
    assert ss.save_settings(e, seal_ttl_minutes=30, watch_minutes=60, edr_silent_minutes=30, by="Approver A")["ok"]
    assert cosign.get_escalation(e)["page_backups_min"] == 8               # one file, both writers keep the other


# --------------------------------------------------------------------------------- non-live cards ---
def test_non_live_card_says_a_person_carries_it_out(tmp_path):
    from axoltek.swarm.fixtures_approvals import SECOND_PERSON, FIRST_PERSON, make_demo_alerting
    e = tmp_path / "eng"
    fx.ensure_demo_scope(e)
    make_demo_alerting(e)
    s = tk.SessionSigner.generate()
    r = hitl_queue.propose(e, run_id="run-example", source="swarm", action_id="CRED-AUDIT", asset="192.0.2.30",
                           args={"port": 389, "task": "T2-CRED-AUDIT-01"}, tier=3, risk="R3",
                           approval_path="two_people", executable=True, not_executable_key=None,
                           card=hitl_queue.build_card("CRED-AUDIT", "192.0.2.30", port=389,
                                                      approval_path="two_people"))
    assert hitl_queue.decide(e, r["card_id"], "APPROVE", approver=FIRST_PERSON, signer=s)["ok"]
    box = Outbox()
    assert cosign.request_cosign(e, r["card_id"], approver_id="a2", send=box)["ok"]
    token = token_of(box.links()[0])
    page = cosign.render_get(e, token)
    assert "device_code" not in page
    csrf = _CSRF.search(page).group(1)
    done = cosign.confirm(e, token, {"csrf": csrf, "typed_name": SECOND_PERSON})
    assert done == cosign._message_page("swarm.cosign.page.done_record")


def test_module_text_is_honest():
    import inspect
    src = inspect.getsource(cosign)
    assert "later release" not in src and "swarm.cosign.page.done\"" not in src
    assert "swarm.cosign.page.done" not in cosign.PAGE_EN
    for key in ("done_live", "done_record", "device_code_label", "device_required", "device_code_wrong",
                "plan_title", "override_label", "blast_radius", "no_seal"):
        assert f"swarm.cosign.page.{key}" in cosign.PAGE_EN
