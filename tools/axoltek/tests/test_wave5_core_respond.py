# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 5 lane A: containment packages, decoys, detection replay, the respond demo, views and report parts
(contract 3.5-3.9). Synthetic engagements only (RFC 5737, example names); nothing leaves the process."""

import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))

from test_wave1_core_conductor import make_eng  # noqa: E402

from axoltek.swarm import decoy_keeper, hitl_queue, replay, responder, views  # noqa: E402
from axoltek.swarm.explain import REPLAY_SCENARIOS  # noqa: E402
from axoltek.swarm.explain import MESSAGE_KEYS  # noqa: E402
from axoltek.swarm.fixtures_respond import DEMO_OWNER, DEMO_SECOND  # noqa: E402

WEB = "192.0.2.10"
FILES = "192.0.2.20"
DC = "192.0.2.30"
NOW = datetime(2099, 1, 10, 12, 0, 0, tzinfo=timezone.utc)
TWO = [{"source": "alert", "evidence_id": None}, {"source": "decoy", "evidence_id": None}]


def trig(kind="alert", assets=(FILES,), signals=None, at=None):
    t = {"kind": kind, "at": (at or NOW - timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
         "assets": list(assets)}
    if signals is not None:
        t["signals"] = signals
    return t


# --------------------------------------------------------------------------------------- responder ---
def test_one_signal_is_a_draft_with_no_card(tmp_path):
    e = make_eng(tmp_path)
    r = responder.draft(e, trigger=trig(), run_id="r1", now=NOW)
    assert r["ok"] and r["card_id"] is None and r["state"] == "draft"
    assert r["refuse_key"] == "swarm.respond.one_signal" and r["signals"] == 1
    item = responder.load_index(e)["items"][0]
    assert item["trip_to_draft_s"] == 30
    d = responder.package_dir(e, r["response_id"])
    assert sorted(p.name for p in d.iterdir()) == sorted(responder.FILES)
    pkg = json.loads((d / "package.json").read_text(encoding="utf-8"))
    assert pkg["carried_out_by_a_person"] is True and pkg["released"] is None


def test_two_independent_signals_make_a_two_person_card(tmp_path):
    e = make_eng(tmp_path)
    r = responder.draft(e, trigger=trig(signals=TWO), run_id="r1", now=NOW)
    assert r["state"] == "waiting_two_people" and r["card_id"] and r["signals"] == 2
    card = next(c for c in hitl_queue.list_items(e, signer_key_id=None)["cards"] if c["card_id"] == r["card_id"])
    assert card["action_id"] == "CONTAINMENT" and card["tier"] == 3 and card["approval_path"] == "two_people"
    assert card["detail"]["kind"] == "containment"


def test_the_same_detector_twice_counts_once(tmp_path):
    e = make_eng(tmp_path)
    r = responder.draft(e, trigger=trig(signals=[{"source": "alert"}, {"source": "alert"}]), run_id="r1", now=NOW)
    assert r["signals"] == 1 and r["card_id"] is None


@pytest.mark.parametrize("assets", [(DC,), (), ("not-an-ip",), ("192.0.2.10; calc",)])
def test_never_isolate_or_no_device_is_refused(tmp_path, assets):
    e = make_eng(tmp_path)
    r = responder.draft(e, trigger=trig(assets=assets, signals=TWO), run_id="r1", now=NOW)
    assert r["ok"] and r["state"] == "refused" and r["refuse_key"] == "swarm.respond.never_isolate"
    assert r["card_id"] is None


@pytest.mark.parametrize("bad", [None, "alert", {"kind": "rm -rf"}, {"kind": "alert", "assets": "x"}])
def test_hostile_trigger_never_raises(tmp_path, bad):
    e = make_eng(tmp_path)
    r = responder.draft(e, trigger=bad, run_id="r1", now=NOW)
    assert isinstance(r, dict) and "ok" in r


def test_release_needs_two_real_different_people(tmp_path):
    e = make_eng(tmp_path)
    r = responder.draft(e, trigger=trig(signals=TWO), run_id="r1", now=NOW)
    rid = r["response_id"]
    assert responder.release(e, rid, names=[DEMO_OWNER], now=NOW)["error"] == "two_people"
    assert responder.release(e, rid, names=[DEMO_OWNER, " alex  example "], now=NOW)["error"] == "two_people"
    assert responder.release(e, rid, names=[DEMO_OWNER, "admin"], now=NOW)["error"] == "two_people"
    assert responder.release(e, "RSP-00000000", names=[DEMO_OWNER, DEMO_SECOND], now=NOW)["error"] == "not_found"
    assert responder.release(e, rid, names=[DEMO_OWNER, DEMO_SECOND], now=NOW) == {"ok": True, "state": "released"}
    pkg = json.loads((responder.package_dir(e, rid) / "package.json").read_text(encoding="utf-8"))
    assert pkg["released"]["by"] == [DEMO_OWNER, DEMO_SECOND]
    assert responder.release(e, rid, names=[DEMO_OWNER, DEMO_SECOND], now=NOW)["error"] == "not_found"


def test_package_dir_refuses_path_tricks(tmp_path):
    e = make_eng(tmp_path)
    for bad in ("../x", "RSP-zzzzzzzz", "RSP-0000000a/..", "", None):
        assert responder.package_dir(e, bad) is None


def test_old_drafts_expire(tmp_path):
    e = make_eng(tmp_path)
    responder.draft(e, trigger=trig(), run_id="r1", now=NOW)
    assert responder.expire_drafts(e, now=NOW + timedelta(hours=responder.DRAFT_EXPIRY_H + 1)) == 1


def test_damaged_index_reads_as_empty(tmp_path):
    e = make_eng(tmp_path)
    responder.draft(e, trigger=trig(), run_id="r1", now=NOW)
    responder.index_path(e).write_text("{broken", encoding="utf-8")
    assert responder.load_index(e)["items"] == []


# ------------------------------------------------------------------------------------------ decoys ---
def test_decoys_are_capped_at_three_and_skip_never_touch(tmp_path):
    hosts = [{"ip": f"192.0.2.{i}", "hostname": f"h{i}.example.org", "ports": [445]} for i in range(10, 16)]
    hosts.append({"ip": DC, "hostname": "dc01.example.org", "role": "domain controller", "ports": [88, 445]})
    e = make_eng(tmp_path, hosts=hosts)
    r = decoy_keeper.propose(e, run_id="r1", now=NOW)
    assert r["ok"] and r["proposals"] == 3 and len(r["items"]) == 3
    assert DC not in {i["asset"] for i in r["items"]}
    assert all(i["card_id"] for i in r["items"])
    assert decoy_keeper.propose(e, run_id="r1", now=NOW)["proposals"] == 0


def test_decoy_release_place_retire_and_expiry(tmp_path):
    e = make_eng(tmp_path)
    p = decoy_keeper.propose(e, run_id="r1", now=NOW)["items"][0]
    pid = p["proposal_id"]
    assert decoy_keeper.mark_placed(e, pid, by=DEMO_OWNER, now=NOW)["error"] == "not_released"
    assert decoy_keeper.release(e, pid, names=[DEMO_OWNER], now=NOW)["error"] == "two_people"
    rel = decoy_keeper.release(e, pid, names=[DEMO_OWNER, DEMO_SECOND], now=NOW)
    assert rel["ok"] and rel["register_entry_id"]
    assert decoy_keeper.mark_placed(e, pid, by="admin", now=NOW)["error"] == "not_real_name"
    assert decoy_keeper.mark_placed(e, "DP-00000000", by=DEMO_OWNER, now=NOW)["error"] == "not_found"
    assert decoy_keeper.mark_placed(e, pid, by=DEMO_OWNER, now=NOW)["state"] == "placed"
    assert decoy_keeper.sweep(e, now=NOW)["active"] == 1
    later = NOW + timedelta(days=400)
    sw = decoy_keeper.sweep(e, now=later)
    assert sw["ok"] and sw["expired"] >= 1
    assert next(x for x in decoy_keeper.load(e)["proposals"] if x["proposal_id"] == pid)["state"] == "expired"
    assert decoy_keeper.retire(e, pid, by="", now=later)["error"] == "not_real_name"
    assert decoy_keeper.retire(e, pid, by=DEMO_OWNER, now=later)["state"] == "retired"


def test_view_sweep_is_read_only(tmp_path):
    e = make_eng(tmp_path)
    decoy_keeper.propose(e, run_id="r1", now=NOW)
    before = decoy_keeper.path(e).read_bytes()
    assert decoy_keeper.sweep(e, now=NOW + timedelta(days=400), write=False)["ok"]
    assert decoy_keeper.path(e).read_bytes() == before


def test_every_decoy_type_releases(tmp_path):
    e = make_eng(tmp_path, hosts=[{"ip": "192.0.2.40", "hostname": "db.example.org", "ports": [1433]},
                                  {"ip": "192.0.2.41", "hostname": "web.example.org", "ports": [80]},
                                  {"ip": "192.0.2.42", "hostname": "fs.example.org", "ports": [445]}])
    items = decoy_keeper.propose(e, run_id="r1", now=NOW)["items"]
    assert len(items) == 3
    for it in items:
        assert decoy_keeper.release(e, it["proposal_id"], names=[DEMO_OWNER, DEMO_SECOND], now=NOW)["ok"], it


# ------------------------------------------------------------------------------------------ replay ---
def test_golden_scenarios_all_fire(tmp_path):
    e = make_eng(tmp_path)
    res = replay.run(e, now=NOW)
    assert res["ok"] and res["scenarios"] >= 3 and res["fired"] == res["scenarios"]
    assert res["partial"] == 0 and res["missed"] == 0
    doc = replay.load(e)
    assert all(i["title"]["key"] in MESSAGE_KEYS for i in doc["items"])


@pytest.mark.parametrize("mutate", [
    lambda d: d.update(schema="x"), lambda d: d.update(scenario_id="made_up"),
    lambda d: d.update(techniques=["T1"]), lambda d: d.update(phase="nope"),
    lambda d: d.update(expected=["Bad Rule!"]), lambda d: d.update(events=[]),
    lambda d: d.update(events=[{}] * (replay.MAX_EVENTS + 1)),
])
def test_an_invalid_scenario_refuses_the_whole_set(tmp_path, mutate):
    e = make_eng(tmp_path)
    d = tmp_path / "sc"
    d.mkdir()
    for i, f in enumerate(sorted(replay.SCENARIOS_DIR.glob("*.json"))):
        doc = json.loads(f.read_text(encoding="utf-8"))
        if i == 0:
            mutate(doc)
        (d / f.name).write_text(json.dumps(doc), encoding="utf-8")
    res = replay.run(e, now=NOW, scenarios_dir=d)
    assert res["ok"] is False and res["error"] == "scenarios_invalid"
    assert replay.load(e) is None


def test_unreadable_or_empty_scenario_folder(tmp_path):
    e = make_eng(tmp_path)
    assert replay.run(e, scenarios_dir=tmp_path / "missing")["error"] == "scenarios_invalid"
    d = tmp_path / "sc"
    d.mkdir()
    (d / "a.json").write_text("{not json", encoding="utf-8")
    assert replay.run(e, scenarios_dir=d)["error"] == "scenarios_invalid"


def test_replay_data_files_carry_no_real_identifiers():
    for f in replay.SCENARIOS_DIR.glob("*.json"):
        text = f.read_text(encoding="utf-8")
        for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
            assert ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.", "10.", "192.168.", "127.")), (f, ip)


# ---------------------------------------------------------------------------------- package cards ---
def test_containment_card_released_by_two_people_through_the_queue(tmp_path):
    """A CONTAINMENT card approved by two people ends DONE with ``package_released``; nothing is executed."""
    from test_wave3_core_consumer import apply_run
    from axoltek.swarm import cosign
    from axoltek.swarm.fixtures_approvals import OutboxSender, confirm_cosign_from_outbox, make_demo_alerting
    from axoltek.swarm.blackboard import load_records
    from axoltek.trust import tickets as tk
    e = make_eng(tmp_path)
    r = responder.draft(e, trigger=trig(signals=TWO), run_id="r1", now=datetime.now(timezone.utc))
    s = tk.SessionSigner.generate()
    assert hitl_queue.decide(e, r["card_id"], "APPROVE", approver=DEMO_OWNER, signer=s)["state"] == "waiting_second"
    _c, _code, probe = apply_run(e, tmp_path, s)
    assert responder.load_index(e)["items"][0]["state"] == "waiting_two_people"
    make_demo_alerting(e)
    box = OutboxSender(tmp_path / "outbox.jsonl")
    assert cosign.request_cosign(e, r["card_id"], approver_id="a2", send=box)["ok"]
    confirm_cosign_from_outbox(e, box, DEMO_SECOND)
    assert hitl_queue.finalize_cosigned(e, signer=s)["finalized"] == [r["card_id"]]
    _c, _code, probe = apply_run(e, tmp_path, s)
    assert probe.calls == []
    assert responder.load_index(e)["items"][0]["state"] == "released"
    outs = [x for x in load_records(e)[0] if x.get("action_id") == "CONTAINMENT" and x["kind"] == "outcome"]
    assert len(outs) == 1 and outs[0]["data"]["outcome"] == "package_released"
    assert outs[0]["msg"]["key"] == "swarm.respond.released"


# ------------------------------------------------------------------------------- demo, views, report ---
@pytest.fixture
def demo(tmp_path, _isolated_home):
    # Function scope on purpose: a module-scoped fixture runs before the per-test isolated home is set, so its
    # head anchors would be written to the real profile (and then read back from a different home as "changed").
    from axoltek.swarm.fixtures import make_demo_run
    e = tmp_path / "w5demo" / "eng"
    e.parent.mkdir()
    e.mkdir()
    res = make_demo_run(e, "respond")
    assert res["ok"], res
    return e


def test_demo_views(demo):
    ex = views.get_exec(demo)
    assert ex["ok"] and ex["available"] and ex["totals"]["succeeded"] == 1 and ex["totals"]["refused"] == 1
    rs = views.get_response(demo)
    assert rs["ok"] and {i["state"] for i in rs["items"]} >= {"released", "waiting_two_people", "draft"}
    dv = views.get_decoys(demo)
    assert dv["ok"] and dv["available"]
    rv = views.get_replay(demo)
    assert rv["ok"] and rv["totals"] == {"fired": len(REPLAY_SCENARIOS) - 2, "partial": 1, "missed": 1}
    w = views.get_watcher(demo)
    assert w["ok"] and w["watcher"]["llm_spend_spikes"] == 1 if "watcher" in w else w["llm_spend_spikes"] == 1
    au = views.get_audit(demo)
    assert au["ok"] and "heads" in au and au["heads_intact"] is True
    st = views.get_status(demo)
    assert st["ceremony"]["state"] in ("not_done", "active", "catalogue_changed", "revoked", "damaged")
    assert st["sandbox"]["state"] in ("never", "verified", "partial", "unavailable", "stale")


def test_demo_cards_show_every_detail_kind(demo):
    kinds = {(c.get("detail") or {}).get("kind") for c in hitl_queue.list_items(demo, signer_key_id=None)["cards"]}
    assert {"catalogue", "containment", "decoy"} <= kinds


def test_response_file_is_confined(demo):
    rid = views.get_response(demo)["items"][0]["response_id"]
    ok = views.response_file(demo, rid, "containment.md")
    assert ok["ok"] and Path(ok["path"]).is_file()
    assert views.response_file(demo, rid, "../scope.json")["error"] == "bad_name"
    assert views.response_file(demo, rid, "package.json")["ok"] in (True, False)
    assert views.response_file(demo, "RSP-00000000", "containment.md")["error"] == "not_found"
    assert views.response_file(demo, "../../x", "containment.md")["error"] in ("not_found", "bad_name")


def test_views_never_raise_on_garbage(tmp_path):
    for fn in (views.get_exec, views.get_response, views.get_decoys, views.get_replay):
        assert fn(None)["ok"] is False
        assert fn(tmp_path / "missing")["ok"] is False
    e = make_eng(tmp_path)
    (e / "swarm").mkdir(exist_ok=True)
    (e / "swarm" / "replay.json").write_text("[]", encoding="utf-8")
    (e / "swarm" / "decoys.json").write_text("nope", encoding="utf-8")
    assert views.get_replay(e)["ok"] and views.get_replay(e)["available"] is False
    assert views.get_decoys(e)["ok"]


def test_report_parts_are_counts_only_and_public_is_masked(demo):
    from axoltek.swarm import report_view
    full = report_view.adaptive_section(demo)
    pub = report_view.adaptive_public_section(demo)
    assert full and pub
    for part in (full, pub):
        assert part["executions"]["succeeded"] == 1 and part["replay"]["totals"]["fired"] == len(REPLAY_SCENARIOS) - 2
        assert part["respond"]["released"] == 1 and part["trust"]["heads_intact"] is True
    text = json.dumps({k: pub[k] for k in ("executions", "respond", "decoys", "replay", "trust")})
    assert not re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text)
    assert "example-tool" not in text and "RSP-" not in text and "DP-" not in text
    tempo = {i["kind"]: i for i in full["tempo"]["items"]}
    assert tempo["trip_to_draft"]["seconds"] == 40


def test_demo_messages_are_catalogued(demo):
    from axoltek.swarm.blackboard import load_records
    for r in load_records(demo)[0]:
        if r.get("msg"):
            assert r["msg"]["key"] in MESSAGE_KEYS
