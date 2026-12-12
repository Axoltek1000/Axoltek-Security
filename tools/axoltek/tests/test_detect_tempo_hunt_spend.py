# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Detect lane: D-4 tempo correlator, D-3 post-patch hunt and D-6 LLM spend anomalies.
Offline; fixtures and tmp_path only."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from axoltek.compromise import event_importers as ei
from axoltek.compromise import llm_spend as ls
from axoltek.compromise import post_patch_hunt as ph
from axoltek.compromise.egress import EgressClassifier
from axoltek.graph import AttackGraph
from axoltek.graph import tempo

FIX = Path(__file__).parent / "fixtures" / "detect"


# ---------------------------------------------------------------------------
# D-4 tempo
# ---------------------------------------------------------------------------

def test_identity_key_normalises_across_planes():
    assert tempo.identity_key("EXAMPLE\\svc-web") == "svc-web"
    assert tempo.identity_key("svc-web@example.test") == "svc-web"
    assert tempo.identity_key("arn:aws:iam::111122223333:user/svc-web") == "svc-web"
    assert tempo.identity_key("arn:aws:sts::1:assumed-role/app/session1", {"session1": "bob"}) == "bob"
    assert tempo.identity_key("") == ""


def test_agent_session_scores_agent_like(tmp_path):
    res = tempo.correlate_tempo(ei.iter_jsonl(FIX / "tempo" / "agent_session.jsonl"))
    top = res["identities"][0]
    assert top["identity"] == "svc-web" and top["label"] == "agent-like"
    assert top["events"] == 28 and top["max_events_per_minute"] == 28 and top["peak_events_30s"] >= 27
    assert top["control_planes"] == ["cloud", "db", "host", "identity"]
    assert top["seconds_anomaly_to_privilege"] == 40.0
    assert top["counter_ids"] == ["C16"] and top["mandiant_layer"] == 3
    human = [i for i in res["identities"] if i["identity"] == "carol"][0]
    assert human["label"] == "human-like" and human["first_anomaly"] is None
    assert res["basis"] == "measured" and res["summary"]["agent_like_identities"] == 1
    assert all(t["identity"] == "svc-web" for t in res["timeline"])
    markers = {t["marker"] for t in res["timeline"]}
    assert {"anomaly", "privilege_change"} <= markers
    out = tempo.write_tempo(res, tmp_path)
    assert out == tmp_path / "findings" / "tempo.json"
    assert tempo.load_tempo(tmp_path)["summary"]["max_agent_tempo_score"] == top["agent_tempo_score"]


def test_tempo_absent_file_is_not_assessed(tmp_path):
    assert tempo.load_tempo(tmp_path) is None


def test_tempo_on_imported_logs_and_custom_predicates():
    evs = ei.import_directory(FIX / "logs")
    res = tempo.correlate_tempo(evs)
    assert res["summary"]["identities"] >= 5
    assert res["window"]["start"] <= res["window"]["end"]
    flagged = tempo.correlate_tempo(evs, is_anomaly=lambda e: True, is_privilege_change=lambda e: False)
    assert all(i["seconds_anomaly_to_privilege"] is None for i in flagged["identities"])


def test_tempo_skips_events_without_identity_or_time():
    res = tempo.correlate_tempo([{"timestamp": "", "identity": "x"}, {"timestamp": "2026-11-17T10:00:00Z"}])
    assert res["summary"]["events_without_identity_or_time"] == 2 and res["identities"] == []


def test_score_bounds():
    assert tempo.score_identity(0, 1, None) == 0
    assert tempo.score_identity(1000, 6, 1) == 100
    assert tempo.label_for(69) == "suspicious-tempo" and tempo.label_for(70) == "agent-like"


def test_tempo_chains_onto_attack_graph():
    res = tempo.correlate_tempo(ei.iter_jsonl(FIX / "tempo" / "agent_session.jsonl"))
    g = AttackGraph()
    assert tempo.add_tempo_to_graph(g, res) == 1
    node = g.get_node("identity:svc-web")
    assert node.properties["tempo_label"] == "agent-like"
    assert len([e for e in g.edges if e.source == "identity:svc-web"]) == 4
    assert not any(e.is_hypothesis for e in g.edges)


# ---------------------------------------------------------------------------
# D-3 post-patch hunt
# ---------------------------------------------------------------------------

@pytest.fixture()
def clf():
    return EgressClassifier(use_intel=False)


def test_post_patch_hunt_end_to_end(clf, tmp_path):
    col = ph.load_collection(FIX / "hunt" / "collection.json")
    bl = json.loads((FIX / "hunt" / "baselines.json").read_text(encoding="utf-8"))
    res = ph.run_post_patch_hunt(col, "2026-11-01", baselines=bl, classifier=clf, cve="CVE-2026-0001")
    hosts = {h["hostname"]: h["checks"] for h in res["hosts"]}
    gw = hosts["gw01.example.test"]
    assert [i["path"] for i in gw["web_root_new_files"]["items"]] == ["/var/www/html/uploads/cl1217.jsp"]
    assert [i["name"] for i in gw["new_local_admins"]["items"]] == ["artexprobe"]
    assert [i["name"] for i in gw["new_ad_admins"]["items"]] == ["svc-probe"]  # Marketing group ignored
    assert [i["name"] for i in gw["new_scheduled_tasks"]["items"]] == ["\\Updater"]
    assert gw["new_services"]["status"] == "pass"
    assert [i["fingerprint"] for i in gw["new_authorized_keys"]["items"]] == ["SHA256:new"]
    cats = sorted(i["category"] for i in gw["suspicious_egress"]["items"])
    assert cats == ["tunnel", "webhook"]
    web02 = hosts["web02.example.test"]
    assert web02["web_root_new_files"]["status"] == "pass"
    assert web02["new_ad_admins"]["status"] == "not_assessed"
    assert web02["suspicious_egress"]["status"] == "pass"
    win = hosts["win01.example.test"]
    assert [i["name"] for i in win["new_services"]["items"]] == ["updsvc"]
    assert win["new_services"]["items"][0]["reason"] == "absent_from_baseline"
    assert win["new_scheduled_tasks"]["status"] == "pass"
    assert res["summary"]["verdict"] == "review_required"
    for item in res["items"]:
        assert item["check_id"].startswith("D3-") and item["counter_ids"] and 1 <= item["mandiant_layer"] <= 5
        assert item["cve"] == "CVE-2026-0001"
    out = ph.write_hunt(res, tmp_path)
    assert json.loads(out.read_text(encoding="utf-8"))["summary"]["hosts"] == 3


def test_hunt_requires_valid_date(clf):
    with pytest.raises(ValueError):
        ph.hunt_host({"hostname": "x"}, "not a date", classifier=clf)


def test_hunt_with_no_data_is_not_assessed(clf):
    res = ph.run_post_patch_hunt([{"hostname": "empty"}], "2026-11-01", classifier=clf)
    assert res["summary"]["verdict"] == "not_assessed"
    assert all(c["status"] == "not_assessed" for c in res["hosts"][0]["checks"].values())
    assert ph.run_post_patch_hunt([], "2026-11-01", classifier=clf)["summary"]["verdict"] == "not_assessed"


def test_local_read_only_collectors(tmp_path):
    root = tmp_path / "www"
    (root / "up").mkdir(parents=True)
    (root / "up" / "shell.php").write_text("data only", encoding="utf-8")
    (root / "img.png").write_bytes(b"\x89PNG")
    files = ph.collect_web_root_files([root, tmp_path / "missing"], since="2000-01-01T00:00:00Z")
    assert [Path(f["path"]).name for f in files] == ["shell.php"]
    assert ph.collect_web_root_files([root], since="2999-01-01T00:00:00Z") == []
    ssh = tmp_path / "home" / "root" / ".ssh"
    ssh.mkdir(parents=True)
    (ssh / "authorized_keys").write_text(
        "# comment\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl probe@vps\n"
        'from="10.0.0.1" ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 admin\nnot a key\n', encoding="utf-8")
    keys = ph.collect_authorized_keys([ssh / "authorized_keys", tmp_path / "nope"])
    assert len(keys) == 2 and keys[0]["user"] == "root" and keys[0]["fingerprint"].startswith("SHA256:")
    assert keys[0]["comment"] == "probe@vps" and keys[1]["options"].startswith("from=")


def test_hunt_for_kev_items(tmp_path, clf):
    (tmp_path / "intel").mkdir()
    (tmp_path / "intel" / "kev-emergency.json").write_text(json.dumps({"items": [
        {"cve": "CVE-2026-1111", "asset": "gw01.example.test", "product": "gw", "kev_date_added": "2026-11-01",
         "sla_hours": 72, "due_by": None, "state": "patched", "ticket_ref": None},
        {"cve": "CVE-2026-2222", "asset": "web02.example.test", "kev_date_added": "2026-11-01", "state": "patched"},
        {"cve": "CVE-2026-3333", "asset": "unknown.example.test", "kev_date_added": "2026-11-01", "state": "verified"},
        {"cve": "CVE-2026-4444", "asset": "gw01.example.test", "kev_date_added": "2026-11-01", "state": "open"},
    ]}), encoding="utf-8")
    col = ph.load_collection(FIX / "hunt" / "collection.json")
    out = {o["cve"]: o for o in ph.hunt_for_kev_items(tmp_path, col, clf)}
    assert out["CVE-2026-1111"]["hunt"] == "review_required" and out["CVE-2026-1111"]["proposed_state"] == "patched"
    assert out["CVE-2026-2222"]["proposed_state"] == "hunted"
    assert out["CVE-2026-3333"]["hunt"] == "not_assessed"
    assert "CVE-2026-4444" not in out
    assert ph.hunt_for_kev_items(tmp_path / "none", col, clf) == []


def test_load_collection_shapes(tmp_path):
    f = tmp_path / "c.json"
    f.write_text(json.dumps({"hostname": "a"}), encoding="utf-8")
    assert ph.load_collection(f) == [{"hostname": "a"}]
    f.write_text("broken", encoding="utf-8")
    assert ph.load_collection(f) == []


def test_egress_classifier_with_intel_file(tmp_path):
    f = tmp_path / "egress-categories.json"
    f.write_text(json.dumps({"categories": {"webhook": ["capture.example.test"]}}), encoding="utf-8")
    c = EgressClassifier(intel_path=f)
    assert c.classify("a.capture.example.test") == "webhook"
    assert c.classify("API.OPENAI.COM.") == "llm_api"
    assert c.classify("notwebhook.site.example") is None
    assert c.classify(None) is None
    assert EgressClassifier(categories={"oast": ["oob.example.test"]}).classify("x.oob.example.test") == "oast"


# ---------------------------------------------------------------------------
# D-6 LLM spend anomalies
# ---------------------------------------------------------------------------

def test_openai_spike_new_key_new_model(tmp_path):
    recs = ls.import_usage(FIX / "llm" / "openai_usage.csv")
    assert recs[0].provider == "openai" and recs[0].key_id.startswith("...f456#")
    res = ls.analyse_spend(recs)
    ids = [i["check_id"] for i in res["items"]]
    assert "D6-spend-spike" in ids and "D6-new-key" in ids and "D6-new-model" in ids
    spike = [i for i in res["items"] if i["check_id"] == "D6-spend-spike"][0]
    assert spike["spend"] == 961.0 and spike["counter_ids"] == ["C13"]
    new_key = [i for i in res["items"] if i["check_id"] == "D6-new-key"][0]
    assert new_key["key_id"].startswith("...6655#")
    out = ls.write_spend_findings(res, tmp_path)
    assert "key_zz9988776655" not in out.read_text(encoding="utf-8")


def test_anthropic_and_azure_steady_usage_is_clean():
    for name, prov in (("anthropic_usage.csv", "anthropic"), ("azure_openai_cost.csv", "azure_openai")):
        recs = ls.import_usage(FIX / "llm" / name)
        assert recs and recs[0].provider == prov
        assert ls.analyse_spend(recs)["items"] == []
    az = ls.import_usage(FIX / "llm" / "azure_openai_cost.csv")
    assert az[0].region == "eastus" and az[0].cost == 1.25 and az[0].day == "2026-11-08"


def test_litellm_key_churn():
    res = ls.analyse_spend(ls.import_usage(FIX / "llm" / "litellm_spend.json"))
    churn = [i for i in res["items"] if i["check_id"] == "D6-key-churn"]
    assert churn and churn[0]["short_lived_keys"] == 6
    assert ls.analyse_spend(ls.import_usage(FIX / "llm" / "litellm_spend.json"), churn_threshold=10)["items"]


def test_bedrock_new_region_model_and_masked_arn():
    recs = ls.import_usage(FIX / "llm" / "bedrock_invocations.jsonl")
    assert recs[0].provider == "bedrock" and recs[0].input_tokens == 1000
    res = ls.analyse_spend(recs)
    regions = [i["region"] for i in res["items"] if i["check_id"] == "D6-new-region"]
    assert regions == ["ap-southeast-3"]
    assert any(i["check_id"] == "D6-new-model" for i in res["items"])
    assert all("111122223333" not in json.dumps(i) for i in res["items"])


def test_spend_edge_cases(tmp_path):
    assert ls.analyse_spend([])["status"] == "not_assessed"
    assert ls.import_usage(tmp_path / "missing.csv") == []
    one = tmp_path / "one.csv"
    one.write_text("date,model,cost\n2026-11-17,gpt,1.0\nbad-date,gpt,2\n", encoding="utf-8")
    recs = ls.import_usage(one, provider="openai")
    assert len(recs) == 1 and recs[0].key_id == "unknown-key"
    assert ls.analyse_spend(recs)["status"] == "insufficient_baseline"
    assert ls.mask_key("sk-short") == "sk-short" and ls.mask_key("") == "unknown-key"


def test_mask_key_never_collides_on_shared_suffix():
    a = ls.mask_key("hashed_base_key_0001")
    b = ls.mask_key("hashed_churn_key_0001")
    assert a != b and a.startswith("...0001#") and "hashed" not in a
    assert ls.mask_key("arn:aws:iam::111122223333:user/x").startswith("arn:...user/x#")


# --- review regressions -------------------------------------------------------

def test_kev_hunt_matches_ip_asset_and_never_closes_unassessed(tmp_path, clf):
    (tmp_path / "intel").mkdir()
    (tmp_path / "intel" / "kev-emergency.json").write_text(json.dumps({"items": [
        {"cve": "CVE-2026-5555", "asset": "10.0.0.5", "kev_date_added": "2026-11-01", "state": "patched"},
        {"cve": "CVE-2026-6666", "asset": "empty01", "kev_date_added": "2026-11-01", "state": "patched"},
        {"cve": "CVE-2026-7777", "asset": "10.0.0.5", "kev_date_added": "not-a-date", "state": "patched"},
    ]}), encoding="utf-8")
    col = [{"hostname": "web05", "ip": "10.0.0.5", "local_admins": [], "connections": []},
           {"hostname": "empty01"}]  # nothing collected -> every check not_assessed
    out = {o["cve"]: o for o in ph.hunt_for_kev_items(tmp_path, col, clf)}
    assert out["CVE-2026-5555"]["proposed_state"] == "hunted"
    assert out["CVE-2026-6666"]["hunt"] == "not_assessed"
    assert out["CVE-2026-6666"]["proposed_state"] == "patched"
    assert out["CVE-2026-7777"]["hunt"] == "not_assessed"


def test_spend_tolerates_malformed_jsonl_rows_and_huge_timestamps(tmp_path):
    p = tmp_path / "usage.jsonl"
    p.write_text('{"timestamp": "2026-11-01T00:00:00Z", "cost": 1, "model": "m"}\n{oops\n'
                 '{"timestamp": 99999999999999999999, "cost": 1}\n', encoding="utf-8")
    recs = ls.import_usage(p)
    assert len(recs) == 1 and recs[0].model == "m"


def test_tempo_never_invents_org_response_times():
    res = tempo.correlate_tempo(ei.iter_jsonl(FIX / "tempo" / "agent_session.jsonl"))
    assert res["summary"]["mttd_minutes"] is None and res["summary"]["mttc_minutes"] is None
    assert res["organisation_response"]["basis"] == "not_measured"
