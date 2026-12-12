# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""M3 Wave D lane CORE: deterministic plain-language decision cards (contract 2.4, 3.2, 6.1-6.4, 7.1)."""

from __future__ import annotations

import copy
import json
from datetime import datetime, timezone

import pytest

from axoltek.swarm import fixtures_warroom as fw
from axoltek.swarm import warroom as wr
from axoltek.swarm import warroom_cards as wc

NOW = datetime.now(timezone.utc).replace(microsecond=0)


@pytest.fixture(scope="module")
def harness(tmp_path_factory):
    import os
    from pathlib import Path
    from unittest import mock
    home = tmp_path_factory.mktemp("home-cards")
    with mock.patch.dict(os.environ, {"HOME": str(home), "USERPROFILE": str(home)}), \
            mock.patch.object(Path, "home", lambda: home):
        h = fw.WarroomHarness(tmp_path_factory.mktemp("cards") / "eng", now=NOW)
        yield h


def _card(h):
    c = wr.latest_card(h.eng, h.incident_id, h.card_id)
    assert c is not None
    return c


# ------------------------------------------------------------------------------------------ templates ---
def test_templates_load_and_cover_every_class_verb_and_bundle():
    t = wc.load_templates()
    assert t["schema"] == "axoltek.warroom.card-templates/1" and t["version"] == wc.TEMPLATE_VERSION
    assert set(t["detections"]) == set(wc.DETECTION_CLASSES)
    from axoltek.swarm.explain import LIVE_VERBS
    assert set(t["verbs"]) == set(LIVE_VERBS)
    for cls in wc.ADVICE_CLASSES:
        assert t["detections"][cls]["advice"] is True


def test_message_keys_are_complete_and_well_formed():
    keys = set(wc.MESSAGE_KEYS)
    assert len(keys) == len(wc.MESSAGE_KEYS)                      # no duplicates
    assert all(k.startswith("wr.") for k in keys)
    for cls in wc.DETECTION_CLASSES:
        for f in wc.DETECTION_FIELDS:
            assert f"wr.det.{cls}.{f}" in keys
    for cls in wc.ASSET_CLASSES:
        assert f"wr.asset.{cls}.label" in keys and f"wr.asset.{cls}.why" in keys
    for st in wc.CARD_STATES:
        assert f"wr.state.{st}" in keys
    for k in wc.COMPOSITION_KEYS:
        assert k in keys


def test_tampered_templates_are_refused(tmp_path):
    t = json.loads(wc.TEMPLATE_PATH.read_text(encoding="utf-8"))
    bad = copy.deepcopy(t)
    bad["detections"]["token_replay"]["params"]["what"].append("password")   # a param outside the allowed set
    p = tmp_path / "t.json"
    p.write_text(json.dumps(bad), encoding="utf-8")
    with pytest.raises(wc.TemplateError):
        wc.load_templates(p)
    bad = copy.deepcopy(t)
    del bad["detections"]["edge_log_silence"]
    p.write_text(json.dumps(bad), encoding="utf-8")
    with pytest.raises(wc.TemplateError):
        wc.load_templates(p)


def test_asset_classes_map():
    a = wc.load_asset_classes()
    assert set(a["classes"]) >= set(wc.ASSET_CLASSES) and a["plan_assets"] == ["axoltek"]


# ------------------------------------------------------------------------------------------ values ---
@pytest.mark.parametrize("v,ok", [(3, True), (2.5, True), ("user.one@example.com", True), ("192.0.2.10", True),
                                  ("<script>", False), ("a b", False), (True, False), (None, False),
                                  ("x" * 300, False), (float("nan"), False)])
def test_param_value(v, ok):
    assert (wc.param_value(v) is not None) is ok


def test_clean_facts_keeps_only_known_safe_values():
    f = wc.clean_facts({"asns": 3, "minutes_silent": 45, "tool": "rclone", "evil": 1, "hosts": "<b>",
                        "drivers": ["a"], "baseline_days": -1})
    assert f.get("asns") == 3 and f.get("minutes_silent") == 45 and f.get("tool") == "rclone"
    assert "hosts" not in f and "drivers" not in f                  # markup and lists never pass
    assert wc.clean_facts({"Bad-Name": 1, "x" * 40: 2}) == {} and wc.clean_facts("text") == {}


def test_key_display_shows_only_the_tail():
    assert wc.key_display("AKIA" + "EXAMPLE000000042").endswith("0042")
    assert "EXAMPLE0000000" not in wc.key_display("AKIA" + "EXAMPLE000000042")


def test_card_ids_are_deterministic():
    a = wc.card_id_for("INC-20260101-0000AAAA", "LP-0000abcd", None)
    assert a == wc.card_id_for("INC-20260101-0000AAAA", "LP-0000abcd", None) and a.startswith("WC-")
    assert a != wc.card_id_for("INC-20260101-0000AAAA", None, "DF-0000abcd")


# ------------------------------------------------------------------------------------------ cards ---
def test_plan_card_is_built_from_the_plan_only(harness):
    c = _card(harness)
    assert c["schema"] == wc.CARD_SCHEMA and c["kind"] == "containment" and c["plan_id"] == harness.plan["plan_id"]
    from axoltek.swarm import live_executor as le
    plan = le._load_plan(harness.eng, harness.plan["plan_id"])
    assert c["verbs"] == [s["verb"] for s in plan["steps"]]
    displays = {t["display"] for t in c["targets"]}
    assert "user.one@example.com" in displays
    assert c["card_sha256"] == wc.card_sha256(c)
    assert c["state"] in ("waiting", "waiting_second") and c["approvals"]["needed"] == 2
    assert wc._schema_ok(c)
    # every field is a message key with validated parameters, never free text
    for f in wc.FIELDS:
        msgs = c["fields"][f] if isinstance(c["fields"][f], list) else [c["fields"][f]]
        for m in msgs:
            assert m["key"] in wc.MESSAGE_KEYS
            assert set(m["params"]) <= set(wc.ALLOWED_PARAMS) | set(wc.FACT_PARAMS)


def test_card_hash_ignores_version_state_and_approvals(harness):
    c = _card(harness)
    d = copy.deepcopy(c)
    d["version"] += 7
    d["state"] = "approved"
    d["approvals"] = {"needed": 2, "have": [{"name": "Approver A", "surface": "desktop-gui"}]}
    assert wc.card_sha256(d) == c["card_sha256"]
    d["verbs"] = list(reversed(d["verbs"]))
    assert wc.card_sha256(d) != c["card_sha256"]


def test_advice_card_for_an_advice_only_class(harness):
    f = fw.demo_finding(detection_class="edge_log_silence", finding_id="DF-0000b001", detector="D9",
                        targets={"host": "192.0.2.10"}, facts={"minutes_silent": 45})
    r = wc.build_card(harness.eng, incident_id=harness.incident_id, finding=f, now=NOW)
    assert r["ok"], r
    c = r["card"]
    assert c["kind"] == "advice" and c["state"] == "advice" and c["verbs"] == [] and c["plan_id"] is None


def test_watching_card_without_a_plan(harness):
    f = fw.demo_finding(detection_class="token_replay", finding_id="DF-0000b002", signals=1, sources=1,
                        targets={"user": "user.two@example.com"})
    r = wc.build_card(harness.eng, incident_id=harness.incident_id, finding=f, now=NOW, watching=True)
    assert r["ok"] and r["card"]["state"] == "watching" and r["card"]["verbs"] == []


def test_bad_inputs_are_refused(harness):
    assert not wc.build_card(harness.eng, incident_id="INC-bad", finding=fw.demo_finding(), now=NOW)["ok"]
    assert not wc.build_card(harness.eng, incident_id=harness.incident_id, plan_id="LP-ffffffff", now=NOW)["ok"]
    bad = fw.demo_finding(detection_class="not_a_class")
    assert not wc.build_card(harness.eng, incident_id=harness.incident_id, finding=bad, now=NOW)["ok"]


def test_render_never_raises_and_uses_only_message_keys(harness):
    c = _card(harness)
    for lang in wc.LANGS:
        r = wc.render(c, lang)
        assert set(r) == {"title", "what_happening", "analogy", "what_go_does", "risk_go", "risk_wait",
                          "why_recommended", "undo", "state", "assets"}
        assert r["what_go_does"] and all(isinstance(x, str) for x in r["what_go_does"])
    assert wc.render({"fields": {"what_happening": {"key": "evil.key", "params": {}}}}, "en")["what_happening"] == ""
    assert wc.render(None, "en")["title"] == ""                        # type: ignore[arg-type]


def test_render_substitutes_only_validated_values():
    card = {"kind": "advice", "detection_class": None, "state": "advice",
            "fields": {"what_happening": {"key": "wr.det.token_replay.what",
                                          "params": {"who": "<img src=x>", "asns": "{who}"}}}}
    out = wc._fill("A {who} B {asns} C {missing}", card["fields"]["what_happening"]["params"])
    assert "<img" not in out and out.count("…") == 3


# ------------------------------------------------------------------------------------------ enrichment ---
def _good():
    return {"what_happening": "Someone is using the stolen sign-in of user.one@example.com.", "analogy": "Like a copied house key.",
            "what_go_does": "Go locks the account and signs it out everywhere.",
            "risk_go": "The person cannot work until the help desk resets the account.",
            "risk_wait": "The intruder can keep reading mail.", "why_recommended": "Two separate signals agree."}


def test_enrichment_accepts_a_plain_rewording(harness):
    fields, why = wc.validate_enrichment(_card(harness), "en", _good())
    assert why is None and fields["analogy"] == "Like a copied house key."


@pytest.mark.parametrize("field,text,reason", [
    ("what_go_does", "Go also isolates 192.0.2.99.", "wr.ai.enrich_refused.identifier"),
    ("what_go_does", "Go disables someone@example.org too.", "wr.ai.enrich_refused.identifier"),
    ("analogy", "See https://example.com/help.", "wr.ai.enrich_refused.identifier"),
    ("what_go_does", "Runs entra.disable_user now.", "wr.ai.enrich_refused.identifier"),
    ("what_go_does", "Then disable_user and revoke_sessions.", "wr.ai.enrich_refused.identifier"),
    ("why_recommended", "Seen in T1550.001.", "wr.ai.enrich_refused.identifier"),
    ("risk_wait", "Within 42 minutes the intruder reads more mail.", "wr.ai.enrich_refused.number"),
    ("risk_wait", "Nothing to worry about, it is already blocked.", "wr.ai.enrich_refused.claim"),
    ("analogy", "<script>alert(1)</script>", "wr.ai.enrich_refused.markup"),
    ("analogy", "javascript:alert(1)", "wr.ai.enrich_refused.markup"),
    ("analogy", "&lt;b&gt;", "wr.ai.enrich_refused.markup"),
    ("analogy", "", "wr.ai.enrich_refused.schema"),
    ("analogy", "x" * 401, "wr.ai.enrich_refused.schema"),
    ("analogy", "家の鍵のようなものです。", "wr.ai.enrich_refused.language"),
])
def test_enrichment_refusals(harness, field, text, reason):
    raw = _good()
    raw[field] = text
    assert wc.validate_enrichment(_card(harness), "en", raw) == (None, reason)


def test_enrichment_shape_is_strict(harness):
    c = _card(harness)
    raw = _good()
    raw["extra"] = "x"
    assert wc.validate_enrichment(c, "en", raw)[1] == "wr.ai.enrich_refused.schema"
    raw = _good()
    del raw["analogy"]
    assert wc.validate_enrichment(c, "en", raw)[1] == "wr.ai.enrich_refused.schema"
    raw = _good()
    raw["analogy"] = 3
    assert wc.validate_enrichment(c, "en", raw)[1] == "wr.ai.enrich_refused.schema"
    assert wc.validate_enrichment(c, "en", "text")[1] == "wr.ai.enrich_refused.schema"
    assert wc.validate_enrichment(c, "xx", _good())[1] == "wr.ai.enrich_refused.language"


def test_enrichment_language_checks_for_cjk(harness):
    c = _card(harness)
    ja = {k: "家の鍵のようなものです" for k in wc.FIELDS}
    ja["what_happening"] = "user.one@example.com の鍵のようなものです"
    assert wc.validate_enrichment(c, "ja", ja)[1] is None
    assert wc.validate_enrichment(c, "ja", _good())[1] == "wr.ai.enrich_refused.language"
    ko = {k: "집 열쇠와 같습니다" for k in wc.FIELDS}
    ko["what_happening"] = "user.one@example.com 집 열쇠와 같습니다"
    assert wc.validate_enrichment(c, "ko", ko)[1] is None
    assert wc.validate_enrichment(c, "zh-Hans", ko)[1] == "wr.ai.enrich_refused.language"
