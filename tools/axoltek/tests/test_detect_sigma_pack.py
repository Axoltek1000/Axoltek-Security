# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Detect lane (roadmap D-1): Agentic Intrusion Sigma pack, YAML subset loader, local matcher,
pack validation/expiry, egress augmentation and KQL/SPL emission. Offline; fixtures only."""

from __future__ import annotations

import json
import uuid
from pathlib import Path

import pytest

from axoltek.detections import agentic_pack as ap
from axoltek.detections import matcher, yamlish
from axoltek.detections.sigma import SIGMA_NAMESPACE, agentic_rule_uuid

FIX = Path(__file__).parent / "fixtures" / "detect"
SIGMA_FIX = FIX / "sigma"
TODAY = "2026-11-18"


def _fixtures():
    out = {}
    for f in sorted(SIGMA_FIX.glob("*.json")):
        out.update(json.loads(f.read_text(encoding="utf-8")))
    return out


@pytest.fixture(scope="module")
def pack():
    p = ap.load_pack(egress_categories_path=FIX / "does-not-exist.json", today=TODAY)
    assert p.errors == [], p.errors
    return p


# ---------------------------------------------------------------------------
# YAML subset loader
# ---------------------------------------------------------------------------

def test_yamlish_scalars_lists_and_blocks():
    doc = yamlish.load(
        "a: 1\nb: 'x: y'\nc: \"q\\\"t\"\nd: [C01, 'C02']\ne: true\nf: null\n"
        "g: >-\n  folded\n  text\nh:\n  - one\n  - 2\ni:\n  nested: 0x17\n"
        "j: '0x17'\nk: plain # comment\n")
    assert doc == {"a": 1, "b": "x: y", "c": 'q"t', "d": ["C01", "C02"], "e": True, "f": None,
                   "g": "folded text", "h": ["one", 2], "i": {"nested": "0x17"}, "j": "0x17", "k": "plain"}


def test_yamlish_multidoc_and_list_of_maps():
    docs = yamlish.load_all("x: 1\n---\nitems:\n  - name: a\n    v: 1\n  - name: b\n")
    assert docs == [{"x": 1}, {"items": [{"name": "a", "v": 1}, {"name": "b"}]}]


@pytest.mark.parametrize("bad", ["a: &anchor 1\n", "a: {b: 1}\n", "a: !!python/object x\n", "a: 1\na: 2\n",
                                 "%YAML 1.2\na: 1\n", "\ta: 1\n"])
def test_yamlish_rejects_unsupported(bad):
    with pytest.raises(yamlish.YamlishError):
        yamlish.load_all(bad)


# ---------------------------------------------------------------------------
# Matcher
# ---------------------------------------------------------------------------

def _rule(detection):
    return {"detection": detection}


def test_matcher_modifiers():
    ev = {"Image": "C:\\Windows\\System32\\curl.exe", "CommandLine": "curl -X POST https://a.b",
          "fields": {"IpAddress": "10.1.2.3", "Size": "700", "EventID": "4625"}}
    assert matcher.match_event(_rule({"s": {"Image|endswith": "\\CURL.EXE"}, "condition": "s"}), ev)
    assert matcher.match_event(_rule({"s": {"CommandLine|contains|all": ["curl", "POST"]}, "condition": "s"}), ev)
    assert not matcher.match_event(_rule({"s": {"CommandLine|contains|all": ["curl", "PUT"]}, "condition": "s"}), ev)
    assert matcher.match_event(_rule({"s": {"IpAddress|cidr": "10.0.0.0/8"}, "condition": "s"}), ev)
    assert matcher.match_event(_rule({"s": {"Size|gte": 500}, "condition": "s"}), ev)
    assert not matcher.match_event(_rule({"s": {"Size|lt": 500}, "condition": "s"}), ev)
    assert matcher.match_event(_rule({"s": {"EventID": 4625}, "condition": "s"}), ev)
    assert matcher.match_event(_rule({"s": {"CommandLine|re": r"https?://\w"}, "condition": "s"}), ev)
    assert matcher.match_event(_rule({"s": {"Missing": None}, "condition": "s"}), ev)
    assert matcher.match_event(_rule({"s": {"Image|exists": True}, "condition": "s"}), ev)
    assert matcher.match_event(_rule({"s": {"Image": "*system32*"}, "condition": "s"}), ev)
    assert matcher.match_event(_rule({"s": {"CommandLine|windash|contains": "/X POST"}, "condition": "s"}), ev)


def test_matcher_conditions_and_dotted_fields():
    ev = {"userIdentity": {"arn": "arn:aws:iam::1:user/x"}, "eventName": "GetCallerIdentity"}
    det = {"sel_a": {"eventName": "GetCallerIdentity"}, "sel_b": {"eventName": "Nope"},
           "filter": {"userIdentity.arn|endswith": "/admin"}}
    assert matcher.match_event(_rule(dict(det, condition="1 of sel_* and not filter")), ev)
    assert not matcher.match_event(_rule(dict(det, condition="all of sel_*")), ev)
    assert matcher.match_event(_rule(dict(det, condition="(sel_b or sel_a) and not (filter)")), ev)
    assert matcher.match_event(_rule(dict(det, condition="1 of them")), ev)
    with pytest.raises(matcher.SigmaMatchError):
        matcher.match_event(_rule(dict(det, condition="unknown_sel")), ev)
    with pytest.raises(matcher.SigmaMatchError):
        matcher.match_event(_rule(dict(det, condition="sel_a | count() > 5")), ev)


def test_matcher_list_of_maps_is_or():
    rule = _rule({"s": [{"a": 1}, {"b": 2}], "condition": "s"})
    assert matcher.match_event(rule, {"b": 2})
    assert not matcher.match_event(rule, {"c": 3})


def test_correlation_windows():
    base = {"name": "b", "detection": {"s": {"EventID": 4625}, "condition": "s"}}
    corr = {"correlation": {"type": "value_count", "rules": ["b"], "group-by": ["IpAddress"],
                            "timespan": "1m", "condition": {"gte": 3, "field": "TargetUserName"}}}
    evs = [{"timestamp": f"2026-11-17T10:00:{i * 10:02d}Z", "EventID": 4625, "IpAddress": "1.1.1.1",
            "TargetUserName": f"u{i}"} for i in range(3)]
    assert matcher.evaluate_correlation(corr, {"b": base}, evs)
    spread = [dict(e, timestamp=f"2026-11-17T10:0{i * 2}:00Z") for i, e in enumerate(evs)]
    assert matcher.evaluate_correlation(corr, {"b": base}, spread) == []
    with pytest.raises(matcher.SigmaMatchError):
        matcher.evaluate_correlation({"correlation": {"type": "event_count", "rules": ["zz"], "timespan": "1m",
                                                      "condition": {"gte": 1}}}, {}, evs)


def test_timespan_parsing():
    assert matcher.parse_timespan("30m") == 1800
    assert matcher.parse_timespan("2h") == 7200
    with pytest.raises(matcher.SigmaMatchError):
        matcher.parse_timespan("soon")


# ---------------------------------------------------------------------------
# Pack content
# ---------------------------------------------------------------------------

def test_pack_loads_and_covers_roadmap(pack):
    names = {r.name for r in pack.rules}
    expected = {
        "agentic_egress_webhook_oast_tunnel", "agentic_egress_llm_api", "agentic_shell_spawns_downloader",
        "agentic_mysql_general_log", "agentic_webroot_new_script", "agentic_account_creation_burst",
        "agentic_admin_group_change_burst", "agentic_password_reset_burst", "agentic_azure_arm_validate_burst",
        "agentic_aws_dryrun_identity_burst", "agentic_aws_access_denied_storm", "agentic_password_spray_windows",
        "agentic_password_spray_entra", "agentic_tgs_rc4_volume", "agentic_dcsync_non_dc",
        "agentic_ldap_enum_volume", "agentic_cloud_persistence_unusual_region", "agentic_cloud_large_volume",
        "agentic_bulk_blob_reads", "agentic_agent_config_tampering", "agentic_hunt_artexprobe_accounts",
        "agentic_hunt_jsp_iteration_names",
    }
    assert expected <= names
    assert pack.summary()["correlation"] >= 10


def test_every_rule_has_deterministic_uuid5_and_metadata(pack):
    for r in pack.rules:
        assert r.rule_id == agentic_rule_uuid(r.name)
        assert r.rule_id == str(uuid.uuid5(SIGMA_NAMESPACE, f"axoltek:agentic:{r.name}"))
        assert r.doc["level"] in ap.VALID_LEVELS
        assert any(t.startswith("attack.t") for t in r.doc["tags"])
        assert r.doc["falsepositives"]
        assert 1 <= r.meta["mandiant_layer"] <= 5
        assert all(c.startswith("C") for c in r.meta["counter_ids"])


def test_rule_files_are_utf8_without_bom_and_spdx():
    for p in (Path(ap.DEFAULT_PACK_DIR)).rglob("*.yml"):
        raw = p.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), p
        raw.decode("utf-8")
        # REUSE-IgnoreStart
        assert raw.startswith(b"# SPDX-License-Identifier: Apache-2.0"), p
        # REUSE-IgnoreEnd


def test_every_rule_has_positive_and_negative_fixture(pack):
    fx = _fixtures()
    lookup = pack.by_name()
    for r in pack.rules:
        assert r.name in fx, f"missing fixture for {r.name}"
        pos, neg = fx[r.name]["positive"], fx[r.name]["negative"]
        assert pos and neg, r.name
        if r.kind == "correlation":
            assert matcher.evaluate_correlation(r.doc, lookup, pos), f"{r.name} positive did not fire"
            assert not matcher.evaluate_correlation(r.doc, lookup, neg), f"{r.name} negative fired"
        else:
            for ev in pos:
                assert matcher.match_event(r.doc, ev), f"{r.name} positive did not match {ev}"
            for ev in neg:
                assert not matcher.match_event(r.doc, ev), f"{r.name} negative matched {ev}"


def test_hunting_rules_expire_after_90_days():
    fresh = ap.load_pack(today=TODAY, egress_categories_path=FIX / "none.json")
    assert {r.name for r in fresh.rules if r.tier == "hunting"} == {
        "agentic_hunt_artexprobe_accounts", "agentic_hunt_jsp_iteration_names"}
    for r in fresh.rules:
        if r.tier == "hunting":
            assert r.expires == "2027-02-16"
    expired = ap.load_pack(today="2027-03-01", egress_categories_path=FIX / "none.json")
    assert not [r for r in expired.rules if r.tier == "hunting"]
    assert len(expired.expired) == 2
    assert expired.summary()["expired_hunting"]
    no_hunt = ap.load_pack(include_hunting=False, today=TODAY, egress_categories_path=FIX / "none.json")
    assert not [r for r in no_hunt.rules if r.tier == "hunting"]


def _write_rule(tmp_path, text, name="r.yml"):
    d = tmp_path / "pack"
    d.mkdir(exist_ok=True)
    (d / name).write_text(text, encoding="utf-8")
    return d


GOOD = """title: T
id: {id}
name: test_rule
status: experimental
description: d
author: a
date: '2026-11-18'
tags:
  - attack.t1110
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
  condition: selection
falsepositives:
  - none
level: low
axoltek:
  tier: {tier}
  counter_ids: [C06]
  mandiant_layer: 3
  verification: V
{extra}"""


def test_validation_rejects_bad_ids_and_long_hunting_expiry(tmp_path):
    d = _write_rule(tmp_path, GOOD.format(id="00000000-0000-0000-0000-000000000000", tier="behaviour", extra=""))
    p = ap.load_pack(d, egress_categories_path=tmp_path / "x.json", today=TODAY)
    assert not p.rules and any("uuid5" in e for e in p.errors)
    d2 = _write_rule(tmp_path, GOOD.format(id=agentic_rule_uuid("test_rule"), tier="hunting",
                                           extra="  expires: '2027-12-31'\n"), "r.yml")
    p2 = ap.load_pack(d2, egress_categories_path=tmp_path / "x.json", today=TODAY)
    assert any("exceeds 90 days" in e for e in p2.errors)
    d3 = _write_rule(tmp_path, GOOD.format(id=agentic_rule_uuid("test_rule"), tier="hunting", extra=""), "r.yml")
    assert any("expires" in e for e in ap.load_pack(d3, egress_categories_path=tmp_path / "x.json", today=TODAY).errors)
    d4 = _write_rule(tmp_path, GOOD.format(id=agentic_rule_uuid("test_rule"), tier="behaviour", extra=""), "r.yml")
    ok = ap.load_pack(d4, egress_categories_path=tmp_path / "x.json", today=TODAY)
    assert ok.errors == [] and len(ok.rules) == 1


def test_validation_flags_bad_regex_and_condition():
    doc = yamlish.load(GOOD.format(id=agentic_rule_uuid("test_rule"), tier="behaviour", extra=""))
    doc["detection"] = {"s": {"F|re": "(unclosed"}, "condition": "s"}
    assert any("invalid regex" in e for e in ap.validate_rule(doc))
    doc["detection"] = {"s": {"F": 1}, "condition": "t"}
    assert any("condition error" in e for e in ap.validate_rule(doc))
    assert ap.validate_rule("not a dict") == ["rule document is not a mapping"]


def test_missing_pack_dir_is_reported_not_raised(tmp_path):
    p = ap.load_pack(tmp_path / "missing", today=TODAY)
    assert p.rules == [] and p.errors


# ---------------------------------------------------------------------------
# Egress categories (intel lane contract, optional)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("payload", [
    {"categories": {"webhook": ["hooks.example-capture.test"], "llm-api": ["*.llm.example.test"]}},
    {"categories": {"webhook": {"domains": ["hooks.example-capture.test"]}, "ai_api": [".llm.example.test"]}},
    {"items": [{"domain": "hooks.example-capture.test", "category": "webhook"},
               {"domain": "llm.example.test", "category": "llm_api"}]},
    {"webhook": ["hooks.example-capture.test"], "llm_api": ["llm.example.test"]},
])
def test_egress_categories_augment_rules(tmp_path, payload):
    f = tmp_path / "egress-categories.json"
    f.write_text(json.dumps(payload), encoding="utf-8")
    cats = ap.load_egress_categories(f)
    assert "hooks.example-capture.test" in cats["webhook"]
    assert "llm.example.test" in cats["llm_api"]
    p = ap.load_pack(egress_categories_path=f, today=TODAY)
    assert p.egress_source == str(f)
    rule = p.get("agentic_egress_webhook_oast_tunnel").doc
    assert "hooks.example-capture.test" in rule["detection"]["selection_dns"]["QueryName|endswith"]
    assert matcher.match_event(rule, {"QueryName": "x.hooks.example-capture.test", "Image": "C:\\x\\svc.exe"})
    llm = p.get("agentic_egress_llm_api").doc
    assert "llm.example.test" in llm["detection"]["selection_net"]["DestinationHostname|endswith"]
    # webhook domains must not leak into the LLM rule
    assert "hooks.example-capture.test" not in llm["detection"]["selection_dns"]["QueryName|endswith"]


@pytest.mark.parametrize("content", ["not json", "[1, 2]", "{\"categories\": 5}"])
def test_egress_categories_tolerates_bad_or_absent_file(tmp_path, content):
    f = tmp_path / "egress-categories.json"
    f.write_text(content, encoding="utf-8")
    assert ap.load_egress_categories(f) == {}
    assert ap.load_egress_categories(tmp_path / "absent.json") == {}
    p = ap.load_pack(egress_categories_path=f, today=TODAY)
    assert p.errors == [] and p.egress_source == "built-in"


def test_builtin_egress_classifier_matches_rule_lists(pack):
    from axoltek.compromise.egress import BUILTIN_EGRESS_CATEGORIES
    builtin = {d for ds in BUILTIN_EGRESS_CATEGORIES.values() for d in ds}
    for name in ("agentic_egress_webhook_oast_tunnel", "agentic_egress_llm_api"):
        doms = pack.get(name).doc["detection"]["selection_dns"]["QueryName|endswith"]
        assert set(doms) <= builtin


# ---------------------------------------------------------------------------
# Emission
# ---------------------------------------------------------------------------

def test_emit_kql_and_spl_for_every_rule(pack):
    lookup = pack.by_name()
    for r in pack.rules:
        kql = ap.emit_kql(r.doc, lookup)
        spl = ap.emit_spl(r.doc, lookup)
        assert r.rule_id in kql and r.rule_id in spl
        assert "| where" in kql and "| where" in spl
        assert kql.count("(") == kql.count(")"), r.name
        if r.kind == "correlation":
            assert "summarize" in kql and "| stats" in spl


def test_emit_specific_translations(pack):
    lookup = pack.by_name()
    spray = ap.emit_kql(lookup["agentic_password_spray_windows"], lookup)
    assert "dcount(TargetUserName)" in spray and "ValueCount >= 10" in spray and "bin(TimeGenerated, 30m)" in spray
    dcs = ap.emit_kql(lookup["agentic_dcsync_non_dc"], lookup)
    assert "SecurityEvent" in dcs and "not(" in dcs and 'SubjectUserName endswith @"$"' in dcs
    region = ap.emit_kql(lookup["agentic_cloud_persistence_unusual_region"], lookup)
    assert "AWSCloudTrail" in region and "parse_json(RequestParameters).instanceType" in region
    spl = ap.emit_spl(lookup["agentic_mysql_general_log"], lookup)
    assert "match('Statement'" in spl and "NOT(" in spl
    az = ap.emit_kql(lookup["agentic_azure_arm_validate_burst"], lookup)
    assert "AzureActivity" in az and "OperationNameValue contains" in az and "Group0 = Caller" in az


def test_legacy_transpiler_route_for_simple_rules(pack):
    lookup = pack.by_name()
    legacy = ap.emit_kql(lookup["agentic_account_created"], lookup, prefer_legacy=True)
    assert "EventID == 4720" in legacy and "project TimeGenerated" in legacy
    legacy_spl = ap.emit_spl(lookup["agentic_account_created"], lookup, prefer_legacy=True)
    assert "EventCode=4720" in legacy_spl
    # complex rules ignore prefer_legacy and use the full emitter
    full = ap.emit_kql(lookup["agentic_dcsync_non_dc"], lookup, prefer_legacy=True)
    assert "not(" in full


def test_emit_correlation_with_unknown_reference_raises():
    with pytest.raises(ValueError):
        ap.emit_kql({"title": "x", "id": "y", "correlation": {"rules": ["missing"], "condition": {"gte": 1}}}, {})


def test_export_pack_writes_queries_and_index(pack, tmp_path):
    idx = ap.export_pack(pack, tmp_path / "out")
    assert len(idx["rules"]) == len(pack.rules)
    for r in pack.rules:
        assert (tmp_path / "out" / f"{r.name}.kql").is_file()
        assert (tmp_path / "out" / f"{r.name}.spl").is_file()
    data = json.loads((tmp_path / "out" / "index.json").read_text(encoding="utf-8"))
    assert data["egress_source"] == "built-in"


# ---------------------------------------------------------------------------
# Evaluation -> findings
# ---------------------------------------------------------------------------

def test_evaluate_pack_produces_findings_with_counter_ids(pack):
    fx = _fixtures()
    events = (fx["agentic_password_spray_windows"]["positive"] + fx["agentic_dcsync_non_dc"]["positive"]
              + fx["agentic_hunt_artexprobe_accounts"]["positive"] + fx["agentic_egress_webhook_oast_tunnel"]["negative"])
    alerts = ap.evaluate_pack(pack, events)
    names = {a["rule_name"] for a in alerts}
    assert "agentic_password_spray_windows" in names
    assert "agentic_dcsync_non_dc" in names
    assert "agentic_hunt_artexprobe_accounts" in names
    assert "agentic_failed_logon" not in names  # informational building blocks do not alert
    assert "agentic_egress_webhook_oast_tunnel" not in names
    findings = ap.alerts_to_findings(alerts)
    by = {i["check_id"]: i for i in findings["items"]}
    spray = by["D1-agentic_password_spray_windows"]
    assert spray["counter_ids"] == ["C06", "C16"] and spray["mandiant_layer"] == 3
    assert spray["group"] == {"IpAddress": "203.0.113.9"} and spray["severity"] == "High"
    hunt = by["D1-agentic_hunt_artexprobe_accounts"]
    assert hunt["hunting_lead"] is True and hunt["expires"] == "2027-02-16"


def test_evaluate_pack_on_empty_events(pack):
    assert ap.evaluate_pack(pack, []) == []
    assert ap.alerts_to_findings([])["items"] == []
