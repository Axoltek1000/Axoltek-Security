# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""IR-1 containment runbooks: rendering, parameter validation, and every execution gate."""

import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from axoltek.response import containment, governance
from axoltek.response.__main__ import main as response_main

FIX = Path(__file__).parent / "fixtures" / "respond"
NOW = datetime(2026, 11, 18, 3, 0, tzinfo=timezone.utc)


def _scope():
    return json.loads((FIX / "scope.sample.json").read_text(encoding="utf-8"))


def _req(**kw):
    r = json.loads((FIX / "containment-request.sample.json").read_text(encoding="utf-8"))
    r.update(kw)
    return r


def test_runbook_catalogue_covers_required_actions():
    books = containment.load_runbooks()
    for rid in ("disable-account-ad", "disable-account-entra", "revoke-sessions-entra", "disable-aws-access-key",
                "edr-isolate-defender", "edr-isolate-crowdstrike", "edr-isolate-sentinelone", "block-egress-category"):
        assert rid in books
        b = books[rid]
        for section in ("pre_check", "execute", "post_check", "rollback"):
            assert b[section], f"{rid} lacks {section}"
        assert b["params"] and b["target_time_minutes"]


def test_render_fills_validated_params_only():
    spec = containment.render_runbook("edr-isolate-defender", {"machine_id": "a" * 40, "comment": "INC-2026-0412 contain"})
    ex = spec["execute"][0]
    assert ex["url"].endswith(f"/machines/{'a' * 40}/isolate")
    assert ex["body"]["Comment"] == "INC-2026-0412 contain"
    assert spec["rollback"][0]["url"].endswith("/unisolate")
    assert len(spec["sha256"]) == 64 and spec["counter_ids"] == ["C16"]
    md = containment.runbook_markdown(spec)
    assert "## Rollback" in md and "Never run against a domain controller" in md


@pytest.mark.parametrize("rid,params", [
    ("disable-account-ad", {"sam": "jdoe'; Remove-ADUser admin"}),
    ("disable-aws-access-key", {"user_name": "svc", "access_key_id": "NOTAKEY"}),
    ("edr-isolate-crowdstrike", {"device_id": "../../etc"}),
    ("edr-isolate-sentinelone", {"console": "evil.example.com", "agent_id": "123456"}),
    ("disable-account-entra", {}),
    ("disable-account-entra", {"user": "a@b.co", "extra": "x"}),
    ("nope", {}),
])
def test_render_rejects_bad_params(rid, params):
    with pytest.raises(containment.RunbookError):
        containment.render_runbook(rid, params)


def test_block_egress_category_prints_domains_as_data():
    spec = containment.render_runbook("block-egress-category", {"category": "webhook"},
                                      egress_domains=["webhook.site", "bad domain; rm", "requestbin.net"])
    assert spec["blocklist_data"] == ["requestbin.net", "webhook.site"]


def test_default_is_dry_run_even_when_all_gates_pass():
    res = containment.evaluate_request(_req(), scope=_scope(), now=NOW)
    assert res["decision"] == containment.DECISION_DRY_RUN
    assert res["gate_failures"] == [] and res["hard_refusals"] == []


def test_execute_with_all_gates_produces_package_only(tmp_path):
    res = containment.evaluate_request(_req(), scope=_scope(), execute=True, now=NOW)
    assert res["decision"] == containment.DECISION_EXECUTE
    paths = containment.write_outputs(tmp_path, _req(), res)
    pkgs = [p for p in paths if "approved" in p.parts]
    assert len(pkgs) == 1
    pkg = json.loads(pkgs[0].read_text(encoding="utf-8"))
    assert pkg["executed"] is False and pkg["dispatch"] == "manual-or-approval-machinery-only"


@pytest.mark.parametrize("mutate,expect", [
    (lambda r: r.update(origin="llm"), "LLM"),
    (lambda r: r.update(origin="ai-synthesis"), "LLM"),
    (lambda r: r.update(target_asset={"name": "dc01.corp.example.internal"}), "never-isolate"),
    (lambda r: r.update(target_asset={"name": "srv22", "role": "Backup Server"}), "never-isolate"),
    (lambda r: r.update(target_asset={"name": "esxi-host-3"}), "never-isolate"),
    (lambda r: r.update(target_asset={"name": "line4-plc-07"}), "never-isolate"),
    (lambda r: r.update(target_asset={"name": "fin-ledger01.corp.example.internal"}), "never-isolate"),
    (lambda r: r.update(target_asset={"name": "app1", "neverIsolate": True}), "never-isolate"),
])
def test_hard_refusals_cannot_be_overridden(mutate, expect):
    req = _req()
    mutate(req)
    for execute in (False, True):
        res = containment.evaluate_request(req, scope=_scope(), execute=execute, now=NOW)
        assert res["decision"] == containment.DECISION_REFUSED
        assert any(expect in h for h in res["hard_refusals"])


def test_single_signal_is_not_enough_but_named_human_trigger_is():
    one = _req(signals=[{"id": "S1", "source": "sentinel", "kind": "x"}])
    res = containment.evaluate_request(one, scope=_scope(), execute=True, now=NOW)
    assert res["decision"] == containment.DECISION_REFUSED
    assert any("independent signals" in g for g in res["gate_failures"])
    same_source = _req(signals=[{"id": "S1", "source": "sentinel"}, {"id": "S2", "source": "Sentinel"}])
    assert containment.evaluate_request(same_source, scope=_scope(), execute=True, now=NOW)["decision"] == containment.DECISION_REFUSED
    human = dict(one, human_trigger={"by": "Aroha Ngata", "at": "2026-11-18T01:00:00Z", "reason": "user reported phishing compromise"})
    assert containment.evaluate_request(human, scope=_scope(), execute=True, now=NOW)["decision"] == containment.DECISION_EXECUTE


def test_llm_signals_do_not_count():
    req = _req(signals=[{"id": "S1", "source": "sentinel"}, {"id": "S2", "source": "llm", "kind": "ai triage"}])
    res = containment.evaluate_request(req, scope=_scope(), execute=True, now=NOW)
    assert res["decision"] == containment.DECISION_REFUSED
    assert any("LLM/AI source" in g for g in res["gate_failures"])


@pytest.mark.parametrize("approvals,expect", [
    ([{"name": "Aroha Ngata", "at": "2026-11-18T01:00:00Z"}], "two distinct"),
    ([{"name": "Aroha Ngata", "at": "2026-11-18T01:00:00Z"}, {"name": "aroha  ngata", "at": "2026-11-18T01:00:00Z"}], "DISTINCT"),
    ([{"name": "Aroha Ngata", "at": "2026-11-18T01:00:00Z"}, {"name": "TODO", "at": "2026-11-18T01:00:00Z"}], "placeholder"),
    ([{"name": "Aroha Ngata", "at": "2026-11-17T01:00:00Z"}, {"name": "Ben Lee", "at": "2026-11-18T01:00:00Z"}], "older than"),
    ([{"name": "Aroha Ngata", "at": "2026-11-18T01:00:00"}, {"name": "Ben Lee", "at": "2026-11-18T01:00:00Z"}], "zone-qualified"),
])
def test_two_person_rule(approvals, expect):
    res = containment.evaluate_request(_req(approvals=approvals), scope=_scope(), execute=True, now=NOW)
    assert res["decision"] == containment.DECISION_REFUSED
    assert any(expect in g for g in res["gate_failures"])


def test_tier3_governance_and_ticket_required():
    s = _scope()
    s["tier3Governance"]["socNotified"] = False
    res = containment.evaluate_request(_req(), scope=s, execute=True, now=NOW)
    assert res["decision"] == containment.DECISION_REFUSED
    res2 = containment.evaluate_request(_req(ticket=""), scope=_scope(), execute=True, now=NOW)
    assert any("ticket" in g for g in res2["gate_failures"])
    res3 = containment.evaluate_request(_req(), scope={}, execute=True, now=NOW)
    assert res3["decision"] == containment.DECISION_REFUSED


def test_never_touch_classifier_is_broad_but_not_silly():
    nt = governance.never_touch_class
    assert nt("dc01") == "domain_controller"
    assert nt({"name": "x", "tags": ["Hypervisor"]}) == "hypervisor"
    assert nt({"name": "veeam-proxy"}) == "backup_server"
    assert nt({"name": "hmi-panel-2"}) == "ot"
    assert nt("web01.corp.example.internal") is None
    assert nt("dcache-node") is None
    assert nt(None) is None


def test_cli_contain_dry_run_and_refusal(tmp_path, capsys):
    eng = tmp_path / "eng"
    eng.mkdir()
    (eng / "scope.json").write_text(json.dumps(_scope()), encoding="utf-8")
    req = _req(approvals=[{"name": "Aroha Ngata", "at": governance.iso(datetime.now(timezone.utc))},
                          {"name": "Ben Lee", "at": governance.iso(datetime.now(timezone.utc))}])
    rp = tmp_path / "req.json"
    rp.write_text(json.dumps(req), encoding="utf-8")
    assert response_main(["contain", "--engagement", str(eng), "--request", str(rp)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["decision"] == "DRY_RUN"
    assert not (eng / "response" / "approved").exists()
    assert list((eng / "response" / "runbooks").glob("*.md"))
    bad = copy.deepcopy(req)
    bad["target_asset"] = {"name": "dc02"}
    rp.write_text(json.dumps(bad), encoding="utf-8")
    assert response_main(["contain", "--engagement", str(eng), "--request", str(rp), "--execute"]) == 3
    assert response_main(["runbooks"]) == 0


@pytest.mark.parametrize("asset", [None, "", {}, {"role": "workstation"}])
def test_missing_target_asset_is_hard_refusal(asset):
    res = containment.evaluate_request(_req(target_asset=asset), scope=_scope(), execute=True, now=NOW)
    assert res["decision"] == containment.DECISION_REFUSED
    assert any("target_asset" in r for r in res["hard_refusals"])


def test_string_approvals_without_timestamps_cannot_approve_execution():
    res = containment.evaluate_request(_req(approvals=["Aroha Ngata", "Ben Lee"]), scope=_scope(), execute=True, now=NOW)
    assert res["decision"] == containment.DECISION_REFUSED
    assert any("zone-qualified 'at'" in r for r in res["gate_failures"])


# --- cross-lane review regressions: origin / signal-source allowlists, same-person rule ---
@pytest.mark.parametrize("origin", ["llama3.2:3b", "gpt4", "claude3", "mistral", "qwen2.5", "deepseek-r1",
                                    "remediation_agent", "assistant", "soc-bot", "unknown", "", "HUMANS"])
def test_non_human_origin_is_hard_refused(origin):
    req = _req(origin=origin)
    for execute in (False, True):
        res = containment.evaluate_request(req, scope=_scope(), execute=execute, now=NOW)
        assert res["decision"] == containment.DECISION_REFUSED, origin
        assert res["hard_refusals"], origin


@pytest.mark.parametrize("origin", ["human", "Human", " OPERATOR "])
def test_human_origins_are_allowed(origin):
    res = containment.evaluate_request(_req(origin=origin), scope=_scope(), execute=True, now=NOW)
    assert res["decision"] == containment.DECISION_EXECUTE, res


def test_human_trigger_origin_must_be_human_too():
    one = _req(signals=[{"id": "S1", "source": "sentinel"}],
               human_trigger={"by": "Aroha Ngata", "at": "2026-11-18T01:00:00Z", "reason": "phish", "origin": "llama3.2:3b"})
    res = containment.evaluate_request(one, scope=_scope(), execute=True, now=NOW)
    assert res["decision"] == containment.DECISION_REFUSED and res["hard_refusals"]


@pytest.mark.parametrize("src", ["llama3.2:3b", "gpt4", "claude3", "mistral", "qwen2.5", "deepseek-r1",
                                 "remediation_agent", "assistant", "my-random-feed", "S2"])
def test_only_allowlisted_detectors_count_as_independent_sources(src):
    req = _req(signals=[{"id": "S1", "source": "sentinel"}, {"id": "S2", "source": src}])
    res = containment.evaluate_request(req, scope=_scope(), execute=True, now=NOW)
    assert res["decision"] == containment.DECISION_REFUSED, src
    assert res["independent_sources"] == ["sentinel"]


def test_detector_allowlist_extendable_from_scope_but_never_with_llm_names():
    s = _scope()
    s["containmentSignalSources"] = ["acme-ndr", "llama3.2:3b", "human"]
    ok = _req(signals=[{"id": "S1", "source": "sentinel"}, {"id": "S2", "source": "ACME-NDR"}])
    assert containment.evaluate_request(ok, scope=s, execute=True, now=NOW)["decision"] == containment.DECISION_EXECUTE
    bad = _req(signals=[{"id": "S1", "source": "sentinel"}, {"id": "S2", "source": "llama3.2:3b"}])
    assert containment.evaluate_request(bad, scope=s, execute=True, now=NOW)["decision"] == containment.DECISION_REFUSED
    human_src = _req(signals=[{"id": "S1", "source": "sentinel"}, {"id": "S2", "source": "human"}])
    assert containment.evaluate_request(human_src, scope=s, execute=True, now=NOW)["decision"] == containment.DECISION_REFUSED


def test_signal_origin_must_be_detector_or_human():
    req = _req(signals=[{"id": "S1", "source": "sentinel"}, {"id": "S2", "source": "crowdstrike", "origin": "remediation_agent"}])
    assert containment.evaluate_request(req, scope=_scope(), execute=True, now=NOW)["decision"] == containment.DECISION_REFUSED
    req = _req(signals=[{"id": "S1", "source": "sentinel"}, {"id": "S2", "source": "crowdstrike", "origin": "edr"}])
    assert containment.evaluate_request(req, scope=_scope(), execute=True, now=NOW)["decision"] == containment.DECISION_EXECUTE


def test_unlisted_signal_does_not_block_a_named_human_trigger():
    req = _req(signals=[{"id": "S1", "source": "sentinel"}, {"id": "S2", "source": "my-random-feed", "kind": "user-agent-anomaly"}],
               human_trigger={"by": "Aroha Ngata", "at": "2026-11-18T01:00:00Z", "reason": "user reported compromise"})
    res = containment.evaluate_request(req, scope=_scope(), execute=True, now=NOW)
    assert res["decision"] == containment.DECISION_EXECUTE, res
    assert any("allowlist" in n for n in res["signal_notes"])


def test_llm_origin_denylist_catches_model_tags():
    for v in ("llama3.2:3b", "gpt4", "claude3", "mistral", "qwen2.5", "deepseek-r1", "remediation_agent", "assistant"):
        assert governance.llm_origin(v), v
    for v in ("sentinel", "defender-for-identity", "crowdstrike", "human", "operator", "phishing", "botnet-beacon"):
        assert not governance.llm_origin(v), v
    assert not governance.llm_origin("user-agent-anomaly", loose=False)


@pytest.mark.parametrize("a,b", [("Jane Doe", "jane  doe"), ("Jane Doe", "Jane.Doe"), ("Jane Doe", "JaneDoe"),
                                 (" jane-doe ", "JANE_DOE."), ("Jane\tDoe", "jane doe")])
def test_two_person_rule_uses_one_same_person_normalisation(a, b):
    assert governance.person_key(a) == governance.person_key(b) == "janedoe"
    ok, reasons = governance.check_two_person([a, b])
    assert not ok and any("DISTINCT" in r for r in reasons)
    assert governance.check_two_person(["Jane Doe", "John Roe"])[0]


def test_two_person_rule_rejects_punctuation_only_names():
    ok, reasons = governance.check_two_person(["Jane Doe", "..."])
    assert not ok and any("placeholder" in r for r in reasons)


# ---- verifier round 2 regressions ------------------------------------------------------------------
_TRIG_AT = "2026-11-18T01:00:00Z"


@pytest.mark.parametrize("by", ["llama3.2:3b", "claude", "GPT-4o assistant", "remediation_agent"])
def test_human_trigger_named_after_an_llm_is_hard_refused(by):
    req = _req(signals=[], human_trigger={"by": by, "at": _TRIG_AT, "reason": "auto"})
    for execute in (False, True):
        res = containment.evaluate_request(req, scope=_scope(), execute=execute, now=NOW)
        assert res["decision"] == containment.DECISION_REFUSED and res["hard_refusals"], by
        assert res["human_trigger"] is False


@pytest.mark.parametrize("by", ["human", "Operator", "sentinel", "-", "..."])
def test_human_trigger_must_name_a_real_person(by):
    req = _req(signals=[], human_trigger={"by": by, "at": _TRIG_AT, "reason": "user reported"})
    res = containment.evaluate_request(req, scope=_scope(), execute=True, now=NOW)
    assert res["human_trigger"] is False and res["decision"] == containment.DECISION_REFUSED, by


@pytest.mark.parametrize("by", ["Aroha Ngata", "Ai Tanaka", "Phi Nguyen"])
def test_real_human_trigger_names_still_count(by):
    req = _req(signals=[], human_trigger={"by": by, "at": _TRIG_AT, "reason": "user reported compromise"})
    res = containment.evaluate_request(req, scope=_scope(), execute=True, now=NOW)
    assert res["human_trigger"] is True and res["decision"] == containment.DECISION_EXECUTE, (by, res)


def test_check_approval_tier3_uses_one_same_person_rule():
    base = {"status": "APPROVED", "approvedBy": "Jane Doe", "approvedAt": "2026-11-18T01:00:00Z",
            "expiresAt": "2026-11-18T04:00:00Z"}
    for ciso in ("Jane.Doe", "JaneDoe", "jane  doe", "Ｊａｎｅ Ｄｏｅ"):
        ok, reasons = governance.check_approval(dict(base, cisoSignoffBy=ciso), tier=3, now=NOW)
        assert not ok and any("different people" in r for r in reasons), ciso
    for ciso in ("-", "..."):
        ok, reasons = governance.check_approval(dict(base, cisoSignoffBy=ciso), tier=3, now=NOW)
        assert not ok and any("cisoSignoffBy is empty" in r for r in reasons), ciso
    ok, reasons = governance.check_approval(dict(base, approvedBy="---", cisoSignoffBy="Jane Doe"), tier=3, now=NOW)
    assert not ok and any("approvedBy is empty" in r for r in reasons)
    assert governance.check_approval(dict(base, cisoSignoffBy="John Roe"), tier=3, now=NOW)[0]


def test_person_key_folds_fullwidth_compatibility_forms():
    fw = "Ｊａｎｅ Ｄｏｅ"  # fullwidth "Jane Doe"
    assert governance.person_key(fw) == "janedoe" and governance.same_person("Jane Doe", fw)
    ok, reasons = governance.check_two_person(["Jane Doe", fw])
    assert not ok and any("DISTINCT" in r for r in reasons)
    assert not governance.same_person("李雷", "王芳")


@pytest.mark.parametrize("pair", [("defender", "mde"), ("crowdstrike", "falcon"), ("sentinel", "microsoft-sentinel"),
                                  ("mdi", "defender-for-identity"), ("elastic", "elastic-security"), ("splunk", "splunk-es")])
def test_detector_aliases_count_as_one_source(pair):
    req = _req(signals=[{"id": "S1", "source": pair[0]}, {"id": "S2", "source": pair[1]}])
    res = containment.evaluate_request(req, scope=_scope(), execute=True, now=NOW)
    assert res["independent_sources"] == [pair[0]], res
    assert res["decision"] == containment.DECISION_REFUSED
    assert any("same detector" in n for n in res["signal_notes"])


@pytest.mark.parametrize("src", ["elastic-agent", "wazuh-agent", "datadog-agent", "cloudflare-bot-management", "phi-dlp"])
def test_generic_words_in_real_detector_names_are_not_llm_failures(src):
    s = _scope()
    s["containmentSignalSources"] = [src]
    sigs = [{"id": "S1", "source": "defender-for-identity"}, {"id": "S2", "source": "sentinel"}, {"id": "S3", "source": src}]
    trig = {"by": "Aroha Ngata", "at": _TRIG_AT, "reason": "user reported compromise"}
    res = containment.evaluate_request(_req(signals=sigs, human_trigger=trig), scope=s, execute=True, now=NOW)
    assert res["decision"] == containment.DECISION_EXECUTE, (src, res)
    assert not any("LLM" in r for r in res["gate_failures"])
    # still fully allowlist-driven: without the scope entry it simply does not count (a note, not a failure)
    res = containment.evaluate_request(_req(signals=sigs, human_trigger=trig), scope=_scope(), execute=True, now=NOW)
    assert res["decision"] == containment.DECISION_EXECUTE, (src, res)


def test_model_tags_in_signal_sources_still_gate_fail():
    for src in ("llama3.2:3b", "GPT-4o", "claude-3", "assistant", "remediation_agent"):
        s = _scope()
        s["containmentSignalSources"] = [src]
        req = _req(signals=[{"id": "S1", "source": "sentinel"}, {"id": "S2", "source": "crowdstrike"}, {"id": "S3", "source": src}])
        res = containment.evaluate_request(req, scope=s, execute=True, now=NOW)
        assert res["decision"] == containment.DECISION_REFUSED and any("LLM" in r for r in res["gate_failures"]), src
