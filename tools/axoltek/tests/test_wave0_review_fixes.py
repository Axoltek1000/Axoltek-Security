# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 0 review fixes: one regression test (or group) per confirmed reviewer finding.

Synthetic data only (RFC 5737 / RFC 1918 addresses, example names). Nothing is contacted except the
loopback broker started inside a test.
"""
import json
import shutil
import urllib.error
import urllib.request
from pathlib import Path

import pytest

import gui_server as g
from axoltek.agent import audit_anchor
from axoltek.agent.audit_chain import verify_chain_anchored
from axoltek.agent.loop import AgentLoop, AIDecisionRecord, append_ai_decision
from axoltek.bootstrap.profiler import HardwareProfile
from axoltek.gate.ast_validator import ScriptAstValidator
from axoltek.gate.policy_gate import PolicyGate, RiskClass
from axoltek.gate.policy_usage import PolicyUsageStore, policy_sha
from axoltek.guard.broker import BrokerVerdict, GuardBroker
from axoltek.llm.ollama_url import local_ollama_url, loopback_ollama_url
from axoltek.router.budgets import BudgetController, BudgetLimits
from axoltek.router.roles import ModelExecutionMode, RoleRouter
from axoltek.safety.approver import approver_issue, same_approver
from axoltek.trust.keys import export_public_key_pem, generate_keypair
from axoltek.trust.policy import Tier2Policy, sign_tier2_policy
from _scope_fixture import valid_scope  # noqa: E402

HAS_PWSH = shutil.which("pwsh") is not None
needs_pwsh = pytest.mark.skipif(not HAS_PWSH, reason="PowerShell 7 not installed")
TOOLS = Path(__file__).resolve().parents[2]
_PRIV, _PUB = generate_keypair()


def _policy(limit=3, cls="smb-enumeration", priv=_PRIV):
    return sign_tier2_policy(Tier2Policy(issued_at="2026-11-01T00:00:00Z", expires_at="2099-01-01T00:00:00Z",
                                         operator="Test Operator", allowed_action_classes=[cls],
                                         per_class_limits={cls: limit}, allowed_targets=["10.50.20.0/24"]), priv)


def _router():
    prof = HardwareProfile(os_name="Windows", cpu_model="x", cpu_logical_cores=4, cpu_physical_cores=2,
                           ram_total_gb=16.0, ram_available_gb=8.0, disk_free_gb=50.0, gpus=[])
    return RoleRouter(mode=ModelExecutionMode.LOCAL_ONLY, profile=prof)


@pytest.fixture
def eng(tmp_path):
    e = tmp_path / "engagement"
    (e / "assets").mkdir(parents=True)
    (e / "scope.json").write_text(json.dumps(valid_scope({"inScopeCidrs": ["10.50.20.0/24"]})), encoding="utf-8")
    (e / "assets" / "inventory.json").write_text(json.dumps([
        {"ip": "10.50.20.10", "hostname": "", "ports": [389], "services": ["389/ldap"], "class": "dc"}
    ]), encoding="utf-8")
    (e / "operator.pub").write_bytes(export_public_key_pem(_PUB))
    return e


def _usage_file(eng):
    return eng / "swarm" / "policy-usage.json"


# ------------------------------------------------------------------ AST gate: bypasses found by review
BYPASSES = {
    "invoke_return_as_is": "${function:Invoke-GuardedProbe}.InvokeReturnAsIs('10.9.9.9', 22, 'SMB-Negotiate')",
    "psobject_swap": ("$x = ([pscustomobject]@{Target='10.9.9.9'}).psobject.Properties | Select-Object -First 1; "
                      "$AxoltekArgs.psobject.Properties.Remove('Target'); $AxoltekArgs.psobject.Properties.Add($x); "
                      "Invoke-GuardedProbe -Target $AxoltekArgs.Target -Port 80 -ProbeType 'Banner'"),
    "foreach_member_name": ("${function:Invoke-GuardedProbe} | ForEach-Object -MemberName InvokeReturnAsIs "
                            "-ArgumentList '10.9.9.9',80,'Banner'"),
    "comment_mislabel": "# -ProbeType Banner\n${function:Invoke-GuardedProbe}.InvokeReturnAsIs('1.2.3.4',445,'SMB-Negotiate')",
    "alias_args_object": ("$a = $AxoltekArgs; $a.Target = '10.9.9.9'; "
                          "Invoke-GuardedProbe -Target $AxoltekArgs.Target -Port 80 -ProbeType 'Banner'"),
    "get_content_function": "$sb = Get-Content function:Invoke-GuardedProbe; $sb | ForEach-Object InvokeReturnAsIs",
    "foreach_positional_member": "$AxoltekArgs.Target | ForEach-Object ToUpper",
}


@needs_pwsh
@pytest.mark.parametrize("name", sorted(BYPASSES))
def test_ast_gate_refuses_review_bypasses(name):
    res = ScriptAstValidator().validate(BYPASSES[name], allowed_targets=["10.0.0.5"])
    assert res.valid is False, (name, res.to_dict())
    assert res.probes == []


@needs_pwsh
def test_ast_gate_reports_the_literal_probes_and_the_template_still_passes():
    script = AgentLoop.generate_discovery_script(AgentLoop, "10.0.0.5", 8080, "HYP-1")
    res = ScriptAstValidator().validate(script, allowed_targets=["10.0.0.5"])
    assert res.valid is True, res.to_dict()
    assert res.probes and all(p["port"] == 8080 for p in res.probes)
    lit = ScriptAstValidator().validate("Invoke-GuardedProbe -Target 'fe80::1' -Port 22 -ProbeType 'Banner'",
                                        allowed_targets=["fe80::1"])
    assert lit.valid is True and lit.probes == [{"probeType": "Banner", "port": 22, "target": "fe80::1"}]


def test_risk_comes_from_the_syntax_tree_not_from_comments():
    assert PolicyGate.risk_from_probes([]) == (RiskClass.R0, "local-analysis")
    assert PolicyGate.risk_from_probes([{"probeType": "Banner"}])[0] == RiskClass.R1
    rc, ac = PolicyGate.risk_from_probes([{"probeType": "Banner"}, {"probeType": "SMB-Negotiate"}])
    assert rc == RiskClass.R2 and ac == "smb-enumeration"
    assert PolicyGate.risk_from_probes([{"probeType": "Something-New"}])[0] == RiskClass.R2   # unknown: not lowest


def test_malformed_probe_output_refuses_the_script(monkeypatch):
    v = ScriptAstValidator()
    import axoltek.gate.ast_validator as av

    class _P:
        returncode = 0
        stdout = json.dumps({"valid": True, "violations": [], "probes": "not-a-list"})
        stderr = ""
    monkeypatch.setattr(av.subprocess, "run", lambda *a, **k: _P())
    monkeypatch.setattr(v, "_resolve_pwsh", lambda: "pwsh", raising=False)
    res = v.validate("Get-Date", allowed_targets=[])
    assert res.valid is False


# ------------------------------------------------------------------ broker: /probe pinned to the gated probes
def _probe(port, token, body):
    req = urllib.request.Request(f"http://127.0.0.1:{port}/probe", data=json.dumps(body).encode("utf-8"),
                                 headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))


def test_broker_refuses_probes_the_script_was_not_checked_for(eng):
    broker = GuardBroker(eng, port=0, token="t")
    port = broker.start_server()
    try:
        broker.probe_binding = {("10.50.20.10", 445, "BANNER")}
        code, data = _probe(port, "t", {"target": "10.50.20.10", "port": 445, "probe_type": "SMB-Negotiate"})
        assert code == 403 and data["verdict"] == BrokerVerdict.REJECTED_POLICY.value
        code, data = _probe(port, "t", {"target": "10.50.20.11", "port": 445, "probe_type": "Banner"})
        assert code == 403
    finally:
        broker.stop_server()


def test_loop_pins_and_releases_the_probe_binding():
    probes = [{"probeType": "Banner", "port": 80, "target": "10.50.20.10"},
              {"probeType": "HTTP-GET", "port": 8080, "target": "$AxoltekArgs.Target"}]
    assert AgentLoop._probe_binding(probes, "10.50.20.10", "10.50.20.10") == {("10.50.20.10", 80, "BANNER"),
                                                               ("10.50.20.10", 8080, "HTTP-GET")}


def test_scope_with_byte_order_mark_is_read(tmp_path):
    e = tmp_path / "bom"
    e.mkdir()
    (e / "scope.json").write_bytes(b"\xef\xbb\xbf" + json.dumps(valid_scope({"inScopeCidrs": ["10.50.20.0/24"]})).encode())
    broker = GuardBroker(e, port=0, token="t")
    assert "10.50.20.0/24" in json.dumps(broker.scope_cache)


# ------------------------------------------------------------------ audit log anchored outside the folder
def _write(eng, n):
    for i in range(n):
        append_ai_decision(eng, AIDecisionRecord(id=f"DEC-{i}", timestamp="2026-12-05T00:00:00+00:00",
                                                 model="none", role="guard", prompt_sha256="", input_refs=[],
                                                 proposal={"i": i}, gate_verdict="APPROVED", human_action="NONE"))


def _status(eng):
    return g.audit_chain_status(str(eng))


def test_cut_off_log_is_not_intact(eng):
    _write(eng, 3)
    assert _status(eng)["state"] == "intact" and _status(eng)["anchored"] is True
    log = eng / "ai-decisions.jsonl"
    lines = log.read_text(encoding="utf-8").splitlines(keepends=True)
    log.write_text("".join(lines[:2]), encoding="utf-8")            # newest entry cut off
    assert _status(eng)["state"] == "broken"


def test_edited_last_entry_is_not_intact(eng):
    _write(eng, 2)
    log = eng / "ai-decisions.jsonl"
    lines = log.read_text(encoding="utf-8").splitlines(keepends=True)
    rec = json.loads(lines[-1])
    rec["gate_verdict"] = "REJECTED_HUMAN"
    # The newest entry has no successor, so the chain alone still looks fine: only the anchor can tell.
    from axoltek.agent import audit_chain as ac
    lines[-1] = json.dumps(rec) + "\n"
    log.write_text("".join(lines), encoding="utf-8")
    assert ac.verify_chain_anchored(log)["ok"] is False
    assert _status(eng)["state"] == "broken"


def test_deleted_log_is_not_shown_as_no_log_yet(eng):
    _write(eng, 2)
    (eng / "ai-decisions.jsonl").unlink()
    st = _status(eng)
    assert st["state"] == "broken" and st["anchored"] is True


def test_changed_anchor_file_is_noticed(eng):
    _write(eng, 2)
    ap = audit_anchor.anchor_path(eng)
    doc = json.loads(ap.read_text(encoding="utf-8"))

    def lower(o):
        if isinstance(o, dict):
            return {k: (v - 1 if k == "entries" and isinstance(v, int) else lower(v)) for k, v in o.items()}
        return o
    changed = lower(doc)
    assert changed != doc
    ap.write_text(json.dumps(changed), encoding="utf-8")
    assert verify_chain_anchored(eng / "ai-decisions.jsonl")["ok"] is False


def test_fresh_engagement_is_still_no_log_yet(tmp_path):
    e = tmp_path / "fresh"
    e.mkdir()
    st = _status(e)
    assert st["state"] == "none" and st["anchored"] is False


# ------------------------------------------------------------------ policy usage: rollback + signature
def test_rolling_back_both_usage_file_and_decision_log_is_detected(eng):
    pol = _policy(limit=5)
    s = PolicyUsageStore(eng)
    assert s.check_and_consume(pol, "smb-enumeration", "10.50.20.10")[0] is True
    snap_usage = _usage_file(eng).read_bytes()
    log = eng / "ai-decisions.jsonl"
    snap_log = log.read_bytes() if log.exists() else None
    assert s.check_and_consume(pol, "smb-enumeration", "10.50.20.10")[0] is True
    _usage_file(eng).write_bytes(snap_usage)                     # both in-folder copies rolled back together
    if snap_log is None:
        log.unlink(missing_ok=True)
    else:
        log.write_bytes(snap_log)
    ok, reason, _ = PolicyUsageStore(eng).check_and_consume(pol, "smb-enumeration", "10.50.20.10")
    assert ok is False


def test_unsigned_or_wrong_key_policy_is_recommendation_only(eng):
    other_priv, _ = generate_keypair()
    wrong = _policy(priv=other_priv)
    ok, reason, _ = PolicyUsageStore(eng).check_and_consume(wrong, "smb-enumeration", "10.50.20.10")
    assert ok is False and "recommendation" in reason.lower()
    unsigned = _policy()
    unsigned.signature = ""
    assert PolicyUsageStore(eng).check_and_consume(unsigned, "smb-enumeration", "10.50.20.10")[0] is False
    (eng / "operator.pub").unlink()
    assert PolicyUsageStore(eng).check_and_consume(_policy(), "smb-enumeration", "10.50.20.10")[0] is False
    assert PolicyUsageStore(eng).count(policy_sha(_policy()), "smb-enumeration") == 0


# ------------------------------------------------------------------ agent loop: quarantine and budget
def _loop(eng, pol=None, budgets=None):
    return AgentLoop(eng, GuardBroker(eng, port=0, token="t"), _router(), policy=pol, budgets=budgets)


def test_quarantine_survives_a_new_loop_and_uses_no_policy(eng):
    (eng / "swarm" / "findings").mkdir(parents=True)
    (eng / "swarm" / "findings" / "F-INJECTION-0001.json").write_text(
        json.dumps({"target": "10.50.20.10"}), encoding="utf-8")
    pol = _policy(limit=1)
    loop = _loop(eng, pol)
    assert loop.is_quarantined("10.50.20.10")
    res = loop.run_cycle()
    assert res and all(r.verdict != BrokerVerdict.APPROVED for r in res)
    assert PolicyUsageStore(eng).count(policy_sha(pol), "smb-enumeration") == 0


def test_unreadable_quarantine_record_fails_closed(eng):
    (eng / "swarm" / "findings").mkdir(parents=True)
    (eng / "swarm" / "findings" / "F-INJECTION-0002.json").write_text("{broken", encoding="utf-8")
    loop = _loop(eng)
    assert loop.quarantine_unreadable is True and loop.is_quarantined("10.50.20.99")


def test_budget_stop_names_the_real_budget_and_is_recorded_once(eng):
    budgets = BudgetController(BudgetLimits(max_tokens=10))
    budgets.tokens_used = 10
    loop = _loop(eng, budgets=budgets)
    assert loop.run_cycle() == []
    assert loop.stop_reason == "budget_exhausted:tokens"
    assert loop.run_cycle() == [] and loop.run_cycle() == []
    recs = [json.loads(x) for x in (eng / "ai-decisions.jsonl").read_text(encoding="utf-8").splitlines() if x]
    assert [r["gate_verdict"] for r in recs].count("STOPPED_BUDGET") == 1


# ------------------------------------------------------------------ two-person approval
@pytest.mark.parametrize("prop", [
    {"risk_class": "R2"},                                   # tier missing
    {"tier": 2},                                            # risk missing
    {"tier": 2.9, "risk_class": "R2"},
    {"tier": "2.0", "risk_class": "R2"},
    {"tier": True, "risk_class": "R2"},
    {"tier": 2, "risk_class": "R2​"},
    {"tier": 2, "risk_class": "R3"},
    {"tier": 3, "risk_class": "R1"},
    {"tier": 2, "risk_class": "R2", "tool": "T3-ResetKrbtgt"},
    {"tier": 2, "risk_class": "R2", "args": {"Task": "T3_disable_account"}},
])
def test_two_people_needed_when_labels_are_missing_or_odd(prop):
    assert g.hitl_needs_two(prop) is True


def test_one_person_enough_for_plain_tier2():
    assert g.hitl_needs_two({"tier": 2, "risk_class": "R2", "tool": "nuclei"}) is False


def test_look_alike_letters_are_the_same_person():
    assert same_approver("Alice Example", "Аlice Example") is True     # Cyrillic A
    assert same_approver("Alice Example", "Alice  example.") is True
    assert same_approver("Alice Example", "Bob Example") is False
    assert approver_issue("Аlice Example") == "invalid"                # mixed scripts refused
    assert approver_issue("Алиса") is None          # one script is fine


def test_edit_that_raises_the_risk_needs_two_people(monkeypatch):
    from axoltek.gate import ast_validator as av
    seen = {}

    class _Res:
        valid = True
        violations = []
        probes = [{"probeType": "SMB-Negotiate", "port": 445, "target": "10.50.20.10"}]

    def fake_validate(self, script, allowed_targets=None):
        seen["allowed"] = allowed_targets
        return _Res()
    monkeypatch.setattr(av.ScriptAstValidator, "validate", fake_validate)
    prop = {"id": "P", "target": "10.50.20.10", "tier": 1, "risk_class": "R1"}
    refusal, updates = g.hitl_check_decision(prop, "EDIT", "Pat Example", "", "edited")
    assert seen["allowed"] == ["10.50.20.10"]
    assert updates["risk_class"] == "R2" and updates["risk_raised_by_edit"] is True
    assert refusal is None                       # R2/tier 2 is still one person
    _Res.probes = [{"probeType": "Unknown-Kind", "port": 1, "target": "10.50.20.10"}]
    prop2 = {"id": "P2", "target": "10.50.20.10", "tier": 2, "risk_class": "R2", "tool": "T3-x"}
    refusal, _ = g.hitl_check_decision(prop2, "EDIT", "Pat Example", "", "edited")
    assert refusal and refusal[0]["error_key"] == "hitl.api.phone_required"      # Wave 3: phone link only


# ------------------------------------------------------------------ HITL queue: no swap between check and use
def _call(method, path, body=None):
    from unittest.mock import MagicMock
    h = g.OrchestratorHandler.__new__(g.OrchestratorHandler)
    out = {"data": None, "code": None}

    def send_json(data, code=200):
        out["data"], out["code"] = data, code
    h.send_json = send_json
    h.send_error = MagicMock()
    h._guard = MagicMock(return_value=True)
    raw = json.dumps(body or {}).encode("utf-8")
    h.headers = {"Content-Type": "application/json", "Content-Length": str(len(raw))}
    h.rfile = MagicMock()
    h.rfile.read = MagicMock(return_value=raw)
    h.path = path
    (h.do_POST if method == "POST" else h.do_GET)()
    return out


@pytest.fixture
def hitl_eng(tmp_path, monkeypatch):
    d = tmp_path / "hitl"
    d.mkdir()
    monkeypatch.setattr(g, "hitl_engagement_dir", lambda: str(d))
    yield d
    with g.HITL_QUEUE_LOCK:
        for k in [k for k in g.PENDING_HITL_PROPOSALS if str(k).startswith("PROP-RF-")]:
            g.PENDING_HITL_PROPOSALS.pop(k, None)
            g.HITL_ENG_DIRS.pop(k, None)
        g.HITL_DECIDING.difference_update({k for k in g.HITL_DECIDING if str(k).startswith("PROP-RF-")})


def _submit(pid, **kw):
    body = {"id": pid, "tool": "nuclei", "target": "192.0.2.10", "tier": 2, "risk_class": "R2", "rationale": "t"}
    body.update(kw)
    return _call("POST", "/api/hitl/submit-proposal", body)


def test_resubmitting_a_pending_id_is_refused(hitl_eng):
    assert _submit("PROP-RF-1")["data"]["ok"] is True
    out = _submit("PROP-RF-1", tier=0, risk_class="R0")          # would swap in a "safer" copy
    assert out["code"] == 409 and out["data"]["error_key"] == "hitl.api.duplicate_id"
    assert g.PENDING_HITL_PROPOSALS["PROP-RF-1"]["risk_class"] == "R2"


def test_id_being_decided_cannot_be_resubmitted(hitl_eng):
    with g.HITL_QUEUE_LOCK:
        g.HITL_DECIDING.add("PROP-RF-2")
    assert _submit("PROP-RF-2")["code"] == 409


def test_decision_checks_the_proposal_it_took_off_the_queue(hitl_eng, monkeypatch):
    assert _submit("PROP-RF-3", tier=3, risk_class="R3")["data"]["ok"] is True
    real = g.hitl_check_decision

    def swap_during_check(prop, *a, **k):
        # Another request tries to replace the queued proposal while this decision is being checked.
        assert _submit("PROP-RF-3", tier=1, risk_class="R1")["code"] == 409
        return real(prop, *a, **k)
    monkeypatch.setattr(g, "hitl_check_decision", swap_during_check)
    out = _call("POST", "/api/hitl/decision", {"proposalId": "PROP-RF-3", "decision": "APPROVE",
                                               "operator": "Pat Example"})
    assert out["code"] == 409 and out["data"]["error_key"] == "hitl.api.phone_required"
    assert g.PENDING_HITL_PROPOSALS["PROP-RF-3"]["risk_class"] == "R3"      # put back unchanged
    assert "PROP-RF-3" not in g.HITL_DECIDING


def test_two_names_typed_in_one_session_are_not_an_approval(hitl_eng):
    # Wave 3 (owner decision 2): a second name typed in this app is never an approval; the second person confirms
    # on their own phone. Nothing is recorded and the request keeps waiting.
    _submit("PROP-RF-4", tier=3, risk_class="R3")
    out = _call("POST", "/api/hitl/decision", {"proposalId": "PROP-RF-4", "decision": "APPROVE",
                                               "operator": "Pat Example", "operator2": "Riley Second"})
    assert out["code"] == 409 and out["data"]["error_key"] == "hitl.api.phone_required"
    assert not (hitl_eng / "ai-decisions.jsonl").exists()
    assert "PROP-RF-4" in g.PENDING_HITL_PROPOSALS


def test_pending_list_says_where_decisions_are_saved(hitl_eng):
    data = _call("GET", "/api/hitl/pending")["data"]
    assert data["recordsToName"] == hitl_eng.name and "operator_advisory" not in data
    assert _call("GET", "/api/audit-chain")["data"].get("engName")


# ------------------------------------------------------------------ local AI stays local
@pytest.mark.parametrize("value,expected", [
    ("127.0.0.1:11434", "http://127.0.0.1:11434"),
    ("localhost", "http://localhost:11434"),
    ("http://[::1]:9000", "http://[::1]:9000"),
    ("0.0.0.0:11434", None),
    ("http://203.0.113.5:11434", None),
    ("ai.example.net", None),
    ("http://user:pw@127.0.0.1:11434", None),
    ("ftp://127.0.0.1", None),
])
def test_only_loopback_ollama_addresses(value, expected):
    assert loopback_ollama_url(value) == expected


def test_renderer_ignores_a_remote_ollama_host():
    assert local_ollama_url({"OLLAMA_HOST": "http://203.0.113.5:11434"}) == "http://127.0.0.1:11434"
    src = (TOOLS / "axoltek" / "report" / "renderer.py").read_text(encoding="utf-8")
    assert "local_ollama_url(" in src and 'os.environ.get("OLLAMA_HOST"' not in src


# ------------------------------------------------------------------ GUI text and accessibility
def test_gui_has_the_new_labels_and_aria():
    src = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
    for needle in ('id="audit-eng"', 'data-i18n-aria="audit.btn_recheck_aria"', 'id="hitl-records-to"',
                   'aria-describedby="hitl-records-to hitl-two-help"', 'id="hitl-two-help"'):
        assert needle in src, needle
    from axoltek.i18n import CATALOG
    assert "{eng}" in CATALOG["audit.checked_in"] and "{eng}" in CATALOG["hitl.records_to"]
    for lang in ("de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant"):
        data = json.loads((TOOLS / "axoltek" / "locales" / f"{lang}.json").read_text(encoding="utf-8"))
        for k in ("audit.checked_in", "hitl.records_to"):
            assert "{eng}" in data[k], (lang, k)
        assert "rai.cloud_blocked" not in data and "rai.api.cloud_blocked" not in data


# ------------------------------------------------------------------ completeness-critic follow-ups
@pytest.mark.parametrize("producer", ["model:llama3.2:3b@sha256:abc", "", "something-else"])
def test_model_written_script_never_runs_without_a_person(eng, monkeypatch, producer):
    from types import SimpleNamespace
    loop = _loop(eng)
    seen = {}
    monkeypatch.setattr(loop.ast_validator, "validate",
                        lambda s, allowed_targets=None: SimpleNamespace(valid=True, violations=[], probes=[
                            {"probeType": "Banner", "target": "10.50.20.10", "port": 389}]))

    def fake_gate(**kw):
        seen.update(kw)
        return SimpleNamespace(verdict=BrokerVerdict.APPROVED, reason="R1 auto", risk_class=RiskClass.R1,
                               policy_usage=None, target_ip="10.50.20.10")
    monkeypatch.setattr(loop.policy_gate, "evaluate_script", fake_gate)
    monkeypatch.setattr(loop, "_run_sandboxed", lambda *a, **k: pytest.fail("model-written script ran"))
    res = loop._evaluate_script({"id": "H-1", "target": "10.50.20.10", "port": 389, "producer": producer,
                                 "script_content": "GuardedProbe -ProbeType Banner -Target 10.50.20.10 -Port 389"})
    assert res.verdict == BrokerVerdict.NEEDS_HITL
    assert seen["consume_policy"] is False          # a model-written script never uses up a policy allowance


def test_fixed_template_script_is_still_eligible_for_tier1():
    assert AgentLoop._is_fixed_producer("template") and AgentLoop._is_fixed_producer("deterministic")
    assert not AgentLoop._is_fixed_producer("model:x@y")


@pytest.mark.parametrize("name", ["policy-usage.json", "hitl-decisions.jsonl", "ai-decisions.jsonl"])
def test_scripts_may_not_name_the_swarm_control_files(name):
    res = ScriptAstValidator().validate(f"Get-Content '{name}'", allowed_targets=["10.50.20.10"])
    assert not res.valid


@pytest.fixture(autouse=True)
def _legacy_in_memory_hitl(monkeypatch):
    """These tests cover the older in-memory approval list (the fallback while the Wave 3 file-based queue,
    axoltek.swarm.hitl_queue, is not installed). The queue path itself is covered by test_wave3_gui_console."""
    import gui_server as _gs
    real = _gs.swarm_module
    monkeypatch.setattr(_gs, "swarm_module", lambda name: None if name == "hitl_queue" else real(name))
