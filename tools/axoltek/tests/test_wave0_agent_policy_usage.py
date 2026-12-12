# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 0: persistent, tamper-evident Tier-2 policy usage counting."""

import json
import threading
from pathlib import Path

import pytest

from axoltek.agent.loop import AgentLoop, HumanAction
from axoltek.bootstrap.profiler import HardwareProfile
from axoltek.gate.policy_gate import PolicyGate
from axoltek.gate.policy_usage import PolicyUsageStore, load_verified_tier2_policy, policy_sha
from axoltek.guard.broker import BrokerVerdict, GuardBroker
from axoltek.router.roles import ModelExecutionMode, RoleRouter
from axoltek.trust.keys import export_public_key_pem, generate_keypair
from axoltek.trust.policy import Tier2Policy, sign_tier2_policy
from _scope_fixture import valid_scope  # noqa: E402


#: The engagement's operator key: policies are verified against <engagement>/operator.pub where used.
_PRIV, _PUB = generate_keypair()


def _policy(limit=2, cls="smb-enumeration", expires="2099-01-01T00:00:00Z"):
    return sign_tier2_policy(Tier2Policy(issued_at="2026-11-01T00:00:00Z", expires_at=expires, operator="Test Operator",
                       allowed_action_classes=[cls], per_class_limits={cls: limit},
                       allowed_targets=["10.50.20.0/24"]), _PRIV)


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


def test_count_survives_restart_and_limit_enforced(eng):
    pol = _policy(limit=2)
    s1 = PolicyUsageStore(eng)
    assert s1.check_and_consume(pol, "smb-enumeration", "10.50.20.10")[0] is True
    # "restart": a brand-new store object reads the file
    s2 = PolicyUsageStore(eng)
    assert s2.count(policy_sha(pol), "smb-enumeration") == 1
    ok, _, info = s2.check_and_consume(pol, "smb-enumeration", "10.50.20.10")
    assert ok and info["count"] == 2 and len(info["usage_head"]) == 64
    ok, reason, _ = PolicyUsageStore(eng).check_and_consume(pol, "smb-enumeration", "10.50.20.10")
    assert ok is False and "limit" in reason
    # no temp files left behind (atomic replace)
    assert not list((eng / "swarm").glob("*.tmp-*"))


def test_tier3_and_out_of_policy_never_counted(eng):
    pol = _policy()
    s = PolicyUsageStore(eng)
    assert s.check_and_consume(pol, "smb-enumeration", "10.50.20.10", tier=3)[0] is False
    assert s.check_and_consume(pol, "http-enum", "10.50.20.10")[0] is False
    assert s.check_and_consume(pol, "smb-enumeration", "192.0.2.1")[0] is False
    assert s.count(policy_sha(pol), "smb-enumeration") == 0


def test_expired_or_missing_policy_refused(eng):
    s = PolicyUsageStore(eng)
    assert s.check_and_consume(None, "smb-enumeration", "10.50.20.10")[0] is False
    ok, reason, _ = s.check_and_consume(_policy(expires="2020-01-01T00:00:00Z"), "smb-enumeration", "10.50.20.10")
    assert ok is False and "expired" in reason


def _usage_file(eng):
    return eng / "swarm" / "policy-usage.json"


def test_edited_count_event_fails_closed(eng):
    pol = _policy(limit=5)
    s = PolicyUsageStore(eng)
    s.check_and_consume(pol, "smb-enumeration", "10.50.20.10")
    s.check_and_consume(pol, "smb-enumeration", "10.50.20.10")
    doc = json.loads(_usage_file(eng).read_text(encoding="utf-8"))
    doc["events"][0]["action_class"] = "something-else"      # tries to "free up" a use
    _usage_file(eng).write_text(json.dumps(doc), encoding="utf-8")
    ok, reason, _ = s.check_and_consume(pol, "smb-enumeration", "10.50.20.10")
    assert ok is False and "cannot be trusted" in reason
    assert s.verify()[0] is False


def test_deleted_event_fails_closed(eng):
    pol = _policy(limit=5)
    s = PolicyUsageStore(eng)
    for _ in range(3):
        s.check_and_consume(pol, "smb-enumeration", "10.50.20.10")
    doc = json.loads(_usage_file(eng).read_text(encoding="utf-8"))
    doc["events"] = doc["events"][:1]
    _usage_file(eng).write_text(json.dumps(doc), encoding="utf-8")
    assert s.check_and_consume(pol, "smb-enumeration", "10.50.20.10")[0] is False


@pytest.mark.parametrize("garbage", ["not json", "[]", '{"schema": "other"}'])
def test_unreadable_store_fails_closed(eng, garbage):
    _usage_file(eng).parent.mkdir(parents=True, exist_ok=True)
    _usage_file(eng).write_text(garbage, encoding="utf-8")
    assert PolicyUsageStore(eng).check_and_consume(_policy(), "smb-enumeration", "10.50.20.10")[0] is False


def test_parallel_consumers_never_exceed_limit(eng):
    pol = _policy(limit=5)
    results = []

    def worker():
        results.append(PolicyUsageStore(eng).check_and_consume(pol, "smb-enumeration", "10.50.20.10")[0])

    threads = [threading.Thread(target=worker) for _ in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(True) == 5
    assert PolicyUsageStore(eng).count(policy_sha(pol), "smb-enumeration") == 5


def _loop(eng, pol):
    broker = GuardBroker(eng, port=0, token="t")
    # Wave 3: the loop uses the policy only in an attended run with the owner present (tier2_check).
    return AgentLoop(eng, broker, _router(), policy=pol, tier2_check=lambda: True), broker


def test_loop_uses_real_count_across_restart_and_records_auto_policy(eng):
    pol = _policy(limit=1)
    loop, broker = _loop(eng, pol)
    res = loop.run_cycle()
    assert [r.verdict for r in res] == [BrokerVerdict.APPROVED]
    recs = [json.loads(ln) for ln in (eng / "ai-decisions.jsonl").read_text(encoding="utf-8").splitlines()]
    assert recs[-1]["human_action"] == HumanAction.auto_policy(policy_sha(pol))
    assert recs[-1]["proposal"]["policy_usage"]["count"] == 1
    # "restart": new loop, same engagement -> the limit is already used
    loop2, _ = _loop(eng, pol)
    res2 = loop2.run_cycle()
    assert [r.verdict for r in res2] == [BrokerVerdict.NEEDS_HITL]
    assert json.loads((eng / "ai-decisions.jsonl").read_text(encoding="utf-8").splitlines()[-1])["human_action"] == "NONE"


def test_rollback_of_usage_file_detected_via_decision_log(eng):
    pol = _policy(limit=3)
    loop, _ = _loop(eng, pol)
    loop.run_cycle()                       # use 1, anchored in ai-decisions.jsonl
    snapshot = _usage_file(eng).read_bytes()
    loop.run_cycle()                       # use 2, anchored
    _usage_file(eng).write_bytes(snapshot)  # roll back to the internally valid 1-use copy
    ok, reason, _ = PolicyUsageStore(eng).check_and_consume(pol, "smb-enumeration", "10.50.20.10")
    assert ok is False and "rolled back" in reason
    # deleting the file entirely is caught the same way
    _usage_file(eng).unlink()
    assert PolicyUsageStore(eng).check_and_consume(pol, "smb-enumeration", "10.50.20.10")[0] is False


def test_policy_gate_counts_persistently(eng):
    broker = GuardBroker(eng, port=0, token="t")
    pol = _policy(limit=1, cls="http-enum")
    script = "$p = Invoke-GuardedProbe -Target '10.50.20.10' -Port 8080 -ProbeType 'HTTP-GET'\n"
    d1 = PolicyGate(broker=broker, policy=pol, present_check=lambda: True).evaluate_script(script, "10.50.20.10")
    assert d1.verdict == BrokerVerdict.APPROVED and d1.policy_usage["count"] == 1
    d2 = PolicyGate(broker=broker, policy=pol, present_check=lambda: True).evaluate_script(script, "10.50.20.10")
    assert d2.verdict == BrokerVerdict.NEEDS_HITL


def test_policy_gate_unreadable_probe_type_is_not_lowest_risk(eng):
    broker = GuardBroker(eng, port=0, token="t")
    rc, _ = PolicyGate(broker=broker).infer_script_risk("Invoke-GuardedProbe -Target:'x' -Port:1 -ProbeType:$t")
    assert rc.value == "R2"


def test_load_verified_policy(tmp_path):
    priv, pub = generate_keypair()
    other_priv, other_pub = generate_keypair()
    pol = sign_tier2_policy(_policy(), priv)
    path = tmp_path / "t2-policy.json"
    assert load_verified_tier2_policy(path, pub)[0] is None          # absent -> recommendation only
    path.write_text(json.dumps(pol.to_dict()), encoding="utf-8")
    assert load_verified_tier2_policy(path, pub)[0] is not None
    assert load_verified_tier2_policy(path, other_pub)[0] is None    # wrong key
    doc = pol.to_dict()
    doc["per_class_limits"] = {"smb-enumeration": 999}               # widened after signing
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert load_verified_tier2_policy(path, pub)[0] is None
    path.write_text("garbage", encoding="utf-8")
    assert load_verified_tier2_policy(path, pub)[0] is None
