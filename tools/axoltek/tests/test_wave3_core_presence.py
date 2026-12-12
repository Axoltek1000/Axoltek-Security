# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 3 gap review: defence in depth for Tier 2 under a signed policy.

AgentLoop and PolicyGate themselves refuse a policy-approved R2 step unless the caller supplies a presence
check that says "attended run, owner present" right now. Before this only the swarm wrapper
(consumer.present / policy_auto) enforced it, so a future caller that built AgentLoop with a policy would
have bypassed it. Synthetic RFC 1918 addresses; no network, no OS change (the broker is never started)."""

import json

import pytest

from axoltek.agent.loop import AgentLoop
from axoltek.bootstrap.profiler import HardwareProfile
from axoltek.gate.policy_gate import PolicyGate
from axoltek.gate.policy_usage import PolicyUsageStore, policy_sha
from axoltek.guard.broker import BrokerVerdict, GuardBroker
from axoltek.router.roles import ModelExecutionMode, RoleRouter
from axoltek.trust.keys import export_public_key_pem, generate_keypair
from axoltek.trust.policy import Tier2Policy, sign_tier2_policy
from _scope_fixture import valid_scope  # noqa: E402

_PRIV, _PUB = generate_keypair()
_SCRIPT = "$p = Invoke-GuardedProbe -Target '10.50.20.10' -Port 8080 -ProbeType 'HTTP-GET'\n"


def _policy(cls="smb-enumeration", limit=5):
    return sign_tier2_policy(Tier2Policy(issued_at="2026-11-01T00:00:00Z", expires_at="2099-01-01T00:00:00Z",
                                         operator="Test Operator", allowed_action_classes=[cls],
                                         per_class_limits={cls: limit}, allowed_targets=["10.50.20.0/24"]), _PRIV)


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


def _count(eng, pol, cls="smb-enumeration"):
    return PolicyUsageStore(eng).count(policy_sha(pol), cls)


@pytest.mark.parametrize("check", [None, lambda: False, lambda: "yes", lambda: 1 / 0])
def test_loop_refuses_policy_without_a_true_presence_check(eng, check):
    pol = _policy()
    loop = AgentLoop(eng, GuardBroker(eng, port=0, token="t"), _router(), policy=pol, tier2_check=check)
    res = loop.run_cycle()
    assert res and all(r.verdict == BrokerVerdict.NEEDS_HITL for r in res)
    assert _count(eng, pol) == 0                      # the policy is not even counted
    last = json.loads((eng / "ai-decisions.jsonl").read_text(encoding="utf-8").splitlines()[-1])
    assert last["human_action"] == "NONE"


def test_loop_uses_policy_only_while_present(eng):
    pol = _policy()
    here = {"v": True}
    loop = AgentLoop(eng, GuardBroker(eng, port=0, token="t"), _router(), policy=pol,
                     tier2_check=lambda: here["v"])
    assert [r.verdict for r in loop.run_cycle()] == [BrokerVerdict.APPROVED]
    here["v"] = False                                 # the owner walked away
    assert [r.verdict for r in loop.run_cycle()] == [BrokerVerdict.NEEDS_HITL]
    assert _count(eng, pol) == 1


def test_policy_gate_refuses_without_presence_check(eng):
    broker = GuardBroker(eng, port=0, token="t")
    pol = _policy(cls="http-enum")
    d = PolicyGate(broker=broker, policy=pol).evaluate_script(_SCRIPT, "10.50.20.10")
    assert d.verdict == BrokerVerdict.NEEDS_HITL and d.policy_usage is None
    d = PolicyGate(broker=broker, policy=pol, present_check=lambda: False).evaluate_script(_SCRIPT, "10.50.20.10")
    assert d.verdict == BrokerVerdict.NEEDS_HITL
    assert _count(eng, pol, "http-enum") == 0
    d = PolicyGate(broker=broker, policy=pol, present_check=lambda: True).evaluate_script(_SCRIPT, "10.50.20.10")
    assert d.verdict == BrokerVerdict.APPROVED


def test_supplied_gate_cannot_weaken_the_loop_rule(eng):
    pol = _policy(cls="http-enum")
    broker = GuardBroker(eng, port=0, token="t")
    loop = AgentLoop(eng, broker, _router(), policy=pol)          # no tier2_check
    loop.policy_gate = PolicyGate(broker=broker, policy=pol, present_check=lambda: True)
    assert loop.policy_gate.present_now() is False
    loop.tier2_check = lambda: True
    assert loop.policy_gate.present_now() is True


def test_swarm_conductor_hands_the_loop_its_presence_rule():
    """The Conductor builds AgentLoop with tier2_check = consumer.present (attended + owner present); the
    behaviour itself is covered by test_wave3_core_consumer (policy auto runs only attended + present)."""
    from axoltek.swarm import orchestrator
    text = open(orchestrator.__file__, encoding="utf-8").read()
    assert 'loop_kw.setdefault("tier2_check", lambda: _consumer.present(self))' in text
