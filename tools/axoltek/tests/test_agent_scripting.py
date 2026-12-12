# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Unit & Integration Tests for AI Scripting in the Adaptive Agent Loop (Phase P4).

Design notes:
  - Tests Observe -> Hypothesise -> Script Propose -> AST Gate -> Execute cycle.
  - Verifies AST rejection logging in ai-decisions.jsonl.
  - Verifies R1/R2 gate evaluation and HITL queue routing.
"""

import json
from pathlib import Path
import pytest

from axoltek.agent.loop import AgentLoop
from axoltek.bootstrap.profiler import HardwareProfile
from axoltek.guard.broker import BrokerVerdict, GuardBroker, RiskClass
from axoltek.router.roles import ModelExecutionMode, RoleRouter
from axoltek.trust.policy import Tier2Policy, sign_tier2_policy
from _scope_fixture import valid_scope  # noqa: E402


@pytest.fixture
def agent_script_env(tmp_path):
    eng = tmp_path / "engagement"
    eng.mkdir(parents=True, exist_ok=True)
    assets = eng / "assets"
    assets.mkdir(parents=True, exist_ok=True)

    # In-scope CIDRs allowing 127.0.0.0/8
    scope_file = eng / "scope.json"
    scope_file.write_text(json.dumps(valid_scope({
        "inScopeCidrs": ["127.0.0.0/8"],
        "inScopeHosts": ["127.0.0.1", "localhost"],
        "outOfScope": []
    })), encoding="utf-8")

    # Inventory with custom port 8080
    inv_file = assets / "inventory.json"
    inv_file.write_text(json.dumps([
        {
            "ip": "127.0.0.1",
            "hostname": "localhost",
            "openPorts": [8080]
        }
    ]), encoding="utf-8")

    broker = GuardBroker(engagement_dir=eng, port=0, token="agent-script-token")
    profile = HardwareProfile(
        os_name="Windows",
        cpu_model="Core i7",
        cpu_logical_cores=8,
        cpu_physical_cores=4,
        ram_total_gb=16.0,
        ram_available_gb=10.0,
        disk_free_gb=50.0,
        gpus=[]
    )
    router = RoleRouter(mode=ModelExecutionMode.LOCAL_ONLY, profile=profile)

    loop = AgentLoop(engagement_dir=eng, broker=broker, router=router)
    yield loop, eng, broker
    broker.stop_server()


def test_custom_port_script_hypothesis_generation(agent_script_env):
    loop, eng, broker = agent_script_env
    state = loop.observe()
    hypotheses = loop.formulate_hypotheses(state)

    script_hyps = [h for h in hypotheses if h.get("kind") == "script"]
    assert len(script_hyps) == 1
    sh = script_hyps[0]
    assert sh["port"] == 8080
    assert sh["target"] == "127.0.0.1"
    assert "Invoke-GuardedProbe" in sh["script_content"]
    assert "Write-ScriptEvidence" in sh["script_content"]


def test_benign_script_evaluation_and_execution(agent_script_env):
    loop, eng, broker = agent_script_env
    # Passive banner probe is R1 and auto-approves
    hyp = {
        "id": "HYP-SCR-127_0_0_1-8080",
        "kind": "script",
        "target": "127.0.0.1",
        "port": 8080,
        "tool": "pwsh",
        "args": {"Port": 8080},
        "producer": "template",  # a fixed, known script (not model-written)
        "script_content": (
            '$probe = Invoke-GuardedProbe -Target "127.0.0.1" -Port 8080 -ProbeType "Banner"\n'
            'if ($probe.ok) {\n'
            '  Write-ScriptEvidence -ArtifactName "scr-127_0_0_1-8080" -Content ($probe | ConvertTo-Json -Compress)\n'
            '}\n'
        ),
        "risk_class": RiskClass.R1,
        "tier": 1,
        "rationale": "Passive banner probe",
        "expected_evidence": "evidence/scripts/scr-127_0_0_1-8080.json"
    }

    # Evaluate hypothesis through AST gate and policy
    res = loop.evaluate_and_log(hyp)
    assert res.verdict == BrokerVerdict.APPROVED

    # Check ai-decisions.jsonl
    dec_file = eng / "ai-decisions.jsonl"
    assert dec_file.exists()
    records = [json.loads(line) for line in dec_file.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(records) >= 1
    r = records[-1]
    assert r["role"] == "scripter"
    assert r["gate_verdict"] == "APPROVED"
    assert r["proposal"]["kind"] == "script"


def test_active_script_hitl_and_signed_policy(agent_script_env):
    loop, eng, broker = agent_script_env
    # Active HTTP-GET probe is R2
    active_hyp = {
        "id": "HYP-SCR-ACTIVE-8080",
        "kind": "script",
        "target": "127.0.0.1",
        "port": 8080,
        "tool": "pwsh",
        "args": {"Port": 8080},
        "producer": "template",  # a fixed, known script (not model-written)
        "script_content": (
            '$probe = Invoke-GuardedProbe -Target "127.0.0.1" -Port 8080 -ProbeType "HTTP-GET"\n'
            'Write-ScriptEvidence -ArtifactName "http-get-8080" -Content "test"\n'
        ),
        "risk_class": RiskClass.R2,
        "tier": 2,
        "rationale": "Active HTTP probe",
        "expected_evidence": "evidence/scripts/http-get-8080.json"
    }

    # Without signed policy -> NEEDS_HITL
    res = loop.evaluate_and_log(active_hyp)
    assert res.verdict == BrokerVerdict.NEEDS_HITL

    # Now add signed policy permitting http-enum
    from axoltek.trust.policy import Tier2Policy
    from axoltek.gate.policy_gate import PolicyGate
    policy = Tier2Policy(
        issued_at="2026-11-01T00:00:00Z",
        expires_at="2099-01-01T00:00:00Z",
        operator="TestOperator",
        allowed_action_classes=["http-enum"],
        per_class_limits={"http-enum": 50},
        allowed_targets=["127.0.0.0/8", "127.0.0.1"]
    )
    # The policy is verified where it is used, against the engagement's operator.pub.
    from axoltek.trust.keys import export_public_key_pem, generate_keypair
    priv, pub = generate_keypair()
    policy = sign_tier2_policy(policy, priv)
    (eng / "operator.pub").write_bytes(export_public_key_pem(pub))
    loop.policy = policy
    loop.policy_gate = PolicyGate(broker=broker, policy=policy)
    # Wave 3: without an attended / owner-present check the loop never uses the policy.
    assert loop.evaluate_and_log(active_hyp).verdict == BrokerVerdict.NEEDS_HITL
    loop.tier2_check = lambda: True

    res_policy = loop.evaluate_and_log(active_hyp)
    assert res_policy.verdict == BrokerVerdict.APPROVED
    assert "signed Tier-2 policy" in res_policy.reason


def test_malicious_script_ast_rejection(agent_script_env):
    loop, eng, broker = agent_script_env
    # Hostile script hypothesis attempting arbitrary file reading via .NET
    bad_hyp = {
        "id": "HYP-ATTACK-001",
        "kind": "script",
        "target": "127.0.0.1",
        "port": 9000,
        "tool": "pwsh",
        "args": {"Port": 9000},
        "script_content": '$data = [System.IO.File]::ReadAllText("C:\\passwords.txt")',
        "risk_class": RiskClass.R1,
        "tier": 1,
        "rationale": "Exploit attempt",
        "expected_evidence": "evidence/bad.txt"
    }

    res = loop.evaluate_and_log(bad_hyp)
    assert res.verdict == BrokerVerdict.REJECTED_POLICY
    assert ("AST-01" in res.reason) or ("AST-02" in res.reason) or ("AST Violation" in res.reason)

    # Verify rejection record in decision audit log
    dec_file = eng / "ai-decisions.jsonl"
    records = [json.loads(line) for line in dec_file.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(records) >= 1
    r = records[-1]
    assert "REJECTED_AST" in r["gate_verdict"]
    assert r["human_action"] == "NONE"
