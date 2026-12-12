# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""AI-3 (requirement row 6): broker NEEDS_HITL results carry an argsSha256 approval binding."""

import json

from axoltek.guard.args_hash import args_sha256
from axoltek.guard.broker import (ActionProposal, BrokerVerdict, GuardBroker, RiskClass, approval_binding,
                                  proposal_args_vector)
from _scope_fixture import valid_scope  # noqa: E402


def test_dict_args_flatten_deterministically():
    p = ActionProposal(id="P1", tool="t", target="10.0.0.1", args={"Tier": 2, "DomainTask": "X", "Quiet": True, "Skip": None})
    assert proposal_args_vector(p) == ["-DomainTask", "X", "-Quiet", "-Tier", "2"]
    p2 = ActionProposal(id="P2", tool="t", target="10.0.0.1", args=["-dast"])
    assert approval_binding(p2)["argsSha256"] == args_sha256(["-dast"])


def test_needs_hitl_result_is_bound(tmp_path):
    (tmp_path / "scope.json").write_text(json.dumps(valid_scope({"inScopeCidrs": ["10.0.0.0/24"], "engagementId": "ENG-7"})),
                                         encoding="utf-8")
    broker = GuardBroker(tmp_path, counters_file=tmp_path / "c.json")
    p = ActionProposal(id="P3", tool="nuclei", target="10.0.0.5", args=["-u", "10.0.0.5"], tier=2, risk_class=RiskClass.R2)
    res = broker.evaluate_proposal(p)
    assert res.verdict == BrokerVerdict.NEEDS_HITL
    assert res.args_sha256 == args_sha256(["-u", "10.0.0.5"])
    assert res.approval == {"taskId": "P3", "tool": "nuclei", "target": "10.0.0.5",
                            "argsSha256": res.args_sha256, "engagementId": "ENG-7"}
    r1 = broker.evaluate_proposal(ActionProposal(id="P4", tool="t", target="10.0.0.5", args={}, risk_class=RiskClass.R1))
    assert r1.verdict == BrokerVerdict.APPROVED and r1.args_sha256 is None
