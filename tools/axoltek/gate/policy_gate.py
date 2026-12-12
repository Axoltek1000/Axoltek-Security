# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Deterministic Execution Policy Gate & Risk Classifier (Phase P4).

Design notes:
  - Derives risk classification (R0, R1, R2, R3) from AST contents and probe calls.
  - Scripts never self-classify; risk is inferred from actual probe types and targets.
  - Evaluates proposals against signed Tier-2 policy or routes to HITL queue.
  - Mathematically enforces that R3 actions strictly require dual-human sign-off.
  - Wave 0: policy use is counted persistently per engagement (gate/policy_usage.py); the real count
    is used for the limit check, and any doubt about the count refuses the policy allowance.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union

from axoltek.guard.broker import ActionProposal, BrokerVerdict, EvaluationResult, GuardBroker, RiskClass
from axoltek.gate.policy_usage import PolicyUsageStore
from axoltek.trust.policy import Tier2Policy


@dataclass
class GateDecision:
    verdict: BrokerVerdict
    risk_class: RiskClass
    reason: str
    target_ip: Optional[str] = None
    action_class: str = "generic"
    needs_hitl: bool = False
    #: Set when a signed Tier-2 policy approved the action: policy_sha, count, usage_head, usage_file.
    policy_usage: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "policy_usage": self.policy_usage,
            "verdict": self.verdict.value,
            "risk_class": self.risk_class.value,
            "reason": self.reason,
            "target_ip": self.target_ip,
            "action_class": self.action_class,
            "needs_hitl": self.needs_hitl
        }


# Probe risk mapping
PROBE_RISK_MAP: Dict[str, Tuple[RiskClass, str]] = {
    "BANNER": (RiskClass.R1, "passive-banner"),
    "TLS-CERT": (RiskClass.R1, "tls-audit"),
    "HTTP-HEAD": (RiskClass.R1, "http-headers"),
    "HTTP-GET": (RiskClass.R2, "http-enum"),
    "SMB-NEGOTIATE": (RiskClass.R2, "smb-enumeration"),
}


class PolicyGate:
    """Evaluates validated discovery scripts against risk tiers and signed policies."""

    def __init__(
        self,
        broker: GuardBroker,
        policy: Optional[Tier2Policy] = None,
        usage_store: Optional[PolicyUsageStore] = None,
        present_check: Optional[Callable[[], bool]] = None,
    ):
        self.broker = broker
        self.policy = policy
        self.usage_store = usage_store or PolicyUsageStore(broker.engagement_dir)
        #: Wave 3 (owner decisions 4 and 5, defence in depth): a signed Tier-2 policy is used only while
        #: this returns True (an attended run with the owner present). None, False or an exception: the
        #: policy is not used and an R2 action needs a person, whoever built this gate.
        self.present_check = present_check

    def present_now(self) -> bool:
        check = self.present_check
        if check is None:
            return False
        try:
            return check() is True
        except Exception:
            return False

    @staticmethod
    def risk_from_probes(probes: List[Dict[str, Any]]) -> Tuple[RiskClass, str]:
        """Highest risk of the literal probes the AST gate read from the syntax tree.

        This is the source of truth for scripts that passed the AST gate (comments or strings in
        the script text cannot change it). An empty list means no probe call at all (R0).
        """
        highest, action_class = RiskClass.R0, "local-analysis"
        order = {RiskClass.R0: 0, RiskClass.R1: 1, RiskClass.R2: 2, RiskClass.R3: 3}
        for pr in probes or []:
            pt = str((pr or {}).get("probeType") or "").upper().strip()
            rc, ac = PROBE_RISK_MAP.get(pt, (RiskClass.R2, "active-probe"))
            if order[rc] > order[highest]:
                highest, action_class = rc, ac
        return highest, action_class

    def infer_script_risk(self, script_content: str) -> Tuple[RiskClass, str]:
        """Inspect script text to infer highest risk class and associated action class.

        Fallback only, for callers without an AST probe list: pass ``probes`` (from
        ``ScriptAstValidator.validate(...).probes``) to :meth:`evaluate_script` instead.
        """
        # Find all ProbeType arguments in Invoke-GuardedProbe
        matches = re.findall(
            r"-ProbeType\s+[\'\"]?([a-zA-Z0-9_\-]+)[\'\"]?",
            script_content,
            re.IGNORECASE
        )

        if not matches:
            if "invoke-guardedprobe" not in script_content.lower():
                # No network primitive at all: local analysis only (Read-EngagementAsset etc.).
                if "Read-EngagementAsset" in script_content:
                    return RiskClass.R0, "local-analysis"
                return RiskClass.R1, "passive-probe"
            # A probe call whose type could not be read: never assume the lowest risk.
            return RiskClass.R2, "active-probe"

        highest_risk = RiskClass.R0
        action_class = "generic"

        for m in matches:
            pt = m.upper().strip()
            rc, ac = PROBE_RISK_MAP.get(pt, (RiskClass.R2, "active-probe"))
            if rc == RiskClass.R3:
                return RiskClass.R3, ac
            elif rc == RiskClass.R2 and highest_risk != RiskClass.R3:
                highest_risk = RiskClass.R2
                action_class = ac
            elif rc == RiskClass.R1 and highest_risk == RiskClass.R0:
                highest_risk = RiskClass.R1
                action_class = ac

        return highest_risk, action_class

    def evaluate_script(
        self,
        script_content: str,
        target: str,
        proposal_id: str = "",
        probes: Optional[List[Dict[str, Any]]] = None,
        consume_policy: bool = True,
    ) -> GateDecision:
        """Evaluate a validated candidate script and target against the guard and policy.

        ``probes``: the AST gate's literal probe list; when given, the risk comes from it (not from a
        regex over the text). ``consume_policy=False`` never uses a Tier-2 policy allowance (for
        example for a quarantined target): an R2 script then needs a person. The policy is also never used
        unless ``present_check`` says the run is attended with the owner present.
        """
        # 1. Infer risk class (from the syntax tree when the AST gate supplied it)
        if probes is not None:
            risk_class, action_class = self.risk_from_probes(probes)
        else:
            risk_class, action_class = self.infer_script_risk(script_content)

        # 2. Construct ActionProposal for the broker
        proposal = ActionProposal(
            id=proposal_id or f"PROP-SCR-{target.replace('.', '_')}",
            tool="pwsh",
            target=target,
            args={"ProbeType": action_class},
            tier=2 if risk_class == RiskClass.R2 else (3 if risk_class == RiskClass.R3 else 1),
            risk_class=risk_class,
            kind="script",
            hypothesis_id=f"HYP-SCR-{target.replace('.', '_')}",
            rationale=f"AI-authored discovery script evaluating {action_class} on {target}"
        )

        # 3. Evaluate via Guard Broker
        eval_res = self.broker.evaluate_proposal(proposal)

        # 4. If R2 and NEEDS_HITL, test against signed Tier-2 policy
        if eval_res.verdict == BrokerVerdict.NEEDS_HITL and risk_class == RiskClass.R2:
            if self.policy and (not consume_policy or not self.present_now()):
                why = ("the signed policy is not used here" if not consume_policy
                       else "the signed policy is used only in an attended run with the owner present")
                return GateDecision(
                    verdict=BrokerVerdict.NEEDS_HITL,
                    risk_class=risk_class,
                    reason=f"R2 action: {why}; operator approval required",
                    target_ip=eval_res.pinned_ip,
                    action_class=action_class,
                    needs_hitl=True
                )
            if self.policy:
                allowed, pol_reason, usage = self.usage_store.check_and_consume(
                    policy=self.policy,
                    action_class=action_class,
                    target_ip=eval_res.pinned_ip or target,
                    tier=2
                )
                if allowed:
                    return GateDecision(
                        verdict=BrokerVerdict.APPROVED,
                        risk_class=risk_class,
                        reason=f"Approved via signed Tier-2 policy ({pol_reason})",
                        target_ip=eval_res.pinned_ip,
                        action_class=action_class,
                        needs_hitl=False,
                        policy_usage=usage
                    )
                else:
                    return GateDecision(
                        verdict=BrokerVerdict.NEEDS_HITL,
                        risk_class=risk_class,
                        reason=f"R2 action outside policy limits ({pol_reason}); operator approval required",
                        target_ip=eval_res.pinned_ip,
                        action_class=action_class,
                        needs_hitl=True
                    )
            else:
                return GateDecision(
                    verdict=BrokerVerdict.NEEDS_HITL,
                    risk_class=risk_class,
                    reason="R2 active validation requires operator approval (no signed policy active)",
                    target_ip=eval_res.pinned_ip,
                    action_class=action_class,
                    needs_hitl=True
                )

        if eval_res.verdict == BrokerVerdict.NEEDS_HITL:
            return GateDecision(
                verdict=BrokerVerdict.NEEDS_HITL,
                risk_class=risk_class,
                reason="R3 intrusive canary strictly requires operator HITL approval",
                target_ip=eval_res.pinned_ip,
                action_class=action_class,
                needs_hitl=True
            )

        return GateDecision(
            verdict=eval_res.verdict,
            risk_class=risk_class,
            reason=eval_res.reason,
            target_ip=eval_res.pinned_ip,
            action_class=action_class,
            needs_hitl=(eval_res.verdict == BrokerVerdict.NEEDS_HITL)
        )

