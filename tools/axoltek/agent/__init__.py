# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Axoltek Adaptive Agentic Loop & Defense Package (Phase P3)."""

from axoltek.agent.defense import (
    fence_untrusted_evidence,
    scan_prompt_injection_canary,
    validate_no_downgrade,
)
from axoltek.agent.loop import (
    AgentLoop,
    AIDecisionRecord,
    HumanAction,
    Producer,
    append_ai_decision,
    normalize_inventory,
)
from axoltek.agent.audit_chain import chain_head, verify_chain

__all__ = [
    "fence_untrusted_evidence",
    "scan_prompt_injection_canary",
    "validate_no_downgrade",
    "AgentLoop",
    "AIDecisionRecord",
    "append_ai_decision",
    "HumanAction",
    "Producer",
    "normalize_inventory",
    "verify_chain",
    "chain_head",
]

