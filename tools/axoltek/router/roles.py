# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Multi-Role Model Router & Allocation Engine (Phase P3).

Design notes:
  - Three distinct agent roles:
      1. 'reasoner': Hypothesis generation, lateral movement synthesis, high-context planning.
      2. 'scripter': Low-latency, deterministic translation of hypotheses into tool arguments.
      3. 'embedder': Finding clustering, semantic deduplication, and evidence correlation.
  - Two execution modes (confirmed by operator):
      - LOCAL_ONLY: Exclusively local Ollama inference; zero external cloud calls.
      - HYBRID: Ollama local-first with active cloud subscription (Claude / GPT-4) fallback.
  - Auto-allocates models based on system RAM/VRAM profile from Invoke-EnvironmentGrounding.ps1.
  - Fallback chains list real providers only. The test-only ``mock`` provider is never listed here
    (Wave 1 carry-over); providers are built only through ``axoltek.llm.providers.build_provider``.
"""

from __future__ import annotations

import enum
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from axoltek.bootstrap.profiler import HardwareProfile, profile_system


class ModelRole(str, enum.Enum):
    REASONER = "reasoner"
    SCRIPTER = "scripter"
    EMBEDDER = "embedder"


class ModelExecutionMode(str, enum.Enum):
    LOCAL_ONLY = "local_only"
    HYBRID = "hybrid"


@dataclass
class RoleModelAssignment:
    role: ModelRole
    provider: str
    model_name: str
    is_cloud: bool = False
    context_window: int = 8192
    fallback_chain: List[Tuple[str, str]] = field(default_factory=list)


@dataclass
class RouterAllocation:
    mode: ModelExecutionMode
    assignments: Dict[ModelRole, RoleModelAssignment]
    hardware_tier: str


class RoleRouter:
    """Manages role-based model dispatch and fallback chains."""

    def __init__(
        self,
        mode: ModelExecutionMode = ModelExecutionMode.LOCAL_ONLY,
        profile: Optional[HardwareProfile] = None
    ):
        self.mode = mode
        self.profile = profile or profile_system()
        self.allocation = self._compute_allocation()

    @staticmethod
    def detect_cloud_subscriptions() -> Dict[str, bool]:
        """Detect available and valid API key subscriptions on the local machine."""
        return {
            "anthropic": bool(os.environ.get("ANTHROPIC_API_KEY", "").strip()),
            "openai": bool(os.environ.get("OPENAI_API_KEY", "").strip()),
            "gemini": bool(os.environ.get("GEMINI_API_KEY", "").strip()),
        }

    def _compute_allocation(self) -> RouterAllocation:
        ram_gb = getattr(self.profile, "ram_total_gb", 16.0)
        vram_gb = sum(getattr(g, "vram_gb", 0.0) for g in getattr(self.profile, "gpus", []))
        subscriptions = self.detect_cloud_subscriptions()

        # Hardware tier assessment
        if vram_gb >= 16 or ram_gb >= 64:
            hw_tier = "high"
            default_reasoner = "qwen2.5:32b"
            default_scripter = "qwen2.5-coder:14b"
        elif vram_gb >= 8 or ram_gb >= 24:
            hw_tier = "medium"
            default_reasoner = "llama3.1:8b"
            default_scripter = "qwen2.5-coder:7b"
        else:
            hw_tier = "constrained"
            default_reasoner = "llama3.2:3b"
            default_scripter = "qwen2.5-coder:1.5b"

        default_embedder = "nomic-embed-text"

        # 1. Scripter (Always local for ultra-low latency & zero data transfer)
        scripter_assign = RoleModelAssignment(
            role=ModelRole.SCRIPTER,
            provider="ollama",
            model_name=default_scripter,
            is_cloud=False,
            context_window=16384,
            fallback_chain=[("ollama", "qwen2.5-coder:1.5b")]
        )

        # 2. Embedder (Always local embedding model)
        embedder_assign = RoleModelAssignment(
            role=ModelRole.EMBEDDER,
            provider="ollama",
            model_name=default_embedder,
            is_cloud=False,
            context_window=4096,
            fallback_chain=[("ollama", "all-minilm")]
        )

        # 3. Reasoner (Local vs Hybrid selection)
        if self.mode == ModelExecutionMode.HYBRID and subscriptions.get("anthropic"):
            reasoner_assign = RoleModelAssignment(
                role=ModelRole.REASONER,
                provider="anthropic",
                model_name="claude-3-5-sonnet",
                is_cloud=True,
                context_window=200000,
                fallback_chain=[
                    ("ollama", default_reasoner),
                    ("ollama", "llama3.1:8b")
                ]
            )
        elif self.mode == ModelExecutionMode.HYBRID and subscriptions.get("openai"):
            reasoner_assign = RoleModelAssignment(
                role=ModelRole.REASONER,
                provider="openai",
                model_name="gpt-4o",
                is_cloud=True,
                context_window=128000,
                fallback_chain=[
                    ("ollama", default_reasoner),
                    ("ollama", "llama3.1:8b")
                ]
            )
        else:
            # Pure local Ollama reasoner
            reasoner_assign = RoleModelAssignment(
                role=ModelRole.REASONER,
                provider="ollama",
                model_name=default_reasoner,
                is_cloud=False,
                context_window=8192,
                fallback_chain=[
                    ("ollama", "llama3.1:8b"),
                    ("ollama", "llama3.2:3b")
                ]
            )

        return RouterAllocation(
            mode=self.mode,
            assignments={
                ModelRole.REASONER: reasoner_assign,
                ModelRole.SCRIPTER: scripter_assign,
                ModelRole.EMBEDDER: embedder_assign
            },
            hardware_tier=hw_tier
        )

    def get_assignment(self, role: ModelRole) -> RoleModelAssignment:
        """Retrieve the configured model assignment for a role."""
        return self.allocation.assignments[role]

    def get_model(self, role: ModelRole) -> Tuple[str, str]:
        """Convenience method returning (provider, model_name)."""
        assign = self.get_assignment(role)
        return assign.provider, assign.model_name
