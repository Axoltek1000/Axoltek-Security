# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Unit tests for Axoltek Multi-Role Router & Budgets (Phase P3)."""

import os
import time
import pytest

from axoltek.bootstrap.profiler import HardwareProfile, GpuDevice
from axoltek.router.roles import RoleRouter, ModelRole, ModelExecutionMode
from axoltek.router.budgets import BudgetController, BudgetLimits, BudgetExhaustedError


def test_budget_controller_tokens():
    limits = BudgetLimits(max_tokens=1000, max_time_seconds=60.0, max_cost_usd=1.0)
    controller = BudgetController(limits)

    # 1. Under limit
    controller.record_usage(tokens=500)
    assert controller.tokens_used == 500
    assert controller.is_exhausted() is False

    # 2. Exceed limit -> raises BudgetExhaustedError
    with pytest.raises(BudgetExhaustedError) as exc_info:
        controller.record_usage(tokens=600)
    assert exc_info.value.budget_type == "tokens"
    assert controller.is_exhausted() is True


def test_budget_controller_time():
    limits = BudgetLimits(max_tokens=100_000, max_time_seconds=0.2, max_cost_usd=5.0)
    controller = BudgetController(limits)

    time.sleep(0.3)
    assert controller.is_exhausted() is True

    with pytest.raises(BudgetExhaustedError) as exc_info:
        controller.check_limits()
    assert exc_info.value.budget_type == "time_seconds"


def test_budget_controller_cost():
    limits = BudgetLimits(max_tokens=100_000, max_time_seconds=60.0, max_cost_usd=0.50)
    controller = BudgetController(limits)

    controller.record_usage(cost_usd=0.25)
    assert controller.is_exhausted() is False

    with pytest.raises(BudgetExhaustedError) as exc_info:
        controller.record_usage(cost_usd=0.30)
    assert exc_info.value.budget_type == "cost_usd"


def test_role_router_local_only():
    profile = HardwareProfile(
        os_name="Windows",
        cpu_model="Core i7",
        cpu_logical_cores=8,
        cpu_physical_cores=4,
        ram_total_gb=32.0,
        ram_available_gb=20.0,
        disk_free_gb=100.0,
        gpus=[GpuDevice(name="RTX 4070", vendor="nvidia", vram_gb=12.0)]
    )
    router = RoleRouter(mode=ModelExecutionMode.LOCAL_ONLY, profile=profile)

    # Scripter is always local Qwen coder
    scripter = router.get_assignment(ModelRole.SCRIPTER)
    assert scripter.provider == "ollama"
    assert "qwen" in scripter.model_name.lower()
    assert scripter.is_cloud is False

    # Reasoner is local Llama 3.1 8B in medium tier
    reasoner = router.get_assignment(ModelRole.REASONER)
    assert reasoner.provider == "ollama"
    assert reasoner.is_cloud is False
    assert len(reasoner.fallback_chain) >= 2


def test_role_router_hybrid_mode(monkeypatch):
    profile = HardwareProfile(
        os_name="Windows",
        cpu_model="Core i7",
        cpu_logical_cores=8,
        cpu_physical_cores=4,
        ram_total_gb=32.0,
        ram_available_gb=20.0,
        disk_free_gb=100.0,
        gpus=[GpuDevice(name="RTX 3070", vendor="nvidia", vram_gb=8.0)]
    )

    # Set fake Anthropic key
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test123456")
    router = RoleRouter(mode=ModelExecutionMode.HYBRID, profile=profile)

    reasoner = router.get_assignment(ModelRole.REASONER)
    assert reasoner.provider == "anthropic"
    assert reasoner.is_cloud is True
    assert "claude" in reasoner.model_name.lower()
    # Scripter still local
    scripter = router.get_assignment(ModelRole.SCRIPTER)
    assert scripter.provider == "ollama"
    assert scripter.is_cloud is False

