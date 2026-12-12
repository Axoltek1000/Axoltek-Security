# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Resource Budget Tracker & Breakers for Agentic Loop (Phase P3).

Design notes:
  - Enforces hard boundaries on token consumption, wall-clock time, and cloud USD cost.
  - Safely unwinds agent reasoning passes when limits are approached or reached.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Dict, Optional


class BudgetExhaustedError(RuntimeError):
    """Raised when an execution or resource budget has been exhausted."""
    def __init__(self, budget_type: str, used: float, limit: float):
        super().__init__(f"Resource budget '{budget_type}' exhausted: {used:.2f} >= {limit:.2f}")
        self.budget_type = budget_type
        self.used = used
        self.limit = limit


@dataclass
class BudgetLimits:
    max_tokens: int = 500_000
    max_time_seconds: float = 1800.0  # 30 minutes
    max_cost_usd: float = 5.00


class BudgetController:
    """Tracks and enforces multi-dimensional operational budgets."""

    def __init__(self, limits: Optional[BudgetLimits] = None):
        self.limits = limits or BudgetLimits()
        self.tokens_used: int = 0
        self.start_time: float = time.time()
        self.time_spent: float = 0.0
        self.cost_spent_usd: float = 0.0

    def record_usage(
        self,
        tokens: int = 0,
        elapsed_seconds: Optional[float] = None,
        cost_usd: float = 0.0
    ) -> None:
        """Record resource consumption from a reasoning or script pass."""
        self.tokens_used += max(0, tokens)
        if elapsed_seconds is not None:
            self.time_spent += max(0.0, elapsed_seconds)
        else:
            self.time_spent = time.time() - self.start_time

        self.cost_spent_usd += max(0.0, cost_usd)
        self.check_limits()

    def check_limits(self) -> None:
        """Validate current usage against limits; raises BudgetExhaustedError if breached."""
        if self.tokens_used >= self.limits.max_tokens:
            raise BudgetExhaustedError("tokens", self.tokens_used, self.limits.max_tokens)

        # Re-compute time spent
        current_time_spent = max(self.time_spent, time.time() - self.start_time)
        if current_time_spent >= self.limits.max_time_seconds:
            raise BudgetExhaustedError("time_seconds", current_time_spent, self.limits.max_time_seconds)

        if self.cost_spent_usd >= self.limits.max_cost_usd:
            raise BudgetExhaustedError("cost_usd", self.cost_spent_usd, self.limits.max_cost_usd)

    def is_exhausted(self) -> bool:
        """Non-throwing check for budget exhaustion."""
        try:
            self.check_limits()
            return False
        except BudgetExhaustedError:
            return True

    def get_summary(self) -> Dict[str, Any]:
        """Return current usage and remaining allowance."""
        current_time = max(self.time_spent, time.time() - self.start_time)
        return {
            "tokens": {
                "used": self.tokens_used,
                "limit": self.limits.max_tokens,
                "remaining": max(0, self.limits.max_tokens - self.tokens_used)
            },
            "time_seconds": {
                "used": round(current_time, 2),
                "limit": self.limits.max_time_seconds,
                "remaining": max(0.0, round(self.limits.max_time_seconds - current_time, 2))
            },
            "cost_usd": {
                "used": round(self.cost_spent_usd, 4),
                "limit": self.limits.max_cost_usd,
                "remaining": max(0.0, round(self.limits.max_cost_usd - self.cost_spent_usd, 4))
            },
            "is_exhausted": self.is_exhausted()
        }

