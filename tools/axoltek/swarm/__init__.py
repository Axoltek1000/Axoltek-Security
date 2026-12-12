# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Adaptive defensive swarm (design: docs/DESIGN-ADAPTIVE-DEFENSIVE-SWARM.md; Wave 1 contract:
docs/dev/SWARM-WAVE1-CONTRACT.md).

Wave 1 is rule-based only: no model is ever called, only actions with a computed tier of 1 or lower
run, and every Tier 2 or Tier 3 idea is written down as a recommendation for a person. The swarm is
off by default; it only runs when the GUI run switch (``-AdaptiveAgent``) is on, or when an advanced
user starts ``python -m axoltek.swarm run <engagement> --mode per-run``.

This package root stays import-light: the GUI imports the enumerations below to label states.
"""

from __future__ import annotations

#: Why a run ended (``status.json`` / ``summary.json`` ``stop_reason``).
STOP_REASONS = (
    "completed",
    "no_progress",
    "cycle_cap",
    "wall_clock",
    "budget",
    "stop_file",
    "circuit_breaker",
    "chain_broken",
    "lock_held",
    "refused",
    "error",
)

#: States the GUI shows (``views.get_status()["state"]``).
VIEW_STATES = ("off", "working", "paused", "stopped", "finished", "error", "interrupted")

#: States the Conductor itself writes into ``status.json``.
RUN_STATES = ("working", "paused", "stopped", "finished", "error")

#: Exit codes of ``python -m axoltek.swarm run`` (informational: the runner continues either way).
EXIT_CODES = {
    "completed": 0,
    "no_progress": 0,
    "cycle_cap": 0,
    "wall_clock": 0,
    "budget": 0,
    "refused": 2,
    "stop_file": 3,
    "lock_held": 4,
    "chain_broken": 5,
    "circuit_breaker": 6,
    "error": 1,
}

#: ``status.json`` state for each stop reason once a run has ended.
END_STATES = {
    "completed": "finished",
    "no_progress": "finished",
    "cycle_cap": "finished",
    "wall_clock": "finished",
    "budget": "finished",
    "refused": "stopped",
    "stop_file": "stopped",
    "circuit_breaker": "stopped",
    "lock_held": "stopped",
    "chain_broken": "error",
    "error": "error",
}

SWARM_DIRNAME = "swarm"
RECORD_SCHEMA = "axoltek.swarm.record/1"
STATUS_SCHEMA = "axoltek.swarm.status/1"
SUMMARY_SCHEMA = "axoltek.swarm.summary/1"
REPORT_SCHEMA = "axoltek.swarm.report/1"

__all__ = [
    "STOP_REASONS", "VIEW_STATES", "RUN_STATES", "EXIT_CODES", "END_STATES", "SWARM_DIRNAME",
    "RECORD_SCHEMA", "STATUS_SCHEMA", "SUMMARY_SCHEMA", "REPORT_SCHEMA",
]
