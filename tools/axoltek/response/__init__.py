# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Incident response support (AI-adversary roadmap IR-1, IR-2, IR-3).

Everything in this package is administrative support for the defender:

- ``governance``  shared Tier-2/Tier-3 gate checks (scope tier3Governance, approvals.json,
                  two-person rule, never-touch asset class, SOC deconfliction tickets).
- ``containment`` IR-1 containment runbooks as data plus generators of pre-filled scripts and
                  API request specs. Default output is documents; execution packages are only
                  produced with ``execute=True`` and every gate passing, and are never run here.
- ``dfir``        IR-2 DFIR triage pack (Velociraptor artefacts, volatile-first order, log
                  retention / immutability checklist, chain of custody on evidence-manifest.jsonl).
- ``breach_timers`` IR-3 breach-notification deadline calculator (NZ / AU NDB / GDPR).

No module here executes commands, calls APIs or takes input from an LLM.
"""
