# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Honeytoken lifecycle manager (AI-adversary roadmap DC-1, Tier 3).

Autonomous agents enumerate exhaustively and act on what they find, so tripwires are cheap,
high-fidelity counters. This package plans, registers, verifies and retires them:

- ``tokens``   per-type plan generators (canary cloud key, honey-SPN, decoy tier-0 account,
               canary file, canary DB row, decoy URL). Plans contain commands FOR HUMAN REVIEW;
               nothing here creates an object in AD, a cloud tenant or a database.
- ``register`` the engagement register ``<engagement>/deception/deception-register.json``
               (engagement/ is gitignored and excluded from public release) with owner,
               approver, created, expires (default 90 days, hard cap 180), alert route, status.
               Expiry is enforced in code: expired entries are flagged loudly, cannot be
               verified or extended, and produce retirement steps plus a verification post-check.

Safety rules (roadmap section 6.4): canary keys carry zero permissions; honey-SPN accounts get a
64+ character random password generated at run time (never stored), deny-logon rights and no
group memberships; fake keys are never placed in public repositories or URLs (refused); the
per-engagement decoy URL token replaces the old fixed ``purple_team_canary`` literal.
"""
