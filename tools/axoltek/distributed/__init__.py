# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Axoltek distributed scanning (multi-VLAN / multi-site).

Central aggregator + lightweight remote collectors. Each collector runs the EXISTING
guarded engagement locally within its VLAN/site and ships signed evidence bundles back
for central chain-verification, merge, and one unified report.

See docs/DISTRIBUTED-SCANNING-DESIGN.md. LOCAL-only; every guard safety invariant and the
report's real-data-only provenance are preserved unchanged.
"""
