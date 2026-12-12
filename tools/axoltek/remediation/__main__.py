# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""CLI: python -m axoltek.remediation {validate|sign|verify|list|tickets} (see catalogue._main)."""
import sys

from .catalogue import _main

sys.exit(_main())
