# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""``python -m axoltek.agent`` is an alias of ``python -m axoltek.swarm`` (adaptive defence)."""

from axoltek.swarm.__main__ import main

if __name__ == "__main__":
    raise SystemExit(main())
