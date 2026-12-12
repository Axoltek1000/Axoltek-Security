# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Schema-valid scope.json for test fixtures (a plain module, not a test: pytest does not collect it).

Wave E (docs/dev/MILESTONE3-WAVE-DE-CONTRACT.md 3.7): the broker refuses every request when scope.json breaks
``data/scope.schema.json``. Older fixtures wrote only the keys a test cared about (often just ``inScopeCidrs``).
``valid_scope`` keeps every key the test gives and fills each *missing* required key with a neutral value, so the
test still checks what it was written to check. A test that wants an invalid scope writes it by hand.
"""
from __future__ import annotations

import copy
from typing import Any, Dict, Optional

#: Required keys the fixture did not set. The window is wide open so time is never the reason a test is refused.
DEFAULTS: Dict[str, Any] = {
    "engagement": "ENG-EXAMPLE",
    "authorizedBy": "Approver A",
    "window": {"start": "2000-01-01T00:00:00Z", "end": "2099-12-31T23:59:59Z"},
    "inScopeCidrs": [],
    "inScopeHosts": [],
    "inScopeDomains": [],
    "outOfScope": [],
}


def valid_scope(scope: Optional[Dict[str, Any]] = None, **extra: Any) -> Dict[str, Any]:
    """``scope`` (and ``extra``) with every missing required key filled in. Given keys are never changed."""
    out: Dict[str, Any] = dict(scope or {})
    out.update(extra)
    for key, value in DEFAULTS.items():
        if key not in out or out[key] is None:
            out[key] = copy.deepcopy(value)
    return out
