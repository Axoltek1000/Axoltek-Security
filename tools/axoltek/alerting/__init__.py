# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave-4 alerting slice: alert intake service, approval push and decoy auto-response.

Contract: docs/THREAT-MODEL-alert-service.md (MUST rules 1-25). This package only ADDS code paths;
``response/containment.py``, ``response/governance.py``, ``deception/register.py`` and
``safety/never_touch.py`` are reused unchanged.

Modules:
  config         alerting.json load/validate, device provisioning
  audit          append-only hash-chained audit log + evidence-manifest anchoring + verify
  netguard       client IP resolution (trusted proxies) and the never-block deny-list
  intake         request authentication, replay/rate/size limits, event normalisation + store
  correlate      classify an event (decoy carve-out | two-person proposal | notify-only)
  executor       fixed action -> argv/HTTP map, dry-run by default
  auto_response  decoy carve-out actions, 1 h IP blocks, expiry sweeper with verified removal
  approvals      containment packages, single-use per-approver links, two-person completion
  notify         ntfy / Teams / Slack / SMTP / webhook with minimal content
  service        ties the pieces together + stdlib ThreadingHTTPServer
"""

SCHEMA_EVENT = "axoltek.alert-event/1"
SCHEMA_PACKAGE = "axoltek.alert-package/1"
SCHEMA_CONFIG = "axoltek.alerting-config/1"
