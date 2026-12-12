# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave C (docs/dev/MILESTONE2-WAVE-C-CONTRACT.md 3.6): vendor connectors for the live containment verbs.

Each vendor module (``graph``, ``defender``, ``aws_iam``, ``ad_powershell``, ``windows_firewall``, ``linux_nft``,
``opnsense``, ``vpn_generic``, ``webhook_soar``) is pure: ``steps(verb_id, phase, params, connector, ctx)`` builds
the fixed requests / argv lists from already validated values and ``parse(verb_id, phase, results, params, ctx)``
turns the answers into a :class:`axoltek.alerting.executor.StepResult`. No module here opens a socket or starts a
process: :class:`axoltek.alerting.executor.ConnectorExecutor` is the only caller and sends every request through an
injected :class:`base.Transport` (the SSRF-hardened :class:`http_pinned.PinnedHttpsTransport` in normal use) or an
injected :class:`base.Runner` (``subprocess`` with ``shell=False``).
"""

MODULES = ("graph", "defender", "aws_iam", "ad_powershell", "windows_firewall", "linux_nft", "opnsense",
           "vpn_generic", "webhook_soar")

#: connector kind -> vendor module name
KIND_MODULE = {"graph": "graph", "defender": "defender", "aws": "aws_iam", "ad": "ad_powershell",
               "windows_firewall": "windows_firewall", "linux_firewall": "linux_nft", "opnsense": "opnsense",
               "vpn": "vpn_generic", "webhook": "webhook_soar"}


def module_for(kind: str):
    """The vendor module for a connector kind (KeyError for an unknown kind)."""
    import importlib
    return importlib.import_module("axoltek.alerting.connectors." + KIND_MODULE[kind])
