# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Asset classification shared by the remediation catalogue and patch rings.

Implements the roadmap's never-auto-touch class (section 3.6, requirement row
18): domain controllers, backup servers, hypervisors and OT are excluded from
ALL automation. Detection is deliberately generous (a false positive only means
a human has to approve) and works on whole tokens, so "ot" matches the tag
"ot" or "ot-network" but never "hotel" or "robot". Hostnames are inspected too
(dc01, nyc-dc-02, esxi01, line4-plc-07) via the shared axoltek.safety.never_touch module.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List

from axoltek.safety.never_touch import NEVER_TOUCH_CLASSES as _SHARED_CLASSES
from axoltek.safety.never_touch import classify as _shared_classify

NEVER_AUTO_TOUCH_CLASSES = _SHARED_CLASSES  # ("domain_controller", "backup", "hypervisor", "ot")

# The classifier itself lives in axoltek.safety.never_touch so that every lane (patch rings,
# remediation catalogue, KEV fast lane, containment, deception) applies the SAME rule.


def never_auto_touch_reasons(asset: Dict[str, Any]) -> List[str]:
    """Return the never-auto-touch classes this asset belongs to ([] = none).

    ``"explicit"`` comes first when any flag spelling is set (never_auto_touch / neverAutoTouch /
    neverTouch / neverIsolate ...), then the classes found in class / role / tag / type / OS /
    notes labels AND hostname / fqdn / name identifiers (token based: "dc01", "esxi01" hit,
    "dcache" does not). Delegates to :func:`axoltek.safety.never_touch.classify`.
    """
    return _shared_classify(asset)


def is_never_auto_touch(asset: Dict[str, Any]) -> bool:
    return bool(never_auto_touch_reasons(asset))


def asset_key(asset: Dict[str, Any]) -> str:
    """Stable key used in tickets / audit records (hostname, else ip, else id)."""
    for k in ("asset_key", "hostname", "host", "name", "ip", "id"):
        v = asset.get(k)
        if v:
            return str(v)
    return "unknown"


def asset_class(asset: Dict[str, Any]) -> str:
    for k in ("class", "asset_class", "type", "deviceType"):
        v = asset.get(k)
        if v:
            return str(v).lower()
    return "unknown"


def asset_os(asset: Dict[str, Any]) -> str:
    """Normalise an inventory OS string to a catalogue OS token."""
    raw = " ".join(str(asset.get(k, "")) for k in ("os_family", "os", "osName", "os_name", "platform")).lower()
    if not raw.strip():
        return "unknown"
    table = [
        ("windows server", "windows-server"), ("server 20", "windows-server"),
        ("windows", "windows"), ("ubuntu", "ubuntu"), ("debian", "debian"),
        ("red hat", "rhel"), ("rhel", "rhel"), ("centos", "rhel"), ("rocky", "rhel"), ("alma", "rhel"),
        ("fedora", "fedora"), ("suse", "suse"), ("sles", "suse"), ("alpine", "alpine"),
        ("macos", "macos"), ("mac os", "macos"), ("darwin", "macos"), ("linux", "linux"),
    ]
    for needle, tok in table:
        if needle in raw:
            return tok
    return "unknown"


def os_matches(entry_os: Iterable[str], os_token: str) -> bool:
    eos = set(entry_os)
    if "any" in eos or os_token in eos:
        return True
    if os_token in ("debian", "ubuntu", "rhel", "fedora", "suse", "alpine") and "linux" in eos:
        return True
    if os_token == "windows-server" and "windows" in eos:
        return True
    return False
