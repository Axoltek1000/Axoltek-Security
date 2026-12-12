# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Classify the assessed environment from scan artifacts (roadmap Phase 3).

Drives adaptive credential prompting: the GUI shows the domain / cloud credential panels
ONLY when the environment warrants them, so a home user is never asked for a domain service
account or a cloud reader role. Pure, offline classification from what the unauthenticated
scan already produced (inventory.json) plus scope.json and any operator declaration.

Honest limits: a domain is detectable from the LAN (domain controllers / Kerberos+LDAP
ports); cloud/hybrid rarely is from a LAN sweep alone, so cloud is driven by outbound-flow
org hints when available and otherwise by an explicit operator declaration in scope.json
(credentialedScope). The profile therefore records WHY each panel is offered, and the GUI
also lets the operator reveal the panels manually if autodiscovery under-detected.

Output: engagement/assets/environment-profile.json
  { schema, generatedAt, environment: home|domain|cloud|hybrid, home: bool,
    domain: {detected, domainName, signals[]}, cloud: {detected, providers[], signals[]},
    linux: {detected, hostCount, pinnedCount, signals[], signalKeys[]},
    credentialPanels: ["domain","linux","cloud-entra","cloud-aws","cloud-gcp"] }
No secrets are read or written here.
"""
from __future__ import annotations

import datetime
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCHEMA = "axoltek.environment-profile/1"
# Kerberos, LDAP, LDAPS, Global Catalog, GC-SSL -> an Active Directory domain is present.
AD_PORTS = {88, 389, 636, 3268, 3269}
_CLOUD_PROVIDERS = ("entra", "aws", "gcp")
# Linux / Unix SSH servers: 22/tcp open and not a Windows machine, printer, router or camera.
_LINUX_EXCLUDED_CLASSES = ("pc", "dc", "printer", "router", "iot-camera")


def _signal(key: str, **params: Any) -> str:
    """English text of a CATALOG signal key (falls back to the key)."""
    try:
        from axoltek.i18n import CATALOG
        return CATALOG.get(key, key).format(**params)
    except Exception:  # noqa: BLE001
        return key


def _linux_hosts(inventory: List[Dict[str, Any]]) -> List[str]:
    out: List[str] = []
    for h in inventory or []:
        if not isinstance(h, dict) or str(h.get("class") or "") in _LINUX_EXCLUDED_CLASSES:
            continue
        if 22 in _ports_of(h):
            ip = str(h.get("ip") or "").strip()
            if ip and ip not in out:
                out.append(ip)
    return out


def _ports_of(host: Dict[str, Any]) -> set:
    out = set()
    for p in host.get("ports", []) or []:
        if isinstance(p, dict):
            p = p.get("port")
        try:
            out.add(int(p))
        except Exception:
            pass
    return out


def _guess_domain_name(inventory: List[Dict[str, Any]], in_scope_domains: List[str]) -> str:
    # Prefer an AD-looking in-scope domain, else a DC host's dotted hostname suffix.
    for d in in_scope_domains or []:
        s = str(d).strip().lower()
        if s and "." in s and not s.startswith(("www.", "mail.", "smtp.")):
            return s
    for h in inventory or []:
        if h.get("class") == "dc":
            hn = str(h.get("hostname") or "").strip().lower()
            if "." in hn:
                return hn.split(".", 1)[1]
    return ""


def classify(inventory: Optional[List[Dict[str, Any]]] = None,
             in_scope_domains: Optional[List[str]] = None,
             flows: Optional[List[Dict[str, Any]]] = None,
             declared: Optional[Dict[str, Any]] = None,
             pinned_count: int = 0) -> Dict[str, Any]:
    """Pure classifier. `declared` is the operator's credentialedScope authorization record
    (scope.json), which can force a panel on when autodiscovery under-detected."""
    inventory = inventory or []
    declared = declared or {}

    # ---- Domain ----
    dc_hosts = [h for h in inventory if h.get("class") == "dc"]
    ad_port_hosts = [h for h in inventory if AD_PORTS & _ports_of(h)]
    domain_signals: List[str] = []
    if dc_hosts:
        domain_signals.append(f"{len(dc_hosts)} domain controller(s) identified in the scan inventory")
    if ad_port_hosts:
        domain_signals.append("Active Directory ports (Kerberos/LDAP) are open on the network")
    domain_detected = bool(dc_hosts or ad_port_hosts)
    if declared.get("domain") and str(declared["domain"].get("name") or "").strip():
        domain_detected = True
        domain_signals.append("operator declared a domain in scope")
    domain_name = (str((declared.get("domain") or {}).get("name") or "").strip()
                   or _guess_domain_name(inventory, in_scope_domains or []))

    # ---- Cloud ----
    # Operator-DECLARED only. A LAN sweep cannot tell an organisation cloud tenant apart from
    # ordinary consumer traffic to google/microsoft/amazon, so we never auto-enable cloud from
    # flow org names - that would wrongly prompt home users with cloud credential panels. The
    # `flows` param is reserved for a future tenant-ID / resolved-cloud-IP signal.
    providers: List[str] = []
    cloud_signals: List[str] = []
    for prov in (declared.get("cloudTenants") or []):
        pid = str((prov or {}).get("provider") or "").strip().lower()
        if pid in _CLOUD_PROVIDERS and pid not in providers:
            providers.append(pid)
            cloud_signals.append(f"operator declared a {pid} tenant in scope")
    providers = sorted(set(providers))
    cloud_detected = bool(providers)
    _ = flows  # reserved

    # ---- Environment class ----
    if domain_detected and cloud_detected:
        env = "hybrid"
    elif domain_detected:
        env = "domain"
    elif cloud_detected:
        env = "cloud"
    else:
        env = "home"

    # ---- Linux / Unix servers (credentialed SSH) ----
    # Offered when SSH servers that are not Windows / printers / routers were seen, or when the operator
    # declared Linux in credentialedScope (forces it on). It does not change the environment class.
    linux_hosts = _linux_hosts(inventory)
    linux_keys: List[Tuple[str, Dict[str, Any]]] = []
    if linux_hosts:
        linux_keys.append(("env.linux.signal_ssh_hosts", {"count": len(linux_hosts)}))
    lin_decl = declared.get("linux") if isinstance(declared.get("linux"), dict) else None
    if lin_decl is not None and lin_decl.get("authorized") is True:
        linux_keys.append(("env.linux.signal_declared", {}))
    try:
        pinned = max(0, int(pinned_count))
    except (TypeError, ValueError):
        pinned = 0
    if pinned:
        from axoltek.i18n import plural_key
        linux_keys.append((plural_key("env.linux.signal_pinned", pinned), {"count": pinned}))
    linux_detected = bool(linux_hosts) or (lin_decl is not None and lin_decl.get("authorized") is True)

    panels: List[str] = []
    if domain_detected:
        panels.append("domain")
    if linux_detected:
        panels.append("linux")
    panels.extend(f"cloud-{p}" for p in providers)

    return {
        "schema": SCHEMA,
        "generatedAt": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "environment": env,
        "home": env == "home",
        "domain": {"detected": domain_detected, "domainName": domain_name, "signals": domain_signals},
        "cloud": {"detected": cloud_detected, "providers": providers, "signals": cloud_signals},
        "linux": {"detected": linux_detected, "hostCount": len(linux_hosts), "pinnedCount": pinned,
                  "signals": [_signal(k, **p) for k, p in linux_keys], "signalKeys": [k for k, _ in linux_keys]},
        "credentialPanels": panels,
    }


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        return None


def build_profile(engagement_dir: str) -> Dict[str, Any]:
    """Read artifacts, classify, write assets/environment-profile.json, return the profile."""
    eng = Path(engagement_dir)
    inv = _read_json(eng / "assets" / "inventory.json")
    if isinstance(inv, dict):
        inv = inv.get("hosts", [])
    if not isinstance(inv, list):
        inv = []
    flows = _read_json(eng / "assets" / "call-home-flows.json")
    if not isinstance(flows, list):
        flows = []
    scope = _read_json(eng / "scope.json") or {}
    in_scope_domains = scope.get("inScopeDomains") if isinstance(scope, dict) else []
    declared = scope.get("credentialedScope") if isinstance(scope, dict) else {}

    try:
        from axoltek.patch.ssh_hostkeys import pinned_count
        pinned = pinned_count(eng)
    except Exception:  # noqa: BLE001 - the profile must build even without the SSH module
        pinned = 0
    profile = classify(inv, in_scope_domains=in_scope_domains, flows=flows,
                       declared=declared if isinstance(declared, dict) else {}, pinned_count=pinned)
    (eng / "assets").mkdir(parents=True, exist_ok=True)
    (eng / "assets" / "environment-profile.json").write_text(
        json.dumps(profile, ensure_ascii=False, indent=2), encoding="utf-8")
    return profile


def main() -> None:
    import argparse
    ap = argparse.ArgumentParser(description="Classify the assessed environment (home/domain/cloud/hybrid)")
    ap.add_argument("engagement")
    args = ap.parse_args()
    p = build_profile(args.engagement)
    print(f"environment: {p['environment']} | panels: {p['credentialPanels'] or 'none (home)'}")
    for s in p["domain"]["signals"] + p["cloud"]["signals"] + p["linux"]["signals"]:
        print(f"  - {s}")


if __name__ == "__main__":
    main()
