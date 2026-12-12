# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Linux credentialed collector over the system OpenSSH client (read-only, allow-listed commands) [OD-3].

docs/CREDENTIALED-DEPTH-DESIGN.md section 2.11. Order of a run:

1. ``CredentialGate(kind="linux").preflight()`` (tier, STOP, scope, ``credentialedScope.linux.authorized``,
   authorization record, window, retention, exclusions, host-key pin integrity). Nothing is contacted
   on refusal and nothing is written.
2. Credentials: ``AXOLTEK_SSH_USER`` plus ``AXOLTEK_SSH_KEY`` (path) or ``AXOLTEK_SSH_AGENT=1`` with
   ``AXOLTEK_SSH_AGENT_PUB`` (the .pub of the ONE agent key to offer). The mode must match the
   authorization record's ``credentialed.linux.method`` (``ssh-key`` / ``ssh-agent``). No password
   path exists. Targets: inventory hosts with 22/tcp, not printer/router/iot-camera, literal IPv4,
   allowed by the gate and with an approved pin.
3. ``gate.anchor(run_id)`` (authorization record hash into the evidence chain) before the first contact.
4. Per host (gate re-checked before each host and each command): bootstrap commands, then the plan for the
   detected package formats, plus the sudo subset only when the double opt-in holds. A changed host key
   (``hostkey_mismatch``), auth failure or unreachable host stops that host immediately.
5. Writes ``assets/software-inventory.json`` and ``assets/host-config.json`` (``collector`` ``ssh`` or
   ``ssh+sudo``; entries from other collectors such as WinRM are kept, so data merges by ip), the command
   evidence, and a ``credentialed-inventory`` check result. No findings of its own (matchers make those).

Simulated hosts exist only through test-time ``executor=`` injection [OD-8]; there is no flag for it.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from axoltek.guard.check_results import append_check_results, make_record, new_run_id, seal_run
from axoltek.guard.evidence import atomic_write_bytes
from axoltek.guard.lock import FileLock
from axoltek.patch import linux_commands as lc
from axoltek.patch.collector_evidence import CommandRecorder, write_host_asset
from axoltek.patch.ssh_hostkeys import write_known_hosts
from axoltek.safety.cred_gate import CredentialGate

COLLECTOR = "ssh"
COLLECTOR_SUDO = "ssh+sudo"
CHECK_COLLECTOR = "linux_ssh"
INVENTORY_SCHEMA = "axoltek.software-inventory/1"
CONFIG_SCHEMA = "axoltek.host-config/1"
EXCLUDED_CLASSES = ("printer", "router", "iot-camera")
FATAL_ERRORS = ("hostkey_mismatch", "hostkey_unpinned", "auth_failed", "unreachable", "no_client")
# Commands whose non-zero exit is a normal answer (missing file / inactive unit / missing group), so their
# stdout is still parsed. Any other non-zero exit (and every failed sudo command) means "not collected".
# upd.apt_auto: a missing 20auto-upgrades file ("No such file or directory") means automatic updates are
# OFF (see run()); any other failure of it (e.g. Permission denied) stays "not collected".
NONZERO_EXIT_OK = ("upd.reboot", "upd.apt_auto", "upd.dnf_auto", "cfg.fw_units", "cfg.auditd", "cfg.sshd_dropins", "cfg.perms",
                   "cfg.groups", "cfg.selinux", "cfg.apparmor")
_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}\Z")
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252})\Z")

# Fact keys each command backs (for ``not_collected`` when the command could not be read).
_FACT_KEYS: Dict[str, Tuple[str, ...]] = {
    "upd.reboot": ("updates.rebootRequired",),
    "upd.apt_auto": ("updates.autoEnabled",),
    "upd.dnf_auto": ("updates.autoEnabled",),
    "cfg.sshd_main": ("ssh.permitRootLogin", "ssh.passwordAuthentication", "ssh.permitEmptyPasswords",
                      "ssh.x11Forwarding", "ssh.maxAuthTries"),
    "cfg.listen": ("net.listenerCount", "net.legacyServicesListening"),
    "cfg.passwd": ("accounts.uid0Count", "accounts.uid0NonRoot"),
    "cfg.groups": ("accounts.adminGroupCount",),
    "cfg.fw_units": ("fw.active",),
    "cfg.auditd": ("audit.auditdActive",),
    "cfg.perms": ("perms.shadowMode", "perms.shadowWorldReadable", "perms.passwdWorldWritable",
                  "perms.sshdConfigWorldWritable"),
    "cfg.sysctl": ("net.ipForward", "kernel.aslr"),
    "cfg.timesync": ("time.synchronized",),
    "sudo.nft": ("fw.ruleCount",),
    "sudo.iptables": ("fw.ruleCount",),
    "sudo.auditctl": ("audit.ruleCount",),
}


def _msg(key: str, **params: Any) -> str:
    from axoltek.safety.authorization import message
    return message(key, **params)


def _inventory(engagement_dir: Path) -> List[Dict[str, Any]]:
    try:
        inv = json.loads((engagement_dir / "assets" / "inventory.json").read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return []
    if isinstance(inv, dict):
        inv = inv.get("hosts", [])
    return [h for h in inv if isinstance(h, dict)] if isinstance(inv, list) else []


def _ports(h: Dict[str, Any]) -> set:
    out = set()
    for p in h.get("ports") or []:
        if isinstance(p, dict):
            p = p.get("port")
        try:
            out.add(int(p))
        except (TypeError, ValueError):
            pass
    return out


def linux_targets(engagement_dir: Path, gate: CredentialGate,
                  pins: Dict[str, Any]) -> Tuple[List[str], List[Dict[str, str]]]:
    """(targets, skipped[{"ip", "reason"}]) from assets/inventory.json."""
    targets: List[str] = []
    skipped: List[Dict[str, str]] = []
    for h in _inventory(Path(engagement_dir)):
        ip = str(h.get("ip") or "").strip()
        if 22 not in _ports(h) or ip in targets:
            continue
        if str(h.get("class") or "") in EXCLUDED_CLASSES:
            skipped.append({"ip": ip, "reason": _msg("cred.linux.skip_class")})
            continue
        if not _IPV4_RE.match(ip):
            skipped.append({"ip": ip, "reason": _msg("cred.gate.host_not_ipv4")})
            continue
        why = gate.host_refusal(ip)
        if not why and ip not in (pins or {}):
            why = _msg("cred.gate.host_unpinned", ip=ip)
        if why:
            skipped.append({"ip": ip, "reason": why})
            continue
        targets.append(ip)
    return targets, skipped


def _hostname(engagement_dir: Path, ip: str) -> Optional[str]:
    for h in _inventory(engagement_dir):
        if str(h.get("ip") or "").strip() == ip:
            hn = str(h.get("hostname") or "").strip()
            return hn if hn and _HOSTNAME_RE.match(hn) else None
    return None


# ---------------------------------------------------------------------------- facts

def _cmp_dpkg(a: str, b: str) -> Optional[int]:
    try:
        from axoltek.intel.evr import dpkg_cmp
        return dpkg_cmp(a, b)
    except Exception:  # noqa: BLE001
        return None


def _cmp_rpm(a: str, b: str) -> Optional[int]:
    try:
        from axoltek.intel.evr import rpm_evr_cmp
        return rpm_evr_cmp(a, b)
    except Exception:  # noqa: BLE001
        return None


def kernel_reboot_pending(packages: List[Dict[str, Any]], running: Optional[str], pkg_format: Optional[str]) -> Optional[bool]:
    """True when a newer kernel package than the running one is installed; None when undecidable."""
    if not running:
        return None
    if pkg_format == "dpkg":
        kern = {p["name"][len("linux-image-"):]: p["version"] for p in packages
                if re.match(r"^linux-image-\d", p.get("name") or "")}
        if running not in kern:
            return None
        cur = kern[running]
        for rel, ver in kern.items():
            if rel != running:
                c = _cmp_dpkg(ver, cur)
                if c is None:
                    return None
                if c > 0:
                    return True
        return False
    if pkg_format == "rpm":
        evrs = []
        for p in packages:
            if p.get("name") in ("kernel", "kernel-core") and p.get("release"):
                evrs.append((f"{p['version']}-{p['release']}", p.get("arch")))
        if not evrs:
            return None
        names = {f"{vr}.{arch}" if arch else vr for vr, arch in evrs} | {vr for vr, _ in evrs}
        if running not in names:
            return None
        best = evrs[0][0]
        for vr, _a in evrs[1:]:
            c = _cmp_rpm(vr, best)
            if c is None:
                return None
            if c > 0:
                best = vr
        return not running.startswith(best + ".") and running != best
    return None


def _bool(v: Optional[str]) -> Optional[bool]:
    return {"yes": True, "no": False}.get(str(v or "").lower())


def build_facts(parsed: Dict[str, Dict[str, Any]], ok: Dict[str, bool], *, os_release: Dict[str, Any],
                kernel: Dict[str, Any], packages: List[Dict[str, Any]], pkg_format: Optional[str],
                attempted: List[str]) -> Tuple[Dict[str, Any], List[str]]:
    """Facts limited to the contract keys (3.4.1 / 3.4.3) and the keys tried but not readable."""
    f: Dict[str, Any] = {"os.family": "linux"}
    nc: List[str] = []
    if os_release.get("id"):
        f["os.id"] = os_release["id"]
    if os_release.get("version_id"):
        f["os.version_id"] = os_release["version_id"]
    if kernel.get("release"):
        f["kernel.running"] = kernel["release"]
        rp = kernel_reboot_pending(packages, kernel["release"], pkg_format)
        if rp is not None:
            f["kernel.rebootPending"] = rp

    def got(cid: str) -> Dict[str, Any]:
        return parsed.get(cid) or {} if ok.get(cid) else {}

    if "upd.reboot" in attempted and ok.get("upd.reboot"):
        f["updates.rebootRequired"] = bool(got("upd.reboot").get("reboot_required"))
    for cid in ("upd.apt_auto", "upd.dnf_auto"):
        if "auto" in got(cid):
            f["updates.autoEnabled"] = bool(got(cid)["auto"]) or bool(f.get("updates.autoEnabled"))
    sysc = got("cfg.sysctl")
    if sysc:
        f["net.ipForward"] = sysc["ip_forward"] == 1
        f["kernel.aslr"] = sysc["aslr"]
    ss = got("cfg.listen")
    if "listener_count" in ss:
        f["net.listenerCount"] = ss["listener_count"]
        f["net.legacyServicesListening"] = ss["legacy"]
    # SSH: effective config via sudo sshd -T when available, else the config files + upstream defaults.
    eff = (got("sudo.sshd_t").get("sshd") or {})
    if eff:
        src, vals = "sshd-T", dict(lc.SSHD_DEFAULTS, **eff)
    elif ok.get("cfg.sshd_main") and (parsed.get("cfg.sshd_main") or {}).get("_read"):
        merged = dict((parsed.get("cfg.sshd_dropins") or {}).get("sshd") or {}) if ok.get("cfg.sshd_dropins") else {}
        for k, v in ((parsed.get("cfg.sshd_main") or {}).get("sshd") or {}).items():
            merged.setdefault(k, v)
        src, vals = "config-files", dict(lc.SSHD_DEFAULTS, **merged)
    else:
        src, vals = None, {}
    if src:
        f["ssh.effectiveSource"] = src
        prl = vals.get("permitrootlogin")
        prl = "prohibit-password" if prl == "without-password" else prl
        if prl in ("yes", "no", "prohibit-password", "forced-commands-only"):
            f["ssh.permitRootLogin"] = prl
        for key, fk in (("passwordauthentication", "ssh.passwordAuthentication"),
                        ("permitemptypasswords", "ssh.permitEmptyPasswords"), ("x11forwarding", "ssh.x11Forwarding")):
            b = _bool(vals.get(key))
            if b is not None:
                f[fk] = b
        if str(vals.get("maxauthtries") or "").isdigit():
            f["ssh.maxAuthTries"] = int(vals["maxauthtries"])
    # Firewall.
    units = (got("cfg.fw_units").get("units") or {})
    nft = got("sudo.nft").get("rule_count")
    ipt = got("sudo.iptables").get("rule_count")
    ufw = got("sudo.ufw")
    active = next((u for u in ("ufw", "firewalld", "nftables") if units.get(u) == "active"), None)
    if active is None and ufw.get("active"):
        active = "ufw"
    if active is None:
        if nft is not None or ipt is not None:
            active = "nftables" if (nft or 0) > 0 else ("iptables" if (ipt or 0) > 0 else "none")
        elif units or "cfg.fw_units" in attempted:
            active = "unknown"
    if active:
        f["fw.active"] = active
    if nft is not None or ipt is not None:
        f["fw.ruleCount"] = max(nft or 0, ipt or 0)
    pw = got("cfg.passwd")
    if "uid0_count" in pw:
        f["accounts.uid0Count"] = pw["uid0_count"]
        f["accounts.uid0NonRoot"] = [n for n in pw["uid0_names"] if n != "root"]
    grp = got("cfg.groups")
    if "admin_member_count" in grp:
        f["accounts.adminGroupCount"] = grp["admin_member_count"]
    modes = got("cfg.perms").get("modes") or {}
    if "/etc/shadow" in modes:
        f["perms.shadowMode"] = modes["/etc/shadow"]
        f["perms.shadowWorldReadable"] = bool(int(modes["/etc/shadow"][-1]) & 4)
    if "/etc/passwd" in modes:
        f["perms.passwdWorldWritable"] = bool(int(modes["/etc/passwd"][-1]) & 2)
    if "/etc/ssh/sshd_config" in modes:
        f["perms.sshdConfigWorldWritable"] = bool(int(modes["/etc/ssh/sshd_config"][-1]) & 2)
    se = got("cfg.selinux").get("selinux")
    aa = got("cfg.apparmor").get("apparmor")
    if se == "enforcing":
        mode = "selinux-enforcing"
    elif se == "permissive":
        mode = "selinux-permissive"
    elif aa is True:
        mode = "apparmor"
    elif se == "disabled":
        mode = "selinux-disabled"
    elif aa is False:
        mode = "none"
    else:
        mode = "unknown" if ("cfg.selinux" in attempted or "cfg.apparmor" in attempted) else None
    if mode:
        f["mac.mode"] = mode
        if mode != "unknown":
            f["mac.enabled"] = mode in ("selinux-enforcing", "apparmor")
    if "active" in got("cfg.auditd"):
        f["audit.auditdActive"] = got("cfg.auditd")["active"]
    if "rule_count" in got("sudo.auditctl"):
        f["audit.ruleCount"] = got("sudo.auditctl")["rule_count"]
    if "synchronized" in got("cfg.timesync"):
        f["time.synchronized"] = got("cfg.timesync")["synchronized"]
    for cid in attempted:
        for k in _FACT_KEYS.get(cid, ()):
            if k not in f and k not in nc:
                nc.append(k)
    if "kernel.rebootPending" not in f and pkg_format in ("dpkg", "rpm"):
        nc.append("kernel.rebootPending")
    return f, sorted(set(nc))


# ---------------------------------------------------------------------------- per host

_RPM_FAMILY = ("fedora", "rhel", "centos", "rocky", "almalinux", "ol", "amzn", "sles", "sled", "sles_sap",
               "opensuse-leap", "opensuse-tumbleweed", "suse", "mageia", "azurelinux", "mariner")


def _choose_format(formats: set, osr: Dict[str, Any]) -> set:
    """One package database per host: the distribution's native one (a Debian host with the ``rpm`` tool
    installed is still a dpkg host)."""
    ids = {str(osr.get("id") or "")} | set(str(osr.get("id_like") or "").split())
    if "alpine" in ids and "apk" in formats:
        return {"apk"}
    if ids & set(_RPM_FAMILY) and "rpm" in formats:
        return {"rpm"}
    for f in ("dpkg", "rpm", "apk"):
        if f in formats:
            return {f}
    return set()

def collect_linux_host(ip: str, executor: Callable[[str, str], Dict[str, Any]], gate: CredentialGate,
                       recorder: CommandRecorder, *, sudo_enabled: bool) -> Dict[str, Any]:
    """-> {"ip", "reach_status", "error", "sudo_used", "inventory": {...}, "config": {"facts", "not_collected"}}."""
    sudo_enabled = sudo_enabled is True and gate.sudo
    parsed: Dict[str, Dict[str, Any]] = {}
    ok: Dict[str, bool] = {}
    attempted: List[str] = []
    state = {"fatal": None, "stopped": None, "sudo_used": False, "truncated": False}

    def run(cid: str) -> Optional[Dict[str, Any]]:
        if state["fatal"] or state["stopped"]:
            return None
        why = gate.check() or gate.host_refusal(ip)
        if why:
            state["stopped"] = why
            return None
        cmd = lc.get(cid, sudo_enabled=sudo_enabled)
        attempted.append(cid)
        t0 = time.monotonic()
        try:
            r = executor(ip, cid)
        except Exception:  # noqa: BLE001 - an executor failure is recorded, never raised into the run
            r = {"exit": None, "stdout": "", "truncated": False, "error": "remote_error"}
        r = r if isinstance(r, dict) else {}
        recorder.record(ip, cid, cmd.cmd, sudo=cmd.sudo, result=r, duration_ms=int((time.monotonic() - t0) * 1000))
        err = r.get("error") if isinstance(r.get("error"), str) else None
        if err in FATAL_ERRORS or (err == "timeout" and cid in lc.BOOTSTRAP):
            state["fatal"] = err
            return None
        stdout = r.get("stdout")
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", "replace")
        stdout = str(stdout or "")[: cmd.cap]
        if r.get("truncated") or err == "cap_exceeded":
            state["truncated"] = True
        if err is None or (err == "remote_error" and cid in NONZERO_EXIT_OK) or                 (err == "cap_exceeded" and cid.startswith("pkg.")):
            try:
                parsed[cid] = cmd.parser(stdout)
            except Exception:  # noqa: BLE001 - hostile output must never break the run
                parsed[cid] = {}
            if cid == "cfg.sshd_main":
                parsed[cid]["_read"] = bool(stdout.strip())
            if cid == "upd.apt_auto" and err == "remote_error" and not stdout.strip() \
                    and "no such file or directory" in str(r.get("stderr_excerpt") or "").lower():
                # 20auto-upgrades absent = unattended-upgrades not configured: a real "off", not unknown.
                parsed[cid] = {"auto": False}
            ok[cid] = bool(parsed[cid]) or (err is None and cid != "cfg.sshd_main")
            if cmd.sudo and err is None:
                state["sudo_used"] = True
        else:
            ok[cid] = False
        return r

    for cid in lc.BOOTSTRAP:
        run(cid)
    osr = parsed.get("os.release") or {}
    kern = parsed.get("os.kernel") or {}
    formats = _choose_format(set((parsed.get("pkg.detect") or {}).get("formats") or []), osr)
    packages: List[Dict[str, Any]] = []
    rejected = 0
    pkg_format: Optional[str] = None
    for cid in lc.plan(formats, sudo_enabled=sudo_enabled):
        if cid in lc.BOOTSTRAP:
            continue
        r = run(cid)
        if cid == "pkg.rpm" and (r is None or not (parsed.get(cid) or {}).get("packages")) and not state["fatal"] \
                and not state["stopped"]:
            r = run("pkg.rpm_epoch")
            if r is not None:
                parsed["pkg.rpm"] = parsed.get("pkg.rpm_epoch") or {}
        if cid.startswith("pkg.") and parsed.get(cid) and parsed[cid].get("packages") is not None and pkg_format is None:
            if parsed[cid]["packages"] or cid != "pkg.rpm":
                pkg_format = cid.split(".", 1)[1]
                packages = list(parsed[cid]["packages"])
                rejected += int(parsed[cid].get("rejected") or 0)

    reach = state["fatal"] or ("stopped" if state["stopped"] else "ok")
    facts, not_collected = build_facts(parsed, ok, os_release=osr, kernel=kern, packages=packages,
                                       pkg_format=pkg_format, attempted=attempted)
    if state["fatal"] or state["stopped"]:
        facts = {"os.family": "linux"} if state["fatal"] and not osr else facts
    inventory = {
        "ip": ip, "reach_status": reach,
        "os": {"family": "linux", "id": osr.get("id"), "version_id": osr.get("version_id"),
               "codename": osr.get("codename"), "osv_ecosystem": lc.osv_ecosystem(osr) if osr else None,
               "pkg_format": pkg_format, "kernel_running": kern.get("release"), "win": None},
        "packages": packages, "hotfixes": [], "rejected": rejected, "truncated": bool(state["truncated"]),
        "error": state["fatal"] or (None if not state["stopped"] else "stopped"),
    }
    return {"ip": ip, "reach_status": reach, "error": inventory["error"], "sudo_used": bool(state["sudo_used"]),
            "stopped_reason": state["stopped"], "inventory": inventory,
            "config": {"facts": facts, "not_collected": not_collected}}


# ---------------------------------------------------------------------------- assets

def _drop_stale_ssh_entries(engagement_dir: Path, name: str, ips: List[str]) -> None:
    """Remove this collector's previous entries (either ssh label) for the hosts of this run, so a host
    that changed between ``ssh`` and ``ssh+sudo`` is not listed twice. Other collectors are untouched."""
    target = engagement_dir / "assets" / name
    if not target.exists():
        return
    drop = set(ips)
    with FileLock(target.with_name(target.name + ".lock"), timeout=10.0):
        try:
            doc = json.loads(target.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            return
        if not isinstance(doc, dict) or not isinstance(doc.get("hosts"), list):
            return
        kept = [h for h in doc["hosts"] if not (isinstance(h, dict) and str(h.get("ip") or "").strip() in drop
                                                 and h.get("collector") in (COLLECTOR, COLLECTOR_SUDO))]
        if len(kept) != len(doc["hosts"]):
            doc["hosts"] = kept
            atomic_write_bytes(target, (json.dumps(doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))


def _write_assets(eng: Path, results: List[Dict[str, Any]], run_id: str, now: _dt.datetime) -> None:
    ips = [r["ip"] for r in results]
    for name in ("software-inventory.json", "host-config.json"):
        _drop_stale_ssh_entries(eng, name, ips)
    for label in (COLLECTOR, COLLECTOR_SUDO):
        group = [r for r in results if (COLLECTOR_SUDO if r["sudo_used"] else COLLECTOR) == label]
        if not group:
            continue
        inv_hosts = []
        cfg_hosts = []
        for r in group:
            inv = dict(r["inventory"], run_id=run_id, hostname=r.get("hostname"))
            inv_hosts.append(inv)
            cfg_hosts.append({"ip": r["ip"], "run_id": run_id, "sudo_used": r["sudo_used"],
                              "reach_status": r["reach_status"], "facts": r["config"]["facts"],
                              "not_collected": r["config"]["not_collected"]})
        write_host_asset(eng, "software-inventory.json", INVENTORY_SCHEMA, label, inv_hosts, now=now)
        write_host_asset(eng, "host-config.json", CONFIG_SCHEMA, label, cfg_hosts, now=now)


# ---------------------------------------------------------------------------- entry point

def _result(note: str, **extra: Any) -> Dict[str, Any]:
    out = {"findings": [], "written_findings": [], "note": note}
    out.update(extra)
    return out


def _resolve_credentials(gate: CredentialGate, env: Mapping[str, str], real: bool, *, user: Optional[str],
                         key_path: Optional[str], use_agent: Optional[bool],
                         agent_public_key: Optional[str]) -> Tuple[Dict[str, Any], Optional[str]]:
    """(creds, refusal message). The sign-in mode must equal the authorization record's
    ``credentialed.linux.method`` [OD-12]; for the real executor the user and the key file / agent public key
    are validated too. Nothing is contacted."""
    user = user if user is not None else env.get("AXOLTEK_SSH_USER")
    key_path = key_path if key_path is not None else env.get("AXOLTEK_SSH_KEY")
    use_agent = use_agent if use_agent is not None else env.get("AXOLTEK_SSH_AGENT") == "1"
    agent_pub = agent_public_key if agent_public_key is not None else env.get("AXOLTEK_SSH_AGENT_PUB")
    use_agent = bool(use_agent)
    creds = {"user": user, "key_path": key_path, "use_agent": use_agent, "agent_pub": agent_pub,
             "secrets": [s for s in (key_path, agent_pub, env.get("SSH_AUTH_SOCK")) if s]}
    # OD-12: the run must authenticate the way the authorization record says it will (parity with the
    # WinRM path's method_not_allowed). Checked before any target is chosen or contacted.
    lin = ((gate.record or {}).get("credentialed") or {}).get("linux")
    method = lin.get("method") if isinstance(lin, dict) else None
    if method != ("ssh-agent" if use_agent else "ssh-key"):
        return creds, _msg("cred.linux.method_mismatch")
    if real:
        from axoltek.patch import ssh_exec
        if not user or not ssh_exec.validate_user(user) or (not use_agent and not key_path):
            return creds, _msg("cred.linux.no_credentials")
        if use_agent:
            # Agent mode pins ONE agent key by its public half (never IdentitiesOnly=no).
            if not agent_pub:
                return creds, _msg("cred.linux.agent_pub_required")
            kwhy = ssh_exec.validate_agent_public_key(agent_pub)
            if kwhy:
                return creds, kwhy
        else:
            kwhy = ssh_exec.validate_key_path(key_path)
            if kwhy:
                return creds, kwhy
    return creds, None


def _real_executor(creds: Dict[str, Any], pins: Dict[str, Any], known_hosts: Path, *, sudo: bool,
                   popen: Optional[Callable], ssh_path: Optional[str]) -> Tuple[Optional[Callable], Optional[str]]:
    """(executor, None), or (None, refusal code ``no_client`` / ``credentials``), for the system OpenSSH client."""
    from axoltek.patch import ssh_exec
    path = ssh_path or ssh_exec.find_ssh_client()
    status = ssh_exec.client_status() if (path and ssh_path is None and popen is None) else None
    if not path or (status is not None and not status["ok"]):
        return None, "no_client"
    key_path, use_agent, agent_pub = creds["key_path"], creds["use_agent"], creds["agent_pub"]
    try:
        return ssh_exec.make_executor(user=creds["user"],
                                      key_path=Path(key_path) if (key_path and not use_agent) else None,
                                      use_agent=use_agent, known_hosts=known_hosts, pins=pins,
                                      agent_public_key=Path(agent_pub) if (use_agent and agent_pub) else None,
                                      popen=popen or __import__("subprocess").Popen, ssh_path=path,
                                      sudo_enabled=sudo), None
    except ValueError:
        return None, "credentials"


def _login_test_result(ok: bool, reach_status: str, error_class: Optional[str], message_key: str,
                       **extra: Any) -> Dict[str, Any]:
    params = {k: v for k, v in extra.items() if k in ("ip", "reason", "probe")}
    out = {"ok": ok, "reach_status": reach_status, "error_class": error_class, "message_key": message_key,
           "message": _msg(message_key, **params)}
    out.update(extra)
    return out


# Error class -> CATALOG key for the one-host sign-in test.
_TEST_ERROR_KEYS = {"auth_failed": "cred.test.ssh_auth_failed", "hostkey_mismatch": "cred.test.ssh_hostkey_mismatch",
                    "hostkey_unpinned": "cred.test.ssh_hostkey_unpinned", "timeout": "cred.test.ssh_timeout",
                    "unreachable": "cred.test.ssh_unreachable", "no_client": "cred.ssh_no_client"}


def test_linux_login(engagement_dir: str, ip: str, *, tier: int,
                     executor: Optional[Callable[[str, str], Dict[str, Any]]] = None,
                     user: Optional[str] = None, key_path: Optional[str] = None, use_agent: Optional[bool] = None,
                     popen: Optional[Callable] = None, resolver=None, now_fn=None,
                     environ: Optional[Mapping[str, str]] = None, ssh_path: Optional[str] = None,
                     agent_public_key: Optional[str] = None) -> Dict[str, Any]:
    """Backend for the GUI's "Test on one computer" (Linux): CredentialGate preflight, then
    ``gate.host_refusal(ip)`` (an approved host-key pin is required), the sign-in mode check, then exactly ONE
    read-only command (``os.release``), recorded through CommandRecorder as evidence (authorization record
    anchored first). Never uses sudo. Writes NO assets, findings or check results. Returns
    ``{ok, reach_status, error_class, message_key, message, ...}`` (``refusal_code`` on a refusal; ``run_id``
    once the authorization was anchored). Never raises for a refusal or a failed sign-in."""
    ip = str(ip or "").strip()
    eng = Path(engagement_dir)
    env = os.environ if environ is None else environ
    gate = CredentialGate(eng, "linux", tier, resolver=resolver, now_fn=now_fn, environ=env)
    why = gate.preflight()
    if why:
        return _login_test_result(False, "not_contacted", None, "cred.test.refused", reason=why,
                                  refusal_code=gate.refusal_code, ip=ip)
    why = gate.host_refusal(ip)   # require_pin defaults to True
    if why:
        return _login_test_result(False, "not_contacted", None, "cred.test.host_refused", reason=why,
                                  refusal_code="host", ip=ip)
    creds, why = _resolve_credentials(gate, env, executor is None, user=user, key_path=key_path,
                                      use_agent=use_agent, agent_public_key=agent_public_key)
    if why:
        return _login_test_result(False, "not_contacted", None, "cred.test.refused", reason=why,
                                  refusal_code="credentials", ip=ip)
    why = gate.check()
    if why:
        return _login_test_result(False, "not_contacted", None, "cred.test.refused", reason=why,
                                  refusal_code="gate", ip=ip)
    pins = dict(getattr(gate, "_pins", None) or {})
    run_id = new_run_id(gate.now())
    gate.anchor(run_id)
    recorder = CommandRecorder(eng, COLLECTOR, run_id, secrets=creds["secrets"])
    known_hosts = eng / recorder.run_dir_rel / "known_hosts"
    try:
        write_known_hosts(pins, [ip], known_hosts)
        if executor is None:
            executor, code = _real_executor(creds, pins, known_hosts, sudo=False, popen=popen, ssh_path=ssh_path)
            if executor is None:
                key = "cred.ssh_no_client" if code == "no_client" else "cred.linux.no_credentials"
                return _login_test_result(False, "not_contacted", code, key, refusal_code=code, ip=ip,
                                          run_id=run_id)
        cmd = lc.get("os.release", sudo_enabled=False)
        t0 = time.monotonic()
        try:
            r = executor(ip, "os.release")
        except Exception:  # noqa: BLE001 - a failing executor is a failed test, not a crash
            r = {"exit": None, "stdout": "", "truncated": False, "error": "remote_error"}
        r = r if isinstance(r, dict) else {"exit": None, "stdout": "", "error": "remote_error"}
        recorder.record(ip, "os.release", cmd.cmd, sudo=False, result=r,
                        duration_ms=int((time.monotonic() - t0) * 1000))
    finally:
        recorder.close()
    err = r.get("error") if isinstance(r.get("error"), str) else None
    if err:
        return _login_test_result(False, err, err, _TEST_ERROR_KEYS.get(err, "cred.test.ssh_remote_error"),
                                  ip=ip, run_id=run_id, probe="os.release")
    return _login_test_result(True, "ok", None, "cred.test.ok", ip=ip, run_id=run_id, probe="os.release")


test_linux_login.__test__ = False  # type: ignore[attr-defined]  # not a pytest test despite the name


def write_linux_findings(engagement_dir: str, tier: int = 1, *,
                         executor: Optional[Callable[[str, str], Dict[str, Any]]] = None,
                         user: Optional[str] = None, key_path: Optional[str] = None, use_agent: Optional[bool] = None,
                         resolver=None, now_fn=None, environ: Optional[Mapping[str, str]] = None,
                         run_id: Optional[str] = None, popen: Optional[Callable] = None,
                         ssh_path: Optional[str] = None,
                         agent_public_key: Optional[str] = None,
                         progress: Optional[Callable[[str], None]] = None) -> Dict[str, Any]:
    """Gated Linux collection. Never raises on refusal; returns the remote_patch-style dict plus
    ``run_id``, ``hosts`` [{"ip", "reach_status"}], ``skipped`` and ``sudo``."""
    eng = Path(engagement_dir)
    env = os.environ if environ is None else environ
    gate = CredentialGate(eng, "linux", tier, resolver=resolver, now_fn=now_fn, environ=env)
    why = gate.preflight()
    if why:
        return _result(why, refusal_code=gate.refusal_code, hosts=[], skipped=[])

    creds, why_key = _resolve_credentials(gate, env, executor is None, user=user, key_path=key_path,
                                          use_agent=use_agent, agent_public_key=agent_public_key)
    if why_key:
        return _result(why_key, refusal_code="credentials", hosts=[], skipped=[])

    pins = dict(getattr(gate, "_pins", None) or {})
    targets, skipped = linux_targets(eng, gate, pins)
    if not targets:
        return _result(_msg("cred.linux.no_targets", count=len(skipped)), hosts=[], skipped=skipped)

    run_id = run_id or new_run_id(gate.now())
    gate.anchor(run_id)
    sudo = gate.sudo
    recorder = CommandRecorder(eng, COLLECTOR, run_id, secrets=creds["secrets"])
    known_hosts = eng / recorder.run_dir_rel / "known_hosts"
    write_known_hosts(pins, targets, known_hosts)
    if executor is None:
        executor, code = _real_executor(creds, pins, known_hosts, sudo=sudo, popen=popen, ssh_path=ssh_path)
        if executor is None:
            key = "cred.ssh_no_client" if code == "no_client" else "cred.linux.no_credentials"
            return _result(_msg(key), refusal_code=code, run_id=run_id, hosts=[], skipped=skipped)

    results: List[Dict[str, Any]] = []
    stopped: Optional[str] = None
    for n, ip in enumerate(targets, 1):
        stop = gate.check()
        if stop:
            stopped = stop
            break
        if progress:
            progress(f"linux {n}/{len(targets)}")   # counts only: no address, no account, no output
        r = collect_linux_host(ip, executor, gate, recorder, sudo_enabled=sudo)
        r["hostname"] = _hostname(eng, ip)
        results.append(r)
        if r.get("stopped_reason"):
            stopped = r["stopped_reason"]
            break
    recorder.close()
    now = gate.now()
    if results:
        _write_assets(eng, results, run_id, now)
    ok_ips = [r["ip"] for r in results if r["reach_status"] == "ok" and r["inventory"]["os"]["pkg_format"]]
    result = "pass" if ok_ips else ("error" if results else "skipped")
    rec = make_record("credentialed-inventory", run_id, CHECK_COLLECTOR, result=result,
                      targets_total=len(targets), targets_ok=len(ok_ips), passed_asset_keys=ok_ips,
                      evidence_rel_paths=["assets/software-inventory.json", "assets/host-config.json",
                                          f"{recorder.run_dir_rel}/commands.jsonl"],
                      note="cred.linux.inventory_note" if result == "pass" else "cred.linux.inventory_none",
                      ts=now)
    append_check_results(eng, [rec])
    seal_run(eng, run_id, CHECK_COLLECTOR)
    hosts = [{"ip": r["ip"], "reach_status": r["reach_status"]} for r in results]
    note = _msg("cred.linux.done", ok=len(ok_ips), total=len(targets))
    if stopped:
        note += " " + stopped
    return _result(note, run_id=run_id, hosts=hosts, skipped=skipped, sudo=sudo,
                   collector=COLLECTOR_SUDO if any(r["sudo_used"] for r in results) else COLLECTOR)


def main(argv: Optional[List[str]] = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Credentialed Linux collection over the system OpenSSH client "
                                             "(read-only allow-listed commands; gated)")
    ap.add_argument("engagement")
    ap.add_argument("--tier", type=int, default=1)
    args = ap.parse_args(argv)
    def _progress(text: str) -> None:
        print(f"[cred-progress] {text}", flush=True)
    res = write_linux_findings(args.engagement, args.tier, progress=_progress)
    hosts = res.get("hosts") or []
    if hosts or res.get("skipped"):
        ok = sum(1 for h in hosts if h.get("reach_status") == "ok")
        _progress(f"linux done {ok}/{len(hosts)} skipped {len(res.get('skipped') or [])}")
    print(json.dumps({k: res.get(k) for k in ("note", "run_id", "hosts", "skipped", "sudo")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
