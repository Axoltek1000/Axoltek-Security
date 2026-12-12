# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Constant, read-only command allow-list for the Linux SSH collector, plus strict output parsers.

Safety model (docs/CREDENTIALED-DEPTH-DESIGN.md sections 2.10, 5.5 and 5.6):

* sshd hands the command string to the remote login shell, so every command here is a
  compile-time CONSTANT. Nothing (no host, user, path or option) is ever interpolated into it, and
  the executor accepts only a ``command_id`` that it looks up here; free text is never accepted.
* Non-sudo commands start with ``LC_ALL=C `` (stable, parseable output). The sudo subset starts with
  ``sudo -n /`` + an absolute path with exact arguments (no pager, editor or shell; ``sudo -S`` is
  never used). The sudo subset is only reachable when the double opt-in holds [OD-3].
* Parsers are fixed regexes with line, field and size caps. Package names/versions must pass the
  whitelist (``collector_evidence.sanitize_value`` plus stricter per-field patterns) or the row is
  dropped and counted as ``rejected``. ``getent passwd`` is reduced locally to uid-0 names and counts;
  no other account names are kept.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from axoltek.patch.collector_evidence import OUTPUT_CAP_DEFAULT, OUTPUT_CAP_PACKAGES, sanitize_value

PACKAGE_CAP = 5000
NAME_MAX = 128
VERSION_MAX = 64
LINE_CAP = 20000            # non-package outputs: lines considered
UID0_NAMES_CAP = 20

_PKG_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_~-]{0,127}\Z")
_PKG_VER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+~:_^-]{0,63}\Z")
_ARCH_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}\Z")
_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}\Z")
_OS_VALUE_RE = re.compile(r"^[A-Za-z0-9 ._\-()/+,:]{1,128}\Z")


@dataclass(frozen=True)
class Command:
    id: str
    cmd: str                 # compile-time constant; nothing is ever interpolated
    needs: str               # "any" | "dpkg" | "rpm" | "apk" | "systemd" | "ubuntu-debian"
    sudo: bool
    cap: int
    purpose_key: str         # CATALOG key "cred.cmd.<id_underscored>"
    parser: Callable[[str], Dict[str, Any]]


# ---------------------------------------------------------------------------- helpers

def _lines(text: Any, cap: int = LINE_CAP) -> List[str]:
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    out: List[str] = []
    for ln in text.splitlines():
        out.append(ln.rstrip("\r"))
        if len(out) >= cap:
            break
    return out


def _clean_os_value(v: str) -> Optional[str]:
    v = v.strip().strip('"').strip("'").strip()
    return v if v and _OS_VALUE_RE.match(v) else None


def _pkg_name(v: Any) -> Optional[str]:
    s = sanitize_value(v, NAME_MAX)
    return s if s and _PKG_NAME_RE.match(s) else None


def _pkg_ver(v: Any) -> Optional[str]:
    s = sanitize_value(v, VERSION_MAX)
    return s if s and _PKG_VER_RE.match(s) else None


def _arch(v: Any) -> Optional[str]:
    s = str(v or "").strip()
    return s if s and _ARCH_RE.match(s) else None


def _pkg(name: str, version: str, *, origin: str, source_name: Optional[str] = None,
         source_version: Optional[str] = None, arch: Optional[str] = None, epoch: Optional[int] = None,
         release: Optional[str] = None) -> Dict[str, Any]:
    return {"name": name, "source_name": source_name, "version": version, "source_version": source_version,
            "arch": arch, "epoch": epoch, "release": release, "origin": origin, "publisher": None}


# ---------------------------------------------------------------------------- package parsers

def parse_dpkg(text: str) -> Tuple[List[Dict[str, Any]], int]:
    """``dpkg-query -W -f`` output: ``Status-Abbrev \\t Package \\t Version \\t Arch \\t source:Package \\t
    source:Version`` (the legacy 5-field form without the status column is also accepted). Only installed
    packages (status second letter ``i``, ``W`` or ``t``) are kept. Returns (packages, rejected)."""
    pkgs: List[Dict[str, Any]] = []
    rejected = 0
    for ln in _lines(text, PACKAGE_CAP * 4):
        if not ln.strip():
            continue
        f = ln.split("\t")
        if len(f) == 6:
            status, f = f[0], f[1:]
            if len(status) < 2 or status[1] not in "iWt":
                continue          # removed / config-files only: not installed
        if len(f) != 5:
            rejected += 1
            continue
        name, ver, arch = _pkg_name(f[0]), _pkg_ver(f[1]), _arch(f[2])
        src = _pkg_name(f[3]) if f[3].strip() else None
        srcv = _pkg_ver(f[4]) if f[4].strip() else None
        if not name or not ver or (f[3].strip() and not src) or (f[4].strip() and not srcv):
            rejected += 1
            continue
        if len(pkgs) >= PACKAGE_CAP:
            rejected += 1
            continue
        epoch = None
        m = re.match(r"^(\d+):", ver)
        if m:
            epoch = int(m.group(1))
        pkgs.append(_pkg(name, ver, origin="dpkg", source_name=src or name, source_version=srcv or ver,
                         arch=arch, epoch=epoch))
    return pkgs, rejected


def _srpm_split(srpm: str) -> Tuple[Optional[str], Optional[str]]:
    s = srpm.strip()
    if not s or s == "(none)":
        return None, None
    if s.endswith(".src.rpm"):
        s = s[: -len(".src.rpm")]
    elif s.endswith(".nosrc.rpm"):
        s = s[: -len(".nosrc.rpm")]
    parts = s.rsplit("-", 2)
    if len(parts) != 3:
        return None, None
    return _pkg_name(parts[0]), _pkg_ver(f"{parts[1]}-{parts[2]}")


def parse_rpm(text: str) -> Tuple[List[Dict[str, Any]], int]:
    """``rpm -qa --qf`` output: NAME EPOCH(NUM) VERSION RELEASE ARCH SOURCERPM (tab separated).
    ``(none)`` epoch = no epoch; ``gpg-pubkey`` pseudo-packages are skipped."""
    pkgs: List[Dict[str, Any]] = []
    rejected = 0
    for ln in _lines(text, PACKAGE_CAP * 4):
        if not ln.strip():
            continue
        f = ln.split("\t")
        if len(f) != 6:
            rejected += 1
            continue
        if f[0].strip() == "gpg-pubkey":
            continue
        name, ver, rel, arch = _pkg_name(f[0]), _pkg_ver(f[2]), _pkg_ver(f[3]), _arch(f[4])
        ep_raw = f[1].strip()
        if ep_raw in ("", "(none)"):
            epoch: Optional[int] = None
        elif ep_raw.isdigit() and len(ep_raw) <= 6:
            epoch = int(ep_raw)
        else:
            rejected += 1
            continue
        if not name or not ver or not rel:
            rejected += 1
            continue
        if len(pkgs) >= PACKAGE_CAP:
            rejected += 1
            continue
        src, srcv = _srpm_split(f[5])
        pkgs.append(_pkg(name, ver, origin="rpm", source_name=src or name, source_version=srcv,
                         arch=arch, epoch=epoch, release=rel))
    return pkgs, rejected


def parse_apk(text: str) -> Tuple[List[Dict[str, Any]], int]:
    """``/lib/apk/db/installed``: blank-line separated records; only ``P:`` ``V:`` ``A:`` ``o:`` are read."""
    pkgs: List[Dict[str, Any]] = []
    rejected = 0
    rec: Dict[str, str] = {}

    def flush() -> None:
        nonlocal rejected
        if not rec:
            return
        name, ver = _pkg_name(rec.get("P")), _pkg_ver(rec.get("V"))
        src = _pkg_name(rec.get("o")) if rec.get("o") else None
        if not name or not ver or (rec.get("o") and not src):
            rejected += 1
        elif len(pkgs) >= PACKAGE_CAP:
            rejected += 1
        else:
            pkgs.append(_pkg(name, ver, origin="apk", source_name=src or name, source_version=ver,
                             arch=_arch(rec.get("A"))))
        rec.clear()

    for ln in _lines(text, PACKAGE_CAP * 40):
        if not ln.strip():
            flush()
            continue
        if len(ln) > 2 and ln[1] == ":" and ln[0] in "PVAo":
            rec[ln[0]] = ln[2:].strip()
    flush()
    return pkgs, rejected


def _pkg_parser(fn: Callable[[str], Tuple[List[Dict[str, Any]], int]]) -> Callable[[str], Dict[str, Any]]:
    def parse(text: str) -> Dict[str, Any]:
        pkgs, rej = fn(text)
        return {"packages": pkgs, "rejected": rej}
    return parse


# ---------------------------------------------------------------------------- OS parsers

def parse_os_release(text: str) -> Dict[str, Any]:
    """os-release KEY=value lines -> {"id", "version_id", "codename", "id_like", "pretty_name", "name"}."""
    raw: Dict[str, str] = {}
    for ln in _lines(text, 200):
        m = re.match(r"^([A-Z_]{1,32})=(.*)$", ln.strip())
        if m and m.group(1) not in raw:
            raw[m.group(1)] = m.group(2)
    out: Dict[str, Any] = {}
    for key, field in (("ID", "id"), ("VERSION_ID", "version_id"), ("VERSION_CODENAME", "codename"),
                       ("ID_LIKE", "id_like"), ("PRETTY_NAME", "pretty_name"), ("NAME", "name")):
        v = _clean_os_value(raw.get(key, "")) if key in raw else None
        out[field] = v.lower() if (v and field in ("id", "codename", "id_like")) else v
    return out


def parse_kernel(text: str) -> Dict[str, Any]:
    """``uname -srm`` -> {"sysname", "release", "machine"} (values whitelisted)."""
    ln = (_lines(text, 1) or [""])[0].strip()
    parts = ln.split()
    if len(parts) != 3:
        return {}
    rel = _pkg_ver(parts[1])
    return {"sysname": parts[0] if re.match(r"^[A-Za-z]{1,16}$", parts[0]) else None,
            "release": rel, "machine": _arch(parts[2])}


def parse_pkg_detect(text: str) -> Dict[str, Any]:
    formats: Set[str] = set()
    for ln in _lines(text, 10):
        s = ln.strip()
        if s.endswith("/dpkg-query"):
            formats.add("dpkg")
        elif s.endswith("/rpm"):
            formats.add("rpm")
        elif s.endswith("/apk"):
            formats.add("apk")
    return {"formats": sorted(formats)}


# Table (verified against the OSV schema ecosystem list, 2026-11-28; docs section 2.10):
#   debian -> "Debian:<major>"; ubuntu -> "Ubuntu:<YY.MM>[:LTS]" (LTS = even year, .04);
#   alpine -> "Alpine:v<major.minor>"; almalinux -> "AlmaLinux:<major>"; rocky -> "Rocky Linux:<major>";
#   mageia -> "Mageia:<n>"; azurelinux -> "Azure Linux:<major>"; sles/sled/sles_sap -> "SUSE:<PRETTY_NAME>";
#   opensuse-leap -> "openSUSE:<PRETTY_NAME>"; wolfi -> "Wolfi"; chainguard -> "Chainguard".
#   RHEL needs a Red Hat CPE suffix that os-release does not give -> None (no OSV data, reported as such).
def osv_ecosystem(os_release: Dict[str, Any]) -> Optional[str]:
    osr = os_release or {}
    oid = str(osr.get("id") or "").lower()
    ver = str(osr.get("version_id") or "")
    pretty = str(osr.get("pretty_name") or "")
    major = ver.split(".", 1)[0] if re.match(r"^\d+", ver) else ""
    if oid == "debian":
        return f"Debian:{major}" if major.isdigit() else None
    if oid == "ubuntu":
        m = re.match(r"^(\d{2})\.(\d{2})$", ver)
        if not m:
            return None
        lts = int(m.group(1)) % 2 == 0 and m.group(2) == "04"
        return f"Ubuntu:{ver}:LTS" if lts else f"Ubuntu:{ver}"
    if oid == "alpine":
        m = re.match(r"^(\d+)\.(\d+)", ver)
        return f"Alpine:v{m.group(1)}.{m.group(2)}" if m else None
    if oid == "almalinux":
        return f"AlmaLinux:{major}" if major.isdigit() else None
    if oid == "rocky":
        return f"Rocky Linux:{major}" if major.isdigit() else None
    if oid == "mageia":
        return f"Mageia:{major}" if major.isdigit() else None
    if oid in ("azurelinux", "mariner"):
        return f"Azure Linux:{major}" if (oid == "azurelinux" and major.isdigit()) else None
    if oid in ("sles", "sled", "sles_sap", "opensuse-leap", "opensuse-tumbleweed"):
        # SUSE names come from PRETTY_NAME; the verified mapping lives in intel/osv (one source of truth),
        # e.g. "SUSE Linux Enterprise Server 15 SP5" -> "SUSE:Linux Enterprise Server 15 SP5",
        # opensuse-leap 15.5 -> "openSUSE:Leap 15.5" (never "SUSE:SUSE ..." / "openSUSE:openSUSE ...").
        from axoltek.intel import osv as _osv  # lazy: keeps this module import-light
        return _osv.ecosystem_from_os_release({"id": oid, "version_id": ver, "pretty_name": pretty})
    if oid == "wolfi":
        return "Wolfi"
    if oid == "chainguard":
        return "Chainguard"
    return None


# ---------------------------------------------------------------------------- config parsers

def parse_reboot(text: str) -> Dict[str, Any]:
    return {"reboot_required": any(ln.strip().endswith("reboot-required") for ln in _lines(text, 10))}


def parse_apt_auto(text: str) -> Dict[str, Any]:
    if not str(text or "").strip():
        return {}
    on = False
    for ln in _lines(text, 500):
        m = re.match(r'^\s*APT::Periodic::Unattended-Upgrade\s+"(\d+)"\s*;', ln)
        if m:
            on = m.group(1) != "0"
    return {"auto": on}


def parse_dnf_auto(text: str) -> Dict[str, Any]:
    first = (_lines(text, 1) or [""])[0].strip()
    if first not in ("enabled", "disabled", "static", "masked", "indirect", "alias", "linked"):
        return {}
    return {"auto": first == "enabled"}


SSHD_DEFAULTS = {"permitrootlogin": "prohibit-password", "passwordauthentication": "yes",
                 "permitemptypasswords": "no", "x11forwarding": "no", "maxauthtries": "6"}
_SSHD_KEYS = tuple(SSHD_DEFAULTS)


def parse_sshd_config(text: str) -> Dict[str, Any]:
    """sshd_config text (drop-ins first, then the main file: the first value obtained wins, as in sshd).
    Parsing stops at the first ``Match`` block. Returns only the keys in SSHD_DEFAULTS that were set."""
    out: Dict[str, str] = {}
    for ln in _lines(text, 5000):
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"^([A-Za-z0-9]+)(?:\s+|\s*=\s*)(\S+)", s)
        if not m:
            continue
        key, val = m.group(1).lower(), m.group(2).lower()
        if key == "match":
            break
        if key in _SSHD_KEYS and key not in out and re.match(r"^[a-z0-9-]{1,32}$", val):
            out[key] = val
    return {"sshd": out}


def parse_sshd_t(text: str) -> Dict[str, Any]:
    """``sshd -T`` output (lower-case ``key value`` lines, effective configuration)."""
    out: Dict[str, str] = {}
    for ln in _lines(text, 5000):
        parts = ln.strip().split(None, 1)
        if len(parts) == 2 and parts[0] in _SSHD_KEYS and re.match(r"^[a-z0-9-]{1,32}$", parts[1].strip()):
            out.setdefault(parts[0], parts[1].strip())
    return {"sshd": out}


LEGACY_SERVICES = (("tcp", 23, "telnet(23/tcp)"), ("tcp", 21, "ftp(21/tcp)"), ("tcp", 512, "rexec(512/tcp)"),
                   ("tcp", 513, "rlogin(513/tcp)"), ("tcp", 514, "rsh(514/tcp)"), ("udp", 69, "tftp(69/udp)"))


def parse_ss(text: str) -> Dict[str, Any]:
    """``ss -tulnH``: Netid State Recv-Q Send-Q Local:Port Peer:Port."""
    count = 0
    legacy: List[str] = []
    for ln in _lines(text):
        f = ln.split()
        if len(f) < 5 or f[0] not in ("tcp", "udp"):
            continue
        count += 1
        m = re.search(r":(\d{1,5})$", f[4])
        if not m:
            continue
        port = int(m.group(1))
        for proto, p, label in LEGACY_SERVICES:
            if f[0] == proto and port == p and label not in legacy:
                legacy.append(label)
    return {"listener_count": count, "legacy": sorted(legacy)}


def parse_passwd(text: str) -> Dict[str, Any]:
    """``getent passwd``: only uid-0 account names (capped) and the count are kept."""
    names: List[str] = []
    count = 0
    for ln in _lines(text):
        f = ln.split(":")
        if len(f) < 7 or not f[2].strip().isdigit():
            continue
        if int(f[2]) == 0:
            count += 1
            n = f[0].strip()
            if _USER_RE.match(n) and n not in names and len(names) < UID0_NAMES_CAP:
                names.append(n)
    return {"uid0_count": count, "uid0_names": names}


def parse_groups(text: str) -> Dict[str, Any]:
    """``getent group sudo wheel admin``: number of distinct members (names are not kept)."""
    members: Set[str] = set()
    for ln in _lines(text, 100):
        f = ln.split(":")
        if len(f) == 4 and f[0].strip() in ("sudo", "wheel", "admin"):
            for m in f[3].split(","):
                m = m.strip()
                if m and _USER_RE.match(m):
                    members.add(m)
    return {"admin_member_count": len(members)}


def parse_getenforce(text: str) -> Dict[str, Any]:
    v = (_lines(text, 1) or [""])[0].strip().lower()
    return {"selinux": v} if v in ("enforcing", "permissive", "disabled") else {}


def parse_apparmor(text: str) -> Dict[str, Any]:
    v = (_lines(text, 1) or [""])[0].strip().upper()
    return {"apparmor": v == "Y"} if v in ("Y", "N") else {}


_UNIT_STATES = ("active", "inactive", "failed", "activating", "deactivating", "unknown", "reloading")


def parse_fw_units(text: str) -> Dict[str, Any]:
    """``systemctl is-active ufw firewalld nftables``: one state line per unit, in that order."""
    states = [ln.strip() for ln in _lines(text, 3)]
    if len(states) != 3 or any(s not in _UNIT_STATES for s in states):
        return {}
    return {"units": dict(zip(("ufw", "firewalld", "nftables"), states))}


def parse_is_active(text: str) -> Dict[str, Any]:
    v = (_lines(text, 1) or [""])[0].strip()
    return {"active": v == "active"} if v in _UNIT_STATES else {}


def parse_perms(text: str) -> Dict[str, Any]:
    """``stat -c '%a %U %G %n'`` lines -> {path: octal mode string}."""
    modes: Dict[str, str] = {}
    for ln in _lines(text, 10):
        f = ln.split()
        if len(f) == 4 and re.match(r"^[0-7]{3,4}$", f[0]) and f[3] in (
                "/etc/passwd", "/etc/shadow", "/etc/gshadow", "/etc/ssh/sshd_config"):
            modes[f[3]] = f[0][-3:]
    return {"modes": modes}


def parse_sysctl(text: str) -> Dict[str, Any]:
    """Two lines: ip_forward, randomize_va_space."""
    vals = [ln.strip() for ln in _lines(text, 2)]
    if len(vals) != 2 or not all(re.match(r"^\d{1,2}$", v) for v in vals):
        return {}
    return {"ip_forward": int(vals[0]), "aslr": int(vals[1])}


def parse_timesync(text: str) -> Dict[str, Any]:
    v = (_lines(text, 1) or [""])[0].strip().lower()
    return {"synchronized": v == "yes"} if v in ("yes", "no") else {}


def parse_nft(text: str) -> Dict[str, Any]:
    n = 0
    for ln in _lines(text, 100000):
        s = ln.strip()
        if not s or s.startswith(("table ", "chain ", "type ", "policy ", "}", "set ", "map ", "elements ",
                                  "flags ", "#")) or s.endswith("{"):
            continue
        n += 1
    return {"rule_count": n}


def parse_iptables_save(text: str) -> Dict[str, Any]:
    return {"rule_count": sum(1 for ln in _lines(text, 100000) if ln.startswith("-A "))}


def parse_ufw(text: str) -> Dict[str, Any]:
    lines = _lines(text, 100000)
    active = any(ln.strip().lower() == "status: active" for ln in lines)
    rules = sum(1 for ln in lines if re.search(r"\b(ALLOW|DENY|REJECT|LIMIT)\b", ln))
    return {"active": active, "rule_count": rules}


def parse_auditctl(text: str) -> Dict[str, Any]:
    return {"rule_count": sum(1 for ln in _lines(text, 100000) if ln.strip() and ln.strip() != "No rules")}


def _raw(text: str) -> Dict[str, Any]:
    return {}


# ---------------------------------------------------------------------------- the allow-list

def _c(cid: str, cmd: str, needs: str, parser: Callable[[str], Dict[str, Any]], *, sudo: bool = False) -> Command:
    cap = OUTPUT_CAP_PACKAGES if cid.startswith("pkg.") else OUTPUT_CAP_DEFAULT
    return Command(cid, cmd, needs, sudo, cap, "cred.cmd." + cid.replace(".", "_"), parser)


_DPKG_FMT = r"'${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n'"
_RPM_FMT = r"'%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n'"
_RPM_FMT_OLD = r"'%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n'"

ALLOWLIST: Dict[str, Command] = {c.id: c for c in (
    _c("os.release", "LC_ALL=C cat /etc/os-release", "any", parse_os_release),
    _c("os.kernel", "LC_ALL=C uname -srm", "any", parse_kernel),
    _c("pkg.detect", "LC_ALL=C sh -c 'command -v dpkg-query; command -v rpm; command -v apk'", "any",
       parse_pkg_detect),
    _c("pkg.dpkg", "LC_ALL=C dpkg-query -W -f=" + _DPKG_FMT, "dpkg", _pkg_parser(parse_dpkg)),
    _c("pkg.rpm", "LC_ALL=C rpm -qa --qf " + _RPM_FMT, "rpm", _pkg_parser(parse_rpm)),
    _c("pkg.rpm_epoch", "LC_ALL=C rpm -qa --qf " + _RPM_FMT_OLD, "rpm", _pkg_parser(parse_rpm)),
    _c("pkg.apk", "LC_ALL=C cat /lib/apk/db/installed", "apk", _pkg_parser(parse_apk)),
    _c("upd.reboot", "LC_ALL=C ls /var/run/reboot-required /run/reboot-required", "ubuntu-debian", parse_reboot),
    _c("upd.apt_auto", "LC_ALL=C cat /etc/apt/apt.conf.d/20auto-upgrades", "dpkg", parse_apt_auto),
    _c("upd.dnf_auto", "LC_ALL=C systemctl is-enabled dnf-automatic.timer", "rpm", parse_dnf_auto),
    _c("cfg.sshd_main", "LC_ALL=C cat /etc/ssh/sshd_config", "any", parse_sshd_config),
    _c("cfg.sshd_dropins", "LC_ALL=C sh -c 'cat /etc/ssh/sshd_config.d/*.conf'", "any", parse_sshd_config),
    _c("cfg.listen", "LC_ALL=C ss -tulnH", "any", parse_ss),
    _c("cfg.passwd", "LC_ALL=C getent passwd", "any", parse_passwd),
    _c("cfg.groups", "LC_ALL=C getent group sudo wheel admin", "any", parse_groups),
    _c("cfg.selinux", "LC_ALL=C getenforce", "any", parse_getenforce),
    _c("cfg.apparmor", "LC_ALL=C cat /sys/module/apparmor/parameters/enabled", "any", parse_apparmor),
    _c("cfg.fw_units", "LC_ALL=C systemctl is-active ufw firewalld nftables", "systemd", parse_fw_units),
    _c("cfg.auditd", "LC_ALL=C systemctl is-active auditd", "systemd", parse_is_active),
    _c("cfg.perms", "LC_ALL=C stat -c '%a %U %G %n' /etc/passwd /etc/shadow /etc/gshadow /etc/ssh/sshd_config",
       "any", parse_perms),
    _c("cfg.sysctl", "LC_ALL=C cat /proc/sys/net/ipv4/ip_forward /proc/sys/kernel/randomize_va_space", "any",
       parse_sysctl),
    _c("cfg.timesync", "LC_ALL=C timedatectl show -p NTPSynchronized --value", "systemd", parse_timesync),
)}

SUDO_ALLOWLIST: Dict[str, Command] = {c.id: c for c in (
    _c("sudo.sshd_t", "sudo -n /usr/sbin/sshd -T", "any", parse_sshd_t, sudo=True),
    _c("sudo.nft", "sudo -n /usr/sbin/nft list ruleset", "any", parse_nft, sudo=True),
    _c("sudo.iptables", "sudo -n /usr/sbin/iptables-save", "any", parse_iptables_save, sudo=True),
    _c("sudo.ufw", "sudo -n /usr/sbin/ufw status verbose", "any", parse_ufw, sudo=True),
    _c("sudo.auditctl", "sudo -n /usr/sbin/auditctl -l", "any", parse_auditctl, sudo=True),
)}

DENYLIST_BINARIES = ("shadow", "find", "journalctl", "less", "more", "vi", "vim", "nano", "ed", "systemctl edit",
                     "su ", "bash -i", "curl", "wget", "nc ", "python", "perl", "tee", "dd ", "rm ", "chmod", "chown")

# Commands run first on every host (their output decides the rest of the plan).
BOOTSTRAP = ("os.release", "os.kernel", "pkg.detect")
_PKG_FOR_FORMAT = {"dpkg": "pkg.dpkg", "rpm": "pkg.rpm", "apk": "pkg.apk"}
_CONFIG_ORDER = ("upd.reboot", "upd.apt_auto", "upd.dnf_auto", "cfg.sshd_dropins", "cfg.sshd_main", "cfg.listen",
                 "cfg.passwd", "cfg.groups", "cfg.selinux", "cfg.apparmor", "cfg.fw_units", "cfg.auditd",
                 "cfg.perms", "cfg.sysctl", "cfg.timesync")


def get(command_id: str, *, sudo_enabled: bool) -> Command:
    """The allow-listed command. KeyError for an unknown id, or a sudo id while sudo is not enabled."""
    if command_id in ALLOWLIST:
        return ALLOWLIST[command_id]
    if command_id in SUDO_ALLOWLIST and sudo_enabled is True:
        return SUDO_ALLOWLIST[command_id]
    raise KeyError(command_id)


def plan(pkg_formats: Set[str], *, sudo_enabled: bool) -> List[str]:
    """Ordered command ids for one host (bootstrap first; ``pkg.rpm_epoch`` is a fallback run only when
    ``pkg.rpm`` fails, so it is not planned)."""
    fmts = set(pkg_formats or ())
    out = list(BOOTSTRAP)
    out += [_PKG_FOR_FORMAT[f] for f in ("dpkg", "rpm", "apk") if f in fmts]
    for cid in _CONFIG_ORDER:
        needs = ALLOWLIST[cid].needs
        if needs in ("any", "systemd"):
            out.append(cid)
        elif needs == "ubuntu-debian" and "dpkg" in fmts:
            out.append(cid)
        elif needs in fmts:
            out.append(cid)
    if sudo_enabled is True:
        out += list(SUDO_ALLOWLIST)
    return out


def sudoers_snippet(user: str) -> str:
    """One sudoers line allowing exactly the sudo subset with exact arguments. A command with no
    arguments gets ``""`` so sudo refuses any argument (sudoers semantics)."""
    if not isinstance(user, str) or not _USER_RE.match(user) or user.startswith("-"):
        raise ValueError("invalid user name")
    cmds = []
    for c in SUDO_ALLOWLIST.values():
        rest = c.cmd[len("sudo -n "):]
        cmds.append(rest if " " in rest else rest + ' ""')
    return f"{user} ALL=(root) NOPASSWD: " + ", ".join(cmds)


# ---------------------------------------------------------------------------- static analysis (tests + self-check)

_META = set(";&|`$()<>\n*?{}[]\\!#~\"")


def unquoted_segments(cmd: str) -> Optional[List[str]]:
    """Text outside single quotes, or None when the single quotes are unbalanced."""
    out: List[str] = []
    buf = ""
    inq = False
    for ch in cmd:
        if ch == "'":
            if not inq:
                out.append(buf)
                buf = ""
            inq = not inq
            continue
        if not inq:
            buf += ch
    if inq:
        return None
    out.append(buf)
    return out


def _programs(cmd: str) -> List[str]:
    """Program names a command string runs: the first word after env assignments / ``sudo -n``, plus the
    first word of each ``;`` segment of an ``sh -c '...'`` script."""
    toks = cmd.split()
    while toks and re.match(r"^[A-Z_]+=\S*$", toks[0]):
        toks = toks[1:]
    if toks[:2] == ["sudo", "-n"]:
        toks = toks[2:]
    progs = [toks[0]] if toks else []
    m = re.search(r"\bsh -c '([^']*)'", cmd)
    if m:
        for seg in m.group(1).split(";"):
            w = seg.split()
            if w:
                progs.append(w[0])
    return [p.rsplit("/", 1)[-1] for p in progs]


def command_problems(c: Command) -> List[str]:
    """Static safety analysis of one allow-list entry ([] = ok)."""
    probs: List[str] = []
    cmd = c.cmd
    segs = unquoted_segments(cmd)
    if segs is None:
        return ["unbalanced single quotes"]
    for seg in segs:
        bad = sorted(set(seg) & _META)
        if bad:
            probs.append(f"shell metacharacters outside single quotes: {''.join(bad)}")
    if "{ip}" in cmd or "%s" in cmd or "{}" in cmd or re.search(r"\{[a-z_]+\}", cmd.replace("${", "$[")
                                                                .replace("%{", "%[")):
        probs.append("placeholder found")
    if c.sudo:
        if not re.match(r"^sudo -n /[a-z/._-]+( |$)", cmd):
            probs.append("sudo command must start with 'sudo -n /<absolute path>'")
        sudo_flags = cmd.split()[1:2]
        if sudo_flags != ["-n"] or any(t in ("-S", "-s", "-i", "-e", "-E") for t in cmd.split()[:3]):
            probs.append("sudo must use exactly '-n' (no -S, -s, -i, -e)")
    elif not cmd.startswith("LC_ALL=C "):
        probs.append("command must start with 'LC_ALL=C '")
    progs = _programs(cmd)
    for d in DENYLIST_BINARIES:
        word = d.strip()
        if " " in word:
            if word in cmd:
                probs.append(f"denylisted: {word}")
        elif word == "shadow":
            if "shadow" in cmd and progs[:1] != ["stat"]:
                probs.append("denylisted: shadow file content")
        elif word in progs:
            probs.append(f"denylisted binary: {word}")
    return probs


__all__ = ["Command", "ALLOWLIST", "SUDO_ALLOWLIST", "DENYLIST_BINARIES", "BOOTSTRAP", "get", "plan",
           "sudoers_snippet", "parse_os_release", "parse_dpkg", "parse_rpm", "parse_apk", "osv_ecosystem",
           "command_problems", "unquoted_segments", "SSHD_DEFAULTS", "LEGACY_SERVICES"]
