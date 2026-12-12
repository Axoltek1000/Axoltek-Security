# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Read-only WinRM probes and strict parsers for credentialed Windows depth (contract 2.6, 3.2, 3.4.2).

Three CONSTANT PowerShell scriptblocks are run per host by ``patch/remote_patch``'s env-only executor
(``probe_id`` picks one; nothing from the target or the operator is ever interpolated into them):

  * ``patch``      OS caption/build, last hotfix, pending Windows Update count (the original probe).
  * ``inventory``  CurrentVersion facts (ProductName, DisplayVersion, CurrentBuild, UBR, EditionID,
                   InstallationType), processor architecture, DC role, Uninstall keys (HKLM 64-bit,
                   HKLM 32-bit, and HKEY_USERS hives that are already loaded) and Get-HotFix ids.
  * ``config``     security configuration facts for the hardening rules (Defender, BitLocker, SMBv1,
                   SMB signing, LLMNR, firewall, LAPS, RDP/NLA, PowerShell logging and the v2 engine,
                   local administrators (skipped on domain controllers), LSA protection, NTLM level,
                   WDigest, UAC, Spooler / W32Time services, Security log size, update settings).

Safety [OD-13]: probes only read. ``FORBIDDEN_TOKENS`` (write cmdlets, ``Win32_Product`` - whose
enumeration triggers MSI self-repair on the target -, TrustedHosts / CredSSP / Basic / unencrypted) are
asserted absent by a static test. Every probe starts with ``$ErrorActionPreference='SilentlyContinue'``
and each config item is wrapped in try/catch: a failure yields null, which means "not evaluated".

Parsers are strict: unknown keys are ignored, every value is type-checked, strings are whitelisted and
capped, enumerations are closed sets, and only the fact keys of contract 3.4.1 / 3.4.2 are ever emitted.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Optional, Tuple

from axoltek.patch.collector_evidence import sanitize_value

# --------------------------------------------------------------------------------------------- probes

# The original patch probe (moved here unchanged from remote_patch._REMOTE_READONLY_PS).
_PATCH_PS = r"""
$ErrorActionPreference='SilentlyContinue'
$os = Get-CimInstance Win32_OperatingSystem
$hf = Get-HotFix | Sort-Object InstalledOn -Descending
$last = $hf | Select-Object -First 1
$pending = $null
try {
  $s = New-Object -ComObject Microsoft.Update.Session
  $sr = $s.CreateUpdateSearcher().Search("IsInstalled=0 and Type='Software'")
  $pending = $sr.Updates.Count
} catch { $pending = $null }
[pscustomobject]@{
  osCaption   = $os.Caption
  osVersion   = $os.Version
  osBuild     = $os.BuildNumber
  hotfixCount = @($hf).Count
  lastHotfix  = $(if ($last) { $last.HotFixID } else { '' })
  lastInstalledOn = $(if ($last -and $last.InstalledOn) { $last.InstalledOn.ToString('yyyy-MM-dd') } else { '' })
  pendingUpdates = $pending
} | ConvertTo-Json -Compress
"""

_INVENTORY_PS = r"""
$ErrorActionPreference='SilentlyContinue'
$cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$role = $null
try { $role = [int](Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).DomainRole } catch { $role = $null }
$dv = $cv.DisplayVersion
if (-not $dv) { $dv = $cv.ReleaseId }
$cap = 3000
$apps = New-Object System.Collections.ArrayList
$truncated = $false
$roots = @(
  ,@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'hklm64')
)
$roots += ,@('HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'hklm32')
foreach ($u in @(Get-ChildItem -Path 'Registry::HKEY_USERS')) {
  if ($u.PSChildName -match '^S-1-5-21-[0-9-]+$') {
    $roots += ,@(('Registry::HKEY_USERS\' + $u.PSChildName + '\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'), 'hkcu')
  }
}
foreach ($r in $roots) {
  if ($truncated) { break }
  foreach ($k in @(Get-ItemProperty -Path $r[0])) {
    if (-not $k.DisplayName) { continue }
    if ($k.SystemComponent -eq 1) { continue }
    if ($k.ParentKeyName) { continue }
    if ($apps.Count -ge $cap) { $truncated = $true; break }
    [void]$apps.Add([pscustomobject]@{ n = [string]$k.DisplayName; v = [string]$k.DisplayVersion; p = [string]$k.Publisher; o = $r[1] })
  }
}
$collected = ($null -ne $apps)
$hf = @(Get-HotFix | Select-Object -ExpandProperty HotFixID | Select-Object -First 500)
[pscustomobject]@{
  os = [pscustomobject]@{
    productName = [string]$cv.ProductName
    displayVersion = [string]$dv
    currentBuild = [string]$cv.CurrentBuild
    ubr = $cv.UBR
    editionId = [string]$cv.EditionID
    installationType = [string]$cv.InstallationType
    arch = [string]$env:PROCESSOR_ARCHITECTURE
    domainRole = $role
    hostname = [string]$env:COMPUTERNAME
  }
  apps = @($apps)
  appsTruncated = $truncated
  appsCollected = $collected
  hotfixes = $hf
} | ConvertTo-Json -Compress -Depth 4
"""

_CONFIG_PS = r"""
$ErrorActionPreference='SilentlyContinue'
$o = [ordered]@{}
$rv = { param($p, $n) try { (Get-ItemProperty -Path $p -Name $n -ErrorAction Stop).$n } catch { $null } }
$cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$o.currentBuild = & $rv $cv 'CurrentBuild'
$o.ubr = & $rv $cv 'UBR'
$o.installationType = & $rv $cv 'InstallationType'
$o.domainRole = $null
try { $o.domainRole = [int](Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).DomainRole } catch { }
try {
  $mp = Get-MpComputerStatus -ErrorAction Stop
  $o.mpRealtime = $mp.RealTimeProtectionEnabled
  $o.mpSigAge = $mp.AntivirusSignatureAge
  $o.mpTamper = $mp.IsTamperProtected
  $o.mpService = $mp.AMServiceEnabled
} catch { }
try {
  $pref = Get-MpPreference -ErrorAction Stop
  $o.asrBlockCount = @($pref.AttackSurfaceReductionRules_Actions | Where-Object { $_ -eq 1 }).Count
} catch { }
try {
  $sd = $env:SystemDrive
  $vol = Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -ErrorAction Stop | Where-Object { $_.DriveLetter -eq $sd } | Select-Object -First 1
  if ($vol) { $o.blProtection = [int]$vol.ProtectionStatus }
} catch { }
$lsp = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
$o.smb1Server = & $rv $lsp 'SMB1'
$o.smbSignRequired = & $rv $lsp 'RequireSecuritySignature'
$o.mrxsmb10Present = Test-Path -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10'
$o.mrxsmb10Start = & $rv 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start'
$o.llmnrMulticast = & $rv 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
try {
  $o.fw = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object {
    [pscustomobject]@{ name = [string]$_.Name; enabled = [string]$_.Enabled; inbound = [string]$_.DefaultInboundAction } })
} catch { }
$o.lapsBackup = & $rv 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS' 'BackupDirectory'
if ($null -eq $o.lapsBackup) { $o.lapsBackup = & $rv 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS' 'BackupDirectory' }
$o.lapsLegacy = & $rv 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' 'AdmPwdEnabled'
$ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$o.rdpDeny = & $rv $ts 'fDenyTSConnections'
$o.rdpNla = & $rv ($ts + '\WinStations\RDP-Tcp') 'UserAuthentication'
$psp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
$o.psSbl = & $rv ($psp + '\ScriptBlockLogging') 'EnableScriptBlockLogging'
$o.psMod = & $rv ($psp + '\ModuleLogging') 'EnableModuleLogging'
$o.psTrans = & $rv ($psp + '\Transcription') 'EnableTranscripting'
$o.psV2Version = & $rv 'HKLM:\SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine' 'PowerShellVersion'
if ($null -ne $o.domainRole -and $o.domainRole -lt 4) {
  try {
    $m = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)
    $o.laCount = $m.Count
    $o.laMembers = @($m | Select-Object -First 100 | ForEach-Object {
      $sid = [string]$_.SID
      [pscustomobject]@{ n = [string]$_.Name; rid500 = $sid.EndsWith('-500'); da = $sid.EndsWith('-512') } })
  } catch { }
}
$lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$o.runAsPPL = & $rv $lsa 'RunAsPPL'
$o.lmCompat = & $rv $lsa 'LmCompatibilityLevel'
$o.wdigest = & $rv ($lsa + '\WDigest') 'UseLogonCredential'
$o.enableLua = & $rv 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
try { $o.spooler = [string](Get-Service -Name 'Spooler' -ErrorAction Stop).Status } catch { }
try { $o.w32time = [string](Get-Service -Name 'W32Time' -ErrorAction Stop).Status } catch { }
$o.secLogMax = & $rv 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Security' 'MaxSize'
$o.rebootRequired = Test-Path -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
$o.noAutoUpdate = & $rv 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate'
[pscustomobject]$o | ConvertTo-Json -Compress -Depth 4
"""

PROBES: Dict[str, str] = {"patch": _PATCH_PS, "inventory": _INVENTORY_PS, "config": _CONFIG_PS}
PROBE_IDS = ("patch", "inventory", "config")
FORBIDDEN_TOKENS = ("Win32_Product", "Set-", "New-Item", "Remove-", "Invoke-WebRequest", "Invoke-RestMethod",
                    "Start-Process", "Install-", "Enable-", "Disable-", "TrustedHosts", "CredSSP",
                    "Set-Item", "-Authentication Basic", "AllowUnencrypted")
INVENTORY_CAP = 3000
HOTFIX_CAP = 500
LOCAL_ADMIN_CAP = 100

_PROBE_SHA = {k: hashlib.sha256(v.encode("utf-8")).hexdigest() for k, v in PROBES.items()}


def probe_script(probe_id: str) -> str:
    """The constant scriptblock text for ``probe_id`` (KeyError on an unknown id)."""
    return PROBES[probe_id]


def probe_sha256(probe_id: str) -> str:
    return _PROBE_SHA[probe_id]


# --------------------------------------------------------------------------------------------- helpers

_HOTFIX_RE = re.compile(r"^KB\d{6,8}$")
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}$")
_DISPLAY_VERSION_RE = re.compile(r"^[0-9]{2}H[12]$|^[0-9]{4}$")
_EDITION_RE = re.compile(r"^[A-Za-z0-9]{1,40}$")
_PRODUCT_RE = re.compile(r"^[A-Za-z0-9 .()+-]{1,80}$")
_ADMIN_NAME_RE = re.compile(r"^[A-Za-z0-9 ._@$\\-]{1,128}$")
_ORIGINS = ("hklm64", "hklm32", "hkcu")
_ARCH = {"AMD64": "x64", "X86": "x86", "ARM64": "arm64", "IA64": "ia64"}
_INSTALL_TYPES = ("Client", "Server", "Server Core")
_INT_MAX = 10 ** 9


def _int(v: Any, lo: int = 0, hi: int = _INT_MAX) -> Optional[int]:
    """Strict int: real ints (not bools) or digit-only strings, within [lo, hi]; else None."""
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        n = v
    elif isinstance(v, str) and re.fullmatch(r"\d{1,10}", v.strip() or "x"):
        n = int(v.strip())
    else:
        return None
    return n if lo <= n <= hi else None


def _bool(v: Any) -> Optional[bool]:
    """Strict bool: JSON true/false only."""
    return v if isinstance(v, bool) else None


def _str_in(v: Any, allowed: Tuple[str, ...]) -> Optional[str]:
    return v if isinstance(v, str) and v in allowed else None


def windows_product_family(current_build: int, product_name: str, installation_type: str) -> str:
    """Marketing family from the build. ProductName still says "Windows 10" on Windows 11, so the build
    decides for clients (>= 22000 -> "Windows 11"). Servers use the year in ProductName, else the build."""
    build = _int(current_build) or 0
    itype = str(installation_type or "")
    name = str(product_name or "")
    if itype.startswith("Server") or "Server" in name:
        m = re.search(r"Windows Server (\d{4}(?: R2)?)", name)
        if m:
            return f"Windows Server {m.group(1)}"
        for b, year in ((26100, "2025"), (20348, "2022"), (17763, "2019"), (14393, "2016"),
                        (9600, "2012 R2"), (9200, "2012")):
            if build >= b:
                return f"Windows Server {year}"
        return "Windows Server"
    if build >= 22000:
        return "Windows 11"
    if build >= 10240:
        return "Windows 10"
    if build >= 9600:
        return "Windows 8.1"
    if build >= 9200:
        return "Windows 8"
    if build >= 7600:
        return "Windows 7"
    return "Windows"


def _version_id(build: Optional[int]) -> Optional[str]:
    """NT version string for a build: 10.0.<build> from Windows 10 / Server 2016 on, 6.x before."""
    if not build:
        return None
    for b, nt in ((10240, "10.0"), (9600, "6.3"), (9200, "6.2"), (7600, "6.1"), (6000, "6.0")):
        if build >= b:
            return f"{nt}.{build}"
    return None


def _parse_os(raw_os: Any) -> Tuple[Dict[str, Any], Optional[str]]:
    o = raw_os if isinstance(raw_os, dict) else {}
    build = _int(o.get("currentBuild"), 1, 99999)
    ubr = _int(o.get("ubr"), 0, 999999)
    itype = _str_in(o.get("installationType"), _INSTALL_TYPES)
    pname = o.get("productName")
    pname = pname.strip() if isinstance(pname, str) and _PRODUCT_RE.match(pname.strip() or "x") else None
    dver = o.get("displayVersion")
    dver = dver if isinstance(dver, str) and _DISPLAY_VERSION_RE.match(dver) else None
    edition = o.get("editionId")
    edition = edition if isinstance(edition, str) and _EDITION_RE.match(edition) else None
    arch = _ARCH.get(str(o.get("arch") or "").upper()) if isinstance(o.get("arch"), str) else None
    role = _int(o.get("domainRole"), 0, 5)
    host = o.get("hostname")
    host = host if isinstance(host, str) and _HOSTNAME_RE.match(host) else None
    win = {
        "product_name": pname,
        "product_family": windows_product_family(build or 0, pname or "", itype or "") if build else None,
        "display_version": dver,
        "current_build": build,
        "ubr": ubr,
        "edition_id": edition,
        "installation_type": itype,
        "arch": arch,
        "is_dc": (role >= 4) if role is not None else None,
    }
    os_entry = {"family": "windows", "id": "windows", "version_id": _version_id(build),
                "codename": None, "osv_ecosystem": None, "pkg_format": "msi", "kernel_running": None,
                "win": win}
    return os_entry, host


def parse_inventory(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Raw inventory probe JSON -> software-inventory host entry fragment (contract 3.2):
    ``{"os", "hostname", "packages", "hotfixes", "rejected", "truncated"}``. Packages whose name or version
    fail ``sanitize_value`` (or carry an unknown origin) are dropped and counted in ``rejected``; at most
    ``INVENTORY_CAP`` packages and ``HOTFIX_CAP`` hotfixes (``^KB\\d{6,8}$``) are kept."""
    raw = raw if isinstance(raw, dict) else {}
    os_entry, hostname = _parse_os(raw.get("os"))
    apps = raw.get("apps")
    if isinstance(apps, dict):          # ConvertTo-Json collapses a one-element array to an object
        apps = [apps]
    apps = apps if isinstance(apps, list) else []
    truncated = raw.get("appsTruncated") is True
    packages: List[Dict[str, Any]] = []
    seen = set()
    rejected = 0
    for a in apps:
        if len(packages) >= INVENTORY_CAP:
            truncated = True
            break
        if not isinstance(a, dict):
            rejected += 1
            continue
        name = sanitize_value(a.get("n"), 128) if isinstance(a.get("n"), str) else None
        origin = _str_in(a.get("o"), _ORIGINS)
        v = a.get("v")
        if v is None or (isinstance(v, str) and not v.strip()):
            version = None
            bad_version = False
        else:
            version = sanitize_value(v, 64) if isinstance(v, str) else None
            bad_version = version is None
        if name is None or origin is None or bad_version:
            rejected += 1
            continue
        pub = a.get("p")
        publisher = sanitize_value(pub, 128) if isinstance(pub, str) and pub.strip() else None
        key = (name, version, origin)
        if key in seen:
            continue
        seen.add(key)
        packages.append({"name": name, "source_name": None, "version": version, "source_version": None,
                         "arch": None, "epoch": None, "release": None, "origin": origin, "publisher": publisher})
    hf_raw = raw.get("hotfixes")
    if isinstance(hf_raw, str):
        hf_raw = [hf_raw]
    hotfixes: List[str] = []
    for h in hf_raw if isinstance(hf_raw, list) else []:
        if isinstance(h, str) and _HOTFIX_RE.match(h.strip().upper()) and h.strip().upper() not in hotfixes:
            hotfixes.append(h.strip().upper())
            if len(hotfixes) >= HOTFIX_CAP:
                break
    return {"os": os_entry, "hostname": hostname, "packages": packages, "hotfixes": hotfixes,
            "rejected": rejected, "truncated": truncated}


# Every key parse_config may emit (contract 3.4.1 common + 3.4.2 Windows). A test asserts the parser
# never emits anything else.
WINDOWS_FACT_KEYS = (
    "os.family", "updates.rebootRequired", "updates.autoEnabled",
    "os.installation_type", "os.is_dc", "os.build", "os.ubr",
    "defender.realtime", "defender.sigAgeDays", "defender.tamperProtected", "defender.serviceEnabled",
    "defender.asrBlockRuleCount", "bitlocker.osVolumeProtected",
    "smb1.serverEnabled", "smb1.clientEnabled", "smb.serverSigningRequired", "llmnr.disabled",
    "firewall.domain.enabled", "firewall.private.enabled", "firewall.public.enabled",
    "firewall.domain.inboundBlock", "firewall.private.inboundBlock", "firewall.public.inboundBlock",
    "laps.mode", "rdp.enabled", "rdp.nla",
    "ps.scriptBlockLogging", "ps.moduleLogging", "ps.transcription", "ps.v2Present",
    "localAdmins.count", "localAdmins.nonDefaultCount", "localAdmins.nonDefault",
    "lsa.runAsPPL", "lsa.lmCompatibilityLevel", "wdigest.useLogonCredential", "uac.enabled",
    "spooler.running", "time.serviceRunning", "eventlog.securityMaxSizeKB",
)

_SERVICE_STATES = ("Running", "Stopped", "StartPending", "StopPending", "ContinuePending", "PausePending",
                   "Paused")


def parse_config(raw: Dict[str, Any], inventory_os: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Raw config probe JSON -> ``{"facts": {...}, "not_collected": [...]}`` using only the fact keys of
    contract 3.4.1 / 3.4.2. A key that could not be read is absent from ``facts`` and listed in
    ``not_collected`` (absent means "not evaluated", never "fail"). ``inventory_os`` (the parsed inventory
    ``os`` dict) fills OS facts the config probe could not read."""
    raw = raw if isinstance(raw, dict) else {}
    facts: Dict[str, Any] = {"os.family": "windows"}
    # The probe always emits these two Test-Path booleans. Without them the output is not a config probe
    # result, and "value absent = OS default" must not be applied to it: nothing is evaluated.
    if not isinstance(raw.get("rebootRequired"), bool) and not isinstance(raw.get("mrxsmb10Present"), bool):
        return {"facts": facts, "not_collected": sorted(k for k in WINDOWS_FACT_KEYS if k != "os.family")}
    missing: List[str] = []
    inv_win = (inventory_os or {}).get("win") if isinstance(inventory_os, dict) else None
    inv_win = inv_win if isinstance(inv_win, dict) else {}

    def put(key: str, value: Any) -> None:
        if value is None:
            missing.append(key)
        else:
            facts[key] = value

    def reg_int(name: str, lo: int = 0, hi: int = 0xFFFFFFFF) -> Optional[int]:
        return _int(raw.get(name), lo, hi)

    # ---- OS
    build = reg_int("currentBuild", 1, 99999)
    if build is None:
        build = _int(inv_win.get("current_build"), 1, 99999)
    ubr = reg_int("ubr", 0, 999999)
    if ubr is None:
        ubr = _int(inv_win.get("ubr"), 0, 999999)
    itype = _str_in(raw.get("installationType"), _INSTALL_TYPES) or _str_in(inv_win.get("installation_type"),
                                                                           _INSTALL_TYPES)
    role = reg_int("domainRole", 0, 5)
    is_dc = (role >= 4) if role is not None else (inv_win.get("is_dc") if isinstance(inv_win.get("is_dc"), bool)
                                                   else None)
    put("os.installation_type", itype)
    put("os.is_dc", is_dc)
    put("os.build", build)
    put("os.ubr", ubr)

    # ---- updates
    put("updates.rebootRequired", _bool(raw.get("rebootRequired")))
    nau = raw.get("noAutoUpdate")
    put("updates.autoEnabled", True if nau is None else (None if reg_int("noAutoUpdate") is None
                                                         else reg_int("noAutoUpdate") != 1))

    # ---- Defender
    put("defender.realtime", _bool(raw.get("mpRealtime")))
    put("defender.sigAgeDays", _int(raw.get("mpSigAge"), 0, 100000))
    put("defender.tamperProtected", _bool(raw.get("mpTamper")))
    put("defender.serviceEnabled", _bool(raw.get("mpService")))
    put("defender.asrBlockRuleCount", _int(raw.get("asrBlockCount"), 0, 1000))

    # ---- BitLocker (ProtectionStatus 0 off, 1 on, 2 unknown)
    bl = _int(raw.get("blProtection"), 0, 2)
    put("bitlocker.osVolumeProtected", None if bl is None or bl == 2 else bl == 1)

    # ---- SMB
    smb1 = reg_int("smb1Server")
    put("smb1.serverEnabled", None if smb1 is None else smb1 != 0)   # absent: OS-dependent default -> missing
    present = _bool(raw.get("mrxsmb10Present"))
    start = reg_int("mrxsmb10Start", 0, 4)
    if present is False:
        put("smb1.clientEnabled", False)                             # SMB1 client driver not installed
    else:
        put("smb1.clientEnabled", None if start is None else start != 4)
    sig = reg_int("smbSignRequired")
    put("smb.serverSigningRequired", None if sig is None else sig == 1)

    # ---- LLMNR (policy absent = LLMNR on)
    mc = raw.get("llmnrMulticast")
    put("llmnr.disabled", False if mc is None else (None if reg_int("llmnrMulticast") is None
                                                    else reg_int("llmnrMulticast") == 0))

    # ---- Firewall (ActiveStore; NotConfigured inbound action = Block, the OS default)
    fw = raw.get("fw")
    if isinstance(fw, dict):
        fw = [fw]
    profiles: Dict[str, Dict[str, Any]] = {}
    for p in fw if isinstance(fw, list) else []:
        if isinstance(p, dict) and isinstance(p.get("name"), str) and p["name"].lower() in ("domain", "private",
                                                                                            "public"):
            profiles[p["name"].lower()] = p
    for prof in ("domain", "private", "public"):
        p = profiles.get(prof, {})
        en = {"True": True, "False": False}.get(p.get("enabled")) if isinstance(p.get("enabled"), str) else None
        ib = p.get("inbound")
        ib = {"Block": True, "NotConfigured": True, "Allow": False}.get(ib) if isinstance(ib, str) else None
        put(f"firewall.{prof}.enabled", en)
        put(f"firewall.{prof}.inboundBlock", ib)

    # ---- LAPS
    backup = reg_int("lapsBackup", 0, 2)
    legacy = reg_int("lapsLegacy")
    put("laps.mode", "windows" if backup in (1, 2) else ("legacy" if legacy == 1 else "none"))

    # ---- RDP
    deny = reg_int("rdpDeny", 0, 1)
    put("rdp.enabled", None if deny is None else deny == 0)
    nla = reg_int("rdpNla")
    put("rdp.nla", None if nla is None else nla == 1)

    # ---- PowerShell (policy absent = off)
    for key, name in (("ps.scriptBlockLogging", "psSbl"), ("ps.moduleLogging", "psMod"),
                      ("ps.transcription", "psTrans")):
        v = raw.get(name)
        put(key, False if v is None else (None if reg_int(name) is None else reg_int(name) == 1))
    v2 = raw.get("psV2Version")
    put("ps.v2Present", False if v2 is None else (v2.strip().startswith("2") if isinstance(v2, str)
                                                  and re.fullmatch(r"[0-9.]{1,20}", v2.strip() or "x") else None))

    # ---- Local administrators (never on domain controllers: the key is simply absent there)
    if is_dc is not True:
        count = _int(raw.get("laCount"), 0, 100000)
        members = raw.get("laMembers")
        if isinstance(members, dict):
            members = [members]
        if count is None or not isinstance(members, list):
            missing.extend(["localAdmins.count", "localAdmins.nonDefaultCount", "localAdmins.nonDefault"])
        else:
            facts["localAdmins.count"] = count
            non_default: List[str] = []
            nd_count = 0
            for m in members[:LOCAL_ADMIN_CAP]:
                if not isinstance(m, dict) or m.get("rid500") is True or m.get("da") is True:
                    continue
                nd_count += 1
                n = m.get("n")
                if isinstance(n, str) and _ADMIN_NAME_RE.match(n.strip() or "["):
                    non_default.append(n.strip())
            if count > len(members[:LOCAL_ADMIN_CAP]):
                nd_count += count - len(members[:LOCAL_ADMIN_CAP])   # beyond the cap: counted, not named
            facts["localAdmins.nonDefaultCount"] = nd_count
            facts["localAdmins.nonDefault"] = non_default[:LOCAL_ADMIN_CAP]

    # ---- LSA / credentials
    ppl = reg_int("runAsPPL")
    if ppl is None:
        # Absent: off on older builds; newer builds can enable LSA protection without the value -> unknown.
        put("lsa.runAsPPL", False if (build is not None and build < 22621) else None)
    else:
        put("lsa.runAsPPL", ppl in (1, 2))
    lm = raw.get("lmCompat")
    put("lsa.lmCompatibilityLevel", 3 if lm is None else reg_int("lmCompat", 0, 5))
    wd = reg_int("wdigest")
    if wd is None:
        put("wdigest.useLogonCredential", False if (raw.get("wdigest") is None and build is not None
                                                    and build >= 9600) else None)
    else:
        put("wdigest.useLogonCredential", wd == 1)
    lua = reg_int("enableLua")
    put("uac.enabled", None if lua is None else lua == 1)

    # ---- services, logs
    sp = _str_in(raw.get("spooler"), _SERVICE_STATES)
    put("spooler.running", None if sp is None else sp == "Running")
    wt = _str_in(raw.get("w32time"), _SERVICE_STATES)
    put("time.serviceRunning", None if wt is None else wt == "Running")
    mx = reg_int("secLogMax")
    put("eventlog.securityMaxSizeKB", None if mx is None else mx // 1024)

    facts = {k: v for k, v in facts.items() if k in WINDOWS_FACT_KEYS}
    not_collected = sorted({k for k in missing if k in WINDOWS_FACT_KEYS and k not in facts})
    return {"facts": facts, "not_collected": not_collected}


__all__ = ["PROBES", "PROBE_IDS", "FORBIDDEN_TOKENS", "INVENTORY_CAP", "HOTFIX_CAP", "LOCAL_ADMIN_CAP",
           "WINDOWS_FACT_KEYS", "probe_script", "probe_sha256", "parse_inventory", "parse_config",
           "windows_product_family"]
