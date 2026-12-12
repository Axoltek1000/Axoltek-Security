# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Copyable commands for preparing a Windows computer that is not on a domain (workgroup) for Axoltek's
credentialed checks over encrypted WinRM HTTPS (port 5986), and for undoing that preparation afterwards.

GUI-GENERATED step: these commands run on OTHER computers, so Axoltek never runs them itself and never sends
them anywhere. The app fills in the addresses and the computer name the user typed (strictly validated, so
nothing typed can change the commands) and shows them with Copy buttons. The user guide shows the same commands
with sample values (docs/user/<lang>/credentialed-collection.md, section step2-workgroup); a test keeps the two
identical. Nothing here touches TrustedHosts, CredSSP or Basic authentication, and certificate checks stay on.
"""
from __future__ import annotations

import ipaddress
import re

# Sample values used in the user guide; render() replaces exactly these tokens.
SAMPLE_TARGET = "192.0.2.14"
SAMPLE_SCANNER = "192.0.2.50"
SAMPLE_NAME = "PC-NAME"
SAMPLE_THUMBPRINT = "THUMBPRINT"
_THUMB_TOKEN = "Root\\" + SAMPLE_THUMBPRINT   # only the Remove-Item path, never the comment above it

_IPV4_TEXT_RE = re.compile(r"^[0-9]{1,3}(?:\.[0-9]{1,3}){3}$")   # digits and dots only: nothing else can reach the commands
_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,13}[A-Za-z0-9])?$")
_THUMB_RE = re.compile(r"^[0-9A-Fa-f]{40}$")
_TOKENS = re.compile("|".join(re.escape(x) for x in (SAMPLE_TARGET, SAMPLE_SCANNER, SAMPLE_NAME, _THUMB_TOKEN)))

# 1. On each computer to be checked (PowerShell, Run as administrator).
SETUP_TARGET = r"""# Write down how remote management is set up now, so the clean-up can put it back
$svc = Get-Service WinRM
$state = [ordered]@{
  StartType = [string]$svc.StartType
  Running   = ($svc.Status -eq "Running")
  Listeners = @(Get-ChildItem WSMan:\localhost\Listener -ErrorAction SilentlyContinue | ForEach-Object { $_.Keys -join ";" })
  HttpRules = @(Get-NetFirewallRule -Name "WINRM-HTTP-In-TCP*" -ErrorAction SilentlyContinue |
                Where-Object Enabled -eq "True" | ForEach-Object Name)
}

# Standard scanning account (not an administrator), member of Remote Management Users (S-1-5-32-580)
$pw = Read-Host -AsSecureString "Password for the scanning account"
New-LocalUser -Name "axoltek-scan" -Password $pw -Description "Axoltek read-only scan account"
Add-LocalGroupMember -SID "S-1-5-32-580" -Member "axoltek-scan"
Remove-Variable pw

# Turn on Windows Remote Management, then put remote UAC back exactly as it was
$uac = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
$uacBefore = (Get-ItemProperty -Path $uac -Name LocalAccountTokenFilterPolicy -ErrorAction SilentlyContinue).LocalAccountTokenFilterPolicy
Enable-PSRemoting -SkipNetworkProfileCheck -Force
if ($null -eq $uacBefore) { Remove-ItemProperty -Path $uac -Name LocalAccountTokenFilterPolicy -ErrorAction SilentlyContinue }
else { Set-ItemProperty -Path $uac -Name LocalAccountTokenFilterPolicy -Value $uacBefore }

# Certificate that names this computer's address and name; it can only identify this server
# (not a certificate authority, server authentication only), its private key cannot be exported
$cert = New-SelfSignedCertificate -CertStoreLocation Cert:\LocalMachine\My -Subject "CN=PC-NAME" `
  -TextExtension @("2.5.29.17={text}IPAddress=192.0.2.14&DNS=PC-NAME",
                   "2.5.29.19={critical}{text}ca=false",
                   "2.5.29.37={text}1.3.6.1.5.5.7.3.1") `
  -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddDays(30)
New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $cert.Thumbprint -Force

# No unencrypted listener (skip this if something else on this computer uses it), and switch off
# the built-in unencrypted remote management firewall rules that were not on before
Get-ChildItem WSMan:\localhost\Listener | Where-Object { $_.Keys -contains "Transport=HTTP" } |
  Remove-Item -Recurse -Force
Get-NetFirewallRule -Name "WINRM-HTTP-In-TCP*" -ErrorAction SilentlyContinue |
  Where-Object Name -notin $state.HttpRules | Disable-NetFirewallRule

# Port 5986 from the computer that runs Axoltek only
New-NetFirewallRule -DisplayName "Axoltek WinRM HTTPS" -Direction Inbound -Protocol TCP -LocalPort 5986 `
  -RemoteAddress 192.0.2.50 -Action Allow

# Save the earlier state and this certificate's thumbprint for the clean-up
$state.Thumbprint = $cert.Thumbprint
[pscustomobject]$state | Export-Clixml "$env:ProgramData\axoltek-winrm-before.xml"

# Public certificate only (no private key) for the computer that runs Axoltek; write down the thumbprint
Export-Certificate -Cert $cert -FilePath "$env:PUBLIC\PC-NAME-winrm.cer"
$cert.Thumbprint
"""

# 2. On the computer that runs Axoltek (normal PowerShell): trust that one certificate for this user only.
TRUST_LOCAL = r"""Import-Certificate -FilePath "$env:USERPROFILE\Downloads\PC-NAME-winrm.cer" -CertStoreLocation Cert:\CurrentUser\Root
"""

# 3a. Clean-up on the checked computer (PowerShell, Run as administrator).
CLEANUP_TARGET = r"""# On the checked computer (PowerShell as administrator)
$saved = "$env:ProgramData\axoltek-winrm-before.xml"
$state = Import-Clixml $saved
# Only the HTTPS listener and the certificate that the setup made (found by the saved thumbprint)
Get-WSManInstance -ResourceURI winrm/config/listener -Enumerate |
  Where-Object { $_.CertificateThumbprint -eq $state.Thumbprint } |
  ForEach-Object { Remove-WSManInstance -ResourceURI winrm/config/listener -SelectorSet @{ Address = $_.Address; Transport = $_.Transport } }
Remove-Item "Cert:\LocalMachine\My\$($state.Thumbprint)"
Remove-NetFirewallRule -DisplayName "Axoltek WinRM HTTPS"
Remove-Item "$env:PUBLIC\PC-NAME-winrm.cer"
Remove-LocalUser -Name "axoltek-scan"

# Put remote management back as it was before the setup
if ($state.Listeners -match "Transport=HTTP(;|$)") {
  # It was in use with an unencrypted listener: put that listener back
  New-Item -Path WSMan:\localhost\Listener -Transport HTTP -Address * -Force
}
if (-not ($state.Running -and $state.Listeners)) {
  # It was off: switch it off again
  Disable-PSRemoting -Force
  Get-NetFirewallRule -Name "WINRM-HTTP-In-TCP*" -ErrorAction SilentlyContinue |
    Where-Object Name -notin $state.HttpRules | Disable-NetFirewallRule
  Stop-Service WinRM
  Set-Service WinRM -StartupType $state.StartType
}
Remove-Item $saved

"""

# 3b. Clean-up on the computer that runs Axoltek (normal PowerShell).
CLEANUP_LOCAL = r"""# On the computer that runs Axoltek (normal PowerShell): replace THUMBPRINT with the thumbprint you wrote down
Remove-Item Cert:\CurrentUser\Root\THUMBPRINT
Remove-Item "$env:USERPROFILE\Downloads\PC-NAME-winrm.cer"
"""

BLOCKS = ("setupTarget", "trustLocal", "cleanupTarget", "cleanupLocal")


class PrepInputError(ValueError):
    """A value that cannot be put into the commands safely. ``field`` names the input."""

    def __init__(self, field: str):
        super().__init__(field)
        self.field = field


def _ip(value: str, field: str) -> str:
    """IPv4 only (the scope rules are IPv4-only). ip_address() would accept an IPv6 zone id such as
    'fe80::1%$(...)' and str() returns it unchanged, so the text itself is checked first."""
    v = str(value or "").strip()
    if not _IPV4_TEXT_RE.match(v):
        raise PrepInputError(field)
    try:
        ip = ipaddress.IPv4Address(v)
    except ValueError:
        raise PrepInputError(field) from None
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback:
        raise PrepInputError(field)
    return str(ip)


def validate(target: str, scanner: str, name: str, thumbprint: str = "") -> dict:
    """Checked, normalised values, or PrepInputError naming the first bad field."""
    t = _ip(target, "target")
    s = _ip(scanner, "scanner")
    if t == s:
        raise PrepInputError("scanner")
    n = str(name or "").strip()
    if not _NAME_RE.match(n) or n.isdigit():
        raise PrepInputError("name")
    tp = str(thumbprint or "").strip().replace(" ", "")
    if tp and not _THUMB_RE.match(tp):
        raise PrepInputError("thumbprint")
    return {"target": t, "scanner": s, "name": n.upper(), "thumbprint": tp.upper()}


def _fill(template: str, v: dict) -> str:
    repl = {SAMPLE_TARGET: v["target"], SAMPLE_SCANNER: v["scanner"], SAMPLE_NAME: v["name"],
            _THUMB_TOKEN: "Root\\" + (v["thumbprint"] or SAMPLE_THUMBPRINT)}
    return _TOKENS.sub(lambda m: repl[m.group(0)], template)


def render(target: str, scanner: str, name: str, thumbprint: str = "") -> dict:
    """The four command blocks with the user's values filled in (see BLOCKS). Without a thumbprint the local
    clean-up keeps the word THUMBPRINT for the user to replace (the setup prints it)."""
    v = validate(target, scanner, name, thumbprint)
    out = {"setupTarget": _fill(SETUP_TARGET, v), "trustLocal": _fill(TRUST_LOCAL, v),
           "cleanupTarget": _fill(CLEANUP_TARGET, v), "cleanupLocal": _fill(CLEANUP_LOCAL, v)}
    out["values"] = v
    out["thumbprintMissing"] = not v["thumbprint"]
    return out


def sample() -> dict:
    """The blocks exactly as the user guide prints them (sample addresses and names)."""
    return {"setupTarget": SETUP_TARGET, "trustLocal": TRUST_LOCAL, "cleanupTarget": CLEANUP_TARGET,
            "cleanupLocal": CLEANUP_LOCAL}


__all__ = ["BLOCKS", "PrepInputError", "validate", "render", "sample"]
