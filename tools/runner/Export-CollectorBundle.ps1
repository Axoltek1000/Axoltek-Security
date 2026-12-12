# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
<#
.SYNOPSIS
  Package a finished collector engagement into a signed collector evidence bundle (.tgz).

.DESCRIPTION
  Run on a collector host AFTER run-engagement.ps1 has produced its guarded engagement. Bundles
  scope.json, the hash-chained evidence manifest + referenced files, assets, findings and the
  activity log, plus a manifest.json that pins scopeSha256 / chainHeadSha256 / bundleSha256. The
  manifest is Ed25519-signed with the collector's private key (manifest.json.sig), so one signature
  authenticates the whole chain and every file transitively.

  DOM-15: refuses to write the bundle into a cloud-sync folder (OneDrive/Dropbox/etc.) unless an
  explicit override reason is supplied, mirroring the runner's cloud-sync guard.

.PARAMETER EngagementDir  Finished engagement directory (default ./engagement).
.PARAMETER CollectorId    This collector's id (must match the aggregator's pinned trust entry).
.PARAMETER OutDir         Directory to write the .tgz into.
.PARAMETER Site           Human label for this collector's site/VLAN (provenance only).
.PARAMETER KeyPath        Collector Ed25519 private key PEM. Omit only for a lab/unsigned bundle.
.PARAMETER Passphrase     Optional passphrase for the private key, as a SecureString (never put on a
                          command line; handed to the child process via AXOLTEK_KEY_PASSPHRASE).
.PARAMETER PromptPassphrase Prompt for the key passphrase interactively (SecureString).
.PARAMETER AllowCloudSync Override reason (>=10 chars) to permit writing into a cloud-sync folder.
#>
[CmdletBinding()]
param(
  [string]$EngagementDir = "./engagement",
  [Parameter(Mandatory)] [string]$CollectorId,
  [Parameter(Mandatory)] [string]$OutDir,
  [string]$Site = "",
  [string]$KeyPath = "",
  [SecureString]$Passphrase = $null,
  [switch]$PromptPassphrase,
  [string]$AllowCloudSync = ""
)
$ErrorActionPreference = "Stop"
$toolsDir = Resolve-Path (Join-Path $PSScriptRoot "..")
$env:PYTHONPATH = $toolsDir

# DOM-15 cloud-sync guard for the bundle store (evidence must not land in synced storage).
function Test-CloudMarker([string]$p) {
  $norm = $p.ToLowerInvariant()
  foreach ($v in @('OneDrive','OneDriveCommercial','OneDriveConsumer','Dropbox')) {
    $r = [Environment]::GetEnvironmentVariable($v)
    if ($r -and $norm.StartsWith($r.ToLowerInvariant().TrimEnd('\','/'))) { return $v }
  }
  foreach ($m in @('onedrive','dropbox','google drive','googledrive','icloud drive','mobile documents','box sync','nextcloud','owncloud','pcloud')) {
    if ($norm -match [regex]::Escape($m)) { return $m }
  }
  return $null
}
$full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir)
$marker = Test-CloudMarker $full
if ($marker -and -not ($AllowCloudSync.Trim().Length -ge 10)) {
  Write-Host "  [SECURITY BLOCKED] Bundle output '$OutDir' is inside a $marker folder (DOM-15)." -ForegroundColor Red
  Write-Host "  Evidence bundles must not be written to cloud-synced storage. Choose a local path," -ForegroundColor Yellow
  Write-Host "  or pass -AllowCloudSync `"reason (min 10 chars)`" for authorized lab use." -ForegroundColor Yellow
  exit 5
}
if (-not $KeyPath) {
  Write-Warning "No -KeyPath: exporting an UNSIGNED bundle. The aggregator rejects unsigned bundles by default."
}

$argsList = @('-m', 'axoltek.distributed.bundle', 'export',
  '--engagement', $EngagementDir, '--collector-id', $CollectorId, '--out', $OutDir, '--site', $Site)
if ($KeyPath)    { $argsList += @('--key', $KeyPath) }
if ($KeyPath -and $PromptPassphrase -and -not $Passphrase) {
  $Passphrase = Read-Host -AsSecureString "Collector key passphrase (blank for none)"
}

$global:LASTEXITCODE = 0
$hadPass = $false
try {
  if ($Passphrase -and $Passphrase.Length -gt 0) {
    # CWE-214: the secret goes to the child via its inherited environment, never argv.
    $env:AXOLTEK_KEY_PASSPHRASE = [System.Net.NetworkCredential]::new('', $Passphrase).Password
    $hadPass = $true
  }
  & python @argsList
} finally {
  if ($hadPass) { Remove-Item Env:AXOLTEK_KEY_PASSPHRASE -ErrorAction SilentlyContinue }
}
if ($LASTEXITCODE -ne 0) { Write-Host "Bundle export failed." -ForegroundColor Red; exit 1 }
Write-Host "Collector bundle written. Transfer it to the aggregator (USB/mTLS)." -ForegroundColor Green
exit 0
