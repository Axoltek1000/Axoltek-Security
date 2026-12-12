# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
<#
.SYNOPSIS
  Derive per-collector scope slices from a human-reviewed master distributed-scope (fail-closed).

.DESCRIPTION
  Distribution SPLITS the authorized scope; it never WIDENS it. Reads a master file
  (schema axoltek.distributed-scope/1) and writes one <OutDir>/<collectorId>/scope.json per
  collector, each a standard scope.json that inherits the master's outOfScope, maxRatePps, window,
  ownedInfra, tier3Governance, etc. Every slice CIDR/host MUST be contained in the master scope or
  the whole operation is refused (no partial output). Each collector's guard then enforces its slice
  exactly as any local run.

  Optionally signs each generated scope.json with the operator private key (same Ed25519 trust layer
  as the runner's operator.pub gate) so the collector's guard verifies it before running.

.PARAMETER MasterPath   Path to scope.master.json (schema axoltek.distributed-scope/1).
.PARAMETER OutDir       Output directory; writes <collectorId>/scope.json per collector.
.PARAMETER SignWith     Optional operator private key PEM; signs each slice to <id>/scope.json.sig.
.PARAMETER Passphrase   Optional passphrase for the private key, as a SecureString
                        (e.g. from Read-Host -AsSecureString). Never placed on a command line.
.PARAMETER PromptPassphrase  Prompt for the key passphrase interactively (SecureString).
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)] [string]$MasterPath,
  [Parameter(Mandatory)] [string]$OutDir,
  [string]$SignWith = "",
  [SecureString]$Passphrase = $null,
  [switch]$PromptPassphrase
)
$ErrorActionPreference = "Stop"
$toolsDir = Resolve-Path (Join-Path $PSScriptRoot "..")
$env:PYTHONPATH = $toolsDir

Write-Host "Deriving per-collector scope slices (fail-closed containment)..." -ForegroundColor Cyan
$global:LASTEXITCODE = 0
$out = & python -m axoltek.distributed.scope_split "$MasterPath" "$OutDir"
if ($LASTEXITCODE -ne 0) { Write-Host "Scope split refused (slice not contained in master). Nothing written." -ForegroundColor Red; exit 2 }
Write-Host $out

if ($SignWith) {
  Write-Host "Signing each slice with the operator key..." -ForegroundColor Cyan
  $slices = $out | ConvertFrom-Json
  if ($PromptPassphrase -and -not $Passphrase) { $Passphrase = Read-Host -AsSecureString "Operator key passphrase (blank for none)" }
  # P3 security: no generated Python (CWE-94). A fixed CLI is called with an argv array and the
  # passphrase travels only in a child-inherited env var that is removed afterwards (CWE-214).
  $hadPass = $false
  try {
    if ($Passphrase -and $Passphrase.Length -gt 0) {
      $env:AXOLTEK_KEY_PASSPHRASE = [System.Net.NetworkCredential]::new('', $Passphrase).Password
      $hadPass = $true
    }
    foreach ($s in $slices) {
      $global:LASTEXITCODE = 0
      & python -m axoltek.trust.keys sign --key "$SignWith" --file "$($s.scopePath)" --signer operator
      if ($LASTEXITCODE -ne 0) { throw "Signing a slice failed (collector id: $($s.id))." }
    }
  } finally {
    if ($hadPass) { Remove-Item Env:AXOLTEK_KEY_PASSPHRASE -ErrorAction SilentlyContinue }
  }
}
Write-Host "Done. Distribute each <collectorId>/ directory to its collector host." -ForegroundColor Green
exit 0
