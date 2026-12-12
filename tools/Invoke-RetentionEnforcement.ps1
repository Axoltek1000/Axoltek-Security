# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
<#
.SYNOPSIS
  Audits and enforces engagement retention policies (GDPR Art. 17 / NZ Privacy Act 2020).

.DESCRIPTION
  Scans active engagement directories against their `scope.json` retention policy:
    - Identifies engagements that have exceeded their `destroyBy` timestamp.
    - In DryRun mode, reports days remaining and planned purges.
    - In Enforcement mode, removes ephemeral capture artifacts (raw pcaps, dumps)
      and writes a verifiable cryptographic tombstone receipt (retention-destruction-record.json).

.PARAMETER EngagementsDir
  Root directory containing engagement folders (default: ./engagement)

.PARAMETER DryRun
  Simulates execution without modifying or deleting files (default: true for safety).

.PARAMETER Operator
  Identity of the operator executing retention enforcement.

.EXAMPLE
  ./Invoke-RetentionEnforcement.ps1 -DryRun
  ./Invoke-RetentionEnforcement.ps1 -EngagementsDir ./engagements -DryRun:$false
#>
[CmdletBinding()]
param(
  [string]$EngagementsDir,
  [switch]$DryRun = $true,
  [string]$Operator = "Axoltek-Operator"
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $EngagementsDir) {
  $EngagementsDir = Join-Path $repoRoot "engagement"
}

$targetPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($EngagementsDir)
if (-not (Test-Path $targetPath)) {
  Write-Warning "Engagements directory not found: $targetPath"
  return
}

Write-Host "=======================================================================" -ForegroundColor Cyan
Write-Host "  Axoltek Automated Retention & Privacy Audit Engine" -ForegroundColor Cyan
Write-Host "=======================================================================" -ForegroundColor Cyan
Write-Host "Engagements Target: $targetPath" -ForegroundColor Gray
Write-Host "Execution Mode:     $(if ($DryRun) { '[DRY RUN] Simulation Only' } else { '[ENFORCE] Active Destruction' })" -ForegroundColor $(if ($DryRun) { "Yellow" } else { "Red" })
Write-Host "Operator:           $Operator" -ForegroundColor Gray
Write-Host ""

$pyCode = @"
import json
import sys
from pathlib import Path
from axoltek.compliance.retention import check_engagement_expiry, purge_engagement, enforce_retention_all

root = Path(r'$targetPath')
dry_run = $(if ($DryRun) { 'True' } else { 'False' })
operator = '$Operator'

results = []

def handle(d):
    # One engagement at a time: an error in one folder is reported for that folder and the
    # others are still checked, so the operator sees exactly what happened to each one.
    eng_id = d.name
    try:
        check = check_engagement_expiry(d)
        eng_id = check.get('engagement_id') or eng_id
        if not check.get('valid', True):
            return {'ok': False, 'dry_run': dry_run, 'engagement_id': eng_id, 'error': check.get('error')}
        if check.get('is_expired'):
            res = purge_engagement(d, dry_run=dry_run, operator=operator)
            res.setdefault('engagement_id', eng_id)
            res.setdefault('dry_run', dry_run)
            if not res.get('ok') and not res.get('error'):
                failed = [f.get('file', '?') for f in res.get('purge_failures') or []]
                res['error'] = f'could not delete {len(failed)} file(s): ' + ', '.join(failed)
            return res
        return {'ok': True, 'dry_run': dry_run, 'engagement_id': eng_id, 'status': 'ACTIVE', 'days_remaining': check.get('days_remaining')}
    except Exception as exc:
        return {'ok': False, 'dry_run': dry_run, 'engagement_id': eng_id, 'error': f'{type(exc).__name__}: {exc}'}

if (root / 'scope.json').exists():
    # Single engagement folder
    results.append(handle(root))
else:
    # Multiple engagement subfolders
    for d in sorted(root.iterdir()):
        if d.is_dir() and (d / 'scope.json').exists():
            results.append(handle(d))

print(json.dumps(results, indent=2))
"@

$env:PYTHONPATH = $PSScriptRoot
# SC-13: the uv fallback resolves the HASH-LOCKED runtime set, never "whatever is newest on PyPI".
$uvLock = Join-Path $PSScriptRoot "packaging/runtime-requirements.txt"
$uvDeps = if (Test-Path -LiteralPath $uvLock) { @('--with-requirements', $uvLock) } else { @('--with', 'jinja2==3.1.6', '--with', 'cryptography==50.0.2', '--with', 'jsonschema==4.26.0') }
$jsonRaw = uv run @uvDeps python -c $pyCode
if ($LASTEXITCODE -ne 0 -or -not $jsonRaw) {
  if ($DryRun) {
    Write-Host "Retention check failed: the Python step did not finish (see the message above). This was a dry run, so nothing was deleted." -ForegroundColor Red
  } else {
    Write-Host "Retention enforcement stopped partway: the Python step did not finish (see the message above). Some engagements may already have been purged. Check each engagement folder for retention-destruction-record.json before running again." -ForegroundColor Red
  }
  exit 1
}
$results = $jsonRaw | ConvertFrom-Json

if ($results.Count -eq 0) {
  Write-Host "No engagement folders with scope.json detected in $targetPath." -ForegroundColor Gray
} else {
  foreach ($r in $results) {
    if ($r.status -eq "ACTIVE") {
      Write-Host ("  [ACTIVE]  {0,-20} Retained ({1} days remaining)" -f $r.engagement_id, $r.days_remaining) -ForegroundColor Green
    } elseif ($r.ok -and $r.dry_run) {
      Write-Host ("  [EXPIRED] {0,-20} Dry Run: {1} files eligible for destruction" -f $r.engagement_id, $r.purged_files_count) -ForegroundColor Yellow
    } elseif ($r.ok) {
      Write-Host ("  [PURGED]  {0,-20} Purged {1} files. Tombstone written." -f $r.engagement_id, $r.purged_files_count) -ForegroundColor Red
    } else {
      Write-Host ("  [ERROR]   {0,-20} {1}" -f $r.engagement_id, $r.error) -ForegroundColor Red
    }
  }
}
Write-Host "=======================================================================" -ForegroundColor Cyan
$failed = @($results | Where-Object { -not $_.ok })
if ($failed.Count -gt 0) {
  Write-Host ("{0} engagement(s) could not be processed; see the [ERROR] lines above. The other engagements were handled as shown." -f $failed.Count) -ForegroundColor Red
  exit 1
}

