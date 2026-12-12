# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
<#
.SYNOPSIS
  Scaffold a fresh engagement/ folder from templates so you never start blank.

.DESCRIPTION
  Creates the engagement directory structure, a scope.json (from the example), a
  scope.md skeleton, state.md, an empty activity-log.md, and a blank finding template.
  Refuses to touch an existing engagement unless -Force, and -Force only ADDS missing
  files: it never overwrites scope.json, scope.md or the append-only activity log.
  -ResetEngagement first MOVES scope.json, approvals.json, state.json, state.md, scope.md
  and activity-log.md into archive/<yyyyMMddHHmmss>/ and then scaffolds fresh copies.

  Data retention (DOM-15): scaffolding records a retention period (-RetentionDays, default 90)
  and a destroy-by date in retention.json and scope.md, and warns when the folder is inside a
  cloud-synced folder (OneDrive / Dropbox / Google Drive / iCloud) or past its destroy-by date.
  Once destroyBy has passed, easy-run.ps1, run-engagement.ps1 and the scope guards refuse to run
  (exit 2) until the engagement is closed out with -Archive (a malformed retention.json also refuses).
  -Archive closes an engagement out: it drops a STOP file (freeze), writes a SHA-256 manifest,
  bundles the folder into a .zip under -ArchiveDestination (outside the repository), verifies
  the bundle and writes a close-out record next to it. With -DestroyAfterArchive it then
  deletes the working copy (asks for confirmation unless -Confirm:$false). The bundle is NOT
  encrypted: encrypt it before it leaves the workstation. See docs/DATA-HANDLING.md.

.PARAMETER RetentionDays
  Retention period recorded when scaffolding (1-3650 days, default 90). Use the contract's value.
.PARAMETER Archive
  Close out an existing engagement into a verified, hashed .zip bundle (no scaffolding).
.PARAMETER ArchiveDestination
  Folder for the close-out bundle; required with -Archive. Must be outside the engagement folder
  and the playbook repository, and must not be cloud-synced.
.PARAMETER DestroyAfterArchive
  After a verified -Archive, permanently delete the engagement working copy.

.EXAMPLE
  ./new-engagement.ps1 -Name "Q3 internal posture assessment"
  ./new-engagement.ps1 -Name "test" -EngagementDir .\engagement -Force
  ./new-engagement.ps1 -Name "Q4 re-test" -EngagementDir .\engagement -ResetEngagement
  ./new-engagement.ps1 -EngagementDir .\engagement -Archive -ArchiveDestination D:\closeout
  ./new-engagement.ps1 -EngagementDir .\engagement -Archive -ArchiveDestination D:\closeout -DestroyAfterArchive
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [string]$Name = "unnamed engagement",
  [string]$EngagementDir = "./engagement",
  [switch]$Force,
  [switch]$ResetEngagement,
  [ValidateRange(1, 3650)]
  [int]$RetentionDays = 90,
  [switch]$Archive,
  [string]$ArchiveDestination = '',
  [switch]$DestroyAfterArchive
)
$ErrorActionPreference = "Stop"

function Get-FullPath([string]$Path) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path).TrimEnd('\', '/') }
function Test-PathUnder([string]$Child, [string]$Parent) {
  $c = Get-FullPath $Child; $p = Get-FullPath $Parent
  return ($c -ieq $p -or $c.StartsWith($p + '\', [StringComparison]::OrdinalIgnoreCase) -or $c.StartsWith($p + '/', [StringComparison]::OrdinalIgnoreCase))
}
# DOM-15: one cloud-sync detector for the whole platform (mirrors axoltek/trust/cloud_sync.py).
. (Join-Path $PSScriptRoot 'runner/CloudSync.ps1')
function Test-CloudSyncedPath([string]$Path) { return [bool](Get-CloudSyncProvider $Path) }
# A NEW engagement defaults to the per-user, non-synced folder when the default ./engagement would be
# cloud-synced (close-out of an existing engagement keeps the folder it was given).
if (-not $PSBoundParameters.ContainsKey('EngagementDir') -and -not $Archive -and (Test-CloudSyncedPath $EngagementDir) -and
    -not (Test-Path -LiteralPath (Join-Path $EngagementDir 'scope.json'))) {
  $EngagementDir = Join-Path (Get-LocalEngagementsRoot) 'engagement'
  Write-Host "The default ./engagement is in a cloud-synced folder; creating the engagement in the local folder $EngagementDir instead." -ForegroundColor Cyan
}
$repoRoot = Get-FullPath (Split-Path $PSScriptRoot -Parent)
$cloudWarning = "is inside a cloud-synced folder (OneDrive/Dropbox/Google Drive/iCloud): client evidence is uploaded and kept in the provider's version history. Use a local, non-synced, encrypted path (see docs/DATA-HANDLING.md)."

# ---- Close-out: archive (and optionally destroy) an existing engagement ----
if ($Archive) {
  if ($Force -or $ResetEngagement) { throw "-Archive cannot be combined with -Force or -ResetEngagement." }
  if (-not (Test-Path -LiteralPath $EngagementDir -PathType Container)) { throw "Engagement folder '$EngagementDir' not found." }
  if (-not $ArchiveDestination) { throw "-Archive needs -ArchiveDestination (a folder outside the repository, on an encrypted, non-synced disk)." }
  $engFull = Get-FullPath $EngagementDir
  if ((Test-PathUnder $repoRoot $engFull) -or (Test-Path -LiteralPath (Join-Path $engFull '.git'))) { throw "Refusing to archive '$engFull': it is (or contains) the repository itself." }
  # Only a real engagement folder may be archived (and possibly destroyed): it must carry scope.json or retention.json.
  if (-not (Test-Path -LiteralPath (Join-Path $engFull 'scope.json')) -and -not (Test-Path -LiteralPath (Join-Path $engFull 'retention.json'))) {
    throw "Refusing to archive '$engFull': it has neither scope.json nor retention.json, so it does not look like an engagement folder."
  }
  if (Test-PathUnder $ArchiveDestination $engFull) { throw "-ArchiveDestination must be outside the engagement folder." }
  if (Test-PathUnder $ArchiveDestination $repoRoot) { throw "-ArchiveDestination must be outside the playbook repository." }
  if (Test-CloudSyncedPath $ArchiveDestination) { throw "-ArchiveDestination '$ArchiveDestination' $cloudWarning" }
  if (-not (Test-Path -LiteralPath $ArchiveDestination)) { New-Item -ItemType Directory -Path $ArchiveDestination -Force | Out-Null }

  $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
  # 1. Freeze: a STOP file makes the runner refuse to start on this folder.
  $stopFile = Join-Path $engFull 'STOP'
  if (-not (Test-Path -LiteralPath $stopFile)) { Set-Content -LiteralPath $stopFile -Value "Engagement closed out $stamp" -Encoding utf8 }
  # 2. Manifest: SHA-256 of every file, relative paths only.
  $files = @(Get-ChildItem -LiteralPath $engFull -Recurse -File -Force | Where-Object { $_.Name -ne 'closeout-manifest.csv' })
  $manifestPath = Join-Path $engFull 'closeout-manifest.csv'
  $files | ForEach-Object {
    [pscustomobject]@{ Sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLower(); Bytes = $_.Length; Path = $_.FullName.Substring($engFull.Length + 1) }
  } | Export-Csv -LiteralPath $manifestPath -NoTypeInformation -Encoding UTF8
  # 3. Bundle and verify. The zip is built entry by entry from the manifest's file list (Compress-Archive skips
  # hidden and dot files), then every manifest row must be present in the zip with the same size.
  $leaf = (Split-Path $engFull -Leaf) -replace '[^A-Za-z0-9._-]', '_'
  $bundle = Join-Path (Get-FullPath $ArchiveDestination) ("{0}-closeout-{1}.zip" -f $leaf, $stamp)
  Add-Type -AssemblyName System.IO.Compression
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $zip = [System.IO.Compression.ZipFile]::Open($bundle, [System.IO.Compression.ZipArchiveMode]::Create)
  try {
    foreach ($f in @($files) + @(Get-Item -LiteralPath $manifestPath -Force)) {
      $entryName = $f.FullName.Substring($engFull.Length + 1).Replace('\', '/')
      [void][System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $f.FullName, $entryName, [System.IO.Compression.CompressionLevel]::Optimal)
    }
  } finally { $zip.Dispose() }
  $zip = [System.IO.Compression.ZipFile]::OpenRead($bundle)
  try {
    $entries = @{}
    foreach ($e in $zip.Entries) { if ($e.Name) { $entries[$e.FullName.Replace('\', '/')] = [long]$e.Length } }
  } finally { $zip.Dispose() }
  $problems = @()
  foreach ($row in @(Import-Csv -LiteralPath $manifestPath -Encoding UTF8)) {
    $key = "$($row.Path)".Replace('\', '/')
    if (-not $entries.ContainsKey($key)) { $problems += "missing: $key" }
    elseif ($entries[$key] -ne [long]$row.Bytes) { $problems += "size mismatch: $key (zip $($entries[$key]) bytes, disk $($row.Bytes) bytes)" }
  }
  if (-not $entries.ContainsKey('closeout-manifest.csv')) { $problems += 'missing: closeout-manifest.csv' }
  if ($problems.Count -gt 0) {
    $shown = (@($problems | Select-Object -First 20) -join '; ')
    throw "Bundle verification failed for ${bundle}: $($problems.Count) problem(s): $shown. The working copy was NOT touched; delete the incomplete bundle and retry."
  }
  $bundleSha = (Get-FileHash -LiteralPath $bundle -Algorithm SHA256).Hash.ToLower()
  $record = [ordered]@{
    schema           = 'axoltek.closeout-record/1'
    engagementFolder = $engFull
    closedOutUtc     = $stamp
    bundle           = $bundle
    bundleSha256     = $bundleSha
    fileCount        = $files.Count
    encrypted        = $false
    destroyedUtc     = $null
    destroyMethod    = $null
  }
  $recordPath = "$bundle.closeout.json"
  $record | ConvertTo-Json | Set-Content -LiteralPath $recordPath -Encoding utf8
  Write-Host "Close-out bundle: $bundle" -ForegroundColor Green
  Write-Host "  SHA-256:          $bundleSha  (give it to the client by a separate channel)"
  Write-Host "  Close-out record: $recordPath (hashes and dates only)"
  Write-Warning "The bundle is NOT encrypted. Encrypt it (e.g. 7-Zip AES-256 or the client's method) before it leaves this workstation."

  if ($DestroyAfterArchive) {
    if ($PSCmdlet.ShouldProcess($engFull, "Permanently delete the engagement working copy (bundle verified: $bundle)")) {
      Remove-Item -LiteralPath $engFull -Recurse -Force
      if (Test-Path -LiteralPath $engFull) { throw "Could not fully delete '$engFull'; remove the remaining files manually." }
      $record.destroyedUtc = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
      $record.destroyMethod = 'Remove-Item (logical delete). Empty the Recycle Bin and any cloud recycle bin / version history; see docs/DATA-HANDLING.md section 4.'
      $record | ConvertTo-Json | Set-Content -LiteralPath $recordPath -Encoding utf8
      Write-Host "Deleted the working copy $engFull." -ForegroundColor Yellow
      if (Test-CloudSyncedPath $engFull) { Write-Warning "That folder was cloud-synced: also delete it from the provider's recycle bin and version history." }
    } else {
      Write-Host "Working copy kept (destroy not confirmed)." -ForegroundColor Gray
    }
  } else {
    Write-Host "Working copy kept. Destroy it when the client confirms receipt or the retention period ends (-DestroyAfterArchive)." -ForegroundColor Gray
  }
  return
}
if ($DestroyAfterArchive -or $ArchiveDestination) { throw "-DestroyAfterArchive and -ArchiveDestination are only valid with -Archive." }

if (Test-CloudSyncedPath $EngagementDir) { Write-Warning "Engagement folder '$EngagementDir' $cloudWarning" }

if ((Test-Path $EngagementDir) -and -not $Force -and -not $ResetEngagement) {
  throw "$EngagementDir already exists. Use -Force to add missing files (existing files are NOT overwritten), or -ResetEngagement to archive the current record and start fresh."
}

# Reset = archive first (never delete): the audit trail and stale approvals move out of the live folder
if ($ResetEngagement -and (Test-Path $EngagementDir)) {
  $archiveDir = Join-Path $EngagementDir ("archive/" + (Get-Date -Format yyyyMMddHHmmss))
  New-Item -ItemType Directory -Path $archiveDir -Force | Out-Null
  foreach ($f in @("scope.json", "approvals.json", "state.json", "state.md", "scope.md", "activity-log.md")) {
    $src = Join-Path $EngagementDir $f
    if (Test-Path $src) {
      Move-Item -Path $src -Destination (Join-Path $archiveDir $f)
      Write-Host "  archived: $src -> $archiveDir" -ForegroundColor Yellow
    }
  }
}

foreach ($d in @("", "assets","findings","evidence","workstreams","report")) {
  $p = if ($d) { Join-Path $EngagementDir $d } else { $EngagementDir }
  if (-not (Test-Path $p)) { New-Item -ItemType Directory -Path $p -Force | Out-Null }
}

function New-FileSafe($path, $content) {
  if (Test-Path $path) { Write-Host "  skip (exists): $path" -ForegroundColor DarkGray; return }   # -Force only ADDS missing files
  Set-Content -Path $path -Value $content -Encoding utf8
  Write-Host "  wrote: $path" -ForegroundColor Green
}

# scope.json from the example
$example = Join-Path $PSScriptRoot "runner/scope.example.json"
$scopeJson = Join-Path $EngagementDir "scope.json"
if (-not (Test-Path $scopeJson)) {
  Copy-Item $example $scopeJson
  Write-Host "  wrote: $scopeJson  (EDIT THIS - replace all example data)" -ForegroundColor Green
} else { Write-Host "  skip (exists): $scopeJson" -ForegroundColor DarkGray }

# finding template
$tpl = Join-Path $PSScriptRoot "templates/finding.template.md"
New-FileSafe (Join-Path $EngagementDir "findings/_TEMPLATE.md") (Get-Content $tpl -Raw)

# Retention record (DOM-15): when this engagement must be destroyed. Never overwritten by -Force.
$retentionPath = Join-Path $EngagementDir "retention.json"
$destroyBy = (Get-Date).AddDays($RetentionDays).ToString('yyyy-MM-dd')
if (Test-Path $retentionPath) {
  try {
    $ret = Get-Content $retentionPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $destroyBy = "$($ret.destroyBy)"
    if ($destroyBy -and [datetime]::ParseExact($destroyBy, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) -lt (Get-Date).Date) {
      Write-Warning "This engagement passed its destroy-by date ($destroyBy); the runner and scope guards now refuse to run on it. Close it out: -Archive -ArchiveDestination <folder> [-DestroyAfterArchive]."
    }
  } catch { Write-Warning "Could not read $retentionPath ($($_.Exception.Message)); check the retention record by hand." }
}
New-FileSafe $retentionPath ([ordered]@{
  createdUtc    = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
  retentionDays = $RetentionDays
  destroyBy     = $destroyBy
  note          = 'Default destroy-by = creation + retentionDays. Set it to report delivery + the contract period. See docs/DATA-HANDLING.md.'
} | ConvertTo-Json)

# scope.md skeleton
New-FileSafe (Join-Path $EngagementDir "scope.md") @"
# Engagement Scope

Engagement name / ref:   $Name
Authorized by (name, role):          Date signed:
Testing window (start - end, TZ):
Change-freeze / blackout windows:

## In scope
- Internal ranges (CIDR):
- External domains / IPs:
- Cloud accounts / subscriptions / projects:
- Identity tenants (AD forest, Entra tenant IDs):
- WiFi SSIDs / sites:

## Explicitly OUT of scope
- (ranges, hosts, tenants, third-party services, business hours, fragile systems)

## Reporting & disclosure
- Credential disclosure mode: masked | values | full   (default: masked)
- Report classification (e.g. IN CONFIDENCE):
- Disclosure approved by (required for values/full):
- Force password reset before disclosing values: yes / no

## Contacts & escalation
- Engagement lead:
- SOC / blue team:
- Network / cloud ops on-call:
- Stop-test signal: drop a file named STOP in this folder

## Data handling, retention & AI processing
- Data owner (client contact):
- Storage location (encrypted local disk; not OneDrive/Dropbox/iCloud, not git):
- Retention: keep evidence for $RetentionDays days after report delivery; destroy by (date): $destroyBy
- Close-out: tools\new-engagement.ps1 -EngagementDir <this folder> -Archive -ArchiveDestination <encrypted, non-synced folder>
- AI processing of findings: none | local | cloud   (default: none)
"@

# state.md skeleton
New-FileSafe (Join-Path $EngagementDir "state.md") @"
# Engagement State

**Phase:** Scope
**Last updated:**

## Next
- Fill scope.md and scope.json, then run Test-Scope.ps1.

## Coverage matrix (workstream x asset-class)
| Workstream | (target) | Status |
|---|---|---|
| asset-discovery | | not started |

## Blockers / notes
-
"@

# activity-log.md
New-FileSafe (Join-Path $EngagementDir "activity-log.md") "# Activity Log (append-only)`n"

Write-Host ""
Write-Host "Engagement scaffolded at $EngagementDir" -ForegroundColor Cyan
Write-Host "Next steps:" -ForegroundColor Cyan
Write-Host "  1. Edit $scopeJson and scope.md with your REAL, authorized scope."
Write-Host "  2. Validate:  tools\Test-Scope.ps1 -ScopePath $scopeJson"
Write-Host "  3. Plan:      tools\runner\run-engagement.ps1 -ScopePath $scopeJson -EngagementDir $EngagementDir"
Write-Host "  4. Execute:   tools\runner\run-engagement.ps1 -ScopePath $scopeJson -EngagementDir $EngagementDir -Execute -IncludeHostPosture"
Write-Host "  5. Compare:   tools\Compare-Engagement.ps1 -BaselineDir <prev> -CurrentDir $EngagementDir"
Write-Host "  6. Close out:  tools\new-engagement.ps1 -EngagementDir $EngagementDir -Archive -ArchiveDestination <folder>  (destroy by $destroyBy)"
Write-Host "Remember: this folder is git-ignored - its data must never be committed." -ForegroundColor Yellow
