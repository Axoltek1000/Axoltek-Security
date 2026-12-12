# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
<#
.SYNOPSIS
  Review and decide pending scope proposals (engagement/scope-proposals.json).

.DESCRIPTION
  The runner, GUI, grounding and (later) the AI loop never widen scope.json themselves: they
  append proposals to scope-proposals.json (schema axoltek.scope-proposals/1). Only a human
  decides them - here or in the GUI. ACCEPTED proposals are applied to scope.json after a
  timestamped .bak is written; REJECTED ones are recorded and never re-proposed.

.EXAMPLE
  ./tools/Resolve-ScopeProposal.ps1                                  # list
  ./tools/Resolve-ScopeProposal.ps1 -Id SP-0123456789ab -Decision ACCEPTED -DecidedBy "Jane Citizen"
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
  [string]$EngagementDir = "./engagement",
  [string]$Id = '',
  [ValidateSet('ACCEPTED', 'REJECTED')]
  [string]$Decision,
  [string]$DecidedBy = ''
)
$ErrorActionPreference = "Stop"

$propPath  = Join-Path $EngagementDir 'scope-proposals.json'
$scopePath = Join-Path $EngagementDir 'scope.json'

function Enter-ScopeProposalsLock([string]$EngDir, [int]$TimeoutSec = 10) {
  $lockPath = Join-Path $EngDir 'scope-proposals.json.lock'
  $sw = [Diagnostics.Stopwatch]::StartNew()
  while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec) {
    try {
      $fs = [IO.File]::Open($lockPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
      return @{ Stream = $fs; Path = $lockPath }
    } catch [IO.IOException] {
      try {
        if (Test-Path -LiteralPath $lockPath) {
          $age = (Get-Date) - (Get-Item -LiteralPath $lockPath).LastWriteTime
          if ($age.TotalSeconds -gt 60) {
            Remove-Item -LiteralPath $lockPath -Force -ErrorAction SilentlyContinue
            continue
          }
        }
      } catch {}
      Start-Sleep -Milliseconds 50
    }
  }
  # Fail closed: a human decision is never written without the lock.
  throw "Timed out waiting for lock on $lockPath; another process holds it. Try again shortly."
}

function Exit-ScopeProposalsLock($lock) {
  if ($null -ne $lock) {
    try { if ($null -ne $lock.Stream) { $lock.Stream.Dispose() } } catch {}
    try { if (Test-Path -LiteralPath $lock.Path) { Remove-Item -LiteralPath $lock.Path -Force -ErrorAction SilentlyContinue } } catch {}
  }
}

function Write-JsonAtomic([string]$Path, $Object) {
  $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
  $tmp  = "$full.tmp-$PID"
  [IO.File]::WriteAllText($tmp, ($Object | ConvertTo-Json -Depth 10), (New-Object System.Text.UTF8Encoding($false)))
  Move-Item -LiteralPath $tmp -Destination $full -Force
}
function Test-Ipv4([string]$s) {
  $o = $null
  # Canonical dotted quad only (no leading zeros), matching the guard and GUI validators.
  return ($s -match '^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$' -and [Net.IPAddress]::TryParse($s, [ref]$o))
}
function Test-Cidr([string]$s) {
  if ($s -notmatch '^([^/]+)/(\d{1,2})$') { return $false }
  return ((Test-Ipv4 $Matches[1]) -and [int]$Matches[2] -le 32)
}

if (-not (Test-Path $propPath)) { Write-Host "No scope proposals in $EngagementDir." -ForegroundColor Green; exit 0 }

$lock = Enter-ScopeProposalsLock $EngagementDir
try {
  $doc = Get-Content -LiteralPath $propPath -Raw -Encoding UTF8 | ConvertFrom-Json
  if ($doc.schema -ne 'axoltek.scope-proposals/1') { throw "Unexpected schema '$($doc.schema)' in $propPath" }
  $proposals = @($doc.proposals)
  # pwsh 7 ConvertFrom-Json turns ISO timestamps into DateTime; keep them as ISO-8601 UTC strings on rewrite.
  foreach ($q in $proposals) {
    foreach ($f in 'proposedAt', 'decidedAt') {
      if ($q.$f -is [datetime]) { $q.$f = $q.$f.ToUniversalTime().ToString('o') }
    }
  }

  if (-not $Id) {
    if ($proposals.Count -eq 0) { Write-Host "No scope proposals." -ForegroundColor Green; exit 0 }
    $proposals | Select-Object id, status, kind, value, source, reason, proposedAt, decidedBy | Format-Table -AutoSize -Wrap
    exit 0
  }

  if (-not $Decision) { throw "-Decision ACCEPTED|REJECTED is required with -Id." }
  if ([string]::IsNullOrWhiteSpace($DecidedBy) -or $DecidedBy -match '^(REPLACE|TODO|CHANGEME|<)') {
    throw "-DecidedBy must name the human authorising this decision."
  }
  $p = $proposals | Where-Object { $_.id -eq $Id } | Select-Object -First 1
  if (-not $p) { throw "No proposal with id '$Id'." }
  if ($p.status -ne 'PENDING') { throw "Proposal $Id is already $($p.status) (by $($p.decidedBy))." }

  if ($Decision -eq 'ACCEPTED') {
    if (-not (Test-Path $scopePath)) { throw "scope.json not found at $scopePath." }
    $valid = switch ($p.kind) {
      'addCidr'      { Test-Cidr $p.value }
      'initialScope' { Test-Cidr $p.value }
      'addHost'      { (Test-Ipv4 $p.value) -or ($p.value -match '^(?=.{1,253}$)([a-zA-Z0-9-]{1,63}\.)*[a-zA-Z0-9-]{1,63}$') }
      default        { $false }
    }
    if (-not $valid) { throw "Proposal $Id has an invalid $($p.kind) value '$($p.value)'; reject it instead." }

    $scope = Get-Content -LiteralPath $scopePath -Raw -Encoding UTF8 | ConvertFrom-Json
    switch ($p.kind) {
      'addCidr' { $scope.inScopeCidrs = @(@($scope.inScopeCidrs) + $p.value | Where-Object { $_ } | Select-Object -Unique) }
      'addHost' { $scope.inScopeHosts = @(@($scope.inScopeHosts) + $p.value | Where-Object { $_ } | Select-Object -Unique) }
      'initialScope' {
        # Applies to an empty scope or one still holding a single shipped placeholder CIDR (the runner proposes in both cases).
        $current = @($scope.inScopeCidrs | Where-Object { $_ })
        $isPlaceholder = ($current.Count -eq 1 -and $current[0] -in @('192.168.1.0/24', '10.0.0.0/24'))
        if ($current.Count -gt 0 -and -not $isPlaceholder) { throw "inScopeCidrs is already set; initialScope proposals only apply to an empty or placeholder scope." }
        $scope.inScopeCidrs = @($p.value)
      }
    }
    if ($PSCmdlet.ShouldProcess($scopePath, "apply $($p.kind) $($p.value)")) {
      Copy-Item -LiteralPath $scopePath -Destination "$scopePath.$(Get-Date -Format yyyyMMdd-HHmmss).bak" -ErrorAction Stop
      Write-JsonAtomic $scopePath $scope
    }
  }

  $p.status    = $Decision
  $p.decidedBy = $DecidedBy.Trim()
  $p.decidedAt = (Get-Date).ToUniversalTime().ToString('o')
  if ($PSCmdlet.ShouldProcess($propPath, "record $Decision for $Id")) { Write-JsonAtomic $propPath $doc }
  Write-Host "$Id $Decision by $($p.decidedBy). Re-run tools/Test-Scope.ps1 before the next assessment." -ForegroundColor Green
} finally {
  Exit-ScopeProposalsLock $lock
}
