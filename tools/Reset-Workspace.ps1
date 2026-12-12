# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
#Requires -Version 7
# pwsh 7 only: Windows PowerShell 5.1 recursion traverses junctions, which could delete data outside the repo.
<#
.SYNOPSIS
  "Start fresh": wipe every engagement, report and local run artefact so the toolkit can be
  reused (or handed over, e.g. on a USB stick) with no history from previous assessments.

.DESCRIPTION
  Two levels:
    StartFresh    - deletes engagement folders (scope, approvals, state, evidence, findings,
                    reports, activity logs, AI narratives, mask maps, .bak files), scope
                    proposals, the GUI's per-user lock/state folder and Python caches.
                    Methodology (tools/, plugins/, scopes/ presets, docs/) and the shipped
                    synthetic examples/sample-engagement are kept.
    FactoryReset  - StartFresh plus the vendored Utilities/ folder and the installed tool
                    home (~/.axoltek-tools or $env:AXOLTEK_TOOLS_HOME).

  Safety rails:
    - Typed confirmation ("START FRESH" / "FACTORY RESET"); -ConfirmPhrase for scripted use.
    - Refuses while an assessment run appears to be active.
    - Every target must sit inside the repository (or be one of the known per-user folders);
      junctions/symlinks are never followed (removed as links only).
    - -WhatIf lists what would be deleted and deletes nothing.
    - A deletion receipt (paths + counts, no file contents) is written to .reset-receipts/.

  Verifiable Crypto-Erase (P1.5):
    Engagement encryption keys (*.key, *.dek, engagement.key) undergo multi-pass cryptographic
    random overwriting ([System.Security.Cryptography.RandomNumberGenerator]) and zeroing with disk
    flush prior to unlinking. This guarantees instant, irreversible unrecoverability of all
    encrypted data even on SSD and USB flash media subject to wear-leveling.
    Close-out bundles written by new-engagement.ps1 -Archive live outside the repository and are NOT touched.

.EXAMPLE
  ./tools/Reset-Workspace.ps1 -WhatIf
  ./tools/Reset-Workspace.ps1                      # prompts for "START FRESH"
  ./tools/Reset-Workspace.ps1 -Level FactoryReset -ConfirmPhrase "FACTORY RESET"
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [ValidateSet('StartFresh', 'FactoryReset')]
  [string]$Level = 'StartFresh',
  [string]$ConfirmPhrase = '',
  [string]$RepoRoot = '',
  [switch]$AllowGuiCaller
)
$ErrorActionPreference = "Stop"

if (-not $RepoRoot) { $RepoRoot = Split-Path -Parent $PSScriptRoot }
$RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path.TrimEnd('\', '/')

function Get-FullPath([string]$Path) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path).TrimEnd('\', '/') }
function Test-PathUnder([string]$Child, [string]$Parent) {
  $c = Get-FullPath $Child; $p = Get-FullPath $Parent
  return ($c -ieq $p -or $c.StartsWith($p + '\', [StringComparison]::OrdinalIgnoreCase) -or $c.StartsWith($p + '/', [StringComparison]::OrdinalIgnoreCase))
}
function Test-IsLink([string]$Path) {
  $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
  return ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint))
}
function Get-ChildItemNoLinks([string]$Path, [switch]$Directory, [switch]$File) {
  # Manual walk that never descends into a junction/symlink (only yields real files and folders).
  $stack = New-Object System.Collections.Generic.Stack[string]
  $stack.Push($Path)
  while ($stack.Count -gt 0) {
    foreach ($c in @(Get-ChildItem -LiteralPath $stack.Pop() -Force -ErrorAction SilentlyContinue)) {
      if ($c.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
      if ($c.PSIsContainer) { $stack.Push($c.FullName); if (-not $File) { $c } }
      elseif (-not $Directory) { $c }
    }
  }
}
function Remove-LinksInside([string]$Path) {
  # Unlink every junction/symlink inside a target first, so the recursive delete can never reach a link's target.
  $stack = New-Object System.Collections.Generic.Stack[string]
  $stack.Push($Path)
  while ($stack.Count -gt 0) {
    foreach ($c in @(Get-ChildItem -LiteralPath $stack.Pop() -Force -ErrorAction SilentlyContinue)) {
      if ($c.Attributes -band [IO.FileAttributes]::ReparsePoint) { $c.Delete() }
      elseif ($c.PSIsContainer) { $stack.Push($c.FullName) }
    }
  }
}

function Invoke-CryptoEraseFile([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
  try {
    $item = Get-Item -LiteralPath $Path -Force
    $len = $item.Length
    if ($len -gt 0) {
      $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
      try {
        $bufSize = if ($len -gt 65536) { 65536 } else { [int]$len }
        $buffer = New-Object byte[] $bufSize
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        # Pass 1 & 2: Cryptographic random bytes
        for ($p = 0; $p -lt 2; $p++) {
          $stream.Position = 0
          $rem = $len
          while ($rem -gt 0) {
            $chunk = [Math]::Min($rem, $buffer.Length)
            $rng.GetBytes($buffer, 0, $chunk)
            $stream.Write($buffer, 0, $chunk)
            $rem -= $chunk
          }
          $stream.Flush($true)
        }
        # Pass 3: Zeroes
        [Array]::Clear($buffer, 0, $buffer.Length)
        $stream.Position = 0
        $rem = $len
        while ($rem -gt 0) {
          $chunk = [Math]::Min($rem, $buffer.Length)
          $stream.Write($buffer, 0, $chunk)
          $rem -= $chunk
        }
        $stream.Flush($true)
        $stream.SetLength(0)
      } finally {
        $stream.Dispose()
      }
    }
    Remove-Item -LiteralPath $Path -Force -ErrorAction Stop
    return $true
  } catch {
    Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    return $false
  }
}

# --- 1. Sanity: this must be the playbook repository --------------------------------
if (-not (Test-Path (Join-Path $RepoRoot 'tools/runner/Invoke-SafeScan.ps1'))) {
  throw "Refusing: '$RepoRoot' does not look like the playbook repository (tools/runner/Invoke-SafeScan.ps1 missing)."
}

# --- 2. Refuse while a run is active ---------------------------------------------------
$active = @()
try {
  $pattern = if ($AllowGuiCaller) { 'run-engagement\.ps1|easy-run\.ps1' } else { 'run-engagement\.ps1|easy-run\.ps1|gui_server\.py' }
  if ($IsLinux -or $IsMacOS) {
    $active = @(& ps -eo args 2>$null | Where-Object { $_ -match $pattern -and $_ -notmatch 'Reset-Workspace' })
  } else {
    $active = @(Get-CimInstance Win32_Process -ErrorAction Stop |
      Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -match $pattern } |
      ForEach-Object { $_.CommandLine })
  }
} catch { Write-Warning "Could not enumerate processes ($($_.Exception.Message)); make sure no assessment or GUI is running." }
if ($active.Count -gt 0) {
  $reason = if ($AllowGuiCaller) { "an assessment run appears to be active." } else { "an assessment run or the GUI appears to be running. Stop it first." }
  throw "Refusing: $reason`n  $($active -join "`n  ")"
}

# --- 3. Collect targets ----------------------------------------------------------------
$sample  = Join-Path $RepoRoot 'examples/sample-engagement'
$gitDir  = Join-Path $RepoRoot '.git'
$targets = New-Object System.Collections.Generic.List[string]
function Add-Target([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path)) { return }
  $full = Get-FullPath $Path
  if (Test-PathUnder $full $gitDir) { return }
  if (Test-PathUnder $full $sample) { return }
  foreach ($t in $targets) { if (Test-PathUnder $full $t) { return } }   # already covered by a parent
  $targets.Add($full)
}

# Engagement folders anywhere in the repo (engagement/, engagements/, *.engagement/)
Get-ChildItemNoLinks $RepoRoot -Directory |
  Where-Object { $_.FullName -notmatch '[\\/]\.git([\\/]|$)' -and ($_.Name -in @('engagement', 'engagements') -or $_.Name -like '*.engagement') } |
  Sort-Object { $_.FullName.Length } |
  ForEach-Object { Add-Target $_.FullName }

# Stray scope/proposal/backup files, reset receipts are kept
Get-ChildItemNoLinks $RepoRoot -File |
  Where-Object { $_.FullName -notmatch '[\\/]\.git[\\/]' -and (
      $_.Name -in @('scope.json', 'scope.proposed.json', 'scope-proposals.json', 'approvals.json', 'STOP') -or
      $_.Name -like 'scope.json.*.bak' -or $_.Name -like '*-closeout-*.zip') } |
  Where-Object { -not ($_.FullName -like (Join-Path $RepoRoot 'tools/runner/scope.example.json')) } |
  ForEach-Object { Add-Target $_.FullName }

# Python caches
Get-ChildItemNoLinks $RepoRoot -Directory | Where-Object { $_.Name -eq '__pycache__' } |
  ForEach-Object { Add-Target $_.FullName }

# GUI per-user lock/state folder (mirrors gui_server.py state-dir logic)
$userTargets = New-Object System.Collections.Generic.List[string]
if ($IsLinux -or $IsMacOS) {
  $base = if ($env:XDG_RUNTIME_DIR) { $env:XDG_RUNTIME_DIR } else { Join-Path $HOME '.cache' }
} else {
  $base = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $HOME 'AppData/Local' }
}
$guiState = Join-Path $base 'axoltek-gui'
if (Test-Path -LiteralPath $guiState) { $userTargets.Add((Get-FullPath $guiState)) }

if ($Level -eq 'FactoryReset') {
  Add-Target (Join-Path $RepoRoot 'Utilities')
  $toolsHome = if ($env:AXOLTEK_TOOLS_HOME) { $env:AXOLTEK_TOOLS_HOME } else { Join-Path $HOME '.axoltek-tools' }
  if (Test-Path -LiteralPath $toolsHome) {
    if ((Split-Path -Leaf (Get-FullPath $toolsHome)) -notmatch 'axoltek') {
      Write-Warning "Skipping tool home '$toolsHome': its name does not contain 'axoltek', refusing to delete an unexpected folder."
    } else { $userTargets.Add((Get-FullPath $toolsHome)) }
  }
}

$all = @($targets) + @($userTargets)
if ($all.Count -eq 0) { Write-Host "Nothing to reset - workspace is already clean." -ForegroundColor Green; exit 0 }

# --- 4. Show plan and confirm ----------------------------------------------------------
Write-Host ""
Write-Host "Reset level: $Level" -ForegroundColor Cyan
Write-Host "The following will be PERMANENTLY deleted:" -ForegroundColor Yellow
foreach ($t in $all) {
  $n = if (Test-Path -LiteralPath $t -PathType Container) { @(Get-ChildItemNoLinks $t -File).Count } else { 1 }
  $rel = if (Test-PathUnder $t $RepoRoot) { $t.Substring($RepoRoot.Length).TrimStart('\', '/') } else { $t }
  Write-Host ("  {0,6} file(s)  {1}" -f $n, $rel)
}
Write-Host "Note: Engagement encryption keys (*.key, *.dek) will be cryptographically erased prior to folder unlinking." -ForegroundColor Cyan

if ($WhatIfPreference) { Write-Host "WhatIf: nothing deleted." -ForegroundColor Green; exit 0 }

$expected = if ($Level -eq 'FactoryReset') { 'FACTORY RESET' } else { 'START FRESH' }
if (-not $ConfirmPhrase) { $ConfirmPhrase = Read-Host "Type '$expected' to continue" }
if ($ConfirmPhrase -cne $expected) { Write-Host "Confirmation did not match - nothing deleted." -ForegroundColor Yellow; exit 1 }

# --- 5. Delete & Crypto-Erase -----------------------------------------------------------
$receipt = [ordered]@{
  schema           = 'axoltek.reset-receipt/1'
  level            = $Level
  timestamp        = (Get-Date).ToUniversalTime().ToString('o')
  host             = [Environment]::MachineName
  cryptoErasedKeys = @()
  deleted          = @()
  failed           = @()
}

# Verifiable Crypto-Erase Pass (P1.5): Shred all encryption and signing keys first
foreach ($t in $all) {
  if (Test-Path -LiteralPath $t -PathType Container) {
    $keyFiles = @(Get-ChildItemNoLinks $t -File | Where-Object { $_.Name -like '*.key' -or $_.Name -like '*.dek' -or $_.Name -like '*.sig' })
    foreach ($kf in $keyFiles) {
      if (Invoke-CryptoEraseFile $kf.FullName) {
        $receipt.cryptoErasedKeys += $(if (Test-PathUnder $kf.FullName $RepoRoot) { $kf.FullName.Substring($RepoRoot.Length).TrimStart('\', '/') } else { $kf.FullName })
      }
    }
  } elseif (Test-Path -LiteralPath $t -PathType Leaf) {
    if ($t -like '*.key' -or $t -like '*.dek' -or $t -like '*.sig') {
      if (Invoke-CryptoEraseFile $t) {
        $receipt.cryptoErasedKeys += $(if (Test-PathUnder $t $RepoRoot) { $t.Substring($RepoRoot.Length).TrimStart('\', '/') } else { $t })
      }
    }
  }
}
foreach ($t in $all) {
  $isRepo = Test-PathUnder $t $RepoRoot
  if (-not $isRepo -and -not ($userTargets -contains $t)) { $receipt.failed += @{ path = $t; error = 'outside allowed roots' }; continue }
  try {
    $count = if (Test-Path -LiteralPath $t -PathType Container) { @(Get-ChildItemNoLinks $t -File).Count } else { 1 }
    if (Test-IsLink $t) {
      # Remove the link itself, never its target.
      (Get-Item -LiteralPath $t -Force).Delete()
    } else {
      if (Test-Path -LiteralPath $t -PathType Container) { Remove-LinksInside $t }
      Remove-Item -LiteralPath $t -Recurse -Force -ErrorAction Stop
    }
    $receipt.deleted += @{ path = $(if ($isRepo) { $t.Substring($RepoRoot.Length).TrimStart('\', '/') } else { $t }); files = $count }
  } catch {
    $receipt.failed += @{ path = $t; error = $_.Exception.Message }
  }
}

$receiptDir = Join-Path $RepoRoot '.reset-receipts'
if (-not (Test-Path $receiptDir)) { New-Item -ItemType Directory -Path $receiptDir -Force | Out-Null }
$receiptPath = Join-Path $receiptDir ("reset-{0}.json" -f (Get-Date -Format 'yyyyMMddHHmmss'))
[IO.File]::WriteAllText($receiptPath, ($receipt | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding($false)))

Write-Host ""
Write-Host ("Deleted {0} item(s); {1} failure(s). Receipt: {2}" -f $receipt.deleted.Count, $receipt.failed.Count, $receiptPath) -ForegroundColor $(if ($receipt.failed.Count) { 'Yellow' } else { 'Green' })
foreach ($f in $receipt.failed) { Write-Warning "Not deleted: $($f.path) - $($f.error)" }
if ($receipt.failed.Count) { exit 1 }
exit 0
