# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
<#
.SYNOPSIS
  Finds (or builds) a Python that can actually run the Axoltek report engine, whatever Python the machine has.

.DESCRIPTION
  The platform needs Python 3.11+ with jinja2, jsonschema and cryptography (hash-locked in
  tools/axoltek/requirements.txt). Machines differ: Python too old, Python too new (a pre-release with
  no tested packages), the right Python without the packages, several Pythons where "python" is the wrong one.
  This script makes that irrelevant. It prints ONE line to stdout: the full path of a verified python
  executable (messages go to stderr, so callers can capture stdout). Exit 0 = usable, 1 = nothing usable.

  Order of attempts (first that imports all three packages on Python >= 3.11 wins):
    1. an activated virtual environment ($env:VIRTUAL_ENV)
    2. <repo>/.venv
    3. <repo>/.venv-axoltek   (the environment this script builds; the only folder it ever deletes)
    4. any Python on the machine that already has the packages
  If none works it BUILDS <repo>/.venv-axoltek from, in this order:
    a. a Python 3.13 / 3.12 / 3.11 found on the machine (the tested range),
    b. a Python 3.13 that `uv` downloads (no admin rights, nothing system-wide changes),
    c. a newer Python on the machine (3.14+), as a last resort,
  then installs the packages with `pip install --require-hashes` (never unpinned or unhashed).

.PARAMETER NoCreate  Only look for a usable Python; never build an environment or touch the network.
#>
[CmdletBinding()]
param([switch]$NoCreate)

$ErrorActionPreference = 'Stop'
$toolsDir  = $PSScriptRoot
$repoRoot  = Split-Path $toolsDir -Parent
$reqFile   = Join-Path $toolsDir 'axoltek/requirements.txt'
$ownVenv   = Join-Path $repoRoot '.venv-axoltek'
$onWindows = ($env:OS -eq 'Windows_NT')
$venvPy    = if ($onWindows) { 'Scripts/python.exe' } else { 'bin/python' }
$MinMinor  = 11            # lowest supported 3.x (README / ARCHITECTURE)
$TestedMax = 13            # newest 3.x the CI tests

function Say([string]$m) { [Console]::Error.WriteLine("[python-env] $m") }

# Run a native command without PowerShell turning stderr into a terminating error (5.1 + Stop).
function Invoke-Quiet([string]$Exe, [string[]]$ExeArgs) {
  $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
  try {
    $out = & $Exe @ExeArgs 2>&1 | ForEach-Object { "$_" }
    $rc = $LASTEXITCODE
  } catch { $out = @("$($_.Exception.Message)"); $rc = 1 } finally { $ErrorActionPreference = $prev }
  [pscustomobject]@{ Rc = $rc; Out = ($out -join "`n") }
}

# 3.13 -> 313; $null if it is not a working CPython 3 (the Windows Store alias stub fails here).
function Get-PyVersion([string]$Exe, [string[]]$Pre = @()) {
  $r = Invoke-Quiet $Exe ($Pre + @('-c', 'import sys; print(sys.version_info[0]*100+sys.version_info[1])'))
  if ($r.Rc -eq 0 -and $r.Out.Trim() -match '^(\d+)$') { return [int]$Matches[1] }
  return $null
}
function Test-Deps([string]$Exe, [string[]]$Pre = @()) {
  (Invoke-Quiet $Exe ($Pre + @('-c', 'import jinja2, jsonschema, cryptography'))).Rc -eq 0
}
function Test-Usable([string]$Exe) {
  if (-not (Test-Path -LiteralPath $Exe)) { return $false }
  $v = Get-PyVersion $Exe
  return ($null -ne $v -and $v -ge (300 + $MinMinor) -and (Test-Deps $Exe))
}
function Emit([string]$Exe) { Write-Output $Exe; exit 0 }

# Every Python the machine offers, as @{ Exe; Pre; Minor } (works with the classic py launcher, the
# new Python install manager, python3.x aliases and plain python).
function Get-Candidates {
  $list = @()
  $seen = @{}
  $defs = @()
  foreach ($m in 13, 12, 11, 14, 15, 16) {
    $defs += , @{ Exe = 'py'; Pre = @("-3.$m") }
    $defs += , @{ Exe = "python3.$m"; Pre = @() }
  }
  $defs += , @{ Exe = 'py'; Pre = @('-3') }
  $defs += , @{ Exe = 'python3'; Pre = @() }
  $defs += , @{ Exe = 'python'; Pre = @() }
  foreach ($d in $defs) {
    $cmd = Get-Command $d.Exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $cmd) { continue }
    $v = Get-PyVersion $cmd.Source $d.Pre
    if ($null -eq $v -or $v -lt (300 + $MinMinor)) { continue }
    # Resolve to the real interpreter so the result is a plain path (not "py -3.13").
    $real = Invoke-Quiet $cmd.Source ($d.Pre + @('-c', 'import sys; print(sys.executable)'))
    $path = $real.Out.Trim()
    if ($real.Rc -ne 0 -or -not $path -or $seen.ContainsKey($path.ToLowerInvariant())) { continue }
    $seen[$path.ToLowerInvariant()] = $true
    $list += , @{ Exe = $path; Pre = @(); Minor = ($v - 300) }
  }
  return $list
}

# ---- 1-3: environments that already work --------------------------------------------------------
$envs = @()
if ($env:VIRTUAL_ENV) { $envs += (Join-Path $env:VIRTUAL_ENV $venvPy) }
$envs += (Join-Path (Join-Path $repoRoot '.venv') $venvPy)
$envs += (Join-Path $ownVenv $venvPy)
foreach ($e in $envs) { if (Test-Usable $e) { Emit $e } }

# ---- 4: a machine Python that already has the packages ------------------------------------------
$cands = Get-Candidates
foreach ($c in ($cands | Where-Object { $_.Minor -le $TestedMax } | Sort-Object { - $_.Minor })) { if (Test-Deps $c.Exe) { Emit $c.Exe } }
foreach ($c in ($cands | Where-Object { $_.Minor -gt $TestedMax })) { if (Test-Deps $c.Exe) { Emit $c.Exe } }

if ($NoCreate) { Say 'No usable Python with the report packages was found (-NoCreate: not building one).'; exit 1 }
if (-not (Test-Path -LiteralPath $reqFile)) { Say "Missing $reqFile"; exit 1 }

# ---- build <repo>/.venv-axoltek -------------------------------------------------------------------
function Remove-OwnVenv {
  # Safety: only ever delete the folder this script creates, and only if it sits directly under the repo.
  if ((Test-Path -LiteralPath $ownVenv) -and ((Split-Path (Resolve-Path -LiteralPath $ownVenv).Path -Parent) -eq (Resolve-Path -LiteralPath $repoRoot).Path) -and ((Split-Path $ownVenv -Leaf) -eq '.venv-axoltek')) {
    Remove-Item -LiteralPath $ownVenv -Recurse -Force -ErrorAction SilentlyContinue
  }
}

function Install-Packages([string]$Py) {
  # pip when the venv has it, otherwise uv. Always hash-locked.
  $hasPip = (Invoke-Quiet $Py @('-m', 'pip', '--version')).Rc -eq 0
  if ($hasPip) {
    $r = Invoke-Quiet $Py @('-m', 'pip', 'install', '--disable-pip-version-check', '--require-hashes', '-r', $reqFile)
  } else {
    $uv = Get-Command uv -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $uv) { return [pscustomobject]@{ Rc = 1; Out = 'venv has no pip and uv is not installed' } }
    $r = Invoke-Quiet $uv.Source @('pip', 'install', '--python', $Py, '--require-hashes', '-r', $reqFile)
  }
  return $r
}

function Try-Build([string]$Label, [scriptblock]$Create) {
  Say "Building an isolated Python environment ($Label). First run only; this needs internet access."
  Remove-OwnVenv
  $c = & $Create
  $py = Join-Path $ownVenv $venvPy
  if ($c.Rc -ne 0 -or -not (Test-Path -LiteralPath $py)) { Say "  could not create the environment: $($c.Out)"; Remove-OwnVenv; return $null }
  $i = Install-Packages $py
  if ($i.Rc -ne 0) { Say "  package install failed:`n$($i.Out)"; Remove-OwnVenv; return $null }
  if (Test-Usable $py) { return $py }
  Say '  the environment was created but the packages still do not import.'; Remove-OwnVenv; return $null
}

$uvCmd = Get-Command uv -ErrorAction SilentlyContinue | Select-Object -First 1
$ordered = @()
$ordered += @($cands | Where-Object { $_.Minor -le $TestedMax } | Sort-Object { - $_.Minor } | ForEach-Object { @{ Label = "Python 3.$($_.Minor)"; Cand = $_; Uv = $false } })
if ($uvCmd) { $ordered += , @{ Label = 'Python 3.13 downloaded by uv'; Cand = $null; Uv = $true } }
$ordered += @($cands | Where-Object { $_.Minor -gt $TestedMax } | ForEach-Object { @{ Label = "Python 3.$($_.Minor) (newer than the tested range)"; Cand = $_; Uv = $false } })

foreach ($o in $ordered) {
  $res = if ($o.Uv) {
    Try-Build $o.Label { Invoke-Quiet $uvCmd.Source @('venv', '--python', '3.13', $ownVenv) }
  } else {
    $base = $o.Cand.Exe
    Try-Build $o.Label { Invoke-Quiet $base @('-m', 'venv', $ownVenv) }
  }
  if ($res) { Say "Ready: $res"; Emit $res }
}

Say 'No Python that can run the report engine was found, and one could not be built.'
Say 'Install Python 3.13 (recommended), then run this again:'
if ($onWindows) {
  Say '  py install 3.13          (Python install manager)    or    winget install Python.Python.3.13'
} else {
  Say '  install python3.13 from your package manager, or from https://www.python.org/downloads/'
}
Say 'Python 3.11, 3.12 and 3.13 are tested. The packages are installed automatically into a private folder (.venv-axoltek).'
exit 1
