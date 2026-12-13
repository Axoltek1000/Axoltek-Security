# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors

<#
.SYNOPSIS
  Launch the Simple Cross-Platform GUI for Axoltek Security Posture & Purple-Team Platform.
.DESCRIPTION
  -Port is the first port tried; the server moves to the next free one and prints the real URL
  and a private sign-in link in this console.
#>
[CmdletBinding()]
param(
  [int]$Port = 8877
)

$scriptDir = $PSScriptRoot
$guiScript = Join-Path $scriptDir "tools/gui_server.py"
$probe = "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)"

function Wait-BeforeClose {
  # A double-clicked window would otherwise close before the error can be read (UX-13).
  try { [void](Read-Host "Press Enter to close") } catch { }
}

# CQ-17: prefer the py launcher; "python" may be the Windows Store alias stub, which Get-Command finds
# but which cannot run anything. Each candidate must actually run Python 3.8+ before it is used.
$pyExe = $null
$pyArgs = @()
# An activated virtual environment (or a .venv next to this script) wins: that is where the user ran
# "pip install -r tools/axoltek/requirements.txt", so the GUI must not fall back to the system Python.
$pyCands = @()
foreach ($venvRoot in @($env:VIRTUAL_ENV, (Join-Path $scriptDir ".venv"))) {
  if (-not $venvRoot) { continue }
  foreach ($venvPy in @((Join-Path $venvRoot "Scripts/python.exe"), (Join-Path $venvRoot "bin/python"))) {
    if (Test-Path -LiteralPath $venvPy -PathType Leaf) { $pyCands += @{ Exe = $venvPy; Args = @() }; break }
  }
}
# Self-healing Python: a verified interpreter (3.11+ with the report packages) or a private environment built by
# tools/ensure-python-env.ps1, first on PATH so the scripts the GUI starts use it too. Falls back to the list below.
$ensurePyEnv = Join-Path $scriptDir "tools/ensure-python-env.ps1"
if (Test-Path -LiteralPath $ensurePyEnv) {
  try {
    $ensured = & $ensurePyEnv | Select-Object -Last 1
    if ($ensured -and (Test-Path -LiteralPath "$ensured")) {
      $pyCands = @(@{ Exe = "$ensured"; Args = @() }) + $pyCands
      $env:PATH = (Split-Path "$ensured" -Parent) + [IO.Path]::PathSeparator + $env:PATH
    }
  } catch { Write-Warning "Python environment check failed: $($_.Exception.Message)" }
}
$pyCands += @(@{ Exe = "py"; Args = @("-3") }, @{ Exe = "python3"; Args = @() }, @{ Exe = "python"; Args = @() })
foreach ($cand in $pyCands) {
  if (-not (Get-Command $cand.Exe -ErrorAction SilentlyContinue)) { continue }
  try {
    & $cand.Exe @($cand.Args + @("-c", $probe)) *> $null
    if ($LASTEXITCODE -eq 0) { $pyExe = $cand.Exe; $pyArgs = $cand.Args; break }
  } catch { }
}

if ($pyExe) {
  Write-Host "Starting the Web GUI with $pyExe (first port tried: $Port). This console shows its URL and private sign-in link." -ForegroundColor Cyan
  & $pyExe @($pyArgs + @($guiScript, "$Port"))
  $rc = $LASTEXITCODE
  if ($rc -eq 2) {
    # The app was already open: the browser now shows it (signed in again). Not an error.
    Write-Host "The app was already open. Your browser now shows it. You can close this window." -ForegroundColor Cyan
    exit 0
  }
  if ($rc -ne 0) {
    Write-Host "The GUI did not start, or stopped with an error (exit code $rc). Read the messages above." -ForegroundColor Red
    Wait-BeforeClose
    exit $rc
  }
} else {
  Write-Host "The Web GUI needs Python 3.8 or later, and none was found." -ForegroundColor Yellow
  Write-Host "  - Install it from https://www.python.org/downloads/ (tick 'Add python.exe to PATH'), or: winget install Python.Python.3.12"
  Write-Host "  - If 'python' opens the Microsoft Store, that is the Store alias stub: install Python, or turn the alias off"
  Write-Host "    in Settings > Apps > Advanced app settings > App execution aliases."
  # The Axoltek app needs Python. This launcher never starts the console runner instead (no loop back into
  # easy-run, and nobody ends up typing approvals into a console by surprise).
  Write-Host "After installing Python, run easy-gui (or double-click easy-run) again."
  Wait-BeforeClose
  exit 1
}
