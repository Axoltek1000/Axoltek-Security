# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
<#
.SYNOPSIS
  Preflight / doctor check. Reports what is installed and what to add before running
  an assessment. Read-only and informational — changes nothing. Exit 0 always.

.EXAMPLE
  ./check-prereqs.ps1
#>
[CmdletBinding()] param()

# Auto-discover portable tools in Utilities folder if present
$utilDir = Join-Path $PSScriptRoot "..\Utilities"
if (Test-Path $utilDir) {
  Get-ChildItem -Path $utilDir -Recurse -Filter "*.exe" -ErrorAction SilentlyContinue | ForEach-Object {
    $dirPath = $_.DirectoryName
    if ($env:PATH -notlike "*$dirPath*") { $env:PATH = "$dirPath;$env:PATH" }
  }
}

# Verified release binaries from the one-click installer (install.ps1 'release') live in ~/.axoltek-tools/bin.
# APPEND that folder to this session's PATH (never prepend: it must not shadow system copies of pwsh/python/git).
$axoToolsBin = Join-Path (Join-Path $HOME '.axoltek-tools') 'bin'
if ((Test-Path -LiteralPath $axoToolsBin) -and (($env:PATH -split [IO.Path]::PathSeparator) -notcontains $axoToolsBin)) { $env:PATH = $env:PATH.TrimEnd([IO.Path]::PathSeparator) + [IO.Path]::PathSeparator + $axoToolsBin }

# Identity-checked where tools.json defines detect.identity (nuclei, trufflehog, ...): a same-named program
# such as a Python venv's httpx.exe does not count (runner/ToolResolve.ps1).
. (Join-Path $PSScriptRoot 'runner/ToolResolve.ps1')
function Test-Cmd($n){ if (Get-AxoToolIdentitySpec (Get-AxoToolsJsonEntry $n)) { return (Test-AxoltekTool $n) } [bool](Get-Command $n -ErrorAction SilentlyContinue) }
function Row($name, $ok, $note){
  $mark = if ($ok) { "OK " } else { "-- " }
  $col  = if ($ok) { "Green" } else { "Yellow" }
  Write-Host ("  [{0}] {1,-22} {2}" -f $mark, $name, $note) -ForegroundColor $col
}

Write-Host "=== Playbook preflight ===" -ForegroundColor Cyan

# PowerShell: this session, plus whether pwsh 7 is installed (the launchers prefer it; Linux/macOS need it)
$psv = $PSVersionTable.PSVersion
Row "PowerShell $($psv.Major).$($psv.Minor)" ($psv.Major -ge 5) $(if ($psv.Major -ge 7) { "(7+ ideal)" } else { "(this session; works, 7+ recommended for cross-platform + ScubaGear)" })
$pwshVer = ''
$pwshCmd = Get-Command pwsh -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if ($pwshCmd) {
  try { $pwshVer = "$(& $pwshCmd.Source -NoProfile -NoLogo -Command '$PSVersionTable.PSVersion.ToString()' 2>$null)".Trim() } catch { $pwshVer = '' }
}
$pwshOk = ($pwshVer -match '^(\d+)\.') -and ([int]$Matches[1] -ge 7)
Row "pwsh (PowerShell 7+)" $pwshOk $(if ($pwshOk) { $pwshVer } elseif ($pwshCmd) { "found but version unknown/old ($pwshVer)" } else { "not found: winget install Microsoft.PowerShell (required on Linux/macOS)" })

# Python 3.8+ for the GUI. Each candidate is executed: the Windows Store 'python' alias stub only prints an install hint.
# An activated virtual environment wins (that is where the user installed the requirements).
$pyOk = $false; $pyNote = "not found: needed for the GUI (python.org or winget install Python.Python.3.12)"
$pyExe = $null; $pyArgs = @()
$pyCands = @()
if ($env:VIRTUAL_ENV) {
  foreach ($venvPy in @((Join-Path $env:VIRTUAL_ENV 'Scripts/python.exe'), (Join-Path $env:VIRTUAL_ENV 'bin/python'))) {
    if (Test-Path -LiteralPath $venvPy -PathType Leaf) { $pyCands += @{ Exe = $venvPy; Args = @(); Label = 'venv' }; break }
  }
}
$pyCands += @(@{ Exe = 'py'; Args = @('-3') }, @{ Exe = 'python3'; Args = @() }, @{ Exe = 'python'; Args = @() })
foreach ($cand in $pyCands) {
  $c = Get-Command $cand.Exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
  if (-not $c) { continue }
  if ($cand.Label) { $cand.Exe = $cand.Label }
  $v = ''
  try { $v = "$(& $c.Source @($cand.Args) -c 'import sys; print(sys.version_info[0], sys.version_info[1], sys.version_info[2])' 2>$null)".Trim() } catch { $v = '' }
  if ($v -match '^(\d+) (\d+) (\d+)$') {
    $vs = "$($Matches[1]).$($Matches[2]).$($Matches[3])"
    if ([int]$Matches[1] -eq 3 -and [int]$Matches[2] -ge 8) { $pyOk = $true; $pyNote = "$vs via $($cand.Exe)"; $pyExe = $c.Source; $pyArgs = @($cand.Args); break }
    $pyNote = "$($cand.Exe) is Python $vs (3.8+ needed for the GUI)"
  } elseif ($c.Source -match 'WindowsApps') {
    $pyNote = "only the Microsoft Store 'python' alias stub was found; install Python 3.8+ (python.org or winget)"
  }
}
Row "Python 3.8+" $pyOk $pyNote

# Report engine + GUI trust/intel panels need these packages (hash-locked requirements file).
if ($pyExe) {
  # No quotes inside the -c code: Windows PowerShell 5.1 and pwsh 7 quote native arguments differently.
  # The leading argv count proves the probe itself ran (an empty/garbled result is not "all present").
  $probe = ''
  try { $probe = "$(& $pyExe @pyArgs -c 'import importlib.util as u, sys; print(len(sys.argv), *[m for m in sys.argv[1:] if u.find_spec(m) is None])' jinja2 jsonschema cryptography 2>$null)".Trim() } catch { $probe = '' }
  if ($probe -match '^4(?: (.*))?$') { $missingPkgs = "$($Matches[1])".Trim() } else { $missingPkgs = 'jinja2/jsonschema/cryptography (check failed)' }
  $pkgOk = ($missingPkgs -eq '')
  Row "Python packages" $pkgOk $(if ($pkgOk) { "jinja2, jsonschema, cryptography importable" } else { "missing: $missingPkgs -> python -m pip install --require-hashes -r tools/axoltek/requirements.txt" })
}

Write-Host "`nPackage managers (need at least one to auto-install tools):" -ForegroundColor Cyan
$mgrs = [ordered]@{ winget="preferred on Win11"; scoop="best for CLI tools (scoop.sh)"; choco="chocolatey.org"; pipx="Python CLI tools (isolated)"; pip="Python packages only (not a system package manager)"; go="pinned 'go install' entries"; git="pinned git-based installs" }
$anyMgr = $false
foreach ($m in $mgrs.Keys) { $has = Test-Cmd $m; if ($has -and $m -in 'winget', 'scoop', 'choco') { $anyMgr = $true }; Row $m $has $mgrs[$m] }
if (-not $anyMgr) { Write-Host "    -> No system package manager (winget/scoop/choco). Install scoop (scoop.sh) or chocolatey, then run tools\install.ps1" -ForegroundColor Yellow }

Write-Host "`nCore assessment tools:" -ForegroundColor Cyan
Row "nmap" (Test-Cmd nmap) "core discovery/scan (tools\install.ps1 -Category core)"
Row "jq"   (Test-Cmd jq)   "needed only for the bash scope guard on Linux/macOS"

Write-Host "`nCommon FOSS tools (install per engagement scope):" -ForegroundColor Cyan
foreach ($t in "nuclei","httpx","subfinder","naabu","trivy","scoutsuite","prowler","hashcat","trufflehog","gitleaks") {
  $why = ""
  if (Get-AxoToolIdentitySpec (Get-AxoToolsJsonEntry $t)) { $r = Resolve-AxoltekTool $t; if (-not $r.Path -and $r.Impostor) { $why = "a different program named $t was found ($($r.Impostor)); install $($r.Expect)" } }
  Row $t (Test-Cmd $t) $why
}

Write-Host "`nPlaybook files:" -ForegroundColor Cyan
$root = Split-Path $PSScriptRoot -Parent
Row "tools/tools.json" (Test-Path (Join-Path $PSScriptRoot "tools.json")) ""
Row "runner/Invoke-SafeScan.ps1" (Test-Path (Join-Path $PSScriptRoot "runner/Invoke-SafeScan.ps1")) "scope guard"
Row "marketplace.json" (Test-Path (Join-Path $root ".claude-plugin/marketplace.json")) ""
Row "gui_server.py" (Test-Path (Join-Path $PSScriptRoot "gui_server.py")) "local GUI (needs Python 3.8+)"

# Engagement data must not sync to a consumer cloud (DOM-15 / SEC-18): the default ./engagement lives in this repo.
. (Join-Path $PSScriptRoot 'runner/CloudSync.ps1')
$inSync = [bool](Get-CloudSyncProvider $root)
Row "repo not cloud-synced" (-not $inSync) $(if ($inSync) { "repo is cloud-synced: keep engagements in the local folder $(Get-LocalEngagementsRoot) (the GUI does this; docs/DATA-HANDLING.md)" } else { "" })

Write-Host "`nGuidance:" -ForegroundColor Cyan
Write-Host "  - Use a dedicated assessment workstation where possible; installing security"
Write-Host "    tools on a corporate device may need approval and can trigger EDR."
Write-Host "  - Next: tools\install.ps1 -List   then   tools\new-engagement.ps1 -Name '...'"
