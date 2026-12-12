# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
#Requires -Version 7
<#
.SYNOPSIS
  Local Automated CI/CD Test Pipeline for the Axoltek Platform.

.DESCRIPTION
  Runs the 13 automated test phases below, the same ones the CI test job runs (.github/workflows/ci.yml
  calls this script), locally on Windows, Linux, or macOS without requiring external network access
  or remote GitHub runner dispatch (preserving privacy of local engagement data).

  Phases 5-10 and the two pytest slices of Phase 12 are subsets of the Phase 2 full suite: they are
  skipped when Phase 2 runs in the same call (run them on their own with -Phases).

  Phases:
    Phase 1: Lint & Static Syntax (Python py_compile, pwsh AST parser, UTF-8 no-BOM check,
             Windows PowerShell 5.1 compatibility: no non-ASCII outside comments)
    Phase 2: Axoltek Unit & Trust Boundary Test Suite (pytest tools/axoltek/tests)
    Phase 3: Scope Guard & Tool Argument Policy Harness (Test-GuardArgs.ps1; test-guard-args.sh when bash + jq exist)
    Phase 4: Report Generation, HTML CSP & Credential Masking Harness (Test-ReportHarness.ps1)
    Phase 5: Report v2 Deterministic Facts Core, Citation Validator & Jinja2 Renderer Suite
    Phase 6: Router, Guard Broker & Agentic Loop Suite (Phase P3)
    Phase 7: AI Script Gate & AST Allowlist Suite (Phase P4)
    Phase 8: Compromise Detection & Threat Intel Suite (Phase P5)
    Phase 9: Attack Graph, Detection-as-Code & Drift Suite (Phase P6)
    Phase 10: Compliance, Retention & Release Packaging Suite (Phase P7)
    Phase 11: GUI Light/Dark Text Contrast (test-gui-contrast.mjs - WCAG AA 4.5:1) and the war-room responsive test
             (test-warroom-responsive.mjs - contract 5.5 rules 1-9); both skip without Node or Chrome/Edge
    Phase 12: AI-Adversary Defence Kit lanes (guard, intel, detect, discovery, remediate, report, respond, govern)
              plus the Wave-4 alert service suites (test_alerting_*) and Axoltek firmware v2.8
              device module suite (test_device_v28_*), then the remediation catalogue and
              org profile validators (python -m axoltek.remediation validate / axoltek.profiles validate)
    Phase 13: GUI end-to-end scenarios S1-S11 against SIMULATED hosts, per GUI language
              (test-gui-e2e.mjs via the test-only tools/tests/e2e/gui_sim_launcher.py; skips with a note
              without Node 22+ or Chrome/Edge unless -RequireBrowser)

  All pytest runs use "python -m pytest" (see Invoke-AxoPytest) so Application Control
  policies that block pytest.exe do not break the pipeline.

.PARAMETER Phases
  Array of phase numbers to run (default: 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13).

.PARAMETER RequireBrowser
  Phases 11 and 13: fail instead of skipping when Node.js (22+ for Phase 13, built-in WebSocket) or
  Chrome/Edge is missing.

.PARAMETER Strict
  Fail the run when ANY step is skipped because a prerequisite is missing (bash/jq, Node, a browser, ...).
  Without it a skipped step is reported as SKIP (never as PASS) and does not fail the run.

.PARAMETER E2ELangs
  Phase 13: GUI languages to test, "all" (default; the 10 GUI languages) or a list such as "en,de,ja".

.PARAMETER E2EScenarios
  Phase 13: scenarios to run, "all" (default) or a list such as "S1,S2,S5".

.PARAMETER E2ETextOnly
  Phase 13: skip the pixel-geometry checks that need CJK fonts (S10 target size, reflow, text spacing; S11).
  Used on CI Linux runners, which have no CJK fonts.

.PARAMETER E2EResults
  Phase 13: optional path for the JSON results (keep it outside the repository; it is not a committed file).

.PARAMETER PytestDeselect
  Optional pytest node ids to deselect in every pytest phase (environmental failures only,
  e.g. tools/axoltek/tests/test_crypto.py::test_wrap_unwrap_dpapi).

.PARAMETER StopOnFail
  Stop execution immediately upon first phase failure (default: true).

.PARAMETER RepoRoot
  Repository root (default: two levels above this script).

.EXAMPLE
  pwsh -File tools/tests/Invoke-TestPipeline.ps1
  pwsh -File tools/tests/Invoke-TestPipeline.ps1 -Phases 1,2
  pwsh -File tools/tests/Invoke-TestPipeline.ps1 -Phases 13 -E2ELangs en,de,ja -RequireBrowser
#>

[CmdletBinding()]
param(
  [object[]]$Phases = @(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13),
  [switch]$StopOnFail = $true,
  [string]$RepoRoot = "",
  [string[]]$PytestDeselect = @(),
  [switch]$RequireBrowser,
  [switch]$Strict,
  [string[]]$E2ELangs = @("all"),
  [string[]]$E2EScenarios = @("all"),
  [switch]$E2ETextOnly,
  [string]$E2EResults = ""
)

$ErrorActionPreference = "Stop"

$selectedPhases = @()
foreach ($item in $Phases) {
  foreach ($sub in "$item".Split(',')) {
    if ($sub.Trim() -match '^\d+$') {
      $selectedPhases += [int]$sub.Trim()
    }
  }
}
if ($selectedPhases.Count -eq 0) { $selectedPhases = @(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13) }

# -E2ELangs / -E2EScenarios accept "en,de,ja" (pwsh -File), en,de,ja inside a pwsh session (bound as an array)
# and "en de ja": every form is split on commas and white space and joined with commas for the test.
function Join-E2EList([string[]]$Items) {
  $parts = @($Items | ForEach-Object { "$_" -split '[,\s]+' } | Where-Object { $_ })
  if ($parts.Count -eq 0) { return "all" }
  return ($parts -join ',')
}
$E2ELangList = Join-E2EList $E2ELangs
$E2EScenarioList = Join-E2EList $E2EScenarios

# Phases 5-10 and the two pytest slices of Phase 12 are subsets of the Phase 2 full suite. They are useful
# on their own (-Phases 5) but only double the run time after Phase 2, so they are skipped when it runs.
$subsetPhases = @(5, 6, 7, 8, 9, 10)
$fullSuiteSelected = 2 -in $selectedPhases
if ($fullSuiteSelected) {
  $coveredPhases = @($selectedPhases | Where-Object { $_ -in $subsetPhases })
  if ($coveredPhases.Count -gt 0) {
    Write-Host "Phases $($coveredPhases -join ', ') are pytest subsets already covered by Phase 2; not run twice." -ForegroundColor Gray
  }
  $selectedPhases = @($selectedPhases | Where-Object { $_ -notin $subsetPhases })
}

if (-not $RepoRoot) {
  $RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
}
$RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path.TrimEnd('\', '/')
$toolsDir = Join-Path $RepoRoot "tools"
$env:PYTHONPATH = $toolsDir

$startTime = [Diagnostics.Stopwatch]::StartNew()
$results = [ordered]@{}

# pytest runs as "python -m pytest" (never pytest.exe): Windows Application Control /
# Smart App Control can block the uv-generated pytest.exe shim (os error 4551), while
# python.exe itself is allowed. PYTHONPATH=tools is set above. -p no:cacheprovider keeps
# .pytest_cache out of the tree. -PytestDeselect forwards --deselect node ids (for
# documented environmental failures only, e.g. DPAPI on a profile without a user key).
# P3 supply chain: the tests run against the HASH-LOCKED dependency set (tools/axoltek/requirements.txt),
# never "newest from PyPI". In CI (or without uv) the interpreter that ci.yml installed with
# --require-hashes is used directly; locally uv builds the env from the same locked file.
$script:AxoPythonNoteShown = $false
function Write-AxoPythonFallbackNote {
  if (-not $script:AxoPythonNoteShown) {
    Write-Host "   NOTE  uv not found: Python steps use 'python' from PATH, NOT the hash-locked dependency set (tools/axoltek/requirements.txt)." -ForegroundColor Yellow
    $script:AxoPythonNoteShown = $true
  }
}

function Invoke-AxoPytest {
  $req = Join-Path $toolsDir (Join-Path 'axoltek' 'requirements.txt')
  $testArgs = @('-m', 'pytest') + @($args) + @('-p', 'no:cacheprovider')
  foreach ($d in $PytestDeselect) { if ($d) { $testArgs += @('--deselect', $d) } }
  if ($env:CI) {
    & python @testArgs
  } elseif (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    Write-AxoPythonFallbackNote
    & python @testArgs
  } else {
    & uv run --no-project --with-requirements $req python @testArgs
  }
}

# Every other Python step (Phase 1 py_compile, Phase 12 validators) runs on the SAME interpreter as
# Invoke-AxoPytest: in CI the one ci.yml installed with --require-hashes, locally the uv env built from the
# hash-locked tools/axoltek/requirements.txt. Only without uv does it fall back to python on PATH (with a note).
function Invoke-AxoPython {
  $req = Join-Path $toolsDir (Join-Path 'axoltek' 'requirements.txt')
  if ($env:CI) {
    & python @args
  } elseif (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    Write-AxoPythonFallbackNote
    & python @args
  } else {
    & uv run --no-project --with-requirements $req python @args
  }
}

# Bash for the Phase 3 twin. On Windows, Git Bash first (git --exec-path, then the usual install folders);
# the WSL shims (System32\bash.exe, WindowsApps alias) only last, because with no Linux distribution
# installed they fail. A candidate is used only if "bash -c true" runs, exits 0 and prints a marker.
function Test-AxoWslShim([string]$Path) {
  $p = $Path.Replace('/', '\').ToLowerInvariant()
  return ($p.EndsWith('\system32\bash.exe') -or $p.Contains('\windowsapps\'))
}

function Resolve-AxoBash {
  $cands = New-Object System.Collections.Generic.List[string]
  if ($IsWindows) {
    $git = Get-Command git -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($git) {
      $exec = $null
      try { $exec = (& $git.Source --exec-path 2>$null | Select-Object -First 1) } catch { $exec = $null }
      if ($exec -and "$exec".Trim()) {
        # <git>/mingw64/libexec/git-core -> <git>
        $root = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent "$exec".Trim()))
        if ($root) {
          $cands.Add((Join-Path $root 'bin\bash.exe'))
          $cands.Add((Join-Path $root 'usr\bin\bash.exe'))
        }
      }
      # <git>/cmd/git.exe -> <git>/bin/bash.exe
      $cands.Add((Join-Path (Split-Path -Parent (Split-Path -Parent $git.Source)) 'bin\bash.exe'))
    }
    foreach ($base in @($env:ProgramFiles, $env:ProgramW6432, ${env:ProgramFiles(x86)})) {
      if ($base) { $cands.Add((Join-Path $base 'Git\bin\bash.exe')) }
    }
    if ($env:LOCALAPPDATA) { $cands.Add((Join-Path $env:LOCALAPPDATA 'Programs\Git\bin\bash.exe')) }
  }
  foreach ($c in @(Get-Command bash -CommandType Application -All -ErrorAction SilentlyContinue)) { $cands.Add($c.Source) }
  $uniq = @($cands | Where-Object { $_ } | Select-Object -Unique)
  $ordered = @($uniq | Where-Object { -not (Test-AxoWslShim $_) }) + @($uniq | Where-Object { Test-AxoWslShim $_ })
  foreach ($c in $ordered) {
    if (-not (Test-Path -LiteralPath $c -PathType Leaf)) { continue }
    try {
      $out = & $c -c 'true && echo axoltek-bash-ok' 2>$null
      if ($LASTEXITCODE -eq 0 -and ((@($out) -join '').Trim() -eq 'axoltek-bash-ok')) { return $c }
    } catch { continue }
  }
  return $null
}

function Write-PhaseHeader([int]$PhaseNum, [string]$Title) {
  Write-Host ""
  Write-Host "=======================================================================" -ForegroundColor Cyan
  Write-Host "  [PHASE $PhaseNum] $Title" -ForegroundColor Cyan
  Write-Host "=======================================================================" -ForegroundColor Cyan
}

# A step whose prerequisite is missing calls Skip-Step: it is reported as SKIP, never as PASS.
# -Strict turns every skip into a failure; -RequireBrowser does so for -Browser skips (Node, Chrome/Edge).
$script:SkipMarker = 'AXO-PIPELINE-SKIP|'
function Skip-Step([string]$Reason, [switch]$Browser) {
  $kind = if ($Browser) { 'browser' } else { 'tool' }
  throw ($script:SkipMarker + $kind + '|' + $Reason)
}

function Invoke-Step([string]$Name, [scriptblock]$Action) {
  Write-Host ">> Executing: $Name..." -ForegroundColor Yellow
  $sw = [Diagnostics.Stopwatch]::StartNew()
  try {
    & $Action
    $sw.Stop()
    Write-Host "   PASS  $Name ($([Math]::Round($sw.Elapsed.TotalSeconds, 2))s)" -ForegroundColor Green
    return @{ Success = $true; Skipped = $false; Elapsed = $sw.Elapsed.TotalSeconds; Error = $null }
  } catch {
    $sw.Stop()
    $msg = "$($_.Exception.Message)"
    if ($msg.StartsWith($script:SkipMarker)) {
      $parts = $msg.Substring($script:SkipMarker.Length).Split('|', 2)
      $isBrowser = $parts[0] -eq 'browser'
      $reason = if ($parts.Count -gt 1) { $parts[1] } else { 'prerequisite missing' }
      if ($Strict -or ($isBrowser -and $RequireBrowser)) {
        $flag = if ($Strict) { '-Strict' } else { '-RequireBrowser' }
        Write-Host "   FAIL  $Name (skipped, but $flag forbids skips)" -ForegroundColor Red
        Write-Host "         $reason" -ForegroundColor Red
        return @{ Success = $false; Skipped = $true; Elapsed = $sw.Elapsed.TotalSeconds; Error = "skipped under ${flag}: $reason" }
      }
      Write-Host "   SKIP  $Name ($reason)" -ForegroundColor Yellow
      return @{ Success = $true; Skipped = $true; Elapsed = $sw.Elapsed.TotalSeconds; Error = $null; Reason = $reason }
    }
    Write-Host "   FAIL  $Name ($([Math]::Round($sw.Elapsed.TotalSeconds, 2))s)" -ForegroundColor Red
    Write-Host "         $msg" -ForegroundColor Red
    return @{ Success = $false; Skipped = $false; Elapsed = $sw.Elapsed.TotalSeconds; Error = $msg }
  }
}

# A Node test that skips itself prints "SKIP  ..." and exits 0: surface that as a skip, not a pass.
function Get-SelfSkipLine($Output) {
  return (@($Output) | ForEach-Object { "$_" } | Where-Object { $_ -match '^\s*SKIP[:\s]' } | Select-Object -First 1)
}

Write-Host "Axoltek Automated Local Test Pipeline" -ForegroundColor Green
Write-Host "Repository Root: $RepoRoot" -ForegroundColor Gray
Write-Host "Selected Phases: $($selectedPhases -join ', ')" -ForegroundColor Gray
Write-Host "Timestamp:       $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))" -ForegroundColor Gray

# The phases run inside a one-shot loop so that "break" on a failed step (StopOnFail) jumps to the
# summary below and the script exits 1. A bare "break" outside any loop would end the whole script
# silently with exit code 0, reporting a failed pipeline as passing.
do {

# ---------------------------------------------------------------------------
# PHASE 1: Lint & Static Syntax
# ---------------------------------------------------------------------------
if (1 -in $selectedPhases) {
  Write-PhaseHeader 1 "Lint & Static Syntax (Python & PowerShell)"

  $res = Invoke-Step "Python Syntax Compilation (gui_server.py & axoltek)" {
    $files = @(Join-Path $toolsDir "gui_server.py")
    $files += (Get-ChildItem -Path (Join-Path $toolsDir "axoltek") -Filter "*.py" -Recurse | Select-Object -ExpandProperty FullName)
    # One interpreter start for every file (the hash-locked one, see Invoke-AxoPython); compile() checks the
    # same syntax as py_compile without writing __pycache__ into the tree.
    $list = Join-Path ([IO.Path]::GetTempPath()) ("axo-pycompile-" + [guid]::NewGuid().ToString('N') + ".txt")
    try {
      [IO.File]::WriteAllLines($list, [string[]]$files)
      $code = "import sys`nbad = []`nfor f in open(sys.argv[1], encoding='utf-8').read().splitlines():`n    if not f: continue`n    try:`n        compile(open(f, 'rb').read(), f, 'exec', dont_inherit=True)`n    except (SyntaxError, ValueError) as e:`n        bad.append(f + ': ' + str(e))`nprint('\n'.join(bad))`nsys.exit(1 if bad else 0)"
      $err = Invoke-AxoPython -c $code $list 2>&1
      if ($LASTEXITCODE -ne 0) { throw "py_compile failed: $(($err | ForEach-Object { "$_" }) -join ' | ')" }
    } finally { Remove-Item -LiteralPath $list -Force -ErrorAction SilentlyContinue }
  }
  $results["Phase 1: Python Syntax"] = $res
  if (-not $res.Success -and $StopOnFail) { break }

  $res = Invoke-Step "PowerShell AST Parse & Syntax Validation" {
    $psFiles = Get-ChildItem -Path $toolsDir -Filter "*.ps1" -Recurse | Where-Object { $_.FullName -notmatch '[\\/]\.git[\\/]' }
    foreach ($psf in $psFiles) {
      $errors = $null
      [void][System.Management.Automation.Language.Parser]::ParseFile($psf.FullName, [ref]$null, [ref]$errors)
      if ($errors -and $errors.Count -gt 0) {
        throw "PowerShell parse error in $($psf.FullName): $($errors[0].Message) (line $($errors[0].Extent.StartLineNumber))"
      }
    }
  }
  $results["Phase 1: PowerShell Syntax"] = $res
  if (-not $res.Success -and $StopOnFail) { break }

  $res = Invoke-Step "UTF-8 BOM Check (RFC 8259 Compliance)" {
    $allScripts = Get-ChildItem -Path $toolsDir -Include "*.ps1","*.py","*.json" -Recurse
    foreach ($s in $allScripts) {
      $bytes = [IO.File]::ReadAllBytes($s.FullName)
      if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        throw "File $($s.FullName) contains UTF-8 BOM; must be UTF-8 no BOM."
      }
    }
  }
  $results["Phase 1: BOM Check"] = $res
  if (-not $res.Success -and $StopOnFail) { break }

  # DBG-01: Windows PowerShell 5.1 reads a BOM-less script as the ANSI code page (cp1252), so a UTF-8
  # em dash (E2 80 94) inside a string becomes a curly quote that ENDS the string and breaks parsing
  # (easy-run.bat / gui_server.detect_pwsh fall back to powershell.exe). Non-ASCII is allowed only in
  # comments of BOM-less .ps1 files; also parse with powershell.exe 5.1 when it is installed.
  $res = Invoke-Step "Windows PowerShell 5.1 compatibility (no non-ASCII outside comments)" {
    $psFiles = Get-ChildItem -Path $toolsDir -Filter "*.ps1" -Recurse | Where-Object { $_.FullName -notmatch '[\\/]\.git[\\/]' }
    $bad = @()
    foreach ($psf in $psFiles) {
      $bytes = [IO.File]::ReadAllBytes($psf.FullName)
      if (-not ($bytes | Where-Object { $_ -gt 0x7F } | Select-Object -First 1)) { continue }
      $tokens = $null; $perr = $null
      [void][System.Management.Automation.Language.Parser]::ParseFile($psf.FullName, [ref]$tokens, [ref]$perr)
      $text = [IO.File]::ReadAllText($psf.FullName, [Text.Encoding]::UTF8)
      $comments = @($tokens | Where-Object { $_.Kind -eq 'Comment' })
      for ($k = 0; $k -lt $text.Length; $k++) {
        if ([int]$text[$k] -le 0x7F) { continue }
        $inComment = $false
        foreach ($c in $comments) { if ($k -ge $c.Extent.StartOffset -and $k -lt $c.Extent.EndOffset) { $inComment = $true; break } }
        if (-not $inComment) { $bad += "$($psf.FullName):$((($text.Substring(0, $k)) -split "`n").Count)"; break }
      }
    }
    if ($bad.Count -gt 0) { throw "non-ASCII character outside a comment in BOM-less script(s) (breaks Windows PowerShell 5.1): $($bad -join ', ')" }
    $ps51 = Get-Command powershell.exe -ErrorAction SilentlyContinue
    if ($ps51) {
      $list = Join-Path ([IO.Path]::GetTempPath()) ("axo-ps51-" + [guid]::NewGuid().ToString('N') + ".txt")
      try {
        [IO.File]::WriteAllLines($list, [string[]]@($psFiles | ForEach-Object { $_.FullName }))
        $probe = "`$bad=@(); foreach (`$f in [IO.File]::ReadAllLines('$list')) { `$e=`$null; [void][System.Management.Automation.Language.Parser]::ParseFile(`$f,[ref]`$null,[ref]`$e); if (`$e -and `$e.Count) { `$bad += (`$f + ':' + `$e[0].Extent.StartLineNumber + ' ' + `$e[0].Message) } }; `$bad"
        $out = & $ps51.Source -NoProfile -NonInteractive -Command $probe 2>&1
        $fails = @($out | Where-Object { "$_".Trim() })
        if ($fails.Count -gt 0) { throw "Windows PowerShell 5.1 parse error(s): $($fails -join ' | ')" }
      } finally { Remove-Item -LiteralPath $list -Force -ErrorAction SilentlyContinue }
    }
  }
  $results["Phase 1: PS 5.1 Compatibility"] = $res
  if (-not $res.Success -and $StopOnFail) { break }
}

# ---------------------------------------------------------------------------
# PHASE 2: Axoltek Unit & Trust Suite
# ---------------------------------------------------------------------------
if (2 -in $selectedPhases) {
  Write-PhaseHeader 2 "Axoltek Python Unit & Trust Suite"

  $res = Invoke-Step "Pytest Suite (tools/axoltek/tests)" {
    $testDir = Join-Path $toolsDir "axoltek/tests"
    $output = Invoke-AxoPytest $testDir -v 2>&1
    if ($LASTEXITCODE -ne 0) {
      Write-Host ($output -join "`n") -ForegroundColor DarkGray
      throw "Pytest failed with exit code $LASTEXITCODE"
    }
    # Output summary line
    $sumLine = $output | Where-Object { $_ -match '===\s+\d+\s+passed' } | Select-Object -Last 1
    if ($sumLine) { Write-Host "   $sumLine" -ForegroundColor DarkGreen }
  }
  $results["Phase 2: Pytest Suite"] = $res
  if (-not $res.Success -and $StopOnFail) { break }
}

# ---------------------------------------------------------------------------
# PHASE 3: Scope Guard Argument Policy Harness
# ---------------------------------------------------------------------------
if (3 -in $selectedPhases) {
  Write-PhaseHeader 3 "Scope Guard & Tool Argument Policy Harness"

  $res = Invoke-Step "Test-GuardArgs.ps1" {
    $script = Join-Path $toolsDir "tests/Test-GuardArgs.ps1"
    $output = pwsh -NoProfile -File $script 2>&1
    if ($LASTEXITCODE -ne 0) {
      Write-Host ($output -join "`n") -ForegroundColor DarkGray
      throw "Test-GuardArgs.ps1 failed with exit code $LASTEXITCODE"
    }
    $sumLine = $output | Where-Object { $_ -match 'RESULT:\s+PASS' } | Select-Object -Last 1
    if ($sumLine) { Write-Host "   $sumLine" -ForegroundColor DarkGreen }
  }
  $results["Phase 3: Scope Guard"] = $res
  if (-not $res.Success -and $StopOnFail) { break }

  $res = Invoke-Step "test-guard-args.sh (bash twin of the guard)" {
    $bashScript = Join-Path $toolsDir "tests/test-guard-args.sh"
    if (-not (Test-Path -LiteralPath $bashScript)) { Skip-Step "test-guard-args.sh not present" }
    $bash = Resolve-AxoBash
    if (-not $bash) { Skip-Step "no working bash found (Git Bash not installed and 'bash -c true' failed for every candidate, e.g. the WSL shim with no Linux distribution)" }
    # jq must be visible to THAT bash (Git Bash inherits PATH, but may also carry its own).
    $jqOut = & $bash -c 'command -v jq >/dev/null 2>&1 && echo yes' 2>$null
    if ((@($jqOut) -join '').Trim() -ne 'yes') { Skip-Step "jq not found for bash at $bash (the bash guard requires it)" }
    Write-Host "   bash: $bash" -ForegroundColor DarkGray
    $output = & $bash ($bashScript.Replace('\', '/')) 2>&1
    $code = $LASTEXITCODE
    if ($code -ne 0) {
      Write-Host ($output -join "`n") -ForegroundColor DarkGray
      throw "test-guard-args.sh failed with exit code $code"
    }
    $selfSkip = Get-SelfSkipLine $output
    if ($selfSkip) { Skip-Step ("$selfSkip".Trim()) }
    $sumLine = $output | Where-Object { $_ -match 'RESULT|passed|PASS' } | Select-Object -Last 1
    if ($sumLine) { Write-Host "   $sumLine" -ForegroundColor DarkGreen }
  }
  $results["Phase 3: Bash Guard Twin"] = $res
  if (-not $res.Success -and $StopOnFail) { break }
}

# ---------------------------------------------------------------------------
# PHASE 4: Report Generation & Masking Harness
# ---------------------------------------------------------------------------
if (4 -in $selectedPhases) {
  Write-PhaseHeader 4 "Report Generation & Masking Harness"

  $res = Invoke-Step "Test-ReportHarness.ps1" {
    $script = Join-Path $toolsDir "tests/Test-ReportHarness.ps1"
    $output = pwsh -NoProfile -File $script 2>&1
    if ($LASTEXITCODE -ne 0) {
      Write-Host ($output -join "`n") -ForegroundColor DarkGray
      throw "Test-ReportHarness.ps1 failed with exit code $LASTEXITCODE"
    }
    $sumLine = $output | Where-Object { $_ -match 'RESULT:\s+PASS' } | Select-Object -Last 1
    if ($sumLine) { Write-Host "   $sumLine" -ForegroundColor DarkGreen }
  }
  $results["Phase 4: Report Harness"] = $res
  if (-not $res.Success -and $StopOnFail) { break }
}

# ---------------------------------------------------------------------------
# PHASE 5: P2 Report Model & Renderer Parity Tests
# ---------------------------------------------------------------------------
if (5 -in $selectedPhases) {
  Write-PhaseHeader 5 "Report v2 Model, Citation & Renderer Suite"

  $p2TestPath = Join-Path $toolsDir "axoltek/tests/test_report.py"
  $res = Invoke-Step "P2 Report & Compliance Suite ($p2TestPath)" {
    $output = Invoke-AxoPytest $p2TestPath -v 2>&1
    if ($LASTEXITCODE -ne 0) {
      Write-Host ($output -join "`n") -ForegroundColor DarkGray
      throw "test_report.py failed with exit code $LASTEXITCODE"
    }
    $sumLine = $output | Where-Object { $_ -match '===\s+\d+\s+passed' } | Select-Object -Last 1
    if ($sumLine) { Write-Host "   $sumLine" -ForegroundColor DarkGreen }
  }
  $results["Phase 5: Report v2 Suite"] = $res
  if (-not $res.Success -and $StopOnFail) { break }
}

# ---------------------------------------------------------------------------
# PHASE 6: P3 Router, Broker & Agentic Loop Suite
# ---------------------------------------------------------------------------
if (6 -in $selectedPhases) {
  Write-PhaseHeader 6 "Router, Guard Broker & Agentic Loop Suite (Phase P3)"

  $p3Tests = @(
    (Join-Path $toolsDir "axoltek/tests/test_broker.py"),
    (Join-Path $toolsDir "axoltek/tests/test_router.py"),
    (Join-Path $toolsDir "axoltek/tests/test_policy.py"),
    (Join-Path $toolsDir "axoltek/tests/test_agent.py"),
    (Join-Path $toolsDir "axoltek/tests/test_gui_server_hitl.py")
  )
  $res = Invoke-Step "P3 Agentic & Broker Suite" {
    $output = Invoke-AxoPytest @p3Tests -v 2>&1
    if ($LASTEXITCODE -ne 0) {
      Write-Host ($output -join "`n") -ForegroundColor DarkGray
      throw "Phase P3 tests failed with exit code $LASTEXITCODE"
    }
    $sumLine = $output | Where-Object { $_ -match '===\s+\d+\s+passed' } | Select-Object -Last 1
    if ($sumLine) { Write-Host "   $sumLine" -ForegroundColor DarkGreen }
  }
  $results["Phase 6: Router & Agentic Suite"] = $res
  if (-not $res.Success -and $StopOnFail) { break }
}

# ---------------------------------------------------------------------------
# PHASE 7: P4 AI Script Gate & AST Allowlist Suite
# ---------------------------------------------------------------------------
if (7 -in $selectedPhases) {
  Write-PhaseHeader 7 "AI Script Gate & AST Allowlist Suite (Phase P4)"

  $p4Tests = @(
    (Join-Path $toolsDir "axoltek/tests/test_gate_ast.py"),
    (Join-Path $toolsDir "axoltek/tests/test_gate_runner.py"),
    (Join-Path $toolsDir "axoltek/tests/test_gate_probes.py"),
    (Join-Path $toolsDir "axoltek/tests/test_agent_scripting.py")
  )
  $res = Invoke-Step "P4 Script Gate & AST Suite" {
    $output = Invoke-AxoPytest @p4Tests -v 2>&1
    if ($LASTEXITCODE -ne 0) {
      Write-Host ($output -join "`n") -ForegroundColor DarkGray
      throw "Phase P4 tests failed with exit code $LASTEXITCODE"
    }
    $sumLine = $output | Where-Object { $_ -match '===\s+\d+\s+passed' } | Select-Object -Last 1
    if ($sumLine) { Write-Host "   $sumLine" -ForegroundColor DarkGreen }
  }
  $results["Phase 7: Script Gate & AST Suite"] = $res
  if (-not $res.Success -and $StopOnFail) { break }
}

# ---------------------------------------------------------------------------
# PHASE 8: P5 Compromise & Threat Intel Suite
# ---------------------------------------------------------------------------
if (8 -in $selectedPhases) {
  Write-PhaseHeader 8 "Compromise Detection & Threat Intel Suite (Phase P5)"

  $p5Tests = @(
    (Join-Path $toolsDir "axoltek/tests/test_intel_kev_epss.py"),
    (Join-Path $toolsDir "axoltek/tests/test_intel_enrichment.py"),
    (Join-Path $toolsDir "axoltek/tests/test_compromise_collector.py"),
    (Join-Path $toolsDir "axoltek/tests/test_compromise_beacon.py"),
    (Join-Path $toolsDir "axoltek/tests/test_compromise_classifier.py"),
    (Join-Path $toolsDir "axoltek/tests/test_compromise_map.py"),
    (Join-Path $toolsDir "axoltek/tests/test_log_importers.py"),
    (Join-Path $toolsDir "axoltek/tests/test_detect_event_importers.py"),
    (Join-Path $toolsDir "axoltek/tests/test_detect_tempo_hunt_spend.py")
  )
  $res = Invoke-Step "P5 Compromise & Intel Suite" {
    $output = Invoke-AxoPytest @p5Tests -v 2>&1
    if ($LASTEXITCODE -ne 0) {
      Write-Host ($output -join "`n") -ForegroundColor DarkGray
      throw "Phase P5 tests failed with exit code $LASTEXITCODE"
    }
    $sumLine = $output | Where-Object { $_ -match '===\s+\d+\s+passed' } | Select-Object -Last 1
    if ($sumLine) { Write-Host "   $sumLine" -ForegroundColor DarkGreen }
  }
  $results["Phase 8: Compromise & Intel Suite"] = $res
  if (-not $res.Success -and $StopOnFail) { break }
}

# ---------------------------------------------------------------------------
# PHASE 9: P6 Attack Graph, Detection-as-Code & Drift Suite
# ---------------------------------------------------------------------------
if (9 -in $selectedPhases) {
  Write-PhaseHeader 9 "Attack Graph, Detection-as-Code & Drift Suite (Phase P6)"

  $p6Test = @(
    (Join-Path $toolsDir "axoltek/tests/test_graph_and_detections.py"),
    (Join-Path $toolsDir "axoltek/tests/test_detect_sigma_pack.py"),
    (Join-Path $toolsDir "axoltek/tests/test_detect_fingerprint_tarpit.py")
  )
  $res = Invoke-Step "P6 Attack Graph & Detection Suite" {
    $output = Invoke-AxoPytest @p6Test -v 2>&1
    if ($LASTEXITCODE -ne 0) {
      Write-Host ($output -join "`n") -ForegroundColor DarkGray
      throw "Phase P6 tests failed with exit code $LASTEXITCODE"
    }
    $sumLine = $output | Where-Object { $_ -match '===\s+\d+\s+passed' } | Select-Object -Last 1
    if ($sumLine) { Write-Host "   $sumLine" -ForegroundColor DarkGreen }
  }
  $results["Phase 9: Attack Graph & Detection Suite"] = $res
  if (-not $res.Success -and $StopOnFail) { break }
}

# ---------------------------------------------------------------------------
# PHASE 10: P7 Compliance, Retention & Release Packaging Suite
# ---------------------------------------------------------------------------
if (10 -in $selectedPhases) {
  Write-PhaseHeader 10 "Compliance, Retention & Release Suite (Phase P7)"

  $p7Test = Join-Path $toolsDir "axoltek/tests/test_compliance_and_release.py"
  $res = Invoke-Step "P7 Compliance & Release Suite" {
    $output = Invoke-AxoPytest $p7Test -v 2>&1
    if ($LASTEXITCODE -ne 0) {
      Write-Host ($output -join "`n") -ForegroundColor DarkGray
      throw "Phase P7 tests failed with exit code $LASTEXITCODE"
    }
    $sumLine = $output | Where-Object { $_ -match '===\s+\d+\s+passed' } | Select-Object -Last 1
    if ($sumLine) { Write-Host "   $sumLine" -ForegroundColor DarkGreen }
  }
  $results["Phase 10: Compliance & Release Suite"] = $res
  if (-not $res.Success -and $StopOnFail) { break }
}

# ---------------------------------------------------------------------------
# PHASE 11: GUI light/dark text contrast (headless Chrome/Edge via Node)
# ---------------------------------------------------------------------------
if (11 -in $selectedPhases) {
  Write-PhaseHeader 11 "GUI Light/Dark Text Contrast (WCAG AA 4.5:1)"

  $contrastTest = Join-Path $toolsDir "tests/test-gui-contrast.mjs"
  $res = Invoke-Step "test-gui-contrast.mjs (every button and text node, both themes)" {
    if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
      Skip-Step "Node.js not found; GUI contrast test not run" -Browser
    }
    $contrastArgs = @($contrastTest)
    if ($RequireBrowser -or $Strict) { $contrastArgs += '--require-browser' }
    $output = & node @contrastArgs 2>&1
    $code = $LASTEXITCODE
    $output | ForEach-Object { Write-Host "   $_" -ForegroundColor DarkGray }
    if ($code -ne 0) { throw "GUI contrast test failed with exit code $code" }
    $selfSkip = Get-SelfSkipLine $output
    if ($selfSkip) { Skip-Step ("$selfSkip".Trim()) -Browser }
  }
  $results["Phase 11: GUI Text Contrast"] = $res
  if (-not $res.Success -and $StopOnFail) { break }
  # Milestone 3: the war-room page and drawer (contract 5.5 rules 1-9: overflow, 48 px targets, contrast and focus
  # ring in light and dark, names and live regions, reduced motion, CSP and same-origin, hostile text, reconnect
  # with Last-Event-ID, countdown) at every width class, en / de / ja, against the TEST-ONLY fixture host.
  $warroomTest = Join-Path $toolsDir "tests/test-warroom-responsive.mjs"
  $res = Invoke-Step "test-warroom-responsive.mjs (phone page + desktop drawer, 11 widths, light and dark)" {
    if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
      Skip-Step "Node.js not found; war-room responsive test not run" -Browser
    }
    $wrArgs = @($warroomTest)
    if ($RequireBrowser -or $Strict) { $wrArgs += '--require-browser' }
    $output = & node @wrArgs 2>&1
    $code = $LASTEXITCODE
    $output | ForEach-Object { Write-Host "   $_" -ForegroundColor DarkGray }
    if ($code -ne 0) { throw "War-room responsive test failed with exit code $code" }
    $selfSkip = Get-SelfSkipLine $output
    if ($selfSkip) { Skip-Step ("$selfSkip".Trim()) -Browser }
  }
  $results["Phase 11: War-room Responsive"] = $res
  if (-not $res.Success -and $StopOnFail) { break }}

# ---------------------------------------------------------------------------
# PHASE 12: AI-Adversary Defence Kit lanes (Waves 1-3)
# ---------------------------------------------------------------------------
if (12 -in $selectedPhases) {
  Write-PhaseHeader 12 "AI-Adversary Defence Kit Lanes (Waves 1-3)"

  # The two pytest slices below are already covered by the Phase 2 full suite; the validators after them are not.
  if (-not $fullSuiteSelected) {
  # Every lane test module, matched by prefix so new files in a lane are picked up.
  $laneTests = @(Get-ChildItem -Path (Join-Path $toolsDir "axoltek/tests") -Filter "test_*.py" |
    Where-Object { $_.Name -match '^test_(guard_|intel_(advisories|freshness|ttp|kev_fastlane)|detect_|discovery_|remediate_|report_(lifecycle|ai_readiness)|respond_|govern_)' } |
    Sort-Object Name | Select-Object -ExpandProperty FullName)
  $res = Invoke-Step "Lane suites ($($laneTests.Count) modules)" {
    if ($laneTests.Count -eq 0) { throw "No lane test modules found under tools/axoltek/tests" }
    $output = Invoke-AxoPytest @laneTests -q 2>&1
    if ($LASTEXITCODE -ne 0) {
      Write-Host ($output -join "`n") -ForegroundColor DarkGray
      throw "Lane suites failed with exit code $LASTEXITCODE"
    }
    $sumLine = $output | Where-Object { $_ -match '\d+\s+passed' } | Select-Object -Last 1
    if ($sumLine) { Write-Host "   $sumLine" -ForegroundColor DarkGreen }
  }
  $results["Phase 12: AI-Adversary Lanes"] = $res
  if (-not $res.Success -and $StopOnFail) { break }

  # Wave-4 slice: alert intake + two-approver phone links + decoy auto-response, and the
  # Axoltek firmware v2.8 device modules (bridge helpers / GUI wiring, no live device needed).
  $alertTests = @(Get-ChildItem -Path (Join-Path $toolsDir "axoltek/tests") -Filter "test_*.py" |
    Where-Object { $_.Name -match '^test_(alerting_|device_v28_)' } |
    Sort-Object Name | Select-Object -ExpandProperty FullName)
  $res = Invoke-Step "Alert service & device v2.8 suites ($($alertTests.Count) modules)" {
    if ($alertTests.Count -eq 0) { throw "No alerting/device v2.8 test modules found under tools/axoltek/tests" }
    $output = Invoke-AxoPytest @alertTests -q 2>&1
    if ($LASTEXITCODE -ne 0) {
      Write-Host ($output -join "`n") -ForegroundColor DarkGray
      throw "Alert service / device v2.8 suites failed with exit code $LASTEXITCODE"
    }
    $sumLine = $output | Where-Object { $_ -match '\d+\s+passed' } | Select-Object -Last 1
    if ($sumLine) { Write-Host "   $sumLine" -ForegroundColor DarkGreen }
  }
  $results["Phase 12: Alert Service & Device v2.8"] = $res
  if (-not $res.Success -and $StopOnFail) { break }
  }

  $res = Invoke-Step "Remediation catalogue validation (python -m axoltek.remediation validate)" {
    $output = Invoke-AxoPython -m axoltek.remediation validate 2>&1
    if ($LASTEXITCODE -ne 0) {
      Write-Host ($output -join "`n") -ForegroundColor DarkGray
      throw "remediation catalogue validation failed with exit code $LASTEXITCODE"
    }
  }
  $results["Phase 12: Remediation Catalogue"] = $res
  if (-not $res.Success -and $StopOnFail) { break }

  $res = Invoke-Step "Org profile safety invariants (python -m axoltek.profiles validate)" {
    $output = Invoke-AxoPython -m axoltek.profiles validate 2>&1
    if ($LASTEXITCODE -ne 0) {
      Write-Host ($output -join "`n") -ForegroundColor DarkGray
      throw "org profile validation failed with exit code $LASTEXITCODE"
    }
  }
  $results["Phase 12: Org Profiles"] = $res
  if (-not $res.Success -and $StopOnFail) { break }
}

# ---------------------------------------------------------------------------
# PHASE 13: GUI end-to-end scenarios S1-S11 (simulated hosts, headless Chrome/Edge via Node)
# ---------------------------------------------------------------------------
if (13 -in $selectedPhases) {
  Write-PhaseHeader 13 "GUI End-to-End Scenarios S1-S11 (simulated hosts, per language)"

  $e2eTest = Join-Path $toolsDir "tests/test-gui-e2e.mjs"
  $res = Invoke-Step "test-gui-e2e.mjs (languages: $E2ELangList; scenarios: $E2EScenarioList)" {
    # Node 22+ is needed for the built-in WebSocket client (no npm packages are used).
    $nodeMajor = 0
    if (Get-Command node -ErrorAction SilentlyContinue) {
      $ver = (& node --version 2>$null) -replace '^v', ''
      if ($ver -match '^(\d+)\.') { $nodeMajor = [int]$Matches[1] }
    }
    if ($nodeMajor -lt 22) {
      $why = if ($nodeMajor -eq 0) { "Node.js not found" } else { "Node.js $nodeMajor found; 22 or newer is needed (built-in WebSocket)" }
      Skip-Step "$why; GUI E2E test not run (pass -RequireBrowser to fail instead)" -Browser
    }
    $e2eArgs = @($e2eTest, '--langs', $E2ELangList, '--scenarios', $E2EScenarioList)
    if ($RequireBrowser -or $Strict) { $e2eArgs += '--require-browser' }
    if ($E2ETextOnly) { $e2eArgs += '--text-only' }
    if ($E2EResults) { $e2eArgs += @('--json', $E2EResults) }
    # The test itself skips (exit 0) with a note when no Chrome/Edge is found, unless --require-browser.
    $output = & node @e2eArgs 2>&1
    $code = $LASTEXITCODE
    $output | ForEach-Object { Write-Host "   $_" -ForegroundColor DarkGray }
    if ($code -ne 0) { throw "GUI E2E test failed with exit code $code" }
    $selfSkip = Get-SelfSkipLine $output
    if ($selfSkip) { Skip-Step ("$selfSkip".Trim()) -Browser }
  }
  $results["Phase 13: GUI End-to-End"] = $res
  if (-not $res.Success -and $StopOnFail) { break }
}

} while ($false)

# ---------------------------------------------------------------------------
# PIPELINE SUMMARY
# ---------------------------------------------------------------------------
$startTime.Stop()
Write-Host ""
Write-Host "=======================================================================" -ForegroundColor Cyan
Write-Host "  PIPELINE EXECUTION SUMMARY" -ForegroundColor Cyan
Write-Host "=======================================================================" -ForegroundColor Cyan

$allPassed = $true
$skippedCount = 0
foreach ($k in $results.Keys) {
  $r = $results[$k]
  if (-not $r.Success) {
    $status = "FAIL"; $color = "Red"; $allPassed = $false
  } elseif ($r.Skipped) {
    $status = "SKIP"; $color = "Yellow"; $skippedCount++
  } else {
    $status = "PASS"; $color = "Green"
  }
  $line = "  {0,-40} [{1}] ({2}s)" -f $k, $status, [Math]::Round($r.Elapsed, 2)
  if ($status -eq "SKIP" -and $r.Reason) { $line += " - $($r.Reason)" }
  Write-Host $line -ForegroundColor $color
}

Write-Host "-----------------------------------------------------------------------" -ForegroundColor Gray
Write-Host ("Total Execution Time: {0}s" -f [Math]::Round($startTime.Elapsed.TotalSeconds, 2)) -ForegroundColor Cyan
$overall = if (-not $allPassed) { "PIPELINE FAILED" } elseif ($results.Count -eq 0) { "NO STEPS RUN" } else { "ALL RUN PHASES PASSED ($skippedCount skipped)" }
Write-Host ("Overall Result:       {0}" -f $overall) -ForegroundColor $(if (-not $allPassed) { "Red" } elseif ($skippedCount -gt 0) { "Yellow" } else { "Green" })
Write-Host "=======================================================================" -ForegroundColor Cyan

if (-not $allPassed) { exit 1 }
exit 0
