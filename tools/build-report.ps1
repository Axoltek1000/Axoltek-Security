# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
<#
.SYNOPSIS
  Autonomous Executive & Purple-Team Report Generator.
  Builds both a complete Markdown report (posture-report.md) with zero TODO placeholders
  AND a client-ready interactive HTML report (posture-report.html) from engagement/.

.DESCRIPTION
  Reads engagement/scope.json, engagement/findings/*.md, engagement/assets/inventory.json,
  engagement/assets/positives.json, engagement/approvals.json, and
  engagement/evidence/evidence-manifest.jsonl (hash chain and evidence files re-verified; DOM-26).
  Automatically computes:
    - Executive summary & Top-5 priority actions
    - Ranked risk register + detailed Purple-Team finding cards (Fix / Detect / Verify)
    - Multi-step Attack-Path Narratives & Blue-Team interdiction points
    - Quantitative Domain Maturity Scorecard (0.0-5.0) & ASD Essential Eight benchmark
    - Phased Remediation Roadmap (Now 0-30d / Next 1-3m / Later 3-12m)
    - Scope, coverage, and SHA-256 cryptographic evidence manifest

  Honesty rules (audit 2026-10-30):
    - Domains with no evidence this run are "Not assessed" (no score, no E8 level) - DOM-06
    - Synthetic demo records are dropped unless -DemoMode / scope.demoMode, then bannered "DEMO DATA"
    - credentialDisclosure=masked tokenizes account names, SSIDs and hostnames in MD, HTML and JSON - DOM-21
    - An AI narrative is embedded only if newer than this run's correlation output, labelled AI-generated - SEC-16/28
    - Every untrusted value is Markdown-escaped (.md) or HTML-encoded (.html); the HTML carries a CSP - SEC-30/34/35
    - A section whose input cannot be read is reported as "section failed", never silently dropped - CQ-10

.PARAMETER DryRun    Plan-only output: writes posture-report.dryrun.md/.html (unless -Out is given), bannered
                     "DRY RUN", and never touches the real deliverable or report/maturity.json (UX-08).
.PARAMETER DemoMode  Accept records stamped synthetic=true and banner the report "DEMO DATA - NOT AN ASSESSMENT".
.PARAMETER Variant   Optional audience variants rendered from the same model (roadmap Rep-3): board, regulator,
                     insurer, itadmin, a comma list, or all. Written to report/variant-<name>.html (itadmin also .md).
                     Default: none, so the standard outputs are unchanged.

.EXAMPLE
  ./build-report.ps1 -EngagementDir ./engagement
  ./build-report.ps1 -EngagementDir examples\sample-engagement
#>
[CmdletBinding()]
param(
  [string]$EngagementDir = "./engagement",
  [string]$ScopePath,            # accepted for backward-compat; Report v2 reads scope from the engagement dir
  [string]$Out,
  [string]$HtmlOut,
  [switch]$DryRun,
  [switch]$DemoMode,
  [string]$Lang = 'en',
  [string]$Variant = ''
)
$ErrorActionPreference = "Stop"

$EngagementDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($EngagementDir)
$findingsDir = Join-Path $EngagementDir "findings"
if (-not (Test-Path $findingsDir)) { throw "No findings folder at $findingsDir" }
if (-not $Out) {
  # A dry run never overwrites the last real deliverable (UX-08)
  $Out = if ($DryRun) { Join-Path $EngagementDir "report/posture-report.dryrun.md" } else { Join-Path $EngagementDir "report/posture-report.md" }
}
if (-not $HtmlOut) {
  $HtmlOut = [System.IO.Path]::ChangeExtension($Out, ".html")
}

# Axoltek Report v2 (Jinja2) is the only report engine: externalized templates, multi-language,
# Common Understanding section + remediation report. We prefer the local Python interpreter (the
# packaged venv and normal dev installs carry jinja2 / jsonschema / cryptography); if those deps
# are not importable we fall back to `uv run --with ...` for a zero-setup dev experience.
Write-Host 'Generating report with the Axoltek Report v2 Jinja2 engine...' -ForegroundColor Cyan
$repoRoot = Split-Path $PSScriptRoot -Parent
$env:PYTHONPATH = "$repoRoot/tools"

$cliArgs = @('-m', 'axoltek.report.cli', 'render', $EngagementDir, '--html-out', $HtmlOut, '--md-out', $Out)
if ($DemoMode) { $cliArgs += '--demo-mode' }
if ($Lang)     { $cliArgs += @('--lang', $Lang) }
if ($Variant)  { $cliArgs += @('--variant', $Variant) }
# A dry run never updates the finding lifecycle (lifecycle/triage.json, metrics-history.json).
if ($DryRun)   { $cliArgs += '--no-lifecycle-write' }

# Pick a launcher. First choice: the verified interpreter from ensure-python-env.ps1 (a Python 3.11+ whose report
# packages import, or a private environment it builds), so the report works whichever Pythons the machine has.
# Fallbacks: whatever `python` is on PATH if its deps import, else uv.
$python = $null
$usePython = $false
$ensurePyEnv = Join-Path $PSScriptRoot 'ensure-python-env.ps1'
if (Test-Path -LiteralPath $ensurePyEnv) {
  try {
    $ensured = & $ensurePyEnv | Select-Object -Last 1
    if ($ensured -and (Test-Path -LiteralPath "$ensured")) { $python = "$ensured"; $usePython = $true }
  } catch { Write-Warning "Python environment check failed: $($_.Exception.Message)" }
}
if (-not $usePython) {
  foreach ($cand in @('python', 'python3', 'py')) {
    $c = Get-Command $cand -ErrorAction SilentlyContinue
    if ($c) { $python = $c.Source; break }
  }
  if ($python) {
    & $python -c "import jinja2, jsonschema, cryptography" 2>$null
    if ($LASTEXITCODE -eq 0) { $usePython = $true }
  }
}

# Run the native command with stderr merged into the output stream and $ErrorActionPreference relaxed.
# Under Windows PowerShell 5.1 + "Stop", the FIRST stderr line (e.g. "Traceback (most recent call last):")
# becomes a terminating NativeCommandError, which hid the real Python exception from the log.
$reportOutput = @()
$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
  if ($usePython) {
    $reportOutput = & $python @cliArgs 2>&1 | ForEach-Object { "$_" }
  } elseif (Get-Command uv -ErrorAction SilentlyContinue) {
    # SC-13: the uv fallback resolves the HASH-LOCKED runtime set, never "whatever is newest on PyPI".
    $uvLock = Join-Path $PSScriptRoot "packaging/runtime-requirements.txt"
    $uvDeps = if (Test-Path -LiteralPath $uvLock) { @('--with-requirements', $uvLock) } else { @('--with', 'jinja2==3.1.6', '--with', 'cryptography==50.0.2', '--with', 'jsonschema==4.26.0') }
    $reportOutput = & uv run @uvDeps python @cliArgs 2>&1 | ForEach-Object { "$_" }
  } else {
    $ErrorActionPreference = $prevEap
    throw "Report v2 needs Python with jinja2, jsonschema and cryptography (pip install -r tools/axoltek/requirements.txt) or the 'uv' launcher on PATH."
  }
  $reportRc = $LASTEXITCODE
} finally {
  $ErrorActionPreference = $prevEap
}
$reportOutput | ForEach-Object { Write-Host $_ }
if ($reportRc -ne 0) {
  $tail = ($reportOutput | Select-Object -Last 15) -join [Environment]::NewLine
  throw "Report v2 rendering failed with exit code $reportRc. Python output (last lines):$([Environment]::NewLine)$tail"
}
Write-Host ("Complete Markdown report written: {0}" -f $Out) -ForegroundColor Green
Write-Host ("Interactive HTML report written:  {0}" -f $HtmlOut) -ForegroundColor Green
