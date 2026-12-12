# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
<#
.SYNOPSIS
  Central aggregator: verify + merge collector bundles into one chain-verified unified report.

.DESCRIPTION
  Runs on the central host. Performs NO active scanning and needs no scope authorization — it only
  reads bundles collectors produced. For each bundle it verifies the Ed25519 signature against the
  pinned public key (TrustFile), re-checks the content digest, verifies the evidence hash-chain +
  per-file hashes, then preserves each collector's chain verbatim, namespaces assets/findings, and
  appends an aggregate pointer chain. Finally it runs the UNCHANGED build_report_model once over the
  merged engagement to emit one combined report. A bundle that fails any check is QUARANTINED and
  excluded; exit code is non-zero if anything was quarantined.

.PARAMETER TrustFile   collectors.trust.json: {schema:axoltek.collector-trust/1, collectors:[{id,pubkey}]}.
.PARAMETER MergedDir   Output merged engagement directory (report lands at <MergedDir>/report/).
.PARAMETER Bundles     One or more collector bundle .tgz paths.
.PARAMETER AllowUnsigned  Accept unsigned bundles (NOT default; lab use only).
.PARAMETER NoReport    Merge only; skip build_report_model.
.PARAMETER RenderHtml  Also render posture-report.html + posture-report.md via the Report v2 engine
                       (same output a local engagement's build-report.ps1 produces).
.PARAMETER Lang        Report chrome language for -RenderHtml (default en).
.PARAMETER DemoMode    Pass demo_mode to build_report_model (synthetic records allowed; bannered).
.PARAMETER NoCentralMatch  Skip the offline central matching pass (host_vuln_match -> eol -> hardening_rules)
                       the aggregator runs over the merged engagement before the report. It reads only
                       the merged files and downloaded intel data: no target contact, no credentials.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)] [string]$TrustFile,
  [Parameter(Mandatory)] [string]$MergedDir,
  [Parameter(Mandatory, ValueFromRemainingArguments = $true)] [string[]]$Bundles,
  [switch]$AllowUnsigned,
  [switch]$NoReport,
  [switch]$RenderHtml,
  [string]$Lang = 'en',
  [switch]$DemoMode,
  [switch]$NoCentralMatch
)
$ErrorActionPreference = "Stop"
$toolsDir = Resolve-Path (Join-Path $PSScriptRoot "..")
$env:PYTHONPATH = $toolsDir

$argsList = @('-m', 'axoltek.distributed.aggregate', '--trust', $TrustFile, '--merged', $MergedDir)
if ($AllowUnsigned) { $argsList += '--allow-unsigned' }
if ($NoReport)      { $argsList += '--no-report' }
if ($NoCentralMatch) { $argsList += '--no-central-match' }
if ($RenderHtml)    { $argsList += @('--render-html', '--lang', $Lang) }
if ($DemoMode)      { $argsList += '--demo-mode' }
$argsList += $Bundles

Write-Host "=== Axoltek Aggregator: verify chains + merge + unified report ===" -ForegroundColor Cyan

# Pick a launcher the same way build-report.ps1 does: a Python whose Report v2 deps import, else uv.
# Merge + model are pure-Python; -RenderHtml additionally needs jinja2/jsonschema/cryptography.
$python = $null
foreach ($cand in @('python', 'python3', 'py')) {
  $c = Get-Command $cand -ErrorAction SilentlyContinue
  if ($c) { $python = $c.Source; break }
}
$depsOk = $false
if ($python) {
  & $python -c "import jinja2, jsonschema, cryptography" 2>$null
  if ($LASTEXITCODE -eq 0) { $depsOk = $true }
}

$global:LASTEXITCODE = 0
if ($python -and ($depsOk -or -not $RenderHtml)) {
  & $python @argsList
} elseif (Get-Command uv -ErrorAction SilentlyContinue) {
  # SC-13: the uv fallback resolves the HASH-LOCKED runtime set, never "whatever is newest on PyPI".
  $uvLock = Join-Path $PSScriptRoot "../packaging/runtime-requirements.txt"
  $uvDeps = if (Test-Path -LiteralPath $uvLock) { @('--with-requirements', $uvLock) } else { @('--with', 'jinja2==3.1.6', '--with', 'cryptography==50.0.2', '--with', 'jsonschema==4.26.0') }
  & uv run @uvDeps python @argsList
} elseif ($python) {
  & $python @argsList
} else {
  Write-Host "No Python interpreter found on PATH." -ForegroundColor Red
  exit 2
}
$code = $LASTEXITCODE
if ($code -ne 0) {
  Write-Host "One or more bundles were QUARANTINED (see output above). The unified report covers only verified collectors." -ForegroundColor Yellow
}
exit $code
