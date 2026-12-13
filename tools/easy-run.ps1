# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
<#
.SYNOPSIS
  Turnkey 1-Click Assessment Launcher & Automated Prerequisite Installer.
  Guides the operator through scanning, tool installation, an operator-declared Tier-3
  approval record, optional AI narrative generation, and executive HTML/PDF report delivery.

.DESCRIPTION
  This script provides an effortless, guided experience for running security assessments:
    1. Pre-flight Check: Detects missing tools (nmap, nuclei) and offers 1-click auto-install.
    2. Interactive or Automated Scope: Selects or scaffolds the engagement. If this run
       created or replaced scope.json (grounding, scaffold or -ScopeTemplate), it stops here
       (exit 4) so a human can review and sign it; re-run without -ScopeTemplate afterwards.
    3. Tier Selection:
       - Tier 1: Autonomous Read-Only Posture Assessment
       - Tier 2: Controlled Validation (Single Operator Approval)
       - Tier 3: Heavily Restricted Final Hardening Review
    4. Tier-3 Approval Record: If Tier 3 is chosen, the Change Ticket, Administrator, CISO
       and Rollback Plan must be supplied by a human (no defaults; Admin and CISO must differ)
       and scope.json must already carry a human-edited tier3Governance block
       (enabled, socNotified, isolatedOrHardenedTargetConfirmed = true). This script never
       sets those flags; it only records the change ticket and writes a printable
       'tier3-authorization-record.html' labelled as an operator-declared record
       (not independently verified). The old name 'tier3-authorization-certificate.html'
       is kept for one release as a redirect stub to the record.
    5. Optional AI Synthesis: OFF by default (-AiProvider none). 'auto' uses only a local
       (loopback) Ollama. Cloud providers (anthropic/gemini/openai) additionally require
       scope.reporting.aiProcessing consent and -IAcknowledgeThirdPartyTransfer.
    6. Report Delivery: Generates the full technical report and interactive HTML Spider/Radar
       dashboard, automatically opening it in your default web browser.

.PARAMETER EngagementDir   Target engagement folder (default: ./engagement).
.PARAMETER ScopeTemplate   Apply a scopes/ preset (tier3Governance flags reset to false), then stop
                           for human review. Not allowed together with -Tier 3.
.PARAMETER NonInteractive  Run with defaults without prompting (ideal for CI/CD or automation).
.PARAMETER Tier            Assessment Tier (1, 2, or 3). Default: 1.
.PARAMETER AutoInstall     Automatically install missing free tools without prompting.
.PARAMETER AiProvider      AI provider ('none' default, 'auto' = local Ollama only, 'ollama', 'anthropic', 'gemini', 'openai').
.PARAMETER IAcknowledgeThirdPartyTransfer
                           Explicit consent to send findings to a cloud AI provider. Passed to
                           Invoke-AiSynthesis.ps1 only when given; scope.reporting.aiProcessing must also allow it.
.PARAMETER ChangeTicket    Tier 3: change ticket / work order ID (required, no default).
.PARAMETER AdminName       Tier 2/3: full name of the approving administrator (required, no default).
.PARAMETER CisoName        Tier 3: full name of the CISO / executive sign-off; must differ from -AdminName.
.PARAMETER RollbackPlan    Tier 3: documented rollback / containment plan (required, no default).
.PARAMETER ApproveTasks    Tier 2/3: comma-separated Tier-2 task IDs the approver confirmed (e.g. T2-VLAN-ISOLATION-01).
                           'ALL' is refused. Each ID must look like T2-NAME-01 and be a task the runner knows.
                           Empty: no new approval is recorded and only Tier-2 tasks already approved (and unexpired)
                           in approvals.json run; when there are none, the run is refused (fail closed).
                           Interactive mode lists the known IDs and asks.
.PARAMETER ApproveTier3Tasks
                           Tier 3: comma-separated Tier-3 task IDs (e.g. T3-HARDENING-FINAL-01). 'ALL' is refused.
                           Empty: refused unless approvals.json already holds an unexpired Tier-3 approval.
                           The Tier-3 approval record is written only after the runner has accepted these.
.PARAMETER AcceptAup       Record that you accept the acceptable-use policy (docs/LEGAL.md, section 1) for the current
                           policy version, in ~/.axoltek/aup-ack.json (shared with the GUI). Without a current
                           acknowledgement an interactive run asks you to type ACCEPT, and a -NonInteractive run is
                           refused (exit 2). You are asked again whenever the policy version changes.
.PARAMETER AllowSudoThisRun
                           Allow administrator (sudo) read-only Linux checks for THIS run only. Takes effect only
                           when scope.json credentialedScope.linux.sudoAllowed is true (the collector re-checks it).
                           Sets AXOLTEK_SSH_SUDO=1 for this run's child processes (internal transport).
.PARAMETER PlanOnly        Plan (dry run) only: the runner is called WITHOUT -Execute, AI synthesis is skipped,
                           no approval is recorded (no -AdminName needed), any existing report/ files are restored
                           afterwards, and a bannered report/posture-report.dryrun.html is built instead of the
                           deliverable. Not available for Tier 3.
.PARAMETER AdaptiveAgent   Advanced (normal use: the "Adaptive defence" switch in the app). Off by default. On an
                           execute run, the runner runs the rule-based adaptive defence once (Tier 1 safe checks
                           only; AI only as set by -AdaptiveAi); riskier actions are written down as recommendations. Ignored with -PlanOnly.
.PARAMETER AdaptiveAi      Advanced (the app sets it from its Defence AI settings). 'off' (default) or 'local'. With
                           'local' a checked local AI model may help rank Tier 1 steps and write notes; it never
                           runs anything above Tier 1. Passed on only with -AdaptiveAgent on an execute run.
.PARAMETER AdaptiveSpeed   Advanced (the app sets it). gentle (default) | normal | fast.
.PARAMETER AdaptiveAttended Advanced (the app sets it only for a run a person started in the app; never a schedule).
                           AI-written check scripts also need the person to still be at the app.
.PARAMETER TicketKeyStdin  Advanced (the app sets it; Wave 3). Passed on to the runner only with -AdaptiveAgent on an
                           execute run. The runner reads one line (the app's approval-check public key) from standard
                           input; this script does not read it.

  API keys for cloud AI providers are read from the environment (ANTHROPIC_API_KEY / GEMINI_API_KEY /
  OPENAI_API_KEY); in interactive mode a hidden prompt is offered when the variable is not set.
  Engagement data is client-confidential: keep -EngagementDir outside cloud-synced folders (OneDrive,
  Dropbox) and, when the retention period ends, close it out with
  tools\new-engagement.ps1 -EngagementDir <dir> -Archive -ArchiveDestination <non-synced folder> (see docs/DATA-HANDLING.md).
  Once retention.json destroyBy has passed, this script, the runner and the scope guards refuse to run (exit 2).

  Normal use is the Axoltek app (double-click easy-run or easy-gui): every approval, the testing window, targets,
  exclusions and Tier-3 confirmations are entered there. Each refusal below prints one machine-readable line
  'AXOLTEK-BLOCK: <rule-id>' (the same ids as the app's "Ready to run?" checklist) before its message.

  Exit codes: 0 = completed; 1 = failed or finished with problems; 2 = refused by policy (e.g. retention ended);
  3 = halted by the operator STOP flag; 4 = scope.json was created/replaced and needs human review first.

.EXAMPLE
  ./easy-run.ps1
  ./easy-run.ps1 -Tier 1 -AutoInstall
  # Tier 3 unattended: every approval value is explicit, and scope.json's tier3Governance
  # block (enabled / socNotified / isolatedOrHardenedTargetConfirmed) must be human-edited first.
  ./easy-run.ps1 -Tier 3 -NonInteractive -ChangeTicket "CHG-2026-4410" -AdminName "Jane Smith" `
    -CisoName "Alex Chen" -RollbackPlan "Create engagement/STOP, revert firewall change CHG-2026-4410" `
    -ApproveTier3Tasks "T3-HARDENING-FINAL-01"
  # Tier 2 with two explicitly approved tasks ('ALL' is refused)
  ./easy-run.ps1 -Tier 2 -NonInteractive -AdminName "Jane Smith" -ApproveTasks "T2-VLAN-ISOLATION-01,T2-CRYPTO-CIPHERS-01"
#>
[CmdletBinding()]
param(
  [string]$EngagementDir = "./engagement",
  [string]$ScopeTemplate = "",
  [switch]$NonInteractive,
  [ValidateSet(1, 2, 3)] [int]$Tier = 1,
  [switch]$AutoInstall,
  [ValidateSet('auto', 'ollama', 'anthropic', 'gemini', 'openai', 'none')]
  [string]$AiProvider = 'none',
  [switch]$IAcknowledgeThirdPartyTransfer,
  [string]$AiModel = '',
  [string]$OllamaUrl = 'http://localhost:11434',
  [string]$ChangeTicket = '',
  [string]$AdminName = '',
  [string]$CisoName = '',
  [string]$RollbackPlan = '',
  [string]$CompanyName = '',
  [string]$Director1Name = '',
  [string]$Director2Name = '',
  [string]$SignatasUrl = '',
  [string]$ApproveTasks = '',
  [string]$ApproveTier3Tasks = '',
  [string]$AllowCloudSync = '',
  [switch]$PlanOnly,
  [string]$Lang = 'en',
  [ValidateSet('Quick', 'Standard', 'Deep')] [string]$ScanProfile = 'Standard',
  [int]$MaxConcurrency = 1,
  [switch]$Delta,
  [switch]$Gui,
  [switch]$AcceptAup,
  # Per-run opt-in for administrator (sudo) read-only Linux checks. The Axoltek app passes it when the person
  # ticks "Use administrator (sudo) read-only checks for this run"; it only takes effect when scope.json also
  # has credentialedScope.linux.sudoAllowed = true (double opt-in, re-checked by the Linux collector).
  [switch]$AllowSudoThisRun,
  # Adaptive defence, Wave 1 (off by default). The Axoltek app passes it when the person ticks "Adaptive defence"
  # for this run. Passed to the runner only on an execute run (never with -PlanOnly).
  [switch]$AdaptiveAgent,
  # Adaptive defence, Wave 2 (Advanced: the app sets these from its Defence AI settings). Passed to the runner only
  # with -AdaptiveAgent on an execute run (never with -PlanOnly).
  [ValidateSet('off','local')]
  [string]$AdaptiveAi = 'off',
  [ValidateSet('gentle','normal','fast')]
  [string]$AdaptiveSpeed = 'gentle',
  [switch]$AdaptiveAttended,
  # Adaptive defence, Wave 3 (Advanced: the app sets it). Passed through only with -AdaptiveAgent on an execute run;
  # the runner (same process) reads the one stdin line itself.
  [switch]$TicketKeyStdin
)

function Find-Python3 {
  # Returns @{ Exe; Args } for a working Python 3.8+, or $null. Each candidate is actually executed, because
  # 'python' on Windows is often the Microsoft Store alias stub that only prints an install hint.
  foreach ($cand in @(@{ Exe = 'py'; Args = @('-3') }, @{ Exe = 'python3'; Args = @() }, @{ Exe = 'python'; Args = @() })) {
    $cmd = Get-Command $cand.Exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $cmd) { continue }
    try {
      $v = & $cmd.Source @($cand.Args) -c "import sys; print(sys.version_info[0] * 100 + sys.version_info[1])" 2>$null
      if ($LASTEXITCODE -eq 0 -and "$v".Trim() -match '^\d+$' -and [int]"$v".Trim() -ge 308) { return @{ Exe = $cmd.Source; Args = $cand.Args } }
    } catch { Write-Verbose "Python candidate $($cand.Exe) failed: $($_.Exception.Message)" }
  }
  return $null
}

# Verified release binaries from the one-click installer (install.ps1 'release') live in ~/.axoltek-tools/bin.
# APPEND that folder to this session's PATH (never prepend: it must not shadow system copies of pwsh/python/git).
$axoToolsBin = Join-Path (Join-Path $HOME '.axoltek-tools') 'bin'
if ((Test-Path -LiteralPath $axoToolsBin) -and (($env:PATH -split [IO.Path]::PathSeparator) -notcontains $axoToolsBin)) { $env:PATH = $env:PATH.TrimEnd([IO.Path]::PathSeparator) + [IO.Path]::PathSeparator + $axoToolsBin }

# Self-healing Python: use a verified interpreter (or build a private one) and put it FIRST on PATH, so the runner's
# bare `python` calls (Phase 5 steps, report) never pick a wrong/newer Python that lacks the packages.
$script:AxoPython = $null
$ensurePyEnv = Join-Path $PSScriptRoot 'ensure-python-env.ps1'
if (Test-Path -LiteralPath $ensurePyEnv) {
  try {
    $ensured = & $ensurePyEnv | Select-Object -Last 1
    if ($ensured -and (Test-Path -LiteralPath "$ensured")) {
      $script:AxoPython = "$ensured"
      $env:PATH = (Split-Path "$ensured" -Parent) + [IO.Path]::PathSeparator + $env:PATH
    }
  } catch { Write-Warning "Python environment check failed: $($_.Exception.Message)" }
}

# DOM-15: one cloud-sync detector for the whole platform (mirrors axoltek/trust/cloud_sync.py).
. (Join-Path $PSScriptRoot 'runner/CloudSync.ps1')
function Test-CloudSyncedPath([string]$Path) { return [bool](Get-CloudSyncProvider $Path) }

# New engagements default to the per-user, non-synced folder when the default ./engagement would sit in a
# synced folder and has no scope yet (an existing ./engagement is left alone; the runner then blocks it).
if (-not $PSBoundParameters.ContainsKey('EngagementDir') -and (Test-CloudSyncedPath $EngagementDir) -and
    -not (Test-Path -LiteralPath (Join-Path $EngagementDir 'scope.json'))) {
  $EngagementDir = Join-Path (Get-LocalEngagementsRoot) 'engagement'
  Write-Host "  The default ./engagement is in a cloud-synced folder; using the local engagement folder $EngagementDir instead." -ForegroundColor Cyan
}

function Get-RetentionIssue([string]$Dir) {
  # DOM-15: $null while the engagement may still be worked on; otherwise why it must be closed out instead.
  # Same rule as run-engagement.ps1 and the scope guards: a past retention.json destroyBy, or a malformed record.
  $retPath = Join-Path $Dir 'retention.json'
  if (-not (Test-Path -LiteralPath $retPath)) { return $null }
  $hint = "Close it out with: tools\new-engagement.ps1 -EngagementDir `"$Dir`" -Archive -ArchiveDestination <non-synced folder> [-DestroyAfterArchive] (see docs/DATA-HANDLING.md). Only a human may move destroyBy, and only if the contract allows it."
  try { $raw = (Get-Content -LiteralPath $retPath -Raw -Encoding UTF8 | ConvertFrom-Json).destroyBy } catch { return "retention.json at $retPath is not valid JSON (fail closed). Fix it, or $hint" }
  $date = [datetime]::MinValue
  if ($raw -is [datetime]) { $date = $raw.Date; $raw = $date.ToString('yyyy-MM-dd') }
  elseif ("$raw".Trim() -notmatch '^\d{4}-\d{2}-\d{2}$' -or -not [datetime]::TryParseExact("$raw".Trim(), 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$date)) {
    return "retention.json destroyBy '$raw' is missing or not a yyyy-MM-dd date (fail closed). Fix it, or $hint"
  }
  if ($date -lt (Get-Date).Date) { return "Engagement retention has ended: retention.json destroyBy $("$raw".Trim()) is in the past. Nothing was run. $hint" }
  return $null
}

function Set-ContentAtomic([string]$Path, [string]$Value) {
  # Write next to the target, then move into place: an interrupted write never leaves a truncated scope.json.
  $tmp = "$Path.tmp-" + [guid]::NewGuid().ToString('N')
  Set-Content -LiteralPath $tmp -Value $Value -Encoding UTF8
  Move-Item -LiteralPath $tmp -Destination $Path -Force
}

# One machine-readable line before every refusal: the Axoltek app maps <rule-id> to a translated message with a
# Fix button (axoltek/safety/readiness.py uses the same ids). Console users read the plain sentence after it.
function Write-BlockLine([string]$Rule) { Write-Host "AXOLTEK-BLOCK: $Rule" }
$appHint = "Open the Axoltek app (double-click easy-run or easy-gui)"

# ---- LB-07: acceptable-use acknowledgement (docs/LEGAL.md, section 1) ----------
# Shared with the GUI: ~/.axoltek/aup-ack.json holds the accepted policy version and a timestamp
# (no name or other personal data). The version's single source of truth is tools/aup-policy.json,
# also read by gui_server.py; when it changes, every operator is asked again. Unreadable => $null,
# which fails closed (nothing counts as accepted).
function Get-AupPolicyVersion {
  $src = Join-Path $PSScriptRoot "aup-policy.json"
  try {
    $v = "$((Get-Content -LiteralPath $src -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json).version)"
    if ($v -match '^\d{4}-\d{2}-\d{2}$') { return $v }
  } catch { Write-Verbose "Could not read the acceptable-use policy version: $($_.Exception.Message)" }
  return $null
}

function Get-AupAckPath {
  # Same folder Python's os.path.expanduser('~') resolves to (USERPROFILE on Windows, HOME elsewhere).
  $base = if ($env:USERPROFILE) { $env:USERPROFILE } elseif ($env:HOME) { $env:HOME } else { $HOME }
  return (Join-Path (Join-Path $base ".axoltek") "aup-ack.json")
}

function Test-AupAccepted([string]$Version) {
  $p = Get-AupAckPath
  if (-not $Version -or -not (Test-Path -LiteralPath $p)) { return $false }
  try { $rec = Get-Content -LiteralPath $p -Raw -Encoding UTF8 | ConvertFrom-Json } catch { return $false }
  return (("$($rec.policyVersion)" -eq $Version) -and [bool]"$($rec.acceptedAt)")
}

function Write-AupAck([string]$Version, [string]$Source) {
  $p = Get-AupAckPath
  $dir = Split-Path $p -Parent
  if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
  $stamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'+00:00'", [Globalization.CultureInfo]::InvariantCulture)
  $rec = [ordered]@{ schema = 'axoltek.aup-ack/1'; policyVersion = $Version; acceptedAt = $stamp; source = $Source; policy = 'docs/LEGAL.md#1-acceptable-use-policy' }
  $tmp = "$p.tmp-" + [guid]::NewGuid().ToString('N')
  [System.IO.File]::WriteAllText($tmp, ($rec | ConvertTo-Json), (New-Object System.Text.UTF8Encoding($false)))
  Move-Item -LiteralPath $tmp -Destination $p -Force
}

$aupVersion = Get-AupPolicyVersion
if ($AcceptAup) {
  if (-not $aupVersion) { throw "Could not read the acceptable-use policy version from tools/aup-policy.json." }
  Write-AupAck $aupVersion 'easy-run'
  Write-Host "Acceptable-use policy version $aupVersion accepted (saved to $(Get-AupAckPath))." -ForegroundColor Green
}

if ($Gui) {
  $guiPy = Join-Path $PSScriptRoot "gui_server.py"
  $py = if ($script:AxoPython) { @{ Exe = $script:AxoPython; Args = @() } } else { Find-Python3 }
  if (-not $py) {
    # Never fall through to a command-line assessment run when the GUI was requested.
    throw "The GUI needs Python 3.8+ and none was found (the Windows Store 'python' alias stub does not count). Install it from https://www.python.org/downloads/ or 'winget install Python.Python.3.12', then re-run."
  }
  & $py.Exe @($py.Args) $guiPy
  return
}

$ErrorActionPreference = "Stop"

# Sudo per-run opt-in: only the explicit switch turns it on for this run's children. The Axoltek app never passes
# an inherited AXOLTEK_SSH_SUDO through (it clears it); a console user may still set it (advanced use).
if ($AllowSudoThisRun) { $env:AXOLTEK_SSH_SUDO = '1' }

Write-Host "=======================================================================" -ForegroundColor Cyan
Write-Host "    AXOLTEK SECURITY POSTURE & PURPLE-TEAM PLATFORM - EASY RUNNER   " -ForegroundColor Cyan
Write-Host "=======================================================================" -ForegroundColor Cyan
Write-Host ""

# LB-07: nothing runs until the current acceptable-use policy version has been accepted.
if (-not (Test-AupAccepted $aupVersion)) {
  Write-Host "Acceptable use (docs/LEGAL.md, section 1) - version $aupVersion" -ForegroundColor Yellow
  Write-Host "  - Use this platform only on systems, networks, accounts and radio equipment you own,"
  Write-Host "    or that you have WRITTEN permission to test."
  Write-Host "  - Never test without authorisation, never disrupt a service, never collect other people's"
  Write-Host "    passwords, never watch, track or record people, never jam or transmit outside legal bands."
  Write-Host "  - The approval gates record what you declare; checking that your authorisation is real is"
  Write-Host "    your responsibility."
  if ($NonInteractive) {
    Write-BlockLine 'aup'
    Write-Host "REFUSED: the acceptable-use policy has not been accepted for this version. Nothing was run. $appHint and accept it in the setup wizard. (Advanced: re-run with -AcceptAup after reading docs/LEGAL.md section 1.)" -ForegroundColor Red
    exit 2
  }
  $aupResp = Read-Host "Type ACCEPT to agree and continue (anything else stops)"
  if ("$aupResp".Trim() -cne 'ACCEPT') {
    Write-Host "Not accepted: nothing was run." -ForegroundColor Red
    exit 2
  }
  Write-AupAck $aupVersion 'easy-run'
  Write-Host "Accepted. Saved to $(Get-AupAckPath)." -ForegroundColor Green
  Write-Host ""
}

$toolsDir     = $PSScriptRoot
$installer    = Join-Path $toolsDir "install.ps1"
$newEngScript = Join-Path $toolsDir "new-engagement.ps1"
$runnerScript = Join-Path $toolsDir "runner/run-engagement.ps1"
$aiScript     = Join-Path $toolsDir "Invoke-AiSynthesis.ps1"
$reporter     = Join-Path $toolsDir "build-report.ps1"

# ---- Step 1: Pre-Flight Tool Detection & 1-Click Auto-Installer ------------
Write-Host "[Step 1/5] Checking Tooling Environment..." -ForegroundColor Yellow

# Auto-discover portable tools in Utilities folder if present
$utilDir = Join-Path $PSScriptRoot "..\Utilities"
if (Test-Path $utilDir) {
  Get-ChildItem -Path $utilDir -Recurse -Filter "*.exe" -ErrorAction SilentlyContinue | ForEach-Object {
    $dirPath = $_.DirectoryName
    if ($env:PATH -notlike "*$dirPath*") { $env:PATH = "$dirPath;$env:PATH" }
  }
}
$hasNmap   = [bool](Get-Command "nmap" -ErrorAction SilentlyContinue)
# nuclei is identity-checked (tools.json detect.identity, runner/ToolResolve.ps1): a same-named program is not it.
. (Join-Path $PSScriptRoot 'runner/ToolResolve.ps1')
$hasNuclei = Test-AxoltekTool 'nuclei'

Write-Host ("  Nmap Scanner:     {0}" -f $(if ($hasNmap) { "FOUND" } else { "NOT FOUND (Native TCP fallback available)" })) -ForegroundColor $(if ($hasNmap) { "Green" } else { "Gray" })
Write-Host ("  Nuclei Scanner:   {0}" -f $(if ($hasNuclei) { "FOUND" } else { "NOT FOUND (Optional web exposure scanning)" })) -ForegroundColor $(if ($hasNuclei) { "Green" } else { "Gray" })

if (-not $hasNmap) {
  $doInstall = $AutoInstall
  if (-not $doInstall -and -not $NonInteractive) {
    $resp = Read-Host "`nWould you like to automatically download and install Nmap via package manager? (Y/n)"
    if ($resp -eq '' -or $resp -match '^[yY]') { $doInstall = $true }
  }
  if ($doInstall -and (Test-Path $installer)) {
    Write-Host "`nRunning package installer for core assessment tools..." -ForegroundColor Cyan
    $global:LASTEXITCODE = 0
    try {
      & $installer -Category core | Out-Host
      if ($LASTEXITCODE -ne 0) { Write-Warning "Package installer reported failed installs (exit code $LASTEXITCODE); see its summary above." }
    } catch { Write-Warning "Package installer reported an error: $($_.Exception.Message)" }
    $hasNmap = [bool](Get-Command "nmap" -ErrorAction SilentlyContinue)
    if (-not $hasNmap) { Write-Warning "Nmap is still not on PATH (a new terminal may be needed after install). The native TCP fallback will be used." }
  }
}

# ---- Step 2: Initialize Workspace & Dynamic Autonomous Grounding ----------
Write-Host "`n[Step 2/5] Initializing Assessment Workspace & Autonomous Grounding..." -ForegroundColor Yellow
$scopePath = Join-Path $EngagementDir "scope.json"
$scopesDir = Join-Path (Split-Path $toolsDir -Parent) "scopes"
# Client evidence must not silently sync to a consumer cloud (DOM-15): warn loudly, do not block.
if (Test-CloudSyncedPath $EngagementDir) {
  Write-Warning ("Engagement folder '$EngagementDir' is inside a cloud-synced folder (OneDrive/Dropbox/...). Client evidence will be " +
    "uploaded and kept in the provider's version history. Use a local, non-synced path (e.g. -EngagementDir `"$(Join-Path (Get-LocalEngagementsRoot) 'engagement')`") " +
    "and close out with tools\new-engagement.ps1 -EngagementDir <dir> -Archive -ArchiveDestination <non-synced folder> (see docs/DATA-HANDLING.md).")
}
# Retention (DOM-15): an engagement past its destroy-by date is archived/destroyed, never run again (exit 2 = policy).
$retentionIssue = Get-RetentionIssue $EngagementDir
if ($retentionIssue) {
  Write-BlockLine 'retention'
  Write-Host "REFUSED: $retentionIssue" -ForegroundColor Red
  exit 2
}
$groundingScript = Join-Path $toolsDir "Invoke-EnvironmentGrounding.ps1"
# Tier 3 never runs on a preset applied in the same invocation: the preset's tier3Governance
# block and authorizedBy have not been reviewed by a human for this engagement yet.
if ($Tier -eq 3 -and $ScopeTemplate) {
  Write-BlockLine 'tier3.flags'
  throw "Tier 3 cannot run on a freshly applied preset: apply the preset (without -Tier 3), have a human review and edit engagement/scope.json tier3Governance (and authorizedBy/window), then re-run WITHOUT -ScopeTemplate."
}
# Set when this invocation created or replaced scope.json; the run then stops after Step 2 so a
# human can review and sign the scope before anything is executed against it.
$scopeCreatedNow = $false
# Ground only when there is no scope yet: grounding PROPOSES a scope and must never replace a
# curated one. Never pass -Force to the grounding script, and never pass approver / director /
# signature values: authorizedBy and attestation fields stay empty for a human to fill in.
if ((Test-Path $groundingScript) -and -not (Test-Path $scopePath)) {
  $gArgs = @{
    EngagementDir  = $EngagementDir
    ApplyToScope   = $true
  }
  if ($CompanyName)   { $gArgs['CompanyName']   = $CompanyName }
  if ($ScopeTemplate) { $gArgs['PresetTemplate'] = $ScopeTemplate }

  try { & $groundingScript @gArgs | Out-Null } catch { Write-Warning "Environment grounding failed: $($_.Exception.Message)" }
  if (Test-Path $scopePath) {
    $scopeCreatedNow = $true
    Write-Host "  + Proposed scope written from live sensors; review authorizedBy, window and outOfScope before running." -ForegroundColor Yellow
  } elseif (-not (Test-Path $EngagementDir)) {
    Write-Host "  Scaffolding fresh engagement structure at $EngagementDir..." -ForegroundColor Gray
    & $newEngScript -EngagementDir $EngagementDir -Name "Axoltek Security Posture Assessment" | Out-Null
    if (Test-Path $scopePath) { $scopeCreatedNow = $true }
  } else {
    Write-Warning "Grounding produced no scope.json in $EngagementDir. Create one (new-engagement.ps1 or -ScopeTemplate) before running."
  }
} elseif (-not (Test-Path $scopePath)) {
  Write-Host "  Scaffolding fresh engagement structure at $EngagementDir..." -ForegroundColor Gray
  & $newEngScript -EngagementDir $EngagementDir -Name "Axoltek Security Posture Assessment" -Force | Out-Null
  if (Test-Path $scopePath) { $scopeCreatedNow = $true }
} else {
  Write-Host "  Using existing engagement workspace at $EngagementDir" -ForegroundColor Green
}

if ($ScopeTemplate) {
  $candScope = $ScopeTemplate
  if (-not (Test-Path $candScope)) { $candScope = Join-Path $scopesDir $ScopeTemplate }
  if (-not (Test-Path $candScope)) { $candScope = Join-Path $scopesDir "$ScopeTemplate.scope.json" }
  if (Test-Path $candScope) {
    # Keep a timestamped backup of any existing (possibly curated) scope before applying the preset
    if (Test-Path $scopePath) { Copy-Item $scopePath "$scopePath.$(Get-Date -Format yyyyMMddHHmmss).bak" }
    Copy-Item -Path $candScope -Destination $scopePath -Force
    # A preset is never a human Tier-3 attestation: reset its tier3Governance flags to false
    # (setting them to true remains a manual edit of scope.json).
    $presetObj = Get-Content $scopePath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($presetObj.tier3Governance) {
      foreach ($f in 'enabled', 'socNotified', 'isolatedOrHardenedTargetConfirmed') {
        $presetObj.tier3Governance | Add-Member -NotePropertyName $f -NotePropertyValue $false -Force
      }
      Set-ContentAtomic -Path $scopePath -Value ($presetObj | ConvertTo-Json -Depth 10)
    }
    $scopeCreatedNow = $true
    Write-Host "  + Applied scope preset template: $(Split-Path $candScope -Leaf)" -ForegroundColor Cyan
  } else {
    throw "Scope template '$ScopeTemplate' not found in $scopesDir"
  }
}

# Fail closed: a scope created or replaced in this run has not been reviewed or signed by a human.
if ($scopeCreatedNow) {
  Write-BlockLine 'scope.review'
  Write-Host "  The engagement settings were just created. $appHint > 01 Scope & Engagement and check 'Ready to run?': add what to test, the never-touch list and the testing window, then type the approver's name and press Apply Authorization. Nothing was executed." -ForegroundColor Yellow
  Write-Warning ("(Advanced: scope.json was created/replaced in this run and has not been reviewed. A human must check targets, " +
    "outOfScope and window, set authorizedBy (and, for Tier 3, tier3Governance), then re-run WITHOUT -ScopeTemplate.)")
  if ($ScopeTemplate) {
    Write-Warning ("Presets ship with an EMPTY window: fill in window.start and window.end with an explicit UTC offset " +
      "(e.g. 2026-11-03T09:00:00+13:00), at most 31 days apart, before running.")
  }
  exit 4
}

# Fail closed on an unedited preset approver ('REPLACE - ...'): Test-Scope only checks non-empty.
if (Test-Path $scopePath) {
  $authBy = "$((Get-Content $scopePath -Raw -Encoding UTF8 | ConvertFrom-Json).authorizedBy)".Trim()
  if ([string]::IsNullOrWhiteSpace($authBy) -or $authBy -match '^REPLACE') {
    Write-BlockLine 'auth.approver'
    throw "Nobody has approved this assessment yet. $appHint > 01 Scope & Engagement, type the approver's full name, tick the confirmation box and press Apply Authorization. Nothing was run. (Advanced: authorizedBy in scope.json is empty or a preset placeholder ('$authBy').)"
  }
}
# Demo engagements (scope.demoMode) are bannered as such by build-report (UX-08).
$isDemo = $false
try { if ((Test-Path $scopePath) -and (Get-Content $scopePath -Raw -Encoding UTF8 | ConvertFrom-Json).demoMode -eq $true) { $isDemo = $true } } catch { $isDemo = $false }

# ---- Step 3: Tier Selection & Operator-Declared Tier-3 Approval Record ----
# Governance values must come from a human: blank input is re-prompted interactively and
# rejected (throw) non-interactively. Known placeholder identities are never accepted.
$approvalPlaceholders = @('CISO / Designated Authority', 'Chief Information Security Officer', 'Security Administrator',
                          'Company Director 1', 'Company Director 2 / CISO', 'CHG-GUI-001', 'CHG-PROD-9841', 'Operator Sign-off')
function Read-RequiredValue([string]$Prompt) {
  do { $v = Read-Host $Prompt } while ([string]::IsNullOrWhiteSpace($v))
  return $v.Trim()
}
function Test-PlaceholderValue([string]$Value) {
  $t = "$Value".Trim()
  return ($approvalPlaceholders -contains $t) -or ($t -match '\(Operator\)$') -or ($t -match '^CHG-ADHOC-')
}
function Get-KnownTaskIds([int]$TaskTier) {
  # data/task-catalog.json is the single source of truth the runner loads (and validates, failing closed).
  # Read-only here: IDs of this tier with the catalogue's ID shape. The runner re-validates every approval.
  $ids = @()
  $catalogPath = Join-Path (Split-Path $toolsDir -Parent) "data/task-catalog.json"
  try {
    $cat = Get-Content -LiteralPath $catalogPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ("$($cat.schema)" -cne 'axoltek.task-catalog/1') { throw "unexpected schema '$($cat.schema)'" }
    $ids = @(@($cat.tasks) | Where-Object { $_ -and "$($_.tier)" -eq "$TaskTier" -and "$($_.taskId)" -cmatch ('^T{0}-[A-Z0-9-]+$' -f $TaskTier) } |
      ForEach-Object { "$($_.taskId)" } | Select-Object -Unique)
  } catch { Write-Warning "Could not read task IDs from ${catalogPath}: $($_.Exception.Message)" }
  return ,$ids
}
function ConvertTo-TaskIdList([string]$List, [int]$TaskTier, [string]$Flag, [string[]]$Known) {
  $ids = @("$List" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
  if ($ids -contains 'ALL' -or $ids -contains '*') { throw "-$Flag 'ALL' is refused: name each Tier-$TaskTier task ID explicitly (e.g. -$Flag $(if ($Known) { $Known[0] } else { "T$TaskTier-..." }))." }
  foreach ($id in $ids) {
    # Allow dynamic Tier-2 nuclei tasks (e.g. T2-NUCLEI-10-50-20-10; K5)
    if ($TaskTier -eq 2 -and $id -cmatch '^T2-NUCLEI-[A-Za-z0-9-]+$') {
      continue
    }
    # Fixed shape first (same allowlist pattern as the GUI), then the runner's own task list.
    if ($id -cnotmatch ('^T{0}-[A-Z0-9-]+-\d{{2}}$' -f $TaskTier)) { throw "-$Flag names '$id', which is not a Tier-$TaskTier task ID (expected the form T$TaskTier-NAME-01, comma-separated)." }
    if ($Known -and $Known.Count -gt 0 -and $Known -cnotcontains $id) { throw "-$Flag names '$id', which is not a known Tier-$TaskTier task. Known: $($Known -join ', ')" }
  }
  return ,$ids
}
function Get-UnexpiredApprovalCount([int]$TaskTier) {
  # Tier-N approvals the runner already recorded (APPROVED and not yet expired). Advisory only: the runner
  # re-validates every entry (approver, lifetime, task) before it runs anything.
  $n = 0
  $apPath = Join-Path $EngagementDir 'approvals.json'
  if (-not (Test-Path -LiteralPath $apPath)) { return 0 }
  try {
    $apObj = Get-Content -LiteralPath $apPath -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($e in @($apObj.tasks)) {
      if (-not $e -or "$($e.status)" -cne 'APPROVED' -or "$($e.taskId)" -cnotmatch ('^T{0}-' -f $TaskTier)) { continue }
      $exp = $null
      if ($e.expiresAt -is [datetime]) {
        if ($e.expiresAt.Kind -ne [DateTimeKind]::Unspecified) { $exp = [datetimeoffset]$e.expiresAt }
      } elseif ("$($e.expiresAt)" -match '(Z|[+-]\d{2}:\d{2})$') {
        $r = [datetimeoffset]::MinValue
        if ([datetimeoffset]::TryParse("$($e.expiresAt)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$r)) { $exp = $r }
      }
      if ($exp -and $exp -gt [datetimeoffset]::Now) { $n++ }
    }
  } catch { Write-Verbose "Could not read approvals.json: $($_.Exception.Message)" }
  return $n
}

Write-Host "`n[Step 3/5] Assessment Tier & Governance Configuration..." -ForegroundColor Yellow
if (-not $NonInteractive) {
  Write-Host "  [1] Tier 1: Autonomous Read-Only Posture (Asset discovery, service fingerprint, host posture)"
  Write-Host "  [2] Tier 2: Controlled Validation (Single Operator Approval for VLAN & credential audits)"
  Write-Host "  [3] Tier 3: Heavily Restricted Final Hardening Review (Requires formal change sign-off)"
  $tInput = Read-Host "`nSelect Assessment Tier [Default: $Tier]"
  if ($tInput -in @('1','2','3')) { $Tier = [int]$tInput }
}
if ($PlanOnly -and $Tier -eq 3) {
  throw "-PlanOnly is not available for Tier 3 (the Tier-3 step writes an approval record). Plan Tier 3 with tools\runner\run-engagement.ps1 without -Execute."
}

# A plan approves and executes nothing, so it needs no approver name.
if ($Tier -ge 2 -and -not $PlanOnly) {
  if ([string]::IsNullOrWhiteSpace($AdminName) -and -not $NonInteractive) {
    $AdminName = Read-RequiredValue "Enter full name of the approving SecOps Administrator"
  }
  if ([string]::IsNullOrWhiteSpace($AdminName) -or (Test-PlaceholderValue $AdminName)) {
    Write-BlockLine 'tier2.admin'
    throw "Tier $Tier requires an explicit -AdminName (the human approving these tasks); no defaults or placeholders are permitted."
  }
  $AdminName = $AdminName.Trim()
}

# Task approvals (DOM-09): explicit, operator-confirmed task IDs only; 'ALL' / '*' is refused here and by the runner.
$t2Ids = @(); $t3Ids = @()
if ($ApproveTasks -and $Tier -lt 2) { throw "-ApproveTasks is only valid with -Tier 2 or 3." }
if ($ApproveTier3Tasks -and $Tier -lt 3) { throw "-ApproveTier3Tasks is only valid with -Tier 3." }
if ($PlanOnly -and ($ApproveTasks -or $ApproveTier3Tasks)) {
  Write-Warning "-PlanOnly records no approvals: -ApproveTasks / -ApproveTier3Tasks are ignored for this plan."
} elseif ($Tier -ge 2 -and -not $PlanOnly) {
  $t2Known = Get-KnownTaskIds 2
  if (-not $NonInteractive -and [string]::IsNullOrWhiteSpace($ApproveTasks)) {
    Write-Host "`n  Tier-2 tasks known to the runner:" -ForegroundColor Cyan
    $t2Known | ForEach-Object { Write-Host "    $_" }
    $ApproveTasks = Read-Host "  Tier-2 task IDs to approve now, comma-separated (blank = approve none; only tasks already approved and unexpired in approvals.json run)"
  }
  $t2Ids = ConvertTo-TaskIdList $ApproveTasks 2 'ApproveTasks' $t2Known
  if ($Tier -eq 3) {
    $t3Known = Get-KnownTaskIds 3
    if (-not $NonInteractive -and [string]::IsNullOrWhiteSpace($ApproveTier3Tasks)) {
      Write-Host "`n  Tier-3 tasks known to the runner:" -ForegroundColor Magenta
      $t3Known | ForEach-Object { Write-Host "    $_" }
      $ApproveTier3Tasks = Read-Host "  Tier-3 task IDs to approve now, comma-separated (blank = approve none)"
    }
    $t3Ids = ConvertTo-TaskIdList $ApproveTier3Tasks 3 'ApproveTier3Tasks' $t3Known
  }
  # Fail closed: a Tier-2/3 run must have something approved for its tier, named now or already approved and
  # unexpired in approvals.json. Otherwise it would silently run none of the tasks it was started for.
  if ($t2Ids.Count -eq 0) {
    $t2Existing = Get-UnexpiredApprovalCount 2
    if ($Tier -eq 2 -and $t2Existing -eq 0) {
      Write-BlockLine 'tier2.tasks'
      throw "Tier 2 needs at least one approved Tier-2 task: name them with -ApproveTasks 'T2-...,T2-...' ('ALL' is refused). approvals.json has no unexpired Tier-2 approval. Nothing was run."
    }
    Write-Host "  No Tier-2 task IDs named: only the $t2Existing Tier-2 task(s) already approved and unexpired in approvals.json will run." -ForegroundColor Yellow
  }
  if ($Tier -eq 3 -and $t3Ids.Count -eq 0) {
    $t3Existing = Get-UnexpiredApprovalCount 3
    if ($t3Existing -eq 0) {
      Write-BlockLine 'tier3.tasks'
      throw "Tier 3 needs at least one approved Tier-3 task: name them with -ApproveTier3Tasks 'T3-...' ('ALL' is refused). approvals.json has no unexpired Tier-3 approval. Nothing was run."
    }
    Write-Host "  No Tier-3 task IDs named: only the $t3Existing Tier-3 task(s) already approved and unexpired in approvals.json will run." -ForegroundColor Yellow
  }
}

$tier3ApprovedFlag = $false
if ($Tier -eq 3) {
  Write-Host "`n--- TIER 3 FINAL HARDENING REVIEW GOVERNANCE GATE ---" -ForegroundColor Magenta
  Write-Host "Tier 3 performs exhaustive 65,535-port cryptographic audit and SIEM/EDR detection verification."
  Write-Host "It requires documented authorization for regulatory audit evidence." -ForegroundColor Gray

  if ([string]::IsNullOrWhiteSpace($ChangeTicket) -and -not $NonInteractive) {
    $ChangeTicket = Read-RequiredValue "Enter Change Ticket / Work Order ID (e.g. CHG-2026-904)"
  }
  if ([string]::IsNullOrWhiteSpace($CisoName) -and -not $NonInteractive) {
    $CisoName = Read-RequiredValue "Enter full name of the Executive / CISO sign-off (a different person)"
  }
  if ([string]::IsNullOrWhiteSpace($RollbackPlan) -and -not $NonInteractive) {
    $RollbackPlan = Read-RequiredValue "Enter Rollback / Containment Strategy"
  }

  # Fail closed: governance values must come from a human, never from defaults.
  foreach ($n in 'ChangeTicket', 'AdminName', 'CisoName', 'RollbackPlan') {
    $v = Get-Variable -Name $n -ValueOnly
    if ([string]::IsNullOrWhiteSpace($v) -or (Test-PlaceholderValue $v)) {
      Write-BlockLine 'tier3.people'
      throw "Tier 3 requires an explicit -$n supplied by a human; no defaults or placeholders are permitted."
    }
  }
  $ChangeTicket = $ChangeTicket.Trim(); $CisoName = $CisoName.Trim(); $RollbackPlan = $RollbackPlan.Trim()
  # One "same person" rule (governance.person_key / Invoke-SafeScan.ps1 / run-engagement.ps1): NFKC, lower-case,
  # drop every non letter/digit, so 'Jane Doe' = 'Jane.Doe' = 'JaneDoe'. An empty key ('-', '...') is not a name.
  $t3AdminKey = $AdminName.Normalize([Text.NormalizationForm]::FormKC).ToLowerInvariant().Normalize([Text.NormalizationForm]::FormKC) -replace '[^\p{L}\p{N}]', ''
  $t3CisoKey = $CisoName.Normalize([Text.NormalizationForm]::FormKC).ToLowerInvariant().Normalize([Text.NormalizationForm]::FormKC) -replace '[^\p{L}\p{N}]', ''
  if (-not $t3AdminKey -or -not $t3CisoKey) { throw "Tier 3 requires real names for -AdminName and -CisoName (punctuation-only values are refused)." }
  if ($AdminName -ieq $CisoName -or $t3AdminKey -ceq $t3CisoKey) { throw "Separation of duties: operator (-AdminName) and CISO sign-off (-CisoName) must be different people." }

  # tier3Governance flags are CHECKED, never written: they must come from a human-edited scope.json.
  if (-not (Test-Path $scopePath)) { throw "Tier 3 requires an existing, human-edited scope.json at $scopePath." }
  $scopeObj = Get-Content $scopePath -Raw -Encoding UTF8 | ConvertFrom-Json
  $g = $scopeObj.tier3Governance
  if (-not $g -or $g.enabled -ne $true -or $g.socNotified -ne $true -or $g.isolatedOrHardenedTargetConfirmed -ne $true) {
    Write-BlockLine 'tier3.flags'
    throw "Tier 3 needs three confirmations recorded by a person: Tier 3 enabled, SOC told, targets isolated or hardened. $appHint > 02 Execution Tier > Tier 3 and confirm each one with your name. This script never sets them. (Advanced: tier3Governance.enabled, socNotified and isolatedOrHardenedTargetConfirmed in scope.json.)"
  }
  # Only the change ticket is recorded here.
  $g | Add-Member -NotePropertyName "changeWindowTicket" -NotePropertyValue $ChangeTicket -Force
  Set-ContentAtomic -Path $scopePath -Value ($scopeObj | ConvertTo-Json -Depth 8)

  $tier3ApprovedFlag = $true
}

function Write-Tier3ApprovalRecord([string]$IssuedAt, [string]$ExpiresAt, [string[]]$TaskIds) {
  # Written only AFTER the runner accepted the Tier-3 approval (approvals.json shows it), never before.
  $enc = { param($s) [System.Net.WebUtility]::HtmlEncode("$s") }
  $sigOk = $false
  if ($SignatasUrl) {
    $u = $null
    $sigOk = [uri]::TryCreate($SignatasUrl, [System.UriKind]::Absolute, [ref]$u) -and $u.Scheme -eq 'https' -and $u.Host -match '(^|\.)signatas\.com$'
  }
  $badge = "OPERATOR-DECLARED TIER-3 APPROVAL RECORD (not independently verified)"
  $certDir  = Join-Path $EngagementDir "report"
  if (-not (Test-Path $certDir)) { New-Item -ItemType Directory -Path $certDir -Force | Out-Null }
  # Renamed from tier3-authorization-certificate.html (it is a record, not a certificate). The old name is
  # written as a redirect stub for one release so existing bookmarks and the GUI 'cert' link keep working.
  $certHtml = Join-Path $certDir "tier3-authorization-record.html"
  $legacyCertHtml = Join-Path $certDir "tier3-authorization-certificate.html"
  $certId   = "AUTH-T3-" + [Guid]::NewGuid().ToString().Substring(0,8).ToUpper()
  # Issue / expiry times are the ones the runner recorded in approvals.json for this approval.
  $nowStr   = $IssuedAt
  $expStr   = $ExpiresAt
  $taskList = ($TaskIds -join ', ')

  $logoB64Path = Join-Path $toolsDir "assets/axoltek-logo-b64.txt"
  $certLogoUri = if (Test-Path $logoB64Path) { (Get-Content $logoB64Path -Raw -Encoding UTF8).Trim() } else { "" }
  $certLogoImg = if ($certLogoUri) { "<img src=`"$certLogoUri`" alt=`"Axoltek Logo`" style=`"width:52px;height:52px;object-fit:contain`">" } else { "" }

  $certContent = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Axoltek Tier-3 Approval Record (operator-declared) - $certId</title>
<!-- Privacy invariant: no CDN, no remote fonts. Uses the operator's system font stack. -->
<style>
  /* Palette mirrored from posture_report.html.j2 (variable names kept local to this record). */
  :root{--bg:#0d1117;--surface:#161b22;--surface-2:#0f1620;--line:#30363d;--ink:#c9d1d9;--text-bright:#f0f6fc;--muted:#8b949e;--accent:#e4572e;--accent-soft:rgba(228,87,46,0.14);--good:#3fb950}
  @media (prefers-color-scheme: light){:root:not([data-theme="dark"]){--bg:#f6f8fa;--surface:#ffffff;--surface-2:#f0f3f6;--line:#d0d7de;--ink:#1f2328;--text-bright:#0a0c10;--muted:#57606a;--accent:#c2410c;--accent-soft:rgba(194,65,12,0.10);--good:#1a7f37}}
  :root[data-theme="light"]{--bg:#f6f8fa;--surface:#ffffff;--surface-2:#f0f3f6;--line:#d0d7de;--ink:#1f2328;--text-bright:#0a0c10;--muted:#57606a;--accent:#c2410c;--accent-soft:rgba(194,65,12,0.10);--good:#1a7f37}
  body{font-family:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--ink);max-width:880px;margin:28px auto;padding:24px;line-height:1.6}
  h1,h2{font-family:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
  .mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}
  .brand-bar{display:flex;align-items:center;justify-content:space-between;gap:16px;background:var(--surface);border:1px solid var(--line);border-top:3px solid var(--accent);border-radius:10px;padding:14px 20px;margin-bottom:20px;flex-wrap:wrap}
  .brand-id{display:flex;align-items:center;gap:14px;min-width:0}
  .brand-name{font-size:18px;font-weight:800;color:var(--text-bright);letter-spacing:.02em;line-height:1.1}
  .brand-sub{font-size:12px;color:var(--muted)}
  .brand-sub a{color:var(--accent);text-decoration:none}
  .card{background:var(--surface);border:1px solid var(--line);border-top:4px solid var(--accent);border-radius:14px;padding:34px;box-shadow:0 8px 30px rgba(0,0,0,.22)}
  .badge{font-family:"JetBrains Mono",monospace;background:var(--accent-soft);color:var(--accent);border:1px solid var(--accent);padding:4px 10px;border-radius:6px;font-size:12px;font-weight:700}
  h1{margin:14px 0 6px;font-size:28px}
  .meta-grid{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin:22px 0;border-top:1px solid var(--line);border-bottom:1px solid var(--line);padding:18px 0}
  dt{font-family:"JetBrains Mono",monospace;font-size:11px;color:var(--muted);text-transform:uppercase}
  dd{margin:4px 0 0;font-weight:600;font-size:14px}
  .rules{background:var(--surface-2);border-left:3px solid var(--good);padding:16px 20px;border-radius:8px;margin:20px 0}
  @media print { :root{--bg:#ffffff;--surface:#ffffff;--surface-2:#f5f5f5;--line:#cccccc;--ink:#111111;--text-bright:#000000;--muted:#555555} body{background:#fff;color:#000} .card,.brand-bar{break-inside:avoid;border:1px solid #000;box-shadow:none} a{color:#000} }
</style>
</head>
<body>
<header class="brand-bar">
  <div class="brand-id">
    $certLogoImg
    <div>
      <div class="brand-name">AXOLTEK <span style="color:var(--accent)">&middot;</span> Cybersecurity &amp; AI</div>
      <div class="brand-sub"><a href="https://www.axoltek.net" target="_blank" rel="noopener">www.axoltek.net</a> &middot; Operator-Declared Tier-3 Approval Record</div>
    </div>
  </div>
</header>
<div class="card">
  <span class="badge">$badge</span>
  <h1>Tier-3 Approval Record</h1>
  <p style="color:var(--muted);margin:0">Approval details as declared by the operator for 12-Domain Final Hardening &amp; Purple-Team Canary Telemetry Verification. Names and ticket were typed by the operator and have not been verified by this tool.</p>

  <dl class="meta-grid">
    <div><dt>Record ID</dt><dd class="mono">$certId</dd></div>
    <div><dt>Change Ticket ID</dt><dd class="mono">$(& $enc $ChangeTicket)</dd></div>
    <div><dt>Authorized Administrator (as typed)</dt><dd>$(& $enc $AdminName)</dd></div>
    <div><dt>Executive / CISO Sign-off (as typed)</dt><dd>$(& $enc $CisoName)</dd></div>
    <div><dt>Issued Timestamp</dt><dd class="mono">$(& $enc $nowStr)</dd></div>
    <div><dt>Approval Expiration</dt><dd class="mono">$(& $enc $expStr) (4-Hour Window)</dd></div>
    <div style='grid-column: span 2'><dt>Approved Tier-3 tasks (accepted by the runner)</dt><dd class="mono">$(& $enc $taskList)</dd></div>
    $(if ($sigOk) { "<div style='grid-column: span 2'><dt>Signature reference</dt><dd><a href='$(& $enc $SignatasUrl)' target='_blank' rel='noopener noreferrer' style='color:var(--accent);font-weight:600'>Signatas reference (not verified by this tool)</a></dd></div>" } else { "" })
  </dl>

  <div class="rules">
    <b>Documented Rollback &amp; Containment Strategy:</b><br>
    <span style="color:var(--muted)">$(& $enc $RollbackPlan)</span>
  </div>

  <p style="font-size:13px;color:var(--muted)">
    <b>Note:</b> Unbounded denial-of-service, data exfiltration, and out-of-scope targets remain strictly hard-blocked across all tiers.
    This record captures the operator's declaration of approval to execute full cryptographic/PQC checks and benign 12-domain Purple-Team SIEM/EDR/ITDR canary verification. It is not a signed or independently verified authorization.
  </p>
  <div class="mono" style="margin-top:20px;padding-top:14px;border-top:1px solid var(--line);font-size:11.5px;color:var(--muted);display:flex;justify-content:space-between">
    <span>Generated by Axoltek Security Posture Platform</span>
    <a href="https://www.axoltek.net" style="color:var(--accent);text-decoration:none">www.axoltek.net</a>
  </div>
</div>
</body>
</html>
"@
  Set-Content -Path $certHtml -Value $certContent -Encoding UTF8
  $legacyStub = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="refresh" content="0; url=tier3-authorization-record.html">
<title>Moved: Tier-3 Approval Record</title>
</head>
<body>
<p>This file was renamed. Open <a href="tier3-authorization-record.html">tier3-authorization-record.html</a>
(the operator-declared Tier-3 approval record). This redirect page will be removed in the next release.</p>
</body>
</html>
"@
  Set-Content -Path $legacyCertHtml -Value $legacyStub -Encoding UTF8
  Write-Host "  + Generated operator-declared Tier-3 approval record at: $certHtml" -ForegroundColor Green
  return $certHtml
}

# ---- Step 4: Execute Autonomous Orchestrator ------------------------------
Write-Host "`n[Step 4/5] Executing Assessment Workflow..." -ForegroundColor Yellow
$runId = 'run-' + (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ') + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
Write-Host "  Run ID: $runId" -ForegroundColor Gray
$runnerParams = @{
  ScopePath          = $scopePath
  EngagementDir      = $EngagementDir
  Execute            = (-not $PlanOnly)
  IncludeHostPosture = $true
  ScanProfile        = $ScanProfile
  MaxConcurrency     = $MaxConcurrency
}
if ($Delta) { $runnerParams["Delta"] = $true }
# Adaptive defence (Wave 1, off by default): passed on only on an execute run, never with -PlanOnly.
if ($AdaptiveAgent -and -not $PlanOnly) {
  $runnerParams["AdaptiveAgent"] = $true
  $runnerParams["AdaptiveAi"] = $AdaptiveAi
  $runnerParams["AdaptiveSpeed"] = $AdaptiveSpeed
  if ($AdaptiveAttended) { $runnerParams["AdaptiveAttended"] = $true }
  if ($TicketKeyStdin) { $runnerParams["TicketKeyStdin"] = $true }
}
if ($AllowCloudSync) { $runnerParams["AllowCloudSync"] = $AllowCloudSync }
# The runner's own Phase 6 report uses the same language as the final one (only a language the runner knows,
# so an unknown -Lang never stops the run; the final report step below handles it as before).
if (@('en','es','fr','de','it','pt','ja','ko','zh-Hans','zh-Hant') -contains $Lang) { $runnerParams["Lang"] = $Lang }

# Plan-only: snapshot report/ so the plan cannot overwrite the last real deliverable (restored after the runner).
$reportDir = Join-Path $EngagementDir "report"
$reportSnapshot = $null
if ($PlanOnly) {
  Write-Host "  PLAN ONLY: nothing is executed against targets; AI synthesis is skipped." -ForegroundColor Cyan
  $existingReports = @(Get-ChildItem -LiteralPath $reportDir -File -ErrorAction SilentlyContinue)
  if ($existingReports.Count -gt 0) {
    $reportSnapshot = Join-Path $reportDir ("history/pre-plan-" + (Get-Date -Format yyyyMMddHHmmss))
    New-Item -ItemType Directory -Path $reportSnapshot -Force | Out-Null
    $existingReports | Copy-Item -Destination $reportSnapshot -Force
  }
}

# Explicit task IDs only (DOM-09): 'ALL' is never synthesized. With no IDs, the runner is called without an
# approval flag, so only tasks already approved (and unexpired) in approvals.json run.
if ($Tier -ge 2 -and -not $PlanOnly -and $t2Ids.Count -gt 0) {
  $runnerParams["ApproveTask"] = ($t2Ids -join ',')
  $runnerParams["ApprovedBy"]  = $AdminName
}

# Phase 4: authorize the credentialed Windows patch scan ONLY on a genuine Tier-2+ execute run
# (tier is honestly derived here from -Tier). The runner refuses the credentialed scan without this
# switch, so stray AXOLTEK_CRED_* env vars alone cannot trigger an authenticated connection.
if ($Tier -ge 2 -and -not $PlanOnly) {
  $runnerParams["CredentialedScan"] = $true
  $runnerParams["CredentialedTier"] = $Tier   # real tier -> keeps the collectors' own tier gate meaningful
}

if ($Tier -eq 3 -and $tier3ApprovedFlag -and $t3Ids.Count -gt 0) {
  $runnerParams["ApproveTier3Task"] = ($t3Ids -join ',')
  $runnerParams["ApprovedBy"]       = $AdminName
  $runnerParams["CisoSignoffBy"]    = $CisoName
  $runnerParams["RollbackPlan"]     = $RollbackPlan
}

# Reset first so a stale code cannot be misread; the runner signals an operator STOP with exit 3.
$global:LASTEXITCODE = 0
$runStart = [datetimeoffset]::Now.AddSeconds(-5)
try {
  & $runnerScript @runnerParams
  $runnerRc = $LASTEXITCODE
} catch {
  # e.g. an approval the runner refused (unknown task ID, placeholder approver): nothing more is done.
  Write-Host "`nThe runner refused or failed: $($_.Exception.Message)" -ForegroundColor Red
  if ($t3Ids.Count -gt 0) { Write-Host "No Tier-3 approval record was written." -ForegroundColor Red }
  exit 1
}
if ($runnerRc -eq 3 -or (Test-Path (Join-Path $EngagementDir 'STOP'))) {
  Write-Host "`nAssessment HALTED by the operator STOP flag. AI synthesis and reporting were skipped; this run is NOT complete." -ForegroundColor Red
  exit 3
}
if ($runnerRc -eq 2) {
  # The runner refused to start by policy (e.g. the retention destroy-by date has passed): nothing ran.
  Write-Host "`nThe runner REFUSED to start (exit 2; reason above). AI synthesis and reporting were skipped; nothing was run." -ForegroundColor Red
  if ($t3Ids.Count -gt 0) { Write-Host "No Tier-3 approval record was written." -ForegroundColor Red }
  exit 2
}
if ($runnerRc -eq 4) {
  # The runner never widens scope itself: it recorded an initialScope proposal in scope-proposals.json.
  Write-BlockLine 'targets.placeholder'
  Write-Host "`nThe targets need a person's decision (exit 4). $appHint > 01 Scope & Engagement > Pending scope proposals, accept or reject the suggestion, or add your own target under 'What to test'. AI synthesis and reporting were skipped; nothing was scanned. (Advanced: scope-proposals.json / tools/Resolve-ScopeProposal.ps1.)" -ForegroundColor Yellow
  exit 4
}

# Tier-3 approval record: only once approvals.json shows the runner accepted THIS approval for every task.
$tier3RecordPath = $null
if ($t3Ids.Count -gt 0) {
  $accepted = @()
  try {
    $appr = Get-Content (Join-Path $EngagementDir 'approvals.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($id in $t3Ids) {
      $e = @($appr.tasks | Where-Object { "$($_.taskId)" -ceq $id }) | Select-Object -First 1
      if (-not $e -or "$($e.status)" -cne 'APPROVED' -or "$($e.approvedBy)".Trim() -ne $AdminName -or "$($e.cisoSignoffBy)".Trim() -ne $CisoName) { continue }
      $at = $null; try { $at = [datetimeoffset]$e.approvedAt } catch { $at = $null }
      if ($at -and $at -ge $runStart) { $accepted += $e }
    }
  } catch { Write-Warning "Could not read approvals.json to confirm the Tier-3 approval: $($_.Exception.Message)" }
  if ($accepted.Count -eq $t3Ids.Count) {
    $fmt = { param($v) if ($v -is [datetime] -or $v -is [datetimeoffset]) { ([datetimeoffset]$v).ToString('yyyy-MM-dd HH:mm:ss zzz') } else { "$v" } }
    $tier3RecordPath = Write-Tier3ApprovalRecord -IssuedAt (& $fmt $accepted[0].approvedAt) -ExpiresAt (& $fmt $accepted[0].expiresAt) -TaskIds $t3Ids
  } else {
    Write-Warning "approvals.json does not show the runner accepting this Tier-3 approval for every task ($($accepted.Count) of $($t3Ids.Count)); no Tier-3 approval record was written."
  }
}

if ($PlanOnly) {
  # Put the last real deliverable back: a plan must never replace it.
  if ($reportSnapshot) {
    Get-ChildItem -LiteralPath $reportSnapshot -File | Copy-Item -Destination $reportDir -Force
    Write-Host "  Restored the previous report files from $reportSnapshot (a plan never replaces the last deliverable)." -ForegroundColor Gray
  }
  # UX-08: a plan gets its own bannered report (posture-report.dryrun.*), never the deliverable's file names.
  $dryHtml = Join-Path $EngagementDir "report/posture-report.dryrun.html"
  $dryArgs = @{ EngagementDir = $EngagementDir; ScopePath = $scopePath; DryRun = $true; Lang = $Lang }
  if ($isDemo) { $dryArgs['DemoMode'] = $true }
  try { & $reporter @dryArgs | Out-Null } catch { Write-Warning "Dry-run report was not built: $($_.Exception.Message)" }
  Write-Host "`nPLAN ONLY finished (runner exit code $runnerRc). Nothing was executed against targets and no AI synthesis was run." -ForegroundColor Cyan
  if (Test-Path $dryHtml) { Write-Host "  Plan report (DRY RUN, not a deliverable): $dryHtml" -ForegroundColor Cyan }
  if ($runnerRc -ne 0) { exit 1 }
  exit 0
}

# ---- Step 5: Pluggable AI Synthesis & Final Deliverable Opening ----------
Write-Host "`n[Step 5/5] Checking AI Synthesis & Finalizing Reports..." -ForegroundColor Yellow
$aiNote = if ($AiProvider -eq 'none') { 'NOT requested (AI off; rule-based synthesis only)' } else { '' }
$narrativePath = Join-Path $EngagementDir 'assets/llm-attack-narrative.md'
if ($AiProvider -ne 'none' -and -not (Test-Path $aiScript)) { $aiNote = "NOT run: Invoke-AiSynthesis.ps1 was not found; rule-based synthesis only" }
if (Test-Path $aiScript) {
  $aiArgs = @{ Provider = $AiProvider; Model = $AiModel; OllamaUrl = $OllamaUrl; EngagementDir = $EngagementDir; RunId = $runId; Lang = $Lang }
  # Cloud consent is passed through only when the human explicitly gave it on the command line
  if ($IAcknowledgeThirdPartyTransfer) { $aiArgs['IAcknowledgeThirdPartyTransfer'] = $true }
  # Keys come from the environment; an interactive operator may type one into a hidden prompt instead.
  if (-not $NonInteractive -and $AiProvider -in 'anthropic', 'gemini', 'openai') { $aiArgs['PromptForApiKey'] = $true }
  try {
    & $aiScript @aiArgs
  } catch {
    # e.g. cloud consent missing: the assessment itself is done, so report the refusal instead of aborting.
    Write-Warning "AI synthesis was not run: $($_.Exception.Message)"
    $aiNote = "NOT run: $($_.Exception.Message)"
  }
  if (-not $aiNote) {
    # Only a narrative written during THIS run counts (an older file from a previous run does not).
    $narrFresh = $false
    try { $narrFresh = (Test-Path -LiteralPath $narrativePath) -and ([datetimeoffset](Get-Item -LiteralPath $narrativePath).LastWriteTime -ge $runStart) } catch { $narrFresh = $false }
    $aiNote = if ($narrFresh) { "generated by $AiProvider (run $runId)" } else { "NOT generated (see the warning above); rule-based synthesis only" }
  }
  # Re-run build-report to include any newly generated AI attack-path synthesis
  $repArgs = @{ EngagementDir = $EngagementDir; ScopePath = $scopePath; Lang = $Lang }
  if ($isDemo) { $repArgs['DemoMode'] = $true }
  & $reporter @repArgs | Out-Null
}

$htmlReport = Join-Path $EngagementDir "report/posture-report.html"
$mdReport   = Join-Path $EngagementDir "report/posture-report.md"

# Honest summary (UX-09): say what actually happened instead of an unconditional SUCCESS banner.
$findingFiles = @(Get-ChildItem -Path (Join-Path $EngagementDir 'findings') -Filter '*.md' -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne '_TEMPLATE.md' })
$reportOk = (Test-Path $htmlReport) -and (Test-Path $mdReport)
$allOk = ($runnerRc -eq 0) -and $reportOk
$bannerColor = if ($allOk) { 'Green' } else { 'Yellow' }
$bannerText  = if ($allOk) { '                    ASSESSMENT RUN COMPLETED                           ' } else { '        ASSESSMENT RUN FINISHED WITH PROBLEMS - REVIEW THE ITEMS BELOW  ' }
Write-Host "`n=======================================================================" -ForegroundColor $bannerColor
Write-Host $bannerText -ForegroundColor $bannerColor
Write-Host "=======================================================================" -ForegroundColor $bannerColor
Write-Host "  Run ID:                       $runId"
Write-Host ("  Runner exit code:             {0}" -f $runnerRc) -ForegroundColor $(if ($runnerRc -eq 0) { 'Gray' } else { 'Yellow' })
Write-Host ("  Findings recorded:            {0}{1}" -f $findingFiles.Count, $(if ($findingFiles.Count -eq 0) { '  (zero findings: check the activity log for denied or skipped tasks before treating this as clean)' } else { '' }))
Write-Host "  AI narrative:                 $aiNote"
Write-Host ("  Markdown Technical Report:    {0}{1}" -f $mdReport, $(if (Test-Path $mdReport) { '' } else { '  (MISSING)' }))
Write-Host ("  Interactive HTML Dashboard:   {0}{1}" -f $htmlReport, $(if (Test-Path $htmlReport) { '' } else { '  (MISSING)' }))
if ($Tier -ge 2) {
  $t2Note = if ($t2Ids.Count -gt 0) { $t2Ids -join ', ' } else { 'none (only tasks already approved and unexpired in approvals.json ran)' }
  Write-Host "  Tier-2 approved this run:     $t2Note"
}
if ($Tier -eq 3) {
  $t3Note = if ($t3Ids.Count -gt 0) { $t3Ids -join ', ' } else { 'none (only tasks already approved and unexpired in approvals.json ran)' }
  Write-Host "  Tier-3 approved this run:     $t3Note"
  $recNote = if ($tier3RecordPath) { $tier3RecordPath } else { 'not written (no Tier-3 approval was accepted in this run)' }
  Write-Host "  Tier-3 Approval Record:       $recNote"
}
Write-Host "=======================================================================" -ForegroundColor $bannerColor

# Automatically open the interactive HTML report in default browser on desktop systems
if (Test-Path $htmlReport) {
  try {
    Start-Process $htmlReport
    Write-Host "Opened interactive posture report in your default web browser." -ForegroundColor Cyan
  } catch { Write-Host "Could not open the report automatically ($($_.Exception.Message)); open it from the path above." -ForegroundColor Gray }
}
# Also open the separate remediation plan (Tier 1 guided + Tier 2 assisted) alongside it
$remediationReport = Join-Path $EngagementDir "report/remediation-report.html"
if (Test-Path $remediationReport) {
  try {
    Start-Process $remediationReport
    Write-Host "Opened the remediation plan (Tier 1 & 2) in your browser." -ForegroundColor Cyan
  } catch { Write-Host "Could not open the remediation plan automatically; open it from: $remediationReport" -ForegroundColor Gray }
}
if ($runnerRc -ne 0) { exit 1 }

