# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
<#

.SYNOPSIS

  Autonomous Security Posture & Purple-Team Orchestrator.

  Manages the full assessment lifecycle: Scope Gate -> Resumable DAG Workflow ->

  Dynamic Host Expansion -> Service & Host Posture Audit -> Tier-2 Approval Queue ->

  Evidence Correlation -> Executive & Technical Report Generation (MD + HTML).



.DESCRIPTION

  Operates deterministically within engagement/scope.json:

    - Phase 1 (Recon): Sweeps in-scope CIDRs and domains via Invoke-SafeScan.ps1

      (auto-injecting --exclude for any out-of-scope subnets).

    - Phase 2 (Service Fingerprinting): Dynamically extracts live hosts from Phase 1

      and runs rate-capped service detection on all discovered + explicit hosts.

    - Phase 3 (Host & Wireless Posture): Collects read-only endpoint, credential-hygiene,

      and Wi-Fi security telemetry into engagement/assets/host-posture.json.

    - Phase 4 (Specialized Tier-1): Runs safe, non-intrusive web/exposure checks

      (nuclei/httpx if installed) against discovered HTTP services.

    - Phase 5 (Tier-2 Approval Queue): Queues candidate Tier-2 validation checks in

      engagement/approvals.json (AWAITING_APPROVAL) or executes explicitly approved ones.

    - Phase 6 (Correlation & Reporting): Runs ConvertTo-Findings.ps1 and build-report.ps1

      to deliver engagement/report/posture-report.md and posture-report.html.



  DRY-RUN BY DEFAULT. Pass -Execute to run active checks and generate reports.

  A dry run is plan-only: it skips correlation and reporting (the last real report is

  never overwritten), writes its plan to state.plan.json / state.plan.md instead of

  state.json / state.md, and only writes approvals.json when an approval is recorded.



  approvals.json holds approval STATE only (status, approver, timestamps, expiry). The

  tool, target, tier and arguments of every Tier-2/3 task always come from this script.

  Tier-2 approvals expire after 24 hours, Tier-3 after 4 hours; task IDs must be listed

  explicitly (no bulk "ALL" approval). The Tier-2/3 task list comes from data/task-catalog.json

  (schema axoltek.task-catalog/1); a missing or invalid catalogue stops the runner before anything runs.



  The runner NEVER writes scope.json. An empty or placeholder scope, and discovered hosts outside the

  in-scope CIDRs, become PENDING proposals in engagement/scope-proposals.json (schema

  axoltek.scope-proposals/1) for a human to decide (GUI or tools/Resolve-ScopeProposal.ps1); hosts

  outside scope are not scanned. Exit 4 = the scope needs human review; nothing was run.

  Task IDs of per-target Tier-1 tasks are derived from the target (T1-SVC-192-0-2-10), so -Resume

  matches them even when discovery returns hosts in a different order.



.PARAMETER ScopePath           Path to engagement/scope.json.

.PARAMETER EngagementDir       Engagement root directory (default ./engagement).

.PARAMETER Execute             Execute the workflow (otherwise dry-run/plan only).

.PARAMETER Resume              Skip tasks already marked COMPLETED in state.json.

.PARAMETER IncludeHostPosture  Include read-only local vantage host & Wi-Fi posture audit.

.PARAMETER ApproveTask         Optional Tier-2 taskId(s), comma-separated, to approve & run (24 h expiry; "ALL" is refused).

.PARAMETER ApproveTier3Task    Optional Tier-3 taskId(s), comma-separated, for final hardening review (heavily restricted; 4 h expiry; "ALL" is refused).

.PARAMETER ApprovedBy          Name/role of administrator/operator approving Tier-2 or Tier-3 task.

.PARAMETER CisoSignoffBy       Second executive/CISO sign-off required exclusively for Tier-3 tasks.

.PARAMETER RollbackPlan        Documented rollback/containment procedure required for Tier-3 tasks.

.PARAMETER UseLocalLlm         Pass through to ConvertTo-Findings.ps1 for local Ollama enrichment.

.PARAMETER DemoMode            Pass -DemoMode to Invoke-ExpandedDiscovery.ps1 (synthetic sample data), ConvertTo-Findings.ps1

                                and build-report.ps1 (accept synthetic records; report bannered DEMO DATA). Never implied.

.PARAMETER NucleiTier          Tier of the per-host nuclei exposure scan (1 or 2, default 1). Tier 1 runs it autonomously
                                (the guard forces -etags dos,intrusive,fuzz,brute). Tier 2 never runs it in Phase 2: each host
                                gets a T2-NUCLEI-<target> task in the approval queue that runs only once a human approves it
                                (-ApproveTask T2-NUCLEI-192-0-2-10 -ApprovedBy "<Name>"), like every other Tier-2 task.
.PARAMETER Lang                Language of the Phase 6 report (en, es, fr, de, it, pt, ja, ko, zh-Hans, zh-Hant; default en).
.PARAMETER RematchOnly         Re-check an existing engagement against the latest downloaded vulnerability data: skips
                                phases 1-4 and the credentialed collectors, runs only the offline matching steps
                                (vuln_correlate -> host_vuln_match -> eol -> hardening_rules) and the report. No target
                                contact and no credentials are read. Needs an existing -EngagementDir with scope.json.
.PARAMETER AdaptiveAgent       Advanced (the GUI run switch sets it). Off by default. On an executed run, runs the
                                rule-based adaptive defence once (python -m axoltek.swarm run, Tier 1 only, no AI):
                                safe read-only checks and plan/ticket files; Tier 2/3 actions are recommendations only.
                                With -DemoMode it adds --no-network. Never on a dry run or with -RematchOnly.
.PARAMETER AdaptiveAi          Advanced (the GUI sets it from its Defence AI settings). 'off' (default) or 'local'
                                (--ai local: the swarm reads <engagement>/swarm/ai-config.json; Tier 1 only).
.PARAMETER AdaptiveSpeed       Advanced (the GUI sets it). gentle (default) | normal | fast (--speed).
.PARAMETER AdaptiveAttended    Advanced (the GUI sets it only for a run a person started there; never a schedule).
                                Adds --attended (AI-written scripts also need -AdaptiveAi local and the person present).
.PARAMETER TicketKeyStdin      Advanced (the app sets it; Wave 3). Reads one line from standard input once at start:
                                the public key the app uses to check approval tickets. It is passed on to the adaptive
                                defence step (--ticket-key-stdin) through standard input only, never written to a
                                file, log or environment variable. Without it, approved steps wait for "Do approved
                                steps now" in the app.



.EXAMPLE

  ./run-engagement.ps1                                       # Dry-run plan

  ./run-engagement.ps1 -Execute -IncludeHostPosture          # Full autonomous Tier-1 run + report

  ./run-engagement.ps1 -Execute -Resume                      # Resume interrupted engagement

  ./run-engagement.ps1 -Execute -ApproveTask "T2-VLAN-ISOLATION-01" -ApprovedBy "Lead Admin"

  ./run-engagement.ps1 -Execute -ApproveTier3Task "T3-HARDENING-FINAL-01" -ApprovedBy "SecOps Lead" -CisoSignoffBy "CISO" -RollbackPlan "Revert firewall profile snapshot"

#>

[CmdletBinding()]

param(

  [string]$ScopePath = "./engagement/scope.json",

  [string]$EngagementDir = "./engagement",

  [switch]$Execute,

  [switch]$Resume,

  [switch]$IncludeHostPosture,

  [string]$ApproveTask = "",

  [string]$ApproveTier3Task = "",

  [string]$ApprovedBy = "",

  [string]$CisoSignoffBy = "",

  [string]$RollbackPlan = "",

  [switch]$UseLocalLlm,

  [switch]$DemoMode,

  [ValidateSet(1, 2)] [int]$NucleiTier = 1,

  [string]$AllowCloudSync = "",

  # Phase 4/5: set only by easy-run.ps1 on a genuine Tier-2+ execute run; required for the
  # credentialed scan. CredentialedTier carries the real engagement tier so the collectors' own
  # tier gate stays meaningful (defence in depth) instead of a hardcoded literal.
  [switch]$CredentialedScan,

  [int]$CredentialedTier = 0,

  # Scan speed profile: Quick (top-100 ports, severity-filtered templates, faster timing),
  # Standard (full depth, default), Deep (all ports, full templates). Two-stage port discovery +
  # httpx-gated nuclei apply to all profiles.
  [ValidateSet('Quick', 'Standard', 'Deep')] [string]$ScanProfile = 'Standard',

  # Parallel host fan-out for Phase 1/2 (bounded worker pool). 1 = serial (default, safe). Requires
  # PowerShell 7 for values > 1; on 5.1 it falls back to serial automatically.
  [int]$MaxConcurrency = 1,

  # Delta re-run: skip re-fingerprinting hosts whose discovered open-port set is unchanged from the
  # prior run's services_*.gnmap (first run unchanged; re-runs drop to minutes).
  [switch]$Delta,

  # S-6 (respond lane): SOC deconfliction ticket recorded on an approved T2-EGRESS-POSTURE-01 entry.
  # Approving that task without it is refused; the task itself also refuses without it.
  [string]$SocDeconflictionTicket = "",

  # Report language of the Phase 6 report. The GUI passes its language so a re-match rebuilds the report in
  # the same language as the run it re-checks (easy-run passes its own -Lang too).
  [ValidateSet('en','es','fr','de','it','pt','ja','ko','zh-Hans','zh-Hant')]
  [string]$Lang = 'en',

  # Adaptive defence, Wave 1 (off by default; the GUI run switch "Adaptive defence" sets it). On an executed run
  # (never a dry run or re-match) it runs the rule-based swarm once after the credentialed collectors: Tier 1
  # safe checks only, riskier actions become recommendations. Honours STOP.
  [switch]$AdaptiveAgent,
  # Adaptive defence, Wave 2 (Advanced; the GUI sets these from its Defence AI settings). Used only with -AdaptiveAgent.
  [ValidateSet('off','local')]
  [string]$AdaptiveAi = 'off',
  [ValidateSet('gentle','normal','fast')]
  [string]$AdaptiveSpeed = 'gentle',
  [switch]$AdaptiveAttended,
  # Adaptive defence, Wave 3 (Advanced; the app sets it). One stdin line with the app's ticket public key.
  [switch]$TicketKeyStdin,

  # CREDENTIALED-DEPTH-DESIGN.md section 8: offline re-match of an existing engagement (Phase 5 steps 5-8 + the
  # report only). No discovery, no scans, no credentialed collectors, no credentials read.
  [switch]$RematchOnly

)

$ErrorActionPreference = "Stop"

# -RematchOnly never contacts a target: refuse a missing engagement, and drop the credentialed-scan switch so
# no collector (and no credential read) can be reached even by mistake.
if ($RematchOnly) {
  if (-not (Test-Path -LiteralPath $EngagementDir -PathType Container)) { throw "-RematchOnly needs an existing engagement folder; not found: $EngagementDir" }
  if (-not (Test-Path -LiteralPath $ScopePath -PathType Leaf)) { throw "-RematchOnly needs the engagement's scope.json; not found: $ScopePath" }
  $CredentialedScan = $false
}

$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

# Wave 3: the app's ticket public key arrives as ONE stdin line, read once here (only with -TicketKeyStdin) and held
# in this script variable only. It is a public key (it can check approvals, never make them); it is still never
# written to a file, log or environment variable. Only a line with the expected prefix is kept.
$script:TicketKeyLine = $null
if ($TicketKeyStdin) {
  try {
    $tkLine = [Console]::In.ReadLine()
    if ($tkLine -and $tkLine.StartsWith('AXOLTEK-TICKET-KEY v1 ') -and $tkLine.Length -le 400) { $script:TicketKeyLine = $tkLine }
  } catch { $script:TicketKeyLine = $null }
  if (-not $script:TicketKeyLine) { Write-Host "  Approval key not received: approved steps wait for 'Do approved steps now' in the app." -ForegroundColor Gray }
}



# Atomic replace (CQ-09): write a temp file beside the target, then swap it in, so Ctrl+C or a

# crash never leaves a half-written state.json / approvals.json behind.

function Write-AtomicText([string]$path, [string]$text) {

  $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($path)

  $tmp = "$full.tmp-$PID-$([guid]::NewGuid().ToString('N').Substring(0,8))"

  [IO.File]::WriteAllText($tmp, $text, $Utf8NoBom)

  try {

    if ([IO.File]::Exists($full)) { [IO.File]::Replace($tmp, $full, $null) } else { [IO.File]::Move($tmp, $full) }

  } catch {

    Move-Item -LiteralPath $tmp -Destination $full -Force

  } finally {

    if ([IO.File]::Exists($tmp)) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }

  }

}



# A state file that no longer parses is kept for inspection instead of being silently reset

function Save-CorruptCopy([string]$path, [string]$why) {

  $bad = "$path.corrupt-$((Get-Date).ToString('yyyyMMddTHHmmss'))"

  try { Copy-Item -LiteralPath $path -Destination $bad -Force } catch { }

  Write-Warning "$(Split-Path $path -Leaf) could not be read ($why). Preserved as $(Split-Path $bad -Leaf); starting from defaults."

}



# Zone-qualified instant parser shared with the guard: pwsh 7 ConvertFrom-Json may already have

# produced a [datetime]; strings must carry Z or +hh:mm.

function ConvertTo-Instant($v) {

  if ($null -eq $v) { return $null }

  if ($v -is [datetimeoffset]) { return $v }

  if ($v -is [datetime]) { if ($v.Kind -eq [DateTimeKind]::Unspecified) { return $null }; return [datetimeoffset]$v }

  $r = [datetimeoffset]::MinValue

  if ("$v" -match '(Z|[+-]\d{2}:\d{2})$' -and [datetimeoffset]::TryParse("$v", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$r)) { return $r }

  return $null

}



# ---- IPv4 helpers (canonical dotted quads only; anything else is "not an address") ----
function ConvertTo-Ipv4Number([string]$ip) {
  $s = "$ip".Trim()
  if ($s -notmatch '^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$') { return $null }
  $o = @($s.Split('.') | ForEach-Object { [long]$_ })
  if (@($o | Where-Object { $_ -gt 255 }).Count -gt 0) { return $null }
  return [long]($o[0] * 16777216 + $o[1] * 65536 + $o[2] * 256 + $o[3])
}
function Test-Ipv4InCidr([string]$ip, [string]$cidr) {
  $parts = "$cidr".Trim() -split '/', 2
  $bits = 32
  if ($parts.Count -eq 2) { if ($parts[1] -notmatch '^(\d|[12]\d|3[0-2])$') { return $false }; $bits = [int]$parts[1] }
  $base = ConvertTo-Ipv4Number $parts[0]; $addr = ConvertTo-Ipv4Number $ip
  if ($null -eq $base -or $null -eq $addr) { return $false }
  $mask = if ($bits -eq 0) { [long]0 } else { ([long]4294967295 -shl (32 - $bits)) -band [long]4294967295 }
  return (($addr -band $mask) -eq ($base -band $mask))
}



# Content-based task-ID suffix (stable across runs, so -Resume never depends on host order):
# 192.0.2.10 -> 192-0-2-10, 192.0.2.0/24 -> 192-0-2-0-24; a hostname -> its uppercased slug plus a
# short hash (two names that slug alike never share an ID). Always matches [A-Z0-9-]+.
function Get-TargetTaskKey([string]$target) {
  $t = "$target".Trim()
  if ($null -ne (ConvertTo-Ipv4Number (($t -split '/', 2)[0]))) { return ($t -replace '[./]', '-') }
  $slug = ($t.ToUpperInvariant() -replace '[^A-Z0-9]+', '-').Trim('-')
  if ($slug.Length -gt 40) { $slug = $slug.Substring(0, 40).Trim('-') }
  $sha = [Security.Cryptography.SHA256]::Create()
  try { $h = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($t.ToLowerInvariant())) } finally { $sha.Dispose() }
  $hx = -join ($h[0..2] | ForEach-Object { $_.ToString('X2') })
  if ($slug) { return "$slug-$hx" } else { return $hx }
}



# ---- Scope proposals (contract shared with the GUI: engagement/scope-proposals.json) ----
# The runner never widens scope.json itself. Whatever would widen it becomes a PENDING proposal that
# only a human decides (GUI or tools/Resolve-ScopeProposal.ps1). Append-only by id: an id already in
# the file is never re-added or changed, whatever its status, and the runner never sets a status.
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
  # Fail closed: the caller records nothing rather than writing scope-proposals.json without the lock.
  Write-Warning "Timed out waiting for lock on $lockPath; another process holds it."
  return $null
}

function Exit-ScopeProposalsLock($lock) {
  if ($null -ne $lock) {
    try { if ($null -ne $lock.Stream) { $lock.Stream.Dispose() } } catch {}
    try { if (Test-Path -LiteralPath $lock.Path) { Remove-Item -LiteralPath $lock.Path -Force -ErrorAction SilentlyContinue } } catch {}
  }
}

function Get-ScopeProposalId([string]$kind, [string]$value) {
  $sha = [Security.Cryptography.SHA256]::Create()
  try { $h = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes("$kind|$value")) } finally { $sha.Dispose() }
  return "SP-" + (-join ($h[0..5] | ForEach-Object { $_.ToString('x2') }))
}
# $items: hashtables with kind, value, reason, evidence. Returns the number of NEW proposals written.
# An unreadable file or unexpected schema is left untouched (nothing is overwritten or reset).
function Add-ScopeProposals([object[]]$items) {
  $propPath = Join-Path $EngagementDir 'scope-proposals.json'
  $rows = New-Object System.Collections.Generic.List[object]
  $lock = Enter-ScopeProposalsLock $EngagementDir
  if ($null -eq $lock) { Write-Warning "scope-proposals.json is locked by another process; no proposal recorded."; return 0 }
  try {
    if (Test-Path -LiteralPath $propPath) {
      $loadedProp = $null
      try { $loadedProp = Get-Content -LiteralPath $propPath -Raw -Encoding UTF8 | ConvertFrom-Json }
      catch { Write-Warning "scope-proposals.json could not be read ($($_.Exception.Message)); left untouched, no proposal recorded."; return 0 }
      if (-not $loadedProp -or "$($loadedProp.schema)" -cne 'axoltek.scope-proposals/1' -or -not $loadedProp.PSObject.Properties['proposals']) {
        Write-Warning "scope-proposals.json does not have schema 'axoltek.scope-proposals/1'; left untouched, no proposal recorded."
        return 0
      }
      foreach ($q in @($loadedProp.proposals)) {
        if ($null -eq $q) { continue }
        # Existing entries are carried over field by field; pwsh 7 turns ISO strings into [datetime], so write them back as ISO-8601 UTC
        $row = [ordered]@{}
        foreach ($pp in $q.PSObject.Properties) { $row[$pp.Name] = if ($pp.Value -is [datetime]) { $pp.Value.ToUniversalTime().ToString('o') } else { $pp.Value } }
        $rows.Add($row)
      }
    }
    $known = @{}
    foreach ($r in $rows) { if ("$($r['id'])") { $known["$($r['id'])"] = $true } }
    $added = 0
    foreach ($it in @($items)) {
      if (-not $it -or -not "$($it.value)".Trim()) { continue }
      $val = "$($it.value)".Trim()
      $id = Get-ScopeProposalId "$($it.kind)" $val
      if ($known.ContainsKey($id)) { continue }
      $known[$id] = $true
      $rows.Add([ordered]@{
        id         = $id
        kind       = "$($it.kind)"
        value      = $val
        source     = 'runner'
        reason     = "$($it.reason)"
        evidence   = "$($it.evidence)"
        proposedAt = (Get-Date).ToUniversalTime().ToString('o')
        status     = 'PENDING'
        decidedBy  = ''
        decidedAt  = ''
      })
      $added++
      Write-Host "  [SCOPE-PROPOSAL] $id $($it.kind) $val - $($it.reason)" -ForegroundColor Yellow
    }
    if ($added -gt 0) {
      if (-not (Test-Path -LiteralPath $EngagementDir)) { New-Item -ItemType Directory -Path $EngagementDir -Force | Out-Null }
      $doc = [ordered]@{ schema = 'axoltek.scope-proposals/1'; proposals = $rows.ToArray() }
      Write-AtomicText $propPath (ConvertTo-Json -InputObject $doc -Depth 6)
    }
    return $added
  } finally {
    Exit-ScopeProposalsLock $lock
  }
}
# True only when a human has ACCEPTED an initialScope/addCidr proposal with exactly this CIDR value.
# Used so a shipped placeholder CIDR that a human deliberately accepted (their real network really is
# 192.168.1.0/24) is no longer treated as unreviewed. Unreadable/foreign file = not accepted (fail closed).
function Test-ScopeValueAccepted([string]$value) {
  $propPath = Join-Path $EngagementDir 'scope-proposals.json'
  if (-not (Test-Path -LiteralPath $propPath)) { return $false }
  try { $loadedProp = Get-Content -LiteralPath $propPath -Raw -Encoding UTF8 | ConvertFrom-Json } catch { return $false }
  if (-not $loadedProp -or "$($loadedProp.schema)" -cne 'axoltek.scope-proposals/1') { return $false }
  foreach ($q in @($loadedProp.proposals)) {
    if ($null -eq $q) { continue }
    if ("$($q.status)" -ceq 'ACCEPTED' -and "$($q.kind)" -cin @('initialScope', 'addCidr') -and "$($q.value)".Trim() -eq "$value".Trim() -and "$($q.decidedBy)".Trim()) { return $true }
  }
  return $false
}



# ---- Tier-2/3 task catalogue (data/task-catalog.json) ----
# The task list is data, but it is still trusted repository content: it is validated strictly and any
# problem stops the runner (fail closed). Tool arguments are never read from it; they are built below.
function Read-TaskCatalog([string]$path) {
  if (-not (Test-Path -LiteralPath $path)) { throw "Task catalogue not found at $path (fail closed)." }
  try { $cat = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json }
  catch { throw "Task catalogue $path is not valid JSON (fail closed): $($_.Exception.Message)" }
  if (-not $cat -or "$($cat.schema)" -cne 'axoltek.task-catalog/1') { throw "Task catalogue $path must have schema 'axoltek.task-catalog/1' (fail closed)." }
  foreach ($tp in $cat.PSObject.Properties) {
    if ($tp.Name -notin @('schema', 'tasks') -and $tp.Name -notlike '$comment*') { throw "Task catalogue $path has unknown top-level field '$($tp.Name)' (fail closed)." }
  }
  $catTools = @('Invoke-Tier2And3Validation.ps1')
  $allowed  = @('taskId', 'tier', 'domain', 'title', 'description', 'tool')
  $seen = @{}
  $out = @()
  foreach ($e in @($cat.tasks)) {
    if ($null -eq $e -or $e -isnot [System.Management.Automation.PSCustomObject]) { throw "Task catalogue $path has a task entry that is not an object (fail closed)." }
    foreach ($ep in $e.PSObject.Properties) {
      if ($allowed -cnotcontains $ep.Name -and $ep.Name -notlike '$comment*') { throw "Task catalogue entry '$($e.taskId)' has unknown field '$($ep.Name)' (fail closed)." }
    }
    $id = "$($e.taskId)"
    if ($id -cnotmatch '^T[23]-[A-Z0-9-]+$') { throw "Task catalogue ID '$id' does not match ^T[23]-[A-Z0-9-]+$ (fail closed)." }
    if ($seen.ContainsKey($id)) { throw "Task catalogue lists '$id' more than once (fail closed)." }
    $seen[$id] = $true
    if (-not ($e.tier -is [int] -or $e.tier -is [long]) -or [int]$e.tier -ne [int]$id.Substring(1, 1)) { throw "Task catalogue '$id' tier '$($e.tier)' must be the number $($id.Substring(1, 1)) (matching its ID prefix)." }
    foreach ($f in @('domain', 'title', 'description', 'tool')) {
      if ($e.$f -isnot [string] -or -not "$($e.$f)".Trim()) { throw "Task catalogue '$id' field '$f' must be a non-empty string (fail closed)." }
    }
    if ($catTools -cnotcontains "$($e.tool)") { throw "Task catalogue '$id' names tool '$($e.tool)'; allowed: $($catTools -join ', ') (fail closed)." }
    $out += [pscustomobject]@{ id = $id; tier = [int]$e.tier; domain = "$($e.domain)"; title = "$($e.title)"; desc = "$($e.description)"; tool = "$($e.tool)" }
  }
  if (@($out | Where-Object { $_.tier -eq 2 }).Count -eq 0 -or @($out | Where-Object { $_.tier -eq 3 }).Count -eq 0) {
    throw "Task catalogue $path must list at least one Tier-2 and one Tier-3 task (fail closed)."
  }
  return ,$out
}



# Operator STOP flag: refuse to start (and see Assert-NotStopped between phases)

$stopPath = Join-Path $EngagementDir 'STOP'

if (Test-Path $stopPath) { Write-Host "AXOLTEK-BLOCK: stop"; Write-Host "An emergency STOP is in place for this engagement. Make sure the previous run has fully stopped, then press 'Clear STOP flag' in the Axoltek app. (Advanced: Remove-Item '$stopPath'.)" -ForegroundColor Red; exit 3 }

# Verified release binaries from the one-click installer (install.ps1 'release') live in ~/.axoltek-tools/bin.
# APPEND that folder to this session's PATH (never prepend: it must not shadow system copies of pwsh/python/git).
$axoToolsBin = Join-Path (Join-Path $HOME '.axoltek-tools') 'bin'
if ((Test-Path -LiteralPath $axoToolsBin) -and (($env:PATH -split [IO.Path]::PathSeparator) -notcontains $axoToolsBin)) { $env:PATH = $env:PATH.TrimEnd([IO.Path]::PathSeparator) + [IO.Path]::PathSeparator + $axoToolsBin }
# Tools with a tools.json identity check (nuclei, httpx, subfinder, naabu, trufflehog) are resolved to the
# full path of the REAL binary (~/.axoltek-tools/bin first, then PATH; see ToolResolve.ps1). A same-named
# program (e.g. a Python venv's httpx.exe) does not count as installed, and Invoke-SafeScan.ps1 launches
# the verified full path, never the bare name.
. (Join-Path $PSScriptRoot 'ToolResolve.ps1')
$nucleiTool = Resolve-AxoltekTool 'nuclei'
$hasNucleiReal = [bool]$nucleiTool.Path
if (-not $hasNucleiReal -and $nucleiTool.Impostor) { Write-Host "  [TOOL-IDENTITY] A different program named nuclei was found ($($nucleiTool.Impostor)); install $($nucleiTool.Expect). Nuclei scans are skipped." -ForegroundColor Yellow }

# Cloud Sync Guard (DOM-15 / P1.5): fail closed when the ENGAGEMENT folder (where scans, evidence and
# reports are written) sits inside a synced cloud folder. A synced toolkit/repository folder with a local
# engagement folder is only a warning: run output never goes under the repository. The detector is shared
# with the GUI (tools/runner/CloudSync.ps1 mirrors axoltek/trust/cloud_sync.py).
. (Join-Path $PSScriptRoot 'CloudSync.ps1')
$cloudProvider = Get-CloudSyncProvider $EngagementDir
if ($cloudProvider) {
  $overrideReason = (($AllowCloudSync -replace '[\x00-\x1f\x7f]', ' ') -replace '\s{2,}', ' ').Trim()
  if ($overrideReason.Length -gt 300) { $overrideReason = $overrideReason.Substring(0, 300) }
  if ($overrideReason.Length -ge 10) {
    Write-Host "  WARNING (SECURITY AUDIT): engagement folder is inside $cloudProvider; running with an explicit override." -ForegroundColor Yellow
    Write-Host "  Recorded override reason: '$overrideReason'" -ForegroundColor Yellow
    try {
      $stampCs = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
      Add-Content -LiteralPath (Join-Path $EngagementDir 'activity-log.md') -Encoding UTF8 -Value ("- $stampCs  CLOUD-SYNC OVERRIDE (DOM-15) accepted by the runner: engagement folder is inside $cloudProvider; reason: $overrideReason")
    } catch { Write-Warning "Could not record the cloud-sync override in activity-log.md: $($_.Exception.Message)" }
  } else {
    $localRootCs = Get-LocalEngagementsRoot
    Write-Host ""
    Write-Host "AXOLTEK-BLOCK: cloudsync"
    Write-Host "  [SECURITY BLOCKED] Engagement directory sits inside a $cloudProvider directory (DOM-15)." -ForegroundColor Red
    Write-Host "  Writing client assessment evidence/credentials to cloud-synced storage is prohibited by default." -ForegroundColor Red
    Write-Host "  Use a local, non-synced engagement folder, e.g. -EngagementDir `"$(Join-Path $localRootCs 'engagement')`"" -ForegroundColor Yellow
    Write-Host "  (the GUI's 'Use a local folder' button does this for you)." -ForegroundColor Yellow
    Write-Host "  To bypass for authorized lab testing, pass: -AllowCloudSync `"Detailed reason (min 10 chars)`"" -ForegroundColor Yellow
    Write-Host ""
    exit 5
  }
} else {
  $repoProviderCs = Get-CloudSyncProvider (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
  if ($repoProviderCs) {
    Write-Warning "The toolkit folder is inside $repoProviderCs. This engagement folder is local, so run output is not uploaded; keep client evidence out of the toolkit folder."
  }
}

# Operator Signature Verification (P1.5): If operator.pub exists in engagement directory, verify signatures on control files
$pubKeyPath = Join-Path $EngagementDir 'operator.pub'
if (Test-Path -LiteralPath $pubKeyPath) {
  $toolsDir = Resolve-Path (Join-Path $PSScriptRoot '..')
  # P3 security: fixed CLI with an argv array (no generated Python). Fail closed: once operator.pub
  # exists, scope.json AND approvals.json must both carry a valid .sig, and any failure to run the
  # check (python missing, import error) stops the run with exit 6.
  $prevPyPath = $env:PYTHONPATH
  try {
    $env:PYTHONPATH = "$toolsDir"
    $global:LASTEXITCODE = 0
    $sigOutput = & python -m axoltek.trust.keys verify-engagement --engagement-dir "$EngagementDir" --scope "$ScopePath" 2>&1
    $sigExit = $LASTEXITCODE
  } catch {
    Write-Host "  [SECURITY BLOCKED] Could not run the operator signature check: $_" -ForegroundColor Red
    exit 6
  } finally {
    $env:PYTHONPATH = $prevPyPath
  }
  if ($sigExit -ne 0) {
    Write-Host "AXOLTEK-BLOCK: scope.signature"
    Write-Host "  [SECURITY BLOCKED] Operator signature check failed: $sigOutput" -ForegroundColor Red
    exit 6
  }
  Write-Host "  [Trust Boundary] Verified Ed25519 operator signatures on control files." -ForegroundColor Green
}

# Retention (DOM-15): refuse to start (plan or execute, exit 2 = policy refusal) once retention.json destroyBy has

# passed; the engagement must be archived/destroyed instead. A malformed retention.json fails closed.

$retentionPath = Join-Path $EngagementDir 'retention.json'

if (Test-Path -LiteralPath $retentionPath) {

  $closeoutHint = "Close it out with: tools\new-engagement.ps1 -EngagementDir `"$EngagementDir`" -Archive -ArchiveDestination <non-synced folder> [-DestroyAfterArchive] (see docs/DATA-HANDLING.md). Only a human may move destroyBy, and only if the contract allows it."

  $destroyByRaw = $null; $retentionIssue = $null

  try { $destroyByRaw = (Get-Content -LiteralPath $retentionPath -Raw -Encoding UTF8 | ConvertFrom-Json).destroyBy } catch { $retentionIssue = "retention.json at $retentionPath is not valid JSON (fail closed). Fix it, or $closeoutHint" }

  $destroyByDate = [datetime]::MinValue

  if (-not $retentionIssue) {

    if ($destroyByRaw -is [datetime]) { $destroyByDate = $destroyByRaw.Date; $destroyByRaw = $destroyByDate.ToString('yyyy-MM-dd') }

    elseif ("$destroyByRaw".Trim() -notmatch '^\d{4}-\d{2}-\d{2}$' -or -not [datetime]::TryParseExact("$destroyByRaw".Trim(), 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$destroyByDate)) {

      $retentionIssue = "retention.json destroyBy '$destroyByRaw' is missing or not a yyyy-MM-dd date (fail closed). Fix it, or $closeoutHint"

    }

  }

  if (-not $retentionIssue -and $destroyByDate -lt (Get-Date).Date) {

    $retentionIssue = "Engagement retention has ended: retention.json destroyBy $("$destroyByRaw".Trim()) is in the past. Nothing was run. $closeoutHint"

  }

  if ($retentionIssue) { Write-Host "AXOLTEK-BLOCK: retention"; Write-Host "REFUSED: $retentionIssue" -ForegroundColor Red; exit 2 }

}



$guard      = Join-Path $PSScriptRoot "Invoke-SafeScan.ps1"

$validator  = Join-Path $PSScriptRoot "../Test-Scope.ps1"

$correlator = Join-Path $PSScriptRoot "../ConvertTo-Findings.ps1"

$reporter   = Join-Path $PSScriptRoot "../build-report.ps1"



if (-not (Test-Path $guard))     { throw "Invoke-SafeScan.ps1 not found at $guard" }

if (-not (Test-Path $ScopePath)) { throw "scope.json not found at $ScopePath. Run tools/new-engagement.ps1 first." }



# Tier-2/3 task catalogue: loaded and validated before anything runs (fail closed)

$taskCatalogPath = Join-Path $PSScriptRoot "../../data/task-catalog.json"

$taskCatalog = Read-TaskCatalog $taskCatalogPath



$scope = Get-Content $ScopePath -Raw -Encoding UTF8 | ConvertFrom-Json



# Scope review gate: an empty scope, or a shipped placeholder CIDR no human has accepted, is never
# "fixed" by the runner. The local /24 (or, if undetectable, the placeholder itself) becomes an
# initialScope proposal for a human to decide and the run stops with exit 4 (scope needs review; same
# convention as easy-run.ps1). Nothing is scanned.
$placeholderCidrs = @("192.168.1.0/24", "10.0.0.0/24")
$localSubnet = $null
$localIp = $null
try {
  $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($route) {
    $ipObj = Get-NetIPAddress -InterfaceIndex $route.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notmatch '^(169\.254|127\.)' } | Select-Object -First 1
    if ($ipObj -and $ipObj.IPAddress -match '^(\d+\.\d+\.\d+)\.\d+') {
      $localSubnet = "$($Matches[1]).0/24"
      $localIp = "$($ipObj.IPAddress)"
    }
  }
} catch { }
$currentCidrs = @($scope.inScopeCidrs | Where-Object { $_ } | ForEach-Object { "$_".Trim() })
$currentHosts = @($scope.inScopeHosts | Where-Object { $_ } | ForEach-Object { "$_".Trim() })
$scopeIssue = $null
$placeholderValue = $null
if ($currentCidrs.Count -eq 0 -and $currentHosts.Count -eq 0) {
  $scopeIssue = "scope.json has no inScopeCidrs and no inScopeHosts"
} elseif ($currentCidrs.Count -eq 1 -and $placeholderCidrs -contains $currentCidrs[0] -and -not (Test-ScopeValueAccepted $currentCidrs[0])) {
  # A single shipped placeholder CIDR is never an authorization decision by itself, whatever the local
  # subnet is (and also where Get-NetRoute does not exist, e.g. Linux). It needs review when inScopeHosts
  # is empty or only the placeholder's .1 gateway, or when this machine is on a different /24. It stops
  # being "unreviewed" only once a human ACCEPTS an initialScope/addCidr proposal with exactly that value.
  $placeholderGw = ($currentCidrs[0] -replace '\.0/24$', '.1')
  $onlyPlaceholderHosts = (@($currentHosts | Where-Object { $_ -ne $placeholderGw }).Count -eq 0)
  if ($onlyPlaceholderHosts -or ($localSubnet -and $localSubnet -ne $currentCidrs[0])) {
    $placeholderValue = $currentCidrs[0]
    $scopeIssue = "scope.json inScopeCidrs is still the shipped placeholder $placeholderValue and no human has accepted it"
    if ($localSubnet -and $localSubnet -ne $placeholderValue) { $scopeIssue += "; this machine is on $localSubnet" }
  }
}
if ($scopeIssue) {
  Write-Host $(if ($placeholderValue) { "AXOLTEK-BLOCK: targets.placeholder" } else { "AXOLTEK-BLOCK: targets.none" })
  Write-Host "SCOPE NEEDS REVIEW: $scopeIssue. Nothing was run; scope.json was not changed." -ForegroundColor Red
  $initialValue = if ($localSubnet) { $localSubnet } else { $placeholderValue }
  if ($initialValue) {
    # Check if this initialScope proposal was already REJECTED by a human (K18)
    $propPath = Join-Path $EngagementDir 'scope-proposals.json'
    $alreadyRejected = $false
    $rejectedBy = ''
    if (Test-Path -LiteralPath $propPath) {
      try {
        $loadedProp = Get-Content -LiteralPath $propPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($loadedProp -and "$($loadedProp.schema)" -eq 'axoltek.scope-proposals/1') {
          foreach ($q in @($loadedProp.proposals)) {
            if ("$($q.kind)" -eq 'initialScope' -and "$($q.value)".Trim() -eq "$initialValue".Trim() -and "$($q.status)" -eq 'REJECTED') {
              $alreadyRejected = $true
              $rejectedBy = "$($q.decidedBy)"
              break
            }
          }
        }
      } catch {}
    }
    if ($alreadyRejected) {
      Write-Host "  The initialScope proposal for $initialValue was previously REJECTED by $rejectedBy." -ForegroundColor Yellow
      Write-Host "  Because the proposed initial scope was rejected, add the networks or computers you may test in the Axoltek app under 'What to test' (01 Scope & Engagement), then accept them. (Advanced: inScopeCidrs in scope.json, or an authorized scope preset.)" -ForegroundColor Yellow
      Write-Host "  No scan was started (fails closed, exit 4)." -ForegroundColor Yellow
      exit 4
    }
    $initialEvidence = if ($localSubnet) { "default-route interface IPv4 $localIp" } else { "scope.json placeholder (local network not detected)" }
    $initialReason = if ($localSubnet) { "Local network of this machine ($scopeIssue)" } else { "Shipped placeholder scope; accept only if this really is the authorized network ($scopeIssue)" }
    [void](Add-ScopeProposals @(@{ kind = 'initialScope'; value = $initialValue; reason = $initialReason; evidence = $initialEvidence }))
    Write-Host "  Proposed $initialValue as the initial scope in $(Join-Path $EngagementDir 'scope-proposals.json')." -ForegroundColor Yellow
  } else {
    Write-Host "  The local network could not be detected, so no initial-scope proposal was written." -ForegroundColor Yellow
  }
  Write-Host "  A person must confirm ownership/authorization and decide it in the Axoltek app under 'Pending scope proposals', or add their own target under 'What to test', then run again. (Advanced: tools\Resolve-ScopeProposal.ps1 -EngagementDir `"$EngagementDir`".)" -ForegroundColor Yellow
  exit 4
}



# Validate scope first (fail closed)

if ($Execute -and (Test-Path $validator)) {

  & $validator -ScopePath $ScopePath | Out-Host

  if ($LASTEXITCODE -ne 0) { Write-Host "AXOLTEK-BLOCK: scope.invalid"; throw "The engagement settings have problems (listed above). Open the Axoltek app and fix the items in 'Ready to run?', then run again. (Advanced: Test-Scope.ps1 failed.)" }

}



foreach ($sub in @("assets", "evidence", "findings", "report")) {

  $p = Join-Path $EngagementDir $sub

  if (-not (Test-Path $p)) { New-Item -ItemType Directory -Path $p -Force | Out-Null }

}



$assetsDir    = Join-Path $EngagementDir "assets"

$stateJsonPath = Join-Path $EngagementDir "state.json"

$stateMdPath   = Join-Path $EngagementDir "state.md"

$approvalsPath = Join-Path $EngagementDir "approvals.json"



$dry  = -not ($Execute -or $RematchOnly)   # a re-match writes real findings + report, so it is not a plan

# UX-08: a plan never overwrites the durable state of the last real run

if ($dry) {

  $stateJsonPath = Join-Path $EngagementDir "state.plan.json"

  $stateMdPath   = Join-Path $EngagementDir "state.plan.md"

}

$rate = if ($scope.maxRatePps) { [int]$scope.maxRatePps } else { 1000 }

# ---- Scan profile & performance settings --------------------------------------------------
# Owned, authorized, non-fragile infrastructure (declared in scope.json by the human-reviewed
# scope) may use faster timing + a higher nuclei rate-limit — always WITHIN the guard's existing
# ceiling (it still caps every rate at scope.maxRatePps<=5000 and blocks -T5). Never raised for
# OT/third-party scopes. The guard remains the backstop; this only chooses values it already allows.
$ownedInfra = [bool]$scope.ownedInfra
$scanTiming = if ($ScanProfile -eq 'Quick' -or $ownedInfra) { '-T4' } else { '-T3' }
switch ($ScanProfile) {
  'Quick' { $stage1TopPorts = '100';  $deepAllPorts = $false; $nucSeverity = @('-severity', 'medium,high,critical'); $nucProfileTags = 'cve,exposure,default-login,misconfig' }
  'Deep'  { $stage1TopPorts = '3000'; $deepAllPorts = $true;  $nucSeverity = @();                                   $nucProfileTags = 'cve,vulnerability,misconfig,exposure,tech,tls,default-login' }
  default { $stage1TopPorts = '1000'; $deepAllPorts = $false; $nucSeverity = @();                                   $nucProfileTags = 'cve,vulnerability,misconfig,exposure,tech,tls,default-login' }
}
$nucRateLimit = if ($ownedInfra -or $ScanProfile -eq 'Quick') { [math]::Min(150, $rate) } else { [math]::Min(50, $rate) }
# OAST (requirement row 17): nuclei never uses ProjectDiscovery's public interactsh servers. With
# scope.oast.server set (a self-hosted server, see runner/Start-Interactsh.ps1) nuclei gets -iserver <it>,
# plus -itoken from $env:<scope.oast.token_env> for the autonomous Tier-1 run only (queued Tier-2 args are
# stored in approvals.json, so they never carry the token). Without it nuclei runs with -ni (no
# out-of-band callbacks at all). The guard enforces the same rule and masks the token in its logs.
$nucOast = @('-ni'); $nucOastToken = @()
$oastServer = if ($scope.oast) { "$($scope.oast.server)".Trim() } else { '' }
if ($oastServer) {
  $nucOast = @('-iserver', $oastServer)
  $oastTokEnv = "$($scope.oast.token_env)".Trim()
  if ($oastTokEnv -match '^[A-Za-z_][A-Za-z0-9_]{0,63}$') {
    $oastTokVal = [Environment]::GetEnvironmentVariable($oastTokEnv)
    if ($oastTokVal) { $nucOastToken = @('-itoken', $oastTokVal) }
    else { Write-Host "  [OAST] scope.oast.token_env '$oastTokEnv' is not set in this session; nuclei will contact $oastServer without a token." -ForegroundColor Yellow }
  }
}
$portsLabel = if ($deepAllPorts) { 'all-ports' } else { "top-$stage1TopPorts" }
$sevLabel = if ($nucSeverity.Count) { 'sev>=medium' } else { 'all-sev' }
Write-Host ("  Scan profile: {0} ({1}, {2}, nuclei {3}{4}{5})" -f $ScanProfile, $scanTiming, $portsLabel, $sevLabel, $(if ($ownedInfra) { ', owned-infra' } else { '' }), $(if ($Delta) { ', delta' } else { '' })) -ForegroundColor Gray
# Parallel Phase-2 host fan-out (-MaxConcurrency > 1 on PowerShell 7+ with nmap present): workers
# call the guard directly and the evidence-manifest append is serialized by a cross-process mutex,
# so the hash chain stays intact. Recommended: smoke-test on a known LAN the first time.
if ($MaxConcurrency -gt 1 -and $PSVersionTable.PSVersion.Major -lt 7) { Write-Host "  Note: -MaxConcurrency $MaxConcurrency needs PowerShell 7+; running serially on this host." -ForegroundColor DarkYellow }

$modeWord = if ($RematchOnly) { "RE-MATCH (offline, no target contact)" } elseif ($dry) { "DRY-RUN (plan only)" } else { "EXECUTE (autonomous Tier-1)" }



# ---- Durable State Management ----------------------------------------------

$state = [ordered]@{

  engagement  = "$($scope.engagement)"

  lastUpdated = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")

  phase       = "Initializing"

  mode        = $modeWord

  tasks       = [ordered]@{}

}

# -RematchOnly keeps the last real run's task table (it runs no tasks itself)
if (($Resume -or $RematchOnly) -and (Test-Path $stateJsonPath)) {

  try {

    $loaded = Get-Content $stateJsonPath -Raw -Encoding UTF8 | ConvertFrom-Json

    if ($loaded -and $loaded.tasks) {

      foreach ($prop in $loaded.tasks.PSObject.Properties) {

        $state.tasks[$prop.Name] = [ordered]@{

          taskId    = $prop.Name

          phase     = $prop.Value.phase

          tool      = $prop.Value.tool

          target    = $prop.Value.target

          status    = $prop.Value.status

          updatedAt = $prop.Value.updatedAt

        }

      }

    }

  } catch { Save-CorruptCopy $stateJsonPath $_.Exception.Message }

}



function Save-WorkflowState([string]$currentPhase) {

  $state.phase = $currentPhase

  $state.lastUpdated = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")

  Write-AtomicText $stateJsonPath (ConvertTo-Json -InputObject $state -Depth 6)



  $sb = New-Object System.Text.StringBuilder

  [void]$sb.AppendLine("# Engagement State")

  [void]$sb.AppendLine("")

  [void]$sb.AppendLine("**Engagement:** $($state.engagement)  |  **Phase:** $currentPhase  |  **Last updated:** $($state.lastUpdated)")

  [void]$sb.AppendLine("")

  [void]$sb.AppendLine("## Durable Task Queue")

  [void]$sb.AppendLine("| Task ID | Phase | Tool | Target | Status | Updated |")

  [void]$sb.AppendLine("|---|---|---|---|---|---|")

  foreach ($k in $state.tasks.Keys) {

    $t = $state.tasks[$k]

    [void]$sb.AppendLine("| ``$($t.taskId)`` | $($t.phase) | ``$($t.tool)`` | ``$($t.target)`` | **$($t.status)** | $($t.updatedAt) |")

  }

  Write-AtomicText $stateMdPath $sb.ToString()

}



function Get-FileSha256Hex([string]$Path) {
  $sha = [Security.Cryptography.SHA256]::Create()
  try {
    $bytes = [IO.File]::ReadAllBytes($Path)
    return [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace("-","").ToLower()
  } finally {
    $sha.Dispose()
  }
}

function Record-EvidenceArtifact([string]$taskId, [string]$phase, [string]$tool, [string]$target, [string]$relPath) {
  $fullPath = Join-Path $EngagementDir $relPath
  if (-not (Test-Path -LiteralPath $fullPath)) { return }
  $sha256 = Get-FileSha256Hex $fullPath
  $eviDir = Join-Path $EngagementDir "evidence"
  if (-not (Test-Path $eviDir)) { New-Item -ItemType Directory -Path $eviDir -Force | Out-Null }
  $jsonlPath = Join-Path $eviDir "evidence-manifest.jsonl"
  $prevHash = ""
  $seq = 1
  if (Test-Path -LiteralPath $jsonlPath) {
    $existing = @([IO.File]::ReadAllLines($jsonlPath, [Text.Encoding]::UTF8) | Where-Object { $_.Trim() })
    if ($existing.Count -gt 0) {
      $prevHash = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($existing[-1]))).Replace("-","").ToLower()
      $seq = $existing.Count + 1
    }
  }
  $entry = [ordered]@{
    schema          = 'axoltek.evidence/v1'
    seq             = $seq
    timestamp       = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")
    taskId          = $taskId
    tier            = 1
    tool            = $tool
    target          = $target
    command         = "native-pwsh"
    exitCode        = 0
    durationSec     = 0.5
    outputs         = @(@{ file = $relPath; sha256 = $sha256 })
    prevEntrySha256 = $prevHash
  }
  $line = ConvertTo-Json -InputObject $entry -Compress -Depth 5
  [IO.File]::AppendAllText($jsonlPath, $line + "`n", (New-Object System.Text.UTF8Encoding($false)))
}

function Invoke-GuardedTask([string]$taskId, [string]$phase, [string]$tool, [string]$target, [string[]]$gargs, [int]$tier = 1) {

  if ($Resume -and $state.tasks.Contains($taskId) -and $state.tasks[$taskId].status -eq "COMPLETED") {

    Write-Host "  [SKIP-COMPLETED] $taskId ($tool -> $target)" -ForegroundColor DarkGray

    return $true

  }

  $state.tasks[$taskId] = [ordered]@{

    taskId    = $taskId

    phase     = $phase

    tool      = $tool

    target    = $target

    status    = if ($dry) { "PLANNED" } else { "RUNNING" }

    updatedAt = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")

  }

  Save-WorkflowState $phase



  # Check if external tool exists when executing; if nmap is missing, log graceful fallback

  if (-not $dry -and ($tool -notmatch '\.ps1$') -and -not (Test-AxoltekTool $tool)) {

    Write-Host "  [TOOL-NOT-INSTALLED] '$tool' not on PATH for task $taskId; using native PowerShell fallback where applicable." -ForegroundColor Yellow

    $state.tasks[$taskId].status = "FALLBACK_USED"

    $state.tasks[$taskId].updatedAt = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")

    Save-WorkflowState $phase

    return $false

  }



  $p = @{

    Tool          = $tool

    Target        = $target

    ToolArgs      = $gargs

    Tier          = $tier

    TaskId        = $taskId

    ScopePath     = $ScopePath

    EngagementDir = $EngagementDir

  }

  if ($dry) { $p.DryRun = $true }

  # CQ-04: never read a stale exit code left over from an earlier denial or native command

  $global:LASTEXITCODE = 0

  $guardExit = 1

  try {

    & $guard @p

    $guardExit = if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { 0 }

  } catch {

    Write-Host "  [GUARD-ERROR] $taskId : $($_.Exception.Message)" -ForegroundColor Red

    $guardExit = 1

  }

  if ($guardExit -eq 0) {

    $state.tasks[$taskId].status = if ($dry) { "PLANNED" } else { "COMPLETED" }

    $state.tasks[$taskId].updatedAt = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")

    Save-WorkflowState $phase

    return $true

  } else {

    # Guard exit 2 = refused by policy; 10 = the tool itself exited 2; anything else = the tool (or the guard) failed

    $state.tasks[$taskId].status = if ($guardExit -eq 2) { "DENIED" } elseif ($guardExit -eq 10) { "FAILED (tool exit 2)" } else { "FAILED (exit $guardExit)" }

    $state.tasks[$taskId].updatedAt = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")

    Save-WorkflowState $phase

    return $false

  }

}



# STOP flag checked at the top and between phases: record the stop and exit non-zero (never "Completed")

function Assert-NotStopped([string]$where) {

  $flags = @($stopPath)

  if ($scope.stopFlagPath) { $flags += "$($scope.stopFlagPath)" }

  foreach ($sf in $flags) {

    if ($sf -and (Test-Path $sf)) {

      Write-Host "STOP flag present at $sf ($where). Halting; no further phases will run. To resume, make sure the previous run has fully stopped, then press Clear STOP flag in the app (Advanced: Remove-Item '$sf')" -ForegroundColor Red

      Save-WorkflowState "STOPPED by operator flag ($where)"

      exit 3

    }

  }

}



# Ask the guard (-CheckOnly) whether an in-process probe of $target is allowed: same scope,

# exclusion, window, STOP and approval checks as a real run, but nothing is executed.

function Test-GuardApproves([string]$target, [string]$taskId, [string[]]$gargs = @()) {

  try {

    $global:LASTEXITCODE = 1

    & $guard -Tool 'nmap' -Target $target -ToolArgs $gargs -Tier 1 -TaskId $taskId -ScopePath $ScopePath -EngagementDir $EngagementDir -CheckOnly *> $null

    return ($LASTEXITCODE -eq 0)

  } catch {

    return $false

  }

}

# DNS pinning for in-process probes. A native probe must never connect to a NAME: TcpClient would
# re-resolve it for every connection, so a target-controlled DNS answer could rebind between the
# guard check and the connect (e.g. to 169.254.169.254 or internal space). The name is resolved ONCE
# here; the guard (-CheckOnly) must approve the name AND every resolved IPv4 address as a literal
# target, and the probe connects only to the returned pinned address. Returns $null when no pinned,
# guard-approved IPv4 address is available (fail closed: no probe).
function Get-GuardPinnedIp([string]$target, [string]$taskId) {
  $t = "$target".Trim()
  if ($null -ne (ConvertTo-Ipv4Number $t)) {
    if (Test-GuardApproves $t $taskId) { return $t }
    return $null
  }
  if (-not (Test-GuardApproves $t $taskId)) { return $null }
  $v4 = @()
  try {
    foreach ($a in [System.Net.Dns]::GetHostAddresses($t)) {
      if ($a.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and $v4 -notcontains $a.IPAddressToString) { $v4 += $a.IPAddressToString }
    }
  } catch { return $null }
  if ($v4.Count -eq 0) { return $null }
  foreach ($ip in $v4) {
    if ($null -eq (ConvertTo-Ipv4Number $ip) -or -not (Test-GuardApproves $ip $taskId)) { return $null }
  }
  return $v4[0]
}



Write-Host "=== Autonomous Security Posture & Purple-Team Orchestrator ===" -ForegroundColor Cyan

Write-Host ("Scope: {0} | CIDRs: {1} | Explicit Hosts: {2} | Mode: {3}" -f `

  $scope.engagement, @($scope.inScopeCidrs).Count, @($scope.inScopeHosts).Count, $modeWord) -ForegroundColor Yellow

Write-Host ""

# ---- Phase 5 step helpers (CREDENTIALED-DEPTH-DESIGN.md section 8) ----------
# Each Phase 5 step runs in its own try/catch, logs its exit code (console + activity-log.md) and never
# stops the next step. Target-contacting steps (credentialed collectors) re-check the STOP flag first.
function Write-Phase5Log([string]$text) {
  try {
    $stampP5 = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    Add-Content -LiteralPath (Join-Path $EngagementDir 'activity-log.md') -Encoding UTF8 -Value ("- $stampP5  PHASE5 $text")
  } catch { Write-Host "  (could not write activity-log.md: $($_.Exception.Message))" -ForegroundColor Gray }
}

function Invoke-Phase5Step([string]$tag, [string]$label, [string]$module, [string[]]$pyArgs, [switch]$ContactsTarget, [string]$StdinLine = $null) {
  if ($ContactsTarget) { Assert-NotStopped "Phase 5 ($module)" }
  try {
    $env:PYTHONPATH = (Split-Path $PSScriptRoot -Parent)
    Write-Host "  [$tag] $label" -ForegroundColor DarkCyan
    $global:LASTEXITCODE = 0
    if ($StdinLine) {
      # Wave 3: one line piped to the child's standard input (the ticket public key); never logged.
      $StdinLine | & python -m $module @pyArgs
    } else {
      & python -m $module @pyArgs
    }
    $rcP5 = $LASTEXITCODE
    $colorP5 = if ($rcP5 -eq 0) { 'Gray' } else { 'Yellow' }
    Write-Host "  [$tag] $module exit code $rcP5" -ForegroundColor $colorP5
    Write-Phase5Log "$module exit $rcP5"
  } catch {
    Write-Host "  [$tag] $module skipped ($($_.Exception.Message))" -ForegroundColor Gray
    Write-Phase5Log "$module skipped (error)"
  }
}

# Steps 5-8: offline matching over files already in the engagement (no network contact, no credentials).
# Runs on every executed engagement and is all that -RematchOnly runs before the report.
function Invoke-OfflineMatching {
  Invoke-Phase5Step 'cve' 'Correlating service versions to CVEs (offline NVD, potential)...' 'axoltek.intel.vuln_correlate' @($EngagementDir)
  Invoke-Phase5Step 'vuln-cred' 'Matching credentialed software inventory to vulnerability data (offline)...' 'axoltek.intel.host_vuln_match' @($EngagementDir)
  Invoke-Phase5Step 'eol' 'Checking end-of-life / support status (offline)...' 'axoltek.intel.eol' @($EngagementDir)
  Invoke-Phase5Step 'harden' 'Evaluating hardening rules on collected configuration (offline)...' 'axoltek.patch.hardening_rules' @($EngagementDir)
}

# Phase 6 report + completion status (shared by a full run and -RematchOnly). Exits the script.
function Complete-Engagement {
  Write-Host ""
  Write-Host "[Phase 6] Executive & Technical Report Pipeline (MD + HTML)" -ForegroundColor Cyan
  Assert-NotStopped "before reporting"
  if (Test-Path $reporter) {
    & $reporter -EngagementDir $EngagementDir -ScopePath $ScopePath -DemoMode:$DemoMode -Lang $Lang
  }
  Assert-NotStopped "before completion"
  # Do not present a run in which the guard refused or the tool failed as a clean success
  $deniedN = @($state.tasks.Values | Where-Object { "$($_.status)" -eq 'DENIED' }).Count
  $failedN = @($state.tasks.Values | Where-Object { "$($_.status)" -like 'FAILED*' }).Count
  $completedPhase = if ($deniedN + $failedN -gt 0) { "Completed with $deniedN denied and $failedN failed task(s)" } else { "Completed" }
  if ($RematchOnly) { $completedPhase = "Re-match completed (offline; last run: $completedPhase)" }
  Save-WorkflowState $completedPhase
  Write-Host ""
  if ($deniedN + $failedN -gt 0) {
    Write-Host ("  [WARN] {0} task(s) were DENIED by the scope guard and {1} FAILED; the report covers only what actually ran. See activity-log.md." -f $deniedN, $failedN) -ForegroundColor Yellow
  }
  Write-Host ("=== Autonomous Orchestration Complete ({0}) ===" -f $modeWord) -ForegroundColor Green
  exit 0
}

# ---- -RematchOnly: offline re-check of an existing engagement ---------------
# Skips phases 1-4 and the Phase 5 collectors entirely: steps 5-8 + Phase 6 only. No target contact.
if ($RematchOnly) {
  Assert-NotStopped "before re-match"
  Save-WorkflowState "Re-match: offline matching"
  Write-Host "[Re-match] Offline re-check with the latest downloaded vulnerability data (no target contact)" -ForegroundColor Cyan
  Write-Phase5Log "re-match started (offline; phases 1-4 and collectors skipped)"
  Invoke-OfflineMatching
  Complete-Engagement
}



# ---- Phase 1: Asset Discovery (CIDRs & Domains) ----------------------------

Assert-NotStopped "before Phase 1"

Write-Host "[Phase 1] Asset Discovery (CIDR & Domain Recon)" -ForegroundColor Cyan

$outScopeIpEntries = @($scope.outOfScope | Where-Object { $_ -and ("$_".Trim() -match '^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}(/(\d|[12]\d|3[0-2]))?$') } | ForEach-Object { "$_".Trim() })

# SEC-12: hosts excluded by NAME are excluded by address too (the guard denies a sweep that

# would reach them). Unresolvable names are left to the guard, which fails closed.

foreach ($oosName in @($scope.outOfScope | Where-Object { $_ -and "$_" -match '[A-Za-z]' -and "$_" -notmatch '^\*\.' -and "$_" -notmatch ':' })) {

  try {

    foreach ($a in [System.Net.Dns]::GetHostAddresses("$oosName".Trim())) {

      if ($a.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and $outScopeIpEntries -notcontains $a.IPAddressToString) { $outScopeIpEntries += $a.IPAddressToString }

    }

  } catch { Write-Host "  [WARN] out-of-scope host '$oosName' does not resolve; the guard refuses every scan until it resolves, or until the name is removed from outOfScope and replaced by its IPv4 address(es)" -ForegroundColor Yellow }

}

$excludeArg = if ($outScopeIpEntries.Count -gt 0) { @("--exclude", ($outScopeIpEntries -join ",")) } else { @() }



# (An empty or placeholder scope stopped the run at the scope review gate above: the runner never
# rewrites scope.json, it only proposes.)

foreach ($cidr in @($scope.inScopeCidrs)) {

  if (-not $cidr) { continue }

  Assert-NotStopped "Phase 1"

  # Content-based ID (T1-DISC-192-0-2-0-24): -Resume matches it whatever the CIDR order
  $taskId = "T1-DISC-" + (Get-TargetTaskKey "$cidr")

  $outGnmap = Join-Path $assetsDir ("discovery_" + ($cidr -replace '[^\w]','_') + ".gnmap")

  $nmapArgs = @('-sn', $scanTiming, '--max-rate', "$rate") + $excludeArg + @('-oG', $outGnmap)

  $ranNmap = Invoke-GuardedTask $taskId "Phase 1: Discovery" "nmap" "$cidr" $nmapArgs 1

  # Native PowerShell ARP & Neighbor Recon fallback if nmap is missing
  # Only when nmap is missing, and only after the guard approves the CIDR itself (-CheckOnly)
  if (-not $dry -and -not $ranNmap -and -not (Get-Command "nmap" -ErrorAction SilentlyContinue) -and (Test-GuardApproves "$cidr" $taskId $nmapArgs)) {
    Write-Host "  + [Native LAN Discovery] Scanning active subnet neighbors for $cidr..." -ForegroundColor Gray
    $foundIps = @()
    try {
      $neighbors = Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.State -in @('Reachable','Permanent','Stale') -and $_.IPAddress -notmatch '^(224\.|239\.|255\.|127\.|169\.254)' }
      foreach ($n in $neighbors) {
        $nip = $n.IPAddress
        if ($foundIps -contains $nip) { continue }
        # in-scope, not excluded, window open, no STOP (every neighbour asks the guard)
        if (Test-GuardApproves $nip $taskId) { $foundIps += $nip }
      }
    } catch { }

    if ($scope.inScopeHosts) {
      foreach ($ih in @($scope.inScopeHosts)) {
        if ($ih -and $foundIps -notcontains $ih -and (Test-GuardApproves "$ih" $taskId)) { $foundIps += $ih }
      }
    }

    if ($foundIps.Count -gt 0) {
      $gnmapLines = @("# Native PowerShell ARP & Neighbor Recon for $cidr")
      foreach ($fip in $foundIps) {
        $gnmapLines += "Host: $fip ()	Status: Up"
      }
      Set-Content -Path $outGnmap -Value ($gnmapLines -join "
") -Encoding UTF8
      Write-Host "  + [Native LAN Discovery] Discovered $($foundIps.Count) live host(s) on $cidr" -ForegroundColor Green
      $state.tasks[$taskId].status = "FALLBACK_COMPLETED"
      $state.tasks[$taskId].updatedAt = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")
      Save-WorkflowState "Phase 1: Discovery"
    }
  }

}



# ---- Phase 2: Dynamic Host Expansion & Service Fingerprinting --------------

Assert-NotStopped "before Phase 2"

Write-Host ""

Write-Host "[Phase 2] Dynamic Target Expansion & Service Fingerprinting" -ForegroundColor Cyan

$discoveredIps = @()

$discoveredFrom = @{}

Get-ChildItem -Path $assetsDir -Filter "discovery_*.gnmap" -ErrorAction SilentlyContinue | ForEach-Object {

  $gnmapName = $_.Name

  foreach ($line in (Get-Content $_.FullName -Encoding UTF8)) {

    if ($line -match '^Host:\s+(\d+\.\d+\.\d+\.\d+)\s+.*Status:\s+Up') {

      $ip = $Matches[1]

      if ($discoveredIps -notcontains $ip) { $discoveredIps += $ip; $discoveredFrom[$ip] = "assets/$gnmapName" }

    }

  }

}



# Discovered hosts never widen scope. A host already inside inScopeHosts/inScopeCidrs is queued; an
# out-of-scope one is dropped; anything else becomes an addHost + addCidr proposal and is NOT scanned.
$inScopeDiscovered = @()
$scopeProposalItems = @()
$proposedCidrs = @()
foreach ($dip in $discoveredIps) {
  if (@($outScopeIpEntries | Where-Object { $_ -eq $dip -or (Test-Ipv4InCidr $dip $_) }).Count -gt 0) {
    Write-Host "  [OUT-OF-SCOPE] $dip was discovered but is excluded by outOfScope; not queued." -ForegroundColor DarkGray
    continue
  }
  $inScope = (@($scope.inScopeHosts) -contains $dip) -or (@(@($scope.inScopeCidrs) | Where-Object { $_ -and (Test-Ipv4InCidr $dip "$_") }).Count -gt 0)
  if ($inScope) { $inScopeDiscovered += $dip; continue }
  $evid = if ($discoveredFrom.ContainsKey($dip)) { $discoveredFrom[$dip] } else { "Phase 1 discovery" }
  $scopeProposalItems += @{ kind = 'addHost'; value = $dip; reason = "Live host seen in Phase 1 discovery but outside inScopeCidrs/inScopeHosts"; evidence = $evid }
  if ($dip -match '^(\d+\.\d+\.\d+)\.\d+$') {
    $subCidr = "$($Matches[1]).0/24"
    if ($proposedCidrs -notcontains $subCidr) {
      $proposedCidrs += $subCidr
      $scopeProposalItems += @{ kind = 'addCidr'; value = $subCidr; reason = "/24 of live host $dip, which is outside inScopeCidrs"; evidence = $evid }
    }
  }
  Write-Host "  [NOT-IN-SCOPE] $dip is outside the authorized scope; proposed for review, not scanned." -ForegroundColor Yellow
}
if ($scopeProposalItems.Count -gt 0) {
  $newProposals = Add-ScopeProposals $scopeProposalItems
  Write-Host ("  {0} new scope proposal(s) recorded in {1} (scope.json unchanged; a human decides them)." -f $newProposals, (Join-Path $EngagementDir 'scope-proposals.json')) -ForegroundColor Yellow
}

$allTargetHosts = @(@($scope.inScopeHosts) + $inScopeDiscovered | Where-Object { $_ } | Select-Object -Unique)

if ($allTargetHosts.Count -gt 0) {

  Write-Host ("  Target queue after Phase-1 expansion: {0} host(s) ({1})" -f $allTargetHosts.Count, ($allTargetHosts -join ", ")) -ForegroundColor Gray

}



# Parse open TCP ports from an nmap -oG (grepable) file; used to drive the two-stage scan and
# to gate nuclei to hosts that actually expose services.
function Get-OpenPortsFromGnmap([string]$gnmapPath) {
  $ports = New-Object System.Collections.Generic.List[int]
  if (-not (Test-Path -LiteralPath $gnmapPath)) { return @() }
  try {
    foreach ($line in [IO.File]::ReadAllLines($gnmapPath)) {
      $m = [regex]::Match($line, 'Ports:\s*(.+)$')
      if (-not $m.Success) { continue }
      foreach ($spec in ($m.Groups[1].Value -split ',')) {
        $f = $spec.Trim() -split '/'
        if ($f.Count -ge 3 -and $f[1] -eq 'open' -and $f[2] -eq 'tcp') {
          $pnum = 0
          if ([int]::TryParse($f[0], [ref]$pnum) -and $pnum -gt 0 -and $pnum -le 65535) { [void]$ports.Add($pnum) }
        }
      }
    }
  } catch { }
  return @($ports | Sort-Object -Unique)
}

# Tier-2 nuclei tasks (-NucleiTier 2) are queued here and only run from the approval queue in Phase 4/5
$nucleiT2Tasks = @()

# Parallel fan-out (bounded) when requested on PowerShell 7+ with nmap present. Each worker runs
# its host's pipeline via DIRECT guard calls (the guard screens, executes, and appends the
# mutex-protected evidence chain); workers never touch $state — the main thread folds results.
$useParallel = ($scanConcurrency -gt 1) -and [bool](Get-Command "nmap" -ErrorAction SilentlyContinue)
if ($useParallel) {
  Write-Host ("  [PARALLEL] Phase 2 fan-out across {0} host(s), up to {1} at a time" -f $allTargetHosts.Count, $scanConcurrency) -ForegroundColor Cyan

  $workItems = @()
  foreach ($h in $allTargetHosts) {
    if (-not $h) { continue }
    if (@($scope.outOfScope) -contains $h) { continue }
    $hostKey = Get-TargetTaskKey "$h"
    $svcTaskId = "T1-SVC-$hostKey"
    if ($Resume -and $state.tasks.Contains($svcTaskId) -and $state.tasks[$svcTaskId].status -eq "COMPLETED") {
      Write-Host "  [SKIP-COMPLETED] $svcTaskId (nmap -> $h)" -ForegroundColor DarkGray
      continue
    }
    $safeName = ($h -replace '[^\w]', '_')
    $workItems += [pscustomobject]@{
      Host = $h; HostKey = $hostKey
      OutTxt    = (Join-Path $assetsDir "services_$safeName.txt")
      OutGnmap  = (Join-Path $assetsDir "services_$safeName.gnmap")
      PortGnmap = (Join-Path $assetsDir "portscan_$safeName.gnmap")
      NucOut    = (Join-Path $EngagementDir "evidence/nuclei_$safeName.jsonl")
    }
  }

  $results = @()
  if ($workItems.Count -gt 0) {
    $results = $workItems | ForEach-Object -ThrottleLimit $scanConcurrency -Parallel {
      $item = $_
      $g = $using:guard; $sp = $using:ScopePath; $ed = $using:EngagementDir; $isDry = $using:dry
      $timing = $using:scanTiming; $topPorts = $using:stage1TopPorts; $allPorts = $using:deepAllPorts
      $nucTags = $using:nucProfileTags; $nucSev = $using:nucSeverity; $nucRl = $using:nucRateLimit
      $rateCap = $using:rate; $profile = $using:ScanProfile; $nucTier = $using:NucleiTier; $isDelta = $using:Delta
      $nucOastArgs = $using:nucOast; $nucOastTok = $using:nucOastToken
      $hasNuc = $using:hasNucleiReal

      function _Run([string]$tool, [string]$target, [string[]]$gargs, [int]$tier, [string]$taskId) {
        $p = @{ Tool = $tool; Target = $target; ToolArgs = $gargs; Tier = $tier; TaskId = $taskId; ScopePath = $sp; EngagementDir = $ed }
        if ($isDry) { $p.DryRun = $true }
        $global:LASTEXITCODE = 0
        try { & $g @p; $ec = if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { 0 } } catch { $ec = 1 }
        $st = if ($ec -eq 0) { if ($isDry) { 'PLANNED' } else { 'COMPLETED' } } elseif ($ec -eq 2) { 'DENIED' } elseif ($ec -eq 10) { 'FAILED (tool exit 2)' } else { "FAILED (exit $ec)" }
        return @{ taskId = $taskId; tool = $tool; target = $target; status = $st; exit = $ec; phase = '' }
      }
      function _OpenPorts([string]$gnmapPath) {
        $ports = New-Object System.Collections.Generic.List[int]
        if (-not (Test-Path -LiteralPath $gnmapPath)) { return @() }
        try {
          foreach ($line in [IO.File]::ReadAllLines($gnmapPath)) {
            $m = [regex]::Match($line, 'Ports:\s*(.+)$'); if (-not $m.Success) { continue }
            foreach ($spec in ($m.Groups[1].Value -split ',')) {
              $f = $spec.Trim() -split '/'
              if ($f.Count -ge 3 -and $f[1] -eq 'open' -and $f[2] -eq 'tcp') {
                $pn = 0; if ([int]::TryParse($f[0], [ref]$pn) -and $pn -gt 0 -and $pn -le 65535) { [void]$ports.Add($pn) }
              }
            }
          }
        } catch { }
        return @($ports | Sort-Object -Unique)
      }

      $h = $item.Host; $hostKey = $item.HostKey; $tasks = @(); $t2 = $null
      $portsArg = if ($allPorts) { @('-p', '1-65535') } else { @('--top-ports', $topPorts) }
      $openPorts = @()
      if ($isDelta -and -not $isDry -and (Test-Path -LiteralPath $item.OutGnmap)) {
        $openPorts = _OpenPorts $item.OutGnmap
      } else {
        $s1 = _Run "nmap" "$h" ($portsArg + @($timing, '--max-rate', "$rateCap", '-oG', $item.PortGnmap)) 1 "T1-PORTS-$hostKey"
        $s1.phase = 'Phase 2: Port Discovery'; $tasks += $s1
        if ($s1.exit -eq 0) { $openPorts = _OpenPorts $item.PortGnmap }
        if ($openPorts.Count -gt 0) {
          $s2 = _Run "nmap" "$h" (@('-sV', $timing, '-p', ($openPorts -join ','), '--max-rate', "$rateCap", '-oN', $item.OutTxt, '-oG', $item.OutGnmap)) 1 "T1-SVC-$hostKey"
          $s2.phase = 'Phase 2: Service Scan'; $tasks += $s2
        }
      }
      $webPorts = @($openPorts | Where-Object { $_ -in @(80, 443, 8080, 8443, 8000, 8008, 8081, 8888, 9000, 9443, 3000, 5000, 7001) })
      if (($openPorts.Count -gt 0) -and (($webPorts.Count -gt 0) -or ($profile -eq 'Deep')) -and $hasNuc) {
        $nucTaskId = "T$nucTier-NUCLEI-$hostKey"
        $nucArgs = @('-tags', $nucTags, '-etags', 'dos,intrusive,fuzz,brute', '-rl', "$nucRl", '-jsonl', '-o', $item.NucOut) + $nucSev + @($nucOastArgs)
        if ($isDelta -and -not $isDry -and (Test-Path -LiteralPath $item.NucOut)) {
          # delta: reuse prior nuclei results
        } elseif ($nucTier -ge 2) {
          $t2 = @{ id = $nucTaskId; target = "$h"; args = $nucArgs; tags = $nucTags }
        } else {
          $n = _Run "nuclei" "$h" ($nucArgs + @($nucOastTok)) 1 $nucTaskId
          $n.phase = 'Phase 2b: Active Nuclei Vulnerability & Exposure Scan'; $tasks += $n
        }
      }
      [pscustomobject]@{ Host = $h; Tasks = $tasks; T2 = $t2 }
    }
  }

  foreach ($r in @($results)) {
    foreach ($t in @($r.Tasks)) {
      $state.tasks[$t.taskId] = [ordered]@{ taskId = $t.taskId; phase = $t.phase; tool = $t.tool; target = $t.target; status = $t.status; updatedAt = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK") }
    }
    if ($r.T2) {
      $nucleiT2Tasks += [pscustomobject]@{ id = $r.T2.id; tier = 2; domain = "Web & Exposure"; title = ("Web & Exposure: nuclei exposure & vulnerability scan of " + $r.Host); desc = ("Controlled Tier-2 nuclei scan of " + $r.Host + " (tags " + $r.T2.tags + "; dos/intrusive/fuzz/brute excluded)."); tool = "nuclei"; target = $r.T2.target; args = $r.T2.args }
      Write-Host ("  [QUEUED-FOR-APPROVAL] {0} (nuclei -> {1}) runs only after -ApproveTask {0}" -f $r.T2.id, $r.Host) -ForegroundColor Yellow
    }
  }
  Save-WorkflowState "Phase 2: Service Fingerprinting (parallel)"
  Assert-NotStopped "after Phase 2 (parallel)"

} else {
foreach ($h in $allTargetHosts) {

  if (-not $h) { continue }

  Assert-NotStopped "Phase 2"

  # Skip if explicitly in outOfScope (dry-run plan; real runs are decided by the guard below)

  if (@($scope.outOfScope) -contains $h) { continue }

  # Content-based ID (T1-SVC-192-0-2-10): -Resume matches it whatever order the hosts come in
  $hostKey = Get-TargetTaskKey "$h"

  $taskId = "T1-SVC-$hostKey"

  $safeName = ($h -replace '[^\w]', '_')
  $outTxt    = Join-Path $assetsDir ("services_$safeName.txt")
  $outGnmap  = Join-Path $assetsDir ("services_$safeName.gnmap")
  $portGnmap = Join-Path $assetsDir ("portscan_$safeName.gnmap")

  # Two-stage scan: Stage 1 fast port discovery (no -sV), then -sV on the OPEN ports only — a
  # fraction of the packets vs. --top-ports 1000 on every host. -Delta reuses a prior service scan.
  $openPorts = @()
  $ranNmap = $false
  if ($Delta -and -not $dry -and (Test-Path -LiteralPath $outGnmap)) {
    Write-Host "  [DELTA-SKIP] $h (reusing prior service scan)" -ForegroundColor DarkGray
    $openPorts = Get-OpenPortsFromGnmap $outGnmap
    $ranNmap = $true
  } else {
    $portsArg = if ($deepAllPorts) { @('-p', '1-65535') } else { @('--top-ports', $stage1TopPorts) }
    $stage1Args = $portsArg + @($scanTiming, '--max-rate', "$rate", '-oG', $portGnmap)
    $ranStage1 = Invoke-GuardedTask "T1-PORTS-$hostKey" "Phase 2: Port Discovery" "nmap" "$h" $stage1Args 1
    if ($ranStage1) { $openPorts = Get-OpenPortsFromGnmap $portGnmap }
    if ($openPorts.Count -gt 0) {
      $stage2Args = @('-sV', $scanTiming, '-p', ($openPorts -join ','), '--max-rate', "$rate", '-oN', $outTxt, '-oG', $outGnmap)
      $ranNmap = Invoke-GuardedTask $taskId "Phase 2: Service Scan" "nmap" "$h" $stage2Args 1
    } elseif ($ranStage1) {
      # Reachable but no open ports in range: record an empty service result, skip version detection.
      Set-Content -Path $outGnmap -Value ("Host: $h ()`tStatus: Up`nHost: $h ()`tPorts: ") -Encoding UTF8
      $ranNmap = $true
    }
  }



  # Native PowerShell TCP fallback if nmap is not installed during -Execute

  # The TcpClient probe asks the guard first (-CheckOnly): scope, CIDR exclusions, window, STOP.
  # It connects only to the guard-approved pinned IPv4 address, never to the name (DNS rebinding).

  $pinnedIp = $null
  if (-not $dry -and -not $ranNmap -and -not (Get-Command "nmap" -ErrorAction SilentlyContinue)) {
    $pinnedIp = Get-GuardPinnedIp "$h" $taskId
    if (-not $pinnedIp) { Write-Host "  [Native TCP Fallback] Skipped $h`: no guard-approved pinned IPv4 address (fail closed)." -ForegroundColor Yellow }
  }

  if ($pinnedIp) {

    $pinnedAddr = [System.Net.IPAddress]::Parse($pinnedIp)

    $commonPorts = @(22, 80, 135, 139, 443, 445, 631, 3389, 8009, 8080, 8443, 9100, 49152)

    $openSpecs = @()

    foreach ($cp in $commonPorts) {

      try {

        $tcp = New-Object System.Net.Sockets.TcpClient

        $iar = $tcp.BeginConnect($pinnedAddr, $cp, $null, $null)

        if ($iar.AsyncWaitHandle.WaitOne(180, $false) -and $tcp.Connected) {

          $openSpecs += "$cp/open/tcp//tcp-service///"

        }

        $tcp.Close()

      } catch { }

    }

    if ($openSpecs.Count -gt 0) {

      $gnmapLine = "Host: $h ()`tStatus: Up`nHost: $h ()`tPorts: " + ($openSpecs -join ", ")

      Set-Content -Path $outGnmap -Value $gnmapLine -Encoding UTF8

      Write-Host "  + [Native TCP Fallback] Fingerprinted $($openSpecs.Count) open port(s) on $h" -ForegroundColor Green

      $openPorts = Get-OpenPortsFromGnmap $outGnmap

    }

  }



  # Nuclei exposure & vulnerability scan across all discovered hosts. The tier is the explicit,
  # validated -NucleiTier (default 1; there is no other tier input). Tier 1 runs here through the
  # guard. Tier 2 is never run here: it is queued as T2-NUCLEI-<target> and runs in Phase 4/5 only
  # with a recorded, unexpired human approval (the guard re-checks taskId+tool+target+tier).
  # Service-scoped nuclei: run only against hosts that expose web/TLS (unless Deep), instead of the
  # full template set against every host (printers/IoT with no web server are skipped). Profile sets
  # the template tags, severity filter, and rate-limit.
  $webPorts = @($openPorts | Where-Object { $_ -in @(80, 443, 8080, 8443, 8000, 8008, 8081, 8888, 9000, 9443, 3000, 5000, 7001) })
  $runNucleiHost = ($openPorts.Count -gt 0) -and (($webPorts.Count -gt 0) -or ($ScanProfile -eq 'Deep'))
  if ($runNucleiHost -and $hasNucleiReal) {
    $nucTaskId = "T$NucleiTier-NUCLEI-$hostKey"
    $nucOut = Join-Path $EngagementDir ("evidence/nuclei_$safeName.jsonl")
    if ($Delta -and -not $dry -and (Test-Path -LiteralPath $nucOut)) {
      Write-Host "  [DELTA-SKIP] nuclei $h (reusing prior results)" -ForegroundColor DarkGray
    } else {
      $nucTags = $nucProfileTags
      $nucArgs = @('-tags', $nucTags, '-etags', 'dos,intrusive,fuzz,brute', '-rl', "$nucRateLimit", '-jsonl', '-o', $nucOut) + $nucSeverity + @($nucOast)
      $taskDesc = "Phase 2b: Active Nuclei Vulnerability & Exposure Scan"
      if ($NucleiTier -ge 2) {
        $nucleiT2Tasks += [pscustomobject]@{
          id     = $nucTaskId
          tier   = 2
          domain = "Web & Exposure"
          title  = "Web & Exposure: nuclei exposure & vulnerability scan of $h"
          desc   = "Controlled Tier-2 nuclei scan of $h (tags $nucTags; dos/intrusive/fuzz/brute excluded)."
          tool   = "nuclei"
          target = "$h"
          args   = $nucArgs
        }
        Write-Host "  [QUEUED-FOR-APPROVAL] $nucTaskId (nuclei -> $h) runs only after -ApproveTask $nucTaskId" -ForegroundColor Yellow
      } else {
        [void](Invoke-GuardedTask $nucTaskId $taskDesc "nuclei" "$h" ($nucArgs + @($nucOastToken)) 1)
      }
    }
  }

}
}



# ---- Phase 3: Read-Only Vantage Host & Wireless Posture Audit --------------

Assert-NotStopped "before Phase 3"

if ($IncludeHostPosture -and -not $dry) {

  Write-Host ""

  Write-Host "[Phase 3] Local Host & Wireless Security Posture Audit (Read-Only)" -ForegroundColor Cyan

  $taskId = "T1-HOST-POSTURE-01"

  $state.tasks[$taskId] = [ordered]@{

    taskId    = $taskId

    phase     = "Phase 3: Host & Wi-Fi Audit"

    tool      = "native-posture-collector"

    target    = $env:COMPUTERNAME

    status    = "RUNNING"

    updatedAt = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")

  }

  Save-WorkflowState "Phase 3: Host & Wi-Fi Audit"



  # CQ-01: every probe starts as $null (= not assessed) and only a successful measurement

  # sets true/false. Nothing is ever recorded as a hard-coded "good" value.

  $fwEnabled = $null

  try {

    $profiles = @(Get-NetFirewallProfile -ErrorAction Stop)

    $fwEnabled = (@($profiles | Where-Object { -not $_.Enabled }).Count -eq 0)

  } catch { }



  $defEnabled = $null

  try {

    $mp = Get-MpComputerStatus -ErrorAction Stop

    $defEnabled = [bool]$mp.RealTimeProtectionEnabled

  } catch { }



  $smb1Disabled = $null

  $smbSigningReq = $null

  try {

    $smbCfg = Get-SmbServerConfiguration -ErrorAction Stop

    $smb1Disabled  = (-not $smbCfg.EnableSMB1Protocol)

    $smbSigningReq = [bool]$smbCfg.RequireSecuritySignature

  } catch { }



  $bitlockerOn = $null

  try {

    $bl = Get-BitLockerVolume -MountPoint "C:" -ErrorAction Stop

    $bitlockerOn = ($bl.ProtectionStatus -eq "On")

  } catch { }



  $netbiosOn = $null

  try {

    $adapters = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=TRUE" -ErrorAction Stop)

    $netbiosOn = $false

    foreach ($a in $adapters) {

      if ($a.TcpipNetbiosOptions -eq 0 -or $a.TcpipNetbiosOptions -eq 1) { $netbiosOn = $true }

    }

  } catch { }



  $isAdmin = $null

  try {

    $id = [Security.Principal.WindowsIdentity]::GetCurrent()

    $p  = New-Object Security.Principal.WindowsPrincipal($id)

    $isAdmin = $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

  } catch { }



  $rdpDisabled = $null

  try {

    $rdpVal = (Get-ItemProperty "HKLM:\System\CurrentControlSet\Control\Terminal Server" -Name "fDenyTSConnections" -ErrorAction Stop).fDenyTSConnections

    $rdpDisabled = ($rdpVal -eq 1)

  } catch { }



  $autologonDisabled = $null

  try {

    $wl = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -ErrorAction Stop

    $autologonDisabled = -not ($wl.AutoAdminLogon -eq "1" -or $wl.DefaultPassword)

  } catch { }



  # CQ-06: "WPA3 capable" means the CONNECTED network advertises WPA3/SAE, read from that SSID's

  # own block in the scan list. The client NIC's capability and other nearby SSIDs never count.

  # netsh labels are English-only: on other display languages the values stay $null (not assessed).

  $wifiSsid = ""; $wifiAuth = ""; $wifiWpa3 = $null; $wifiNicWpa3 = $null

  try {

    $wlanIf = (netsh wlan show interfaces) -join "`n"

    if ($wlanIf -match '(?m)^\s*SSID\s*:\s*([^\r\n]+)') { $wifiSsid = $Matches[1].Trim() }

    if ($wlanIf -match '(?m)^\s*Authentication\s*:\s*([^\r\n]+)') { $wifiAuth = $Matches[1].Trim() }

    if ($wifiSsid) {

      $wlanNet = (netsh wlan show networks mode=bssid) -join "`n"

      foreach ($blk in ($wlanNet -split '(?m)^(?=SSID \d+\s*:)')) {

        if ($blk -match '^SSID \d+\s*:\s*([^\r\n]*)' -and $Matches[1].Trim() -ceq $wifiSsid) {

          $wifiWpa3 = [bool]($blk -match '(?m)^\s*Authentication\s*:\s*.*(WPA3|SAE)')

        }

      }

    }

    $wlanDrivers = (netsh wlan show drivers) -join "`n"

    if ($wlanDrivers -match 'Authentication and cipher supported') { $wifiNicWpa3 = [bool]($wlanDrivers -match 'WPA3') }

  } catch { }



  # CQ-01: measured values (or $null) for the fields that used to be constants

  $builtinAdminDisabled = $null

  try {

    $adm = Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -like 'S-1-5-21-*-500' }

    if ($adm) { $builtinAdminDisabled = -not $adm.Enabled }

  } catch { }

  $minPasswordLength = $null; $lockoutThreshold = $null

  try {

    foreach ($l in @(net accounts 2>$null)) {

      if ("$l" -match '^Minimum password length:\s*(\d+)') { $minPasswordLength = [int]$Matches[1] }

      if ("$l" -match '^Lockout threshold:\s*(\S+)') { $lockoutThreshold = if ($Matches[1] -eq 'Never') { 0 } elseif ($Matches[1] -match '^\d+$') { [int]$Matches[1] } else { $null } }

    }

  } catch { }

  $hostIp = $null

  try { $hostIp = (Get-NetIPConfiguration -ErrorAction Stop | Where-Object { $_.IPv4DefaultGateway } | Select-Object -First 1).IPv4Address.IPAddress } catch { }



  $postureObj = [ordered]@{

    collectedAt             = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")

    hostname                = $env:COMPUTERNAME

    ip                      = $hostIp

    firewallAllEnabled      = $fwEnabled

    defenderRealtimeEnabled = $defEnabled

    smb1Disabled            = $smb1Disabled

    smbSigningRequired      = $smbSigningReq

    bitlockerProtected      = $bitlockerOn

    netbiosEnabled          = $netbiosOn

    currentUserIsAdmin      = $isAdmin

    builtinAdminDisabled    = $builtinAdminDisabled

    autologonDisabled       = $autologonDisabled

    rdpDisabled             = $rdpDisabled

    minPasswordLength       = $minPasswordLength

    lockoutThreshold        = $lockoutThreshold

    wifiSsid                = $wifiSsid

    wifiAuth                = $wifiAuth

    wifiWpa3Capable         = $wifiWpa3

    wifiClientNicWpa3       = $wifiNicWpa3

    notAssessed             = @()

  }

  $posturePath = Join-Path $assetsDir "host-posture.json"

  # Record which probes could not be measured (insufficient privilege, missing cmdlet, non-English netsh)

  $postureObj.notAssessed = @($postureObj.Keys | Where-Object { $_ -notin @('collectedAt','hostname','notAssessed','wifiSsid','wifiAuth') -and $null -eq $postureObj[$_] })

  Write-AtomicText $posturePath (ConvertTo-Json -InputObject $postureObj -Depth 5)

  $state.tasks[$taskId].status = "COMPLETED"

  Save-WorkflowState "Phase 3: Host & Wi-Fi Audit"

  Write-Host "  + Saved read-only host & wireless posture telemetry to $posturePath" -ForegroundColor Green
  Record-EvidenceArtifact "T1-HOST-POSTURE-01" "Phase 3: Host & Wi-Fi Audit" "native-posture-collector" $env:COMPUTERNAME "assets/host-posture.json"

  # Capture REAL local call-home / egress telemetry (read-only; localhost vantage). This
  # populates the report's outbound-flows section from genuine connections. NEVER -DemoMode here,
  # so the file is stamped synthetic=false and the report renders only real data.
  $compromiseCollector = Join-Path $PSScriptRoot "Invoke-CompromiseCollector.ps1"
  if (Test-Path $compromiseCollector) {
    try {
      & $compromiseCollector -EngagementDir $EngagementDir
      Record-EvidenceArtifact "T1-COMPROMISE-TELEMETRY" "Phase 3: Host & Wi-Fi Audit" "Invoke-CompromiseCollector.ps1" $env:COMPUTERNAME "assets/call-home-telemetry.json"
    } catch {
      Write-Host "  ! Call-home telemetry capture skipped: $($_.Exception.Message)" -ForegroundColor Yellow
    }
  }

}



# ---- Phase 3b: Expanded Scope Discovery (Email Anti-Spoofing, Identity IOEs, Multi-Cloud) ----

Assert-NotStopped "before Phase 3b"

$expScript = Join-Path $PSScriptRoot "../Invoke-ExpandedDiscovery.ps1"

if (-not (Test-Path $expScript)) {

  $expScript = Join-Path $PSScriptRoot "../../tools/Invoke-ExpandedDiscovery.ps1"

}

if ((Test-Path $expScript) -and -not $dry) {

  Write-Host ""

  Write-Host "[Phase 3b] Expanded Posture Discovery: Email Anti-Spoofing, Identity IOEs, Multi-Cloud" -ForegroundColor Cyan

  $taskId = "T1-EXPANDED-DISCOVERY-01"

  $state.tasks[$taskId] = [ordered]@{

    taskId    = $taskId

    phase     = "Phase 3b: Expanded Discovery"

    tool      = "Invoke-ExpandedDiscovery.ps1"

    target    = "enterprise-scope"

    status    = "RUNNING"

    updatedAt = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")

  }

  Save-WorkflowState "Phase 3b: Expanded Discovery"

  try {

    # Synthetic/sample data only when the operator explicitly passed -DemoMode (never inferred)

    $expParams = @{ ScopePath = $ScopePath; EngagementDir = $EngagementDir }

    if ($DemoMode) { $expParams.DemoMode = $true }

    # CQ-15: Invoke-ExpandedDiscovery exits 2 on a STOP flag and 1 when a posture file could not be written

    $global:LASTEXITCODE = 0

    & $expScript @expParams

    $expExit = if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { 0 }

    if ($expExit -eq 2) {

      $state.tasks[$taskId].status = "STOPPED"

    } elseif ($expExit -ne 0) {

      $state.tasks[$taskId].status = "WARNING"

      $state.tasks[$taskId].error  = if ($expExit -eq 1) { "posture file write failed" } else { "Invoke-ExpandedDiscovery exited $expExit" }

    } else {

      $state.tasks[$taskId].status = "COMPLETED"
      Record-EvidenceArtifact "T1-EXPANDED-DISCOVERY-01" "Phase 3b: Expanded Discovery" "Invoke-ExpandedDiscovery.ps1" "enterprise-scope" "assets/email-anti-spoofing-posture.json"
      Record-EvidenceArtifact "T1-EXPANDED-DISCOVERY-01" "Phase 3b: Expanded Discovery" "Invoke-ExpandedDiscovery.ps1" "enterprise-scope" "assets/ad-identity-posture.json"
      Record-EvidenceArtifact "T1-EXPANDED-DISCOVERY-01" "Phase 3b: Expanded Discovery" "Invoke-ExpandedDiscovery.ps1" "enterprise-scope" "assets/cloud-tenant-posture.json"
      Record-EvidenceArtifact "T1-EXPANDED-DISCOVERY-01" "Phase 3b: Expanded Discovery" "Invoke-ExpandedDiscovery.ps1" "enterprise-scope" "findings/ai-config-scan.json"
      Record-EvidenceArtifact "T1-EXPANDED-DISCOVERY-01" "Phase 3b: Expanded Discovery" "Invoke-ExpandedDiscovery.ps1" "enterprise-scope" "findings/telemetry-prereqs.json"

    }

  } catch {

    $state.tasks[$taskId].status = "WARNING"

    $state.tasks[$taskId].error  = $_.Exception.Message

  }

  Save-WorkflowState "Phase 3b: Expanded Discovery"

  if ("$($state.tasks[$taskId].status)" -eq "STOPPED") { Assert-NotStopped "after Phase 3b" }

}



# ---- Phase 4 & 5: Tier-2 Validation & Tier-3 Final Hardening Governance ----

Assert-NotStopped "before Phase 4/5"

Write-Host ""

Write-Host "[Phase 4 & 5] 12-Domain Tier-2 Controlled Validation & Tier-3 Canary / Final Hardening Queue" -ForegroundColor Cyan



$defaultTarget = if (@($scope.inScopeHosts).Count -gt 0 -and $scope.inScopeHosts[0] -notin @("192.168.1.1", "10.0.0.1")) { "$($scope.inScopeHosts[0])" } elseif ($discoveredIps.Count -gt 0) { "$($discoveredIps[0])" } else { "127.0.0.1" }

# Tier-2/3 specs come from data/task-catalog.json (validated at start-up by Read-TaskCatalog).
# tier, tool, target and args are still fixed here; the catalogue only names and describes tasks.

$t2Specs = @($taskCatalog | Where-Object { $_.tier -eq 2 })

$t3Specs = @($taskCatalog | Where-Object { $_.tier -eq 3 })



$defaultTasks = @()

foreach ($sp in $t2Specs) {

  $defaultTasks += [ordered]@{

    taskId        = $sp.id

    tier          = 2

    title         = $sp.title

    tool          = $sp.tool

    target        = $defaultTarget

    args          = @("-DomainTask", $sp.id, "-Tier", "2")

    status        = "AWAITING_APPROVAL"

    approvedBy    = ""

    approvedAt    = ""

    expiresAt     = ""

    description   = $sp.desc

  }

}

# -NucleiTier 2: one per-host nuclei task each, approved by its own ID like every other Tier-2 task
foreach ($sp in $nucleiT2Tasks) {
  $defaultTasks += [ordered]@{
    taskId        = $sp.id
    tier          = 2
    title         = $sp.title
    tool          = $sp.tool
    target        = $sp.target
    args          = @($sp.args)
    status        = "AWAITING_APPROVAL"
    approvedBy    = ""
    approvedAt    = ""
    expiresAt     = ""
    description   = $sp.desc
  }
}

foreach ($sp in $t3Specs) {

  $defaultTasks += [ordered]@{

    taskId        = $sp.id

    tier          = 3

    title         = $sp.title

    tool          = $sp.tool

    target        = $defaultTarget

    args          = @("-DomainTask", $sp.id, "-Tier", "3")

    status        = "LOCKED_TIER3_GOVERNANCE"

    approvedBy    = ""

    cisoSignoffBy = ""

    rollbackPlan  = ""

    approvedAt    = ""

    expiresAt     = ""

    description   = $sp.desc

  }

}

# AI-3 (requirement row 6): bind every queued Tier-2/3 task to the SHA-256 of its exact argument vector.
# The guard refuses a run whose arguments hash differently (canonical form: each argument as UTF-8 + one
# NUL byte; identical to runner/Get-ArgsSha256.ps1 and tools/axoltek/guard/args_hash.py). The value is
# derived from args here (never carried over from an edited approvals.json), like tool/target/tier.
function Get-QueueArgsSha256([string[]]$argv) {
  $ms = New-Object System.IO.MemoryStream
  $enc = New-Object System.Text.UTF8Encoding($false)
  foreach ($a in @($argv)) { $b = $enc.GetBytes("$a"); $ms.Write($b, 0, $b.Length); $ms.WriteByte(0) }
  $sha = [Security.Cryptography.SHA256]::Create()
  try { return (($sha.ComputeHash($ms.ToArray()) | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $sha.Dispose(); $ms.Dispose() }
}
foreach ($dt in $defaultTasks) {
  if ($dt -is [System.Collections.IDictionary]) { $dt['argsSha256'] = Get-QueueArgsSha256 @($dt['args']) }
}
# AI-3: also bind queued tasks to the engagement when scope.json names one (the guard refuses an
# approval whose engagementId differs from scope.engagementId). Derived from scope, never carried over.
$queueEngagementId = if ($scope -and $scope.PSObject.Properties['engagementId']) { "$($scope.engagementId)".Trim() } else { "" }
if ($queueEngagementId) {
  foreach ($dt in $defaultTasks) { if ($dt -is [System.Collections.IDictionary]) { $dt['engagementId'] = $queueEngagementId } }
}


$approvalQueue = [ordered]@{

  updatedAt = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")

  tasks     = $defaultTasks

}

# SEC-11 / DOM-09: approvals.json is approval STATE only. tier, tool, target and args always come

# from $defaultTasks above; only the approval fields of an UNEXPIRED, APPROVED entry for a known

# task ID are carried over. Edited tool/args/tier values and unknown task IDs have no effect.

function Format-ApprovalValue($v) {

  # pwsh 7 ConvertFrom-Json turns ISO timestamps into [datetime]; keep the explicit offset

  if ($v -is [datetime] -or $v -is [datetimeoffset]) {

    $inst = ConvertTo-Instant $v

    if ($inst) { return $inst.ToString("yyyy-MM-ddTHH:mm:sszzz") }

    return ""

  }

  return "$v"

}

$approvalStateKeys = @('status', 'approvedBy', 'approvedAt', 'cisoSignoffBy', 'rollbackPlan', 'expiresAt', 'socDeconflictionTicket')

# R-3: catalogue remediation approval records (REM-*) live under approvals.json 'remediationTasks'. The runner
# never executes them; it carries them over unchanged so argvSha256 / rollbackArgs / rollbackSha256 /
# catalogueSha256 stay exactly as axoltek.remediation produced them.
$carriedRemediationTasks = $null

if (Test-Path $approvalsPath) {

  $loadedApp = $null

  try { $loadedApp = Get-Content $approvalsPath -Raw -Encoding UTF8 | ConvertFrom-Json }

  catch { Save-CorruptCopy $approvalsPath $_.Exception.Message }

  if ($loadedApp -and $loadedApp.PSObject.Properties['remediationTasks']) { $carriedRemediationTasks = @($loadedApp.remediationTasks) }

  if ($loadedApp -and $loadedApp.tasks) {

    $existingMap = @{}

    foreach ($et in @($loadedApp.tasks)) { if ($et -and "$($et.taskId)") { $existingMap["$($et.taskId)"] = $et } }

    $nowOff = [datetimeoffset]::Now

    foreach ($dt in $defaultTasks) {

      if (-not $existingMap.ContainsKey($dt.taskId)) { continue }

      $e = $existingMap[$dt.taskId]

      if ("$($e.status)" -cne 'APPROVED') { continue }

      $exp = ConvertTo-Instant $e.expiresAt

      if (-not $exp -or $nowOff -gt $exp) {

        Write-Host "  [APPROVAL-EXPIRED] $($dt.taskId): expiresAt '$(Format-ApprovalValue $e.expiresAt)' has passed or is missing; re-approve to run it." -ForegroundColor Yellow

        continue

      }

      # DOM-09: bounded lifecycle - a recorded, non-future approvedAt, at most 24h (Tier 2) / 4h (Tier 3)

      # until expiresAt, and real (non-placeholder) approver names. Non-conforming entries are skipped.

      $appAt = ConvertTo-Instant $e.approvedAt

      $maxH = if ("$($dt.tier)" -eq '3') { 4 } else { 24 }

      $lifeIssue = ''

      if (-not $appAt) { $lifeIssue = "has no valid zone-qualified approvedAt" }

      elseif ($appAt -gt $nowOff.AddMinutes(5)) { $lifeIssue = "approvedAt '$(Format-ApprovalValue $e.approvedAt)' is in the future" }

      elseif (($exp - $appAt).TotalSeconds -gt ($maxH * 3600 + 60)) { $lifeIssue = "approval window exceeds ${maxH}h (approvedAt to expiresAt)" }

      elseif ("$($e.approvedBy)" -match '^\s*$' -or "$($e.approvedBy)" -match '^\s*(REPLACE|EXAMPLE|TODO|TBD|CHANGEME)\b') { $lifeIssue = "approvedBy is empty or a template placeholder" }

      elseif ("$($dt.tier)" -eq '3' -and ("$($e.cisoSignoffBy)" -match '^\s*$' -or "$($e.cisoSignoffBy)" -match '^\s*(REPLACE|EXAMPLE|TODO|TBD|CHANGEME)\b')) { $lifeIssue = "cisoSignoffBy is empty or a template placeholder" }

      if ($lifeIssue) {

        Write-Host "  [APPROVAL-INVALID] $($dt.taskId): $lifeIssue; ignored - re-approve to run it." -ForegroundColor Yellow

        continue

      }

      foreach ($k in $approvalStateKeys) { if ($e.PSObject.Properties[$k]) { $dt[$k] = Format-ApprovalValue $e.$k } }

    }

  }

}



# Explicit task IDs only: "ALL"/"*" bulk approval is refused, and every ID must be a known task of that tier

function Get-ApprovalIds([string]$list, [int]$tier, [string]$flag) {

  $ids = @($list -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })

  if ($ids -contains 'ALL' -or $ids -contains '*') {

    throw "$flag 'ALL' is refused: an approval must name each task ID explicitly (e.g. -$flag T2-VLAN-ISOLATION-01)."

  }

  $known = @($defaultTasks | Where-Object { $_.tier -eq $tier } | ForEach-Object { $_.taskId })

  foreach ($id in $ids) {

    if ($known -cnotcontains $id) { throw "$flag names '$id', which is not a Tier-$tier task. Known Tier-$tier tasks: $($known -join ', ')" }

  }

  return ,$ids

}

$approverPlaceholder = '^\s*(REPLACE|EXAMPLE|TODO|TBD|CHANGEME)\b'

$approvalRecorded = $false



if ($ApproveTask) {

  if (-not "$ApprovedBy".Trim()) { throw "-ApprovedBy '<Name/Role>' is required when approving a Tier-2 task." }

  if ($ApprovedBy -match $approverPlaceholder) { throw "-ApprovedBy '$ApprovedBy' is a template placeholder. Supply the real approver's name." }

  $approveTargets = Get-ApprovalIds $ApproveTask 2 'ApproveTask'

  # S-6: the egress posture test must be deconflicted with the SOC before it is approved.
  $socTicket = "$SocDeconflictionTicket".Trim()
  if ($approveTargets -ccontains 'T2-EGRESS-POSTURE-01' -and (-not $socTicket -or $socTicket -match $approverPlaceholder)) {
    throw "Approving T2-EGRESS-POSTURE-01 requires -SocDeconflictionTicket '<SOC ticket id>' (S-6: tell the SOC before the egress test runs)."
  }

  foreach ($tItem in $approvalQueue.tasks) {

    if ($tItem.tier -eq 2 -and $approveTargets -ccontains $tItem.taskId) {

      $tItem.status     = "APPROVED"

      $tItem.approvedBy = $ApprovedBy.Trim()

      $tItem.approvedAt = (Get-Date).ToString("yyyy-MM-ddTHH:mm:sszzz")

      # DOM-09: Tier-2 approvals lapse after 24 hours

      $tItem.expiresAt  = (Get-Date).AddHours(24).ToString("yyyy-MM-ddTHH:mm:sszzz")

      if ($tItem.taskId -ceq 'T2-EGRESS-POSTURE-01') { $tItem['socDeconflictionTicket'] = $socTicket }

      $approvalRecorded = $true

      Write-Host "  + Approved Tier-2 task $($tItem.taskId) by $($ApprovedBy.Trim()) (expires $($tItem.expiresAt))" -ForegroundColor Green

    }

  }

}



if ($ApproveTier3Task) {

  if (-not "$ApprovedBy".Trim() -or -not "$CisoSignoffBy".Trim() -or -not "$RollbackPlan".Trim()) {

    throw "Tier-3 Final Hardening approval is heavily restricted and requires ALL THREE: -ApprovedBy '<Admin/Operator>', -CisoSignoffBy '<Executive/CISO>', and -RollbackPlan '<Containment/Rollback steps>'."

  }

  # Defence in depth: placeholder/default identities and self-countersigning are rejected even if a caller passes them

  $t3Placeholders = @('CISO / Designated Authority', 'Chief Information Security Officer', 'Security Administrator',

                      'Company Director 1', 'Company Director 2 / CISO', 'CHG-GUI-001', 'CHG-PROD-9841', 'Operator Sign-off')

  $t3Ticket = if ($scope.tier3Governance) { "$($scope.tier3Governance.changeWindowTicket)".Trim() } else { "" }

  foreach ($t3Val in @($ApprovedBy, $CisoSignoffBy, $RollbackPlan, $t3Ticket)) {

    $t3v = "$t3Val".Trim()

    if ($t3Placeholders -contains $t3v -or $t3v -match '\(Operator\)$' -or $t3v -match '^CHG-ADHOC-' -or $t3v -match $approverPlaceholder) {

      throw "Placeholder or duplicate approver identity rejected for Tier 3 ('$t3v'). Supply real, human-provided values."

    }

  }

  # One "same person" rule everywhere (governance.person_key, Invoke-SafeScan.ps1, invoke-safescan.sh,
  # gui_server.py, easy-run.ps1): NFKC-normalise, lower-case and drop every non letter/digit, so
  # 'Jane Doe' = 'jane  doe' = 'Jane.Doe' (fullwidth forms fold too). An empty key is not a name.
  $t3AdminKey = $ApprovedBy.Normalize([Text.NormalizationForm]::FormKC).ToLowerInvariant().Normalize([Text.NormalizationForm]::FormKC) -replace '[^\p{L}\p{N}]', ''
  $t3CisoKey = $CisoSignoffBy.Normalize([Text.NormalizationForm]::FormKC).ToLowerInvariant().Normalize([Text.NormalizationForm]::FormKC) -replace '[^\p{L}\p{N}]', ''
  if (-not $t3AdminKey -or -not $t3CisoKey -or $ApprovedBy.Trim() -ieq $CisoSignoffBy.Trim() -or $t3AdminKey -ceq $t3CisoKey) {

    throw "Placeholder or duplicate approver identity rejected for Tier 3: -ApprovedBy and -CisoSignoffBy must be different people."

  }

  $approveT3Targets = Get-ApprovalIds $ApproveTier3Task 3 'ApproveTier3Task'

  foreach ($tItem in $approvalQueue.tasks) {

    if ($tItem.tier -eq 3 -and $approveT3Targets -ccontains $tItem.taskId) {

      $tItem.status        = "APPROVED"

      $tItem.approvedBy    = $ApprovedBy.Trim()

      $tItem.cisoSignoffBy = $CisoSignoffBy.Trim()

      $tItem.rollbackPlan  = $RollbackPlan

      $tItem.approvedAt    = (Get-Date).ToString("yyyy-MM-ddTHH:mm:sszzz")

      $tItem.expiresAt     = (Get-Date).AddHours(4).ToString("yyyy-MM-ddTHH:mm:sszzz")

      $approvalRecorded = $true

      Write-Host "  + Dual-Approved Tier-3 Canary/Hardening task $($tItem.taskId) (Admin: $($ApprovedBy.Trim()) | CISO: $($CisoSignoffBy.Trim()))" -ForegroundColor Green

    }

  }

}



# CQ-09: atomic write. A plan (dry run) leaves approvals.json alone unless an approval was recorded (UX-08).

if (-not $dry -or $approvalRecorded) {

  $approvalQueue.updatedAt = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")

  if ($null -ne $carriedRemediationTasks) { $approvalQueue['remediationTasks'] = $carriedRemediationTasks }

  Write-AtomicText $approvalsPath (ConvertTo-Json -InputObject $approvalQueue -Depth 6)

}



foreach ($tItem in $approvalQueue.tasks) {

  $tLevel = if ($tItem.tier) { [int]$tItem.tier } else { 2 }

  if ($tItem.status -eq "APPROVED") {

    Assert-NotStopped "Phase 4/5"

    Write-Host "  -> Executing APPROVED Tier-$tLevel task $($tItem.taskId) ($($tItem.title))" -ForegroundColor Cyan

    [void](Invoke-GuardedTask $tItem.taskId "Phase $(2 + $tLevel): Tier-$tLevel Execution" $tItem.tool $tItem.target @($tItem.args) $tLevel)

  } else {

    $gateLabel = if ($tLevel -eq 3) { "LOCKED - DUAL ADMIN+CISO APPROVAL & TIER3 SCOPE REQUIRED" } else { "PAUSED - AWAITING OPERATOR APPROVAL" }

    Write-Host "  [$gateLabel] [Tier-$tLevel] $($tItem.taskId): $($tItem.title)" -ForegroundColor Yellow

    $state.tasks[$tItem.taskId] = [ordered]@{

      taskId    = $tItem.taskId

      phase     = "Tier-$tLevel Governance Gate"

      tool      = $tItem.tool

      target    = $tItem.target

      status    = $tItem.status

      updatedAt = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")

    }

  }

}



Save-WorkflowState "Phase 5: Tier-2/Tier-3 Governance"



# UX-08: a dry run is a plan. Correlation and reporting would overwrite the findings and the last

# real report with plan-only data, so they run only with -Execute.

if ($dry) {

  Save-WorkflowState "Plan complete (dry run)"

  Write-Host ""

  Write-Host "[Phase 5/6] Skipped in dry run: correlation and reporting run only with -Execute (the last real report is left untouched)." -ForegroundColor Yellow

  Write-Host ("Plan written to {0}. Re-run with -Execute to perform it." -f $stateMdPath) -ForegroundColor Green

  exit 0

}



# ---- Phase 5 & 6: Automated Evidence Correlation & Report Generation -------
# Order (CREDENTIALED-DEPTH-DESIGN.md section 8): os_patch -> correlator -> device_fingerprint, exposure_rules ->
# credentialed collectors (remote_patch, linux_ssh, cloud_posture) -> vuln_correlate -> host_vuln_match -> eol ->
# hardening_rules -> Phase 6. vuln_correlate runs after the collectors so its potential (banner) CVEs and the
# credentialed matches are judged against the same, newest inventory.

Assert-NotStopped "before correlation"

Write-Host ""

Write-Host "[Phase 5] Automated Evidence Correlation & Purple-Team Synthesis" -ForegroundColor Cyan

# 1. Roadmap #8: local OS/app patch-posture collection (read-only, no network scan).
# Writes assets/patch-posture.json + findings/F-PATCH-*.md so the report foregrounds
# missing OS/app patches. Best-effort; never blocks the run.
$today = (Get-Date).ToString('yyyy-MM-dd')
Invoke-Phase5Step 'patch' 'Collecting local OS/application patch posture...' 'axoltek.patch.os_patch' @('--engagement', $EngagementDir, '--now', $today)

# 2. Correlator -> assets/inventory.json (unchanged).
if (Test-Path $correlator) {
  try {
    $corrParams = @{ EngagementDir = $EngagementDir }
    if ($UseLocalLlm) { $corrParams.UseLocalLlm = $true }
    # -DemoMode: the correlator must accept the synthetic=true records discovery just wrote (dry runs exit above)
    if ($DemoMode) { $corrParams.DemoMode = $true }
    $global:LASTEXITCODE = 0
    & $correlator @corrParams
    Write-Phase5Log "ConvertTo-Findings.ps1 exit $LASTEXITCODE"
  } catch {
    Write-Host "  [correlate] Evidence correlation failed ($($_.Exception.Message))" -ForegroundColor Yellow
    Write-Phase5Log "ConvertTo-Findings.ps1 failed (error)"
  }
}

# 3. Roadmap #8 slice 2: fingerprint in-scope devices from the inventory the correlator just built
# (assets/inventory.json), emit firmware-currency findings and flag insecure exposed services. Read-only;
# no new network activity.
Invoke-Phase5Step 'devices' 'Fingerprinting devices & checking firmware currency...' 'axoltek.patch.device_fingerprint' @($EngagementDir)
Invoke-Phase5Step 'exposure' 'Flagging insecure exposed services (telnet/FTP/RDP/DB)...' 'axoltek.patch.exposure_rules' @($EngagementDir)

# 4. Credentialed collectors (target contact; Tier 2+ only). Each requires the explicit -CredentialedScan switch
# (set by easy-run.ps1 only on a genuine Tier-2+ execute run, so stray env vars alone cannot trigger it) AND its
# ephemeral credentials. The modules themselves still re-check the tier, scope.json authorization, scope
# membership and the STOP flag.
# 4a. Windows (WinRM): patch level, software inventory, configuration.
if ($CredentialedScan -and $env:AXOLTEK_CRED_USER -and $env:AXOLTEK_CRED_PASS) {
  Invoke-Phase5Step 'cred' 'Credentialed Windows scan (read-only, in-scope hosts)...' 'axoltek.patch.remote_patch' @($EngagementDir, '--tier', "$CredentialedTier") -ContactsTarget
}
# 4b. Linux/Unix (OpenSSH, allow-listed read-only commands): key file or agent only, never a password.
if ($CredentialedScan -and $env:AXOLTEK_SSH_USER -and ($env:AXOLTEK_SSH_KEY -or $env:AXOLTEK_SSH_AGENT)) {
  Invoke-Phase5Step 'ssh' 'Credentialed Linux scan over SSH (read-only, in-scope hosts)...' 'axoltek.patch.linux_ssh' @($EngagementDir, '--tier', "$CredentialedTier") -ContactsTarget
}
# 4c. Cloud/hybrid read-only posture discovery: same Tier-2+ gate; runs only when a cloud reader credential is
# present. The module re-checks tier, authorized cloudTenants, creds, STOP.
if ($CredentialedScan -and ($env:AWS_ACCESS_KEY_ID -or $env:AZURE_CLIENT_ID -or $env:GOOGLE_APPLICATION_CREDENTIALS)) {
  Invoke-Phase5Step 'cloud' 'Read-only cloud posture discovery (authorized tenants)...' 'axoltek.cloud.cloud_posture' @($EngagementDir, '--tier', "$CredentialedTier") -ContactsTarget
}

# 4d. Adaptive defence, Wave 1 (docs/DESIGN-ADAPTIVE-DEFENSIVE-SWARM.md section 14; off unless -AdaptiveAgent).
# Rule-based only (no AI), per run, Tier 1 only: safe read-only checks and files; anything riskier is written down
# as a recommendation for a person. Never on a dry run, plan or re-match. -ContactsTarget checks STOP first; the
# swarm itself checks STOP / Pause before every step. Its exit code is informational: the run continues either way.
if ($AdaptiveAgent -and $Execute -and -not $RematchOnly) {
  $swArgs = @('run', $EngagementDir, '--mode', 'per-run', '--tier', '1')
  if ($DemoMode) { $swArgs += '--no-network' }
  # Wave 2: AI setting and speed from the GUI, plus --attended for a run a person started in the app (it only
  # matters for AI-written check scripts, which also need --ai local, Normal/Fast and the person still present).
  $swArgs += '--ai', $AdaptiveAi, '--speed', $AdaptiveSpeed
  if ($AdaptiveAttended) { $swArgs += '--attended' }
  $swLabel = if ($AdaptiveAi -eq 'local') { 'Adaptive defence: safe checks (Tier 1 only; a checked local AI model helps choose)...' } else { 'Adaptive defence: rule-based safe checks (Tier 1 only, no AI)...' }
  if ($TicketKeyStdin -and $script:TicketKeyLine) {
    # Wave 3: approved steps (signed tickets from the app) may run in this attended run; the key goes on stdin only.
    $swArgs += '--ticket-key-stdin'
    $swLabel = $swLabel.TrimEnd('.') + ' Tier 2 steps a person approved may also run...'
    Invoke-Phase5Step 'agent' $swLabel 'axoltek.swarm' $swArgs -ContactsTarget -StdinLine $script:TicketKeyLine
  } else {
    Invoke-Phase5Step 'agent' $swLabel 'axoltek.swarm' $swArgs -ContactsTarget
  }
}

# 5-8. Offline matching: vuln_correlate -> host_vuln_match -> eol -> hardening_rules (no target contact).
Assert-NotStopped "before offline matching"
Invoke-OfflineMatching

# 9. Phase 6 report (supersede and gap views run inside the model build) + completion status; exits.
Complete-Engagement
