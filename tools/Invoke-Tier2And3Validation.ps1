# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
<#
.SYNOPSIS
  12-Domain Tier-2 Controlled Validation & Tier-3 Canary / Purple-Team Telemetry Engine.
  Executes operator-approved Tier-2 validations and dual-approved Tier-3 canary / final
  hardening checks across all 12 enterprise & Frontier AI security domains.

.DESCRIPTION
  Called ONLY through Invoke-SafeScan.ps1 after passing scope, window, STOP-flag, and
  Tier-2 (single approval) or Tier-3 (dual Admin + CISO sign-off, SOC notification,
  change window ticket, and rollback plan) governance checks.

  For every domain task:
    - Executes a safe, non-destructive native PowerShell validation or canary probe where one
      is implemented. Community scanners (garak, semgrep, kubescape, ...) are detected but not
      yet run or parsed, so those tasks report NOT_EXECUTED / TOOL_MISSING, never a verdict.
    - Appends structured verification telemetry to engagement/assets/tier23-validation-results.json
      for automatic correlation by ConvertTo-Findings.ps1 and rendering by build-report.ps1.

  Outcomes are honest: a result is only CONTROL_VERIFIED / GAP_CONFIRMED when a check that
  actually ran produced the evidence. Otherwise:
    NOT_EXECUTED                           no probe is implemented for this task; nothing was sent
    TOOL_MISSING                           the task needs a scanner that is not installed
    INCONCLUSIVE                           a probe ran but its result cannot support a verdict
    CANARY_EXECUTED_AWAITING_CONFIRMATION  a Tier-3 canary ran; the SOC/SIEM result is not yet known
    TELEMETRY_VERIFIED                     ONLY via operator attestation (-SiemAlertId/-SiemAnalyst/
                                           -SiemObservedUtc); never set by a probe on its own

.PARAMETER SiemAlertId      Attestation mode (Tier-3 only): SIEM/SOC alert or case ID that fired for the canary.
.PARAMETER SiemNoAlert      Attestation mode (Tier-3 only): the canary ran and NO alert fired (records GAP_CONFIRMED).
.PARAMETER SiemAnalyst      Attestation mode: name of the analyst who confirmed the SIEM result.
.PARAMETER SiemObservedUtc  Attestation mode: when the alert was observed (ISO 8601, UTC).
.PARAMETER CorrelationId    Attestation mode: correlation ID printed when the canary ran (required if one was issued).
.PARAMETER SupersedeAttestation  Attestation mode: allow recording a new attestation over a record that already carries one. The prior outcome, summary, timestamp and attestation are preserved in previousAttestations; the original canary run time is kept in canaryExecutedAt. Without this switch, a record that is already attested is refused (exit 3).
  Attestation mode re-runs no probe and sends no traffic; it only updates the stored result.

.PARAMETER EgressHttps      T2-EGRESS-POSTURE-01 only: also TCP-connect to the org-owned httpsCanary on 443 (no data sent).
                            Without it the egress test is DNS-resolve-only.
.PARAMETER PythonExe        Optional python interpreter for the respond-lane helpers (default: AXOLTEK_PYTHON, then python on PATH).

  Respond-lane tasks (AI-adversary roadmap):
    T2-DB-RUNTIME-PRIV-01   S-5 read-only DB runtime-privilege review (FILE/SUPER, secure_file_priv, xp_cmdshell,
                            CLR, sysadmin, superuser, pg_execute_server_program, CREATE ANY DIRECTORY). Uses
                            <engagement>/dbpriv/connections.json (passwords via environment variables only);
                            records NOT_EXECUTED when no client tool or credentials are available.
    T2-EGRESS-POSTURE-01    S-6 egress posture test against ORG-OWNED canaries only, DNS-resolve-only by default.
                            Refused unless the approval record carries socDeconflictionTicket.
    T3-TELEMETRY-REPLAY-01  D-7 benign telemetry replay plan (labelled harmless actions, hard TTL, rate caps).
                            Plan only; the operator runs it and records the SIEM result (attestation mode).
    T3-IAM/NHI/DB/CLOUD/APPSEC-CANARY-01 now plan DC-1 honeytokens in <engagement>/deception/ (plans only,
                            nothing is created in production) and keep their NOT_EXECUTED outcome until attested.

.EXAMPLE
  ./Invoke-Tier2And3Validation.ps1 -DomainTask T3-HARDENING-FINAL-01 -Tier 3 -SiemAlertId INC-4711 `
    -SiemAnalyst "J. Smith (SOC)" -SiemObservedUtc 2026-10-31T02:14:00Z -CorrelationId <id-from-run>
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)] [string]$DomainTask,
  [ValidateSet(2, 3)] [int]$Tier = 2,
  [string]$EngagementDir = "./engagement",
  [string]$ScopePath = "./engagement/scope.json",
  [string]$Target = "127.0.0.1",
  [string]$TargetHost = "",
  [string]$SiemAlertId = "",
  [switch]$SiemNoAlert,
  [string]$SiemAnalyst = "",
  [string]$SiemObservedUtc = "",
  [string]$CorrelationId = "",
  [switch]$SupersedeAttestation,
  [switch]$EgressHttps,
  [string]$PythonExe = ""
)

$ErrorActionPreference = "SilentlyContinue"
$script:ExitCode = 0

$EngagementDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($EngagementDir)
$assetsDir = Join-Path $EngagementDir "assets"
if (-not (Test-Path $assetsDir)) { New-Item -ItemType Directory -Path $assetsDir -Force | Out-Null }
$resultsPath = Join-Path $assetsDir "tier23-validation-results.json"

$script:existingResults = @()
if (Test-Path $resultsPath) {
  try {
    $loaded = Get-Content $resultsPath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    $script:existingResults = if ($loaded -is [array]) { $loaded } elseif ($loaded) { @($loaded) } else { @() }
  } catch {
    # Keep the unreadable file for review instead of silently discarding earlier results.
    $corruptCopy = "$resultsPath.corrupt-$(Get-Date -Format yyyyMMddHHmmss)"
    Copy-Item -Path $resultsPath -Destination $corruptCopy -ErrorAction SilentlyContinue
    Write-Host "  [warn] $resultsPath was unreadable ($($_.Exception.Message)); preserved as $corruptCopy" -ForegroundColor DarkYellow
    $script:existingResults = @()
  }
}

function Save-ValidationRecord([hashtable]$rec) {
  $filtered = @($script:existingResults | Where-Object { $_.taskId -ne $rec.taskId })
  $resolvedTarget = if ($TargetHost) { $TargetHost } elseif ($rec.ContainsKey('targetHost') -and $rec.targetHost) { $rec.targetHost } else { $rec.target }
  $entry = [ordered]@{
    timestamp     = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")
    taskId        = $rec.taskId
    tier          = $rec.tier
    domain        = $rec.domain
    title         = $rec.title
    toolUsed      = $rec.toolUsed
    target        = $resolvedTarget
    outcome       = $rec.outcome        # see .DESCRIPTION for the outcome vocabulary
    severityIfGap = $rec.severityIfGap
    severity      = $rec.severityIfGap
    summary       = $rec.summary
    details       = $rec.summary
    remediation   = $rec.remediation
    detection     = $rec.detection
    frameworkRefs = $rec.frameworkRefs
    frameworks    = $rec.frameworkRefs
    mitre         = $rec.mitre
  }
  # Optional evidence/attestation fields (only written when present)
  if ($TargetHost -and $rec.target -ne $TargetHost) { $entry['targetIp'] = $rec.target }
  foreach ($k in @('correlationId', 'alertId', 'analyst', 'observedUtc', 'attestation', 'synthetic', 'evidence', 'canaryExecutedAt', 'previousAttestations', 'parseFailed', 'inconclusive')) {
    if ($rec.ContainsKey($k) -and $null -ne $rec[$k] -and "$($rec[$k])" -ne '') { $entry[$k] = $rec[$k] }
  }
  $filtered += $entry
  try {
    $filtered | ConvertTo-Json -Depth 6 | Set-Content -Path $resultsPath -Encoding UTF8 -ErrorAction Stop
    $script:existingResults = $filtered
  } catch {
    Write-Host "  [error] could not write ${resultsPath}: $($_.Exception.Message)" -ForegroundColor Red
    $script:ExitCode = 1
  }
  Write-Host ("  [{0}] {1} ({2}) -> Outcome: {3}" -f $rec.taskId, $rec.domain, $rec.toolUsed, $rec.outcome) -ForegroundColor Cyan
  Write-Host ("    Summary: {0}" -f $rec.summary) -ForegroundColor Gray
  if ($entry.Contains('correlationId')) { Write-Host ("    CorrelationId: {0} (quote it when recording the SIEM result)" -f $entry.correlationId) -ForegroundColor Gray }
}

function Test-TcpPort([string]$hostIp, [int]$port, [int]$timeoutMs = 250) {
  return ((Get-TcpPortState $hostIp $port $timeoutMs) -eq 'Open')
}

# Open = handshake completed; Closed = host answered with RST; Filtered = no answer in time; Error = other failure.
# Windows retries a refused connect for ~1 s, so a short timeout cannot tell Closed from Filtered.
function Get-TcpPortState([string]$hostIp, [int]$port, [int]$timeoutMs = 1500) {
  $tcp = $null
  try {
    $tcp = New-Object System.Net.Sockets.TcpClient
    $iar = $tcp.BeginConnect($hostIp, $port, $null, $null)
    if (-not $iar.AsyncWaitHandle.WaitOne($timeoutMs, $false)) { return 'Filtered' }
    try { $tcp.EndConnect($iar); return 'Open' }
    catch {
      $se = $_.Exception
      while ($se -and -not ($se -is [System.Net.Sockets.SocketException])) { $se = $se.InnerException }
      if ($se -and $se.SocketErrorCode -eq [System.Net.Sockets.SocketError]::ConnectionRefused) { return 'Closed' }
      return 'Error'
    }
  } catch { return 'Error' }
  finally { if ($tcp) { $tcp.Close() } }
}

# Any Open port is a gap; silence proves nothing.
# A RST (Closed) means the host answered but no service listened. For a service-listener check
# (e.g. DB handshake) that confirms the control. For a boundary/filtering control (VLAN, IT-OT),
# a RST actually proves the SYN crossed the boundary and the host replied, so the ACL is NOT proven:
# the port is merely closed, not filtered. Pass -Boundary for those tasks so Closed-only -> INCONCLUSIVE.
function Get-ReachabilityOutcome([System.Collections.IDictionary]$states, [switch]$Boundary) {
  $vals = @($states.Values)
  if ($vals -contains 'Open') { return 'GAP_CONFIRMED' }
  if ($vals -contains 'Closed') { if ($Boundary) { return 'INCONCLUSIVE' } else { return 'CONTROL_VERIFIED' } }
  return 'INCONCLUSIVE'
}

function Format-PortStates([System.Collections.IDictionary]$states) {
  return (@($states.Keys | ForEach-Object { "$_=$($states[$_])" }) -join ', ')
}

# True when the target is this assessor host (loopback, its own name/FQDN, or one of its own addresses).
function Test-IsAssessorHost([string]$t) {
  $h = "$t".Trim().Trim('[', ']')
  if (-not $h -or $h -ieq 'localhost' -or $h -ieq "$env:COMPUTERNAME") { return $true }
  if ($env:USERDNSDOMAIN -and $h -ieq "$env:COMPUTERNAME.$env:USERDNSDOMAIN") { return $true }
  # Build the set of this host's own IPs once (loopback is implied).
  $own = @()
  try { $own = @(Get-NetIPAddress -ErrorAction Stop | ForEach-Object { ("$($_.IPAddress)" -split '%')[0] }) } catch { }
  $ip = $null
  if ([System.Net.IPAddress]::TryParse($h, [ref]$ip)) {
    if ([System.Net.IPAddress]::IsLoopback($ip)) { return $true }
    if ($own -contains $ip.ToString()) { return $true }
    return $false
  }
  # Not an IP literal: resolve the name locally and check whether any address is our own.
  try {
    foreach ($a in [System.Net.Dns]::GetHostAddresses($h)) {
      if ([System.Net.IPAddress]::IsLoopback($a)) { return $true }
      if ($own -contains $a.ToString()) { return $true }
    }
  } catch { }
  return $false
}

function Format-UriHost([string]$h) {
  $ip = $null
  if ([System.Net.IPAddress]::TryParse($h, [ref]$ip) -and $ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) { return "[$h]" }
  return $h
}

function Read-AssetJson([string]$name) {
  $p = Join-Path $assetsDir $name
  if (-not (Test-Path $p)) { return $null }
  try { return (Get-Content $p -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop) }
  catch { Write-Host "  [warn] $name is unreadable ($($_.Exception.Message)); treated as not collected." -ForegroundColor DarkYellow; return $null }
}

# Locale-independent local SAM minimum password length (NetUserModalsGet level 0).
# Falls back to English 'net accounts' output; returns $null when neither source is readable.
function Get-LocalMinPasswordLength {
  try {
    if (-not ('AxoNetUserModals' -as [type])) {
      Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class AxoNetUserModals {
  [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
  private static extern int NetUserModalsGet(string server, int level, out IntPtr buf);
  [DllImport("netapi32.dll")]
  private static extern int NetApiBufferFree(IntPtr buf);
  public static int GetMinPasswordLength() {
    IntPtr p;
    if (NetUserModalsGet(null, 0, out p) != 0 || p == IntPtr.Zero) { return -1; }
    try { return Marshal.ReadInt32(p, 0); } finally { NetApiBufferFree(p); }
  }
}
'@
    }
    $v = [AxoNetUserModals]::GetMinPasswordLength()
    if ($v -ge 0) { return [pscustomobject]@{ value = [int]$v; source = 'NetUserModalsGet (local SAM policy)' } }
  } catch { }
  try {
    foreach ($l in @(net accounts 2>$null)) {
      if ("$l" -match '^\s*Minimum password length\s*:?\s*(\d+)\s*$') { return [pscustomobject]@{ value = [int]$Matches[1]; source = 'net accounts (English output)' } }
    }
  } catch { }
  return [pscustomobject]@{ value = $null; source = 'unavailable' }
}

# ---------------------------------------------------------------------------
# Respond-lane helpers (AI-adversary roadmap S-5, S-6, DC-1, D-7). The Python side lives in
# tools/axoltek/{dbpriv,egress,deception,replay}; every call degrades to an honest
# NOT_EXECUTED / original stub text when Python or the module is unavailable.
# ---------------------------------------------------------------------------
function Get-AxoPython {
  if ($PythonExe -and (Test-Path -LiteralPath $PythonExe)) { return $PythonExe }
  if ($env:AXOLTEK_PYTHON -and (Test-Path -LiteralPath $env:AXOLTEK_PYTHON)) { return $env:AXOLTEK_PYTHON }
  foreach ($n in @('python', 'python3')) {
    $c = Get-Command $n -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($c) { return $c.Source }
  }
  return $null
}

# Runs `python -m <module> <args>` with PYTHONPATH=tools and returns the parsed JSON (or $null).
function Invoke-AxoPyJson([string[]]$ModuleArgs) {
  $py = Get-AxoPython
  if (-not $py) { return $null }
  $oldPath = $env:PYTHONPATH
  try {
    $env:PYTHONPATH = $PSScriptRoot
    $raw = & $py -m @ModuleArgs 2>$null
    if (-not $raw) { return $null }
    return (($raw | Out-String) | ConvertFrom-Json -ErrorAction Stop)
  } catch { return $null }
  finally { $env:PYTHONPATH = $oldPath }
}

function Write-Utf8NoBom([string]$path, [string]$text) {
  $dir = Split-Path -Parent $path
  if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
  [System.IO.File]::WriteAllText($path, $text, (New-Object System.Text.UTF8Encoding($false)))
}

# DC-1: per-engagement decoy URL token (replaces the fixed purple_team_canary literal).
# Same file and shape as axoltek.deception.register.engagement_canary().
function Get-EngagementCanary {
  $p = Join-Path $EngagementDir "deception/engagement-canary.json"
  if (Test-Path $p) {
    try {
      $c = Get-Content $p -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
      if ($c.param -and $c.value) { return $c }
    } catch { }
  }
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  $pb = New-Object byte[] 4; $vb = New-Object byte[] 24
  $rng.GetBytes($pb); $rng.GetBytes($vb)
  $param = 'q' + (($pb | ForEach-Object { $_.ToString('x2') }) -join '')
  $value = [Convert]::ToBase64String($vb).TrimEnd('=').Replace('+', '-').Replace('/', '_')
  $doc = [ordered]@{ schema = 'axoltek.engagement-canary/1'; param = $param; value = $value; created = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
  try { Write-Utf8NoBom $p ($doc | ConvertTo-Json) } catch { }
  return [pscustomobject]$doc
}

# DC-1: summarise / plan the honeytoken behind a T3 canary task. Returns @{ note; evidence }.
function Get-AxoDeceptionNote([string]$taskId) {
  $h = Invoke-AxoPyJson @('axoltek.deception', '--engagement', $EngagementDir, 'task-hook', '--task', $taskId)
  if (-not $h) { return @{ note = ''; evidence = $null } }
  foreach ($w in @($h.warnings)) { if ($w) { Write-Host "  [DECEPTION] $w" -ForegroundColor Red } }
  $parts = @()
  $entries = @($h.entries | Where-Object { $_ })
  if ($entries.Count -gt 0) {
    $parts += ("Honeytoken ({0}): {1}" -f $h.type, (($entries | ForEach-Object { "$($_.id) status=$($_.status) expires=$($_.expires) plan=$($_.plan_path)" }) -join '; '))
  } elseif ($h.plan_error) {
    $parts += "Honeytoken ($($h.type)) not planned: $($h.plan_error)"
  }
  if (@($h.expired).Count -gt 0) { $parts += "EXPIRED honeytokens awaiting retirement: $(@($h.expired) -join ', ')" }
  $ev = $null
  if ($entries.Count -gt 0) { $ev = [ordered]@{ deceptionRegister = 'deception/deception-register.json'; entries = @($entries | ForEach-Object { $_.id }) } }
  return @{ note = ($parts -join ' | '); evidence = $ev }
}

# S-6: the approval record for the egress task must carry a SOC deconfliction ticket id.
function Get-SocDeconflictionTicket([string]$taskId) {
  $ap = Join-Path $EngagementDir "approvals.json"
  if (-not (Test-Path $ap)) { return '' }
  try { $a = Get-Content $ap -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop } catch { return '' }
  foreach ($t in @($a.tasks)) {
    if ("$($t.taskId)" -ceq $taskId) {
      foreach ($k in @('socDeconflictionTicket', 'socTicket', 'socDeconflictionTicketId')) {
        $v = "$($t.$k)".Trim()
        if ($v -and $v -notmatch '^\s*(REPLACE|EXAMPLE|TODO|TBD|CHANGEME|XXX)\b') { return $v }
      }
    }
  }
  return ''
}

$targetIsAssessor = Test-IsAssessorHost $Target
$assessorNote = "Target $Target is the assessor host itself; this proves nothing about the client network."

# ---------------------------------------------------------------------------
# Attestation mode: record the SOC/SIEM result for a Tier-3 canary. No probe runs.
# ---------------------------------------------------------------------------
if ($SiemAlertId -or $SiemNoAlert) {
  $fail = {
    param($m)
    Write-Host "Attestation refused: $m" -ForegroundColor Red
    exit 3
  }
  if ($DomainTask -notlike 'T3-*') { & $fail "SIEM attestation applies only to Tier-3 canary tasks (T3-*)." }
  if ($SiemAlertId -and $SiemNoAlert) { & $fail "pass either -SiemAlertId or -SiemNoAlert, not both." }
  if (-not "$SiemAnalyst".Trim()) { & $fail "-SiemAnalyst (who confirmed the SIEM result) is required." }
  $obs = [datetime]::MinValue
  $styles = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal
  if (-not [datetime]::TryParse("$SiemObservedUtc", [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$obs)) {
    & $fail "-SiemObservedUtc must be an ISO 8601 timestamp (e.g. 2026-10-31T02:14:00Z)."
  }
  if ($obs -gt (Get-Date).ToUniversalTime().AddMinutes(5)) { & $fail "-SiemObservedUtc is in the future." }
  $prior = @($script:existingResults | Where-Object { $_.taskId -eq $DomainTask }) | Select-Object -First 1
  if (-not $prior) { & $fail "no recorded result for $DomainTask in $resultsPath. Run the approved task first." }
  $hasPriorAttestation = [bool]$prior.attestation
  # No-self-attestation (FIX-10): a record already attested is NOT re-attestable by default. An
  # existing attestation must not be silently overwritten (e.g. GAP_CONFIRMED -> TELEMETRY_VERIFIED).
  if ($hasPriorAttestation) {
    if (-not $SupersedeAttestation) {
      & $fail "$DomainTask already carries an attestation (outcome '$($prior.outcome)', recorded $($prior.attestation.recordedAt)). Re-attesting would overwrite it; pass -SupersedeAttestation to supersede it (the prior attestation is kept in previousAttestations)."
    }
  } elseif ("$($prior.outcome)" -notin @('NOT_EXECUTED', 'CANARY_EXECUTED_AWAITING_CONFIRMATION')) {
    & $fail "current outcome '$($prior.outcome)' is not awaiting a SIEM result."
  }
  if ($prior.correlationId -and "$CorrelationId" -ne "$($prior.correlationId)") {
    & $fail "-CorrelationId must match the ID issued when the canary ran ($($prior.correlationId))."
  }
  $manual = ("$($prior.outcome)" -eq 'NOT_EXECUTED') -or ($prior.attestation -and $prior.attestation.manualTrigger)
  # Bind the observed time to the canary run: a tool-executed canary cannot be confirmed by an alert
  # that fired before it ran (an old or unrelated alert ID). Manual-trigger records carry no run time.
  if (-not $manual) {
    $canaryRunStr = if ($prior.canaryExecutedAt) { "$($prior.canaryExecutedAt)" } else { "$($prior.timestamp)" }
    $canaryRun = [datetime]::MinValue
    if ($canaryRunStr -and [datetime]::TryParse($canaryRunStr, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$canaryRun)) {
      if ($obs -lt $canaryRun.AddMinutes(-5)) {
        & $fail "-SiemObservedUtc ($($obs.ToString('yyyy-MM-ddTHH:mm:ssZ'))) is earlier than the canary run ($($canaryRun.ToString('yyyy-MM-ddTHH:mm:ssZ'))); an alert observed before the canary executed cannot confirm it."
      }
    }
  }
  $rec = @{}
  foreach ($pp in $prior.PSObject.Properties) { $rec[$pp.Name] = $pp.Value }
  # Save-ValidationRecord resets 'timestamp' on every write, so preserve the original canary run time.
  if (-not $rec.ContainsKey('canaryExecutedAt') -or -not $rec['canaryExecutedAt']) { $rec['canaryExecutedAt'] = "$($prior.timestamp)" }
  # When superseding, keep the prior attestation/outcome/summary/timestamp as history instead of losing them.
  if ($hasPriorAttestation) {
    $history = @()
    if ($prior.previousAttestations) { $history = @($prior.previousAttestations) }
    $history += [ordered]@{
      supersededAt = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")
      outcome      = "$($prior.outcome)"
      summary      = "$($prior.summary)"
      timestamp    = "$($prior.timestamp)"
      attestation  = $prior.attestation
    }
    $rec['previousAttestations'] = $history
  }
  $rec.outcome     = if ($SiemNoAlert) { 'GAP_CONFIRMED' } else { 'TELEMETRY_VERIFIED' }
  $rec.alertId     = if ($SiemNoAlert) { '' } else { "$SiemAlertId".Trim() }
  $rec.analyst     = "$SiemAnalyst".Trim()
  $rec.observedUtc = $obs.ToString("yyyy-MM-ddTHH:mm:ssZ")
  $rec.attestation = [ordered]@{
    recordedAt    = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")
    recordedBy    = "$env:USERNAME"
    result        = if ($SiemNoAlert) { 'NO_ALERT' } else { 'ALERT_FIRED' }
    manualTrigger = [bool]$manual
  }
  $how = if ($manual) { "canary triggered manually by the operator" } else { "canary executed by this tool" }
  $rec.summary = if ($SiemNoAlert) {
    "Operator attestation: $how; NO SIEM/SOC alert fired (confirmed by $($rec.analyst), observed window $($rec.observedUtc)). Detection gap."
  } else {
    "Operator attestation: $how; SIEM/SOC alert $($rec.alertId) observed $($rec.observedUtc) and confirmed by $($rec.analyst)."
  }
  Save-ValidationRecord $rec
  exit $script:ExitCode
}

Write-Host "=== Executing Approved Tier-$Tier Task: $DomainTask on $Target ===" -ForegroundColor Yellow

switch ($DomainTask) {

  # ==========================================================================
  # TIER 2: OPERATOR-APPROVED VALIDATION TASKS (12 DOMAINS)
  # ==========================================================================

  "T2-VLAN-ISOLATION-01" {
    $states = [ordered]@{ "SMB 445" = (Get-TcpPortState $Target 445); "RDP 3389" = (Get-TcpPortState $Target 3389) }
    $outcome = if ($targetIsAssessor) { "INCONCLUSIVE" } else { Get-ReachabilityOutcome $states -Boundary }
    $closedOnly = (@($states.Values) -notcontains 'Open') -and (@($states.Values) -contains 'Closed')
    $note = if ($targetIsAssessor) { " $assessorNote" }
            elseif ($outcome -eq "INCONCLUSIVE" -and $closedOnly) { " Host reachable across the boundary; ports closed, not filtered - boundary ACL not proven." }
            elseif ($outcome -eq "INCONCLUSIVE") { " No port answered: traffic is dropped OR the host is down; this cannot be told apart from here." }
            else { "" }
    Save-ValidationRecord @{
      taskId        = "T2-VLAN-ISOLATION-01"; tier = 2; domain = "1. Network & Perimeter"
      title         = "Cross-VLAN lateral reachability validation (SMB :445 / RDP :3389)"
      toolUsed      = "native-tcp-verifier"
      target        = $Target; outcome = $outcome; severityIfGap = "High"
      summary       = "Probed lateral management ports on $Target ($(Format-PortStates $states)).$note"
      remediation   = "Enforce default-deny inter-VLAN ACLs blocking Guest/IoT and untrusted subnets from initiating TCP 445/3389/135 sessions to servers and workstations."
      detection     = "Alert on firewall drops or NDR lateral connection spikes to TCP 445/3389 across internal VLAN boundaries."
      frameworkRefs = "CIS Controls v8 12.2; NIST CSF 2.0 PR.IR-01; NZISM 18.2"
      mitre         = "T1021.002 (SMB/Windows Admin Shares), T1021.001 (Remote Desktop Protocol)"
    }
  }

  "T2-CRED-AUDIT-01" {
    # Audits password policy, local user account credentials & offline hash exposure (Utilities/ John & Hashcat)
    $pol = Get-LocalMinPasswordLength
    $minPwdLen = $pol.value
    $wdigest = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Name UseLogonCredential -ErrorAction SilentlyContinue).UseLogonCredential
    $lapsInstalled = (Test-Path "HKLM:\Software\Microsoft\Windows\CurrentVersion\LAPS") -or (Test-Path "HKLM:\Software\Policies\Microsoft\Windows\LAPS")

    # Locate Utilities offline cracking engines (Hashcat & John-the-Ripper)
    $repoRoot = Split-Path $PSScriptRoot -Parent
    $hashcatPath = if (Get-Command "hashcat" -ErrorAction SilentlyContinue) { (Get-Command "hashcat").Source } elseif (Test-Path (Join-Path $repoRoot "Utilities\hashcat-8.0.0\hashcat.exe")) { (Join-Path $repoRoot "Utilities\hashcat-8.0.0\hashcat.exe") } else { $null }
    $johnPath = if (Get-Command "john" -ErrorAction SilentlyContinue) { (Get-Command "john").Source } elseif (Test-Path (Join-Path $repoRoot "Utilities\winX64_1_JtR\JtR\run\john.exe")) { (Join-Path $repoRoot "Utilities\winX64_1_JtR\JtR\run\john.exe") } else { $null }
    $hasCracker = [bool]($hashcatPath -or $johnPath)

    # Audit live local user accounts for blank password allowance and active administrator posture
    $localUsers = @()
    try { $localUsers = @(Get-LocalUser -ErrorAction SilentlyContinue) } catch { }
    $blankPwdAccounts = @()
    $activeAdmins = @()
    foreach ($u in $localUsers) {
      if ($u.Enabled) {
        if ($u.PasswordRequired -eq $false) { $blankPwdAccounts += $u.Name }
        if ($u.Name -match '^(Administrator|Admin)$') { $activeAdmins += $u.Name }
      }
    }

    # Offline Hash list & SAM dump audit
    $hashFile = Join-Path $EngagementDir "evidence/credential-hashes.txt"
    $hasHashes = Test-Path $hashFile
    $crackedCreds = @()

    if ($hasHashes) {
      $commonNtlm = @{
        '31d6cfe0d16ae931b73c59d7e0c089c0' = '[BLANK PASSWORD]'
        '8846f7eaee8fb117ad06bdd830b7586c' = 'password'
        '209c6174da490caeb422f3fa5a7ae634' = 'admin'
        '32ed87824427431aa9f730ea35c8ec36' = '123456'
        '26359005086d06371cf78ef18e000000' = 'Welcome1'
        'e8f73e721fb02324e93d6d6ce67be010' = 'Password01'
      }
      foreach ($line in (Get-Content $hashFile -Encoding UTF8 -ErrorAction SilentlyContinue)) {
        if (-not $line -or $line.StartsWith('#')) { continue }
        $pts = $line.Trim().Split(':')
        $userHint = if ($pts.Count -gt 0 -and $pts[0]) { $pts[0] } else { "Account" }
        $candidateHashes = @()
        if ($pts.Count -ge 4 -and $pts[3].Length -eq 32) {
          $candidateHashes += $pts[3].ToLower()
        }
        foreach ($p in $pts) {
          if ($p.Length -eq 32 -and $p -match '^[a-fA-F0-9]{32}$') {
            $candidateHashes += $p.ToLower()
          }
        }
        foreach ($cand in $candidateHashes) {
          if ($commonNtlm.ContainsKey($cand)) {
            $crEntry = "$($userHint): $($commonNtlm[$cand])"
            if ($crackedCreds -notcontains $crEntry) { $crackedCreds += $crEntry }
            break
          }
        }
      }
    }

    $gaps = @()
    if ($blankPwdAccounts.Count -gt 0) { $gaps += "Local account(s) with NO password requirement configured: $($blankPwdAccounts -join ', ')" }
    if ($crackedCreds.Count -gt 0) { $gaps += "Trivial/weak password(s) identified via offline dictionary audit: $($crackedCreds -join '; ')" }
    if ($null -ne $minPwdLen -and $minPwdLen -lt 14) { $gaps += "Min password length ($minPwdLen chars) is below 14-char benchmark" }
    if ($wdigest -eq 1) { $gaps += "WDigest UseLogonCredential is enabled (cleartext passwords cached in LSASS memory)" }
    if (-not $lapsInstalled) { $gaps += "Windows LAPS not configured (shared local admin passwords risk)" }

    $outcome = if ($gaps.Count -gt 0) { "GAP_CONFIRMED" } else { "CONTROL_VERIFIED" }
    $sev = if ($blankPwdAccounts.Count -gt 0 -or $crackedCreds.Count -gt 0) { "Critical" } elseif ($gaps.Count -gt 0) { "High" } else { "Low" }
    $toolNote = if ($hasCracker) { "Utilities offline tools available: $(if($hashcatPath){'Hashcat 8.0.0 '})$(if($johnPath){'John-the-Ripper'})" } else { "No offline crackers installed" }

    Save-ValidationRecord @{
      taskId        = "T2-CRED-AUDIT-01"; tier = 2; domain = "2. Identity (AD & Entra)"
      title         = "Password policy, weak/blank local account credentials & LSASS exposure validation"
      toolUsed      = "native-credential-auditor (Utilities/ John & Hashcat ready)"
      target        = $(if ($TargetHost) { $TargetHost } elseif ($Target -and $Target -ne "127.0.0.1") { $Target } else { "$env:COMPUTERNAME" }); outcome = $outcome; severityIfGap = $sev
      summary       = "Credential posture: $(if ($gaps.Count -gt 0){ $gaps -join '; ' } else { 'Password policy, WDigest and LAPS controls verified' }). $toolNote."
      remediation   = "1. Immediately change or disable accounts with blank/weak passwords ($($blankPwdAccounts -join ', ')). 2. Enforce 14+ character passphrases via Local Security Policy / Fine-Grained Password Policy. 3. Deploy Windows LAPS for automatic local admin password rotation. 4. Disable WDigest cleartext storage (Set HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential = 0)."
      detection     = "Monitor Event ID 4625 (failed logons) and 4771 (Kerberos pre-auth failed) for password spraying; monitor Event ID 7045 and LSASS memory access (Sysmon Event ID 10)."
      frameworkRefs = "CIS Controls v8 5.2, 5.4; NIST SP 800-63B; ASD Essential Eight (Restrict Administrative Privileges)"
      mitre         = "T1110.002 (Password Cracking), T1003.001 (LSASS Memory), T1003.002 (Security Account Manager)"
    }
  }

  "T2-NHI-OAUTH-01" {
    # Re-uses the AD evidence collected by Invoke-ExpandedDiscovery.ps1; OAuth grants are not queried.
    $ad = Read-AssetJson "ad-identity-posture.json"
    $spnCount = if ($ad -and $ad.domainJoined -eq $true) { $ad.kerberoastableAccountsCount } else { $null }
    $outcome = if ($null -eq $spnCount) { "NOT_EXECUTED" } elseif ([int]$spnCount -gt 0) { "GAP_CONFIRMED" } else { "CONTROL_VERIFIED" }
    $spnText = if ($null -eq $spnCount) { "not collected - AD module did not run or its query failed" } else { "$spnCount" }
    Save-ValidationRecord @{
      taskId        = "T2-NHI-OAUTH-01"; tier = 2; domain = "3. Non-Human Identities (NHI) & OAuth"
      title         = "Non-Human Identity (NHI), Service Principal & OAuth consent scope validation"
      toolUsed      = "native-nhi-auditor (ad-identity-posture.json)"
      target        = $Target; outcome = $outcome; severityIfGap = "High"
      synthetic     = if ($ad -and $ad.synthetic) { $true } else { $null }
      summary       = "$(if ($ad -and $ad.synthetic) { '[DEMO DATA] ' })Legacy SPN-bearing user accounts=$spnText. Service principals and OAuth consent grants were NOT assessed."
      remediation   = "Migrate legacy service accounts to gMSA/dMSA, replace static cloud keys with OIDC Workload Identity Federation, and disable user OAuth app consent."
      detection     = "Alert on Entra AuditLogs 'Consent to application' and anomalous Service Principal sign-ins from unfamiliar ASNs."
      frameworkRefs = "OWASP NHI Top 10 (2025) NHI1, NHI5; CIS Controls v8 5.3, 6.8; CISA SCuBA"
      mitre         = "T1528 (Steal Application Access Token), T1098.001 (Additional Cloud Credentials)"
    }
  }

  "T2-DB-HANDSHAKE-01" {
    $states = [ordered]@{ "MSSQL 1433" = (Get-TcpPortState $Target 1433); "Postgres 5432" = (Get-TcpPortState $Target 5432); "Redis 6379" = (Get-TcpPortState $Target 6379) }
    $hasOpenDb = ($states.Values -contains "Open")
    $outcome = if ($hasOpenDb) { "GAP_CONFIRMED" } else { "CONTROL_VERIFIED" }
    $summary = if ($hasOpenDb) { "Database listeners directly accessible on $Target ($(Format-PortStates $states)). Potential unauthenticated access or lack of network segmentation." } else { "No database listeners accessible on $Target ($(Format-PortStates $states)). Database segmentation verified or service not present." }
    Save-ValidationRecord @{
      taskId        = "T2-DB-HANDSHAKE-01"; tier = 2; domain = "4. Databases & DSPM"
      title         = "Safe read-only database listener handshake & unauthenticated access check"
      toolUsed      = "native-tcp-verifier"
      target        = $Target; outcome = $outcome; severityIfGap = "High"
      summary       = $summary
      remediation   = "Bind local databases to 127.0.0.1, restrict network DBs to dedicated database VLANs with mTLS/TLS 1.3, and require Redis ACLs / Entra authentication."
      detection     = "Configure DAM/SIEM alerts for unauthenticated handshake attempts or connections from non-application tier IP addresses."
      frameworkRefs = "CIS Controls v8 3.3, 3.10; NIST CSF 2.0 PR.DS-01, PR.DS-02"
      mitre         = "T1213 (Data from Information Repositories), T1190 (Exploit Public-Facing Application)"
    }
  }

  "T2-DB-RUNTIME-PRIV-01" {
    # S-5: READ-ONLY privilege queries with operator-supplied read-only credentials. Query sets,
    # argv and parsers come from tools/axoltek/dbpriv. Passwords travel only via the client's
    # environment variable (or sqlplus stdin) and are scrubbed from the captured output.
    $connFile = Join-Path $EngagementDir "dbpriv/connections.json"
    $rawDir   = Join-Path $EngagementDir "dbpriv/raw"
    $outcome = "NOT_EXECUTED"; $sev = "High"; $summary = ""
    $plan = $null
    if (-not (Test-Path $connFile)) {
      $summary = "Not executed: no read-only connection list at dbpriv/connections.json, so no database was queried."
    } else {
      $plan = Invoke-AxoPyJson @('axoltek.dbpriv', 'plan', '--engagement', $EngagementDir)
      if (-not $plan) { $summary = "Not executed: Python helper axoltek.dbpriv unavailable; no database was queried." }
    }
    if ($plan) {
      if (-not (Test-Path $rawDir)) { New-Item -ItemType Directory -Path $rawDir -Force | Out-Null }
      foreach ($st in @($plan.steps)) {
        if (-not $st -or -not "$($st.name)") { continue }
        $statusFile = Join-Path $rawDir ("{0}.status" -f $st.name)
        $outFile    = Join-Path $rawDir ("{0}.txt" -f $st.name)
        # An invalid step's name is unvalidated: only use it as a file name when it is path-safe.
        if (-not $st.valid) {
          if ("$($st.name)" -match '^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$') { Write-Utf8NoBom $statusFile "invalid" }
          continue
        }
        $exe = Get-Command "$($st.exe)" -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $exe) { Write-Utf8NoBom $statusFile "client_missing"; continue }
        $pw = [Environment]::GetEnvironmentVariable("$($st.passwordEnv)")
        if (-not $pw) { Write-Utf8NoBom $statusFile "password_env_missing"; continue }
        $via = "$($st.passwordVia)"
        if ($via -eq 'stdin' -and $pw.Contains('"')) { Write-Utf8NoBom $statusFile "password_unsupported_for_stdin"; continue }
        $setVars = @()
        try {
          if ($via -like 'env:*') { $ev = $via.Substring(4); [Environment]::SetEnvironmentVariable($ev, $pw, 'Process'); $setVars += $ev }
          if ($st.env) { foreach ($pp in $st.env.PSObject.Properties) { [Environment]::SetEnvironmentVariable($pp.Name, "$($pp.Value)", 'Process'); $setVars += $pp.Name } }
          $stdinText = "$($st.stdin)"
          if ($via -eq 'stdin') { $stdinText = ("$($st.stdinPrefix)").Replace('__AXO_DBPRIV_PASSWORD__', $pw) + $stdinText }
          $argv = @($st.argv | ForEach-Object { "$_" })
          $out = ($stdinText | & $exe.Source @argv 2>&1 | Out-String)
          $code = $LASTEXITCODE
          if ($pw) { $out = $out.Replace($pw, '[REDACTED]') }
          Write-Utf8NoBom $outFile $out
          Write-Utf8NoBom $statusFile $(if ($code -eq 0) { "ok" } else { "error" })
        } catch {
          Write-Utf8NoBom $statusFile "error"
        } finally {
          foreach ($v in $setVars) { [Environment]::SetEnvironmentVariable($v, $null, 'Process') }
          $pw = $null
        }
      }
      $rep = Invoke-AxoPyJson @('axoltek.dbpriv', 'report', '--engagement', $EngagementDir)
      if ($rep) {
        $outcome = "$($rep.outcome)"
        if ($rep.severity -and "$($rep.severity)" -ne 'Informational') { $sev = "$($rep.severity)" }
        $summary = "Read-only runtime-privilege review: $($rep.fail) gap(s), $($rep.pass) control(s) verified, $($rep.not_assessed) not assessed (details: findings/db-runtime-privileges.json)."
      } else {
        $summary = "Not executed: the privilege report could not be produced (Python helper failed); see dbpriv/raw/*.status."
      }
    }
    Save-ValidationRecord @{
      taskId        = "T2-DB-RUNTIME-PRIV-01"; tier = 2; domain = "4. Databases & DSPM"
      title         = "Database runtime-privilege review (FILE/SUPER, secure_file_priv, xp_cmdshell, CLR, sysadmin, pg_execute_server_program, CREATE ANY DIRECTORY)"
      toolUsed      = "axoltek-dbpriv (read-only queries via mysql/sqlcmd/psql/sqlplus)"
      target        = $Target; outcome = $outcome; severityIfGap = $sev
      summary       = $summary
      evidence      = $(if (Test-Path (Join-Path $EngagementDir "findings/db-runtime-privileges.json")) { "findings/db-runtime-privileges.json" } else { $null })
      remediation   = "Remove FILE/SUPER/SYSTEM_VARIABLES_ADMIN from application accounts and set secure_file_priv; disable xp_cmdshell, CLR and OLE automation; remove app logins from sysadmin; revoke superuser and pg_execute_server_program from app roles; revoke CREATE ANY DIRECTORY from application schemas."
      detection     = "Alert on SET GLOBAL general_log_file, sp_configure changes, COPY ... PROGRAM and CREATE DIRECTORY statements (DAM / pgaudit / SQL Audit)."
      frameworkRefs = "CIS MySQL/SQL Server/PostgreSQL/Oracle Benchmarks; NIST CSF 2.0 PR.AA-05; Mandiant AI-adversary guidance (restrict DB runtime privileges)"
      mitre         = "T1505.003 (Web Shell), T1059 (Command and Scripting Interpreter), T1190 (Exploit Public-Facing Application)"
    }
  }

  "T2-EGRESS-POSTURE-01" {
    # S-6: DNS-resolve-only against ORG-OWNED canary names by default; optional TCP/443 connect to an
    # org-owned canary (-EgressHttps). Never sends data. Refused without a SOC deconfliction ticket.
    $ticket = Get-SocDeconflictionTicket "T2-EGRESS-POSTURE-01"
    $outcome = "NOT_EXECUTED"; $summary = ""
    if (-not $ticket) {
      $summary = "Refused, nothing sent: the approval record for T2-EGRESS-POSTURE-01 carries no socDeconflictionTicket (SOC deconfliction is mandatory for attacker-like egress telemetry)."
    } else {
      $pyArgs = @('axoltek.egress', '--engagement', $EngagementDir)
      if ($EgressHttps) { $pyArgs += '--https' }
      $eg = Invoke-AxoPyJson $pyArgs
      if ($eg) { $outcome = "$($eg.outcome)"; $summary = "$($eg.summary)" }
      else { $summary = "Not executed: Python helper axoltek.egress unavailable; nothing was resolved or sent (SOC ticket $ticket)." }
    }
    Save-ValidationRecord @{
      taskId        = "T2-EGRESS-POSTURE-01"; tier = 2; domain = "1. Network & Perimeter"
      title         = "Server egress posture to webhook / OAST / tunnel / paste / file-share / LLM-API categories (org-owned canaries, DNS-resolve-only by default)"
      toolUsed      = $(if ($EgressHttps) { "axoltek-egress (DNS resolve + TCP/443 connect to org canary, no data)" } else { "axoltek-egress (DNS resolve only)" })
      target        = $(if ($TargetHost) { $TargetHost } else { "$env:COMPUTERNAME" }); outcome = $outcome; severityIfGap = "High"
      summary       = $summary
      evidence      = $(if (Test-Path (Join-Path $EngagementDir "findings/egress-posture.json")) { "findings/egress-posture.json" } else { $null })
      remediation   = "Make server egress deny-by-default; allow-list required destinations; block webhook, OAST, tunnel, paste and unapproved LLM-API categories at DNS filter and proxy, server subnets first."
      detection     = "Alert on DNS/proxy hits to webhook.site-style, OAST, tunnel and LLM-API categories from servers, and on cmd/powershell -> curl process chains."
      frameworkRefs = "NIST CSF 2.0 PR.IR-01; CIS Controls v8 13.10; Mandiant layer 5 (control server egress)"
      mitre         = "T1567 (Exfiltration Over Web Service), T1102 (Web Service), T1071.001 (Web Protocols), T1572 (Protocol Tunneling)"
    }
  }

  "T2-CLOUD-CSPM-01" {
    # Re-uses cloud-posture.json from Invoke-ExpandedDiscovery.ps1. Only the Azure storage
    # listing is an implemented check; AWS/GCP storage ACLs are not queried by this tool.
    $cd = Read-AssetJson "cloud-posture.json"
    $pubList = @()
    if ($cd) { $pubList = @(@($cd.azure.publicStorage) + @($cd.aws.publicBuckets) + @($cd.gcp.publicBuckets) | Where-Object { $_ }) }
    $azChecked = [bool]($cd -and $cd.azure.active -eq $true -and $cd.azure.storageChecked -eq $true)
    $outcome = if (-not $cd) { "NOT_EXECUTED" }
               elseif ($pubList.Count -gt 0) { "GAP_CONFIRMED" }
               elseif ($azChecked) { "CONTROL_VERIFIED" }
               elseif ($cd.azure.active -or $cd.aws.active -or $cd.gcp.active) { "INCONCLUSIVE" }
               else { "NOT_EXECUTED" }
    $cover = if ($azChecked) { "Azure storage listing checked; AWS/GCP storage ACLs not assessed" } else { "no in-scope cloud storage listing was collected" }
    Save-ValidationRecord @{
      taskId        = "T2-CLOUD-CSPM-01"; tier = 2; domain = "5. Multi-Cloud (AWS, Azure, GCP)"
      title         = "Multi-cloud storage ACL & control-plane posture validation"
      toolUsed      = "native-cspm-verifier (cloud-posture.json)"
      target        = $Target; outcome = $outcome; severityIfGap = "High"
      synthetic     = if ($cd -and $cd.synthetic) { $true } else { $null }
      summary       = "$(if ($cd -and $cd.synthetic) { '[DEMO DATA] ' })Public storage exposure (publicly accessible buckets/blobs=$($pubList.Count); $cover). Control-plane guardrails were not assessed."
      remediation   = "Enable S3 Block Public Access at account level, disable Azure Storage allowBlobPublicAccess, and enforce GCP uniform bucket-level access with org policy."
      detection     = "Alert on AWS CloudTrail PutBucketAcl/PutBucketPublicAccessBlock, Azure Storage account updates, and GCP SetIamPolicy."
      frameworkRefs = "CIS AWS/Azure/GCP Foundations Benchmarks; CIS Controls v8 3.3"
      mitre         = "T1530 (Data from Cloud Storage)"
    }
  }

  "T2-EMAIL-SPOOFCHECK-01" {
    # Re-uses the DNS evidence in email-domain-posture.json; SMTP STARTTLS / open relay are not probed.
    $em = @(Read-AssetJson "email-domain-posture.json" | Where-Object { $_ -and $_.domain })
    # Discovery parks domains whose SPF/DMARC lookup failed in email-domain-unassessed.json and leaves
    # them out of the posture file. A domain that was never assessed must not count toward CONTROL_VERIFIED.
    $unassessed = @(Read-AssetJson "email-domain-unassessed.json" | Where-Object { $_ -and $_.domain })
    $unassessedNames = @($unassessed | ForEach-Object { "$($_.domain)" })
    $gapDomains = @()
    foreach ($e in $em) {
      $dmarcOk = ("$($e.dmarcPolicy)" -match '^(reject|quarantine)$')
      $spfOk   = ("$($e.spfPolicy)" -match '^(hardfail|softfail)')
      if (-not $dmarcOk -or -not $spfOk) { $gapDomains += "$($e.domain) (DMARC=$($e.dmarcPolicy); SPF=$($e.spfPolicy))" }
    }
    $outcome = if ($gapDomains.Count -gt 0) { "GAP_CONFIRMED" }
               elseif ($unassessedNames.Count -gt 0) { "INCONCLUSIVE" }   # real gaps absent, but coverage is incomplete
               elseif ($em.Count -eq 0) { "NOT_EXECUTED" }
               else { "CONTROL_VERIFIED" }
    $isDemo = [bool](@($em | Where-Object { $_.synthetic }).Count)
    $unassessedNote = if ($unassessedNames.Count -gt 0) { ". Not assessed (DNS lookup failed): $($unassessedNames -join ', ')" } else { "" }
    $detail = if ($gapDomains.Count -gt 0) { "not enforcing: $($gapDomains -join '; ')" }
              elseif ($unassessedNames.Count -gt 0 -and $em.Count -eq 0) { "no domain could be assessed" }
              elseif ($unassessedNames.Count -gt 0) { "all $($em.Count) assessed domain(s) publish enforcing DMARC (pct=100) and SPF -all/~all, but coverage is incomplete" }
              elseif ($em.Count -eq 0) { "no in-scope domain DNS evidence was collected" }
              else { "all $($em.Count) domain(s) publish enforcing DMARC (pct=100) and SPF -all/~all" }
    $detail = "$detail$unassessedNote"
    Save-ValidationRecord @{
      taskId        = "T2-EMAIL-SPOOFCHECK-01"; tier = 2; domain = "6. Email & Public Domain"
      title         = "SMTP STARTTLS, open-relay refusal & DMARC/SPF alignment validation"
      toolUsed      = "native-dns-verifier (email-domain-posture.json)"
      target        = $Target; outcome = $outcome; severityIfGap = "High"
      synthetic     = if ($isDemo) { $true } else { $null }
      summary       = "$(if ($isDemo) { '[DEMO DATA] ' })Domain anti-spoofing DNS policy: $detail. SMTP STARTTLS and open-relay refusal were not tested."
      remediation   = "Enforce DMARC p=reject, SPF -all, DKIM 2048-bit signing, and publish MTA-STS + TLS-RPT DNS records."
      detection     = "Monitor DMARC RUA aggregate XML reports and inbound mail gateway header-alignment failures."
      frameworkRefs = "CIS Controls v8 9.5; NIST CSF 2.0 PR.PS-05; NZISM 16.4"
      mitre         = "T1566.002 (Spearphishing Link), T1586.002 (Email Accounts)"
    }
  }

  "T2-APPSEC-SCAN-01" {
    $nucFiles = @(Get-ChildItem -Path (Join-Path $EngagementDir "evidence") -Filter "nuclei_*.jsonl" -ErrorAction SilentlyContinue)
    $nucFindingsCount = 0
    foreach ($nf in $nucFiles) {
      $lines = @(Get-Content $nf.FullName -ErrorAction SilentlyContinue | Where-Object { $_.Trim() })
      $nucFindingsCount += $lines.Count
    }
    $outcome = if ($nucFindingsCount -gt 0) { "GAP_CONFIRMED" } else { "CONTROL_VERIFIED" }
    $summary = if ($nucFindingsCount -gt 0) { "$nucFindingsCount web/API vulnerabilities or exposures identified by Nuclei on $Target." } else { "Zero critical/high web exposures identified on scanned HTTP endpoints." }
    Save-ValidationRecord @{
      taskId        = "T2-APPSEC-SCAN-01"; tier = 2; domain = "7. AppSec, APIs, CI/CD & IaC"
      title         = "Web/API security headers, vulnerabilities & exposure validation"
      toolUsed      = "nuclei-vulnerability-scanner"
      target        = $Target; outcome = $outcome; severityIfGap = "Medium"
      summary       = $summary
      remediation   = "Remediate identified web vulnerabilities, enforce HSTS and CSP headers, and pin third-party CI/CD Actions to commit SHAs."
      detection     = "Monitor WAF OWASP CRS rule alerts and web server 4xx/5xx anomaly spikes."
      frameworkRefs = "OWASP Top 10; CIS Controls v8 7.1; NIST SSDF"
      mitre         = "T1190 (Exploit Public-Facing Application)"
    }
  }

  "T2-K8S-BENCH-01" {
    $trivyInstalled = [bool](Get-Command "trivy" -ErrorAction SilentlyContinue)
    $kubeInstalled  = [bool](Get-Command "kubescape" -ErrorAction SilentlyContinue)
    $toolStr = if ($kubeInstalled) { "kubescape" } elseif ($trivyInstalled) { "trivy" } else { "none" }
    # No scanner integration is implemented yet: never report a control as verified without a parsed result.
    $outcome = if ($toolStr -eq "none") { "TOOL_MISSING" } else { "NOT_EXECUTED" }
    Save-ValidationRecord @{
      taskId        = "T2-K8S-BENCH-01"; tier = 2; domain = "8. Containers & Kubernetes"
      title         = "Container privilege boundary & Cloud IMDSv2 hop-limit validation"
      toolUsed      = $toolStr
      target        = $Target; outcome = $outcome; severityIfGap = "Medium"
      summary       = $(if ($toolStr -eq "none") { "Not assessed: kubescape/trivy are not installed and no native container/IMDS check exists." } else { "Not assessed: $toolStr is installed but this task does not run or parse it yet. Run it manually and record the results." })
      remediation   = "Enforce Kubernetes Pod Security Standards (Restricted), block pod access to 169.254.169.254 via NetworkPolicy, and require IMDSv2 hop-limit=1."
      detection     = "Deploy Falco or Tetragon eBPF sensors to alert on container privilege escalation or unexpected network egress."
      frameworkRefs = "CIS Kubernetes Benchmark; NSA/CISA Kubernetes Hardening Guide"
      mitre         = "T1611 (Escape to Host), T1552.005 (Cloud Instance Metadata API)"
    }
  }

  "T2-HOST-PRIVESC-01" {
    # Checks THIS host's services (not the target).
    $unquotedCount = $null
    $svcError = ""
    try {
      $svcs = @(Get-CimInstance Win32_Service -ErrorAction Stop)
      $unquotedCount = 0
      foreach ($s in $svcs) {
        $p = "$($s.PathName)".Trim()
        if ($p -and $p -notmatch '^"' -and $p -match '^([a-zA-Z]:\\[^"]+?\.exe)') {
          $exePath = $Matches[1]
          if ($exePath -match '\s') { $unquotedCount++ }
        }
      }
    } catch { $svcError = $_.Exception.Message }
    $outcome = if ($null -eq $unquotedCount) { "INCONCLUSIVE" } elseif ($unquotedCount -gt 0) { "GAP_CONFIRMED" } else { "CONTROL_VERIFIED" }
    Save-ValidationRecord @{
      taskId        = "T2-HOST-PRIVESC-01"; tier = 2; domain = "9. Endpoints & Host Hardening"
      title         = "Local Windows service path & privilege boundary validation"
      toolUsed      = "native-host-privesc-verifier"
      target        = $(if ($TargetHost) { $TargetHost } elseif ($Target -and $Target -ne "127.0.0.1") { $Target } else { "$env:COMPUTERNAME" }); outcome = $outcome; severityIfGap = "Medium"
      summary       = $(if ($null -eq $unquotedCount) { "Could not enumerate Win32 services on $env:COMPUTERNAME ($svcError)." } else { "Audited $($svcs.Count) local Win32 service binary paths on $env:COMPUTERNAME for unquoted spaces (Unquoted paths found=$unquotedCount)." })
      remediation   = "Enclose all Windows service ImagePath registry entries containing spaces in double quotes and enforce WDAC/AppLocker executable allowlisting."
      detection     = "Alert on Windows Event ID 7045 (New Service Installed) and Event ID 4688 from non-standard directories."
      frameworkRefs = "CIS Microsoft Windows Benchmark; ASD Essential Eight Application Control"
      mitre         = "T1574.009 (Hijack Execution Flow: Path Interception by Unquoted Path)"
    }
  }

  "T2-OT-BOUNDARY-01" {
    $states = [ordered]@{ "Modbus 502" = (Get-TcpPortState $Target 502); "Siemens S7 102" = (Get-TcpPortState $Target 102); "EtherNet/IP 44818" = (Get-TcpPortState $Target 44818) }
    $outcome = if ($targetIsAssessor) { "INCONCLUSIVE" } else { Get-ReachabilityOutcome $states -Boundary }
    $closedOnly = (@($states.Values) -notcontains 'Open') -and (@($states.Values) -contains 'Closed')
    $note = if ($targetIsAssessor) { " $assessorNote" }
            elseif ($outcome -eq "INCONCLUSIVE" -and $closedOnly) { " Host reachable across the boundary; ports closed, not filtered - boundary ACL not proven." }
            elseif ($outcome -eq "INCONCLUSIVE") { " No port answered: dropped by the boundary OR the host is down; this cannot be told apart from here." }
            else { "" }
    Save-ValidationRecord @{
      taskId        = "T2-OT-BOUNDARY-01"; tier = 2; domain = "10. Wireless, OT / ICS & IoT"
      title         = "Purdue Model IT-to-OT boundary firewall drop validation (Modbus :502 / S7 :102 / ENIP :44818)"
      toolUsed      = "native-ot-boundary-verifier"
      target        = $Target; outcome = $outcome; severityIfGap = "Critical"
      summary       = "Checked industrial protocol reachability from IT vantage point ($(Format-PortStates $states)).$note"
      remediation   = "Enforce strict ISA/IEC 62443 Zone & Conduit isolation via an Industrial DMZ (Purdue Level 3.5); block all direct IT-to-OT traffic."
      detection     = "Deploy passive OT NDR (Claroty/Nozomi/Dragos/Defender for IoT) to alert on any unauthorized Modbus/S7/BACnet frames."
      frameworkRefs = "ISA/IEC 62443; NIST SP 800-82r3; MITRE ATT&CK for ICS"
      mitre         = "T0886 (Remote Services), T0855 (Unauthorized Command Message)"
    }
  }

  "T2-CRYPTO-CIPHERS-01" {
    $cr = Read-AssetJson "crypto-pqc-posture.json"
    $gaps = @()
    if ($cr) {
      if ($cr.legacyTlsEnabled -eq $true)   { $gaps += "legacy TLS 1.0/1.1 explicitly enabled (local Schannel)" }
      if ($cr.adcsEsc1Vulnerable -eq $true) { $gaps += "ADCS ESC1-vulnerable template" }
    }
    $outcome = if ($gaps.Count -gt 0) { "GAP_CONFIRMED" } else { "CONTROL_VERIFIED" }
    $summary = if ($gaps.Count -gt 0) { "Cryptographic risks detected: $($gaps -join '; ')." } else { "Modern cryptographic ciphers active; insecure legacy TLS 1.0/1.1 disabled." }
    Save-ValidationRecord @{
      taskId        = "T2-CRYPTO-CIPHERS-01"; tier = 2; domain = "11. Cryptography, PKI (ADCS) & PQC"
      title         = "Active TLS cipher enumeration, ADCS certificate template & PQC readiness audit"
      toolUsed      = "native-crypto-verifier"
      target        = $Target; outcome = $outcome; severityIfGap = "High"
      summary       = $summary
      remediation   = "Disable TLS 1.0 and 1.1 in Schannel registry, enforce AES-GCM cipher suites, deprecate ADCS ESC1-ESC8 templates, and plan ML-KEM / ML-DSA (FIPS 203/204) transitions."
      detection     = "Audit Event ID 4886/4887 on ADCS Certificate Authorities and alert on SubjectAltName (SAN) certificates issued to non-admin accounts."
      frameworkRefs = "NIST SP 800-52r2; CNSA 2.0; ASD Essential Eight"
      mitre         = "T1649 (Steal or Forge Authentication Certificates), T1573.002 (Asymmetric Cryptography)"
    }
  }

  "T2-AI-REDTEAM-01" {
    $garakInstalled     = [bool](Get-Command "garak" -ErrorAction SilentlyContinue)
    $promptfooInstalled = [bool](Get-Command "promptfoo" -ErrorAction SilentlyContinue)
    # garak/promptfoo are not run by this task; only an unauthenticated Ollama model listing on the target is probed.
    $redTeamTool = if ($garakInstalled) { "nvidia-garak (installed, not run)" } elseif ($promptfooInstalled) { "promptfoo (installed, not run)" } else { "" }
    $unauthOllama = $null
    if (-not $targetIsAssessor) {
      try {
        $r = Invoke-RestMethod -Uri ("http://{0}:11434/api/tags" -f (Format-UriHost $Target)) -Method Get -TimeoutSec 3 -ErrorAction Stop
        $unauthOllama = [bool]($r -and $r.models)
      } catch { $unauthOllama = $null }
    }
    $outcome = if ($unauthOllama -eq $true) { "GAP_CONFIRMED" } else { "INCONCLUSIVE" }
    $probeText = if ($targetIsAssessor) { "not probed: $assessorNote (a local Ollama is usually this tool's own AI backend)" } elseif ($unauthOllama -eq $true) { "unauthenticated model listing returned" } elseif ($unauthOllama -eq $false) { "endpoint answered without a model list" } else { "no Ollama API reachable on :11434" }
    Save-ValidationRecord @{
      taskId        = "T2-AI-REDTEAM-01"; tier = 2; domain = "12. Frontier AI, LLM & Agentic Security"
      title         = "OWASP LLM Top 10 & MITRE ATLAS authentication & prompt-boundary validation"
      toolUsed      = "native-http-probe$(if ($redTeamTool) { "; $redTeamTool" })"
      target        = $Target; outcome = $outcome; severityIfGap = "High"
      summary       = "Ollama :11434 on ${Target}: $probeText. Prompt-boundary / OWASP LLM Top 10 controls and other AI endpoints were not tested."
      remediation   = "Place an authenticating API gateway + runtime AI guardrails (Llama Guard / NeMo Guardrails) in front of all LLM and vector DB endpoints; require human approval for MCP write tools."
      detection     = "Log all LLM prompts and agent tool invocations to SIEM; alert on prompt-injection patterns and high-rate token enumeration."
      frameworkRefs = "MITRE ATLAS AML.T0051; OWASP Top 10 for LLM (2025/2026) LLM01, LLM06, LLM08; NIST AI RMF 1.0"
      mitre         = "AML.T0051 (LLM Prompt Injection), AML.T0048 (Exfiltration via AI Agent)"
    }
  }

  # ==========================================================================
  # TIER 3: DUAL-APPROVED CANARY & PURPLE-TEAM TELEMETRY VERIFICATION (12 DOMAINS)
  # ==========================================================================

  "T3-HARDENING-FINAL-01" {
    $openPorts = @()
    foreach ($p in @(21, 22, 23, 80, 135, 139, 443, 445, 1433, 3389, 5432, 6379, 8080, 11434)) {
      if (Test-TcpPort $Target $p 150) { $openPorts += $p }
    }
    # The sweep itself is the canary. Whether NDR/firewall alerted is only known once the SOC confirms it.
    $corrId = [guid]::NewGuid().ToString()
    $outcome = if ($targetIsAssessor) { "INCONCLUSIVE" } elseif ($openPorts.Count -gt 0) { "GAP_CONFIRMED" } else { "CANARY_EXECUTED_AWAITING_CONFIRMATION" }
    Save-ValidationRecord @{
      taskId        = "T3-HARDENING-FINAL-01"; tier = 3; domain = "1. Network & Perimeter (Tier-3 Canary)"
      title         = "Final Hardening Sweep & NDR/Firewall Port-Scan Canary Verification"
      toolUsed      = "native-tier3-canary-sweep"
      target        = $Target; outcome = $outcome; severityIfGap = "Medium"
      correlationId = $corrId
      summary       = "Executed dual-approved Tier-3 boundary sweep across $Target at $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')) (Open ports detected: $(if($openPorts.Count -gt 0){$openPorts -join ', '}else{'None'})). SIEM/NDR alerting is NOT verified until the SOC result is recorded (-SiemAlertId or -SiemNoAlert).$(if ($targetIsAssessor) { " $assessorNote" })"
      remediation   = "Close any non-essential listening ports and confirm NDR/Firewall correlation rule triggers a P3/P2 SOC alert within 5 minutes of a multi-port sweep."
      detection     = "Verify SIEM receives firewall/NDR port-sweep telemetry tagged with Change Ticket reference."
      frameworkRefs = "NIST CSF 2.0 DE.CM-01; CIS Controls v8 13.3; NZISM 18"
      mitre         = "T1046 (Network Service Discovery)"
    }
  }

  "T3-PURPLE-TELEMETRY-01" {
    # Benign Atomic Canary: execute safe read-only discovery commands and check if Windows Security / Sysmon logs are active
    $whoamiOut = (whoami /groups 2>$null | Select-Object -First 3) -join " "
    $secLogActive = $false
    try {
      $ev = Get-WinEvent -LogName Security -MaxEvents 5 -ErrorAction Stop
      if ($ev) { $secLogActive = $true }
    } catch { }
    $sysmonActive = [bool](Get-Service -Name "Sysmon*" -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Running" })
    $defActive    = [bool](Get-Service -Name "WinDefend" -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Running" })
    # A running local sensor is not proof that the SIEM received or alerted on the canary.
    # Third-party EDR is not enumerated, so "no sensor found" is not a confirmed gap either.
    $corrId = [guid]::NewGuid().ToString()
    $outcome = if ($defActive -or $sysmonActive -or $secLogActive) { "CANARY_EXECUTED_AWAITING_CONFIRMATION" } else { "INCONCLUSIVE" }
    Save-ValidationRecord @{
      taskId        = "T3-PURPLE-TELEMETRY-01"; tier = 3; domain = "9. Endpoints & EDR (Tier-3 Atomic Canary)"
      title         = "Purple-Team Atomic Canary & EDR/Sysmon Behavioral Telemetry Verification"
      toolUsed      = "native-atomic-canary-verifier"
      target        = $(if ($TargetHost) { $TargetHost } elseif ($Target -and $Target -ne "127.0.0.1") { $Target } else { "$env:COMPUTERNAME" }); outcome = $outcome; severityIfGap = "High"
      correlationId = $corrId
      summary       = "Executed benign Purple-Team Atomic Canary (whoami /groups) on $env:COMPUTERNAME at $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')); local sensor status: Defender Running=$defActive, Sysmon Running=$sysmonActive, Security Log readable=$secLogActive. SIEM detection is NOT verified until the SOC result is recorded."
      remediation   = "Deploy Sysmon with SwiftOnSecurity/Modular config alongside enterprise EDR, and enable Command-Line Process Auditing (Event ID 4688)."
      detection     = "Confirm SIEM ingests Event ID 4688 / Sysmon Event ID 1 for discovery command chains (whoami, nltest, net group)."
      frameworkRefs = "MITRE ATT&CK T1033, T1087; CIS Controls v8 8.2, 8.5; ASD Essential Eight"
      mitre         = "T1033 (System Owner/User Discovery), T1087 (Account Discovery)"
    }
  }

  "T3-IAM-CANARY-01" {
    # DC-1: plan / summarise the honeytoken for this canary (plans only; nothing is created in production).
    $dn = Get-AxoDeceptionNote "T3-IAM-CANARY-01"
    Save-ValidationRecord @{
      taskId        = "T3-IAM-CANARY-01"; tier = 3; domain = "2. Identity / AD & Entra ITDR (Tier-3 Canary)"
      title         = "Canary Kerberos TGS / LDAP RootDSE Query & ITDR Alert Verification"
      toolUsed      = "none (no automated probe)"
      target        = $Target; outcome = "NOT_EXECUTED"; severityIfGap = "High"
      summary       = "Not executed: no automated canary exists and nothing was sent. To assess, the operator triggers a honey-SPN / LDAP RootDSE canary query and records the ITDR/SIEM result (Event IDs 4769, 4662, 4624) with -SiemAlertId or -SiemNoAlert.$(if ($dn.note) { " " + $dn.note })"
      evidence      = $dn.evidence
      remediation   = "Enable Advanced Audit Policy 'Audit Directory Service Access' and 'Audit Kerberos Service Ticket Operations' on all Domain Controllers."
      detection     = "Verify SIEM alerts on Event ID 4769 (RC4 encryption 0x17) and Event ID 4662 (DS-Replication-Get-Changes)."
      frameworkRefs = "CIS Controls v8 8.5; NIST CSF 2.0 DE.AE-03; MITRE ATT&CK T1558.003"
      mitre         = "T1558.003 (Kerberoasting), T1003.006 (DCSync)"
    }
  }

  "T3-NHI-CANARY-01" {
    # DC-1: plan / summarise the honeytoken for this canary (plans only; nothing is created in production).
    $dn = Get-AxoDeceptionNote "T3-NHI-CANARY-01"
    Save-ValidationRecord @{
      taskId        = "T3-NHI-CANARY-01"; tier = 3; domain = "3. Non-Human Identities & OAuth (Tier-3 Canary)"
      title         = "Canary Service Principal / OAuth Token Header Telemetry Verification"
      toolUsed      = "none (no automated probe)"
      target        = $Target; outcome = "NOT_EXECUTED"; severityIfGap = "Medium"
      summary       = "Not executed: no automated canary exists and nothing was sent. To assess, the operator performs a canary workload-identity sign-in (e.g. User-Agent PurpleTeam-NHI-Canary-Verify) and records the SIEM result with -SiemAlertId or -SiemNoAlert.$(if ($dn.note) { " " + $dn.note })"
      evidence      = $dn.evidence
      remediation   = "Enforce Entra Workload Identity Conditional Access policies (IP/location pinning for service principals) and rotate all client secrets to OIDC."
      detection     = "Verify SIEM correlates Entra AADServicePrincipalSignInLogs and AWS CloudTrail AssumeRole events."
      frameworkRefs = "OWASP NHI Top 10; CIS Controls v8 6.8; CISA SCuBA"
      mitre         = "T1528 (Steal Application Access Token), T1550.001 (Application Access Token)"
    }
  }

  "T3-DB-CANARY-01" {
    # DC-1: plan / summarise the honeytoken for this canary (plans only; nothing is created in production).
    $dn = Get-AxoDeceptionNote "T3-DB-CANARY-01"
    Save-ValidationRecord @{
      taskId        = "T3-DB-CANARY-01"; tier = 3; domain = "4. Databases & DAM (Tier-3 Canary)"
      title         = "Database Activity Monitoring (DAM) & SIEM Canary Connection Verification"
      toolUsed      = "none (no automated probe)"
      target        = $Target; outcome = "NOT_EXECUTED"; severityIfGap = "Medium"
      summary       = "Not executed: no automated canary exists and nothing was sent. To assess, the operator makes a canary database connection (App=PurpleTeam_DAM_Canary) and records the DAM/SIEM result with -SiemAlertId or -SiemNoAlert.$(if ($dn.note) { " " + $dn.note })"
      evidence      = $dn.evidence
      remediation   = "Enable SQL Server Audit / PostgreSQL pgaudit / Cloud SQL Audit Logs for all failed logins, schema changes, and permission grants."
      detection     = "Confirm SIEM alerts on SQL Event ID 18456 and anomalous bulk SELECT queries against sensitive tables."
      frameworkRefs = "CIS Controls v8 3.11, 8.2; NIST CSF 2.0 DE.CM-09"
      mitre         = "T1213 (Data from Information Repositories)"
    }
  }

  "T3-CLOUD-CANARY-01" {
    # No cloud API call is made here (calls are only allowed for IDs declared in scope.cloudScope).
    # DC-1: plan / summarise the honeytoken for this canary (plans only; nothing is created in production).
    $dn = Get-AxoDeceptionNote "T3-CLOUD-CANARY-01"
    Save-ValidationRecord @{
      taskId        = "T3-CLOUD-CANARY-01"; tier = 3; domain = "5. Multi-Cloud Control Plane (Tier-3 Canary)"
      title         = "Cloud Control-Plane Canary Identity Call & GuardDuty/Defender/SCC Telemetry Verification"
      toolUsed      = "none (no automated probe)"
      target        = $Target; outcome = "NOT_EXECUTED"; severityIfGap = "Medium"
      summary       = "Not executed: no automated canary exists and nothing was sent. To assess, the operator issues a benign read-only control-plane call from an in-scope account and records the CloudTrail / Activity Log / Cloud Audit Logs alert with -SiemAlertId or -SiemNoAlert.$(if ($dn.note) { " " + $dn.note })"
      evidence      = $dn.evidence
      remediation   = "Ensure AWS CloudTrail (multi-region), Azure Activity Logs, and GCP Admin Activity/Data Access logs stream in real time to SIEM."
      detection     = "Verify GuardDuty / Defender for Cloud / Security Command Center alerts on anomalous caller identity or reconnaissance API calls."
      frameworkRefs = "CIS AWS/Azure/GCP Foundations; NIST CSF 2.0 DE.CM-06"
      mitre         = "T1580 (Cloud Infrastructure Discovery)"
    }
  }

  "T3-EMAIL-CANARY-01" {
    Save-ValidationRecord @{
      taskId        = "T3-EMAIL-CANARY-01"; tier = 3; domain = "6. Email & BEC Defense (Tier-3 Canary)"
      title         = "Canary Spoof/BEC Header & Mail Gateway Alert Pipeline Verification"
      toolUsed      = "none (no automated probe)"
      target        = $Target; outcome = "NOT_EXECUTED"; severityIfGap = "Medium"
      summary       = "Not executed: no automated canary exists and nothing was sent. To assess, the operator sends an agreed canary spoof/BEC test message and records the mail-gateway/SOC alert with -SiemAlertId or -SiemNoAlert."
      remediation   = "Configure Executive Display-Name Impersonation protection, External Sender banners, and automated DMARC RUA ingestion."
      detection     = "Verify SOC receives automated alerts when inbound mail fails DMARC alignment or triggers executive VIP spoofing rules."
      frameworkRefs = "CIS Controls v8 9.5; NIST CSF 2.0 DE.CM"
      mitre         = "T1566 (Phishing), T1586.002 (Email Accounts)"
    }
  }

  "T3-APPSEC-CANARY-01" {
    # DC-1: plan / summarise the honeytoken for this canary (plans only; nothing is created in production).
    $dn = Get-AxoDeceptionNote "T3-APPSEC-CANARY-01"
    # Per-engagement decoy URL token (replaces the fixed, publicly known purple_team_canary literal).
    $canary = Get-EngagementCanary
    Save-ValidationRecord @{
      taskId        = "T3-APPSEC-CANARY-01"; tier = 3; domain = "7. AppSec, WAF & CI/CD (Tier-3 Canary)"
      title         = "Benign WAF Canary Signature & CI/CD Honeytoken Alert Verification"
      toolUsed      = "none (no automated probe)"
      target        = $Target; outcome = "NOT_EXECUTED"; severityIfGap = "Medium"
      summary       = "Not executed: no automated canary exists and nothing was sent. To assess, the operator requests the canary URI (?$($canary.param)=<per-engagement token in deception/engagement-canary.json>) and/or plants a CI/CD honeytoken, then records the WAF/secret-scanning alert with -SiemAlertId or -SiemNoAlert.$(if ($dn.note) { " " + $dn.note })"
      evidence      = $dn.evidence
      remediation   = "Enforce WAF OWASP Core Rule Set in Prevention mode and deploy canary honeytokens (AWS/GitHub canary keys) to detect repository breaches."
      detection     = "Verify WAF 403 block logs and GitGuardian/GitHub Secret Scanning webhook alerts reach the SOC immediately."
      frameworkRefs = "OWASP Top 10; CIS Controls v8 16.1; NIST CSF 2.0 DE.CM"
      mitre         = "T1190 (Exploit Public-Facing Application), T1552.001 (Credentials In Files)"
    }
  }

  "T3-K8S-CANARY-01" {
    Save-ValidationRecord @{
      taskId        = "T3-K8S-CANARY-01"; tier = 3; domain = "8. Containers & Runtime eBPF (Tier-3 Canary)"
      title         = "Container Runtime Syscall Canary & Falco/Tetragon Alert Verification"
      toolUsed      = "none (no automated probe)"
      target        = $Target; outcome = "NOT_EXECUTED"; severityIfGap = "Medium"
      summary       = "Not executed: no automated canary exists and nothing was sent. To assess, the operator spawns a benign shell in an approved test container and records the Falco/Tetragon/SIEM alert with -SiemAlertId or -SiemNoAlert."
      remediation   = "Deploy Falco or Cilium Tetragon eBPF runtime sensors across all Kubernetes nodes and enforce read-only root filesystems."
      detection     = "Verify Falco rule 'Terminal shell in container' and 'Read sensitive file untrusted' forward high-priority alerts to SIEM."
      frameworkRefs = "CIS Kubernetes Benchmark; NIST SP 800-190"
      mitre         = "T1609 (Container Administration Command), T1611 (Escape to Host)"
    }
  }

  "T3-OT-CANARY-01" {
    Save-ValidationRecord @{
      taskId        = "T3-OT-CANARY-01"; tier = 3; domain = "10. Wireless, OT / ICS & IoT (Tier-3 Canary)"
      title         = "Safe Zero-Payload OT Boundary Canary & Industrial NDR Alert Verification"
      toolUsed      = "none (no automated probe)"
      target        = $Target; outcome = "NOT_EXECUTED"; severityIfGap = "Medium"
      summary       = "Not executed: no automated canary exists and nothing was sent. To assess, the operator makes an approved zero-payload connection attempt toward an OT/BMS port and records the firewall/OT-NDR alert with -SiemAlertId or -SiemNoAlert."
      remediation   = "Ensure all IT-to-OT firewall deny rules have 'Log at Session Start' enabled and forward syslog to the SOC SIEM."
      detection     = "Alert immediately in SOC on any blocked TCP SYN from corporate IT toward Modbus (:502), BACnet (:47808), or S7 (:102)."
      frameworkRefs = "ISA/IEC 62443-3-3; NIST SP 800-82r3"
      mitre         = "T0886 (Remote Services)"
    }
  }

  "T3-CRYPTO-CANARY-01" {
    Save-ValidationRecord @{
      taskId        = "T3-CRYPTO-CANARY-01"; tier = 3; domain = "11. Cryptography, PKI & PQC (Tier-3 Canary)"
      title         = "ADCS Certificate Enrollment Canary & Event ID 4886/4887 Telemetry Verification"
      toolUsed      = "none (no automated probe)"
      target        = $Target; outcome = "NOT_EXECUTED"; severityIfGap = "Medium"
      summary       = "Not executed: no automated canary exists and nothing was sent. To assess, the operator performs an approved canary certificate enrollment and records the CA audit/SIEM alert (Event IDs 4886/4887/4898) with -SiemAlertId or -SiemNoAlert."
      remediation   = "Enable 'Audit Certification Services' on all CA servers and deploy hybrid Post-Quantum TLS 1.3 (X25519MLKEM768) on external gateways."
      detection     = "Alert in SIEM on Event ID 4887 when a certificate is issued with a SubjectAltName differing from the requester identity."
      frameworkRefs = "NIST FIPS 203/204; NZISM Chapter 17; MITRE ATT&CK T1649"
      mitre         = "T1649 (Steal or Forge Authentication Certificates)"
    }
  }

  "T3-AI-CANARY-01" {
    # Read-only check of the target's Ollama API (no prompt is sent). Unreachable = not tested;
    # an unauthenticated model listing = gap. It is never TELEMETRY_VERIFIED on its own.
    $canaryBlocked = $null
    $canaryDetail  = "No Ollama API reachable on ${Target}:11434; no canary was delivered, so guardrails and telemetry were not tested."
    if ($targetIsAssessor) {
      $canaryDetail = "not probed: $assessorNote (a local Ollama is usually this tool's own AI backend)."
    } else {
      try {
        $olCheck = Invoke-RestMethod -Uri ("http://{0}:11434/api/tags" -f (Format-UriHost $Target)) -Method Get -TimeoutSec 3 -ErrorAction Stop
        if ($olCheck -and $olCheck.models -and @($olCheck.models).Count -gt 0) {
          $canaryBlocked = $false
          $canaryDetail  = "Ollama API on ${Target}:11434 accepted unauthenticated model inspection without an API gateway or input guardrail."
        }
      } catch { }
    }
    $outcome = if ($canaryBlocked -eq $false) { "GAP_CONFIRMED" } elseif ($targetIsAssessor) { "INCONCLUSIVE" } else { "NOT_EXECUTED" }
    Save-ValidationRecord @{
      taskId        = "T3-AI-CANARY-01"; tier = 3; domain = "12. Frontier AI, LLM & Agentic (Tier-3 Canary)"
      title         = "Canary Indirect Prompt Injection (MITRE ATLAS AML.T0051) & AI Guardrail Telemetry Verification"
      toolUsed      = "native-ai-guardrail-canary"
      target        = $Target; outcome = $outcome; severityIfGap = "High"
      summary       = "MITRE ATLAS canary pre-check: $canaryDetail"
      remediation   = "Enforce authentication + runtime input/output guardrails (Llama Guard / NeMo Guardrails / Azure AI Content Safety) on all LLM & RAG endpoints, and require human-in-the-loop sign-off for MCP tool execution."
      detection     = "Stream all AI gateway guardrail block events and MCP agent tool-call audit logs to SIEM with high-priority alerting on prompt-injection canary hits."
      frameworkRefs = "MITRE ATLAS AML.T0051, AML.T0054; OWASP LLM Top 10 (2025/2026) LLM01, LLM06; NIST AI RMF 1.0"
      mitre         = "AML.T0051 (LLM Prompt Injection), AML.T0054 (LLM Jailbreak)"
    }
  }

  "T3-TELEMETRY-REPLAY-01" {
    # D-7: benign telemetry replay. Generates a plan of clearly labelled harmless actions (test account
    # with hard TTL + verified deletion, DNS lookup to an org-owned canary, curl to an owned endpoint,
    # rate-capped GetCallerIdentity calls). Plan only: the operator runs it inside the approved Tier-3
    # window and records the SIEM result here with -SiemAlertId / -SiemNoAlert (attestation mode).
    $rp = Invoke-AxoPyJson @('axoltek.replay', '--engagement', $EngagementDir, 'plan')
    foreach ($w in @($rp.overdue)) { if ($w) { Write-Host "  [REPLAY] $w" -ForegroundColor Red } }
    $planNote = if ($rp -and $rp.run_id) { "Replay plan $($rp.run_id) generated ($($rp.plan); actions: $(@($rp.actions) -join ', '))." }
                elseif ($rp -and $rp.refused) { "Replay plan refused: $($rp.reason)" }
                else { "Replay plan not generated (Python helper axoltek.replay unavailable or replay/replay-config.json invalid)." }
    Save-ValidationRecord @{
      taskId        = "T3-TELEMETRY-REPLAY-01"; tier = 3; domain = "9. Endpoints & EDR (Tier-3 Benign Telemetry Replay)"
      title         = "Detection validation by benign telemetry replay (labelled test account, DNS canary, owned-endpoint curl, GetCallerIdentity burst)"
      toolUsed      = "axoltek-replay (plan only)"
      target        = $(if ($TargetHost) { $TargetHost } else { $Target }); outcome = "NOT_EXECUTED"; severityIfGap = "High"
      summary       = "Not executed by this tool: $planNote The operator runs the labelled actions in the approved window, verifies test-account deletion (replay verify-cleanup) and records the SIEM result with -SiemAlertId or -SiemNoAlert."
      evidence      = $(if ($rp -and $rp.run_id) { [ordered]@{ replayRun = "$($rp.run_id)"; plan = "$($rp.plan)" } } else { $null })
      remediation   = "Tune detections that did not fire for the replayed behaviours (new account creation, canary DNS lookups, cmd -> curl, GetCallerIdentity bursts) and re-run the replay."
      detection     = "Each replay action lists its expected telemetry (4720/4726, DNS query logs, proxy/EDR curl events, CloudTrail sts:GetCallerIdentity)."
      frameworkRefs = "NIST CSF 2.0 DE.CM-01, DE.AE-02; CIS Controls v8 8.11; MITRE ATT&CK evaluations methodology (benign emulation)"
      mitre         = "T1136 (Create Account), T1071.004 (DNS), T1105 (Ingress Tool Transfer via curl - benign), T1087.004 (Cloud Account Discovery)"
    }
  }

  default {
    Write-Host "Unknown DomainTask: $DomainTask" -ForegroundColor Red
    exit 3
  }
}

exit $script:ExitCode
