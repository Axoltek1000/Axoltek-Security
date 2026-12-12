# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors

<#
.SYNOPSIS
  Continuous Security Posture Validation & Baseline Comparison Engine.
  Compares a Baseline engagement folder against a Current engagement folder to track
  remediation progress, newly introduced exposures, asset/port drift, and maturity trends.

.DESCRIPTION
  Produces both a Markdown delta report (posture-delta.md) and an executive HTML
  delta report (posture-delta.html) inside CurrentDir/report/.

  Retest rules (audit 2026-10-30, DOM-12):
    - Findings are matched on check_id + asset_key (written by ConvertTo-Findings), not on titles that
      contain counts. Legacy findings without check_id fall back to the title with digits normalised.
    - VERIFIED_FIXED only when the SAME check re-ran on the SAME asset in the current run and passed
      (assets/correlation-coverage.json result "pass"). A baseline finding that simply did not reappear
      is NOT_RETESTED: the module may not have run, the host may be offline, or the check may have failed.
    - Analyst states false-positive / risk-accepted are listed separately and never count as open or fixed.
    - Maturity is read from report/maturity.json written by build-report.ps1 for each engagement, so this
      report and the posture report always show the same number (DOM-06). Nothing is recomputed here.
    - Synthetic demo findings are excluded unless that engagement is a demo; a demo maturity is never compared
      with a real one.
    - CurrentDir/scope.json reporting.credentialDisclosure (default "masked") applies here too (DOM-21): unless it
      is "full", account names and hostnames are tokenized with build-report's assets/report-mask-map.json, plus
      inventory hostnames and AD account lists from both engagements.
    - Every interpolated value is Markdown-escaped / HTML-encoded (SEC-30 / SEC-34); writes are atomic (CQ-09).
    - Finding lifecycle (roadmap R-1): unless -NoTriage, CurrentDir/lifecycle/triage.json is updated with
      `python -m axoltek.lifecycle.store update` (stdlib only; seeded from the baseline so first_seen carries
      over). Analyst states risk_accepted / false_positive recorded there count as closed by analyst, exactly
      like a finding's own status. A lifecycle section (states, MTTR, SLA compliance, overdue) is appended to the
      Markdown, HTML and JSON outputs. If Python is unavailable the comparison runs as before and says so.

.EXAMPLE
  ./Compare-Engagement.ps1 -BaselineDir ./engagements/2026-Q3 -CurrentDir ./engagements/2026-Q4
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)] [string]$BaselineDir,
  [Parameter(Mandatory)] [string]$CurrentDir,
  [string]$OutMd,
  [string]$OutHtml,
  [string]$OutJson,
  [switch]$NoTriage
)
$ErrorActionPreference = "Stop"

if (-not (Test-Path $BaselineDir)) { throw "Baseline directory not found: $BaselineDir" }
if (-not (Test-Path $CurrentDir))  { throw "Current directory not found: $CurrentDir" }

if (-not $OutMd)   { $OutMd   = Join-Path $CurrentDir "report/posture-delta.md" }
if (-not $OutHtml) { $OutHtml = Join-Path $CurrentDir "report/posture-delta.html" }
if (-not $OutJson) { $OutJson = Join-Path $CurrentDir "report/posture-delta.json" }

$notes = @()   # inputs that could not be read are reported, never silently dropped (CQ-10)

# Output glyphs built from code points so this script stays ASCII-only (parses identically on
# Windows PowerShell 5.1, which reads BOM-less files as ANSI, and on PowerShell 7).
$U_DASH = [string][char]0x2014
$U_CHECK = [string][char]0x2705
$U_WARN = [string][char]0x26A0 + [string][char]0xFE0F
$U_DOT = [string][char]0x00B7
$U_ARROW = [string][char]0x2192

function Parse-Finding($path) {
  $h = @{}; $cur = $null
  foreach ($line in (Get-Content $path -Encoding UTF8)) {
    if ($line -match '^\s*#') { continue }
    if ($line -match '^([a-zA-Z_]+):\s?(.*)$') {
      $cur = $Matches[1].ToLower()
      $h[$cur] = $Matches[2].Trim()
    } elseif ($cur -and $line.Trim()) {
      $h[$cur] = ($h[$cur] + " " + $line.Trim()).Trim()
    }
  }
  return $h
}

function Html-Encode($text) {
  if ($null -eq $text) { return "" }
  return [System.Net.WebUtility]::HtmlEncode("$text")
}

function Escape-Md($text) {
  if ($null -eq $text) { return "" }
  $t = "$text" -replace '[\r\n]+', ' '
  return ($t -replace '([\\`*_\[\]<>#|!~])', '\$1')
}

function Format-MdCode($text) {
  $t = ("$text" -replace '[\r\n]+', ' ') -replace '`', "'"
  return ('`' + ($t -replace '\|', '\|') + '`')
}

function Write-FileAtomic([string]$path, [string]$text) {
  $dir = Split-Path $path -Parent
  if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
  $full = [System.IO.Path]::GetFullPath($path)
  $tmp  = "$full.tmp-$PID"
  [System.IO.File]::WriteAllText($tmp, $text, (New-Object System.Text.UTF8Encoding($false)))
  if (Test-Path -LiteralPath $full) { [System.IO.File]::Replace($tmp, $full, [System.Management.Automation.Language.NullString]::Value) }
  else { [System.IO.File]::Move($tmp, $full) }
}

# Tolerant JSON array reader (CQ-14: a single object or an empty file are both handled)
function Read-JsonArray([string]$path, [string]$label) {
  if (-not (Test-Path $path)) { return @() }
  try {
    $r = Get-Content $path -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($null -eq $r) { return @() }
    return @($r | ForEach-Object { $_ })
  } catch { $script:notes += "$label could not be read ($($_.Exception.Message))."; return @() }
}

function Test-IsDemo($dir) {
  $sp = Join-Path $dir "scope.json"
  if (-not (Test-Path $sp)) { return $false }
  try { return ((Get-Content $sp -Raw -Encoding UTF8 | ConvertFrom-Json).demoMode -eq $true) } catch { return $false }
}

# Stable retest key: check + asset; legacy files use the title with numbers normalised (counts change on partial fixes)
function Get-FindingKey($f) {
  if ($f.check_id) { return ("{0}|{1}" -f "$($f.check_id)".Trim().ToLower(), "$($f.asset_key)".Trim().ToLower()) }
  return ("title:" + (("$($f.title)".ToLower() -replace '\d+', '#') -replace '\s+', ' ').Trim())
}

function Get-EngagementFindings($dir) {
  $fDir = Join-Path $dir "findings"
  $map = @{}
  $isDemo = Test-IsDemo $dir
  if (Test-Path $fDir) {
    Get-ChildItem $fDir -Filter "*.md" | Where-Object { $_.Name -ne "_TEMPLATE.md" } | ForEach-Object {
      $fName = $_.Name
      try {
        $f = Parse-Finding $_.FullName
        if ($f.title) {
          if ("$($f.synthetic)" -eq "true" -and -not $isDemo) { $script:notes += "Synthetic demo finding ignored in ${dir}: $fName"; return }
          $key = Get-FindingKey $f
          # Two legacy files can share a normalised title: keep both by suffixing (never drop a host - SEC-17)
          $k2 = $key; $n = 2
          while ($map.ContainsKey($k2)) { $k2 = "$key#$n"; $n++ }
          $map[$k2] = $f
        }
      } catch { $script:notes += "Finding file $fName in $dir could not be parsed ($($_.Exception.Message))." }
    }
  }
  return $map
}

function Get-EngagementInventory($dir) {
  $map = @{}
  foreach ($h in (Read-JsonArray (Join-Path $dir "assets/inventory.json") "Inventory of $dir")) { if ($h.ip) { $map["$($h.ip)"] = $h } }
  return $map
}

# Checks that were evaluated in a run and passed: "check|asset" (from ConvertTo-Findings correlation-coverage.json)
function Get-PassedChecks($dir) {
  $set = @{}
  foreach ($c in (Read-JsonArray (Join-Path $dir "assets/correlation-coverage.json") "Correlation coverage of $dir")) {
    if ("$($c.result)" -eq "pass" -and $c.check) {
      $set[("{0}|{1}" -f "$($c.check)".Trim().ToLower(), "$($c.assetKey)".Trim().ToLower())] = $true
    }
  }
  return $set
}

# Maturity is produced by build-report.ps1 (report/maturity.json); $null when not available.
# Returns @{ overall = [double] or $null; demo = [bool] }.
function Get-Maturity($dir) {
  $mp = Join-Path $dir "report/maturity.json"
  if (-not (Test-Path $mp)) { $script:notes += "No report/maturity.json in $dir (run build-report.ps1 first); maturity not compared."; return @{ overall = $null; demo = $false } }
  try {
    $m = Get-Content $mp -Raw -Encoding UTF8 | ConvertFrom-Json
    $ov = if ($null -eq $m.overall) { $null } else { [double]$m.overall }
    return @{ overall = $ov; demo = ($m.demo -eq $true) }
  } catch { $script:notes += "report/maturity.json in $dir could not be read ($($_.Exception.Message))."; return @{ overall = $null; demo = $false } }
}

$closedStatuses = @("false-positive", "false_positive", "risk-accepted", "risk_accepted")

# ---- Finding lifecycle (roadmap R-1): update and read CurrentDir/lifecycle/triage.json ----
# fingerprint = sha256(check_id|asset_key)[:16] over the same trimmed lower-case key Get-FindingKey builds;
# legacy title keys hash as "title:...|" (empty asset), matching axoltek/lifecycle/store.py.
$triageStates = @{}
$lifecycleMetrics = $null
$lifecycleNote = $null
function Get-FindingFingerprint($f) {
  $key = Get-FindingKey $f
  if (-not $f.check_id) { $key = "$key|" }
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try {
    $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($key))
    return (([BitConverter]::ToString($bytes)).Replace('-', '').ToLower()).Substring(0, 16)
  } finally { $sha.Dispose() }
}
if (-not $NoTriage) {
  $toolsDir = $PSScriptRoot
  $py = $null
  foreach ($cand in @('python', 'python3', 'py')) {
    $c = Get-Command $cand -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($c) {
      # try/catch: under ErrorActionPreference=Stop, Windows PowerShell 5.1 turns any stderr line of a
      # native command (e.g. the Microsoft Store python.exe stub) into a terminating error even with 2>$null.
      try {
        & $c.Source -c "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)" 2>$null
        if ($LASTEXITCODE -eq 0) { $py = $c.Source; break }
      } catch { continue }
    }
  }
  if ($py) {
    $oldPyPath = $env:PYTHONPATH
    try {
      $env:PYTHONPATH = $toolsDir
      $lcOut = & $py -m axoltek.lifecycle.store update $CurrentDir --baseline $BaselineDir 2>$null | Out-String
      if ($LASTEXITCODE -eq 0) {
        try { $lifecycleMetrics = ($lcOut | ConvertFrom-Json).metrics } catch { $lifecycleNote = "Lifecycle metrics could not be parsed." }
      } else { $lifecycleNote = "Lifecycle update failed (exit $LASTEXITCODE); triage.json not updated." }
    } catch {
      $lifecycleNote = "Lifecycle update failed ($($_.Exception.Message)); triage.json not updated."
    } finally { $env:PYTHONPATH = $oldPyPath }
  } else {
    $lifecycleNote = "Python 3.9+ not found; lifecycle/triage.json was not updated (comparison unaffected)."
  }
  $tp = Join-Path $CurrentDir "lifecycle/triage.json"
  if (Test-Path $tp) {
    try {
      $tj = Get-Content $tp -Raw -Encoding UTF8 | ConvertFrom-Json
      if ($tj.findings) { foreach ($pp in @($tj.findings.PSObject.Properties)) { $triageStates["$($pp.Name)"] = "$($pp.Value.state)" } }
    } catch { $lifecycleNote = "lifecycle/triage.json could not be read ($($_.Exception.Message))." }
  }
  if ($lifecycleNote) { $notes += $lifecycleNote }
}
function Test-TriageClosed($f) {
  if ($script:triageStates.Count -eq 0) { return $false }
  $fp = Get-FindingFingerprint $f
  return (@("risk_accepted", "false_positive") -contains $script:triageStates[$fp])
}

function Test-Closed($f) {
  if ($closedStatuses -contains "$($f.status)".ToLower()) { return $true }
  return (Test-TriageClosed $f)
}

$baseFindings = Get-EngagementFindings $BaselineDir
$currFindings = Get-EngagementFindings $CurrentDir
$currPassed   = Get-PassedChecks $CurrentDir

$baseInv = Get-EngagementInventory $BaselineDir
$currInv = Get-EngagementInventory $CurrentDir

$baseMatRec = Get-Maturity $BaselineDir
$currMatRec = Get-Maturity $CurrentDir
$baseMaturity = $baseMatRec.overall
$currMaturity = $currMatRec.overall
$baseMatText = if ($null -ne $baseMaturity) { "{0:N1} / 5.0" -f $baseMaturity } else { "n/a" }
$currMatText = if ($null -ne $currMaturity) { "{0:N1} / 5.0" -f $currMaturity } else { "n/a" }
# A demo maturity record is never compared with a real one
if ($baseMatRec.demo -ne $currMatRec.demo) {
  if ($baseMatRec.demo) { $baseMaturity = $null; $baseMatText = "n/a (demo)" }
  if ($currMatRec.demo) { $currMaturity = $null; $currMatText = "n/a (demo)" }
  $notes += "One engagement's report/maturity.json comes from a demo run and the other does not; maturity is not compared."
}
$deltaSign = if ($null -ne $baseMaturity -and $null -ne $currMaturity) {
  $deltaMaturity = [math]::Round($currMaturity - $baseMaturity, 1)
  if ($deltaMaturity -ge 0) { "+$deltaMaturity" } else { "$deltaMaturity" }
} else { "n/a" }

$resolvedFindings   = @()   # VERIFIED_FIXED: same check re-ran on the same asset and passed
$notRetested        = @()   # NOT_RETESTED: absent from the current run without a passing re-check
$newFindings        = @()   # NEW_EXPOSURE
$persistentFindings = @()   # STILL_OPEN
$closedByAnalyst    = @()   # FALSE_POSITIVE / RISK_ACCEPTED (current status)

foreach ($k in $baseFindings.Keys) {
  $bf = $baseFindings[$k]
  if (Test-Closed $bf) { continue }
  if ($currFindings.ContainsKey($k)) {
    $cf = $currFindings[$k]
    if (Test-Closed $cf) { $closedByAnalyst += ,$cf } else { $persistentFindings += ,$cf }
  } elseif ($bf.check_id -and $currPassed.ContainsKey(("{0}|{1}" -f "$($bf.check_id)".Trim().ToLower(), "$($bf.asset_key)".Trim().ToLower()))) {
    $resolvedFindings += ,$bf
  } else {
    $notRetested += ,$bf
  }
}
foreach ($k in $currFindings.Keys) {
  if (-not $baseFindings.ContainsKey($k)) {
    $cf = $currFindings[$k]
    if (Test-Closed $cf) { $closedByAnalyst += ,$cf } else { $newFindings += ,$cf }
  }
}
$baseOpen = @($baseFindings.Values | Where-Object { -not (Test-Closed $_) }).Count
$currOpen = @($currFindings.Values | Where-Object { -not (Test-Closed $_) }).Count

# Asset & Port Drift
$newHosts = @()
$removedHosts = @()
$portChanges = @()

foreach ($ip in $currInv.Keys) {
  if (-not $baseInv.ContainsKey($ip)) {
    $newHosts += ,$currInv[$ip]
  } else {
    $bPorts = @($baseInv[$ip].ports)
    $cPorts = @($currInv[$ip].ports)
    $opened = @($cPorts | Where-Object { $bPorts -notcontains $_ })
    $closed = @($bPorts | Where-Object { $cPorts -notcontains $_ })
    if ($opened.Count -gt 0 -or $closed.Count -gt 0) {
      $portChanges += [ordered]@{
        ip       = $ip
        hostname = $currInv[$ip].hostname
        opened   = $opened
        closed   = $closed
      }
    }
  }
}
foreach ($ip in $baseInv.Keys) {
  if (-not $currInv.ContainsKey($ip)) {
    $removedHosts += ,$baseInv[$ip]
  }
}

# ---- Identity masking (DOM-21) ------------------------------------------------
$disclosure = "masked"
try {
  $cs = Join-Path $CurrentDir "scope.json"
  if (Test-Path $cs) {
    $csObj = Get-Content $cs -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($csObj.reporting -and $csObj.reporting.credentialDisclosure) { $disclosure = "$($csObj.reporting.credentialDisclosure)" }
  }
} catch { $notes += "Current scope.json could not be read ($($_.Exception.Message)); identities are tokenized (masked default)." }
$maskIdentities = ($disclosure.ToLower() -ne "full")
$maskMap = [ordered]@{}
function Add-MaskValue([string]$value, [string]$prefix) {
  $v = "$value".Trim()
  if ($v.Length -lt 3 -or $script:maskMap.Contains($v)) { return }
  $n = @($script:maskMap.Values | Where-Object { $_ -like "$prefix-*" }).Count + 1
  $script:maskMap[$v] = ("{0}-{1:D2}" -f $prefix, $n)
}
# Same boundary regex as build-report's Protect-Text, so tokens match the posture report
function Protect-Text($text) {
  if (-not $script:maskIdentities -or $null -eq $text) { return $text }
  $t = "$text"
  foreach ($k in @($script:maskMap.Keys | Sort-Object { $_.Length } -Descending)) {
    $t = [regex]::Replace($t, ('(?<![A-Za-z0-9_.-])' + [regex]::Escape($k) + '(?![A-Za-z0-9_-])'), $script:maskMap[$k], 'IgnoreCase')
  }
  return $t
}
if ($maskIdentities) {
  # 1. The token map build-report wrote for the current engagement (value -> token)
  $mmPath = Join-Path $CurrentDir "assets/report-mask-map.json"
  if (Test-Path $mmPath) {
    try {
      $mm = Get-Content $mmPath -Raw -Encoding UTF8 | ConvertFrom-Json
      foreach ($pp in @($mm.PSObject.Properties)) { if ("$($pp.Name)".Trim().Length -ge 3) { $maskMap["$($pp.Name)".Trim()] = "$($pp.Value)" } }
    } catch { $notes += "assets/report-mask-map.json could not be read ($($_.Exception.Message)); fallback tokenization used." }
  } else {
    $notes += "No assets/report-mask-map.json in the current engagement (run build-report.ps1 first); fallback tokenization used, tokens may differ from the posture report."
  }
  # 2. Fallback / extension: inventory hostnames and AD account lists from both engagements
  foreach ($d in @($CurrentDir, $BaselineDir)) {
    $adp = Join-Path $d "assets/ad-identity-posture.json"
    if (Test-Path $adp) {
      try {
        $ad = Get-Content $adp -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($a in @(@($ad.kerberoastableAccounts) + @($ad.dormantAccounts) + @($ad.unconstrainedDelegation) + @($ad.passwordsNeverExpire) + @($ad.passwordsNeverExpireAccounts) + @($ad.missingLapsComputers))) {
          if ($a) { Add-MaskValue ("$a" -replace '^.*\\', '') "ACCT" }
        }
      } catch { $notes += "ad-identity-posture.json in $d could not be read for tokenization ($($_.Exception.Message))." }
    }
    foreach ($h in (Read-JsonArray (Join-Path $d "assets/inventory.json") "Inventory of $d")) { if ($h.hostname) { Add-MaskValue "$($h.hostname)" "HOST" } }
  }
}

$sb = New-Object System.Text.StringBuilder
function Add($t) { [void]$sb.AppendLine($t) }
function M($t) { Escape-Md (Protect-Text $t) }
function C($t) { Format-MdCode (Protect-Text $t) }

Add "# Continuous Security Posture Delta Report"
Add ""
Add "| Metric | Baseline ($(C $BaselineDir)) | Current ($(C $CurrentDir)) | Delta |"
Add "|---|---|---|---|"
Add "| **Estate Maturity Score (from build-report)** | $baseMatText | **$currMatText** | **$deltaSign** |"
Add "| **Open Findings** | $baseOpen | $currOpen | $($currOpen - $baseOpen) |"
Add "| **Verified Fixed (``VERIFIED_FIXED``)** | $($U_DASH) | **$($resolvedFindings.Count)** | $($U_CHECK) $($resolvedFindings.Count) re-tested and passed |"
Add "| **Not Re-tested (``NOT_RETESTED``)** | $($U_DASH) | **$($notRetested.Count)** | $($notRetested.Count) absent without a passing re-check |"
Add "| **Newly Introduced (``NEW_EXPOSURE``)** | $($U_DASH) | **$($newFindings.Count)** | $($U_WARN) $($newFindings.Count) new |"
Add "| **Persistent Open (``STILL_OPEN``)** | $($U_DASH) | **$($persistentFindings.Count)** | $($persistentFindings.Count) remaining |"
Add "| **False positive / risk accepted** | $($U_DASH) | $($closedByAnalyst.Count) | analyst decision |"
Add "| **Active Hosts in Inventory** | $($baseInv.Count) | $($currInv.Count) | +$($newHosts.Count) / -$($removedHosts.Count) |"
Add "| **Credential disclosure** | $($U_DASH) | $(C $disclosure) | $(if($maskIdentities){'account names and hostnames tokenized'}else{'full (not tokenized)'}) |"
Add ""
if ($notes.Count -gt 0) {
  Add "### Comparison completeness"
  Add ""
  foreach ($n in $notes) { Add "- $(M $n)" }
  Add ""
}
Add "---"
Add ""
Add "## 1. Verified Fixed Findings (``VERIFIED_FIXED``)"
Add ""
Add "_Only findings whose check re-ran on the same asset in the current run and passed._"
Add ""
if ($resolvedFindings.Count -gt 0) {
  foreach ($f in $resolvedFindings) {
    Add "- [x] **[$(M $f.severity)] $(M $f.title)** *(Previously $(M $f.id) on $(M $f.assets))*"
  }
} else {
  Add "_No baseline finding was re-tested and found fixed._"
}
Add ""
Add "## 2. Not Re-tested (``NOT_RETESTED``)"
Add ""
Add "_Absent from the current run, but the same check did not pass on the same asset (module not run, host offline, legacy finding without check_id, or check failed). Not counted as fixed._"
Add ""
if ($notRetested.Count -gt 0) {
  foreach ($f in $notRetested) {
    Add "- [ ] **[$(M $f.severity)] $(M $f.title)** *(Baseline $(M $f.id) on $(M $f.assets))*"
  }
} else {
  Add "_None._"
}
Add ""
Add "## 3. Newly Introduced Exposures (``NEW_EXPOSURE``)"
if ($newFindings.Count -gt 0) {
  foreach ($f in $newFindings) {
    Add "- [ ] **$(M $f.id) $($U_DOT) [$(M $f.severity)] $(M $f.title)** $($U_DASH) Affected: $(M $f.assets) $($U_DASH) Fix: $(M $f.remediation)"
  }
} else {
  Add "$($U_CHECK) _Zero new vulnerabilities or regressions introduced since baseline._"
}
Add ""
Add "## 4. Persistent Findings Requiring Action (``STILL_OPEN``)"
if ($persistentFindings.Count -gt 0) {
  foreach ($f in $persistentFindings) {
    Add "- [ ] **$(M $f.id) $($U_DOT) [$(M $f.severity)] $(M $f.title)** $($U_DASH) Owner: $(M $f.owner) $($U_DASH) Effort: $(M $f.effort)"
  }
} else {
  Add "_No baseline finding is still open in the current run._"
}
Add ""
if ($closedByAnalyst.Count -gt 0) {
  Add "## 5. Closed by analyst (``FALSE_POSITIVE`` / ``RISK_ACCEPTED``)"
  foreach ($f in $closedByAnalyst) {
    Add "- $(M $f.id) $($U_DOT) [$(M $f.severity)] $(M $f.title) $($U_DASH) **$(M $f.status)**"
  }
  Add ""
}
Add "## 6. Network Surface & Port Drift"
if ($newHosts.Count -eq 0 -and $removedHosts.Count -eq 0 -and $portChanges.Count -eq 0) {
  Add "_No host or TCP port drift detected between baseline and current runs._"
} else {
  foreach ($nh in $newHosts) {
    Add "- **NEW HOST:** $(C $nh.ip) ($(M $nh.hostname)) $($U_DASH) Class: $(M $nh.class) $($U_DASH) Ports: $(M (@($nh.ports) -join ', '))"
  }
  foreach ($rh in $removedHosts) {
    Add "- **REMOVED HOST:** $(C $rh.ip) ($(M $rh.hostname))"
  }
  foreach ($pc in $portChanges) {
    Add "- **PORT DRIFT on $(C $pc.ip) ($(M $pc.hostname)):** Opened=[$(M (@($pc.opened) -join ', '))] | Closed=[$(M (@($pc.closed) -join ', '))]"
  }
}

if ($lifecycleMetrics) {
  Add ""
  Add "## 7. Finding lifecycle (lifecycle/triage.json)"
  Add ""
  $bs = $lifecycleMetrics.by_state
  Add "| State | Count |"
  Add "|---|---|"
  foreach ($st in @('open', 'remediated_pending_retest', 'retest_failed', 'retest_passed', 'risk_accepted', 'false_positive')) {
    Add "| $st | $($bs.$st) |"
  }
  Add ""
  $mttrText = if ($null -ne $lifecycleMetrics.mttr_days) { "$($lifecycleMetrics.mttr_days) days" } else { "not measured (no retest-verified fix yet)" }
  $slaText = if ($null -ne $lifecycleMetrics.sla_compliance_pct) { "$($lifecycleMetrics.sla_compliance_pct)%" } else { "n/a" }
  Add "- **Mean time to verified fix (MTTR):** $mttrText"
  Add "- **Within remediation SLA:** $slaText"
  Add "- **Open past SLA:** $($lifecycleMetrics.overdue_count)"
  if ($null -ne $lifecycleMetrics.kev_exposure_window_hours_max) { Add "- **Longest open KEV exposure:** $($lifecycleMetrics.kev_exposure_window_hours_max) h" }
  Add ""
}

Write-FileAtomic $OutMd $sb.ToString()

# Write simple styled HTML version of the Delta Report (no scripts, no external loads; restrictive CSP)
$html = @"
<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Posture Delta Report</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<style>
  body{font-family:system-ui,-apple-system,sans-serif;background:#0D1014;color:#E7ECF3;max-width:960px;margin:0 auto;padding:40px 24px;line-height:1.6}
  .card{background:#151A21;border:1px solid #242C36;border-radius:12px;padding:22px;margin-bottom:22px}
  h1,h2{margin-top:0}
  .delta{font-size:28px;font-weight:700;color:#45C8D6;font-family:monospace}
  .good{color:#3FBE86} .warn{color:#F6923B}
  table{width:100%;border-collapse:collapse;margin-top:12px}
  th,td{text-align:left;padding:10px 12px;border-bottom:1px solid #242C36}
  th{color:#A9B4C2;font-size:12px;text-transform:uppercase;font-family:monospace}
</style>
</head>
<body>
  <div class="card">
    <h1>Continuous Security Posture Delta</h1>
    <p class="delta">Maturity: $(Html-Encode $baseMatText) $($U_ARROW) $(Html-Encode $currMatText) ($(Html-Encode $deltaSign))</p>
    <table>
      <tr><th>Metric</th><th>Baseline</th><th>Current</th><th>Status</th></tr>
      <tr><td>Open Findings</td><td>$(Html-Encode $baseOpen)</td><td>$(Html-Encode $currOpen)</td><td>Delta: $(Html-Encode ($currOpen - $baseOpen))</td></tr>
      <tr><td>Verified Fixed (re-tested and passed)</td><td>$($U_DASH)</td><td class="good">$(Html-Encode $resolvedFindings.Count)</td><td class="good">VERIFIED_FIXED</td></tr>
      <tr><td>Not Re-tested</td><td>$($U_DASH)</td><td>$(Html-Encode $notRetested.Count)</td><td>NOT_RETESTED</td></tr>
      <tr><td>New Exposures</td><td>$($U_DASH)</td><td class="warn">$(Html-Encode $newFindings.Count)</td><td class="warn">NEW_EXPOSURE</td></tr>
      <tr><td>Persistent Open</td><td>$($U_DASH)</td><td>$(Html-Encode $persistentFindings.Count)</td><td>STILL_OPEN</td></tr>
      <tr><td>False positive / risk accepted</td><td>$($U_DASH)</td><td>$(Html-Encode $closedByAnalyst.Count)</td><td>ANALYST</td></tr>
    </table>
    <p>Credential disclosure: $(Html-Encode $disclosure)$(if ($maskIdentities) { " (account names and hostnames tokenized)" })</p>
    $(if ($notes.Count -gt 0) { "<h2>Comparison completeness</h2><ul>" + (($notes | ForEach-Object { "<li>$(Html-Encode $_)</li>" }) -join "") + "</ul>" })
    $(if ($lifecycleMetrics) { "<h2>Finding lifecycle</h2><p>Open: $(Html-Encode $lifecycleMetrics.open) | Past SLA: $(Html-Encode $lifecycleMetrics.overdue_count) | Within SLA: $(Html-Encode $(if ($null -ne $lifecycleMetrics.sla_compliance_pct) { "$($lifecycleMetrics.sla_compliance_pct)%" } else { 'n/a' })) | MTTR: $(Html-Encode $(if ($null -ne $lifecycleMetrics.mttr_days) { "$($lifecycleMetrics.mttr_days) days" } else { 'not measured' }))</p>" })
  </div>
</body>
</html>
"@
Write-FileAtomic $OutHtml $html

# Emit structured JSON delta model (P6 / DOM-12)
$deltaObj = @{
  version = "1.0"
  baseline_dir = $BaselineDir
  current_dir = $CurrentDir
  summary = @{
    baseline_open_findings = $baseOpen
    current_open_findings = $currOpen
    net_finding_delta = ($currOpen - $baseOpen)
    verified_fixed_count = $resolvedFindings.Count
    not_retested_count = $notRetested.Count
    new_exposures_count = $newFindings.Count
    still_open_count = $persistentFindings.Count
    analyst_closed_count = $closedByAnalyst.Count
  }
  lifecycle = $lifecycleMetrics
  findings_delta = @{
    verified_fixed = $resolvedFindings
    not_retested = $notRetested
    new_exposures = $newFindings
    still_open = $persistentFindings
    analyst_closed = $closedByAnalyst
  }
}
$deltaJson = ConvertTo-Json $deltaObj -Depth 5
Write-FileAtomic $OutJson $deltaJson

Write-Host ("Posture Delta Markdown written: {0}" -f $OutMd) -ForegroundColor Green
Write-Host ("Posture Delta JSON written:     {0}" -f $OutJson) -ForegroundColor Green
Write-Host ("Posture Delta HTML written:     {0}" -f $OutHtml) -ForegroundColor Green
Write-Host ("  Maturity: {0} -> {1} ({2}) | Fixed={3} | NotRetested={4} | New={5} | Persistent={6}" -f `
  $baseMatText, $currMatText, $deltaSign, $resolvedFindings.Count, $notRetested.Count, $newFindings.Count, $persistentFindings.Count) -ForegroundColor Cyan
