# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
<#
.SYNOPSIS
  Offline regression harness for tools/build-report.ps1 (no Pester, no network, no scans).

.DESCRIPTION
  1. Copies examples/sample-engagement to a fresh directory under the system temp folder
     (never writes into the repository; the example folder is hashed before and after).
  2. Injects hostile records into the TEMP copy only:
       - F-9999: a finding whose title carries </script><img src=x onerror=alert(1)> and a raw
         <h1>, and whose description names a masked account and SSID from the sample data
       - a Tier-2 validation record whose title carries a newline / front-matter / Markdown
         heading injection plus a second </script><img ...> payload
       - F-9998: a finding stamped synthetic: true (demo data)
  3. Runs build-report.ps1 against the temp copy twice, in a child process of the same
     PowerShell edition: once normally and once with -DemoMode.
  4. Asserts:
       - posture-report.html contains exactly one </script> (the report's own inline script)
       - no raw <img src=x onerror / injected <h1> in the HTML; the payload is present encoded
       - the Markdown report has no injected heading / front-matter line and no raw HTML
       - a Content-Security-Policy meta tag with default-src 'none' is present
       - no external font / stylesheet / script URLs (Google Fonts, @import, <link href=http...>)
       - masked disclosure: sample account names, SSID and hostname never appear in clear text,
         and ACCT- / SSID- tokens do; the mask map stays out of report/
       - synthetic records are dropped (and noted) without -DemoMode, and kept under a
         "DEMO DATA - NOT AN ASSESSMENT" banner with -DemoMode
       - AI-Adversary Defence sections (roadmap Rep-1/2/4): advisories, readiness, trends, counter
         matrix and detection readiness render; a hostile advisory title is encoded in HTML and cannot
         inject a Markdown heading; javascript: URLs are dropped; the CSP sha256 equals the hash of the
         single inline script; a masked hostname used as a matched asset is tokenized; a synthetic
         ai-config-scan contract file never reaches a real report (only the -DemoMode one); the
         maturity radar renders with data; lifecycle/triage.json is written for the real run only
       - audience variants (Rep-3, -Variant all): written, script-free, CSP present, masked
       - adaptive defence (Wave 1, contract 3.6): with a synthetic swarm run (swarm.fixtures.make_demo_run)
         the full reports (posture HTML/Markdown, IT-admin variant) show the round-by-round timeline;
         the public audience variants (board, regulator, insurer) show only the short note, no timeline
       - Compare-Engagement.ps1 (R-1): updates lifecycle/triage.json and appends the lifecycle section
  5. Removes the temp directory (unless -KeepTemp).

  ConvertTo-Findings.ps1 is not run: the sample engagement ships its findings, inventory
  and positives, and build-report reads them directly.

  Exit code: 0 = every assertion passed; 1 = at least one assertion failed or the harness broke.
  Works on Windows PowerShell 5.1 and PowerShell 7+.

.PARAMETER KeepTemp  Keep the temp engagement copy for inspection (its path is printed).
.PARAMETER TempParent  Parent folder for the temp copy (default: the system temp folder). Must be outside the repo.

.EXAMPLE
  pwsh -NoProfile -File tools/tests/Test-ReportHarness.ps1
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools\tests\Test-ReportHarness.ps1
#>
[CmdletBinding()]
param(
  [switch]$KeepTemp,
  [string]$TempParent = ''
)
$ErrorActionPreference = 'Stop'

$repoRoot   = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$sampleDir  = Join-Path $repoRoot 'examples\sample-engagement'
$buildScript = Join-Path $repoRoot 'tools\build-report.ps1'
$hostExe    = (Get-Process -Id $PID).Path
$utf8NoBom  = New-Object System.Text.UTF8Encoding($false)

$script:failures = 0
$script:passes = 0
function Assert-True([bool]$condition, [string]$name, [string]$detail = '') {
  if ($condition) {
    $script:passes++
    Write-Host "  PASS  $name"
  } else {
    $script:failures++
    if ($detail) { Write-Host "  FAIL  $name -- $detail" -ForegroundColor Red }
    else { Write-Host "  FAIL  $name" -ForegroundColor Red }
  }
}

function Get-TreeFingerprint([string]$dir) {
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try {
    $lines = Get-ChildItem -LiteralPath $dir -Recurse -File | Sort-Object FullName | ForEach-Object {
      $bytes = [IO.File]::ReadAllBytes($_.FullName)
      $h = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '')
      "{0}|{1}" -f $_.FullName.Substring($dir.Length), $h
    }
    return ($lines -join "`n")
  } finally { $sha.Dispose() }
}

function Write-Utf8([string]$path, [string]$text) {
  [IO.File]::WriteAllText($path, $text, $utf8NoBom)
}

function Invoke-BuildReport([string]$engDir, [string[]]$extra) {
  $argList = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $buildScript, '-EngagementDir', $engDir) + $extra
  $out = & $hostExe @argList 2>&1 | Out-String
  return @{ ExitCode = $LASTEXITCODE; Output = $out }
}

function Get-Count([string]$text, [string]$pattern) {
  return [regex]::Matches($text, $pattern, 'IgnoreCase').Count
}

if (-not (Test-Path -LiteralPath $sampleDir)) { Write-Host "Sample engagement not found at $sampleDir" -ForegroundColor Red; exit 1 }
if (-not (Test-Path -LiteralPath $buildScript)) { Write-Host "build-report.ps1 not found at $buildScript" -ForegroundColor Red; exit 1 }

$tempParentDir = if ($TempParent) { $TempParent } else { [IO.Path]::GetTempPath() }
$tempRoot = Join-Path $tempParentDir ("report-harness-" + [guid]::NewGuid().ToString('N').Substring(0, 12))
$fullTemp = [IO.Path]::GetFullPath($tempRoot)
if ($fullTemp.StartsWith([IO.Path]::GetFullPath($repoRoot), [StringComparison]::OrdinalIgnoreCase)) {
  Write-Host "Refusing to use a temp directory inside the repository: $fullTemp" -ForegroundColor Red; exit 1
}

$engDir = Join-Path $tempRoot 'sample-engagement'
$fingerprintBefore = Get-TreeFingerprint $sampleDir

Write-Host "Report harness ($($PSVersionTable.PSEdition) $($PSVersionTable.PSVersion)) - temp copy: $engDir"
try {
  New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
  Copy-Item -LiteralPath $sampleDir -Destination $engDir -Recurse -Force

  # ---- Inject hostile records into the TEMP copy only --------------------------------
  $xssTitle = 'Harness XSS probe </script><img src=x onerror=alert(1)> <h1>INJECTED-H1</h1> end'
  $finding = @(
    'id:              F-9999'
    "title:           $xssTitle"
    'severity:        High'
    'cvss:            7.5'
    'workstream:      identity'
    'assets:          10.50.20.10'
    'status:          candidate'
    'description:     Harness probe naming the dormant account jdoe_contractor and the SSID OfficeWiFi.'
    '<h1>INJECTED-CONTINUATION-H1</h1> </script><script>alert(3)</script>'
    'evidence:        harness'
    'remediation:     None (harness record).'
    'owner:           Harness'
    'effort:          Low'
    ''
  ) -join "`n"
  Write-Utf8 (Join-Path $engDir 'findings\F-9999-harness-xss-probe.md') $finding

  $synthetic = @(
    'id:              F-9998'
    'title:           Harness synthetic demo finding SYNTH-MARKER-7731'
    'severity:        Medium'
    'workstream:      network'
    'status:          candidate'
    'synthetic:       true'
    'description:     Synthetic demo record used by the regression harness.'
    ''
  ) -join "`n"
  Write-Utf8 (Join-Path $engDir 'findings\F-9998-harness-synthetic.md') $synthetic

  $t23Path = Join-Path $engDir 'assets\tier23-validation-results.json'
  $t23 = New-Object System.Collections.ArrayList
  foreach ($r in @(Get-Content -LiteralPath $t23Path -Raw -Encoding UTF8 | ConvertFrom-Json)) { [void]$t23.Add($r) }
  $probe = [ordered]@{
    timestamp     = '2026-10-30T17:51:08+13:00'
    taskId        = 'T2-HARNESS-PROBE-01'
    tier          = 2
    domain        = '1. Network & Perimeter'
    title         = "Harness JSON probe`n---`nid: F-0666`nseverity: Critical`n# INJECTED-MD-HEADING`n</script><img src=x onerror=alert(2)>"
    toolUsed      = 'native-tcp-verifier'
    target        = '10.50.30.15'
    outcome       = 'CONTROL_VERIFIED'
    severityIfGap = 'Low'
    severity      = 'Low'
    summary       = "Line one`n## INJECTED-SUMMARY-HEADING`n<img src=x onerror=alert(4)>"
    details       = 'Harness record.'
    remediation   = 'None (harness record).'
    detection     = 'None (harness record).'
    frameworkRefs = 'n/a'
    frameworks    = 'n/a'
    mitre         = 'n/a'
  }
  [void]$t23.Add([pscustomobject]$probe)
  Write-Utf8 $t23Path (ConvertTo-Json -InputObject @($t23.ToArray()) -Depth 10)

  # AI-Adversary Defence contract files (shared contracts; all optional at read time)
  New-Item -ItemType Directory -Path (Join-Path $engDir 'intel') -Force | Out-Null
  $nowIso = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
  $advItem = [ordered]@{
    advisory_id = 'ADV-HARNESS-1'; source = 'CISA'; title = "Harness advisory </script><img src=x onerror=alert(8)>`n# INJECTED-ADV-HEADING"
    published = $nowIso; url = 'javascript:alert(9)'; cves = @('CVE-2026-11111'); products = @('Example Gateway')
    matched_assets = @('EXAMPLE-PC', '10.50.20.40'); kev = $true; due_by = '2026-11-01T00:00:00Z'; status = 'open'; verification = 'U'
  }
  $adv = [ordered]@{ generated_at = $nowIso; stale = $false; items = @($advItem) }
  Write-Utf8 (Join-Path $engDir 'intel\advisory-matches.json') (ConvertTo-Json -InputObject $adv -Depth 10)
  $kevItem = [ordered]@{ cve = 'CVE-2026-11111'; asset = '10.50.20.40'; product = 'Example Gateway'; kev_date_added = '2026-11-10T00:00:00Z'; sla_hours = 72; due_by = '2026-11-13T00:00:00Z'; state = 'open'; ticket_ref = $null }
  Write-Utf8 (Join-Path $engDir 'intel\kev-emergency.json') (ConvertTo-Json -InputObject ([ordered]@{ items = @($kevItem) }) -Depth 10)
  $cfgItem = [ordered]@{ path = 'DEMO-SYNTH-PATH-4242'; kind = 'mcp'; issue = 'Demo wildcard tools'; severity = 'Critical'; evidence = 'demo' }
  $synthCfg = [ordered]@{ synthetic = $true; mcpWildcardToolsDetected = $true; items = @($cfgItem) }
  Write-Utf8 (Join-Path $engDir 'findings\ai-config-scan.json') (ConvertTo-Json -InputObject $synthCfg -Depth 10)

  # Wave 1 adaptive defence: a synthetic swarm run (rule-based, fixed demo records, no network) in the TEMP copy.
  $py = $null
  foreach ($cand in @('python', 'python3', 'py')) {
    $c = Get-Command $cand -ErrorAction SilentlyContinue
    if ($c) { & $c.Source -c "import jinja2" 2>$null; if ($LASTEXITCODE -eq 0) { $py = $c.Source; break } }
  }
  $adaptiveSeeded = $false
  if ($py) {
    $oldPyPath = $env:PYTHONPATH
    try {
      $env:PYTHONPATH = (Join-Path $repoRoot 'tools')
      $seedOut = & $py -c "import sys; from axoltek.swarm.fixtures import make_demo_run; r = make_demo_run(sys.argv[1], 'basic'); sys.exit(0 if r.get('ok') else 1)" $engDir 2>&1 | Out-String
      $adaptiveSeeded = ($LASTEXITCODE -eq 0)
    } finally { $env:PYTHONPATH = $oldPyPath }
  }
  Assert-True $adaptiveSeeded 'synthetic adaptive defence run seeded (swarm.fixtures.make_demo_run)' "$seedOut"

  # ---- Run 1: normal build (synthetic records must be dropped) ------------------------
  Write-Host ""
  Write-Host "Run 1: build-report.ps1 -EngagementDir <temp>"
  $run1 = Invoke-BuildReport $engDir @()
  Assert-True ($run1.ExitCode -eq 0) 'build-report exits 0' ("exit $($run1.ExitCode): " + (($run1.Output.Trim() -split "`n" | Select-Object -Last 5) -join ' | '))

  $htmlPath = Join-Path $engDir 'report\posture-report.html'
  $mdPath   = Join-Path $engDir 'report\posture-report.md'
  $html = if (Test-Path -LiteralPath $htmlPath) { [IO.File]::ReadAllText($htmlPath) } else { '' }
  $md   = if (Test-Path -LiteralPath $mdPath) { [IO.File]::ReadAllText($mdPath) } else { '' }
  Assert-True ($html.Length -gt 0) 'posture-report.html written'
  Assert-True ($md.Length -gt 0) 'posture-report.md written'

  # Script-block breakout / HTML injection
  $closeCount = Get-Count $html '</script'
  Assert-True ($closeCount -eq 1) 'HTML has exactly one </script> tag' "found $closeCount"
  $openCount = Get-Count $html '<script'
  Assert-True ($openCount -eq 1) 'HTML has exactly one <script> tag' "found $openCount"
  Assert-True ((Get-Count $html '<img\s+src=x\s+onerror') -eq 0) 'no raw <img src=x onerror> in HTML'
  Assert-True ((Get-Count $html '<h1>INJECTED') -eq 0) 'no injected <h1> in HTML'
  Assert-True ((Get-Count $html '(&lt;|\\u003c)/script(&gt;|\\u003e)(&lt;|\\u003c)img src=x onerror=alert\(1\)') -ge 1) 'F-9999 title rendered HTML-encoded (payload reached the report)'

  # Markdown injection (newline / front matter / headings / raw HTML)
  $mdLines = $md -split "`r?`n"
  Assert-True (@($mdLines | Where-Object { $_ -match '^\s{0,3}#{1,6}\s*INJECTED' }).Count -eq 0) 'no injected Markdown heading line'
  Assert-True (@($mdLines | Where-Object { $_ -match '^\s*(id|severity):\s*(F-0666|Critical)\s*$' }).Count -eq 0) 'no injected front-matter key line in Markdown'
  Assert-True ((Get-Count $md '(?<!\\)<img src=x') -eq 0) 'no raw <img> HTML in Markdown'
  Assert-True ((Get-Count $md '(?<!\\)</script') -eq 0) 'no raw </script> in Markdown'
  Assert-True ((Get-Count $md '(?<!\\)<h1>') -eq 0) 'no raw <h1> in Markdown'
  Assert-True ((Get-Count $md 'Harness XSS probe') -ge 1) 'F-9999 appears in the Markdown report'
  Assert-True ((Get-Count $md 'Harness JSON probe') -ge 1) 'injected Tier-2 record appears in the Markdown report'
  Assert-True ((Get-Count $html 'Harness JSON probe') -ge 1) 'injected Tier-2 record appears in the HTML report'

  # CSP and no external resources
  $cspMatch = [regex]::Match($html, '<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]*)"', 'IgnoreCase')
  Assert-True $cspMatch.Success 'CSP meta tag present'
  if ($cspMatch.Success) {
    $csp = $cspMatch.Groups[1].Value
    Assert-True ($csp -match "default-src 'none'") "CSP has default-src 'none'" $csp
    Assert-True ($csp -match "script-src 'sha256-") 'CSP pins the inline script by hash' $csp
    Assert-True ($csp -notmatch 'https?:') 'CSP allows no remote origins' $csp
  }
  Assert-True ((Get-Count $html 'fonts\.(googleapis|gstatic)\.com') -eq 0) 'no Google Fonts URLs'
  Assert-True ((Get-Count $html '@import') -eq 0) 'no CSS @import'
  Assert-True ((Get-Count $html '@font-face[^}]*url\(\s*[''"]?(https?:)?//') -eq 0) 'no remote @font-face sources'
  Assert-True ((Get-Count $html '<link\b[^>]*\bhref\s*=\s*[''"]?(https?:)?//') -eq 0) 'no remote <link href> (stylesheets/fonts/preconnect)'
  Assert-True ((Get-Count $html '<script\b[^>]*\bsrc\s*=') -eq 0) 'no external <script src>'

  # Masked disclosure (sample scope: credentialDisclosure = values -> identities tokenized)
  foreach ($secret in @('jdoe_contractor', 'tstark_temp', 'OfficeWiFi', 'EXAMPLE-PC')) {
    Assert-True ((Get-Count $html ('(?<![A-Za-z0-9_])' + [regex]::Escape($secret) + '(?![A-Za-z0-9_])')) -eq 0) "masked: '$secret' absent from HTML"
    Assert-True ((Get-Count $md ('(?<![A-Za-z0-9_])' + [regex]::Escape($secret) + '(?![A-Za-z0-9_])')) -eq 0) "masked: '$secret' absent from Markdown"
  }
  Assert-True ((Get-Count $html 'ACCT-\d{2}') -ge 1) 'masked: ACCT-nn tokens present in HTML'
  Assert-True ((Get-Count $html 'SSID-\d{2}') -ge 1) 'masked: SSID-nn token present in HTML (injected description)'
  Assert-True (-not (Test-Path -LiteralPath (Join-Path $engDir 'report\report-mask-map.json'))) 'mask map is not written into report/'

  # The remediation plan is a shareable deliverable too: same masking, one hash-pinned script.
  $remPath = Join-Path $engDir 'report\remediation-report.html'
  $rem = if (Test-Path -LiteralPath $remPath) { [IO.File]::ReadAllText($remPath) } else { '' }
  Assert-True ($rem.Length -gt 0) 'remediation-report.html written'
  foreach ($secret in @('jdoe_contractor', 'tstark_temp', 'bwayne_consultant', 'msmith_former', 'svc_legacy_sql', 'OfficeWiFi', 'EXAMPLE-PC')) {
    Assert-True ((Get-Count $rem ('(?<![A-Za-z0-9_])' + [regex]::Escape($secret) + '(?![A-Za-z0-9_])')) -eq 0) "masked: '$secret' absent from remediation-report.html"
  }
  Assert-True ((Get-Count $rem '<script\b') -eq 1) 'remediation report has exactly one <script>'
  $remCsp = [regex]::Match($rem, "script-src 'sha256-([A-Za-z0-9+/=]+)'")
  $remScript = [regex]::Match($rem, '(?s)<script>(.*?)</script>')
  if ($remCsp.Success -and $remScript.Success) {
    # The browser hashes the script text after newline normalisation (CRLF -> LF).
    $bytes = [Text.Encoding]::UTF8.GetBytes(($remScript.Groups[1].Value -replace "`r`n", "`n"))
    $digest = [Convert]::ToBase64String([Security.Cryptography.SHA256]::Create().ComputeHash($bytes))
    Assert-True ($digest -eq $remCsp.Groups[1].Value) 'remediation report CSP hash matches its inline script' "csp=$($remCsp.Groups[1].Value) actual=$digest"
  } else {
    Assert-True $false 'remediation report CSP hash matches its inline script' 'CSP hash or inline script missing'
  }

  # Synthetic records without -DemoMode: dropped, noted, no demo banner
  Assert-True ((Get-Count $html 'SYNTH-MARKER-7731') -eq 0) 'synthetic finding dropped from HTML without -DemoMode'
  Assert-True ((Get-Count $md 'SYNTH-MARKER-7731') -eq 0) 'synthetic finding dropped from Markdown without -DemoMode'
  Assert-True ((Get-Count $html 'synthetic demo record\(s\) were excluded') -ge 1) 'HTML notes the excluded synthetic record'
  Assert-True ((Get-Count $html 'DEMO DATA - NOT AN ASSESSMENT') -eq 0) 'no DEMO banner on a non-demo build'

  # AI-Adversary Defence sections (Rep-1 / Rep-2 / Rep-4)
  foreach ($sid in @('advisories', 'ai-readiness', 'remediation-trends', 'ai-counter-matrix', 'detection-readiness')) {
    Assert-True ((Get-Count $html ('id="' + $sid + '"')) -eq 1) "AI section '$sid' rendered once"
  }
  Assert-True ((Get-Count $html '&lt;/script&gt;&lt;img src=x onerror=alert\(8\)&gt;') -ge 1) 'advisory title rendered HTML-encoded'
  Assert-True ((Get-Count $html 'onerror=alert\(8\)>') -eq 0) 'no raw advisory <img> payload in HTML'
  Assert-True ((Get-Count $html 'href="javascript:') -eq 0) 'javascript: advisory URL dropped'
  Assert-True (@($mdLines | Where-Object { $_ -match '^\s{0,3}#{1,6}\s*INJECTED-ADV' }).Count -eq 0) 'advisory title cannot inject a Markdown heading'
  Assert-True ((Get-Count $html 'unverified') -ge 1) 'unverified [U] advisory is labelled, not hidden'
  Assert-True (((Get-Count $html 'DEMO-SYNTH-PATH-4242') -eq 0) -and ((Get-Count $html 'wildcard MCP tool permissions detected') -eq 0)) 'synthetic ai-config-scan excluded from a real report'
  # Browsers normalise CRLF to LF before hashing an inline script (HTML input-stream preprocessing),
  # and Windows text-mode writes CRLF, so hash the LF-normalised text exactly as the browser does.
  $scriptMatch = [regex]::Match($html, '<script>(.*?)</script>', 'Singleline')
  $cspHash = [regex]::Match($html, "script-src 'sha256-([A-Za-z0-9+/=]+)'").Groups[1].Value
  if ($scriptMatch.Success) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $calc = [Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($scriptMatch.Groups[1].Value.Replace("`r`n", "`n")))) } finally { $sha.Dispose() }
    Assert-True ($calc -eq $cspHash) 'CSP sha256 equals the hash of the rendered inline script' "csp=$cspHash calc=$calc"
  } else { Assert-True $false 'inline script present for CSP hash check' }
  $radarIdx = $html.IndexOf('Maturity Radar')
  Assert-True (($radarIdx -gt 0) -and ($html.IndexOf('<polygon', $radarIdx) -gt $radarIdx)) 'maturity radar renders with data'
  Assert-True (Test-Path -LiteralPath (Join-Path $engDir 'lifecycle\triage.json')) 'lifecycle/triage.json written for a real build'
  # Adaptive defence in the FULL reports: the timeline is shown (contract 3.6)
  Assert-True ((Get-Count $html 'id="adaptive-defence"') -eq 1) 'adaptive defence section rendered once in the HTML report'
  Assert-True ((Get-Count $html 'class="adaptive-timeline"') -ge 1) 'adaptive defence timeline table in the full HTML report'
  Assert-True ((Get-Count $html 'Rule-based, no AI') -ge 1) 'adaptive defence section says rule-based, no AI'
  Assert-True ((Get-Count $md '(?m)^## Adaptive defence') -eq 1) 'adaptive defence section in the Markdown report'
  Assert-True ((Get-Count $md 'Round 1') -ge 1) 'adaptive defence rounds listed in the Markdown report'

  # ---- Run 1b: audience variants (Rep-3) ---------------------------------------------------
  Write-Host ""
  Write-Host "Run 1b: build-report.ps1 -EngagementDir <temp> -Variant all"
  $runV = Invoke-BuildReport $engDir @('-Variant', 'all')
  Assert-True ($runV.ExitCode -eq 0) 'build-report -Variant all exits 0' ("exit $($runV.ExitCode): " + (($runV.Output.Trim() -split "`n" | Select-Object -Last 5) -join ' | '))
  foreach ($vn in @('variant-board.html', 'variant-regulator.html', 'variant-insurer.html', 'variant-itadmin.html', 'variant-itadmin.md')) {
    $vp = Join-Path $engDir ('report\' + $vn)
    $vt = if (Test-Path -LiteralPath $vp) { [IO.File]::ReadAllText($vp) } else { '' }
    Assert-True ($vt.Length -gt 0) "variant written: $vn"
    Assert-True ((Get-Count $vt '<script') -eq 0) "variant has no script: $vn"
    Assert-True ((Get-Count $vt '<img src=x') -eq 0) "variant has no raw injected HTML: $vn"
    foreach ($secret in @('jdoe_contractor', 'EXAMPLE-PC')) {
      Assert-True ((Get-Count $vt ('(?<![A-Za-z0-9_])' + [regex]::Escape($secret) + '(?![A-Za-z0-9_])')) -eq 0) "variant masked: '$secret' absent from $vn"
    }
    if ($vn -like '*.html') { Assert-True ((Get-Count $vt "default-src 'none'") -eq 1) "variant carries a CSP: $vn" }
    if ($vn -match '^variant-(board|regulator|insurer)\.') {
      # Public audience versions: only the short note, never the blackboard timeline (contract 3.6)
      Assert-True ((Get-Count $vt 'adaptive-timeline') -eq 0) "public variant has no adaptive timeline: $vn"
      Assert-True ((Get-Count $vt 'Round 1') -eq 0) "public variant lists no adaptive rounds: $vn"
      Assert-True ((Get-Count $vt 'activity log is not included in this version') -eq 1) "public variant shows the adaptive defence note: $vn"
    } else {
      Assert-True ((Get-Count $vt 'Round 1') -ge 1) "full variant shows the adaptive defence timeline: $vn"
    }
  }

  # ---- Run 1c: Compare-Engagement lifecycle (R-1) --------------------------------------
  Write-Host ""
  Write-Host "Run 1c: Compare-Engagement.ps1 -BaselineDir <temp baseline> -CurrentDir <temp>"
  $baseDir = Join-Path $tempRoot 'baseline-engagement'
  Copy-Item -LiteralPath $sampleDir -Destination $baseDir -Recurse -Force
  $cmpScript = Join-Path $repoRoot 'tools\Compare-Engagement.ps1'
  $cmpOut = & $hostExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $cmpScript -BaselineDir $baseDir -CurrentDir $engDir 2>&1 | Out-String
  Assert-True ($LASTEXITCODE -eq 0) 'Compare-Engagement exits 0' (($cmpOut.Trim() -split "`n" | Select-Object -Last 3) -join ' | ')
  $deltaMd = Join-Path $engDir 'report\posture-delta.md'
  $dmd = if (Test-Path -LiteralPath $deltaMd) { [IO.File]::ReadAllText($deltaMd) } else { '' }
  Assert-True ((Get-Count $dmd 'Finding lifecycle \(lifecycle/triage.json\)') -eq 1) 'posture-delta.md carries the lifecycle section'
  Assert-True ((Get-Count $dmd 'VERIFIED_FIXED') -ge 1) 'posture-delta.md keeps its existing retest sections'

  # ---- Run 2: -DemoMode (synthetic records kept, bannered) ----------------------------
  Write-Host ""
  Write-Host "Run 2: build-report.ps1 -EngagementDir <temp> -DemoMode -Out <temp>/report/demo-report.md"
  $demoMd = Join-Path $engDir 'report\demo-report.md'
  $run2 = Invoke-BuildReport $engDir @('-DemoMode', '-Out', $demoMd)
  Assert-True ($run2.ExitCode -eq 0) 'build-report -DemoMode exits 0' ("exit $($run2.ExitCode): " + (($run2.Output.Trim() -split "`n" | Select-Object -Last 5) -join ' | '))
  $demoHtmlPath = [IO.Path]::ChangeExtension($demoMd, '.html')
  $dHtml = if (Test-Path -LiteralPath $demoHtmlPath) { [IO.File]::ReadAllText($demoHtmlPath) } else { '' }
  $dMd   = if (Test-Path -LiteralPath $demoMd) { [IO.File]::ReadAllText($demoMd) } else { '' }
  Assert-True ((Get-Count $dHtml 'DEMO DATA - NOT AN ASSESSMENT') -ge 1) 'demo HTML carries the DEMO DATA banner'
  Assert-True ((Get-Count $dHtml '<title>[^<]*\[DEMO DATA\]') -ge 1) 'demo HTML <title> is prefixed [DEMO DATA]'
  Assert-True ((Get-Count $dMd 'DEMO DATA - NOT AN ASSESSMENT') -ge 1) 'demo Markdown carries the DEMO DATA banner'
  Assert-True ((Get-Count $dHtml 'SYNTH-MARKER-7731') -ge 1) 'synthetic finding kept under -DemoMode'
  $dClose = Get-Count $dHtml '</script'
  Assert-True ($dClose -eq 1) 'demo HTML still has exactly one </script> tag' "found $dClose"
  Assert-True ((Get-Count $dHtml 'wildcard MCP tool permissions detected') -ge 1) 'synthetic ai-config-scan shown only under -DemoMode'
}
catch {
  $script:failures++
  Write-Host "  FAIL  harness error: $($_.Exception.Message)" -ForegroundColor Red
}
finally {
  if ($KeepTemp) {
    Write-Host "Temp copy kept at $tempRoot"
  } elseif (Test-Path -LiteralPath $tempRoot) {
    Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
  }
}

$fingerprintAfter = Get-TreeFingerprint $sampleDir
Assert-True ($fingerprintBefore -eq $fingerprintAfter) 'repository examples/sample-engagement left unchanged'
if (-not $KeepTemp) { Assert-True (-not (Test-Path -LiteralPath $tempRoot)) 'temp directory removed' }

Write-Host ""
if ($script:failures -eq 0) {
  Write-Host "RESULT: PASS ($($script:passes) assertions)" -ForegroundColor Green
  exit 0
}
Write-Host "RESULT: FAIL ($($script:failures) failed, $($script:passes) passed)" -ForegroundColor Red
exit 1
