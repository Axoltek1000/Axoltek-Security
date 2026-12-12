# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
<#
.SYNOPSIS
  Prove that the operator owns the public targets of an engagement (roadmap OWN, release blocker).

.DESCRIPTION
  The scope guard (runner/Invoke-SafeScan.ps1, runner/invoke-safescan.sh) refuses every PUBLIC target -
  a globally routable IPv4 address/CIDR, a name resolving to one, or a cloud account - unless
  <engagement>/ownership/ownership-verification.json holds a valid record for it: verified with the
  CURRENT scope.json ownership.token, at most 30 days old. Private/non-routable targets (RFC 1918,
  CGNAT, loopback, link-local, documentation/benchmark ranges, IPv6 ULA) never need proof, so home/LAN
  use stays zero-friction.

  Accepted proofs:
    - DNS TXT  "axoltek-verify=<token>"  on the domain or on _axoltek-verify.<domain>
      (covers the domain and all of its subdomains);
    - https://<host>/.well-known/axoltek-verify.txt (http:// fallback, no redirects) containing the
      token (covers that one host or IP);
    - IPv4 addresses and blocks: the same TXT record in the reverse zone of every /24 the block
      covers, e.g. _axoltek-verify.113.0.203.in-addr.arpa (only the address holder can publish it);
    - cloud accounts (scope.cloudAccounts): the account/tenant id your OWN read-only credentials see
      equals the declared id (-RecordCloud; -Observe runs a fixed read-only identity command).

  Actions:
    -NewToken     add ownership.token to scope.json if missing (text insert, nothing else changes)
    -Verify       check every public subject of the scope and cache the results
    -RecordCloud  record a cloud tenant/account match for -CloudTarget <provider>:<account id>
    (none)        show the cached records and whether they are still valid

  Only names and addresses listed in scope.json are ever queried or contacted. Python twin:
  python -m axoltek.ownership.verify (same cache format). This script never scans anything.

  -TxtResolver / -HttpFetcher accept script blocks so tests can run without any network
  (they only work when the script is invoked in-process with &).

.EXAMPLE
  pwsh tools/Test-Ownership.ps1 -ScopePath engagement/scope.json -NewToken
.EXAMPLE
  pwsh tools/Test-Ownership.ps1 -ScopePath engagement/scope.json -Verify
.EXAMPLE
  pwsh tools/Test-Ownership.ps1 -RecordCloud -CloudTarget aws:123456789012 -Observe -RecordedBy "Jane Doe"
#>
[CmdletBinding()]
param(
  [string]$ScopePath = "./engagement/scope.json",
  [string]$EngagementDir = "",
  [switch]$NewToken,
  [switch]$Verify,
  [switch]$RecordCloud,
  [string]$CloudTarget = "",
  [string]$ObservedAccountId = "",
  [switch]$Observe,
  [string]$RecordedBy = "",
  [switch]$NoWellKnown,
  [scriptblock]$TxtResolver = $null,
  [scriptblock]$HttpFetcher = $null
)
$ErrorActionPreference = 'Stop'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if (-not (Test-Path -LiteralPath $ScopePath)) { Write-Host "FAIL: scope not found at $ScopePath" -ForegroundColor Red; exit 1 }
$ScopePath = (Resolve-Path -LiteralPath $ScopePath).Path
if (-not $EngagementDir) { $EngagementDir = Split-Path $ScopePath -Parent }
$cacheDir = Join-Path $EngagementDir 'ownership'
$cachePath = Join-Path $cacheDir 'ownership-verification.json'

# ---- helpers -----------------------------------------------------------------
function Test-IpText([string]$s) { if ($s -notmatch '^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$') { return $false }; foreach ($o in $s.Split('.')) { if ([int]$o -gt 255) { return $false } }; return $true }
function Test-CidrText([string]$s) { if ($s -notmatch '^[0-9.]+/(\d|[12]\d|3[0-2])$') { return $false }; return (Test-IpText $s.Split('/')[0]) }
function Test-HostText([string]$s) { return ($s.Length -le 253 -and $s -match '^(?=.*[A-Za-z])[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?)*\.?$') }
function ConvertTo-IpNum([string]$ip) { $o = $ip.Split('.'); return ([uint64]$o[0] * 16777216) + ([uint64]$o[1] * 65536) + ([uint64]$o[2] * 256) + [uint64]$o[3] }
function Format-IpNum([uint64]$n) { return ('{0}.{1}.{2}.{3}' -f [math]::Floor($n / 16777216), ([math]::Floor($n / 65536) % 256), ([math]::Floor($n / 256) % 256), ($n % 256)) }
function Get-RangeOf([string]$c) {
  $parts = $c.Split('/'); $bits = if ($parts.Count -gt 1) { [int]$parts[1] } else { 32 }
  $full = [uint64]4294967295; $mask = if ($bits -eq 0) { [uint64]0 } else { ($full -shl (32 - $bits)) -band $full }
  $first = (ConvertTo-IpNum $parts[0]) -band $mask
  return @{ First = $first; Last = ($first -bor (($full -bxor $mask) -band $full)); Bits = $bits }
}
# Not globally routable (identical to the guard and tools/axoltek/ownership/verify.py)
$nonGlobal = @('0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
  '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24',
  '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4') | ForEach-Object { Get-RangeOf $_ }
function Test-IsPublic([string]$c) { $r = Get-RangeOf $c; foreach ($p in $nonGlobal) { if ($r.First -ge $p.First -and $r.Last -le $p.Last) { return $false } }; return $true }
function Get-NormName([string]$n) { $x = $n.Trim().TrimEnd('.').ToLowerInvariant(); if ($x.StartsWith('*.')) { $x = $x.Substring(2) }; return $x }
function Get-Sha256Text([string]$t) {
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try { return (($sha.ComputeHash($utf8NoBom.GetBytes($t.Trim())) | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $sha.Dispose() }
}
function Get-IsoNow { return [datetimeoffset]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ") }
function ConvertTo-Instant($v) {
  if ($null -eq $v) { return $null }
  if ($v -is [datetimeoffset]) { return $v }
  if ($v -is [datetime]) { if ($v.Kind -eq [DateTimeKind]::Unspecified) { return $null }; return [datetimeoffset]$v }
  $s = "$v".Trim()
  if ($s -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$') { return $null }
  $r = [datetimeoffset]::MinValue
  if ([datetimeoffset]::TryParse($s, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$r)) { return $r }
  return $null
}

# TXT strings of a DNS name ([] = none). Resolve-DnsName (Windows), else dig, else nslookup.
function Resolve-TxtDefault([string]$name) {
  if (-not (Test-HostText $name)) { return @() }
  if (Get-Command Resolve-DnsName -ErrorAction SilentlyContinue) {
    try { return @(Resolve-DnsName -Name $name -Type TXT -DnsOnly -ErrorAction Stop | Where-Object { "$($_.Type)" -eq 'TXT' } | ForEach-Object { ($_.Strings -join '') }) } catch { return @() }
  }
  $quoted = '"((?:[^"\\]|\\.)*)"'
  if (Get-Command dig -ErrorAction SilentlyContinue) {
    $out = @(& dig +short TXT $name 2>$null)
    return @($out | ForEach-Object { (@([regex]::Matches("$_", $quoted) | ForEach-Object { $_.Groups[1].Value }) -join '') } | Where-Object { $_ })
  }
  if (Get-Command nslookup -ErrorAction SilentlyContinue) {
    $out = @(& nslookup -type=TXT $name 2>$null)
    return @($out | ForEach-Object { (@([regex]::Matches("$_", $quoted) | ForEach-Object { $_.Groups[1].Value }) -join '') } | Where-Object { $_ })
  }
  throw "no DNS TXT resolver available (Resolve-DnsName, dig or nslookup)"
}
# Body of a URL (first 4 KiB, no redirects) or $null
function Get-UrlDefault([string]$url) {
  try {
    $p = @{ Uri = $url; MaximumRedirection = 0; TimeoutSec = 10; UseBasicParsing = $true; ErrorAction = 'Stop' }
    $resp = Invoke-WebRequest @p
    if ([int]$resp.StatusCode -ne 200) { return $null }
    $c = "$($resp.Content)"
    if ($c.Length -gt 4096) { $c = $c.Substring(0, 4096) }
    return $c
  } catch { return $null }
}
function Get-Txt([string]$name) { if ($TxtResolver) { return @(& $TxtResolver $name) }; return @(Resolve-TxtDefault $name) }
function Get-Url([string]$url) { if ($HttpFetcher) { return (& $HttpFetcher $url) }; return (Get-UrlDefault $url) }

function New-Record([string]$subject, [string]$kind, [string]$method, [bool]$ok, [string]$evidence, [string[]]$checked, [string]$by = '') {
  $now = [datetimeoffset]::UtcNow
  return [ordered]@{
    subject = $subject; kind = $kind; method = $method; verified = $ok
    verifiedAt = $now.ToString("yyyy-MM-ddTHH:mm:ssZ"); expiresAt = $now.AddDays(30).ToString("yyyy-MM-ddTHH:mm:ssZ")
    tokenSha256 = (Get-Sha256Text $script:token); evidence = $evidence
    recordedBy = $(if ($by) { $by } else { $null }); checked = @($checked)
  }
}
function Test-TxtHasToken([string[]]$vals) { $want = "axoltek-verify=$($script:token)"; foreach ($v in @($vals)) { if ("$v".Trim() -ceq $want) { return $true } }; return $false }

function Test-DomainProof([string]$domain) {
  $d = Get-NormName $domain
  $names = @("_axoltek-verify.$d", $d)
  foreach ($n in $names) { if (Test-TxtHasToken (Get-Txt $n)) { return (New-Record $d 'domain' 'dns-txt' $true "TXT `"axoltek-verify=$($script:token)`" found at $n" $names) } }
  return (New-Record $d 'domain' 'dns-txt' $false ("TXT record not found at " + ($names -join ' or ')) $names)
}
function Test-WellKnownProof([string]$h) {
  $h = Get-NormName $h
  $urls = @("https://$h/.well-known/axoltek-verify.txt", "http://$h/.well-known/axoltek-verify.txt")
  foreach ($u in $urls) {
    $body = Get-Url $u
    if ($null -eq $body) { continue }
    $lines = @("$body" -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($lines -ccontains $script:token -or $lines -ccontains "axoltek-verify=$($script:token)") { return (New-Record $h 'host' 'well-known' $true "token served at $u" $urls) }
  }
  return (New-Record $h 'host' 'well-known' $false ("token not served at " + ($urls -join ' or ')) $urls)
}
function Test-IpBlockProof([string]$cidr) {
  $r = Get-RangeOf $cidr
  $subject = "$(Format-IpNum $r.First)/$($r.Bits)"
  if ($r.Bits -lt 16) { return (New-Record $subject 'ipblock' 'dns-txt-reverse' $false "$subject is broader than /16; split it (ownership is proven per /24 reverse zone)" @()) }
  $start = $r.First - ($r.First % 256)
  $checked = @(); $missing = @()
  for ($b = $start; $b -le $r.Last; $b += 256) {
    $o = (Format-IpNum $b).Split('.')
    $zone = "$($o[2]).$($o[1]).$($o[0]).in-addr.arpa"
    $names = @("_axoltek-verify.$zone", $zone); $checked += $names
    $found = $false
    foreach ($n in $names) { if (Test-TxtHasToken (Get-Txt $n)) { $found = $true; break } }
    if (-not $found) { $missing += $zone }
  }
  if ($missing.Count -gt 0) { return (New-Record $subject 'ipblock' 'dns-txt-reverse' $false ("TXT record missing in reverse zone(s): " + (@($missing | Select-Object -First 8) -join ', ')) $checked) }
  return (New-Record $subject 'ipblock' 'dns-txt-reverse' $true "TXT found in $([math]::Max(1, $checked.Count / 2)) reverse zone(s)" $checked)
}

function Read-Cache {
  if (Test-Path -LiteralPath $cachePath) {
    try { $c = Get-Content -LiteralPath $cachePath -Raw -Encoding UTF8 | ConvertFrom-Json; if ($c -and $null -ne $c.records) { return @($c.records | Where-Object { $_ }) } } catch { Write-Host "WARN: $cachePath is unreadable; starting a new cache" -ForegroundColor Yellow }
  }
  return @()
}
function Save-Cache($records) {
  if (-not (Test-Path -LiteralPath $cacheDir)) { New-Item -ItemType Directory -Path $cacheDir -Force | Out-Null }
  $doc = [ordered]@{ schema = 'axoltek.ownership/v1'; updatedAt = (Get-IsoNow); records = @($records) }
  $tmp = "$cachePath.tmp-$PID"
  [IO.File]::WriteAllText($tmp, (ConvertTo-Json -InputObject $doc -Depth 6), $utf8NoBom)
  Move-Item -LiteralPath $tmp -Destination $cachePath -Force
}
# Same rule as merge_records() in verify.py: a success replaces earlier entries for the subject/kind/method;
# a failure replaces only an earlier failure (a still-valid success is kept alongside)
function Merge-Records($existing, $new) {
  $out = New-Object System.Collections.ArrayList
  foreach ($e in @($existing)) { [void]$out.Add($e) }
  foreach ($n in @($new)) {
    $key = "$($n.subject)|$($n.kind)|$($n.method)"
    $keep = New-Object System.Collections.ArrayList
    foreach ($e in $out) {
      $ek = "$($e.subject)|$($e.kind)|$($e.method)"
      if ($ek -ne $key) { [void]$keep.Add($e); continue }
      if (-not $n.verified -and $e.verified -eq $true) { [void]$keep.Add($e) }
    }
    [void]$keep.Add($n)
    $out = $keep
  }
  return @($out)
}

# ---- load scope ----------------------------------------------------------------
$scopeText = [IO.File]::ReadAllText($ScopePath)
try { $scope = $scopeText | ConvertFrom-Json } catch { Write-Host "FAIL: scope.json is not valid JSON" -ForegroundColor Red; exit 1 }
$script:token = if ($scope.ownership) { "$($scope.ownership.token)".Trim() } else { '' }

if ($NewToken) {
  if ($script:token) {
    Write-Host "Existing ownership token: $($script:token)"
  } else {
    $bytes = New-Object byte[] 16
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($bytes); $rng.Dispose()
    $script:token = 'axv-' + (($bytes | ForEach-Object { $_.ToString('x2') }) -join '')
    # Text edit only, so the rest of the file stays byte-for-byte the same (no JSON re-serialisation)
    $emptyTok = [regex]'("ownership"\s*:\s*\{[^{}]*?"token"\s*:\s*)""'
    if ($scope.ownership) {
      # The template ships "ownership": { "token": "" }: fill that empty value in place
      if ($emptyTok.Matches($scopeText).Count -ne 1) { Write-Host "FAIL: scope.json has an 'ownership' block but no empty `"token`": `"`" to fill; add `"token`": `"$($script:token)`" to it by hand" -ForegroundColor Red; exit 1 }
      $newText = $emptyTok.Replace($scopeText, ('${1}"' + $script:token + '"'), 1)
    } else {
      # Insert the block right after the opening brace
      $idx = $scopeText.IndexOf('{')
      if ($idx -lt 0) { Write-Host "FAIL: scope.json does not start with an object" -ForegroundColor Red; exit 1 }
      $nl = if ($scopeText.Contains("`r`n")) { "`r`n" } else { "`n" }
      $insert = "$nl  `"ownership`": { `"token`": `"$($script:token)`", `"createdAt`": `"$(Get-IsoNow)`" },"
      $newText = $scopeText.Substring(0, $idx + 1) + $insert + $scopeText.Substring($idx + 1)
    }
    try { $chk = $newText | ConvertFrom-Json; if ("$($chk.ownership.token)" -cne $script:token) { throw "token not in place" } } catch { Write-Host "FAIL: could not insert the token safely; add `"ownership`": { `"token`": `"$($script:token)`" } to scope.json by hand" -ForegroundColor Red; exit 1 }
    $tmp = "$ScopePath.tmp-ownership"
    [IO.File]::WriteAllText($tmp, $newText, $utf8NoBom)
    Move-Item -LiteralPath $tmp -Destination $ScopePath -Force
    Write-Host "Created ownership token: $($script:token) (written to $ScopePath)" -ForegroundColor Green
  }
  Write-Host "Publish ONE of these for each public target, then run: Test-Ownership.ps1 -Verify"
  Write-Host "  DNS TXT  _axoltek-verify.<your-domain>  `"axoltek-verify=$($script:token)`""
  Write-Host "  File     https://<host>/.well-known/axoltek-verify.txt  containing  $($script:token)"
  Write-Host "  IPv4     DNS TXT in the reverse zone, e.g. _axoltek-verify.<c>.<b>.<a>.in-addr.arpa"
  exit 0
}

if (($Verify -or $RecordCloud) -and -not $script:token) {
  Write-Host "FAIL: scope.json has no ownership.token. In the app, open AI-Adversary Defence > Ownership verification (public targets) and press Create token (if missing) (Advanced: Test-Ownership.ps1 -ScopePath `"$ScopePath`" -NewToken)" -ForegroundColor Red
  exit 1
}

if ($RecordCloud) {
  if ($CloudTarget -notmatch '^(aws|azure|gcp|kubernetes|m365|github|aliyun|oci):[A-Za-z0-9._@/-]{1,128}$') { Write-Host "FAIL: -CloudTarget must be <provider>:<account/tenant/project id>" -ForegroundColor Red; exit 1 }
  if (-not $RecordedBy.Trim()) { Write-Host "FAIL: -RecordedBy <your name> is required (who checked the credentials)" -ForegroundColor Red; exit 1 }
  $prov = $CloudTarget.Split(':')[0].ToLowerInvariant(); $acct = $CloudTarget.Substring($prov.Length + 1)
  $listed = @($scope.cloudAccounts | Where-Object { $_ -and "$($_.provider)".Trim() -ieq $prov -and "$($_.accountId)".Trim() -ieq $acct }).Count -gt 0
  if (-not $listed) { Write-Host "WARN: $CloudTarget is not listed in scope.cloudAccounts; the guard will still refuse it until it is" -ForegroundColor Yellow }
  $observed = $ObservedAccountId.Trim()
  if (-not $observed -and $Observe) {
    # Fixed read-only identity queries; never built from scan data or LLM output
    try {
      switch ($prov) {
        'aws'   { $observed = "$(& aws sts get-caller-identity --query Account --output text 2>$null)".Trim() }
        'azure' { $observed = "$(& az account show --query tenantId -o tsv 2>$null)".Trim() }
        'gcp'   { $observed = "$(& gcloud config get-value project 2>$null)".Trim() }
        default { $observed = '' }
      }
    } catch { $observed = '' }
  }
  $ok = ($observed -and $observed -ieq $acct)
  $ev = if ($ok) { "operator $RecordedBy recorded account/tenant '$observed' from read-only credentials" } else { "declared '$acct' does not match observed '$observed'" }
  $rec = New-Record "$prov`:$($acct.ToLowerInvariant())" 'cloud' 'cloud-tenant' ([bool]$ok) $ev @("$prov`:$acct") $RecordedBy
  Save-Cache (Merge-Records (Read-Cache) @($rec))
  if ($ok) { Write-Host "  PASS  cloud $($rec.subject): $ev" -ForegroundColor Green; exit 0 }
  Write-Host "  FAIL  cloud $($rec.subject): $ev" -ForegroundColor Red; exit 1
}

if ($Verify) {
  $subjects = New-Object System.Collections.ArrayList
  foreach ($c in @($scope.inScopeCidrs)) { $ct = "$c".Trim(); if ($ct -and (Test-CidrText $ct) -and (Test-IsPublic $ct)) { [void]$subjects.Add(@('ipblock', $ct)) } }
  foreach ($h in @($scope.inScopeHosts)) {
    $ht = "$h".Trim(); if (-not $ht) { continue }
    if (Test-IpText $ht) { if (Test-IsPublic $ht) { [void]$subjects.Add(@('ipblock', "$ht/32")) } }
    elseif (Test-HostText $ht) { [void]$subjects.Add(@('name', (Get-NormName $ht))) }
  }
  foreach ($d in @($scope.inScopeDomains)) { $dt = "$d".Trim(); if ($dt -and (Test-HostText ($dt -replace '^\*\.', ''))) { [void]$subjects.Add(@('domain', (Get-NormName $dt))) } }
  if ($scope.ownership) { foreach ($d in @($scope.ownership.domains)) { if ($d -and (Test-HostText "$d")) { [void]$subjects.Add(@('domain', (Get-NormName "$d"))) } } }
  if ($subjects.Count -eq 0) { Write-Host "No public subjects in scope: nothing to verify (private/LAN targets need no proof)." -ForegroundColor Green; exit 0 }
  $records = @(); $seen = @{}
  foreach ($s in $subjects) {
    $k = "$($s[0])|$($s[1])"; if ($seen.ContainsKey($k)) { continue }; $seen[$k] = $true
    switch ($s[0]) {
      'ipblock' {
        $rec = Test-IpBlockProof $s[1]
        if (-not $rec.verified -and -not $NoWellKnown -and $s[1].EndsWith('/32')) { $wk = Test-WellKnownProof ($s[1] -replace '/32$', ''); if ($wk.verified) { $rec = $wk } }
      }
      'domain' { $rec = Test-DomainProof $s[1] }
      'name' {
        $rec = Test-DomainProof $s[1]
        if (-not $rec.verified -and -not $NoWellKnown) { $wk = Test-WellKnownProof $s[1]; if ($wk.verified) { $rec = $wk } }
      }
    }
    $records += $rec
  }
  Save-Cache (Merge-Records (Read-Cache) $records)
  $fail = 0
  foreach ($r in $records) {
    if ($r.verified) { Write-Host ("  PASS  {0,-8} {1}: {2}" -f $r.kind, $r.subject, $r.evidence) -ForegroundColor Green }
    else { $fail++; Write-Host ("  FAIL  {0,-8} {1}: {2}" -f $r.kind, $r.subject, $r.evidence) -ForegroundColor Red }
  }
  Write-Host "Cache: $cachePath (valid for 30 days)"
  if ($fail -gt 0) {
    Write-Host "Expected TXT value: axoltek-verify=$($script:token)  (names that resolve only to private addresses need no proof; their FAIL lines can be ignored)" -ForegroundColor Yellow
    exit 1
  }
  exit 0
}

# ---- status ----------------------------------------------------------------------
$recs = Read-Cache
if ($recs.Count -eq 0) { Write-Host "No ownership records cached at $cachePath." ; exit 0 }
$tsha = if ($script:token) { Get-Sha256Text $script:token } else { '' }
$nowO = [datetimeoffset]::Now
foreach ($r in $recs) {
  $at = ConvertTo-Instant $r.verifiedAt
  $valid = ($r.verified -eq $true -and $tsha -and "$($r.tokenSha256)".ToLowerInvariant() -eq $tsha -and $at -and $at -le $nowO.AddMinutes(5) -and ($nowO - $at).TotalDays -le 30)
  Write-Host ("  {0,-15} {1,-8} {2} ({3}, verified {4})" -f $(if ($valid) { 'VALID' } else { 'INVALID/EXPIRED' }), $r.kind, $r.subject, $r.method, $r.verifiedAt)
}
exit 0
