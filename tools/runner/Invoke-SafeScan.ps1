# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors

<#
.SYNOPSIS
  Hardened Scope & Policy Guard for autonomous assessment. EVERY active command the
  runner issues must go through this gate. Refuses anything out of scope, outside the
  testing window, blocked by a STOP flag, resolving to an out-of-scope IP, exceeding
  Tier-1 permissions without explicit approval, or using prohibited flags.

.DESCRIPTION
  Deterministic policy enforcement primitive:
  1. Verifies scope.json integrity and STOP flags (fail closed), and refuses an
     engagement past its retention destroy-by date (retention.json destroyBy, DOM-15).
  2. Enforces the MANDATORY testing window (window.start/end with an explicit UTC
     offset, e.g. 2026-08-01T18:00:00+12:00) and any window.blackouts.
  3. Validates canonical IPv4/CIDR containment (leading-zero/octal forms are refused)
     and ensures target CIDRs do not overlap any out-of-scope IP, subnet or
     out-of-scope hostname's address unless an exact --exclude covers it.
     IPv6 is not supported and is refused (fail closed).
  4. Resolves hostnames via DNS (failure = deny) and requires every resolved IPv4
     address to be outside outOfScope; names authorized only through inScopeDomains
     must also resolve INSIDE inScopeCidrs/inScopeHosts (no third-party CNAMEs).
     inScopeDomains entries match exactly; "*.example.com" authorizes subdomains.
     A name listed in inScopeHosts may resolve outside inScopeCidrs (external SaaS), but
     never to loopback/link-local (incl. cloud metadata)/RFC1918/CGNAT/0.0.0.0/8/multicast/
     reserved space unless that address is itself in scope, and a public address there also
     needs scope.allowPublicTargets = true. DNS TOCTOU/rebinding: a name is resolved ONCE and
     every address checked; nmap and .ps1 tools then run against the pinned IP, while URL tools
     (nuclei/httpx -u keep the name for SNI/vhosts) are re-resolved just before execution and
     refused if the re-resolution is empty/IPv6-only or any address fails the same checks (a
     changed but fully in-scope set, e.g. CDN round-robin, is logged, not refused). Both
     resolutions are logged and kept in the manifest.
  5. Enforces both prohibited pattern denylists AND Tier-2/3 approval gates (exact
     taskId+tool+target+tier match, unexpired expiresAt, approver recorded), a tool
     allowlist with a minimum tier derived from tool+args (callers cannot
     under-declare), denial of target-injecting flags/positional targets in
     ToolArgs, and the scope.maxRatePps rate cap.
  6. Records an append-only, hash-chained SHA-256 evidence manifest
     (evidence/evidence-manifest.jsonl; evidence-manifest.json is a derived view)
     with relative paths and scope/approvals input hashes, plus the append-only
     audit trail (activity-log.md). Evidence files are never overwritten.

  7. AI-adversary defence additions:
     - S-2: defensive read-only tools (gitleaks, trufflehog, pingcastle, prowler, scout/scoutsuite,
       testssl/testssl.sh, trivy, osv-scanner) with per-tool subcommand/flag policy, minimum tier and a
       normalised JSON output under evidence/defensive/<tool>/ (data/guard/defensive-tools.json).
       Live secret verification is never allowed at Tier 1 (Tier 2 + scope opt-in + bound approval).
     - OAST: nuclei never uses ProjectDiscovery's public interactsh servers; -iserver must equal
       scope.oast.server, otherwise the guard adds -ni. Interactsh tokens are masked in logs.
     - S-7: nuclei templates/tags that send exploit payloads are refused at every tier
       (data/guard/nuclei-payload-denylist.json).
     - OWN: public targets and cloud accounts need a valid ownership record
       (<engagement>/ownership/ownership-verification.json, tools/Test-Ownership.ps1); private/LAN never.
     - AI-3: approvals may carry argsSha256 (and engagementId); a run whose arguments hash differently is
       refused. Unbound approvals are warned at Tier 2 and refused at Tier 3.

  Exit codes: 0 = approved and (if executed) the tool exited 0; 2 = denied by policy
  (reserved: never a tool result); 10 = the tool itself exited 2 (e.g. an argparse usage
  error); any other value = the tool's own exit code (or 1 for an execution error).
  The raw tool exit code is always kept in the manifest entry and the DONE log line.

.PARAMETER Tool
  Executable to run (must be on PATH), e.g. nmap, nuclei, httpx, trivy.
.PARAMETER Target
  Single target: IPv4, CIDR, hostname, or URL. Validated against the scope.
.PARAMETER ToolArgs
  Arguments passed to the tool (array). Screened against policy rules.
.PARAMETER Tier
  Assessment tier for the command:
    1 = Read-only autonomous
    2 = Controlled validation (requires operator approval in approvals.json)
    3 = Heavily restricted final hardening & Purple-Team control verification
        (requires scope.tier3Governance.enabled + change ticket + SOC notification +
         dual administrator/CISO sign-off + rollback plan + time-bounded approval window)
.PARAMETER TaskId
  Workflow task identifier for state tracking. REQUIRED for Tier 2/3: approvals
  match on taskId + tool + target + tier exactly.
.PARAMETER OutputFile
  Optional explicit evidence file path; defaults to engagement/evidence/<cmd>.txt.
  An existing file is never overwritten: a timestamp suffix is added instead.
.PARAMETER ScopePath
  Path to scope.json. Default: ./engagement/scope.json
.PARAMETER EngagementDir
  Engagement root for logs/evidence. Default: ./engagement
.PARAMETER DryRun
  Validate and print the command, but do not execute.
.PARAMETER CheckOnly
  Run every policy check (scope, exclusions, allowlist/tier, window, STOP flag,
  approvals, and for a name target the single DNS resolution with every per-address
  check) and exit 0 with a CHECKONLY-APPROVED log line, without executing any
  tool. Any denial exits non-zero. Unlike -DryRun, the testing window DENIES here.
  Used by in-process probes (e.g. the runner's native fallback) to ask the guard.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)] [string]$Tool,
  [Parameter(Mandatory)] [string]$Target,
  [string[]]$ToolArgs = @(),
  [ValidateSet(1, 2, 3)] [int]$Tier = 1,
  [string]$TaskId = "",
  [string]$OutputFile = "",
  [string]$ScopePath = "./engagement/scope.json",
  [string]$EngagementDir = "./engagement",
  [switch]$DryRun,
  [switch]$CheckOnly
)

$ErrorActionPreference = "Stop"
$script:Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
# Resolve-AxoltekTool: full path of the REAL binary (tools.json detect.identity), see ToolResolve.ps1.
. (Join-Path $PSScriptRoot 'ToolResolve.ps1')

# Returns $true when the line reached the append-only log. -Required callers fail closed (DOM-26).
function Write-Log($msg, [switch]$Required) {
  try {
    if (-not (Test-Path $EngagementDir)) { New-Item -ItemType Directory -Path $EngagementDir -Force | Out-Null }
    $log = Join-Path $EngagementDir "activity-log.md"
    if (-not (Test-Path $log)) { Set-Content -Path $log -Value "# Activity Log (append-only)`n" -Encoding UTF8 }
    $stamp = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")
    Add-Content -Path $log -Value "- $stamp  $msg" -Encoding UTF8
    return $true
  } catch {
    Write-Host "WARN: could not write the activity log: $($_.Exception.Message)" -ForegroundColor Yellow
    if ($Required) { Write-Host "DENIED: the append-only activity log is not writable (fail closed)" -ForegroundColor Red; exit 2 }
    return $false
  }
}

function Deny($reason) {
  Write-Host "DENIED: $reason" -ForegroundColor Red
  [void](Write-Log "DENIED  tier=$Tier tool=$Tool target=$Target task=$TaskId reason=$reason")
  exit 2
}

# PowerShell-relative path -> absolute (.NET APIs resolve against the process CWD, not $PWD)
function Get-PsFullPath([string]$path) {
  return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($path)
}

# Atomic replace: write a temp file next to the target, then swap it in (CQ-09)
function Write-AtomicText([string]$path, [string]$text) {
  $full = Get-PsFullPath $path
  $tmp = "$full.tmp-$PID-$([guid]::NewGuid().ToString('N').Substring(0,8))"
  [IO.File]::WriteAllText($tmp, $text, $script:Utf8NoBom)
  try {
    if ([IO.File]::Exists($full)) { [IO.File]::Replace($tmp, $full, $null) } else { [IO.File]::Move($tmp, $full) }
  } catch {
    # Some sync/network filesystems refuse Replace(); fall back to a forced move
    Move-Item -LiteralPath $tmp -Destination $full -Force
  } finally {
    if ([IO.File]::Exists($tmp)) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
  }
}

# ---- Approval argument binding (AI-3, requirement row 6) ---------------------
# Canonical argument-vector hash, identical to tools/runner/Get-ArgsSha256.ps1, invoke-safescan.sh and
# tools/axoltek/guard/args_hash.py: each argument as UTF-8 followed by one NUL byte, SHA-256, lower-case
# hex. It covers the arguments the CALLER passed, before the guard adds its own safety arguments.
function Get-ArgsSha256Hex([string[]]$argv) {
  $ms = New-Object System.IO.MemoryStream
  foreach ($a in @($argv)) {
    $s = "$a"
    if ($s.Contains([string][char]0)) { throw "arguments cannot contain NUL" }
    $b = $script:Utf8NoBom.GetBytes($s)
    $ms.Write($b, 0, $b.Length)
    $ms.WriteByte(0)
  }
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try { return (($sha.ComputeHash($ms.ToArray()) | ForEach-Object { $_.ToString('x2') }) -join '') }
  finally { $sha.Dispose(); $ms.Dispose() }
}
$callerArgsSha256 = ''
try { $callerArgsSha256 = Get-ArgsSha256Hex $ToolArgs } catch { Deny "ToolArgs cannot be hashed for approval binding: $($_.Exception.Message)" }

# Values of these flags are secrets (e.g. a self-hosted interactsh token): never written to the console,
# the activity log or the evidence manifest. The tool still receives the real value.
$secretValueFlags = @('itoken', 'interactsh-token')
function Get-DisplayArgLine([string[]]$argv) {
  $out = New-Object System.Collections.Generic.List[string]
  for ($i = 0; $i -lt @($argv).Count; $i++) {
    $a = "$($argv[$i])"
    $p = $a -split '=', 2; $fn = $p[0] -replace '^-{1,2}', ''
    if ($a -like '-*' -and $secretValueFlags -contains $fn) {
      if ($p.Count -eq 2) { $out.Add("$($p[0])=***"); continue }
      $out.Add($a)
      if ($i + 1 -lt @($argv).Count) { $out.Add('***'); $i++ }
      continue
    }
    $out.Add($a)
  }
  return ($out -join ' ')
}

# ---- IPv4 & CIDR Range Math ------------------------------------------------
# Canonical dotted-quad only: no leading zeros (inet_aton/.NET read them as octal, SEC-26),
# no hex, no shortened forms. Parsed by hand, never via IPAddress.Parse.
function Test-IsIpv4([string]$s) {
  if ($s -notmatch '^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$') { return $false }
  foreach ($o in $s.Split('.')) { if ([int]$o -gt 255) { return $false } }
  return $true
}

function ConvertTo-UInt32Ip([string]$ip) {
  $ip = $ip.Trim()
  if (-not (Test-IsIpv4 $ip)) { throw "not a canonical IPv4 address: '$ip'" }
  $o = $ip.Split('.')
  return ([uint64]$o[0] * 16777216) + ([uint64]$o[1] * 65536) + ([uint64]$o[2] * 256) + [uint64]$o[3]
}

function Test-IsCidr([string]$s) {
  if ($s -notmatch '^[0-9.]+/(\d|[12]\d|3[0-2])$') { return $false }
  return (Test-IsIpv4 $s.Split('/')[0])
}

# Anything a resolver or scanner could read as a numeric IPv4 literal (octal/hex/short/integer
# forms such as 012.024.1.1, 0x0a.1, 10.1 or 167772161). Only canonical forms are accepted.
function Test-LooksLikeIpLiteral([string]$s) {
  return ($s -match '^(0[xX][0-9a-fA-F]*|\d+)(\.(0[xX][0-9a-fA-F]*|\d+)){0,3}(/\d+)?$')
}

# IPv6 is not supported by the guard's range math: such targets/entries are refused (DOM-17)
function Test-LooksLikeIpv6([string]$s) {
  return ($s -match '^\[.*\]' -or ($s -split ':').Count -gt 2)
}

function Get-CidrRange([string]$cidrOrIp) {
  if (Test-IsIpv4 $cidrOrIp) {
    $val = ConvertTo-UInt32Ip $cidrOrIp
    return @{ First = $val; Last = $val; Bits = 32 }
  }
  if (-not (Test-IsCidr $cidrOrIp)) { return $null }
  $parts = $cidrOrIp.Split('/')
  $ipVal = ConvertTo-UInt32Ip $parts[0]
  $bits  = [int]$parts[1]
  $full  = [uint64]4294967295
  $mask  = if ($bits -eq 0) { [uint64]0 } else { ($full -shl (32 - $bits)) -band $full }
  $first = $ipVal -band $mask
  $hostmask = ($full -bxor $mask) -band $full
  $last  = $first -bor $hostmask
  return @{ First = $first; Last = $last; Bits = $bits }
}

function Test-RangeContained($innerRange, $outerRange) {
  if (-not $innerRange -or -not $outerRange) { return $false }
  return ($innerRange.First -ge $outerRange.First -and $innerRange.Last -le $outerRange.Last)
}

function Test-RangeOverlaps($rangeA, $rangeB) {
  if (-not $rangeA -or -not $rangeB) { return $false }
  return ($rangeA.First -le $rangeB.Last -and $rangeB.First -le $rangeA.Last)
}

function Test-IpInCidr([string]$ip, [string]$cidr) {
  $ipR   = Get-CidrRange $ip
  $cidrR = Get-CidrRange $cidr
  return (Test-RangeContained $ipR $cidrR)
}

# Special-use IPv4 space a scoped NAME must never silently point at (DNS rebinding / internal pivot):
# "this network", RFC1918, CGNAT, loopback, link-local (incl. 169.254.169.254 cloud metadata),
# multicast and reserved/broadcast. Returns the matching label, or '' for a public address.
$script:SpecialUseV4 = @(
  @{ Label = '0.0.0.0/8 this-network';        Range = (Get-CidrRange '0.0.0.0/8') }
  @{ Label = '10.0.0.0/8 RFC1918';            Range = (Get-CidrRange '10.0.0.0/8') }
  @{ Label = '100.64.0.0/10 CGNAT';           Range = (Get-CidrRange '100.64.0.0/10') }
  @{ Label = '127.0.0.0/8 loopback';          Range = (Get-CidrRange '127.0.0.0/8') }
  @{ Label = '169.254.0.0/16 link-local/cloud metadata'; Range = (Get-CidrRange '169.254.0.0/16') }
  @{ Label = '172.16.0.0/12 RFC1918';         Range = (Get-CidrRange '172.16.0.0/12') }
  @{ Label = '192.168.0.0/16 RFC1918';        Range = (Get-CidrRange '192.168.0.0/16') }
  @{ Label = '224.0.0.0/4 multicast';         Range = (Get-CidrRange '224.0.0.0/4') }
  @{ Label = '240.0.0.0/4 reserved/broadcast'; Range = (Get-CidrRange '240.0.0.0/4') }
)
function Get-SpecialUseLabel([string]$ip) {
  $r = Get-CidrRange $ip
  if (-not $r) { return 'unparseable address' }
  foreach ($s in $script:SpecialUseV4) { if (Test-RangeContained $r $s.Range) { return $s.Label } }
  return ''
}

# Ownership verification (OWN, requirement rows 3/16): IPv4 space that is NOT globally routable needs no
# proof of ownership. Identical to NON_GLOBAL_V4 in tools/axoltek/ownership/verify.py and invoke-safescan.sh.
$script:NonGlobalV4 = @('0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
  '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24',
  '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4') | ForEach-Object { Get-CidrRange $_ }
# True when an IPv4 address or CIDR is (partly) public: anything not inside ONE non-global range (fail closed)
function Test-IsPublicV4([string]$ipOrCidr) {
  $r = Get-CidrRange $ipOrCidr
  if (-not $r) { return $true }
  foreach ($ng in $script:NonGlobalV4) { if (Test-RangeContained $r $ng) { return $false } }
  return $true
}

# ---- Time handling (DOM-14) -----------------------------------------------
# A scope/approval instant is accepted only with an explicit zone: trailing Z or +hh:mm/-hh:mm.
# pwsh 7 ConvertFrom-Json already turns ISO text into [datetime]; there Unspecified = no zone.
function ConvertTo-GuardInstant($v) {
  if ($null -eq $v) { return $null }
  if ($v -is [datetimeoffset]) { return $v }
  if ($v -is [datetime]) {
    if ($v.Kind -eq [DateTimeKind]::Unspecified) { return $null }
    return [datetimeoffset]$v
  }
  $s = "$v".Trim()
  if ($s -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$') { return $null }
  $r = [datetimeoffset]::MinValue
  if ([datetimeoffset]::TryParse($s, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$r)) { return $r }
  return $null
}

# Instant as zone-qualified ISO text for logs/manifest (pwsh 7 may hand back a [datetime])
function Format-GuardInstant($v) {
  $i = ConvertTo-GuardInstant $v
  if ($i) { return $i.ToString("yyyy-MM-ddTHH:mm:sszzz") }
  return "$v"
}

# Returns $null when the window is open, otherwise the reason (missing, zone-less, unparseable,
# not started, expired, or inside a blackout).
function Get-WindowIssue($scopeObj, [datetimeoffset]$now) {
  $w = $scopeObj.window
  if (-not $w -or -not $w.start -or -not $w.end) { return "testing window is mandatory (window.start and window.end; fail closed)" }
  $ws = ConvertTo-GuardInstant $w.start
  $we = ConvertTo-GuardInstant $w.end
  if (-not $ws) { return "window.start '$($w.start)' is unparseable or has no explicit time zone offset (e.g. 2026-08-01T18:00:00+12:00)" }
  if (-not $we) { return "window.end '$($w.end)' is unparseable or has no explicit time zone offset (e.g. 2026-08-15T06:00:00+12:00)" }
  if ($we -le $ws) { return "window.end is not after window.start" }
  if ($now -lt $ws) { return "testing window has not started ($($w.start))" }
  if ($now -gt $we) { return "testing window has expired ($($w.end))" }
  foreach ($b in @($w.blackouts)) {
    if (-not $b) { continue }
    $bs = ConvertTo-GuardInstant $b.start; $be = ConvertTo-GuardInstant $b.end
    if (-not $bs -or -not $be) { return "window.blackouts entry '$($b.start)'..'$($b.end)' is unparseable or zone-less (fail closed)" }
    if ($now -ge $bs -and $now -le $be) { return "inside a blackout period ($($b.start) .. $($b.end)) $($b.reason)" }
  }
  return $null
}

# ---- Argument helpers -----------------------------------------------------
# Values given to any of $names (without dashes) in --name value / --name=value / -name value form
function Get-FlagValues([string[]]$argv, [string[]]$names) {
  $vals = @()
  for ($i = 0; $i -lt $argv.Count; $i++) {
    $a = "$($argv[$i])"
    if ($a -notlike '-*') { continue }
    $parts = $a -split '=', 2; $n = $parts[0] -replace '^-{1,2}', ''
    if ($names -notcontains $n) { continue }
    if ($parts.Count -eq 2) { $vals += $parts[1] } elseif ($i + 1 -lt $argv.Count) { $vals += "$($argv[$i + 1])" }
  }
  return ,$vals
}

# True only when one canonical IP/CIDR exclusion entry fully contains the out-of-scope range (SEC-12).
# Prefix/substring look-alikes (10.20.0.10 vs 10.20.0.1) never count.
function Test-ExclusionCovers([string[]]$excludeValues, $oRange) {
  if (-not $oRange) { return $false }
  foreach ($v in $excludeValues) {
    foreach ($e in ("$v" -split ',')) {
      $e = $e.Trim()
      if (-not $e) { continue }
      $eRange = Get-CidrRange $e
      if ($eRange -and (Test-RangeContained $oRange $eRange)) { return $true }
    }
  }
  return $false
}

# ---- Name helpers (DOM-13) ------------------------------------------------
function Test-IsHostname([string]$s) {
  return ($s.Length -le 253 -and $s -match '^(?=.*[A-Za-z])[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$')
}

# inScopeDomains / outOfScope name rule: "example.com" = that exact name only; "*.example.com" =
# any subdomain of example.com (not the apex). Comparison is case-insensitive, trailing dot ignored.
function Test-NameMatches([string]$name, [string]$entry) {
  $n = $name.Trim().TrimEnd('.'); $e = $entry.Trim().TrimEnd('.')
  if (-not $n -or -not $e) { return $false }
  if ($e.StartsWith('*.')) {
    $suffix = $e.Substring(1)
    return ($n.Length -gt $suffix.Length -and $n.EndsWith($suffix, [System.StringComparison]::OrdinalIgnoreCase))
  }
  return ($n -ieq $e)
}

# DNS lookup used for every name decision. Fail closed: any error is reported to the caller.
function Resolve-GuardName([string]$name) {
  $res = @{ V4 = @(); V6 = @(); Canonical = ''; Error = '' }
  try {
    $entry = [System.Net.Dns]::GetHostEntry($name)
    $res.Canonical = "$($entry.HostName)"
    foreach ($a in @($entry.AddressList)) {
      if ($a.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { $res.V4 += $a.IPAddressToString }
      elseif ($a.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) { $res.V6 += $a.IPAddressToString }
    }
    if ($res.V4.Count -eq 0 -and $res.V6.Count -eq 0) { $res.Error = "no addresses returned" }
  } catch {
    $res.Error = $_.Exception.Message
  }
  return $res
}

# ---- Approval matching (SEC-11 / DOM-09) ------------------------------------
# approvals.json is approval STATE only. An entry counts only when taskId, tool, target and tier
# all match exactly, it is APPROVED by a recorded (non-placeholder) approver, expiresAt is in the
# future, and approvedAt is recorded, not in the future and at most 24h (Tier 2) / 4h (Tier 3) earlier.
# Expired/mismatched entries are skipped (a renewed approval later in the file still counts).
$approverPlaceholder = '^\s*(REPLACE|EXAMPLE|TODO|TBD|CHANGEME)\b'
# AI-3 (row 6): an entry that carries argsSha256 is bound to that exact argument vector, and one that
# carries engagementId to that engagement (scope.engagementId); a mismatch skips the entry. Entries
# without argsSha256 still match (backward compatible); the caller warns (Tier 2) or refuses (Tier 3).
# One "same person" rule everywhere (Python governance.person_key, invoke-safescan.sh, run-engagement.ps1,
# gui_server.py, easy-run.ps1): NFKC-normalise (fullwidth/compatibility forms fold to plain letters),
# lower-case, then drop every character that is not a letter or digit, so
# 'Jane Doe' = 'jane  doe' = 'Jane.Doe' = 'JaneDoe'. An EMPTY key ('-', '...') is not a name: refuse it.
function Get-GuardPersonKey([string]$name) {
  if ($null -eq $name) { return '' }
  $n = $name
  try { $n = $name.Normalize([Text.NormalizationForm]::FormKC) } catch { $n = $name }
  return ($n.ToLowerInvariant().Normalize([Text.NormalizationForm]::FormKC) -replace '[^\p{L}\p{N}]', '')
}

function Find-GuardApproval($items, [string]$taskId, [string]$tool, [string]$target, [int]$tier, [datetimeoffset]$now, [string]$argsSha = '', [string]$engagementId = '') {
  $why = "no APPROVED entry with taskId='$taskId', tool='$tool', target='$target', tier=$tier"
  foreach ($item in @($items)) {
    if (-not $item) { continue }
    if ("$($item.taskId)" -cne $taskId) { continue }
    if ("$($item.tool)" -ine $tool -or "$($item.target)".Trim() -ine $target.Trim()) { $why = "approval for '$taskId' names a different tool/target"; continue }
    $itTier = 0
    if (-not [int]::TryParse("$($item.tier)", [ref]$itTier) -or $itTier -ne $tier) { $why = "approval for '$taskId' is for tier '$($item.tier)', not $tier"; continue }
    if ("$($item.status)" -cne 'APPROVED') { $why = "task '$taskId' status is '$($item.status)'"; continue }
    if (-not "$($item.approvedBy)".Trim() -or -not (Get-GuardPersonKey "$($item.approvedBy)")) { $why = "approval for '$taskId' has no recorded approver"; continue }
    $exp = ConvertTo-GuardInstant $item.expiresAt
    if (-not $exp) { $why = "approval for '$taskId' has no valid zone-qualified expiresAt"; continue }
    if ($now -gt $exp) { $why = "approval for '$taskId' expired at $($item.expiresAt)"; continue }
    # Bounded lifecycle: recorded non-future approvedAt, window <= 24h (Tier 2) / 4h (Tier 3), real approver names
    $appAt = ConvertTo-GuardInstant $item.approvedAt
    if (-not $appAt) { $why = "approval for '$taskId' has no valid zone-qualified approvedAt"; continue }
    if ($appAt -gt $now.AddMinutes(5)) { $why = "approval for '$taskId' has approvedAt in the future ($($item.approvedAt))"; continue }
    $maxH = if ($tier -eq 3) { 4 } else { 24 }
    if (($exp - $appAt).TotalSeconds -gt ($maxH * 3600 + 60)) { $why = "approval for '$taskId' spans more than ${maxH}h from approvedAt to expiresAt"; continue }
    if ("$($item.approvedBy)" -match $approverPlaceholder) { $why = "approval for '$taskId' names a template placeholder approver"; continue }
    if ($tier -eq 3 -and "$($item.cisoSignoffBy)" -match $approverPlaceholder) { $why = "Tier-3 approval for '$taskId' names a template placeholder cisoSignoffBy"; continue }
    if ($tier -eq 3) {
      if (-not "$($item.cisoSignoffBy)".Trim() -or -not (Get-GuardPersonKey "$($item.cisoSignoffBy)") -or -not "$($item.rollbackPlan)".Trim()) { $why = "Tier-3 approval for '$taskId' lacks cisoSignoffBy or rollbackPlan"; continue }
      if ((Get-GuardPersonKey "$($item.approvedBy)") -ceq (Get-GuardPersonKey "$($item.cisoSignoffBy)")) { $why = "Tier-3 approval for '$taskId' has the same person as approvedBy and cisoSignoffBy"; continue }
    }
    $itEng = "$($item.engagementId)".Trim()
    if ($itEng -and $itEng -cne $engagementId.Trim()) { $why = "approval for '$taskId' is bound to engagementId '$itEng', not this engagement ('$engagementId')"; continue }
    $itArgs = "$($item.argsSha256)".Trim().ToLowerInvariant()
    if ($itArgs -and $itArgs -cne $argsSha.ToLowerInvariant()) { $why = "approval for '$taskId' is bound to a different argument vector (argsSha256 $itArgs, these arguments hash to $argsSha; compute it with tools/runner/Get-ArgsSha256.ps1)"; continue }
    return @{ Item = $item; Reason = ''; ArgsBound = [bool]$itArgs }
  }
  return @{ Item = $null; Reason = $why }
}

# ---- Load scope -----------------------------------------------------------
if (-not (Test-Path $ScopePath)) { Deny "scope file not found at $ScopePath (fail closed)" }
try { $scope = Get-Content $ScopePath -Raw -Encoding UTF8 | ConvertFrom-Json } catch { Deny "scope.json is not valid JSON" }

# ---- Global stop conditions ----------------------------------------------
$stopCandidates = @((Join-Path $EngagementDir "STOP"))
if ($scope.stopFlagPath) { $stopCandidates += $scope.stopFlagPath }
foreach ($sf in ($stopCandidates | Select-Object -Unique)) {
  if ($sf -and (Test-Path $sf)) { Deny "STOP flag present at $sf" }
}

# Retention (DOM-15): an engagement past its destroy-by date is closed out, never scanned again. Applies to
# -DryRun and -CheckOnly as well. A malformed retention.json fails closed. No retention.json = no date recorded.
$retentionPath = Join-Path $EngagementDir "retention.json"
if (Test-Path -LiteralPath $retentionPath) {
  $closeoutHint = "Close it out with: tools\new-engagement.ps1 -EngagementDir `"$EngagementDir`" -Archive -ArchiveDestination <non-synced folder> [-DestroyAfterArchive] (see docs/DATA-HANDLING.md). Only a human may move destroyBy, and only if the contract allows it."
  $destroyByRaw = $null
  try { $destroyByRaw = (Get-Content -LiteralPath $retentionPath -Raw -Encoding UTF8 | ConvertFrom-Json).destroyBy } catch { Deny "retention.json at $retentionPath is not valid JSON (fail closed). Fix it, or $closeoutHint" }
  $destroyByDate = [datetime]::MinValue
  if ($destroyByRaw -is [datetime]) { $destroyByDate = $destroyByRaw.Date; $destroyByRaw = $destroyByDate.ToString('yyyy-MM-dd') }
  elseif ("$destroyByRaw".Trim() -notmatch '^\d{4}-\d{2}-\d{2}$' -or -not [datetime]::TryParseExact("$destroyByRaw".Trim(), 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$destroyByDate)) {
    Deny "retention.json destroyBy '$destroyByRaw' is missing or not a yyyy-MM-dd date (fail closed). Fix it, or $closeoutHint"
  }
  if ($destroyByDate -lt (Get-Date).Date) {
    Deny "engagement retention has ended: retention.json destroyBy $("$destroyByRaw".Trim()) is in the past, so no further scans are allowed. $closeoutHint"
  }
}

# Planning (-DryRun) only warns; a real run or -CheckOnly is an authorization decision and denies
$planOnly = ($DryRun -and -not $CheckOnly)
# Counted so the plan line below says WOULD BE REFUSED instead of APPROVED when a real run would deny.
$script:planWarnCount = 0
function Deny-OrWarn($reason) {
  if ($planOnly) { $script:planWarnCount++; Write-Host "WARN [DryRun]: $reason" -ForegroundColor Yellow } else { Deny $reason }
}

# Authorization basics (defence in depth; Test-Scope.ps1 is the full linter)
if ("$($scope.authorizedBy)" -match '^\s*$' -or "$($scope.authorizedBy)" -match '^\s*(REPLACE|EXAMPLE|TODO|TBD|CHANGEME)\b') {
  Deny-OrWarn "scope.authorizedBy is empty or a template placeholder ('$($scope.authorizedBy)')"
}

# Testing window: mandatory, zone-qualified, blackouts honoured (DOM-14)
$now = [datetimeoffset]::Now
$winIssue = Get-WindowIssue $scope $now
if ($winIssue) { Deny-OrWarn $winIssue }

# Hard rate ceiling (DOM-16): the scope value itself must be a sane integer
$cap = 0
if ($null -eq $scope.maxRatePps -or "$($scope.maxRatePps)" -eq '') { $cap = 1000 }
elseif (-not [int]::TryParse("$($scope.maxRatePps)", [ref]$cap) -or $cap -lt 1) { Deny "scope.maxRatePps '$($scope.maxRatePps)' is not a positive integer" }
if ($cap -gt 5000) { Deny "scope.maxRatePps $cap exceeds the 5000 pps hard cap" }

# ---- Tier-3 Prohibited (destructive) argument screen ----------------------
$prohibited = @(
  '--script=?dos', '\bdos\b', 'ddos', '--min-rate\s*[1-9]\d{4,}',
  'vulscan.*exploit', '-T5', 'flood', 'stress', '--drop-table', 'rm\s+-rf'
)
if ($Tier -eq 1) {
  # Tier 1 additionally blocks intrusive/brute/exploitation flags autonomously
  $prohibited += @('\bbrute\b', '\bexploit\b', '-sC\b.*unsafe', '--fuzz')
}
if ($scope.prohibitedPatterns) { $prohibited += $scope.prohibitedPatterns }
# Screen option names only; values of exclusion/output flags are not screened as prose (CQ-03)
$skipValueOf = @('-etags','-exclude-tags','-o','-oN','-oG','-oX','-oA','--exclude','-jsonl-output')
$screen = New-Object System.Collections.Generic.List[string]
for ($i = 0; $i -lt $ToolArgs.Count; $i++) { $screen.Add("$($ToolArgs[$i])"); if ($skipValueOf -contains $ToolArgs[$i]) { $i++ } }
$argline = Get-DisplayArgLine $ToolArgs
$screenLine = ($screen -join ' ')
foreach ($p in $prohibited) {
  if ($screenLine -match $p) { Deny "argument matches prohibited pattern '$p' for Tier $Tier -> '$argline'" }
}

# ---- Tool allowlist + derived minimum tier (caller cannot under-declare) ----
$isPsTool = ($Tool -match '\.ps1$')
if ($Tool -match '[\\/]') { Deny "tool '$Tool' must be a bare allowlisted name (PATH tool or repo script), not a path" }
$toolLeaf = ([IO.Path]::GetFileName($Tool).ToLower()) -replace '\.exe$', ''
# ValueFlags: option names (leading dashes stripped) that consume the NEXT argv element as
# their value in separate form. Only such a value may be a bare token; any other bare token
# is a target to the tool and is denied. Matched case-sensitively for native tools.
$nmapValueFlags = @('p','e','S','g','T','oN','oG','oX','oA','oS','oM','top-ports','port-ratio','exclude','exclude-ports',
  'script','script-args','script-timeout','max-rate','min-rate','max-retries','host-timeout','source-port',
  'data-length','data','data-string','version-intensity','min-hostgroup','max-hostgroup','min-parallelism',
  'max-parallelism','min-rtt-timeout','max-rtt-timeout','initial-rtt-timeout','scan-delay','max-scan-delay',
  'ttl','mtu','stylesheet','datadir','dns-servers','max-os-tries','spoof-mac','scanflags','stats-every',
  'servicedb','versiondb')
$nucleiValueFlags = @('t','templates','tags','etags','exclude-tags','et','exclude-templates','it','include-templates',
  'itags','include-tags','w','workflows','tc','template-condition','tu','template-url','wu','workflow-url',
  'id','template-id','eid','exclude-id','s','severity','es','exclude-severity','pt','type','ept','exclude-type',
  'a','author','o','output','rl','rate-limit','rlm','rate-limit-minute','c','concurrency','bs','bulk-size',
  'timeout','retries','H','header','V','var','eh','exclude-hosts','mhe','max-host-error','ss','scan-strategy',
  'me','markdown-export','se','sarif-export','je','json-export','jle','jsonl-export','ai',
  'iserver','interactsh-server','itoken','interactsh-token')
$httpxValueFlags = @('o','output','rl','rate-limit','rlm','t','threads','timeout','retries','H','header','p','ports',
  'path','mc','match-code','fc','filter-code')
$policy = @{
  # nmap: -sI (idle-scan zombie), -b (FTP bounce relay) and --proxies also send traffic to hosts other than -Target
  'nmap'                            = @{ MinTier = 1; TargetFlags = '^-{1,2}(iL|iR|resu|excludef|script-args-f|sI|prox|b$)'; ValueFlags = $nmapValueFlags }
  'nuclei'                          = @{ MinTier = 1; TargetFlags = '^-{1,2}(u|target|l|list|resume|uncover|uc|uq|uncover-query|uncover-engine|ue)$'; ValueFlags = $nucleiValueFlags }
  'httpx'                           = @{ MinTier = 1; TargetFlags = '^-{1,2}(u|target|l|list|resume|rr|request)$'; ValueFlags = $httpxValueFlags }
  'invoke-tier2and3validation.ps1'  = @{ MinTier = 2; TargetFlags = '^$'; ValueFlags = @('DomainTask','Tier') }
}
foreach ($t in 'hydra','medusa','ncrack','crackmapexec','netexec','kerbrute','aireplay-ng','mdk4','sqlmap','responder') {
  # No value-flag table: every bare token is denied (fail closed)
  $policy[$t] = @{ MinTier = 2; TargetFlags = '^-{1,2}(M|H|iL|l|list)$'; ValueFlags = @() }
}
# Defensive read-only tools (S-2): gitleaks, trufflehog, pingcastle, prowler, scout(suite), testssl(.sh),
# trivy, osv-scanner. Their argument policy lives in data/guard/defensive-tools.json, shared with
# invoke-safescan.sh so both guards stay in parity. Missing/unreadable file = not allowlisted (fail closed).
$defPolicyPath = Join-Path $PSScriptRoot '..\..\data\guard\defensive-tools.json'
$defPolicySha = ''
$defTools = $null
if (Test-Path -LiteralPath $defPolicyPath) {
  try {
    $defTools = (Get-Content -LiteralPath $defPolicyPath -Raw -Encoding UTF8 | ConvertFrom-Json).tools
    $defPolicySha = (Get-FileHash -LiteralPath $defPolicyPath -Algorithm SHA256).Hash.ToLower()
  } catch { $defTools = $null }
}
function Get-DefToolSpec([string]$leaf) {
  if (-not $defTools) { return $null }
  $p = $defTools.PSObject.Properties | Where-Object { $_.Name -ceq $leaf } | Select-Object -First 1
  if (-not $p) { return $null }
  $spec = $p.Value
  if ($spec.aliasOf) {
    $p2 = $defTools.PSObject.Properties | Where-Object { $_.Name -ceq "$($spec.aliasOf)" } | Select-Object -First 1
    if (-not $p2 -or $p2.Value.aliasOf) { return $null }
    $spec = $p2.Value
  }
  return $spec
}
# JSON object -> case-SENSITIVE map (prowler -b and -B are different flags; PSObject lookups are not)
function ConvertTo-OrdinalMap($obj) {
  $m = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([StringComparer]::Ordinal)
  if ($obj) { foreach ($pp in $obj.PSObject.Properties) { if ($pp.Name -notlike '$*') { $m[$pp.Name] = "$($pp.Value)" } } }
  return ,$m
}
# nmap parses its argv with getopt_long_only: a single-dash token that is not a long option is
# a CLUSTER of short options, and a short option's value may be attached (-bhost, -nbhost, -6n,
# -D1.2.3.4). Exact long names below are treated as long options; every other single-dash token
# is walked character by character with nmap's short-option spec (fail closed on unknown letters).
$nmapLongOpts = @('open','packet-trace','reason','traceroute','iflist','append-output','noninteractive',
  'stylesheet','webxml','no-stylesheet','privileged','unprivileged','send-eth','send-ip','badsum','data',
  'data-string','data-length','ip-options','ttl','randomize-hosts','spoof-mac','source-port','mtu',
  'scanflags','top-ports','port-ratio','allports','version-intensity','version-light','version-all',
  'version-trace','osscan-limit','osscan-guess','max-os-tries','script','script-args','script-trace',
  'script-updatedb','script-help','script-timeout','min-hostgroup','max-hostgroup','min-parallelism',
  'max-parallelism','min-rtt-timeout','max-rtt-timeout','initial-rtt-timeout','max-retries','host-timeout',
  'scan-delay','max-scan-delay','min-rate','max-rate','defeat-rst-ratelimit','defeat-icmp-ratelimit',
  'nsock-engine','dns-servers','system-dns','resolve-all','unique','exclude','exclude-ports',
  'discovery-ignore-rst','disable-arp-ping','datadir','servicedb','versiondb','stats-every','log-errors',
  'release-memory','oN','oX','oS','oG','oA','oM','oH','rH','vv','ff')
# Returns @{ Reason; Consume; Value }: Reason non-empty = deny; Consume = the value is the next argv element
function Test-NmapShortToken([string]$body, [bool]$hasNext, [string]$next) {
  $noArg = '46AFfhInRrVq'; $reqArg = 'DegiMmopSsT'; $optArg = 'dOPv'
  for ($k = 0; $k -lt $body.Length; $k++) {
    $c = $body[$k]
    if ($c -ceq '6') { return @{ Reason = "nmap -6 (IPv6) in '-$body' is not supported by the scope guard (fail closed)" } }
    if ($c -ceq 'b') { return @{ Reason = "nmap -b (FTP bounce relay) in '-$body' sends traffic to a host other than -Target" } }
    if ($noArg.IndexOf($c) -ge 0) { continue }
    $rest = $body.Substring($k + 1)
    if ($optArg.IndexOf($c) -ge 0) {
      # optional-argument letters take only an attached value, never the next argv element
      if ($rest -cmatch '[6b]') { return @{ Reason = "nmap option cluster '-$body' is ambiguous (contains 6/b after -$c; fail closed)" } }
      return @{ Reason = ''; Consume = $false; Value = $rest }
    }
    if ($reqArg.IndexOf($c) -lt 0) { return @{ Reason = "nmap option '-$body' is neither a known long option nor a valid short-option cluster (use the --long form)" } }
    $consume = $false
    if (-not $rest) {
      if (-not $hasNext) { return @{ Reason = "flag '-$body' is missing its value" } }
      $rest = $next; $consume = $true
    }
    if ($c -ceq 'i' -and $rest -cmatch '^[LR]') { return @{ Reason = "target-injecting flag '-$body' (-iL/-iR) is not allowed; pass targets via -Target only" } }
    if ($c -ceq 's' -and $rest -cmatch '^I') { return @{ Reason = "nmap -sI (idle-scan zombie) in '-$body' sends traffic to a host other than -Target" } }
    if ($c -ceq 'T' -and $rest -match '^(5|insane)') { return @{ Reason = 'timing template T5/insane is prohibited' } }
    return @{ Reason = ''; Consume = $consume; Value = $rest }
  }
  return @{ Reason = ''; Consume = $false; Value = '' }
}
if (-not $policy.ContainsKey($toolLeaf)) {
  $defSpecCandidate = Get-DefToolSpec $toolLeaf
  if ($defSpecCandidate) {
    $policy[$toolLeaf] = @{ MinTier = [math]::Max(1, [int]$defSpecCandidate.minTier); TargetFlags = '^$'; ValueFlags = @($defSpecCandidate.valueFlags | Where-Object { $_ })
      MultiValueFlags = @($defSpecCandidate.multiValueFlags | Where-Object { $_ }); Def = $defSpecCandidate }
  }
}
$pol = $policy[$toolLeaf]
if (-not $pol) { Deny "tool '$toolLeaf' is not in the guard allowlist (fail closed)" }
$minTier = $pol.MinTier
if ($toolLeaf -eq 'nmap') {
  # nmap adds up every --script (getopt_long_only also accepts -script); collect them all
  for ($i = 0; $i -lt $ToolArgs.Count; $i++) {
    $a = "$($ToolArgs[$i])"
    if ($a -notmatch '^-{1,2}script(=|$)') { continue }
    $sv = if ($a -match '=') { ($a -split '=', 2)[1] } elseif ($i + 1 -lt $ToolArgs.Count) { "$($ToolArgs[$i + 1])" } else { '' }
    # Boolean expressions / wildcards can select any script: Tier 2
    if ($sv -match '[*+()]|(^|\s)(or|and|not)(\s|$)') { $minTier = [math]::Max($minTier, 2) }
    foreach ($sc in ($sv -split '[,\s]+')) {
      if ($sc -and $sc -notmatch '^(default|safe|version|banner|ssl-enum-ciphers|http-title)$') { $minTier = [math]::Max($minTier, 2) }
    }
  }
}
if ($toolLeaf -eq 'nmap' -and $argline -match '(?i)newtargets') { Deny "nmap script argument 'newtargets' would add targets outside -Target" }
if ($toolLeaf -eq 'nuclei') {
  # Template modes that fuzz, run local code/browsers, chain workflows or contact their own hosts: Tier 2
  $nucTier2Flags = @('dast','fuzz','code','headless','itags','include-tags','it','include-templates','w','workflows',
    'tc','template-condition','esc','enable-self-contained','tu','template-url','wu','workflow-url','ai')
  for ($i = 0; $i -lt $ToolArgs.Count; $i++) {
    $a = "$($ToolArgs[$i])"
    if ($a -notlike '-*') { continue }
    $parts = $a -split '=', 2; $nn = $parts[0] -replace '^-{1,2}', ''
    if ($nucTier2Flags -contains $nn) { $minTier = [math]::Max($minTier, 2); continue }
    if (@('t','templates','tags','id','template-id') -contains $nn) {
      $nv = if ($parts.Count -eq 2) { $parts[1] } elseif ($i + 1 -lt $ToolArgs.Count) { "$($ToolArgs[$i + 1])" } else { '' }
      if ($nv -match '(?i)dast|fuzz|intrusive|brute|dos') { $minTier = [math]::Max($minTier, 2) }
    }
  }
}
# ---- Defensive read-only tools (S-2): subcommand, flag validators, live-verification gate ----
# targetKind: network (scope-checked below), path (local filesystem), image (container reference) or
# cloud ('<provider>:<account id>' listed in scope.cloudAccounts). Only these tools set a non-network kind.
$defSpec = $pol.Def
$targetKind = 'network'; $targetVia = 'positional'; $subTokens = 0; $defSubName = ''
$defVerifyRequested = $false
if ($defSpec) {
  $curPlat = if ($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows) { 'windows' } elseif ($IsMacOS) { 'macos' } else { 'linux' }
  if (@($defSpec.platforms) -notcontains $curPlat) { Deny "$toolLeaf runs only on $(@($defSpec.platforms) -join '/') (this guard runs on $curPlat)" }
  # Subcommand: the longest declared token sequence that prefixes ToolArgs ('(none)' = no subcommand)
  $bestSub = $null; $bestLen = -1
  foreach ($sp in $defSpec.subcommands.PSObject.Properties) {
    $toks = @(if ($sp.Name -ceq '(none)') { } else { $sp.Name -split ' ' })
    if ($toks.Count -gt $ToolArgs.Count) { continue }
    $prefixOk = $true
    for ($k = 0; $k -lt $toks.Count; $k++) { if ("$($ToolArgs[$k])" -cne $toks[$k]) { $prefixOk = $false; break } }
    if ($prefixOk -and $toks.Count -gt $bestLen) { $bestSub = $sp; $bestLen = $toks.Count }
  }
  if (-not $bestSub) {
    Deny "$toolLeaf needs one of its allowed read-only subcommands first ($(@($defSpec.subcommands.PSObject.Properties | ForEach-Object { $_.Name }) -join ', '))"
  }
  $defSubName = $bestSub.Name; $subTokens = $bestLen
  $targetKind = "$($bestSub.Value.targetKind)"; $targetVia = "$($bestSub.Value.targetVia)"
  if ($targetKind -notin @('network', 'path', 'image', 'cloud')) { Deny "$toolLeaf subcommand '$defSubName' has an unknown targetKind '$targetKind' in $defPolicyPath (fail closed)" }
  $defDenied = ConvertTo-OrdinalMap $defSpec.deniedFlags
  $defTier2 = ConvertTo-OrdinalMap $defSpec.tier2Flags
  $defVRules = ConvertTo-OrdinalMap $defSpec.valueRules
  $defVDeny = ConvertTo-OrdinalMap $defSpec.valueDenyRules
  $defAllowed = @($defSpec.allowedFlags | Where-Object { $_ })
  $defSeen = New-Object System.Collections.Generic.List[string]
  $defValues = @{}
  # denyArgPrefixes: kingpin (trufflehog) expands any '@file' argument into more arguments read from that
  # file, which would bypass every check here. argparse: the tool accepts unambiguous long-option
  # abbreviations (--output-buck = --output-bucket) and attached/combined short options (-Bbucket, -bB x).
  $defArgPrefixes = @($defSpec.denyArgPrefixes | Where-Object { $_ })
  $defArgparse = ($defSpec.argparse -eq $true)
  for ($i = $subTokens; $i -lt $ToolArgs.Count; $i++) {
    $a = "$($ToolArgs[$i])"
    foreach ($pfx in $defArgPrefixes) { if ($a.StartsWith("$pfx", [StringComparison]::Ordinal)) { Deny "$toolLeaf argument '$a' starts with '$pfx', which the tool expands into further arguments from a file (fail closed)" } }
    if ($a -notlike '-*') { continue }
    $parts = $a -split '=', 2; $fn = $parts[0] -replace '^-{1,2}', ''
    $defSeen.Add($fn)
    $fv = if ($parts.Count -eq 2) { $parts[1] } elseif (($pol.ValueFlags -ccontains $fn) -and $i + 1 -lt $ToolArgs.Count) { "$($ToolArgs[$i + 1])" } else { $null }
    if ($null -ne $fv) { $defValues[$fn] = $fv }
    if ($defDenied.ContainsKey($fn)) { Deny "$toolLeaf flag '$($parts[0])' is refused: $($defDenied[$fn])" }
    if ($defArgparse) {
      if ($a -notlike '--*' -and $fn.Length -gt 1) { Deny "$toolLeaf short option '$($parts[0])' carries an attached value or combined options; pass each option separately (-X value)" }
      if ($a -like '--*') {
        foreach ($dk in $defDenied.Keys) {
          if ($dk.Length -gt 1 -and $dk -cne $fn -and $dk.StartsWith($fn, [StringComparison]::Ordinal)) { Deny "$toolLeaf flag '$($parts[0])' abbreviates the refused flag --$($dk): $($defDenied[$dk])" }
        }
      }
    }
    if ($defSpec.liveVerification) {
      # kingpin negation (--no-<flag>) and an explicit value would turn the forced disable flag off again
      $lvd = "$($defSpec.liveVerification.disableFlag)"
      if ($fn -ceq "no-$lvd" -or ($fn -ceq $lvd -and $parts.Count -eq 2 -and $parts[1] -ne 'true')) { Deny "$toolLeaf argument '$a' would re-enable live secret verification; use --$lvd" }
    }
    if ($defAllowed.Count -gt 0 -and $defAllowed -cnotcontains $fn) { Deny "$toolLeaf accepts only these flags: $(($defAllowed | ForEach-Object { "--$_" }) -join ', ') (got '$($parts[0])')" }
    if ($defTier2.ContainsKey($fn)) { $minTier = [math]::Max($minTier, 2) }
    if ($defVRules.ContainsKey($fn) -and $null -ne $fv -and $fv -notmatch $defVRules[$fn]) { Deny "$toolLeaf value '$fv' for '$($parts[0])' is not allowed (must match $($defVRules[$fn]))" }
    if ($defVDeny.ContainsKey($fn) -and $null -ne $fv -and $fv -match $defVDeny[$fn]) { Deny "$toolLeaf value '$fv' for '$($parts[0])' is refused (matches $($defVDeny[$fn]))" }
  }
  foreach ($rf in @($defSpec.requiredFlags | Where-Object { $_ })) {
    if ($defSeen -cnotcontains $rf) { Deny "$toolLeaf requires --$rf (only that read-only mode is allowed)" }
  }
  # Live secret verification calls third-party APIs with discovered secrets: never at Tier 1. It runs only
  # when explicitly requested, at Tier 2, with scope.<scopeOptIn>.enabled = true and an argsSha256-bound
  # approval (checked at the approval gate). Otherwise the guard forces the tool's disable flag.
  $lv = $defSpec.liveVerification
  if ($lv) {
    $lvDisable = "$($lv.disableFlag)"
    $lvRequested = $false
    foreach ($rqf in @($lv.requestFlags | Where-Object { $_ })) { if ($defSeen -ccontains $rqf) { $lvRequested = $true } }
    if ($lv.requestValueRules) {
      foreach ($rv in (ConvertTo-OrdinalMap $lv.requestValueRules).GetEnumerator()) {
        if ($defValues.ContainsKey($rv.Key) -and $defValues[$rv.Key] -match $rv.Value) { $lvRequested = $true }
      }
    }
    if ($lvRequested -and $defSeen -ccontains $lvDisable) { Deny "$toolLeaf arguments both request and disable live secret verification" }
    if ($lvRequested) {
      $minTier = [math]::Max($minTier, 2)
      $optIn = $scope."$($lv.scopeOptIn)"
      if (-not $optIn -or $optIn.enabled -ne $true) {
        Deny "$toolLeaf live secret verification (it authenticates to third-party APIs with the discovered secrets) needs Tier 2 AND scope.json $($lv.scopeOptIn).enabled = true; run with --$lvDisable instead"
      }
      $defVerifyRequested = $true
    }
  }
}
if ($isPsTool -and $TaskId -match '^T([23])-') { $minTier = [math]::Max($minTier, [int]$Matches[1]) }
if ($Tier -lt $minTier) { Deny "$toolLeaf $argline requires Tier $minTier (declared $Tier)" }

# ---- No extra targets via ToolArgs: everything must go through -Target (SEC-02) ----
# Walk argv the way the tool parses it: a bare token is accepted only as the value consumed by
# a value-taking flag (separate form, per-tool ValueFlags table). Every other bare token is denied.
$exclValueFlags = '^-{1,2}(exclude|exclude-hosts|eh)$'
# nuclei -iserver names the self-hosted interactsh server, not a target: it is checked by the OAST gate below
$oastValueFlags = '^-{1,2}(iserver|interactsh-server)$'
# GUARD-01: flags that load a config/profile file (which can name its own targets, templates and
# interactsh server) or route traffic through a proxy/resolver are refused in EVERY form
# (-flag value, -flag=value). Go flag parsing (nuclei/httpx) is exact-name and case-sensitive; nmap's
# getopt_long_only accepts unambiguous long-option prefixes, so nmap names are matched by minimal prefix.
$deniedFlagNames = @{
  'nuclei' = @('config', 'tp', 'profile', 'template-profile', 'proxy', 'p', 'http-proxy', 'resolvers', 'r', 'sf', 'secret-file')
  'httpx'  = @('config', 'proxy', 'http-proxy', 'resolvers', 'r')
}
$deniedNmapPrefix = '^-{1,2}(datad|ser|versiond|dn)'
$addrValueRe = '(?i)(^|,)\s*(\d{1,3}(\.\d{1,3}){3}(/\d{1,2}|-\d{1,3})?(,|$)|[a-z][a-z0-9+.-]*://)'
# Defensive tools: the leading subcommand token(s) ($subTokens, validated above) are not targets
for ($i = $subTokens; $i -lt $ToolArgs.Count; $i++) {
  $a = "$($ToolArgs[$i])"; $name = ($a -split '=', 2)[0]
  if ($a -eq '--' -or $a -eq '-') { Deny "argument '$a' ends option parsing; everything after it would be a target" }
  if ($a -like '-*') {
    $dn = $name -replace '^-{1,2}', ''
    if ($deniedFlagNames.ContainsKey($toolLeaf) -and $deniedFlagNames[$toolLeaf] -ccontains $dn) {
      Deny "$toolLeaf flag '$name' is refused: it loads a config/profile file or routes traffic through another host, which bypasses -Target scoping (GUARD-01)"
    }
    if ($toolLeaf -eq 'nmap' -and $name -cmatch $deniedNmapPrefix) {
      Deny "nmap flag '$name' is refused: --datadir/--servicedb/--versiondb/--dns-servers load files or send traffic outside -Target scoping (GUARD-01)"
    }
  }
  if (-not $isPsTool -and $a -match '["\r\n]') { Deny "argument '$a' contains quote or newline characters" }
  if ($pol.TargetFlags -ne '^$' -and $name -match $pol.TargetFlags) { Deny "target-injecting flag '$a' is not allowed; pass targets via -Target only" }
  if ($a -notlike '-*') { Deny "positional argument '$a' would be treated as an extra target" }
  if ($toolLeaf -eq 'nmap' -and $a -notlike '--*' -and $nmapLongOpts -cnotcontains $name.Substring(1)) {
    # Short-option cluster (getopt_long_only): -bhost, -nbhost, -6n, -D1.2.3.4, -p 80
    $hasNext = ($i + 1 -lt $ToolArgs.Count)
    $nx = if ($hasNext) { "$($ToolArgs[$i + 1])" } else { '' }
    $sr = Test-NmapShortToken $a.Substring(1) $hasNext $nx
    if ($sr.Reason) { Deny $sr.Reason }
    if ($sr.Consume) { $i++ }
    $v = "$($sr.Value)"
    if ($v -match '["\r\n]') { Deny "argument '$v' contains quote or newline characters" }
    if ($v -match '(?i)(^|,)\s*(\d{1,3}(\.\d{1,3}){3}(/\d{1,2}|-\d{1,3})?(,|$)|[a-z][a-z0-9+.-]*://)') {
      Deny "argument '$a' carries a value '$v' that names an address; pass targets via -Target only"
    }
    continue
  }
  if ($a -match '=') {
    # GUARD-01: '--flag=value' gets the same value checks as the separate '--flag value' form
    $v = ($a -split '=', 2)[1]
    if (-not $isPsTool -and $v -match '["\r\n]') { Deny "argument '$a' contains quote or newline characters" }
    $isOastValue = ($toolLeaf -eq 'nuclei' -and $name -match $oastValueFlags)
    if ($name -notmatch $exclValueFlags -and -not $isOastValue -and $v -match $addrValueRe) {
      Deny "argument '$a' carries a value '$v' that names an address; pass targets via -Target only"
    }
    continue
  }
  $flagName = $name -replace '^-{1,2}', ''
  $takesValue = if ($isPsTool) { $pol.ValueFlags -contains $flagName } else { $pol.ValueFlags -ccontains $flagName }
  if (-not $takesValue) { continue }
  if ($i + 1 -ge $ToolArgs.Count) { Deny "flag '$a' is missing its value" }
  $i++; $v = "$($ToolArgs[$i])"
  if (-not $isPsTool -and $v -match '["\r\n]') { Deny "argument '$v' contains quote or newline characters" }
  # An option value that names an address is a target unless it is an exclusion list
  $isOastValue = ($toolLeaf -eq 'nuclei' -and $a -match $oastValueFlags)
  if ($a -notmatch $exclValueFlags -and -not $isOastValue -and $v -match '(?i)(^|,)\s*(\d{1,3}(\.\d{1,3}){3}(/\d{1,2}|-\d{1,3})?(,|$)|[a-z][a-z0-9+.-]*://)') {
    Deny "argument '$v' after '$a' names an address; pass targets via -Target only"
  }
  # Multi-value flags (prowler --checks a b c): every following bare token is a value, checked the same way
  if (-not $isPsTool -and @($pol.MultiValueFlags) -ccontains $flagName) {
    while ($i + 1 -lt $ToolArgs.Count -and "$($ToolArgs[$i + 1])" -notlike '-*') {
      $i++; $v = "$($ToolArgs[$i])"
      if ($v -match '["\r\n]') { Deny "argument '$v' contains quote or newline characters" }
      if ($v -match '(?i)(^|,)\s*(\d{1,3}(\.\d{1,3}){3}(/\d{1,2}|-\d{1,3})?(,|$)|[a-z][a-z0-9+.-]*://)') {
        Deny "argument '$v' after '$a' names an address; pass targets via -Target only"
      }
    }
  }
}

# ---- Output files stay inside <EngagementDir>/evidence or /assets (GUARD-04) ----
# A tool-written output file must never overwrite the hash-chained evidence manifest, the activity log,
# scope/approvals/retention or anything outside the engagement's evidence/assets folders.
$outPathFlags = @{
  'nmap'        = @('oN', 'oG', 'oX', 'oA', 'oS', 'oM', 'oH')
  'nuclei'      = @('o', 'output', 'me', 'markdown-export', 'se', 'sarif-export', 'je', 'json-export', 'jle', 'jsonl-export', 'trace-log', 'error-log', 'srd', 'store-resp-dir')
  'httpx'       = @('o', 'output', 'srd', 'store-response-dir')
  'gitleaks'    = @('r', 'report-path')
  'prowler'     = @('o', 'output-directory', 'log-file')
  'scout'       = @('report-dir')
  'scoutsuite'  = @('report-dir')
  'testssl.sh'  = @('jsonfile', 'jsonfile-pretty', 'csvfile', 'htmlfile', 'logfile', 'outFile', 'outfile', 'oJ', 'oj', 'oC', 'oH', 'oL', 'oA', 'outprefix')
  'testssl'     = @('jsonfile', 'jsonfile-pretty', 'csvfile', 'htmlfile', 'logfile', 'outFile', 'outfile', 'oJ', 'oj', 'oC', 'oH', 'oL', 'oA', 'outprefix')
  'trivy'       = @('o', 'output')
  'osv-scanner' = @('output', 'output-file')
}
if ($toolLeaf -eq 'nmap') {
  foreach ($oa in $ToolArgs) {
    # attached nmap output form (-oNfile, -vvoXfile): refuse; use the separate '-oN <path>' form
    if ("$oa" -cmatch '^-[46AFfhInRrVqv]*o[NXGSAMH].' -and $nmapLongOpts -cnotcontains "$oa".Substring(1)) {
      Deny "nmap output option '$oa' carries an attached path; pass it separately ('-oN <path>') so the guard can confine it"
    }
  }
}
if ($outPathFlags.ContainsKey($toolLeaf)) {
  $engFullForOut = (Get-PsFullPath $EngagementDir).TrimEnd('\', '/')
  $outRoots = @((Join-Path $engFullForOut 'evidence'), (Join-Path $engFullForOut 'assets'))
  $protectedOut = @('evidence-manifest.jsonl', 'evidence-manifest.json', 'activity-log.md', 'scope.json', 'approvals.json',
    'retention.json', 'ownership-verification.json')
  $scopeFull = try { (Get-PsFullPath $ScopePath) } catch { '' }
  for ($i = 0; $i -lt $ToolArgs.Count; $i++) {
    $oa = "$($ToolArgs[$i])"
    if ($oa -notlike '-*') { continue }
    $parts = $oa -split '=', 2; $on = $parts[0] -replace '^-{1,2}', ''
    if ($outPathFlags[$toolLeaf] -cnotcontains $on) { continue }
    $ov = if ($parts.Count -eq 2) { $parts[1] } elseif ($i + 1 -lt $ToolArgs.Count) { "$($ToolArgs[$i + 1])" } else { '' }
    if (-not $ov -or $ov -eq '-') { continue }   # '-' = stdout (captured by the guard's own evidence file)
    if ($ov -match '^[a-zA-Z][a-zA-Z0-9+.-]*://') { Deny "output flag '$($parts[0])' value '$ov' is a URL; outputs must be files under the engagement evidence/assets folders" }
    $ofull = try { Get-PsFullPath $ov } catch { '' }
    if (-not $ofull) { Deny "output path '$ov' for '$($parts[0])' cannot be resolved (fail closed)" }
    $inRoot = $false
    foreach ($r in $outRoots) {
      if ($ofull.StartsWith($r + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase) -or
          $ofull.StartsWith($r + '/', [StringComparison]::OrdinalIgnoreCase)) { $inRoot = $true }
    }
    if (-not $inRoot) { Deny "output path '$ov' for '$($parts[0])' is outside the engagement evidence/assets folders (GUARD-04)" }
    $leafOut = [IO.Path]::GetFileName($ofull)
    $names = @($leafOut)
    if ($toolLeaf -eq 'nmap' -and $on -ceq 'oA') { $names += @("$leafOut.nmap", "$leafOut.gnmap", "$leafOut.xml") }
    foreach ($nm in $names) {
      if ($protectedOut -contains $nm) { Deny "output path '$ov' for '$($parts[0])' would overwrite the protected engagement file '$nm' (GUARD-04)" }
    }
    if ($scopeFull -and [string]::Equals($ofull, $scopeFull, [StringComparison]::OrdinalIgnoreCase)) { Deny "output path '$ov' would overwrite the scope file (GUARD-04)" }
    if ($ofull -match '[\\/]ownership([\\/]|$)') { Deny "output path '$ov' points into the ownership cache folder (GUARD-04)" }
  }
}

# ---- IPv6 is outside the guard's range math: refuse flags that switch tools to it (DOM-17) ----
if ($toolLeaf -eq 'nmap' -and ($ToolArgs -ccontains '-6')) { Deny "nmap -6 (IPv6) is not supported by the scope guard (fail closed)" }
if ($toolLeaf -eq 'nuclei' -and ((Get-FlagValues $ToolArgs @('iv','ip-version')) -join ',') -match '6') { Deny "nuclei IPv6 scanning (-ip-version 6) is not supported by the scope guard (fail closed)" }
if ($toolLeaf -eq 'httpx' -and @($ToolArgs | Where-Object { "$_" -match '^-{1,2}(pa|probe-all-ips)(=|$)' }).Count -gt 0) { Deny "httpx -probe-all-ips may reach IPv6/unscoped addresses (fail closed)" }

# ---- nuclei OAST (requirement row 17): never ProjectDiscovery's public interactsh servers ----
# Out-of-band templates would otherwise send target names to a third-party callback server. A run must
# either disable interactsh (-ni) or point -iserver at the self-hosted server named in scope.oast.server
# (see tools/runner/Start-Interactsh.ps1). Neither given: the guard adds -ni (or refuses when
# scope.oast.requireExplicit is true).
$publicOastDomains = @('oast.pro', 'oast.live', 'oast.site', 'oast.online', 'oast.fun', 'oast.me', 'interact.sh', 'interactsh.com')
function Get-OastHost([string]$v) {
  $h = "$v".Trim() -replace '^[a-zA-Z][a-zA-Z0-9+.-]*://', ''
  $h = ($h -replace '[/?#].*$', '') -replace '^[^@]*@', ''
  $h = $h -replace ':\d*$', ''
  return $h.TrimEnd('.').ToLowerInvariant()
}
function Test-PublicOastHost([string]$h) {
  foreach ($d in $publicOastDomains) { if ($h -eq $d -or $h.EndsWith(".$d")) { return $true } }
  return $false
}
$oastAddNi = $false
if ($toolLeaf -eq 'nuclei') {
  $oastCfg = $scope.oast
  $oastCfgHost = if ($oastCfg -and "$($oastCfg.server)".Trim()) { Get-OastHost "$($oastCfg.server)" } else { '' }
  if ($oastCfgHost -and (Test-PublicOastHost $oastCfgHost)) { Deny "scope.oast.server '$($oastCfg.server)' is a public ProjectDiscovery interactsh host; configure a self-hosted interactsh server (tools/runner/Start-Interactsh.ps1)" }
  $iservers = @(Get-FlagValues $ToolArgs @('iserver', 'interactsh-server') | ForEach-Object { $_ })
  # -ni=false after a -ni would switch interactsh (and its public default servers) back on
  $niFalse = @($ToolArgs | Where-Object { "$_" -match '^-{1,2}(ni|no-interactsh)=' -and "$_" -notmatch '^-{1,2}(ni|no-interactsh)=true$' })
  if ($niFalse.Count -gt 0) { Deny "nuclei '$($niFalse[0])' would re-enable interactsh; use -ni (or -iserver <scope.oast.server>)" }
  $hasNi = @($ToolArgs | Where-Object { "$_" -match '^-{1,2}(ni|no-interactsh)(=true)?$' }).Count -gt 0
  foreach ($iv in $iservers) {
    $ih = Get-OastHost $iv
    if (-not $ih -or (Test-PublicOastHost $ih)) {
      Deny "nuclei -iserver '$iv' is a public (or empty) interactsh/OAST host; target names would reach a third party. Use -ni, or a self-hosted server set in scope.oast.server (tools/runner/Start-Interactsh.ps1)"
    }
    if (-not $oastCfgHost) { Deny "nuclei -iserver '$iv' requires scope.oast.server to name the same self-hosted interactsh server (fail closed)" }
    if ($ih -ne $oastCfgHost) { Deny "nuclei -iserver '$iv' does not match scope.oast.server '$($oastCfg.server)' (only the engagement's own interactsh server is allowed)" }
  }
  if ($iservers.Count -eq 0 -and -not $hasNi) {
    if ($oastCfg -and $oastCfg.requireExplicit -eq $true) { Deny "nuclei must run with -ni or -iserver <scope.oast.server> (scope.oast.requireExplicit = true)" }
    $oastAddNi = $true
  }

  # ---- S-7: exploit-payload template denylist (KEV fast-lane checks stay version detection only) ----
  $nucSel = @{
    Ids  = @(Get-FlagValues $ToolArgs @('id', 'template-id') | ForEach-Object { $_ }) + @(Get-FlagValues $ToolArgs @('t', 'templates', 'it', 'include-templates') | ForEach-Object { $_ })
    Tags = @(Get-FlagValues $ToolArgs @('tags', 'itags', 'include-tags') | ForEach-Object { $_ })
  }
  if (($nucSel.Ids.Count + $nucSel.Tags.Count) -gt 0) {
    $denyPath = Join-Path $PSScriptRoot '..\..\data\guard\nuclei-payload-denylist.json'
    $denyList = $null
    try { $denyList = Get-Content -LiteralPath $denyPath -Raw -Encoding UTF8 | ConvertFrom-Json } catch { $denyList = $null }
    if (-not $denyList -or -not $denyList.templateIds -or -not $denyList.tags) {
      Deny "nuclei template selection cannot be checked: exploit-payload denylist $denyPath is missing or unreadable (fail closed)"
    }
    $denyIds = @($denyList.templateIds | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    $denyTags = @($denyList.tags | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    $denyPaths = @($denyList.pathPatterns | Where-Object { $_ })
    if ($scope.nucleiPayloadDenylistExtra) {
      $denyIds += @($scope.nucleiPayloadDenylistExtra.templateIds | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
      $denyTags += @($scope.nucleiPayloadDenylistExtra.tags | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    }
    foreach ($sel in $nucSel.Ids) {
      foreach ($one in ("$sel" -split ',')) {
        $one = $one.Trim(); if (-not $one) { continue }
        $leafId = ([IO.Path]::GetFileName(($one -replace '\\', '/').TrimEnd('/')) -replace '(?i)\.ya?ml$', '').ToLowerInvariant()
        if ($denyIds -contains $leafId -or $denyIds -contains $one.ToLowerInvariant()) {
          Deny "nuclei template '$one' is on the exploit-payload denylist (data/guard/nuclei-payload-denylist.json); KEV fast-lane checks are version detection only"
        }
        foreach ($pp in $denyPaths) { if ($one -match $pp) { Deny "nuclei template path '$one' matches exploit-payload denylist pattern '$pp'" } }
      }
    }
    foreach ($sel in $nucSel.Tags) {
      foreach ($one in ("$sel" -split ',')) {
        $one = $one.Trim().ToLowerInvariant(); if (-not $one) { continue }
        if ($denyTags -contains $one) { Deny "nuclei tag '$one' selects exploit-payload templates (data/guard/nuclei-payload-denylist.json); KEV fast-lane checks are version detection only" }
      }
    }
  }
}

# ---- Rate cap from scope (SEC-13); $cap was validated against the 5000 pps hard cap above ----
$norm = $argline -replace '=', ' '
# Every rate value must be a plain decimal <= cap (no exponent/hex/unicode digits); includes nmap's
# single-dash and unambiguous-prefix long forms (-max-rate, --max-ra)
$rateName = '^(max-ra(te?)?|min-ra(te?)?|rate|rl|rate-limit)$'
$hasMaxRate = $false; $hasRl = $false
for ($i = 0; $i -lt $ToolArgs.Count; $i++) {
  $a = "$($ToolArgs[$i])"
  if ($a -notlike '-*') { continue }
  $parts = $a -split '=', 2; $rn = $parts[0] -replace '^-{1,2}', ''
  if ($rn -notmatch $rateName) { continue }
  $rv = if ($parts.Count -eq 2) { $parts[1] } elseif ($i + 1 -lt $ToolArgs.Count) { $i++; "$($ToolArgs[$i])" } else { '' }
  if ($rv -notmatch '^[0-9]+(\.[0-9]+)?$') { Deny "$($parts[0]) '$rv' is not a plain decimal rate (scope maxRatePps $cap)" }
  if ([double]::Parse($rv, [Globalization.CultureInfo]::InvariantCulture) -gt $cap) { Deny "$($parts[0]) $rv exceeds scope maxRatePps $cap" }
  if ($rn -eq 'max-rate') { $hasMaxRate = $true }
  if ($rn -eq 'rl' -or $rn -eq 'rate-limit') { $hasRl = $true }
}
if ($norm -match '(?i)(^|\s)(-T\s*(5|insane)|--timing\s+5)\b') { Deny 'timing template T5/insane is prohibited' }
if ($toolLeaf -eq 'nmap'   -and -not $hasMaxRate) { $ToolArgs += @('--max-rate', "$cap") }
if ($toolLeaf -eq 'nuclei' -and -not $hasRl) { $ToolArgs += @('-rl', "$([math]::Min(50, $cap))") }
if ($toolLeaf -eq 'nuclei' -and $Tier -eq 1) {
  # Tier 1 never runs the default template set unfiltered: always exclude disruptive tags
  $etVals = @()
  for ($i = 0; $i -lt $ToolArgs.Count; $i++) {
    $parts = "$($ToolArgs[$i])" -split '=', 2; $en = $parts[0] -replace '^-{1,2}', ''
    if ($en -ne 'etags' -and $en -ne 'exclude-tags') { continue }
    if ($parts.Count -eq 2) { $etVals += $parts[1] -split ',' } elseif ($i + 1 -lt $ToolArgs.Count) { $etVals += "$($ToolArgs[$i + 1])" -split ',' }
  }
  $needEt = @('dos','intrusive','fuzz','brute') | Where-Object { $etVals -notcontains $_ }
  if ($needEt) { $ToolArgs += @('-etags', 'dos,intrusive,fuzz,brute') }
}
if ($oastAddNi) {
  $ToolArgs += @('-ni')
  [void](Write-Log "NOTE    nuclei OAST: neither -ni nor -iserver given; added -ni (no third-party interactsh callbacks) task=$TaskId")
}
# Defensive tools: forced safety arguments (no live verification, no self-update, no browser, redaction)
# and one normalised JSON output under evidence/defensive/<tool>/ for the discovery-lane parsers.
$defOutPath = ''; $defOutKind = ''
if ($defSpec) {
  $curFlags = @($ToolArgs | Where-Object { "$_" -like '-*' } | ForEach-Object { ("$_" -split '=', 2)[0] -replace '^-{1,2}', '' })
  if ($defSpec.liveVerification -and -not $defVerifyRequested -and $curFlags -cnotcontains "$($defSpec.liveVerification.disableFlag)") {
    $ToolArgs += @("--$($defSpec.liveVerification.disableFlag)")
  }
  foreach ($aa in @($defSpec.autoAppend)) {
    if (-not $aa) { continue }
    $hit = $false; foreach ($u in @($aa.unless)) { if ($u -and $curFlags -ccontains "$u") { $hit = $true } }
    if (-not $hit) { $ToolArgs += @($aa.args | ForEach-Object { "$_" }) }
  }
  $jo = $defSpec.jsonOutput
  if ($jo) {
    $hit = $false; foreach ($u in @($jo.unless)) { if ($u -and $curFlags -ccontains "$u") { $hit = $true } }
    if (-not $hit) {
      $defOutKind = "$($jo.kind)"
      $lbl = (("{0}_{1}" -f $(if ($TaskId) { $TaskId } else { $toolLeaf }), $Target) -replace '[^\w\.-]+', '_')
      if ($lbl.Length -gt 80) { $lbl = $lbl.Substring(0, 80) }
      $lbl = "{0}_{1}" -f $lbl, (Get-Date).ToString('yyyyMMddTHHmmss')
      $defBase = Join-Path (Join-Path (Join-Path $EngagementDir 'evidence') 'defensive') ($toolLeaf -replace '[^\w\.-]+', '_')
      $defOutPath = if ($defOutKind -eq 'file') { Join-Path $defBase ("$lbl.$($jo.ext)") } elseif ($defOutKind -in @('dir', 'cwd')) { Join-Path $defBase $lbl } else { '' }
      if ($defOutPath) { $defOutPath = Get-PsFullPath $defOutPath }
      $ToolArgs += @($jo.args | ForEach-Object { "$_".Replace('{out}', $defOutPath) })
    }
  }
}
$argline = Get-DisplayArgLine $ToolArgs

# ---- Tier-2 & Tier-3 Governance Gates -------------------------------------
$approvalsPath = Join-Path $EngagementDir "approvals.json"
$approvalRecord = $null
$approvalArgsBound = $false
if ($Tier -ge 2) {
  if (-not $TaskId) { Deny "Tier-$Tier requires -TaskId (approvals are matched per task)" }
  if (-not (Test-Path $approvalsPath)) { Deny "Tier-$Tier action requires an approval in $approvalsPath (none found)" }
  try { $approvals = Get-Content $approvalsPath -Raw -Encoding UTF8 | ConvertFrom-Json }
  catch { Deny "approvals.json unreadable: $($_.Exception.Message)" }
}

if ($Tier -eq 2) {
  $match = Find-GuardApproval $approvals.tasks $TaskId $Tool $Target 2 $now $callerArgsSha256 "$($scope.engagementId)"
  if (-not $match.Item) {
    Deny "Tier-2 action requires explicit, unexpired human approval in $approvalsPath ($($match.Reason))"
  }
  $approvalRecord = $match.Item
  $approvalArgsBound = [bool]$match.ArgsBound
  if (-not $approvalArgsBound) {
    # AI-3 backward compatibility: an approval without argsSha256 still counts at Tier 2, with a warning
    if ($defVerifyRequested) { Deny "live secret verification needs an approval bound to the exact arguments (argsSha256 $callerArgsSha256; tools/runner/Get-ArgsSha256.ps1)" }
    Write-Warning "Tier-2 approval for '$TaskId' is not bound to an argument vector (no argsSha256); these arguments hash to $callerArgsSha256"
    [void](Write-Log "APPROVAL-UNBOUND task=$TaskId tier=2 argsSha256=$callerArgsSha256 (approval has no argsSha256; accepted for backward compatibility)")
  }
  [void](Write-Log "TIER2-APPROVED  task=$TaskId approvedBy='$($approvalRecord.approvedBy)' approvedAt='$(Format-GuardInstant $approvalRecord.approvedAt)' expiresAt='$(Format-GuardInstant $approvalRecord.expiresAt)'")
}

if ($Tier -eq 3) {
  # Tier 3 is heavily restricted for final hardening & Purple-Team control verification:
  # Gate 1: Must be explicitly unlocked in scope.json under tier3Governance
  if (-not $scope.tier3Governance -or $scope.tier3Governance.enabled -ne $true) {
    Deny "Tier-3 execution is locked in scope.json (set tier3Governance.enabled = true for final hardening review)"
  }
  if ($scope.tier3Governance.socNotified -ne $true) {
    Deny "Tier-3 execution requires scope.tier3Governance.socNotified = true"
  }
  if (-not $scope.tier3Governance.changeWindowTicket) {
    Deny "Tier-3 execution requires a valid scope.tier3Governance.changeWindowTicket reference"
  }

  # Gate 2: Requires Dual Sign-off (two different people), Rollback Plan, and Unexpired Approval Window
  $match = Find-GuardApproval $approvals.tasks $TaskId $Tool $Target 3 $now $callerArgsSha256 "$($scope.engagementId)"
  if (-not $match.Item) {
    Deny "Tier-3 final hardening verification requires unexpired dual approval (approvedBy + cisoSignoffBy + rollbackPlan) in $approvalsPath ($($match.Reason))"
  }
  $approvalRecord = $match.Item
  $approvalArgsBound = [bool]$match.ArgsBound
  # AI-3: Tier 3 never accepts an approval that is not bound to the exact argument vector
  if (-not $approvalArgsBound) { Deny "Tier-3 approval for '$TaskId' must carry argsSha256 (these arguments hash to $callerArgsSha256; tools/runner/Get-ArgsSha256.ps1)" }
  # Gate 3: tier3Governance.maxDurationMinutes bounds how long after sign-off Tier 3 may run
  $maxMin = 0
  if ($null -ne $scope.tier3Governance.maxDurationMinutes -and [int]::TryParse("$($scope.tier3Governance.maxDurationMinutes)", [ref]$maxMin) -and $maxMin -gt 0) {
    $appAt = ConvertTo-GuardInstant $approvalRecord.approvedAt
    if (-not $appAt) { Deny "Tier-3 approval for '$TaskId' has no valid zone-qualified approvedAt (needed for maxDurationMinutes)" }
    if ($now -gt $appAt.AddMinutes($maxMin)) { Deny "Tier-3 approval for '$TaskId' is older than tier3Governance.maxDurationMinutes ($maxMin min since $($approvalRecord.approvedAt))" }
  }
  [void](Write-Log "TIER3-DUAL-APPROVED  task=$TaskId admin='$($approvalRecord.approvedBy)' executive='$($approvalRecord.cisoSignoffBy)' approvedAt='$(Format-GuardInstant $approvalRecord.approvedAt)' expiresAt='$(Format-GuardInstant $approvalRecord.expiresAt)' ticket='$($scope.tier3Governance.changeWindowTicket)'")
}

# ---- Ownership verification (OWN, release blocker; requirement rows 3 and 16) ----
# Private/non-routable targets need no proof at any tier (home/LAN stays zero-friction). A public target
# (IPv4, CIDR, or a name resolving to any public address) and every cloud target needs a VALID record in
# <engagement>/ownership/ownership-verification.json: verified, made with the current scope.json
# ownership.token, at most 30 days old. tools/Test-Ownership.ps1 (or python -m axoltek.ownership.verify)
# performs the DNS TXT / .well-known / cloud-tenant checks and writes that cache; the guard only reads it,
# so the scan decision itself makes no DNS/HTTP lookups for ownership.
$ownershipCachePath = Join-Path (Join-Path $EngagementDir 'ownership') 'ownership-verification.json'
$ownToken = if ($scope.ownership) { "$($scope.ownership.token)".Trim() } else { '' }
function Get-ValidOwnershipRecords {
  if (-not $ownToken -or -not (Test-Path -LiteralPath $ownershipCachePath)) { return ,@() }
  $cache = $null
  try { $cache = Get-Content -LiteralPath $ownershipCachePath -Raw -Encoding UTF8 | ConvertFrom-Json } catch { return ,@() }
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try { $tsha = (($sha.ComputeHash($script:Utf8NoBom.GetBytes($ownToken)) | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $sha.Dispose() }
  $nowO = [datetimeoffset]::Now
  $out = @()
  foreach ($r in @($cache.records)) {
    if (-not $r -or $r.verified -ne $true) { continue }
    if ("$($r.tokenSha256)".Trim().ToLowerInvariant() -ne $tsha) { continue }
    $at = ConvertTo-GuardInstant $r.verifiedAt
    if (-not $at -or $at -gt $nowO.AddMinutes(5) -or ($nowO - $at).TotalDays -gt 30) { continue }
    $out += $r
  }
  return ,$out
}
# Exactly what the operator must publish so the next run is allowed
function Get-OwnershipHint([string]$kind, [string]$subject) {
  $tok = if ($ownToken) { $ownToken } else { '<token: run tools\Test-Ownership.ps1 -NewToken first>' }
  $want = "axoltek-verify=$tok"
  if ($kind -eq 'cloud') { return "record the tenant/account id your own read-only credentials see: tools\Test-Ownership.ps1 -RecordCloud -CloudTarget $subject -ObservedAccountId <id> -RecordedBy <name>" }
  if ($kind -in @('ip', 'cidr')) {
    $o = ($subject -split '/')[0].Split('.')
    $zone = "$($o[2]).$($o[1]).$($o[0]).in-addr.arpa"
    $more = if ($kind -eq 'cidr' -and [int]($subject.Split('/')[1]) -lt 24) { " and in every other /24 reverse zone of $subject" } else { '' }
    $alt = if ($kind -eq 'ip') { ", or serve http(s)://$subject/.well-known/axoltek-verify.txt containing $tok" } else { '' }
    return "add DNS TXT `"$want`" at _axoltek-verify.$zone$more$alt; then run tools\Test-Ownership.ps1 -Verify"
  }
  $n = $subject.TrimEnd('.').ToLowerInvariant(); $labels = $n.Split('.')
  $parent = if ($labels.Count -gt 2) { ($labels[($labels.Count - 2)..($labels.Count - 1)]) -join '.' } else { $n }
  return "add DNS TXT `"$want`" at _axoltek-verify.$n (or at _axoltek-verify.$parent to cover all of $parent), or serve https://$n/.well-known/axoltek-verify.txt containing $tok; then run tools\Test-Ownership.ps1 -Verify"
}
# '' when $subject is covered by a valid record, else the deny reason (with the exact record to add)
function Get-OwnershipIssue([string]$kind, [string]$subject) {
  if (-not $ownToken) {
    return "target $subject is public/cloud and needs proof of ownership, but scope.json has no ownership.token. In the app, open AI-Adversary Defence > Ownership verification (public targets) and press Create token (if missing), then $(Get-OwnershipHint $kind $subject) (Advanced: tools\Test-Ownership.ps1 -NewToken)"
  }
  $recs = Get-ValidOwnershipRecords
  $covered = $false
  if ($kind -eq 'cloud') {
    $covered = @($recs | Where-Object { "$($_.kind)" -eq 'cloud' -and "$($_.subject)".Trim() -ieq $subject }).Count -gt 0
  } elseif ($kind -eq 'name') {
    $n = $subject.TrimEnd('.').ToLowerInvariant()
    foreach ($r in $recs) {
      $s = "$($r.subject)".Trim().TrimEnd('.').ToLowerInvariant()
      if (-not $s) { continue }
      if ("$($r.kind)" -eq 'domain' -and ($n -eq $s -or $n.EndsWith(".$s"))) { $covered = $true; break }
      if ("$($r.kind)" -eq 'host' -and $n -eq $s) { $covered = $true; break }
    }
  } else {
    $tr = Get-CidrRange $subject
    if (-not $tr) { return "target $subject cannot be parsed for the ownership check (fail closed)" }
    if ($tr.Bits -lt 16) { return "public target $subject is broader than /16; ownership is proven per /24 reverse zone, split the range" }
    if ($kind -eq 'ip' -and @($recs | Where-Object { "$($_.kind)" -eq 'host' -and "$($_.subject)".Trim() -eq $subject }).Count -gt 0) { $covered = $true }
    else {
      $blocks = @($recs | Where-Object { "$($_.kind)" -eq 'ipblock' } | ForEach-Object { Get-CidrRange "$($_.subject)".Trim() } | Where-Object { $_ })
      $units = @()
      if ($tr.Bits -ge 24) { $units = @($tr) }
      else { for ($u = $tr.First; $u -le $tr.Last; $u += 256) { $units += @{ First = $u; Last = $u + 255; Bits = 24 } } }
      $covered = $true
      foreach ($un in $units) {
        $hit = $false
        foreach ($b in $blocks) { if (Test-RangeContained $un $b) { $hit = $true; break } }
        if (-not $hit) { $covered = $false; break }
      }
      if ($blocks.Count -eq 0) { $covered = $false }
    }
  }
  if ($covered) { return '' }
  return "public target $subject has no valid ownership verification (verified with the current ownership.token within the last 30 days; cache $ownershipCachePath). To prove ownership, $(Get-OwnershipHint $kind $subject)"
}

# ---- Target scope validation (fail closed) --------------------------------
# Accepted target forms: canonical IPv4, canonical IPv4 CIDR, hostname, or scheme://host[:port]/path.
# IPv6, non-canonical numeric forms and anything else are refused (SEC-26, DOM-17, DOM-13).
# Defensive tools whose target is a local path, a container image or a cloud account (S-2) skip this
# network block and are validated in the 'else' branch below.
$inScope = $false
$tgtIsName = $false; $tgtIsIp = $false; $isTargetCidr = $false; $isUrl = $false
$pinnedIps = @(); $tgtIps = @(); $nameHow = ''; $defTargetValue = ''
if ($targetKind -eq 'network') {
$tgtHost = $Target.Trim()
$isUrl = ($tgtHost -match '^[a-zA-Z][a-zA-Z0-9+.-]*://')
if (Test-LooksLikeIpv6 ($tgtHost -replace '^[a-zA-Z][a-zA-Z0-9+.-]*://', '' -replace '/.*$', '')) {
  Deny "IPv6 targets are not supported by the scope guard (fail closed); use an in-scope IPv4 address or name"
}
if ($isUrl) {
  if ($tgtHost -match '[\s\\@]') { Deny "URL target '$Target' contains whitespace, a backslash or userinfo ('@')" }
  # SEC-26: scope-check the raw authority text the tool will see. [uri] silently canonicalizes
  # numeric hosts (http://012.024.1.1/ -> 10.20.1.1, http://10.1/ -> 10.0.0.1), which Go tools
  # parse differently, so the parsed host must equal the raw host or the target is refused.
  $rawHost = (($tgtHost -replace '^[a-zA-Z][a-zA-Z0-9+.-]*://', '') -replace '[/?#].*$', '') -replace ':\d*$', ''
  if (-not $rawHost) { Deny "URL target '$Target' has no host" }
  if ((Test-LooksLikeIpLiteral $rawHost) -and -not (Test-IsIpv4 $rawHost)) {
    Deny "URL host '$rawHost' is not a canonical dotted-quad IPv4 (leading zeros/octal/hex/short/integer forms are refused)"
  }
  $uriHost = ''
  try { $uriHost = ([uri]$tgtHost).Host } catch { Deny "URL target '$Target' cannot be parsed" }
  if (-not $uriHost) { Deny "URL target '$Target' has no host" }
  if ($uriHost.TrimEnd('.') -ine $rawHost.TrimEnd('.')) {
    Deny "URL host '$rawHost' is rewritten to '$uriHost' by the URL parser; refusing so the checked host is the one the tool receives (fail closed)"
  }
  $tgtHost = $uriHost
}
$isTargetCidr = (-not $isUrl) -and (Test-IsCidr $tgtHost)
if (-not $isTargetCidr -and -not (Test-IsIpv4 $tgtHost) -and (Test-LooksLikeIpLiteral $tgtHost)) {
  Deny "target '$tgtHost' is not a canonical dotted-quad IPv4/CIDR (leading zeros/octal/hex/short forms are refused)"
}
if (-not $isUrl -and -not $isTargetCidr -and $tgtHost -match '[/:?#]') {
  Deny "target '$Target' must be a bare IPv4/CIDR/hostname or a full URL (scheme://host[:port]/path)"
}
$tgtIsIp = (-not $isTargetCidr) -and (Test-IsIpv4 $tgtHost)
if (-not $isTargetCidr -and -not $tgtIsIp) {
  if (-not (Test-IsHostname $tgtHost)) { Deny "target host '$tgtHost' contains characters that are not valid in a hostname" }
}
$tgtIsName = (-not $isTargetCidr) -and (-not $tgtIsIp)

# Out-of-scope entries: canonical IPv4/CIDR ranges, exact names, or *.wildcards. A malformed or
# non-canonical IP-like entry would silently never match, so it fails closed instead.
$oosRanges = @(); $oosNames = @(); $oosWild = @()
foreach ($o in @($scope.outOfScope)) {
  if (-not $o) { continue }
  $oTrim = "$o".Trim()
  if (Test-LooksLikeIpv6 $oTrim) { [void](Write-Log "NOTE    IPv6 outOfScope entry '$oTrim' ignored (IPv6 targets are always refused)"); continue }
  $oR = Get-CidrRange $oTrim
  if ($oR) { $oosRanges += @{ Label = $oTrim; Range = $oR }; continue }
  if ($oTrim -match '/' -or (Test-LooksLikeIpLiteral $oTrim)) { Deny "outOfScope entry '$oTrim' is not a canonical IPv4 address or CIDR (fail closed)" }
  if ($oTrim.StartsWith('*.') -and (Test-IsHostname $oTrim.Substring(2))) { $oosWild += $oTrim; continue }
  if (Test-IsHostname $oTrim) { $oosNames += $oTrim; continue }
  Deny "outOfScope entry '$oTrim' is not a valid IPv4, CIDR, hostname or *.wildcard (fail closed)"
}

# 1a. Name-level exclusions (exact and wildcard)
if ($tgtIsName) {
  foreach ($n in @($oosNames + $oosWild)) {
    if (Test-NameMatches $tgtHost $n) { Deny "target $tgtHost is explicitly OUT of scope ($n)" }
  }
}

# 1b. Out-of-scope hostnames are also excluded by address: a DC excluded by name is not reachable
#     through its IP (SEC-12). If such a name cannot be resolved the guard cannot prove the target
#     is not that host, so it fails closed.
foreach ($n in $oosNames) {
  $r = Resolve-GuardName $n
  if ($r.Error) {
    if ($n -match 'example\.(com|org|net|co\.nz)' -or $n -match 'company-example') {
      [void](Write-Log "WARN    Ignoring unresolvable placeholder outOfScope host '$n'")
      continue
    }
    Deny-OrWarn "out-of-scope host '$n' does not resolve ($($r.Error)); the guard cannot prove the target is not that host, so EVERY scan is refused while it does not resolve (listing its IP as well does not lift this). Fix DNS, or remove the name from outOfScope and list its IPv4 address(es) instead"
    continue
  }
  foreach ($ip in $r.V4) { $oosRanges += @{ Label = "$n ($ip)"; Range = (Get-CidrRange $ip) } }
}

# 1c. Address set of the target
$tgtIps = @()
$excludeVals = @()
if ($toolLeaf -eq 'nmap') { $excludeVals = Get-FlagValues $ToolArgs @('exclude') }
elseif ($toolLeaf -eq 'nuclei') { $excludeVals = Get-FlagValues $ToolArgs @('eh', 'exclude-hosts') }
# DNS TOCTOU / rebinding: a name is resolved exactly ONCE here. Every check below uses this address
# set, and it is pinned ($pinnedIps) for execution (see "DNS pinning" before the tool runs).
$pinnedIps = @()
if ($tgtIsIp) { $tgtIps = @($tgtHost) }
elseif ($tgtIsName) {
  $tr = Resolve-GuardName $tgtHost
  if ($tr.Error) { Deny-OrWarn "hostname $tgtHost does not resolve ($($tr.Error)); a name is only scanned once its addresses are checked (fail closed)" }
  elseif ($tr.V4.Count -eq 0) { Deny "hostname $tgtHost resolves only to IPv6 ($($tr.V6 -join ', ')), which the guard cannot scope-check (fail closed)" }
  else {
    $tgtIps = @($tr.V4 | Select-Object -Unique)
    $pinnedIps = $tgtIps
    [void](Write-Log "RESOLVE $tgtHost canonical='$($tr.Canonical)' ipv4=$($tr.V4 -join ',') ipv6=$($tr.V6 -join ',') resolvedName=$tgtHost pinnedIps=$($pinnedIps -join ',')")
  }
}

# 1d. Address-level exclusions: exact IPv4/CIDR containment, never substring or prefix matching
foreach ($oe in $oosRanges) {
  if ($isTargetCidr) {
    $tRange = Get-CidrRange $tgtHost
    if (Test-RangeOverlaps $tRange $oe.Range) {
      # A CIDR sweep that overlaps an exclusion is allowed ONLY when one canonical --exclude
      # (nmap) / -exclude-hosts (nuclei) entry fully covers the excluded range
      if (-not (Test-ExclusionCovers $excludeVals $oe.Range)) {
        Deny "target CIDR $tgtHost overlaps out-of-scope $($oe.Label) and no exclusion entry covers it"
      }
    }
  } else {
    foreach ($ip in $tgtIps) {
      if (Test-RangeContained (Get-CidrRange $ip) $oe.Range) {
        if ($tgtIsName) { Deny "hostname $tgtHost resolves to $ip which falls in out-of-scope $($oe.Label)" }
        else { Deny "target $ip falls in out-of-scope $($oe.Label)" }
      }
    }
  }
}

# 2. In-scope inclusion check
$inScopeRanges = @()
foreach ($c in @($scope.inScopeCidrs)) { if ($c) { $cr = Get-CidrRange "$c".Trim(); if ($cr) { $inScopeRanges += $cr } } }
foreach ($h in @($scope.inScopeHosts)) { if ($h) { $hr = Get-CidrRange "$h".Trim(); if ($hr) { $inScopeRanges += $hr } } }
function Test-IpInRanges([string]$ip, $ranges) {
  $r = Get-CidrRange $ip
  foreach ($sr in @($ranges)) { if (Test-RangeContained $r $sr) { return $true } }
  return $false
}

# Containment rules for EVERY address a target name resolves to; returns the deny reason or ''.
# Used for the single check-time resolution and again for the execution-time re-resolution of URL
# tools, so both resolutions face identical rules. $how = 'host' (listed in inScopeHosts) or 'domain'.
function Get-NameAddressIssue([string]$name, [string[]]$ips, [string]$how) {
  foreach ($ip in @($ips)) {
    if (-not (Test-IsIpv4 $ip)) { return "hostname $name resolves to '$ip', which is not a canonical IPv4 address (fail closed)" }
    foreach ($oe in $oosRanges) {
      if (Test-RangeContained (Get-CidrRange $ip) $oe.Range) { return "hostname $name resolves to $ip which falls in out-of-scope $($oe.Label)" }
    }
    if (Test-IpInRanges $ip $inScopeRanges) { continue }
    if ($how -eq 'domain') {
      # Domain authorization covers names, not whatever infrastructure they point at: every resolved
      # address must also be inside inScopeCidrs/inScopeHosts (blocks third-party SaaS/CDN CNAMEs).
      return "hostname $name matches inScopeDomains but resolves to $ip, which is outside inScopeCidrs/inScopeHosts (third-party or unlisted infrastructure; add the address to scope only with the owner's written authorization)"
    }
    # inScopeHosts name outside the in-scope ranges (e.g. an external SaaS host): never internal,
    # loopback, link-local/cloud metadata, multicast or reserved space (DNS rebinding / internal pivot)
    $special = Get-SpecialUseLabel $ip
    if ($special) {
      return "inScopeHosts name $name resolves to $ip ($special), which is outside inScopeCidrs/inScopeHosts; refusing a listed name that points at internal/special-use space (possible DNS rebinding; list the address in scope if it is genuinely authorized)"
    }
    if ($scope.allowPublicTargets -ne $true) {
      return "inScopeHosts name $name resolves to public address $ip outside inScopeCidrs/inScopeHosts; set allowPublicTargets:true only with written ownership evidence"
    }
  }
  return ''
}

if ($tgtIsIp) {
  $inScope = Test-IpInRanges $tgtHost $inScopeRanges
} elseif ($isTargetCidr) {
  $tRange = Get-CidrRange $tgtHost
  foreach ($c in @($scope.inScopeCidrs)) {
    if (-not $c) { continue }
    $cRange = Get-CidrRange "$c"
    if ($cRange -and (Test-RangeContained $tRange $cRange)) { $inScope = $true; break }
  }
} else {
  # A name listed in inScopeHosts is authorized by name, but EVERY resolved address must still pass
  # Get-NameAddressIssue (outOfScope, and no internal/special-use space outside the in-scope ranges).
  $byHost = $false
  foreach ($h in @($scope.inScopeHosts)) { if ($h -and -not ("$h".StartsWith('*.')) -and (Test-NameMatches $tgtHost "$h")) { $byHost = $true; break } }
  $byDomain = $false
  if (-not $byHost) {
    foreach ($d in @($scope.inScopeDomains)) { if ($d -and (Test-NameMatches $tgtHost "$d")) { $byDomain = $true; break } }
  }
  $nameHow = if ($byHost) { 'host' } elseif ($byDomain) { 'domain' } else { '' }
  if ($nameHow) {
    $inScope = $true
    if ($tgtIps.Count -eq 0 -and -not $planOnly) { $inScope = $false }
    $nameIssue = Get-NameAddressIssue $tgtHost $tgtIps $nameHow
    if ($nameIssue) { Deny $nameIssue }
  }
}

if (-not $inScope) {
  Deny "target $Target is not within any in-scope CIDR, host, or domain (fail closed)"
}

# Ownership gate (OWN): only public targets need proof; private/LAN targets pass untouched
$ownSubject = ''; $ownKind = ''
if ($isTargetCidr) { if (Test-IsPublicV4 $tgtHost) { $ownSubject = $tgtHost; $ownKind = 'cidr' } }
elseif ($tgtIsIp) { if (Test-IsPublicV4 $tgtHost) { $ownSubject = $tgtHost; $ownKind = 'ip' } }
elseif ($tgtIsName -and @($tgtIps | Where-Object { Test-IsPublicV4 $_ }).Count -gt 0) { $ownSubject = $tgtHost; $ownKind = 'name' }
if ($ownSubject) {
  $ownIssue = Get-OwnershipIssue $ownKind $ownSubject
  if ($ownIssue) { Deny-OrWarn $ownIssue }
  else { [void](Write-Log "OWNERSHIP-VERIFIED $ownKind $ownSubject (valid record in ownership/ownership-verification.json)") }
}
} else {
  # ---- Non-network targets of defensive tools (S-2): local path, container image, cloud account ----
  $tv = $Target.Trim()
  if (-not $tv -or $tv -match '["\r\n]') { Deny "$toolLeaf target '$Target' is empty or contains quote/newline characters" }
  if ($tv.StartsWith('-')) { Deny "$toolLeaf target '$tv' must not start with '-'" }
  if ($targetKind -eq 'path') {
    if ($tv -match '^[a-zA-Z][a-zA-Z0-9+.-]*://') { Deny "$toolLeaf target must be a local filesystem path, not a URL ('$tv'); clone/download it locally first" }
    if ($tv -match '^(\\\\|//)') { Deny "$toolLeaf target '$tv' is a UNC/network path; copy or clone it locally first" }
    $fullPath = (Get-PsFullPath $tv).TrimEnd('\', '/')
    if (-not $fullPath) { $fullPath = Get-PsFullPath $tv }
    if (-not (Test-Path -LiteralPath $fullPath)) { Deny "$toolLeaf path target '$fullPath' does not exist" }
    $scopePaths = @($scope.inScopePaths | Where-Object { "$_".Trim() })
    if ($scopePaths.Count -gt 0) {
      $pathOk = $false
      foreach ($sp in $scopePaths) {
        $spFull = (Get-PsFullPath "$sp".Trim()).TrimEnd('\', '/')
        if ($fullPath -ieq $spFull -or $fullPath.StartsWith("$spFull\", [StringComparison]::OrdinalIgnoreCase) -or $fullPath.StartsWith("$spFull/", [StringComparison]::OrdinalIgnoreCase)) { $pathOk = $true; break }
      }
      if (-not $pathOk) { Deny "$toolLeaf path '$fullPath' is not inside any scope.inScopePaths entry (fail closed)" }
    } else {
      [void](Write-Log "NOTE    $toolLeaf path target $fullPath (no scope.inScopePaths configured; local read-only scan)")
    }
    $defTargetValue = $fullPath
  } elseif ($targetKind -eq 'image') {
    if ($tv -notmatch '^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$' -or $tv -match '://|\.\.') { Deny "$toolLeaf image reference '$tv' is not a valid container image reference (registry/name[:tag][@sha256:digest])" }
    $scopeImages = @($scope.inScopeImages | Where-Object { "$_".Trim() })
    if ($scopeImages.Count -gt 0 -and @($scopeImages | Where-Object { $tv.StartsWith("$_".Trim(), [StringComparison]::OrdinalIgnoreCase) }).Count -eq 0) {
      Deny "$toolLeaf image '$tv' does not start with any scope.inScopeImages prefix (fail closed)"
    }
    $defTargetValue = $tv
  } elseif ($targetKind -eq 'cloud') {
    if ($tv -notmatch '^(aws|azure|gcp|kubernetes|m365|github|aliyun|oci):[A-Za-z0-9._@/-]{1,128}$') { Deny "$toolLeaf cloud target '$tv' must be '<provider>:<account/tenant/project id>' (e.g. aws:123456789012)" }
    $cProv = $tv.Split(':')[0].ToLowerInvariant(); $cAcct = $tv.Substring($cProv.Length + 1)
    if ($cProv -cne $defSubName) { Deny "$toolLeaf subcommand '$defSubName' does not match the cloud target provider '$cProv'" }
    $listed = @($scope.cloudAccounts | Where-Object { $_ -and "$($_.provider)".Trim() -ieq $cProv -and "$($_.accountId)".Trim() -ieq $cAcct }).Count -gt 0
    if (-not $listed) { Deny "cloud account '$tv' is not listed in scope.cloudAccounts ({provider, accountId}); add it only with the owner's written authorization" }
    $ownIssue = Get-OwnershipIssue 'cloud' $tv.ToLowerInvariant()
    if ($ownIssue) { Deny-OrWarn $ownIssue }
    else { [void](Write-Log "OWNERSHIP-VERIFIED cloud $tv (tenant/account match recorded)") }
    $defTargetValue = $tv
  }
  $inScope = $true
}

if ($CheckOnly) { [void](Write-Log "CHECKONLY-APPROVED tier=$Tier task=$TaskId tool=$toolLeaf target=$Target"); exit 0 }

# ---- DNS pinning (TOCTOU / rebinding) --------------------------------------
# The scope decision above was made on ONE resolution ($pinnedIps). Handing the tool the NAME would
# let it resolve again and a target-controlled DNS answer could change in between. So:
#  - nmap, the .ps1 validation tool and other positional-target tools run against the pinned IP
#    (nmap scans only the first address of a name unless --resolve-all, so the same applies here);
#  - URL tools (nuclei/httpx -u) keep the name, because swapping the host for an IP breaks TLS SNI and
#    virtual hosts. They are re-resolved immediately before execution instead, and refused if the
#    re-resolution is empty/IPv6-only or any address fails the same checks (a different but fully
#    in-scope set is logged, not refused: round-robin names rotate). RESIDUAL RISK: the tool still resolves
#    the name itself, so a rebinding inside that last window (or a per-connection answer the tool
#    receives) is not caught here; full fix: P3 guard broker connects by IP.
$isUrlTool = ($toolLeaf -in @('nuclei', 'httpx'))
# Defensive network tools (testssl.sh, PingCastle) also keep the name: TLS SNI / Kerberos need it (S-2)
$keepsName = ($isUrlTool -or ($defSpec -and $targetKind -eq 'network'))
$execTargets = @($Target)
$reResolvedIps = @()
if ($tgtIsName -and $pinnedIps.Count -gt 0 -and -not $keepsName -and -not $isUrl) {
  $execTargets = @(if ($toolLeaf -eq 'nmap' -and @($ToolArgs | Where-Object { "$_" -match '^-{1,2}resolve-all$' }).Count -gt 0) { $pinnedIps } else { $pinnedIps[0] })
  [void](Write-Log "PIN     $tgtHost -> $($execTargets -join ',') (tool=$toolLeaf runs against the pinned IP; original name kept in the manifest)")
}

# ---- Execute & Record Cryptographic Evidence ------------------------------
# nuclei/httpx take their target via -u (never from ToolArgs, see allowlist above). @(...) around the
# whole if: an if-expression unrolls a one-element array to a [string], and splatting a string passes
# its CHARACTERS ("1 . 2 . 3 . 4"), which nmap would read as separate (out-of-scope) targets.
# Defensive tools: positional / flag:<name> / file-url / none, from data/guard/defensive-tools.json (S-2)
function Get-DefTargetArgs {
  $tvx = if ($targetKind -eq 'network') { $Target } else { $defTargetValue }
  if ($targetVia -eq 'none') { return }
  if ($targetVia -eq 'file-url') { $fu = ($tvx -replace '\\', '/'); if ($fu -match '^[A-Za-z]:/') { $fu = "/$fu" }; return ('file://' + $fu) }
  if ($targetVia -like 'flag:*') { return @($targetVia.Substring(5), $tvx) }
  return $tvx
}
$targetArgs = @(if ($isUrlTool) { '-u', $Target } elseif ($defSpec) { Get-DefTargetArgs } else { $execTargets })
$cmd = "$Tool $argline $($targetArgs -join ' ')".Trim()
if ($planOnly -and $script:planWarnCount -gt 0) {
  Write-Host "WOULD BE REFUSED [Tier-$Tier] ($($script:planWarnCount) scope problem(s) above; a real run denies this until they are fixed): $cmd" -ForegroundColor Yellow
} else {
  Write-Host "APPROVED [Tier-$Tier]: $cmd" -ForegroundColor Green
}
if ($DryRun) {
  [void](Write-Log "DRYRUN  tier=$Tier task=$TaskId cmd=$cmd")
  exit 0
}

$resolvedTool = $Tool
$isPsScript = ($Tool -match '\.ps1$')
if ($isPsScript) {
  $cand1 = Join-Path $PSScriptRoot "..\$Tool"
  $cand2 = Join-Path $PSScriptRoot $Tool
  if (Test-Path $cand1) { $resolvedTool = (Resolve-Path $cand1).Path }
  elseif (Test-Path $cand2) { $resolvedTool = (Resolve-Path $cand2).Path }
  else { Deny "script '$Tool' not found in tools/ or runner/" }
} else {
  # Launch the identity-checked full path, never the bare name: a same-named program earlier on PATH
  # (e.g. a Python venv's httpx.exe) must never be run in place of ProjectDiscovery httpx. The bare name
  # stays the policy key ($toolLeaf, approvals, argsSha256 are unchanged).
  $rt = Resolve-AxoltekTool $Tool
  if ($rt.Path) {
    $resolvedTool = $rt.Path
    if ($rt.Checked) { [void](Write-Log "TOOL    $Tool -> $resolvedTool (identity verified) task=$TaskId") }
  } elseif ($rt.Impostor) {
    Deny "a different program named '$Tool' was found ($($rt.Impostor)); install $($rt.Expect) (tools/install.ps1)"
  } elseif (-not (Get-Command $Tool -ErrorAction SilentlyContinue)) {
    Deny "tool '$Tool' not found on PATH (install via tools/install.ps1)"
  } elseif ($rt.Checked) {
    Deny "tool '$Tool' not found (install $($rt.Expect) via tools/install.ps1)"
  }
}

# URL tools keep the name (SNI/vhosts): re-resolve as late as possible and require EVERY re-resolved
# address to pass the same rules (see "DNS pinning" above for the residual risk). The set itself may
# differ from the check-time set: round-robin names (ELB, CloudFront, other CDNs) rotate which subset
# of A records each query returns, so an identical-set rule denied them intermittently. A changed set
# is logged (both sets and the difference) and kept in the manifest; it is denied only when it is
# empty, IPv6-only, or any address fails Get-NameAddressIssue (a rebinding to internal space does).
if ($tgtIsName -and $pinnedIps.Count -gt 0 -and ($isUrlTool -or $isUrl -or $keepsName)) {
  $rr = Resolve-GuardName $tgtHost
  if ($rr.Error) { Deny "hostname $tgtHost no longer resolves at execution time ($($rr.Error)); pinned=$($pinnedIps -join ',') (fail closed)" }
  $reResolvedIps = @($rr.V4 | Select-Object -Unique)
  [void](Write-Log "RESOLVE $tgtHost (pre-execution re-check) ipv4=$($reResolvedIps -join ',') ipv6=$($rr.V6 -join ',') resolvedName=$tgtHost pinnedIps=$($pinnedIps -join ',')" -Required)
  if ($reResolvedIps.Count -eq 0) { Deny "hostname $tgtHost resolves only to IPv6 at execution time; pinned=$($pinnedIps -join ',') (fail closed)" }
  $reIssue = Get-NameAddressIssue $tgtHost $reResolvedIps $nameHow
  if ($reIssue) { Deny "pre-execution re-check (possible DNS rebinding, fail closed): $reIssue" }
  # A name that now resolves to public space needs ownership proof as well (OWN)
  if (@($reResolvedIps | Where-Object { Test-IsPublicV4 $_ }).Count -gt 0) {
    $reOwn = Get-OwnershipIssue 'name' $tgtHost
    if ($reOwn) { Deny "pre-execution re-check (fail closed): $reOwn" }
  }
  $pinSorted = @($pinnedIps | Sort-Object) -join ','
  $reSorted = @($reResolvedIps | Sort-Object) -join ','
  if ($pinSorted -ne $reSorted) {
    $onlyNow = @($reResolvedIps | Where-Object { $pinnedIps -notcontains $_ } | Sort-Object) -join ','
    $onlyChecked = @($pinnedIps | Where-Object { $reResolvedIps -notcontains $_ } | Sort-Object) -join ','
    [void](Write-Log "RESOLVE-CHANGED $tgtHost address set differs between scope check and execution (checked=$pinSorted now=$reSorted added=$onlyNow removed=$onlyChecked); every re-resolved address passed the scope rules, allowed (round-robin/CDN rotation)" -Required)
    Write-Warning "hostname $tgtHost re-resolved to a different address set (checked=$pinSorted now=$reSorted); all addresses are in scope, continuing."
  }
}

# ---- Evidence helpers (DOM-26) --------------------------------------------
$engRoot = (Get-PsFullPath $EngagementDir).TrimEnd('\', '/')
# Engagement-relative, forward-slash path so the manifest survives moving the folder
function Get-EvidenceRelPath([string]$path) {
  $full = (Get-PsFullPath $path)
  if ($full.StartsWith($engRoot + [IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) {
    return $full.Substring($engRoot.Length + 1).Replace('\', '/')
  }
  return $full.Replace('\', '/')
}
function Get-Sha256Hex([string]$path) {
  if ($path -and (Test-Path -LiteralPath $path -PathType Leaf)) { return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLower() }
  return ''
}
function Get-TextSha256Hex([string]$text) {
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try { return (($sha.ComputeHash($script:Utf8NoBom.GetBytes($text)) | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $sha.Dispose() }
}
# Never overwrite earlier evidence on a rerun: add a timestamp suffix instead
function Get-UniqueEvidencePath([string]$path) {
  if (-not (Test-Path -LiteralPath $path)) { return $path }
  $dir = Split-Path $path -Parent; $leaf = [IO.Path]::GetFileNameWithoutExtension($path); $ext = [IO.Path]::GetExtension($path)
  do { $cand = Join-Path $dir ("{0}_{1}{2}" -f $leaf, (Get-Date).ToString('yyyyMMddTHHmmssfff'), $ext) } while (Test-Path -LiteralPath $cand)
  return $cand
}

[void](Write-Log "RUN     tier=$Tier task=$TaskId cmd=$cmd argsSha256=$callerArgsSha256" -Required)
$eviDir = Join-Path $EngagementDir "evidence"
if (-not (Test-Path $eviDir)) { New-Item -ItemType Directory -Path $eviDir -Force | Out-Null }

if (-not $OutputFile) {
  $baseLabel = if ($TaskId) { "$TaskId`_$Target" } else { $cmd }
  $safeName = ($baseLabel -replace '[^\w\.-]+','_')
  if ($safeName.Length -gt 90) { $safeName = $safeName.Substring(0,90) }
  $OutputFile = Join-Path $eviDir ("{0}.txt" -f $safeName)
}
$OutputFile = Get-UniqueEvidencePath $OutputFile
# Normalised defensive-tool output location (S-2): evidence/defensive/<tool>/ must exist before the tool runs
if ($defOutPath) {
  $defOutDir = if ($defOutKind -eq 'file') { Split-Path $defOutPath -Parent } else { $defOutPath }
  if ($defOutDir -and -not (Test-Path -LiteralPath $defOutDir)) { New-Item -ItemType Directory -Path $defOutDir -Force | Out-Null }
}

# Hash the decision inputs before the tool runs (what the guard actually evaluated)
$scopeSha = Get-Sha256Hex $ScopePath
$approvalsSha = Get-Sha256Hex $approvalsPath

$exitCode = 1
try {
  $startTime = Get-Date
  $global:LASTEXITCODE = 0
  $toolFailed = $false
  # CQ-05: under Windows PowerShell 5.1 a native stderr line becomes an ErrorRecord, which
  # ErrorActionPreference=Stop would turn into an abort that truncates evidence.
  $prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
  # redactOutputJsonFields (S-2): JSON string fields of the tool's stdout that hold raw secrets
  $defRedactRe = ''
  if ($defSpec) {
    $rdf = @($defSpec.redactOutputJsonFields | Where-Object { "$_" -match '^[A-Za-z0-9_]+$' })
    if ($rdf.Count -gt 0) { $defRedactRe = '"(' + ($rdf -join '|') + ')"\s*:\s*"(?:[^"\\]|\\.)*"' }
  }
  try {
    if ($isPsScript) {
      $dTask = if ($TaskId) { $TaskId } else { "T2-VLAN-ISOLATION-01" }
      $extraPsArgs = if ($tgtIsName -and $tgtHost) { @('-TargetHost', $tgtHost) } else { @() }
      try { & $resolvedTool -DomainTask $dTask -Tier $Tier -EngagementDir $EngagementDir -ScopePath $ScopePath -Target $execTargets[0] @extraPsArgs *>&1 | Tee-Object -FilePath $OutputFile }
      catch { $toolFailed = $true; $_ | Out-String | Add-Content -LiteralPath $OutputFile -Encoding UTF8 }
    } elseif ($defOutKind -eq 'cwd' -and $defOutPath) {
      # Tools that write their report into the working directory (PingCastle): run inside the output folder
      $OutputFile = Get-PsFullPath $OutputFile
      if (-not (Test-Path -LiteralPath $defOutPath)) { New-Item -ItemType Directory -Path $defOutPath -Force | Out-Null }
      Push-Location -LiteralPath $defOutPath
      try { & $resolvedTool @ToolArgs @targetArgs *>&1 | Tee-Object -FilePath $OutputFile } finally { Pop-Location }
    } elseif ($defRedactRe) {
      # Secret scanners without their own redaction (trufflehog): the raw secret never reaches the console,
      # the evidence file or the manifest hash input
      & $resolvedTool @ToolArgs @targetArgs *>&1 | ForEach-Object { "$_" -replace $defRedactRe, '"$1":"***"' } | Tee-Object -FilePath $OutputFile
    } else {
      & $resolvedTool @ToolArgs @targetArgs *>&1 | Tee-Object -FilePath $OutputFile
    }
  } finally { $ErrorActionPreference = $prevEap }
  $exitCode = if ($toolFailed) { 1 } elseif ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { 0 }
  $durationSec = [math]::Round(((Get-Date) - $startTime).TotalSeconds, 2)

  $sha256 = Get-Sha256Hex $OutputFile

  # Files the tool wrote itself (nmap -oN/-oG/-oX/-oS/-oA, nuclei/httpx -o and exports)
  $outputs = @()
  $outFlags = @('oN', 'oG', 'oX', 'oS', 'o', 'output', 'je', 'json-export', 'jle', 'jsonl-export', 'se', 'sarif-export')
  $outFiles = @(Get-FlagValues $ToolArgs $outFlags | ForEach-Object { $_ })
  foreach ($pfx in @(Get-FlagValues $ToolArgs @('oA') | ForEach-Object { $_ })) { $outFiles += @("$pfx.nmap", "$pfx.gnmap", "$pfx.xml") }
  if ($defSpec) {
    # Defensive tools write their reports through these flags (gitleaks -r, testssl --jsonfile, ...)
    $outFiles += @(Get-FlagValues $ToolArgs @('r', 'report-path', 'jsonfile', 'jsonfile-pretty', 'csvfile', 'htmlfile', 'logfile', 'oJ', 'oj', 'oC', 'oH', 'oL', 'output-file') | ForEach-Object { $_ })
    if ($defOutPath -and $defOutKind -in @('dir', 'cwd') -and (Test-Path -LiteralPath $defOutPath -PathType Container)) {
      $outFiles += @(Get-ChildItem -LiteralPath $defOutPath -Recurse -File -ErrorAction SilentlyContinue | Select-Object -First 500 | ForEach-Object { $_.FullName })
    }
  }
  foreach ($of in ($outFiles | Where-Object { $_ } | Select-Object -Unique)) {
    if (Test-Path -LiteralPath $of -PathType Leaf) { $outputs += [ordered]@{ file = (Get-EvidenceRelPath $of); sha256 = (Get-Sha256Hex $of) } }
  }

  # Append-only, hash-chained JSONL manifest: each entry records the SHA-256 of the previous
  # line, so an edited or deleted entry breaks the chain. evidence-manifest.json is a derived view.
  $jsonlPath = Join-Path $eviDir "evidence-manifest.jsonl"
  # Serialize read-prev -> append -> refresh across concurrent guard processes (parallel scans)
  # so the append-only hash chain never interleaves. Named Global mutex keyed to this manifest
  # path; an abandoned mutex (a crashed prior holder) is still acquired and is not fatal.
  $manifestMutex = $null
  try { $manifestMutex = [System.Threading.Mutex]::new($false, "Global\AxoltekManifest_" + (Get-TextSha256Hex ((Get-PsFullPath $jsonlPath).ToLowerInvariant())).Substring(0,16)) } catch { $manifestMutex = $null }
  if ($manifestMutex) { try { [void]$manifestMutex.WaitOne() } catch [System.Threading.AbandonedMutexException] { } catch { } }
  try {
  $legacyPath = Join-Path $eviDir "evidence-manifest.json"
  $chainRestart = $null
  if (-not (Test-Path -LiteralPath $jsonlPath) -and (Test-Path -LiteralPath $legacyPath)) {
    # One-time import of a pre-JSONL manifest; an unparseable one is preserved, never reset
    $legacy = $null; $legacyOk = $true
    try { $legacy = Get-Content $legacyPath -Raw -Encoding UTF8 | ConvertFrom-Json } catch { $legacyOk = $false }
    $hasV1 = $legacyOk -and (@($legacy | Where-Object { $_ -and "$($_.schema)" -eq 'axoltek.evidence/v1' }).Count -gt 0)
    if (-not $legacyOk) {
      $bad = "$legacyPath.unreadable-$((Get-Date).ToString('yyyyMMddTHHmmss'))"
      Copy-Item -LiteralPath $legacyPath -Destination $bad
      [void](Write-Log "WARN    legacy evidence-manifest.json unreadable; preserved as $(Split-Path $bad -Leaf)")
    } elseif ($hasV1) {
      # DOM-26: the view holds hash-chained v1 entries but the authoritative JSONL is gone. Never
      # rebuild a chain from the (editable) view: preserve it and start a new, flagged chain.
      $orphan = "$legacyPath.orphan-$((Get-Date).ToString('yyyyMMddTHHmmss'))"
      Move-Item -LiteralPath $legacyPath -Destination $orphan
      $chainRestart = [ordered]@{ chainRestart = $true; orphanedView = (Split-Path $orphan -Leaf); orphanedViewSha256 = (Get-Sha256Hex $orphan) }
      [void](Write-Log "WARN    manifest JSONL missing; possible tampering. Derived view preserved as $(Split-Path $orphan -Leaf) (sha256=$($chainRestart.orphanedViewSha256)); a new chain starts with chainRestart=true")
    } else {
      $prevHash = ''
      foreach ($le in @($legacy | Where-Object { $_ })) {
        $imp = [ordered]@{}
        foreach ($pp in $le.PSObject.Properties) { $imp[$pp.Name] = $pp.Value }
        $imp['legacyImport'] = $true
        $imp['prevEntrySha256'] = $prevHash
        $impLine = ConvertTo-Json -InputObject $imp -Depth 6 -Compress
        [IO.File]::AppendAllText((Get-PsFullPath $jsonlPath), $impLine + "`n", $script:Utf8NoBom)
        $prevHash = Get-TextSha256Hex $impLine
      }
    }
  }
  $prevLine = ''
  $seq = 1
  if (Test-Path -LiteralPath $jsonlPath) {
    $existingLines = @([IO.File]::ReadAllLines((Get-PsFullPath $jsonlPath), $script:Utf8NoBom) | Where-Object { $_.Trim() })
    if ($existingLines.Count -gt 0) { $prevLine = $existingLines[-1]; $seq = $existingLines.Count + 1 }
  }
  $entry = [ordered]@{
    schema          = 'axoltek.evidence/v1'
    seq             = $seq
    timestamp       = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")
    taskId          = $TaskId
    tier            = $Tier
    tool            = $Tool
    target          = $Target
    command         = $cmd
    exitCode        = $exitCode
    durationSec     = $durationSec
    file            = (Get-EvidenceRelPath $OutputFile)
    sha256          = $sha256
    outputs         = @($outputs)
    inputs          = [ordered]@{ scopeSha256 = $scopeSha; approvalsSha256 = $approvalsSha }
    approval        = if ($approvalRecord) { [ordered]@{ approvedBy = "$($approvalRecord.approvedBy)"; approvedAt = (Format-GuardInstant $approvalRecord.approvedAt); expiresAt = (Format-GuardInstant $approvalRecord.expiresAt); cisoSignoffBy = "$($approvalRecord.cisoSignoffBy)" } } else { $null }
    collectedBy     = "$env:USERNAME@$env:COMPUTERNAME"
    prevEntrySha256 = if ($prevLine) { Get-TextSha256Hex $prevLine } else { '' }
  }
  if ($chainRestart) { foreach ($ck in $chainRestart.Keys) { $entry[$ck] = $chainRestart[$ck] } }
  # Optional fields (readers ignore unknown keys): the caller's argument hash (AI-3), whether the
  # approval was bound to it, and for defensive tools (S-2) the target kind and normalised output.
  $entry['argsSha256'] = $callerArgsSha256
  if ($approvalRecord) { $entry['approvalArgsBound'] = [bool]$approvalArgsBound }
  if ($defSpec) {
    $entry['targetKind'] = $targetKind
    $entry['defensiveOutput'] = [ordered]@{ tool = $toolLeaf; subcommand = $defSubName; kind = $defOutKind; path = $(if ($defOutPath) { Get-EvidenceRelPath $defOutPath } else { '' }); policySha256 = $defPolicySha }
  }
  # Optional axoltek.evidence/v1 fields (only for name targets; readers ignore unknown keys and the
  # chain hashes whole lines, so older entries/readers are unaffected): the name, the pinned
  # check-time addresses, what the tool was actually handed, and the pre-execution re-resolution.
  if ($tgtIsName -and $pinnedIps.Count -gt 0) {
    $entry['resolvedName'] = $tgtHost
    $entry['pinnedIps'] = @($pinnedIps)
    $entry['executedTarget'] = if ($keepsName) { $Target } else { ($execTargets -join ',') }
    if ($reResolvedIps.Count -gt 0) { $entry['reResolvedIps'] = @($reResolvedIps) }
  }
  $line = ConvertTo-Json -InputObject $entry -Depth 6 -Compress
  [IO.File]::AppendAllText((Get-PsFullPath $jsonlPath), $line + "`n", $script:Utf8NoBom)

  # Derived array view for existing readers (always a JSON array, CQ-14); rewritten atomically (CQ-09)
  try {
    $all = @([IO.File]::ReadAllLines((Get-PsFullPath $jsonlPath), $script:Utf8NoBom) | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json })
    Write-AtomicText $legacyPath (ConvertTo-Json -InputObject $all -Depth 6)
  } catch {
    [void](Write-Log "WARN    could not refresh evidence-manifest.json view: $($_.Exception.Message) (JSONL is authoritative)")
  }
  } finally {
    if ($manifestMutex) { try { $manifestMutex.ReleaseMutex() } catch { }; $manifestMutex.Dispose() }
  }

  [void](Write-Log "DONE    exit=$exitCode duration=${durationSec}s sha256=$sha256 out=$(Get-EvidenceRelPath $OutputFile) manifestSeq=$seq")
} catch {
  [void](Write-Log "ERROR   task=$TaskId msg=$($_.Exception.Message)")
  Write-Host "Execution error: $($_.Exception.Message)" -ForegroundColor Red
  exit 1
}
# Exit 2 is reserved for policy denials; a tool that itself exits 2 is reported as 10 (CQ-04)
if ($exitCode -eq 2) { exit 10 }
exit $exitCode
