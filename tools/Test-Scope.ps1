# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
<#
.SYNOPSIS
  Validate an engagement scope.json BEFORE any scanning. Catches mistakes and unsafe
  settings early. Exit 0 = OK (warnings allowed), exit 1 = errors (do not proceed).
  Errors that the Axoltek app's "Ready to run?" checklist also reports carry a [RULE:<id>] prefix (same ids as
  axoltek/safety/readiness.py; parity is tested by tools/axoltek/tests/test_readiness_parity.py).

.DESCRIPTION
  Errors (exit 1) include: template placeholders still in authorization fields, a missing
  or zone-less testing window (window.start/end need an explicit offset such as
  2026-08-01T18:00:00+12:00), a window longer than 31 days, CIDRs broader than /16
  (or /8 with allowBroadRanges:true), public address space without allowPublicTargets:true,
  non-canonical IPv4 (leading zeros are read as octal), IPv6 entries (not supported by
  the guard), malformed outOfScope entries, maxRatePps above the 5000 pps hard cap, and a
  reporting.aiProcessing.allowed other than none|local|cloud or providers outside anthropic|gemini|openai.

  Ownership (roadmap OWN, release blocker): every PUBLIC (globally routable) inScopeCidrs/inScopeHosts
  address and every cloudAccounts entry needs ownership.token and a valid (< 30 days, current token)
  record in <engagement>/ownership/ownership-verification.json, written by tools/Test-Ownership.ps1
  -Verify / -RecordCloud; otherwise this is an error that names the exact DNS TXT record to add.
  Private/LAN ranges need nothing. Names (inScopeHosts/inScopeDomains) are reported as a warning:
  the guard requires proof only for names that resolve to public addresses.
  Also checked: the nuclei OAST block (scope.oast: self-hosted server, never a public interactsh host;
  token_env must be a variable NAME), cloudAccounts, inScopePaths/inScopeImages, the
  liveSecretVerification opt-in and nucleiPayloadDenylistExtra.

.EXAMPLE
  ./Test-Scope.ps1 -ScopePath engagement\scope.json
#>
[CmdletBinding()]
param(
  [string]$ScopePath = "./engagement/scope.json",
  # Engagement folder holding ownership/ownership-verification.json (default: the folder of scope.json)
  [string]$EngagementDir = ""
)

$errs = @(); $warns = @(); $oks = @()
function Ok($m){ $script:oks += $m }
function Warn($m){ $script:warns += $m }
function Err($m){ $script:errs += $m }

# Canonical dotted-quad only (no leading zeros: inet_aton/.NET read 012 as octal, SEC-26)
function Test-IpText($s){ if ("$s" -notmatch '^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$'){return $false}; foreach($o in "$s".Split('.')){ if([int]$o -gt 255){return $false} }; return $true }
function Test-CidrText($c){ if ("$c" -notmatch '^[0-9.]+/(\d|[12]\d|3[0-2])$'){return $false}; return (Test-IpText "$c".Split('/')[0]) }
function Test-LooksLikeIp($s){ return ("$s" -match '^(0[xX][0-9a-fA-F]*|\d+)(\.(0[xX][0-9a-fA-F]*|\d+)){0,3}(/\d+)?$') }
function Test-LooksLikeIpv6($s){ return ("$s" -match '^\[.*\]' -or ("$s" -split ':').Count -gt 2) }
function Test-HostText($s){ return ("$s".Length -le 253 -and "$s" -match '^(?=.*[A-Za-z])[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$') }
function ConvertTo-IpNum($ip){ $o = "$ip".Split('.'); return ([uint64]$o[0] * 16777216) + ([uint64]$o[1] * 65536) + ([uint64]$o[2] * 256) + [uint64]$o[3] }
function Format-IpNum($n){ return ('{0}.{1}.{2}.{3}' -f [math]::Floor($n / 16777216), ([math]::Floor($n / 65536) % 256), ([math]::Floor($n / 256) % 256), ($n % 256)) }
function Get-RangeOf($c){
  $parts = "$c".Split('/'); $bits = if ($parts.Count -gt 1) { [int]$parts[1] } else { 32 }
  $full = [uint64]4294967295; $mask = if ($bits -eq 0) { [uint64]0 } else { ($full -shl (32 - $bits)) -band $full }
  $first = (ConvertTo-IpNum $parts[0]) -band $mask
  return @{ First = $first; Last = ($first -bor (($full -bxor $mask) -band $full)); Bits = $bits }
}
# Private / shared / loopback / link-local space (RFC 1918, RFC 6598 CGNAT, 127/8, 169.254/16)
$nonPublic = @('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16') | ForEach-Object { Get-RangeOf $_ }
function Test-IsNonPublic($c){ $r = Get-RangeOf $c; foreach ($p in $nonPublic) { if ($r.First -ge $p.First -and $r.Last -le $p.Last) { return $true } }; return $false }
# Explicit zone required: trailing Z or +hh:mm/-hh:mm. pwsh 7 may already have produced a [datetime].
function ConvertTo-ScopeInstant($v){
  if ($null -eq $v) { return $null }
  if ($v -is [datetimeoffset]) { return $v }
  if ($v -is [datetime]) { if ($v.Kind -eq [DateTimeKind]::Unspecified) { return $null }; return [datetimeoffset]$v }
  $t = "$v".Trim()
  if ($t -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$') { return $null }
  $r = [datetimeoffset]::MinValue
  if ([datetimeoffset]::TryParse($t, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$r)) { return $r }
  return $null
}

if (-not (Test-Path $ScopePath)) { Write-Host "FAIL: scope not found at $ScopePath" -ForegroundColor Red; exit 1 }
try { $s = Get-Content $ScopePath -Raw -Encoding UTF8 | ConvertFrom-Json } catch { Write-Host "FAIL: scope.json is not valid JSON" -ForegroundColor Red; exit 1 }
Ok "scope.json parses as valid JSON"

# Wave E (docs/dev/MILESTONE3-WAVE-DE-CONTRACT.md 3.7): data/scope.schema.json is binding, with the same rules the
# Python guard enforces (tools/lib/AxoltekSchema.psm1). Every schema issue is an error; an unreadable or unsupported
# schema is an error too (fail closed).
$schemaFile = Join-Path (Split-Path -Parent $PSScriptRoot) 'data\scope.schema.json'
$schemaModule = Join-Path $PSScriptRoot 'lib\AxoltekSchema.psm1'
try {
  Import-Module $schemaModule -Force -ErrorAction Stop
  $schemaDoc = ConvertFrom-AxoltekJson -Text (Get-Content -LiteralPath $schemaFile -Raw -Encoding UTF8)
  $scopeForSchema = ConvertFrom-AxoltekJson -Text (Get-Content -LiteralPath $ScopePath -Raw -Encoding UTF8)
  $schemaIssues = @(Test-AxoltekJsonSchema -Document $scopeForSchema -Schema $schemaDoc)
  if (@($schemaIssues | Where-Object { $_.Code -eq 'schema_unsupported' }).Count -gt 0) {
    Err "the scope rules file (data/scope.schema.json) uses something this version cannot check, so nothing will run"
  } elseif ($schemaIssues.Count -gt 0) {
    foreach ($si in $schemaIssues) {
      $where = if ($si.Path) { $si.Path } else { '(whole file)' }
      Err "scope.json does not match the scope rules: $where ($($si.Code))"
    }
  } else { Ok "scope.json matches the scope rules (data/scope.schema.json)" }
} catch {
  Err "the scope rules file (data/scope.schema.json) is missing or unreadable, so nothing will run"
}

# Authorization basics: a shipped template is inert until a human fills it in (DOM-07)
$placeholder = '^\s*(REPLACE|EXAMPLE|TODO|TBD|CHANGEME)\b'
if (-not "$($s.authorizedBy)".Trim()) { Err "[RULE:auth.approver] authorizedBy is empty - who signed off?" }
elseif ("$($s.authorizedBy)" -match $placeholder) { Err "[RULE:auth.approver] authorizedBy still contains a template placeholder ('$($s.authorizedBy)')" }
else { Ok "authorizedBy set" }
if (-not "$($s.engagement)".Trim()) { Warn "engagement name is empty" }
elseif ("$($s.engagement)" -match $placeholder) { Err "engagement still contains a template placeholder ('$($s.engagement)')" }
if ($s.presetId) { Warn "scope still carries presetId '$($s.presetId)' - confirm every field was reviewed for this engagement" }

# Window: mandatory, zone-qualified, at most 31 days (DOM-14)
if ($s.window -and $s.window.start -and $s.window.end) {
  $st = ConvertTo-ScopeInstant $s.window.start; $en = ConvertTo-ScopeInstant $s.window.end
  if (-not $st -or -not $en) {
    Err "[RULE:window.zone] window.start/end must be ISO 8601 with an explicit time zone offset (e.g. 2026-08-01T18:00:00+12:00 or ...Z); got '$($s.window.start)' / '$($s.window.end)'"
  } else {
    if ($en -le $st) { Err "[RULE:window.order] window.end is not after window.start" } else { Ok "testing window is coherent ($($s.window.start) -> $($s.window.end))" }
    if (($en - $st).TotalDays -gt 31) { Err ("[RULE:window.too_long] testing window spans {0} days - narrow it to the signed rules-of-engagement window (max 31 days)" -f [int]($en - $st).TotalDays) }
    $nowOff = [datetimeoffset]::Now
    if ($en -lt $nowOff) { Warn "testing window is entirely in the past (the guard will refuse every scan)" }
    elseif ($st -gt $nowOff) { Warn "testing window has not started yet (the guard will refuse scans until $($s.window.start))" }
  }
  foreach ($b in @($s.window.blackouts)) {
    if (-not $b) { continue }
    if (-not (ConvertTo-ScopeInstant $b.start) -or -not (ConvertTo-ScopeInstant $b.end)) { Err "[RULE:window.blackout] window.blackouts entry '$($b.start)'..'$($b.end)' needs zone-qualified start and end" }
  }
} else { Err "[RULE:window.missing] no testing window set - window.start and window.end are mandatory (scans are refused without them)" }

# Targets: canonical IPv4 only, no IPv6, bounded breadth, private space unless explicitly allowed (DOM-16, DOM-17, SEC-26)
$minPrefix = if ($s.allowBroadRanges -eq $true) { 8 } else { 16 }
$cidrN = 0
foreach ($c in @($s.inScopeCidrs)) {
  if (-not $c) { continue }
  $ct = "$c".Trim()
  if (Test-LooksLikeIpv6 $ct) { Err "[RULE:targets.invalid] inScopeCidrs entry '$ct' is IPv6, which the scope guard does not support (it refuses IPv6 targets)"; continue }
  if (-not (Test-CidrText $ct)) { Err "[RULE:targets.invalid] inScopeCidrs entry not a canonical IPv4 CIDR (no leading zeros): $ct"; continue }
  $cidrN++
  $bits = [int]$ct.Split('/')[1]
  if ($bits -lt 8) { Err "[RULE:targets.too_broad] $ct (/$bits) is far too broad - almost certainly a typo" }
  elseif ($bits -lt $minPrefix) { Err "[RULE:targets.too_broad] $ct is broader than /$minPrefix; split it, or set allowBroadRanges:true with written justification" }
  $net = Get-RangeOf $ct
  if ($net.First -ne (ConvertTo-IpNum $ct.Split('/')[0])) { Warn "$ct has host bits set; the guard treats it as $(Format-IpNum $net.First)/$bits" }
  if (-not (Test-IsNonPublic $ct) -and $s.allowPublicTargets -ne $true) { Err "[RULE:targets.public] $ct is public address space; set allowPublicTargets:true only with written ownership evidence" }
}
foreach ($h in @($s.inScopeHosts)) {
  if (-not $h) { continue }
  $ht = "$h".Trim()
  if (Test-LooksLikeIpv6 $ht) { Err "[RULE:targets.invalid] inScopeHosts entry '$ht' is IPv6, which the scope guard does not support" }
  elseif (Test-IpText $ht) { if (-not (Test-IsNonPublic $ht) -and $s.allowPublicTargets -ne $true) { Err "[RULE:targets.public] inScopeHosts $ht is a public address; set allowPublicTargets:true only with written ownership evidence" } }
  elseif (Test-LooksLikeIp $ht) { Err "[RULE:targets.invalid] inScopeHosts entry '$ht' is not a canonical IPv4 address (leading zeros/octal/hex are refused)" }
  elseif (-not (Test-HostText $ht)) { Err "[RULE:targets.invalid] inScopeHosts entry '$ht' is neither an IPv4 address nor a valid hostname" }
}
$domWild = 0
foreach ($d in @($s.inScopeDomains)) {
  if (-not $d) { continue }
  $dt = "$d".Trim()
  if ($dt.StartsWith('*.')) { $domWild++; $dt = $dt.Substring(2) }
  if ((Test-LooksLikeIp $dt) -or -not (Test-HostText $dt)) { Err "[RULE:targets.invalid] inScopeDomains entry '$d' is not a valid domain name (use 'example.com' for that name only, '*.example.com' for its subdomains)" }
}
$hostN=@($s.inScopeHosts | Where-Object {$_}).Count
$domN=@($s.inScopeDomains | Where-Object {$_}).Count
if (($cidrN+$hostN+$domN) -eq 0) { Err "[RULE:targets.none] no in-scope targets (inScopeCidrs/Hosts/Domains all empty) - nothing to test" } else { Ok "$cidrN CIDR(s), $hostN host(s), $domN domain(s) in scope" }
if ($domN -gt 0) {
  # DOM-13: a domain authorizes names, not whatever infrastructure they resolve to
  Warn "inScopeDomains match exactly ('*.name' for subdomains); a name is scanned only if every IPv4 it resolves to is inside inScopeCidrs/inScopeHosts (third-party SaaS/CDN addresses are refused)"
  if ($domWild -gt 0) { Warn "$domWild wildcard domain(s) in scope - confirm the client owns every subdomain, including CNAMEs to third parties" }
}

# Out-of-scope: every entry must be something the guard can match, otherwise it would never apply
$oosNameN = 0
foreach ($o in @($s.outOfScope)) {
  if (-not $o) { continue }
  $ot = "$o".Trim()
  if (Test-LooksLikeIpv6 $ot) { Warn "outOfScope entry '$ot' is IPv6; the guard refuses all IPv6 targets, so it is informational only"; continue }
  if ((Test-IpText $ot) -or (Test-CidrText $ot)) { continue }
  if ($ot -match '/' -or (Test-LooksLikeIp $ot)) { Err "[RULE:exclusions.invalid] outOfScope entry '$ot' is not a canonical IPv4 address or CIDR (the guard refuses every scan until it is fixed)"; continue }
  if ($ot.StartsWith('*.') -and (Test-HostText $ot.Substring(2))) { continue }
  if (Test-HostText $ot) { $oosNameN++; continue }
  Err "[RULE:exclusions.invalid] outOfScope entry '$ot' is not a valid IPv4, CIDR, hostname or *.wildcard"
}
if (@($s.outOfScope | Where-Object {$_}).Count -eq 0) { Warn "outOfScope is empty - consider explicitly excluding fragile/OT/DC systems" } else { Ok "out-of-scope exclusions present" }
if ($oosNameN -gt 0) { Warn "$oosNameN out-of-scope hostname(s): the guard resolves them and refuses EVERY scan while any does not resolve (listing the IP as well does not lift this) - if DNS is unreliable, replace each name with its IPv4 address(es)" }

# Rate: 5000 pps is a hard cap, not advice (DOM-16)
if ($null -ne $s.maxRatePps -and "$($s.maxRatePps)" -ne '') {
  $rate = 0
  if (-not [int]::TryParse("$($s.maxRatePps)", [ref]$rate) -or $rate -lt 1) { Err "maxRatePps '$($s.maxRatePps)' is not a positive integer" }
  elseif ($rate -gt 5000) { Err "maxRatePps=$rate exceeds the 5000 pps hard cap" }
  else { Ok "maxRatePps=$rate" }
} else { Warn "no maxRatePps cap set (runner will default to 1000)" }

# Reporting / disclosure
$mode = if ($s.reporting -and $s.reporting.credentialDisclosure) { "$($s.reporting.credentialDisclosure)".ToLower() } else { "masked" }
if ($mode -notin @("masked","values","full")) {
  Err "reporting.credentialDisclosure '$mode' invalid (use masked|values|full)"
} else {
  Ok "credential disclosure mode: $mode"
  if ($mode -ne "masked") {
    if (-not "$($s.reporting.disclosureApprovedBy)".Trim()) { Err "disclosure mode '$mode' requires reporting.disclosureApprovedBy to be set" }
    elseif ("$($s.reporting.disclosureApprovedBy)" -match $placeholder) { Err "reporting.disclosureApprovedBy is a template placeholder ('$($s.reporting.disclosureApprovedBy)')" }
    else { Ok "disclosure approved by: $($s.reporting.disclosureApprovedBy)" }
    if (-not ($s.reporting.classification)) { Warn "disclosure '$mode' with no reporting.classification - set one (e.g. IN CONFIDENCE)" }
    if ($s.reporting.requireResetBeforeDisclosure -ne $true) { Warn "requireResetBeforeDisclosure is not true - disclosed passwords should be reset first" }
  }
}
if ($s.reporting -and "$($s.reporting.disclosureApprovedBy)" -match $placeholder -and $mode -eq "masked") { Err "reporting.disclosureApprovedBy is a template placeholder - clear it or name the real approver" }

# AI processing consent: none = no AI, local = loopback Ollama only (default when absent), cloud = listed providers
$aiP = if ($s.reporting) { $s.reporting.aiProcessing } else { $null }
if (-not $aiP) {
  Warn "reporting.aiProcessing is not set - treated as 'local' (loopback Ollama only; no cloud AI)"
} else {
  $aiAllowed = "$($aiP.allowed)".Trim().ToLower()
  $aiProviders = @($aiP.providers | Where-Object { $_ } | ForEach-Object { "$_".Trim().ToLower() })
  if ($aiAllowed -notin @("none","local","cloud")) { Err "reporting.aiProcessing.allowed '$($aiP.allowed)' invalid (use none|local|cloud)" }
  $badProv = @($aiProviders | Where-Object { $_ -notin @("anthropic","gemini","openai") })
  if ($badProv.Count -gt 0) { Err "reporting.aiProcessing.providers contains unknown provider(s): $($badProv -join ', ') (allowed: anthropic, gemini, openai)" }
  if ($aiAllowed -eq "cloud") {
    if ($aiProviders.Count -eq 0) { Warn "reporting.aiProcessing.allowed is 'cloud' but providers is empty - every cloud provider will be refused" }
    if (-not "$($aiP.approvedBy)".Trim()) { Warn "reporting.aiProcessing.allowed is 'cloud' but approvedBy is empty - cloud AI synthesis will be refused until the approver is named" }
    elseif ("$($aiP.approvedBy)" -match $placeholder) { Err "reporting.aiProcessing.approvedBy is a template placeholder ('$($aiP.approvedBy)')" }
    if ($aiProviders.Count -gt 0 -and "$($aiP.approvedBy)".Trim()) { Ok "AI processing: cloud (redacted) via $($aiProviders -join ', '), approved by $($aiP.approvedBy)" }
  } elseif ($aiAllowed -in @("none","local")) {
    if ($aiProviders.Count -gt 0) { Warn "reporting.aiProcessing.providers is ignored while allowed is '$aiAllowed' (cloud providers need allowed='cloud')" }
    Ok ("AI processing: $aiAllowed" + $(if ($aiAllowed -eq "local") { " (loopback Ollama only)" } else { " (no AI synthesis)" }))
  }
}

# Tier-3 Governance check (locked by default; heavily restricted when enabled)
$t3Errs = $errs.Count
if ($s.tier3Governance -and "$($s.tier3Governance.changeWindowTicket)" -match '^CHG-2026-(ENTERPRISE|REGULATED)-00\d$') { Err "tier3Governance.changeWindowTicket '$($s.tier3Governance.changeWindowTicket)' is the preset sample value" }
if ($s.tier3Governance -and $s.tier3Governance.enabled -eq $true) {
  if ($s.tier3Governance.socNotified -ne $true) { Err "tier3Governance.enabled is true, but socNotified is not true" }
  if (-not "$($s.tier3Governance.changeWindowTicket)".Trim()) { Err "tier3Governance.enabled is true, but changeWindowTicket is empty" }
  if ($s.tier3Governance.isolatedOrHardenedTargetConfirmed -ne $true) { Warn "tier3Governance.isolatedOrHardenedTargetConfirmed is not true - confirm final hardening readiness before approving Tier-3 tasks" }
  $md = 0
  if ($null -ne $s.tier3Governance.maxDurationMinutes -and (-not [int]::TryParse("$($s.tier3Governance.maxDurationMinutes)", [ref]$md) -or $md -lt 1)) { Err "tier3Governance.maxDurationMinutes '$($s.tier3Governance.maxDurationMinutes)' is not a positive integer" }
  if ($errs.Count -eq $t3Errs) { Ok "Tier-3 Final Hardening Governance unlocked (ticket: $($s.tier3Governance.changeWindowTicket), dual approval still required in approvals.json)" }
} else {
  Ok "Tier-3 Final Hardening Governance: LOCKED (safe default)"
}

# Credentialed-scope authorization record (Phase 3): authorization only, NEVER secrets.
if ($s.credentialedScope) {
  $cs = $s.credentialedScope
  # Hard rule: scope.json must never carry a secret. Reject any secret-looking field by name.
  $csJson = ($cs | ConvertTo-Json -Depth 8)
  # Substring match on any JSON field NAME containing a secret-ish token (catches secretAccessKey,
  # accessToken, refreshToken, pwd, passwd, ntlmHash, serviceAccountKey, pfx, cert, *key, ...).
  # credentialedScope legitimately has no field whose name contains these tokens, so this is safe.
  if ($csJson -match '(?i)"[^"]*(pass|pwd|secret|token|private|passphrase|credential|hash|pfx|cert|key)[^"]*"\s*:') {
    Err "credentialedScope must not contain secrets - it records authorization only (domain name, cloud providers). Remove any password/secret/key/token/hash field; credentials are entered at run time."
  }
  if ($cs.domain) {
    $dn = "$($cs.domain.name)".Trim()
    if ($dn -and -not (Test-HostText $dn)) { Err "credentialedScope.domain.name '$dn' is not a valid domain FQDN" }
    elseif ($dn) { Ok "credentialed domain authorized: $dn (service account supplied at run time, read-only)" }
  }
  foreach ($t in @($cs.cloudTenants)) {
    if ($t -and ("$($t.provider)".ToLower() -notin @("entra","aws","gcp"))) {
      Err "credentialedScope.cloudTenants provider '$($t.provider)' invalid (use entra|aws|gcp)"
    } elseif ($t) { Ok "cloud read-only discovery authorized: $($t.provider)" }
  }
}

# ---- Ownership verification (OWN, release blocker), OAST and defensive-tool fields ----------
# Not globally routable = no ownership proof needed (identical to the guard and ownership/verify.py)
$nonGlobal = @('0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
  '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24',
  '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4') | ForEach-Object { Get-RangeOf $_ }
function Test-IsGlobal($c) { $r = Get-RangeOf $c; foreach ($p in $nonGlobal) { if ($r.First -ge $p.First -and $r.Last -le $p.Last) { return $false } }; return $true }
$ownTok = if ($s.ownership) { "$($s.ownership.token)".Trim() } else { '' }
if ($ownTok -and $ownTok -notmatch '^axv-[0-9a-f]{32}$') { Err "ownership.token '$ownTok' is not a token generated by tools\Test-Ownership.ps1 -NewToken (axv- followed by 32 hex characters)" }
$ownSubjects = @()
foreach ($c in @($s.inScopeCidrs)) { $ct = "$c".Trim(); if ($ct -and (Test-CidrText $ct) -and (Test-IsGlobal $ct)) { $ownSubjects += @{ Kind = 'ipblock'; Subject = $ct } } }
foreach ($h in @($s.inScopeHosts)) { $ht = "$h".Trim(); if ($ht -and (Test-IpText $ht) -and (Test-IsGlobal $ht)) { $ownSubjects += @{ Kind = 'ipblock'; Subject = "$ht/32" } } }
$cloudProviders = @('aws', 'azure', 'gcp', 'kubernetes', 'm365', 'github', 'aliyun', 'oci')
foreach ($ca in @($s.cloudAccounts)) {
  if (-not $ca) { continue }
  $caJson = ($ca | ConvertTo-Json -Depth 4)
  if ($caJson -match '(?i)"[^"]*(pass|pwd|secret|token|private|credential|key)[^"]*"\s*:') { Err "cloudAccounts entries record authorization only ({provider, accountId}); remove any secret/key/token field" }
  $cp = "$($ca.provider)".Trim().ToLower(); $cid = "$($ca.accountId)".Trim()
  if ($cp -notin $cloudProviders) { Err "cloudAccounts provider '$($ca.provider)' invalid (use $($cloudProviders -join '|'))"; continue }
  if ($cid -notmatch '^[A-Za-z0-9._@/-]{1,128}$') { Err "cloudAccounts accountId '$cid' for $cp is empty or has invalid characters"; continue }
  $ownSubjects += @{ Kind = 'cloud'; Subject = "${cp}:$($cid.ToLower())" }
}
if ($ownSubjects.Count -gt 0) {
  if (-not $ownTok) {
    Err "$($ownSubjects.Count) public/cloud target(s) need proof of ownership but scope.json has no ownership.token. In the app, open AI-Adversary Defence > Ownership verification (public targets) and press Create token (if missing), publish the record, then press Check (Advanced: tools\Test-Ownership.ps1 -ScopePath `"$ScopePath`" -NewToken, then -Verify)"
  } else {
    $engDirForOwn = if ($EngagementDir) { $EngagementDir } else { Split-Path (Resolve-Path -LiteralPath $ScopePath).Path -Parent }
    $ownCache = Join-Path (Join-Path $engDirForOwn 'ownership') 'ownership-verification.json'
    $ownRecs = @()
    if (Test-Path -LiteralPath $ownCache) { try { $ownRecs = @((Get-Content -LiteralPath $ownCache -Raw -Encoding UTF8 | ConvertFrom-Json).records | Where-Object { $_ }) } catch { Warn "ownership cache $ownCache is unreadable - re-run tools\Test-Ownership.ps1 -Verify" } }
    $shaO = [System.Security.Cryptography.SHA256]::Create()
    $tokSha = (($shaO.ComputeHash((New-Object System.Text.UTF8Encoding($false)).GetBytes($ownTok)) | ForEach-Object { $_.ToString('x2') }) -join ''); $shaO.Dispose()
    $nowO = [datetimeoffset]::Now
    $validRecs = @($ownRecs | Where-Object {
      $at = ConvertTo-ScopeInstant $_.verifiedAt
      $_.verified -eq $true -and "$($_.tokenSha256)".ToLower() -eq $tokSha -and $at -and $at -le $nowO.AddMinutes(5) -and ($nowO - $at).TotalDays -le 30 })
    foreach ($os in $ownSubjects) {
      $covered = $false
      if ($os.Kind -eq 'cloud') {
        $covered = @($validRecs | Where-Object { "$($_.kind)" -eq 'cloud' -and "$($_.subject)" -ieq $os.Subject }).Count -gt 0
        if ($covered) { Ok "ownership verified: cloud $($os.Subject)" }
        else { Err "cloud account $($os.Subject) has no valid tenant/account match - run: tools\Test-Ownership.ps1 -RecordCloud -CloudTarget $($os.Subject) -Observe -RecordedBy <name>" }
        continue
      }
      $tr = Get-RangeOf $os.Subject
      if ($tr.Bits -lt 16) { Err "public range $($os.Subject) is broader than /16 - ownership is proven per /24 reverse zone, split it"; continue }
      $blocks = @($validRecs | Where-Object { "$($_.kind)" -eq 'ipblock' -and (Test-CidrText "$($_.subject)") } | ForEach-Object { Get-RangeOf "$($_.subject)" })
      $hostIp = if ($tr.Bits -eq 32) { $os.Subject.Split('/')[0] } else { '' }
      if ($hostIp -and @($validRecs | Where-Object { "$($_.kind)" -eq 'host' -and "$($_.subject)" -eq $hostIp }).Count -gt 0) { $covered = $true }
      elseif ($blocks.Count -gt 0) {
        $covered = $true
        $step = if ($tr.Bits -ge 24) { [uint64]($tr.Last - $tr.First + 1) } else { [uint64]256 }
        for ($u = $tr.First; $u -le $tr.Last; $u += $step) {
          $uLast = [math]::Min($u + $step - 1, $tr.Last)
          if (@($blocks | Where-Object { $u -ge $_.First -and $uLast -le $_.Last }).Count -eq 0) { $covered = $false; break }
        }
      }
      if ($covered) { Ok "ownership verified: $($os.Subject)" }
      else {
        $o = $os.Subject.Split('/')[0].Split('.')
        Err ("public target $($os.Subject) has no valid ownership proof - add DNS TXT `"axoltek-verify=$ownTok`" at _axoltek-verify.$($o[2]).$($o[1]).$($o[0]).in-addr.arpa" + $(if ($tr.Bits -lt 24) { " (and every other /24 reverse zone of the range)" } else { '' }) + ", then run tools\Test-Ownership.ps1 -Verify")
      }
    }
  }
}
$nameTargets = @(@($s.inScopeHosts) + @($s.inScopeDomains) | Where-Object { $_ -and -not (Test-IpText "$_".Trim()) })
if ($nameTargets.Count -gt 0) {
  Warn "$($nameTargets.Count) in-scope name(s): the guard requires ownership proof for any name that resolves to a PUBLIC address (DNS TXT axoltek-verify=<token> on the domain or _axoltek-verify.<domain>, or /.well-known/axoltek-verify.txt; tools\Test-Ownership.ps1). Names resolving to private/LAN addresses need nothing."
}

# nuclei OAST: self-hosted interactsh only, never ProjectDiscovery's public servers (requirement row 17)
$publicOast = @('oast.pro', 'oast.live', 'oast.site', 'oast.online', 'oast.fun', 'oast.me', 'interact.sh', 'interactsh.com')
if ($s.oast -and "$($s.oast.server)".Trim()) {
  $oh = ("$($s.oast.server)".Trim() -replace '^[a-zA-Z][a-zA-Z0-9+.-]*://', '' -replace '[/?#].*$', '' -replace ':\d*$', '').TrimEnd('.').ToLower()
  $isPubOast = @($publicOast | Where-Object { $oh -eq $_ -or $oh.EndsWith(".$_") }).Count -gt 0
  if (-not $oh -or -not (Test-HostText $oh)) { Err "oast.server '$($s.oast.server)' is not a valid https://<host> of a self-hosted interactsh server" }
  elseif ($isPubOast) { Err "oast.server '$($s.oast.server)' is a public ProjectDiscovery interactsh host; target names would reach a third party (use tools\runner\Start-Interactsh.ps1)" }
  else { Ok "nuclei OAST: self-hosted interactsh at $oh" }
  $te = "$($s.oast.token_env)".Trim()
  if ($te -and $te -notmatch '^[A-Za-z_][A-Za-z0-9_]{0,63}$') { Err "oast.token_env must be the NAME of an environment variable, never the token itself" }
} else {
  Ok "nuclei OAST: interactsh disabled (-ni) - no third-party out-of-band callbacks"
}
if ($s.oast -and $s.oast.requireExplicit -eq $true) { Ok "nuclei OAST: guard refuses nuclei runs without an explicit -ni/-iserver (oast.requireExplicit)" }

# Defensive read-only tools (S-2): local paths / images / live secret verification opt-in
foreach ($p in @($s.inScopePaths)) {
  if (-not "$p".Trim()) { continue }
  if ("$p" -match '^[a-zA-Z][a-zA-Z0-9+.-]*://' -or "$p" -match '^(\\\\|//)') { Err "inScopePaths entry '$p' must be a local path (no URLs or UNC/network paths)" }
  elseif (-not (Test-Path -LiteralPath "$p")) { Warn "inScopePaths entry '$p' does not exist on this machine" }
}
foreach ($im in @($s.inScopeImages)) { if ("$im".Trim() -and "$im" -notmatch '^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$') { Err "inScopeImages entry '$im' is not a valid image reference prefix" } }
if ($s.liveSecretVerification -and $s.liveSecretVerification.enabled -eq $true) {
  Warn "liveSecretVerification.enabled is true: Tier-2 trufflehog runs that request verification authenticate to third-party APIs with discovered secrets (each run needs an argsSha256-bound Tier-2 approval; never at Tier 1)"
  if (-not "$($s.liveSecretVerification.approvedBy)".Trim() -or "$($s.liveSecretVerification.approvedBy)" -match $placeholder) { Err "liveSecretVerification.enabled requires liveSecretVerification.approvedBy (a named person)" }
}
if ($s.nucleiPayloadDenylistExtra) {
  foreach ($x in @($s.nucleiPayloadDenylistExtra.templateIds) + @($s.nucleiPayloadDenylistExtra.tags)) { if ($x -and "$x" -notmatch '^[A-Za-z0-9._-]{1,128}$') { Err "nucleiPayloadDenylistExtra entry '$x' is not a template id or tag" } }
}

# Report
Write-Host ""
$oks   | ForEach-Object { Write-Host "  PASS  $_" -ForegroundColor Green }
$warns | ForEach-Object { Write-Host "  WARN  $_" -ForegroundColor Yellow }
$errs  | ForEach-Object { Write-Host "  FAIL  $_" -ForegroundColor Red }
Write-Host ""
if ($errs.Count -gt 0) { Write-Host ("Scope has {0} error(s) and {1} warning(s). Fix errors before scanning." -f $errs.Count,$warns.Count) -ForegroundColor Red; exit 1 }
Write-Host ("Scope OK ({0} warning(s))." -f $warns.Count) -ForegroundColor Green; exit 0
