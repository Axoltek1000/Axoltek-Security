# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
<#
.SYNOPSIS
  Expanded Scope Discovery & Hybrid Posture Engine (Email, AD/Entra, Multi-Cloud).
  Purple Knight-style identity exposure audit, automated DNS/SPF/DKIM/DMARC email security,
  and multi-cloud posture review (AWS, Azure, Google Cloud).

.DESCRIPTION
  Broadens autonomous discovery beyond network IP scanning:
    1. Domain & Email Security (DNS):
       - Resolves MX, SPF (v=spf1), DMARC (_dmarc), DKIM selectors (s1, default, google, etc.),
         MTA-STS, TLS-RPT, and DNSSEC.
       - Flags missing DMARC, p=none monitoring policies, permissive SPF (+all / ?all), and missing DKIM.
    2. Active Directory & Hybrid Identity (Purple Knight / PingCastle Indicators of Exposure):
       - Dormant accounts (enabled with lastLogon > 90/180 days).
       - Accounts configured with 'Password Never Expires' (DONT_EXPIRE_PASSWORD).
       - Insecure accounts with 'Password Not Required' (PASSWD_NOTREQD).
       - Kerberoastable user accounts with Service Principal Names (SPN).
       - Unconstrained Kerberos delegation (TRUSTED_FOR_DELEGATION).
       - Computer objects missing Windows LAPS.
       - Stale/orphaned administrative accounts (adminCount=1).
    3. Multi-Cloud & Entra ID Posture:
       - Checks active CLI sessions for Azure (az), AWS (aws), and GCP (gcloud).
       - Audits open storage buckets/blobs, public administrative ports (22, 3389 open to 0.0.0.0/0),
         and standing Global Admin accounts.
       - Dispatches Prowler / ScoutSuite / ScubaGear if installed.

.PARAMETER ScopePath       Path to engagement/scope.json.
.PARAMETER EngagementDir   Engagement root directory (default: ./engagement).
.PARAMETER DemoMode        Emit illustrative SAMPLE records (each stamped synthetic=true) where no real
                           data was collected. Never inferred from the engagement name.

  Scope gating: AD/LDAP enumeration runs only for domains listed in scope.identityScope.adDomains;
  cloud enumeration only for IDs listed in scope.cloudScope (azureSubscriptionIds / azureTenantIds,
  awsAccountIds, gcpProjectIds). Anything not declared is skipped with a "not in scope" note.

.EXAMPLE
  ./Invoke-ExpandedDiscovery.ps1 -EngagementDir ./engagement
#>
[CmdletBinding()]
param(
  [string]$ScopePath = "./engagement/scope.json",
  [string]$EngagementDir = "./engagement",
  [switch]$DemoMode
)

$ErrorActionPreference = "SilentlyContinue"

$assetsDir   = Join-Path $EngagementDir "assets"
$evidenceDir = Join-Path $EngagementDir "evidence"
if (-not (Test-Path $assetsDir))   { New-Item -ItemType Directory -Path $assetsDir -Force | Out-Null }
if (-not (Test-Path $evidenceDir)) { New-Item -ItemType Directory -Path $evidenceDir -Force | Out-Null }

$scope = $null
if (Test-Path $ScopePath) {
  try { $scope = Get-Content $ScopePath -Raw -Encoding UTF8 | ConvertFrom-Json } catch { }
}

# STOP flag (engagement folder and, if declared, scope.stopFlagPath); checked before every module.
$stopPaths = @(Join-Path $EngagementDir 'STOP')
if ($scope -and $scope.stopFlagPath) { $stopPaths += "$($scope.stopFlagPath)" }
function Assert-NoStopFlag {
  foreach ($sp in $stopPaths) {
    if ($sp -and (Test-Path -LiteralPath $sp)) { Write-Host "STOP flag present ($sp); expanded discovery aborted." -ForegroundColor Red; exit 2 }
  }
}
Assert-NoStopFlag

# Writes a posture file; a failed write is reported instead of silently leaving a stale file behind.
$script:writeErrors = 0
function Save-PostureJson([string]$json, [string]$path) {
  try { Set-Content -Path $path -Value $json -Encoding UTF8 -ErrorAction Stop }
  catch { Write-Host "  [error] could not write ${path}: $($_.Exception.Message)" -ForegroundColor Red; $script:writeErrors++ }
}

# Explicit scope declarations; anything not listed is never enumerated.
$adAllowed  = @($scope.identityScope.adDomains | Where-Object { $_ } | ForEach-Object { "$_".Trim().ToLower() })
$azAllowed  = @(@($scope.cloudScope.azureSubscriptionIds) + @($scope.cloudScope.azureTenantIds) | Where-Object { $_ } | ForEach-Object { "$_".Trim().ToLower() })
$awsAllowed = @($scope.cloudScope.awsAccountIds | Where-Object { $_ } | ForEach-Object { "$_".Trim() })
$gcpAllowed = @($scope.cloudScope.gcpProjectIds | Where-Object { $_ } | ForEach-Object { "$_".Trim().ToLower() })

if ($DemoMode) { Write-Host "DEMO MODE: synthetic SAMPLE records may be generated (stamped synthetic=true). NOT AN ASSESSMENT." -ForegroundColor Magenta }

Write-Host "=== Expanded Scope Discovery: Email, Hybrid Identity & Cloud ===" -ForegroundColor Cyan

# ============================================================================
# MODULE 1: Domain & Email Anti-Spoofing Discovery (DNS, SPF, DKIM, DMARC)
# ============================================================================
Write-Host "`n[Module 1] Email & Domain Anti-Spoofing Assessment (DNS/SMTP)..." -ForegroundColor Yellow

$domainsToAudit = @()
if ($scope -and $scope.inScopeDomains) {
  $domainsToAudit += @($scope.inScopeDomains | Where-Object { $_ })
}

# If no domain in scope, fall back to the machine's domain ONLY when it is declared in identityScope.adDomains
if ($domainsToAudit.Count -eq 0) {
  try {
    $comp = Get-CimInstance Win32_ComputerSystem
    if ($comp.Domain -and $comp.PartOfDomain) {
      if ($adAllowed -contains "$($comp.Domain)".ToLower()) {
        $domainsToAudit += $comp.Domain
      } else {
        Write-Host "  Host domain '$($comp.Domain)' not in scope (inScopeDomains / identityScope.adDomains); not audited." -ForegroundColor Yellow
      }
    }
  } catch { }
}
if ($domainsToAudit.Count -eq 0) { Write-Host "  No domains declared in scope.inScopeDomains; email/DNS module has nothing in scope." -ForegroundColor Gray }

$emailAuditResults = @()
$emailUnassessed   = @()

# Typed DNS lookup. Returns @{ ok; records; error }: ok=$true with zero records means the name/type
# does not exist (NXDOMAIN / NODATA); ok=$false means the lookup itself failed (timeout, SERVFAIL...).
# Only answer-section records of the requested type are returned (Resolve-DnsName can also hand back
# the zone SOA or a CNAME, which must not be read as "record present").
function Resolve-DnsTyped([string]$name, [string]$type) {
  try {
    $res = @(Resolve-DnsName -Name $name -Type $type -DnsOnly -ErrorAction Stop)
    $recs = @($res | Where-Object { "$($_.Section)" -eq 'Answer' -and "$($_.Type)" -eq $type })
    return @{ ok = $true; records = $recs; error = "" }
  } catch {
    $id = "$($_.FullyQualifiedErrorId) $($_.Exception.Message)"
    if ($id -match 'DNS_ERROR_RCODE_NAME_ERROR|DNS_INFO_NO_RECORDS|9003|9501|does not exist|No records') {
      return @{ ok = $true; records = @(); error = "" }
    }
    return @{ ok = $false; records = @(); error = "$($_.Exception.Message)" }
  }
}

function Get-TxtValues($recs) {
  return @($recs | ForEach-Object { (@($_.Strings) -join "") })
}

# SPF (RFC 7208): tokenised, so '-all' inside a hostname never matches; follows redirect= (bounded).
function Get-SpfPolicy([string]$domain, [int]$depth = 0) {
  $q = Resolve-DnsTyped $domain 'TXT'
  if (-not $q.ok) { return @{ ok = $false; record = ""; policy = "unknown (DNS lookup failed)"; error = $q.error } }
  $spf = @(Get-TxtValues $q.records | Where-Object { $_ -match '^\s*v=spf1(\s|$)' })
  if ($spf.Count -eq 0) { return @{ ok = $true; record = ""; policy = "missing" } }
  if ($spf.Count -gt 1) { return @{ ok = $true; record = ($spf -join ' | '); policy = "missing (invalid: multiple SPF records = permerror)" } }
  $rec = $spf[0]
  $allTerm = $null; $redirect = $null
  foreach ($tok in @($rec -split '\s+' | Where-Object { $_ })) {
    if ($tok -match '^([+\-~?]?)all$') { $allTerm = if ($Matches[1]) { $Matches[1] } else { '+' }; break }
    if ($tok -match '^redirect=(.+)$') { $redirect = $Matches[1] }
  }
  $policy = switch ($allTerm) {
    '-'     { "hardfail (-all)" }
    '~'     { "softfail (~all)" }
    '?'     { "neutral (?all)" }
    '+'     { "insecure (+all)" }
    default { $null }
  }
  if (-not $policy -and $redirect) {
    if ($depth -ge 5) { $policy = "unspecified (redirect chain too deep)" }
    else {
      $sub = Get-SpfPolicy $redirect ($depth + 1)
      if (-not $sub.ok) { return @{ ok = $false; record = $rec; policy = "unknown (redirect lookup failed)"; error = $sub.error } }
      $policy = "$($sub.policy) via redirect=$redirect"
    }
  }
  if (-not $policy) { $policy = "neutral (no all mechanism)" }
  return @{ ok = $true; record = $rec; policy = $policy }
}

# DMARC (RFC 7489): tag=value parsing; pct<100 is partial enforcement, sp= recorded separately.
# Policy strings stay compatible with consumers: only full enforcement reads as reject/quarantine.
function Get-DmarcPolicy([string]$domain) {
  $q = Resolve-DnsTyped "_dmarc.$domain" 'TXT'
  if (-not $q.ok) { return @{ ok = $false; has = $false; record = ""; policy = "unknown (DNS lookup failed)"; error = $q.error } }
  $recs = @(Get-TxtValues $q.records | Where-Object { $_ -match '^\s*v\s*=\s*DMARC1\s*(;|$)' })
  if ($recs.Count -eq 0) { return @{ ok = $true; has = $false; record = ""; policy = "missing" } }
  if ($recs.Count -gt 1) { return @{ ok = $true; has = $false; record = ($recs -join ' | '); policy = "missing (invalid: multiple DMARC records)" } }
  $tags = @{}
  foreach ($part in ($recs[0] -split ';')) {
    if ($part -match '^\s*([A-Za-z]+)\s*=\s*(.*?)\s*$') { $tags[$Matches[1].ToLower()] = $Matches[2] }
  }
  $p   = "$($tags['p'])".ToLower()
  $sp  = if ($tags.ContainsKey('sp')) { "$($tags['sp'])".ToLower() } else { $p }
  $pct = 100
  if ($tags.ContainsKey('pct')) { $n = 0; if ([int]::TryParse("$($tags['pct'])", [ref]$n)) { $pct = [math]::Max(0, [math]::Min(100, $n)) } }
  $policy = if ($p -notin @('reject', 'quarantine', 'none')) { "none (p tag missing or invalid)" }
            elseif ($p -eq 'none') { "none (monitoring only)" }
            elseif ($pct -lt 100) { "partial (pct=$pct)" }
            else { $p }
  return @{ ok = $true; has = $true; record = $recs[0]; policy = $policy; subdomainPolicy = $sp; pct = $pct }
}

foreach ($dom in ($domainsToAudit | Select-Object -Unique)) {
  Write-Host "  Auditing domain: $dom" -ForegroundColor Gray
  $domResult = [ordered]@{
    domain        = $dom
    collectedAt   = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")
    hasMx         = $false
    mxRecords     = @()
    hasSpf        = $false
    spfRecord     = ""
    spfPolicy     = "missing"  # hardfail, softfail, neutral, allowall, missing
    hasDmarc      = $false
    dmarcRecord   = ""
    dmarcPolicy   = "missing"  # reject, quarantine, none, missing
    hasDkim       = $false
    dkimSelectors = @()
    hasMtaSts     = $false
    hasDnssec     = $false
  }

  # 1. MX Records
  $mxQ = Resolve-DnsTyped $dom 'MX'
  if ($mxQ.ok) {
    if ($mxQ.records.Count -gt 0) {
      $domResult.hasMx = $true
      $domResult.mxRecords = @($mxQ.records | ForEach-Object { "$($_.NameExchange) (pref $($_.Preference))" })
    }
  } else { $domResult.hasMx = $null }

  # 2. SPF Record (TXT matching v=spf1)
  $spfQ = Get-SpfPolicy $dom
  if ($spfQ.ok -and $spfQ.record) { $domResult.hasSpf = $true; $domResult.spfRecord = $spfQ.record }
  $domResult.spfPolicy = $spfQ.policy
  if ($spfQ.policy -match '^missing \(invalid') { $domResult.hasSpf = $false }

  # 3. DMARC Record (_dmarc.domain)
  $dmQ = Get-DmarcPolicy $dom
  $domResult.hasDmarc    = [bool]$dmQ.has
  $domResult.dmarcRecord = "$($dmQ.record)"
  $domResult.dmarcPolicy = $dmQ.policy
  if ($dmQ.has) {
    $domResult.dmarcPct             = $dmQ.pct
    $domResult.dmarcSubdomainPolicy = $dmQ.subdomainPolicy
  }

  # SPF/DMARC are the verdict-bearing records: if either lookup failed, do not publish a
  # record that would read as "missing"; list the domain as unassessed instead.
  if (-not $spfQ.ok -or -not $dmQ.ok) {
    $err = @($spfQ.error, $dmQ.error | Where-Object { $_ }) -join '; '
    Write-Host "    DNS lookup failed for $dom ($err); domain NOT assessed (no SPF/DMARC verdict recorded)." -ForegroundColor Yellow
    $emailUnassessed += [ordered]@{ domain = $dom; collectedAt = $domResult.collectedAt; reason = "DNS lookup failed: $err" }
    continue
  }

  # 4. DKIM Common Selectors Probe (an empty p= is a revoked key)
  $selectors = @("selector1", "selector2", "s1", "s2", "google", "default", "k1", "mail", "mandrill", "smtp", "dkim")
  $dkimLookupErrors = @()
  foreach ($sel in $selectors) {
    $dk = Resolve-DnsTyped "${sel}._domainkey.$dom" 'TXT'
    if (-not $dk.ok) { $dkimLookupErrors += "${sel}: $($dk.error)"; continue }
    foreach ($val in @(Get-TxtValues $dk.records)) {
      if (($val -match 'v=DKIM1' -or $val -match 'k=rsa') -and $val -match '(^|;)\s*p=\s*[A-Za-z0-9+/]') {
        $domResult.hasDkim = $true
        if ($domResult.dkimSelectors -notcontains $sel) { $domResult.dkimSelectors += $sel }
      }
    }
  }
  # If no key was found but a selector lookup failed (timeout/SERVFAIL), "not detected" would be a
  # false negative: a lookup failure must not read as a missing-DKIM gap. Mark it unknown instead.
  if (-not $domResult.hasDkim -and $dkimLookupErrors.Count -gt 0) {
    $domResult.hasDkim = $null
    $domResult.dkimLookupErrors = $dkimLookupErrors
  }

  # 5. MTA-STS (TXT must carry v=STSv1) & DNSSEC (zone signed AND a DS delegation at the parent;
  #    DNSKEY alone does not mean the chain of trust validates)
  $stsQ = Resolve-DnsTyped "_mta-sts.$dom" 'TXT'
  if ($stsQ.ok) { $domResult.hasMtaSts = [bool](@(Get-TxtValues $stsQ.records | Where-Object { $_ -match '^\s*v=STSv1\s*;' }).Count) } else { $domResult.hasMtaSts = $null }

  $keyQ = Resolve-DnsTyped $dom 'DNSKEY'
  $dsQ  = Resolve-DnsTyped $dom 'DS'
  if ($keyQ.ok -and $dsQ.ok) {
    $domResult.dnssecDnskeyPresent = ($keyQ.records.Count -gt 0)
    $domResult.dnssecDsPresent     = ($dsQ.records.Count -gt 0)
    $domResult.hasDnssec           = ($domResult.dnssecDnskeyPresent -and $domResult.dnssecDsPresent)
  } else { $domResult.hasDnssec = $null }

  $emailAuditResults += $domResult

  # Status output
  Write-Host ("    MX:     {0}" -f $(if ($domResult.hasMx) { $domResult.mxRecords[0] } else { "None" })) -ForegroundColor Gray
  Write-Host ("    SPF:    {0} [{1}]" -f $(if ($domResult.hasSpf) { "Present" } else { "MISSING" }), $domResult.spfPolicy) -ForegroundColor $(if ($domResult.hasSpf -and $domResult.spfPolicy -match 'hardfail|softfail') { "Green" } else { "Yellow" })
  Write-Host ("    DMARC:  {0} [{1}]" -f $(if ($domResult.hasDmarc) { "Present" } else { "MISSING" }), $domResult.dmarcPolicy) -ForegroundColor $(if ($domResult.hasDmarc -and $domResult.dmarcPolicy -match 'reject|quarantine') { "Green" } else { "Red" })
  Write-Host ("    DKIM:   {0} (Discovered selectors: {1})" -f $(if ($domResult.hasDkim) { "Active" } elseif ($null -eq $domResult.hasDkim) { "Unknown (selector lookup failed)" } else { "Not detected on standard selectors" }), ($domResult.dkimSelectors -join ", ")) -ForegroundColor $(if ($domResult.hasDkim) { "Green" } else { "Yellow" })
}

# Demo only (-DemoMode): if no public records resolved, supply illustrative sample telemetry stamped synthetic
if (($emailAuditResults.Count -eq 0 -or ($emailAuditResults.Count -gt 0 -and -not $emailAuditResults[0].hasMx)) -and $DemoMode) {
  $targetDom = if ($scope -and $scope.inScopeDomains -and $scope.inScopeDomains[0]) { $scope.inScopeDomains[0] } else { "corp.example.internal" }
  Write-Host "  [Demo Mode] Generating illustrative SYNTHETIC email security telemetry for $targetDom..." -ForegroundColor DarkGray
  $emailAuditResults = @(
    [ordered]@{
      synthetic     = $true
      domain        = $targetDom
      collectedAt   = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")
      hasMx         = $true
      mxRecords     = @("mail.$targetDom (pref 10)", "smtp-backup.$targetDom (pref 20)")
      hasSpf        = $true
      spfRecord     = "v=spf1 include:_spf.google.com +all"
      spfPolicy     = "insecure (+all)"
      hasDmarc      = $false
      dmarcRecord   = ""
      dmarcPolicy   = "missing"
      hasDkim       = $false
      dkimSelectors = @()
      hasMtaSts     = $false
      hasDnssec     = $false
    }
  )
}

$emailAuditPath = Join-Path $assetsDir "email-domain-posture.json"
# -InputObject keeps a JSON array for 0 or 1 domains (piping would write nothing / a bare object).
Save-PostureJson (ConvertTo-Json -InputObject @($emailAuditResults) -Depth 5) $emailAuditPath
$emailUnassessedPath = Join-Path $assetsDir "email-domain-unassessed.json"
if ($emailUnassessed.Count -gt 0) {
  Save-PostureJson (ConvertTo-Json -InputObject @($emailUnassessed) -Depth 4) $emailUnassessedPath
} elseif (Test-Path $emailUnassessedPath) {
  Remove-Item -LiteralPath $emailUnassessedPath -ErrorAction SilentlyContinue
}


# ============================================================================
# MODULE 2: Active Directory & Hybrid Identity Exposure (Purple Knight Style)
# ============================================================================
Assert-NoStopFlag
Write-Host "`n[Module 2] Active Directory & Identity Exposure Review (IOE Scan)..." -ForegroundColor Yellow

$adResults = [ordered]@{
  domainJoined             = $false
  domainName               = ""
  collectedAt              = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")
  dormantAccountsCount     = 0
  dormantAccounts          = @()
  passwordsNeverExpireCount = 0
  passwordsNeverExpire     = @()
  blankPasswordAllowedCount= $null   # measured by the passwdNotReqd query; $null = not assessed, never a constant
  blankPasswordAccounts    = @()
  kerberoastableAccountsCount = 0
  kerberoastableAccounts   = @()
  unconstrainedDelegationCount = 0
  unconstrainedDelegation  = @()
  staleAdminAccountsCount  = 0
  staleAdminAccounts       = @()
  missingLapsComputersCount= 0
  missingLapsComputers     = @()
}

$isDomainJoined = $false
$hostPartOfDomain = $false
try {
  $compSys = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
  if ($compSys.PartOfDomain) {
    $hostPartOfDomain = $true
    # Only enumerate a directory the scope explicitly declares (never whatever domain the host is joined to)
    if ($adAllowed -contains "$($compSys.Domain)".ToLower()) {
      $isDomainJoined = $true
      $adResults.domainJoined = $true
      $adResults.domainName   = $compSys.Domain
    } else {
      $adResults.skippedReason = "not in scope: '$($compSys.Domain)' is not declared in scope.identityScope.adDomains"
      Write-Host "  AD module skipped: '$($compSys.Domain)' is not declared in scope.identityScope.adDomains (not in scope)." -ForegroundColor Yellow
    }
  }
} catch { }

if ($isDomainJoined) {
  Write-Host "  Domain joined to: $($adResults.domainName) - querying Active Directory IOEs..." -ForegroundColor Green
  # Each query records its own failure: a failed query leaves its count $null ("not assessed"),
  # never 0, so an LDAP error cannot read as a clean result.
  $adResults.queryErrors = @()
  $adCountKeys = @('dormantAccountsCount', 'passwordsNeverExpireCount', 'blankPasswordAllowedCount', 'kerberoastableAccountsCount', 'unconstrainedDelegationCount', 'staleAdminAccountsCount', 'missingLapsComputersCount')
  try {
    # Native .NET DirectoryServices DirectorySearcher (zero RSAT/module dependencies!)
    $rootDse = [System.DirectoryServices.DirectoryEntry]::new("LDAP://RootDSE")
    $defaultNamingContext = "$($rootDse.Properties['defaultNamingContext'][0])"
    $schemaNamingContext  = "$($rootDse.Properties['schemaNamingContext'][0])"
    if (-not $defaultNamingContext) { throw "RootDSE did not return a defaultNamingContext" }
    $script:adSearchRoot = [System.DirectoryServices.DirectoryEntry]::new("LDAP://$defaultNamingContext")

    function Search-AD([string]$filter, [string[]]$props) {
      $searcher = [System.DirectoryServices.DirectorySearcher]::new($script:adSearchRoot)
      $searcher.Filter = $filter
      $searcher.PageSize = 200
      foreach ($p in $props) { [void]$searcher.PropertiesToLoad.Add($p) }
      return $searcher.FindAll()
    }

    # Enumerates inside try (FindAll is lazy, errors surface on enumeration); $null on failure.
    function Invoke-AdQuery([string]$label, [string]$filter, [string[]]$props) {
      try { $r = @(Search-AD $filter $props); return ,$r }
      catch {
        $script:adResults.queryErrors += "${label}: $($_.Exception.Message)"
        Write-Host "    [warn] AD query '$label' failed: $($_.Exception.Message) (recorded as not assessed)" -ForegroundColor DarkYellow
        return $null
      }
    }

    $cutoff        = (Get-Date).AddDays(-90)
    $ninetyDaysAgo = $cutoff.ToFileTime()
    $createdBefore = $cutoff.ToUniversalTime().ToString("yyyyMMddHHmmss") + ".0Z"
    # Inactive = last logon older than 90 days, OR never logged on and created more than 90 days ago
    $inactive   = "(|(lastLogonTimestamp<=$ninetyDaysAgo)(&(!(lastLogonTimestamp=*))(whenCreated<=$createdBefore)))"
    $enabled    = "(!(userAccountControl:1.2.840.113556.1.4.803:=2))"
    # Domain controllers (SERVER_TRUST_ACCOUNT 0x2000, primary group 516 / RODC 521)
    $notDc      = "(!(userAccountControl:1.2.840.113556.1.4.803:=8192))(!(primaryGroupID=516))(!(primaryGroupID=521))"

    # 1. Dormant Accounts (Enabled; no logon for 90 days, including accounts that never logged on)
    $dormant = Invoke-AdQuery 'dormant' "(&(objectCategory=person)(objectClass=user)$enabled$inactive)" @("sAMAccountName", "lastLogonTimestamp")
    $adResults.dormantAccountsCount = if ($null -ne $dormant) { $dormant.Count } else { $null }
    foreach ($d in @($dormant | Where-Object { $_ } | Select-Object -First 10)) {
      $adResults.dormantAccounts += "$($d.Properties['samaccountname'][0])"
    }

    # 2. Passwords Never Expire (DONT_EXPIRE_PASSWORD = 0x10000 = 65536)
    $noExp = Invoke-AdQuery 'passwordNeverExpires' "(&(objectCategory=person)(objectClass=user)$enabled(userAccountControl:1.2.840.113556.1.4.803:=65536))" @("sAMAccountName")
    $adResults.passwordsNeverExpireCount = if ($null -ne $noExp) { $noExp.Count } else { $null }
    foreach ($ne in @($noExp | Where-Object { $_ } | Select-Object -First 10)) {
      $adResults.passwordsNeverExpire += "$($ne.Properties['samaccountname'][0])"
    }

    # 2b. Accounts not requiring a password (PASSWD_NOTREQD = 0x0020 = 32)
    $noPwdReq = Invoke-AdQuery 'passwdNotReqd' "(&(objectCategory=person)(objectClass=user)$enabled(userAccountControl:1.2.840.113556.1.4.803:=32))" @("sAMAccountName")
    $adResults.blankPasswordAllowedCount = if ($null -ne $noPwdReq) { $noPwdReq.Count } else { $null }
    foreach ($np in @($noPwdReq | Where-Object { $_ } | Select-Object -First 10)) {
      $adResults.blankPasswordAccounts += "$($np.Properties['samaccountname'][0])"
    }

    # 3. Kerberoastable User Accounts (User with SPN)
    $spnUsers = Invoke-AdQuery 'kerberoastable' "(&(objectCategory=person)(objectClass=user)$enabled(servicePrincipalName=*))" @("sAMAccountName", "servicePrincipalName")
    $adResults.kerberoastableAccountsCount = if ($null -ne $spnUsers) { $spnUsers.Count } else { $null }
    foreach ($sp in @($spnUsers | Where-Object { $_ } | Select-Object -First 10)) {
      $adResults.kerberoastableAccounts += "$($sp.Properties['samaccountname'][0])"
    }

    # 4. Unconstrained Delegation (TRUSTED_FOR_DELEGATION = 0x80000 = 524288), domain controllers
    #    excluded (they always carry the flag by design), disabled accounts excluded
    $uncon = Invoke-AdQuery 'unconstrainedDelegation' "(&(userAccountControl:1.2.840.113556.1.4.803:=524288)$enabled$notDc)" @("sAMAccountName")
    $adResults.unconstrainedDelegationCount = if ($null -ne $uncon) { $uncon.Count } else { $null }
    $adResults.unconstrainedDelegationExcludesDCs = $true
    foreach ($uc in @($uncon | Where-Object { $_ } | Select-Object -First 10)) {
      $adResults.unconstrainedDelegation += "$($uc.Properties['samaccountname'][0])"
    }

    # 5. Stale / Orphaned Privileged Accounts (adminCount=1, inactive or never used)
    $adminStale = Invoke-AdQuery 'staleAdmin' "(&(objectCategory=person)(objectClass=user)(adminCount=1)$inactive)" @("sAMAccountName")
    $adResults.staleAdminAccountsCount = if ($null -ne $adminStale) { $adminStale.Count } else { $null }
    foreach ($sa in @($adminStale | Where-Object { $_ } | Select-Object -First 5)) {
      $adResults.staleAdminAccounts += "$($sa.Properties['samaccountname'][0])"
    }

    # 6. Computer Objects Missing LAPS. The password attributes (ms-Mcs-AdmPwd, msLAPS-Password*) are
    #    confidential and invisible to most readers, so filtering on them reports every computer as
    #    missing. Use the readable *expiration time* attributes, and only those present in the schema.
    $adResults.lapsStatus = "unknown"
    $lapsAttrs = @()
    try {
      if (-not $schemaNamingContext) { throw "RootDSE did not return a schemaNamingContext" }
      $schemaRoot = [System.DirectoryServices.DirectoryEntry]::new("LDAP://$schemaNamingContext")
      foreach ($a in @('ms-Mcs-AdmPwdExpirationTime', 'msLAPS-PasswordExpirationTime')) {
        $ss = [System.DirectoryServices.DirectorySearcher]::new($schemaRoot)
        $ss.Filter = "(&(objectClass=attributeSchema)(lDAPDisplayName=$a))"
        [void]$ss.PropertiesToLoad.Add('lDAPDisplayName')
        if ($ss.FindOne()) { $lapsAttrs += $a }
      }
      $adResults.lapsSchemaAttributes = $lapsAttrs
    } catch {
      $adResults.queryErrors += "lapsSchema: $($_.Exception.Message)"
      $lapsAttrs = $null
    }
    $adResults.missingLapsComputersCount = $null
    $computerBase = "(objectCategory=computer)$enabled$notDc"
    if ($null -eq $lapsAttrs) {
      $adResults.lapsStatus = "unknown (schema could not be read)"
    } elseif ($lapsAttrs.Count -eq 0) {
      # Neither legacy nor Windows LAPS schema is present: LAPS is not deployed anywhere.
      $noLaps = Invoke-AdQuery 'lapsMissing' "(&$computerBase)" @("name")
      if ($null -ne $noLaps) { $adResults.missingLapsComputersCount = $noLaps.Count; $adResults.lapsStatus = "not deployed (LAPS schema not extended)" }
    } else {
      $anyExp = "(|" + (($lapsAttrs | ForEach-Object { "($_=*)" }) -join "") + ")"
      $withLaps = Invoke-AdQuery 'lapsPresent' "(&$computerBase$anyExp)" @("name")
      $noLaps   = Invoke-AdQuery 'lapsMissing' "(&$computerBase(!$anyExp))" @("name")
      if ($null -ne $withLaps -and $null -ne $noLaps) {
        if ($withLaps.Count -eq 0 -and $noLaps.Count -gt 0) {
          # Schema present but no expiration time visible on any computer: either LAPS was never
          # rolled out or this account cannot read the attribute. Do not guess.
          $adResults.lapsStatus = "unknown (LAPS schema present; no expiration timestamps readable by this account)"
        } else {
          $adResults.missingLapsComputersCount = $noLaps.Count
          $adResults.lapsStatus = "measured ($($withLaps.Count) managed)"
        }
      }
    }
    if ($null -ne $adResults.missingLapsComputersCount) {
      foreach ($nl in @($noLaps | Where-Object { $_ } | Select-Object -First 10)) {
        $adResults.missingLapsComputers += "$($nl.Properties['name'][0])"
      }
    }

    # ---- S-3: AD attack-path hardening reads (roadmap S-3; read-only LDAP, no cracking, no writes) ----
    # Every indicator starts $null ("not assessed") and is only set from a successful read.
    $configNamingContext = "$($rootDse.Properties['configurationNamingContext'][0])"
    $domainSidStr = $null
    try {
      $dsidBytes = $script:adSearchRoot.Properties['objectSid'][0]
      if ($dsidBytes) { $domainSidStr = (New-Object System.Security.Principal.SecurityIdentifier([byte[]]$dsidBytes, 0)).Value }
    } catch { $adResults.queryErrors += "domainSid: $($_.Exception.Message)" }
    $lowPrivSids = @('S-1-1-0', 'S-1-5-11', 'S-1-5-7', 'S-1-5-32-545')
    if ($domainSidStr) { $lowPrivSids += @("$domainSidStr-513", "$domainSidStr-515", "$domainSidStr-514") }

    function ConvertTo-AdSecurity($sdBytes) {
      $sdObj = New-Object System.DirectoryServices.ActiveDirectorySecurity
      $sdObj.SetSecurityDescriptorBinaryForm([byte[]]$sdBytes)
      return $sdObj
    }
    function Resolve-SidName([string]$sid) {
      try { return (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { return $sid }
    }

    # S-3a. AD CS ESC1: published template + ENROLLEE_SUPPLIES_SUBJECT + client-auth capable EKU +
    #       no manager approval / RA signature + enrollment right for a low-privilege group.
    $adResults.adcsStatus = "not assessed"
    $adResults.adcsEsc1TemplatesCount = $null
    $adResults.adcsEsc1Templates = @()
    try {
      if (-not $configNamingContext) { throw "RootDSE did not return a configurationNamingContext" }
      $pkiBase = "CN=Public Key Services,CN=Services,$configNamingContext"
      if (-not [System.DirectoryServices.DirectoryEntry]::Exists("LDAP://CN=Enrollment Services,$pkiBase")) {
        $adResults.adcsStatus = "not deployed (no Enrollment Services container)"
        $adResults.adcsEsc1TemplatesCount = 0
      } else {
        $published = @{}
        $caSearch = [System.DirectoryServices.DirectorySearcher]::new([System.DirectoryServices.DirectoryEntry]::new("LDAP://CN=Enrollment Services,$pkiBase"))
        $caSearch.Filter = "(objectClass=pKIEnrollmentService)"
        [void]$caSearch.PropertiesToLoad.Add('certificateTemplates')
        foreach ($ca in @($caSearch.FindAll())) {
          foreach ($tName in @($ca.Properties['certificatetemplates'])) { if ($tName) { $published["$tName".ToLower()] = $true } }
        }
        $tplSearch = [System.DirectoryServices.DirectorySearcher]::new([System.DirectoryServices.DirectoryEntry]::new("LDAP://CN=Certificate Templates,$pkiBase"))
        $tplSearch.Filter = "(objectClass=pKICertificateTemplate)"
        $tplSearch.PageSize = 200
        $tplSearch.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl
        foreach ($p in @('name', 'msPKI-Certificate-Name-Flag', 'msPKI-Enrollment-Flag', 'msPKI-RA-Signature', 'pKIExtendedKeyUsage', 'nTSecurityDescriptor')) { [void]$tplSearch.PropertiesToLoad.Add($p) }
        $authEkus = @('1.3.6.1.5.5.7.3.2', '1.3.6.1.5.2.3.4', '1.3.6.1.4.1.311.20.2.2', '2.5.29.37.0')
        $enrollGuids = @('0e10c968-78fb-11d2-90d4-00c04f79dc55', 'a05b8cc2-17bc-4802-a710-e7c15ab866a2')
        $esc1 = @()
        $tplChecked = 0
        foreach ($t in @($tplSearch.FindAll())) {
          $tName = "$($t.Properties['name'][0])"
          if (-not $published.ContainsKey($tName.ToLower())) { continue }
          $tplChecked++
          [int64]$nameFlag = 0; [void][int64]::TryParse("$($t.Properties['mspki-certificate-name-flag'][0])", [ref]$nameFlag)
          [int64]$enrFlag = 0; [void][int64]::TryParse("$($t.Properties['mspki-enrollment-flag'][0])", [ref]$enrFlag)
          [int64]$raSig = 0; [void][int64]::TryParse("$($t.Properties['mspki-ra-signature'][0])", [ref]$raSig)
          if (($nameFlag -band 1) -eq 0) { continue }          # CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT
          if (($enrFlag -band 2) -ne 0 -or $raSig -gt 0) { continue }   # manager approval / authorised signatures
          $ekus = @($t.Properties['pkiextendedkeyusage'] | ForEach-Object { "$_" })
          $authCapable = ($ekus.Count -eq 0) -or (@($ekus | Where-Object { $authEkus -contains $_ }).Count -gt 0)
          if (-not $authCapable) { continue }
          $sdRaw = $t.Properties['ntsecuritydescriptor'][0]
          if (-not $sdRaw) { continue }
          $enrollers = @()
          foreach ($ace in @((ConvertTo-AdSecurity $sdRaw).GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
            if ("$($ace.AccessControlType)" -ne 'Allow') { continue }
            if ("$($ace.PropagationFlags)" -match 'InheritOnly') { continue }   # does not apply to the template itself
            $sidVal = "$($ace.IdentityReference.Value)"
            if ($lowPrivSids -notcontains $sidVal) { continue }
            $rights = "$($ace.ActiveDirectoryRights)"
            $og = "$($ace.ObjectType)".ToLower()
            if ($rights -match 'GenericAll' -or ($rights -match 'ExtendedRight' -and ($og -eq '00000000-0000-0000-0000-000000000000' -or $enrollGuids -contains $og))) {
              $enrollers += (Resolve-SidName $sidVal)
            }
          }
          if ($enrollers.Count -gt 0) { $esc1 += ("{0} (enrol: {1})" -f $tName, ((@($enrollers | Select-Object -Unique)) -join '; ')) }
        }
        $adResults.adcsEsc1TemplatesCount = $esc1.Count
        $adResults.adcsEsc1Templates = @($esc1 | Select-Object -First 10)
        $adResults.adcsStatus = "measured ($tplChecked published template(s) checked)"
      }
    } catch {
      $adResults.queryErrors += "adcsTemplates: $($_.Exception.Message)"
      $adResults.adcsEsc1TemplatesCount = $null
      $adResults.adcsStatus = "not assessed (read failed)"
    }

    # S-3b. DCSync: principals holding DS-Replication-Get-Changes-All (or GenericAll) on the domain head,
    #       beyond the built-in holders. Directory-sync service accounts are listed separately.
    $adResults.dcsyncNonDefaultHoldersCount = $null
    $adResults.dcsyncNonDefaultHolders = @()
    $adResults.dcsyncDirSyncHolders = @()
    try {
      $headSearch = [System.DirectoryServices.DirectorySearcher]::new($script:adSearchRoot)
      $headSearch.Filter = "(objectClass=domainDNS)"
      $headSearch.SearchScope = [System.DirectoryServices.SearchScope]::Base
      $headSearch.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl
      [void]$headSearch.PropertiesToLoad.Add('nTSecurityDescriptor')
      $head = $headSearch.FindOne()
      if (-not $head -or -not $head.Properties['ntsecuritydescriptor'][0]) { throw "domain head security descriptor not readable" }
      $replAll = '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
      $holders = @{}
      foreach ($ace in @((ConvertTo-AdSecurity $head.Properties['ntsecuritydescriptor'][0]).GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
        if ("$($ace.AccessControlType)" -ne 'Allow') { continue }
        if ("$($ace.PropagationFlags)" -match 'InheritOnly') { continue }   # inherited by child objects only, not the domain head
        $rights = "$($ace.ActiveDirectoryRights)"
        $og = "$($ace.ObjectType)".ToLower()
        if ($rights -match 'GenericAll' -or ($rights -match 'ExtendedRight' -and ($og -eq $replAll -or $og -eq '00000000-0000-0000-0000-000000000000'))) {
          $holders["$($ace.IdentityReference.Value)"] = $true
        }
      }
      $nonDefault = @(); $dirSync = @()
      foreach ($sidVal in @($holders.Keys)) {
        # Built-in holders: Administrators, SYSTEM, Enterprise DCs, and the domain/forest Domain Admins,
        # Domain Controllers, Enterprise Admins, Read-only DCs and Enterprise Read-only DCs.
        if ($sidVal -in @('S-1-5-32-544', 'S-1-5-18', 'S-1-5-9') -or $sidVal -match '^S-1-5-21-\d+-\d+-\d+-(512|516|519|521|498)$') { continue }
        $nm = Resolve-SidName $sidVal
        if ($nm -match '(^|\\)(MSOL_|AAD_|Sync_|AZUREADSSOACC)') { $dirSync += $nm } else { $nonDefault += $nm }
      }
      $adResults.dcsyncNonDefaultHoldersCount = $nonDefault.Count
      $adResults.dcsyncNonDefaultHolders = @($nonDefault | Select-Object -First 10)
      $adResults.dcsyncDirSyncHolders = @($dirSync | Select-Object -First 5)
    } catch {
      $adResults.queryErrors += "dcsyncRights: $($_.Exception.Message)"
    }

    # S-3c. Tier-0 (adminCount=1, enabled) user accounts that are not direct members of Protected Users.
    $adResults.tier0NotProtectedCount = $null
    $adResults.tier0NotProtected = @()
    try {
      if (-not $domainSidStr) { throw "domain SID unknown" }
      $puEntry = [System.DirectoryServices.DirectoryEntry]::new("LDAP://<SID=$domainSidStr-525>")
      $puMembers = @($puEntry.Properties['member'] | ForEach-Object { "$_".ToLower() })
      $t0 = Invoke-AdQuery 'tier0Users' "(&(objectCategory=person)(objectClass=user)$enabled(adminCount=1)(!(sAMAccountName=krbtgt)))" @("sAMAccountName", "distinguishedName")
      if ($null -ne $t0) {
        $notProt = @($t0 | Where-Object { $_ -and ($puMembers -notcontains "$($_.Properties['distinguishedname'][0])".ToLower()) })
        $adResults.tier0NotProtectedCount = $notProt.Count
        $adResults.tier0NotProtected = @($notProt | Select-Object -First 10 | ForEach-Object { "$($_.Properties['samaccountname'][0])" })
      }
    } catch {
      $adResults.queryErrors += "protectedUsers: $($_.Exception.Message)"
    }

    # S-3d. gMSA adoption versus user accounts carrying SPNs (Kerberoastable).
    $gmsa = Invoke-AdQuery 'gmsa' "(objectClass=msDS-GroupManagedServiceAccount)" @("sAMAccountName")
    $adResults.gmsaCount = if ($null -ne $gmsa) { $gmsa.Count } else { $null }

    # S-3e. LDAP signing, LDAP channel binding and NTLM audit on domain controllers (registry, read-only).
    #       Read locally when this host is a DC; remote registry reads of DCs need the explicit opt-in
    #       scope.identityScope.readDcRegistry = true (DCs are a never-auto-touch asset class).
    $adResults.dcHardening = @()
    $adResults.ldapSigningNotRequiredDcs = $null
    $adResults.ldapChannelBindingNotEnforcedDcs = $null
    $adResults.ntlmAuditNotEnabledDcs = $null
    $dcRegistryOptIn = ($scope -and $scope.identityScope -and $scope.identityScope.readDcRegistry -eq $true)
    $dcs = Invoke-AdQuery 'domainControllers' "(&(objectCategory=computer)(primaryGroupID=516))" @("dNSHostName", "name")
    $dcRead = @()
    foreach ($dc in @($dcs | Where-Object { $_ } | Select-Object -First 10)) {
      $dcName = "$($dc.Properties['name'][0])"
      $dcFqdn = "$($dc.Properties['dnshostname'][0])"
      $rec = [ordered]@{ dc = $(if ($dcFqdn) { $dcFqdn } else { $dcName }); readVia = $null; ldapServerIntegrity = $null; ldapEnforceChannelBinding = $null; auditNtlmInDomain = $null; error = $null }
      $isLocal = ($dcName -and $env:COMPUTERNAME -and $dcName -ieq $env:COMPUTERNAME)
      if (-not $isLocal -and -not $dcRegistryOptIn) {
        $rec.error = "not read (remote DC registry reads need scope.identityScope.readDcRegistry=true)"
        $dcRead += $rec; continue
      }
      $hive = $null
      try {
        if ($isLocal) { $hive = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Default); $rec.readVia = "local" }
        else { $hive = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $rec.dc); $rec.readVia = "remote-registry (read-only)" }
        $ntds = $hive.OpenSubKey('SYSTEM\CurrentControlSet\Services\NTDS\Parameters', $false)
        if ($ntds) {
          $v = $ntds.GetValue('LDAPServerIntegrity', $null); if ($null -ne $v) { $rec.ldapServerIntegrity = [int]$v } else { $rec.ldapServerIntegrity = -1 }
          $v = $ntds.GetValue('LdapEnforceChannelBinding', $null); if ($null -ne $v) { $rec.ldapEnforceChannelBinding = [int]$v } else { $rec.ldapEnforceChannelBinding = -1 }
          $ntds.Close()
        }
        $nl = $hive.OpenSubKey('SYSTEM\CurrentControlSet\Services\Netlogon\Parameters', $false)
        if ($nl) { $v = $nl.GetValue('AuditNTLMInDomain', $null); $rec.auditNtlmInDomain = if ($null -ne $v) { [int]$v } else { -1 }; $nl.Close() }
      } catch {
        $rec.error = "registry read failed: $($_.Exception.Message)"
      } finally { if ($hive) { $hive.Close() } }
      $dcRead += $rec
    }
    $adResults.dcHardening = $dcRead
    # -1 = value absent (OS default applies). Signing required only at 2; channel binding enforced at 1 or 2
    # (2 = always is the target); NTLM audit in domain is "audit all" at 7.
    $readable = @($dcRead | Where-Object { $null -ne $_.ldapServerIntegrity })
    if ($readable.Count -gt 0) {
      $adResults.ldapSigningNotRequiredDcs = @($readable | Where-Object { $_.ldapServerIntegrity -ne 2 } | ForEach-Object { "$($_.dc)" })
      $adResults.ldapChannelBindingNotEnforcedDcs = @($readable | Where-Object { $_.ldapEnforceChannelBinding -lt 1 } | ForEach-Object { "$($_.dc)" })
      $adResults.ntlmAuditNotEnabledDcs = @($readable | Where-Object { $_.auditNtlmInDomain -ne 7 } | ForEach-Object { "$($_.dc)" })
    }
    Write-Host ("    AD CS ESC1 templates:         {0} [{1}]" -f (& { if ($null -eq $adResults.adcsEsc1TemplatesCount) { "not assessed" } else { $adResults.adcsEsc1TemplatesCount } }), $adResults.adcsStatus) -ForegroundColor Gray
    Write-Host ("    Non-default DCSync holders:   {0}" -f (& { if ($null -eq $adResults.dcsyncNonDefaultHoldersCount) { "not assessed" } else { $adResults.dcsyncNonDefaultHoldersCount } })) -ForegroundColor Gray
    Write-Host ("    Tier-0 not in Protected Users:{0}" -f (& { if ($null -eq $adResults.tier0NotProtectedCount) { " not assessed" } else { " $($adResults.tier0NotProtectedCount)" } })) -ForegroundColor Gray
    Write-Host ("    DC registry (LDAP/NTLM) read: {0} of {1} DC(s)" -f $readable.Count, @($dcRead).Count) -ForegroundColor Gray

    $fmtCount = { param($v) if ($null -eq $v) { "not assessed" } else { "$v" } }
    $colCount = { param($v, $bad) if ($null -eq $v) { "DarkYellow" } elseif ($v -gt 0) { $bad } else { "Green" } }
    Write-Host ("    Dormant Accounts (>90d):      {0}" -f (& $fmtCount $adResults.dormantAccountsCount)) -ForegroundColor (& $colCount $adResults.dormantAccountsCount "Yellow")
    Write-Host ("    Passwords Never Expire:       {0}" -f (& $fmtCount $adResults.passwordsNeverExpireCount)) -ForegroundColor (& $colCount $adResults.passwordsNeverExpireCount "Yellow")
    Write-Host ("    Password Not Required:        {0}" -f (& $fmtCount $adResults.blankPasswordAllowedCount)) -ForegroundColor (& $colCount $adResults.blankPasswordAllowedCount "Red")
    Write-Host ("    Kerberoastable SPN Accounts:  {0}" -f (& $fmtCount $adResults.kerberoastableAccountsCount)) -ForegroundColor (& $colCount $adResults.kerberoastableAccountsCount "Yellow")
    Write-Host ("    Unconstrained Delegation:     {0} (domain controllers excluded)" -f (& $fmtCount $adResults.unconstrainedDelegationCount)) -ForegroundColor (& $colCount $adResults.unconstrainedDelegationCount "Red")
    Write-Host ("    Stale Privileged (Admin=1):   {0}" -f (& $fmtCount $adResults.staleAdminAccountsCount)) -ForegroundColor (& $colCount $adResults.staleAdminAccountsCount "Red")
    Write-Host ("    Computers Missing LAPS:       {0} [{1}]" -f (& $fmtCount $adResults.missingLapsComputersCount), $adResults.lapsStatus) -ForegroundColor (& $colCount $adResults.missingLapsComputersCount "Yellow")
  } catch {
    # Connection-level failure (no DC reachable, RootDSE unreadable): nothing was assessed.
    foreach ($k in $adCountKeys) { $adResults[$k] = $null }
    $adResults.queryErrors += "connection: $($_.Exception.Message)"
    Write-Host "    [warn] AD enumeration failed: $($_.Exception.Message) (all AD indicators recorded as not assessed)" -ForegroundColor DarkYellow
  }
} else {
  if (-not $hostPartOfDomain) {
    Write-Host "  Vantage host is in Workgroup mode (non-domain joined). On-prem AD LDAP scan skipped." -ForegroundColor Gray
  }
  if ($DemoMode) {
    Write-Host "  [Demo Mode] Generating illustrative SYNTHETIC Purple Knight / PingCastle IOEs for sample forest..." -ForegroundColor DarkGray
    $adResults.synthetic = $true
    $adResults.domainJoined = $true
    $adResults.domainName   = "CORP.EXAMPLE.INTERNAL"
    $adResults.dormantAccountsCount = 14
    $adResults.dormantAccounts = @("jdoe_contractor", "tstark_temp", "bwayne_consultant", "msmith_former", "svc_legacy_sql")
    $adResults.passwordsNeverExpireCount = 8
    $adResults.passwordsNeverExpire = @("svc-backup", "svc-mon", "admin_service_task", "exec_guest")
    $adResults.kerberoastableAccountsCount = 2
    $adResults.kerberoastableAccounts = @("svc-sql-reporting (MSSQLSvc/db01.corp.example.internal:1433)", "svc-backup (BackupSvc/bkp01.corp.example.internal)")
    $adResults.unconstrainedDelegationCount = 1
    $adResults.unconstrainedDelegation = @("APP-SRV-01$")
    $adResults.staleAdminAccountsCount = 2
    $adResults.staleAdminAccounts = @("adm_breakglass_2022", "adm_migration_temp")
    $adResults.missingLapsComputersCount = 5
    $adResults.missingLapsComputers = @("WS-101", "WS-104", "SRV-TEST-02")
    $adResults.adcsStatus = "measured (sample)"
    $adResults.adcsEsc1TemplatesCount = 1
    $adResults.adcsEsc1Templates = @("UserAuth-SAN (enrol: CORP\Domain Users)")
    $adResults.dcsyncNonDefaultHoldersCount = 1
    $adResults.dcsyncNonDefaultHolders = @("CORP\svc-legacy-migration")
    $adResults.tier0NotProtectedCount = 3
    $adResults.tier0NotProtected = @("adm_jsmith", "adm_breakglass_2022", "svc-backup")
    $adResults.gmsaCount = 0
    $adResults.ldapSigningNotRequiredDcs = @("DC01.CORP.EXAMPLE.INTERNAL")
    $adResults.ldapChannelBindingNotEnforcedDcs = @("DC01.CORP.EXAMPLE.INTERNAL")
    $adResults.ntlmAuditNotEnabledDcs = @("DC01.CORP.EXAMPLE.INTERNAL")
  }
}

$adAuditPath = Join-Path $assetsDir "ad-identity-posture.json"
Save-PostureJson ($adResults | ConvertTo-Json -Depth 5) $adAuditPath


# ============================================================================
# MODULE 3: Multi-Cloud Posture Discovery (AWS, Azure, Google Cloud)
# ============================================================================
Assert-NoStopFlag
Write-Host "`n[Module 3] Multi-Cloud Posture Discovery (AWS / Azure / GCP)..." -ForegroundColor Yellow

$cloudResults = [ordered]@{
  collectedAt = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")
  azure = [ordered]@{ active = $false; subscription = ""; publicStorage = @(); openPorts = @(); storageChecked = $false }
  aws   = [ordered]@{ active = $false; account = ""; publicBuckets = @(); openSecurityGroups = @() }
  gcp   = [ordered]@{ active = $false; project = ""; publicBuckets = @() }
  notes = @()
}

# Only accounts/subscriptions/projects declared in scope.cloudScope are ever enumerated.
if ($azAllowed.Count -eq 0 -and $awsAllowed.Count -eq 0 -and $gcpAllowed.Count -eq 0) {
  $cloudResults.notes += "not in scope: no IDs declared in scope.cloudScope; cloud module skipped"
  Write-Host "  Cloud module skipped: no IDs declared in scope.cloudScope (not in scope)." -ForegroundColor Yellow
}

# Azure CLI Check
if ($azAllowed.Count -eq 0) {
  if ($azAllowed.Count + $awsAllowed.Count + $gcpAllowed.Count -gt 0) { $cloudResults.notes += "azure: not in scope (no azureSubscriptionIds / azureTenantIds declared)" }
} elseif (Get-Command "az" -ErrorAction SilentlyContinue) {
  try {
    $azAcc = az account show --output json 2>$null | ConvertFrom-Json
    if ($azAcc -and $azAcc.name) {
      if (($azAllowed -notcontains "$($azAcc.id)".ToLower()) -and ($azAllowed -notcontains "$($azAcc.tenantId)".ToLower())) {
        $cloudResults.notes += "azure: active subscription is not declared in scope.cloudScope; skipped"
        Write-Host "  Azure session present but its subscription/tenant is not declared in scope.cloudScope (not in scope); skipped." -ForegroundColor Yellow
      } else {
        $cloudResults.azure.active = $true
        $cloudResults.azure.subscription = "$($azAcc.name) ($($azAcc.id))"
        Write-Host "  Azure session ACTIVE: $($cloudResults.azure.subscription)" -ForegroundColor Green

        # Quick read-only storage check (pinned to the in-scope subscription)
        # storageChecked is only set when the CLI call succeeded, so an auth/permission error never
        # reads as "no public storage".
        $strgRaw = az storage account list --subscription "$($azAcc.id)" --output json 2>$null
        if ($LASTEXITCODE -eq 0 -and $strgRaw) {
          $strg = ($strgRaw -join "`n") | ConvertFrom-Json
          $cloudResults.azure.storageChecked = $true
          foreach ($s in @($strg | Where-Object { $_ })) {
            if ($s.allowBlobPublicAccess -eq $true) {
              $cloudResults.azure.publicStorage += "$($s.name)"
            }
          }
        } else {
          $cloudResults.notes += "azure: storage account listing failed (exit $LASTEXITCODE); public storage not assessed"
          Write-Host "  [warn] az storage account list failed (exit $LASTEXITCODE); Azure public storage NOT assessed." -ForegroundColor DarkYellow
        }
      }
    }
  } catch {
    $cloudResults.notes += "azure: check failed: $($_.Exception.Message)"
    Write-Host "  [warn] Azure check failed: $($_.Exception.Message)" -ForegroundColor DarkYellow
  }
}

Assert-NoStopFlag
# AWS CLI Check
if ($awsAllowed.Count -eq 0) {
  if ($azAllowed.Count + $awsAllowed.Count + $gcpAllowed.Count -gt 0) { $cloudResults.notes += "aws: not in scope (no awsAccountIds declared)" }
} elseif (Get-Command "aws" -ErrorAction SilentlyContinue) {
  try {
    $awsId = aws sts get-caller-identity --output json 2>$null | ConvertFrom-Json
    if ($awsId -and $awsId.Account) {
      if ($awsAllowed -notcontains "$($awsId.Account)") {
        $cloudResults.notes += "aws: caller account is not declared in scope.cloudScope.awsAccountIds; skipped"
        Write-Host "  AWS session present but its account is not declared in scope.cloudScope.awsAccountIds (not in scope); skipped." -ForegroundColor Yellow
      } else {
        $cloudResults.aws.active = $true
        $cloudResults.aws.account = "$($awsId.Account) (Arn: $($awsId.Arn))"
        $cloudResults.notes += "aws: session identified only; S3 / security-group exposure is not queried by this tool"
        Write-Host "  AWS session ACTIVE: $($cloudResults.aws.account) (identity only; storage/SG exposure not assessed)" -ForegroundColor Green
      }
    }
  } catch {
    $cloudResults.notes += "aws: check failed: $($_.Exception.Message)"
    Write-Host "  [warn] AWS check failed: $($_.Exception.Message)" -ForegroundColor DarkYellow
  }
}

# GCP CLI Check
if ($gcpAllowed.Count -eq 0) {
  if ($azAllowed.Count + $awsAllowed.Count + $gcpAllowed.Count -gt 0) { $cloudResults.notes += "gcp: not in scope (no gcpProjectIds declared)" }
} elseif (Get-Command "gcloud" -ErrorAction SilentlyContinue) {
  try {
    $gcpProj = gcloud config get-value project 2>$null
    if ($gcpProj -and $gcpProj -notmatch 'ERROR') {
      if ($gcpAllowed -notcontains "$gcpProj".Trim().ToLower()) {
        $cloudResults.notes += "gcp: active project is not declared in scope.cloudScope.gcpProjectIds; skipped"
        Write-Host "  GCP session present but its project is not declared in scope.cloudScope.gcpProjectIds (not in scope); skipped." -ForegroundColor Yellow
      } else {
        $cloudResults.gcp.active = $true
        $cloudResults.gcp.project = "$gcpProj".Trim()
        $cloudResults.notes += "gcp: project identified only; bucket IAM exposure is not queried by this tool"
        Write-Host "  GCP session ACTIVE: $($cloudResults.gcp.project) (identity only; bucket exposure not assessed)" -ForegroundColor Green
      }
    }
  } catch {
    $cloudResults.notes += "gcp: check failed: $($_.Exception.Message)"
    Write-Host "  [warn] GCP check failed: $($_.Exception.Message)" -ForegroundColor DarkYellow
  }
}

if (-not $cloudResults.azure.active -and -not $cloudResults.aws.active -and -not $cloudResults.gcp.active) {
  Write-Host "  No in-scope Cloud CLI sessions authenticated on this vantage point." -ForegroundColor Gray
  if ($DemoMode) {
    Write-Host "  [Demo Mode] Generating illustrative SYNTHETIC Cloud posture records..." -ForegroundColor DarkGray
    $cloudResults.synthetic = $true
    $cloudResults.azure.synthetic = $true
    $cloudResults.aws.synthetic = $true
    $cloudResults.azure.active = $true
    $cloudResults.azure.subscription = "Enterprise-Core-Prod (sub-0984-sample)"
    $cloudResults.azure.publicStorage = @("corp-backup-blobs", "dev-assets-public")
    $cloudResults.aws.active = $true
    $cloudResults.aws.account = "123456789012 (Arn: arn:aws:iam::123456789012:role/SecurityAudit)"
    $cloudResults.aws.publicBuckets = @("corp-marketing-s3-public")
  }
}

$cloudAuditPath = Join-Path $assetsDir "cloud-posture.json"
Save-PostureJson ($cloudResults | ConvertTo-Json -Depth 5) $cloudAuditPath


# ============================================================================
# MODULE 4: Database & Data Store Surface Discovery (DSPM)
# ============================================================================
Assert-NoStopFlag
Write-Host "`n[Module 4] Database & Data Store Surface Discovery (DSPM)..." -ForegroundColor Yellow

$dbPortMap = [ordered]@{
  1433  = "Microsoft SQL Server (MSSQL)"
  5432  = "PostgreSQL"
  3306  = "MySQL / MariaDB"
  1521  = "Oracle TNS Listener"
  27017 = "MongoDB"
  6379  = "Redis In-Memory Store"
  9200  = "Elasticsearch / OpenSearch"
  11211 = "Memcached"
}

# True when a listener is reachable beyond this host (any non-loopback IPv4/IPv6 bind).
function Test-NetworkBound([string]$addr) {
  $a = ("$addr" -split '%')[0]
  return -not ($a -like '127.*' -or $a -eq '::1')
}

# Listener enumeration that fails is recorded (listenerScanError) instead of reading as "0 exposed".
$listenerScanError = ""
$netListeners = @()
try { $netListeners = @(Get-NetTCPConnection -State Listen -ErrorAction Stop) }
catch {
  # "No matching objects" just means nothing is listening; anything else is a real failure.
  if ("$($_.FullyQualifiedErrorId)" -notmatch 'CmdletizationQuery_NotFound') { $listenerScanError = "$($_.Exception.Message)" }
}
if ($listenerScanError) { Write-Host "  [warn] Listener enumeration failed ($listenerScanError); DB/AI listeners NOT assessed." -ForegroundColor DarkYellow }

$exposedDbListeners = @()
foreach ($port in $dbPortMap.Keys) {
  $hits = @($netListeners | Where-Object { $_.LocalPort -eq $port })
  if ($hits.Count -gt 0) {
    # Prefer a network-bound socket so a loopback bind on the same port cannot hide an exposed one
    $hit = @($hits | Sort-Object { -not (Test-NetworkBound "$($_.LocalAddress)") })[0]
    $exposedDbListeners += [ordered]@{
      port         = $port
      engine       = $dbPortMap[$port]
      localAddress = "$($hit.LocalAddress)"
      networkBound = (Test-NetworkBound "$($hit.LocalAddress)")
    }
  }
}

$dbSynthetic = $false
if ($exposedDbListeners.Count -eq 0 -and $DemoMode) {
  Write-Host "  [Demo Mode] Generating illustrative SYNTHETIC DSPM / Database exposure telemetry..." -ForegroundColor DarkGray
  $dbSynthetic = $true
  $exposedDbListeners += [ordered]@{
    synthetic    = $true
    port         = 1433
    engine       = "Microsoft SQL Server (MSSQL)"
    localAddress = "10.50.20.45"
    networkBound = $true
    note         = "Reachable from general workstation VLAN; TLS encryption not enforced"
  }
  $exposedDbListeners += [ordered]@{
    synthetic    = $true
    port         = 6379
    engine       = "Redis In-Memory Store"
    localAddress = "10.50.20.48"
    networkBound = $true
    note         = "Unauthenticated Redis cache bound to 0.0.0.0"
  }
}

$dbPosture = [ordered]@{
  collectedAt        = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")
  exposedCount       = if ($listenerScanError -and -not $dbSynthetic) { $null } else { $exposedDbListeners.Count }
  exposedListeners   = $exposedDbListeners
}
if ($listenerScanError -and -not $dbSynthetic) { $dbPosture.assessed = $false; $dbPosture.error = $listenerScanError }
if ($dbSynthetic) { $dbPosture.synthetic = $true }
$dbAuditPath = Join-Path $assetsDir "database-posture.json"
Save-PostureJson ($dbPosture | ConvertTo-Json -Depth 5) $dbAuditPath
Write-Host ("    Exposed DB Listeners Found:   {0}" -f $(if ($null -eq $dbPosture.exposedCount) { "not assessed" } else { $dbPosture.exposedCount })) -ForegroundColor $(if ($null -eq $dbPosture.exposedCount) { "DarkYellow" } elseif ($dbPosture.exposedCount -gt 0) { "Yellow" } else { "Green" })


# ============================================================================
# MODULE 5: Frontier AI, LLM, Vector DB & Agentic Surface (MITRE ATLAS / OWASP LLM)
# ============================================================================
Assert-NoStopFlag
Write-Host "`n[Module 5] Frontier AI, LLM, Vector DB & Agentic Surface Audit..." -ForegroundColor Yellow

$aiPortMap = [ordered]@{
  11434 = "Ollama LLM Inference API"
  8000  = "vLLM / Chroma Vector DB"
  8265  = "Ray Distributed AI Dashboard"
  6333  = "Qdrant Vector Database"
  19530 = "Milvus Vector Database"
  5000  = "MLflow Tracking Server"
  7860  = "Gradio AI Web UI"
}

$aiEndpoints = @()
$unauthOllamaModels = @()
foreach ($port in $aiPortMap.Keys) {
  $hits = @($netListeners | Where-Object { $_.LocalPort -eq $port })
  if ($hits.Count -gt 0) {
    $hit = @($hits | Sort-Object { -not (Test-NetworkBound "$($_.LocalAddress)") })[0]
    $aiEndpoints += [ordered]@{
      port         = $port
      service      = $aiPortMap[$port]
      localAddress = "$($hit.LocalAddress)"
      networkBound = (Test-NetworkBound "$($hit.LocalAddress)")
    }
  }
}

try {
  $olTags = Invoke-RestMethod -Uri "http://localhost:11434/api/tags" -Method Get -TimeoutSec 2 -ErrorAction Stop
  if ($olTags -and $olTags.models) {
    foreach ($m in $olTags.models) { $unauthOllamaModels += "$($m.name)" }
  }
} catch { }

# S-4 / AI-1: parse-only AI dev-tool & agent-config scan (tools/axoltek/aiconfig/scanner.py).
# Paths come only from scope (aiConfigScan.paths / aiConfigScanPaths). The per-user agent config files
# are checked when aiConfigScan.userProfile is true, or by default when the assessment host itself is
# declared in scope. Nothing the scanner reads is ever executed. Output: findings/ai-config-scan.json.
$aiCfgResult = $null
$aiCfgPaths = @()
if ($scope) {
  foreach ($p in (@($scope.aiConfigScan.paths) + @($scope.aiConfigScanPaths))) { if ($p) { $aiCfgPaths += "$p" } }
}
$aiCfgProfile = $false
if ($scope -and $scope.aiConfigScan -and $null -ne $scope.aiConfigScan.userProfile) {
  $aiCfgProfile = [bool]$scope.aiConfigScan.userProfile
} elseif ($scope -and ($scope.assessmentHostInScope -eq $true -or (@($scope.inScopeHosts) | Where-Object { $_ -and $env:COMPUTERNAME -and "$_" -ieq $env:COMPUTERNAME }))) {
  $aiCfgProfile = $true
}
if ($aiCfgPaths.Count -gt 0 -or $aiCfgProfile) {
  $aiCfgPy = $null
  foreach ($cand in @('python', 'python3', 'py')) {
    $pc = Get-Command $cand -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($pc) { $aiCfgPy = $pc.Source; break }
  }
  if (-not $aiCfgPy) {
    Write-Host "  [warn] Python not found; AI agent-config scan NOT assessed." -ForegroundColor DarkYellow
  } else {
    $aiCfgArgs = @('-m', 'axoltek.aiconfig.scanner', '--engagement', $EngagementDir)
    foreach ($p in $aiCfgPaths) { $aiCfgArgs += @('--path', $p) }
    if ($aiCfgProfile) { $aiCfgArgs += '--user-profile' }
    $oldPyPath = $env:PYTHONPATH
    try {
      $env:PYTHONPATH = $PSScriptRoot
      $aiCfgOut = & $aiCfgPy @aiCfgArgs 2>&1
      if ($LASTEXITCODE -eq 0) {
        $aiCfgFile = Join-Path (Join-Path $EngagementDir "findings") "ai-config-scan.json"
        if (Test-Path $aiCfgFile) { $aiCfgResult = Get-Content $aiCfgFile -Raw -Encoding UTF8 | ConvertFrom-Json }
        Write-Host "    AI agent-config scan:         $(@($aiCfgResult.items).Count) item(s); wildcard tool permissions: $($aiCfgResult.mcpWildcardToolsDetected)" -ForegroundColor $(if (@($aiCfgResult.items).Count -gt 0) { "Yellow" } else { "Green" })
      } else {
        Write-Host "  [warn] AI agent-config scan failed (exit $LASTEXITCODE); NOT assessed. $(@($aiCfgOut) | Select-Object -Last 1)" -ForegroundColor DarkYellow
      }
    } catch {
      Write-Host "  [warn] AI agent-config scan failed: $($_.Exception.Message); NOT assessed." -ForegroundColor DarkYellow
    } finally {
      $env:PYTHONPATH = $oldPyPath
    }
  }
} else {
  Write-Host "    AI agent-config scan:         not assessed (declare scope.aiConfigScan.paths or put the assessment host in scope)" -ForegroundColor Gray
}

$aiPosture = [ordered]@{
  collectedAt              = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")
  activeAiEndpointsCount   = if ($listenerScanError) { $null } else { $aiEndpoints.Count }
  activeAiEndpoints        = $aiEndpoints
  unauthenticatedModels    = $unauthOllamaModels
  guardrailsEnforced       = $null   # no guardrail check exists; $null = not assessed (never a constant)
  vectorDbAclVerified      = $null   # no vector-DB ACL check exists; $null = not assessed
  # Demo keeps its illustrative $true; a real run uses the parse-only agent-config scan, else $null = not assessed
  mcpWildcardToolsDetected = if ($DemoMode) { $true } elseif ($aiCfgResult -and $null -ne $aiCfgResult.mcpWildcardToolsDetected) { [bool]$aiCfgResult.mcpWildcardToolsDetected } else { $null }
  aiConfigScanItems        = if ($aiCfgResult) { @($aiCfgResult.items).Count } else { $null }
}
if ($listenerScanError) { $aiPosture.listenerScanError = $listenerScanError }
if ($DemoMode) { $aiPosture.synthetic = $true }
$aiAuditPath = Join-Path $assetsDir "ai-agentic-posture.json"
Save-PostureJson ($aiPosture | ConvertTo-Json -Depth 5) $aiAuditPath
Write-Host ("    Local/Network AI Endpoints:   {0} (Models discovered: {1})" -f $aiPosture.activeAiEndpointsCount, $unauthOllamaModels.Count) -ForegroundColor $(if ($unauthOllamaModels.Count -gt 0) { "Yellow" } else { "Green" })


# ============================================================================
# MODULE 6: Cryptographic Agility, ADCS PKI & Post-Quantum (PQC) Readiness
# ============================================================================
Assert-NoStopFlag
Write-Host "`n[Module 6] Cryptographic Agility, PKI & Post-Quantum (PQC) Readiness..." -ForegroundColor Yellow

# Local Schannel server policy only. $true = TLS 1.0/1.1 explicitly enabled; $false = both explicitly
# disabled; $null = no explicit value (OS default applies, not measured here). A missing key is NOT "enabled".
$legacyTlsEnabled = $null
$tlsExplicit = @{}
foreach ($ver in @('TLS 1.0', 'TLS 1.1')) {
  try {
    $k = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$ver\Server" -ErrorAction Stop
    if ($null -ne $k.PSObject.Properties['Enabled']) { $tlsExplicit[$ver] = ([int64]$k.Enabled -ne 0) }
  } catch { }
}
if (@($tlsExplicit.Values) -contains $true) { $legacyTlsEnabled = $true }
elseif ($tlsExplicit.Count -eq 2) { $legacyTlsEnabled = $false }

# $null when the SMB server configuration cannot be read (not a "disabled" result)
$smbEncryption = $null
try {
  $smb = Get-SmbServerConfiguration -ErrorAction Stop
  if ($smb) { $smbEncryption = [bool]$smb.EncryptData }
} catch { }

$cryptoPosture = [ordered]@{
  collectedAt          = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")
  legacyTlsEnabled     = $legacyTlsEnabled
  smbEncryptionEnabled = $smbEncryption
  pqcHybridKemReady    = $null   # not measured; $null = not assessed
  adcsEsc1Vulnerable   = if ($DemoMode) { $true } else { $null }
}
if ($DemoMode) { $cryptoPosture.synthetic = $true }
$cryptoAuditPath = Join-Path $assetsDir "crypto-pqc-posture.json"
Save-PostureJson ($cryptoPosture | ConvertTo-Json -Depth 5) $cryptoAuditPath
Write-Host ("    SMB Encryption Enforced:      {0} | PQC Hybrid Key Exchange Ready: {1}" -f $(if ($null -eq $smbEncryption) { "not assessed" } else { $smbEncryption }), $(if ($null -eq $cryptoPosture.pqcHybridKemReady) { "not assessed" } else { $cryptoPosture.pqcHybridKemReady })) -ForegroundColor Gray

# ============================================================================
# MODULE 7: Telemetry Prerequisites (roadmap D-0) - Tier 1, read-only
# ============================================================================
# Confirms the logs that detection depends on actually exist, so a report cannot claim detection
# coverage without them. Output: findings/telemetry-prereqs.json (shared contract), merged with any
# checks another producer (the cloud collectors) already wrote; a not_assessed entry never
# overwrites a measured pass/fail.
Assert-NoStopFlag
Write-Host "`n[Module 7] Telemetry Prerequisites (audit policy, PowerShell logging, Sysmon, log size, time sync)..." -ForegroundColor Yellow

$telemetryChecks = @()
function Add-TelemetryCheck([string]$id, [string]$domain, [string]$description, [string]$status, [string]$evidence) {
  if ($status -notin @('pass', 'fail', 'not_assessed')) { $status = 'not_assessed' }
  # Provenance is stamped per check (shared contract, tools/axoltek/cloud/telemetry.py) so a demo merge
  # can never hide real checks, nor real checks launder demo ones.
  $script:telemetryChecks += [ordered]@{ id = $id; domain = $domain; description = $description; status = $status; evidence = "$evidence"; synthetic = [bool]$DemoMode }
}
function Get-RegDword([string]$path, [string]$name) {
  try { $k = Get-ItemProperty -Path $path -ErrorAction Stop; if ($null -ne $k.PSObject.Properties[$name]) { return [int64]$k.$name } } catch { }
  return $null
}

$onWindowsHost = ($PSVersionTable.PSEdition -eq 'Desktop') -or ($IsWindows -eq $true)
if ($onWindowsHost) {
  $isDcHost = $false
  try { $isDcHost = ((Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).ProductType -eq 2) } catch { }

  # Advanced audit policy by subcategory GUID (locale-independent selector). The inclusion text is
  # localised, so only the English values are interpreted; anything else is recorded as not_assessed.
  function Get-AuditSubcategory([string]$guid) {
    try {
      $out = @(& auditpol.exe /get "/subcategory:$guid" /r 2>$null)
      if ($LASTEXITCODE -ne 0 -or $out.Count -lt 2) { return $null }
      $row = @($out | Where-Object { $_ -match [regex]::Escape($guid.Trim('{}')) } | Select-Object -First 1)
      if ($row.Count -eq 0) { return $null }
      $cols = "$($row[0])" -split ','
      if ($cols.Count -ge 5) { return "$($cols[4])".Trim() }
    } catch { }
    return $null
  }
  function Add-AuditCheck([string]$id, [string]$guid, [string]$label, [bool]$dcOnly) {
    if ($dcOnly -and -not $isDcHost) {
      Add-TelemetryCheck $id "windows" $label "not_assessed" "applies to domain controllers; this host is not a DC (review the Default Domain Controllers audit GPO)"
      # Role-scoped: still not_assessed (never a pass), but readers leave it out of the domain roll-up.
      $script:telemetryChecks[-1]['applicable'] = $false
      return
    }
    $v = Get-AuditSubcategory $guid
    if ($null -eq $v) { Add-TelemetryCheck $id "windows" $label "not_assessed" "auditpol unavailable or not elevated"; return }
    if ($v -match '^(Success|Success and Failure)$') { Add-TelemetryCheck $id "windows" $label "pass" "auditpol: $v" }
    elseif ($v -match '^(No Auditing|Failure)$') { Add-TelemetryCheck $id "windows" $label "fail" "auditpol: $v" }
    else { Add-TelemetryCheck $id "windows" $label "not_assessed" "auditpol returned a localised value ($v)" }
  }
  Add-AuditCheck "D0-WIN-AUDIT-4688" "{0CCE922B-69AE-11D9-BED3-505054503030}" "Process Creation auditing (event 4688)" $false
  Add-AuditCheck "D0-WIN-AUDIT-4662" "{0CCE923B-69AE-11D9-BED3-505054503030}" "Directory Service Access auditing (event 4662, DCSync detection)" $true
  Add-AuditCheck "D0-WIN-AUDIT-4769" "{0CCE9240-69AE-11D9-BED3-505054503030}" "Kerberos Service Ticket Operations auditing (event 4769, Kerberoasting detection)" $true

  $cmdLine = Get-RegDword "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" "ProcessCreationIncludeCmdLine_Enabled"
  Add-TelemetryCheck "D0-WIN-4688-CMDLINE" "windows" "Command line included in process-creation events" $(if ($cmdLine -eq 1) { "pass" } else { "fail" }) $(if ($null -eq $cmdLine) { "ProcessCreationIncludeCmdLine_Enabled not set" } else { "ProcessCreationIncludeCmdLine_Enabled=$cmdLine" })

  $sbl = Get-RegDword "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" "EnableScriptBlockLogging"
  Add-TelemetryCheck "D0-WIN-PS-SCRIPTBLOCK" "windows" "PowerShell Script Block logging (event 4104)" $(if ($sbl -eq 1) { "pass" } else { "fail" }) $(if ($null -eq $sbl) { "EnableScriptBlockLogging policy not set" } else { "EnableScriptBlockLogging=$sbl" })
  $mlg = Get-RegDword "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" "EnableModuleLogging"
  Add-TelemetryCheck "D0-WIN-PS-MODULE" "windows" "PowerShell Module logging (event 4103)" $(if ($mlg -eq 1) { "pass" } else { "fail" }) $(if ($null -eq $mlg) { "EnableModuleLogging policy not set" } else { "EnableModuleLogging=$mlg" })

  $sysmon = @(Get-Service -Name 'Sysmon64', 'Sysmon' -ErrorAction SilentlyContinue)
  if ($sysmon.Count -gt 0) {
    $running = @($sysmon | Where-Object { "$($_.Status)" -eq 'Running' })
    Add-TelemetryCheck "D0-WIN-SYSMON" "windows" "Sysmon installed and running" $(if ($running.Count -gt 0) { "pass" } else { "fail" }) ("service {0}: {1}" -f $sysmon[0].Name, $sysmon[0].Status)
  } else {
    Add-TelemetryCheck "D0-WIN-SYSMON" "windows" "Sysmon installed and running" "fail" "no Sysmon/Sysmon64 service"
  }

  try {
    $secLog = Get-WinEvent -ListLog Security -ErrorAction Stop
    $mb = [math]::Round($secLog.MaximumSizeInBytes / 1MB)
    Add-TelemetryCheck "D0-WIN-SECLOG-SIZE" "windows" "Security event log maximum size >= 192 MB" $(if ($secLog.MaximumSizeInBytes -ge 192MB) { "pass" } else { "fail" }) ("max {0} MB, mode {1}" -f $mb, $secLog.LogMode)
  } catch {
    Add-TelemetryCheck "D0-WIN-SECLOG-SIZE" "windows" "Security event log maximum size >= 192 MB" "not_assessed" "Security log configuration not readable (needs elevation)"
  }

  $w32 = Get-Service -Name 'W32Time' -ErrorAction SilentlyContinue
  if (-not $w32) {
    Add-TelemetryCheck "D0-WIN-TIMESYNC" "windows" "Windows Time service synchronising to a time source" "not_assessed" "W32Time service not found"
  } else {
    $src = ""
    try { $src = "$(& w32tm.exe /query /source 2>$null)".Trim() } catch { }
    $freeRun = ($src -match 'Local CMOS Clock|Free-running System Clock') -or -not $src
    $ok = ("$($w32.Status)" -eq 'Running') -and -not $freeRun
    Add-TelemetryCheck "D0-WIN-TIMESYNC" "windows" "Windows Time service synchronising to a time source" $(if ($ok) { "pass" } elseif (-not $src) { "not_assessed" } else { "fail" }) ("W32Time {0}; source: {1}" -f $w32.Status, $(if ($src) { $src } else { "unknown" }))
  }

  $ntlmAudit = Get-RegDword "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0" "AuditReceivingNTLMTraffic"
  Add-TelemetryCheck "D0-WIN-NTLM-AUDIT" "windows" "Incoming NTLM traffic audited (NTLM reduction prerequisite)" $(if ($ntlmAudit -eq 2) { "pass" } else { "fail" }) $(if ($null -eq $ntlmAudit) { "AuditReceivingNTLMTraffic not set" } else { "AuditReceivingNTLMTraffic=$ntlmAudit" })
} elseif ($IsLinux) {
  $osId = ""
  try { $osId = (@(Get-Content /etc/os-release -ErrorAction Stop) | Where-Object { $_ -match '^ID=' } | Select-Object -First 1) -replace '^ID=', '' -replace '"', '' } catch { }
  $auditdRunning = $false
  try { $auditdRunning = [bool](@(Get-Process -Name auditd -ErrorAction SilentlyContinue).Count) } catch { }
  $auditdInstalled = (Test-Path /sbin/auditd) -or (Test-Path /usr/sbin/auditd)
  Add-TelemetryCheck "D0-LINUX-AUDITD" "linux" "Linux audit daemon (auditd) running" $(if ($auditdRunning) { "pass" } else { "fail" }) ("os={0}; installed={1}; running={2}" -f $osId, $auditdInstalled, $auditdRunning)
  if (Test-Path /run/systemd/system) {
    $persistent = Test-Path /var/log/journal
    $cfg = ""
    try { $cfg = (@(Get-Content /etc/systemd/journald.conf -ErrorAction Stop) | Where-Object { $_ -match '^\s*Storage\s*=' } | Select-Object -Last 1) } catch { }
    if ($cfg -match '=\s*(volatile|none)') { $persistent = $false }
    Add-TelemetryCheck "D0-LINUX-JOURNALD-PERSISTENT" "linux" "systemd journal stored persistently" $(if ($persistent) { "pass" } else { "fail" }) ("/var/log/journal present={0}; {1}" -f (Test-Path /var/log/journal), $(if ($cfg) { $cfg.Trim() } else { "Storage default" }))
  } else {
    Add-TelemetryCheck "D0-LINUX-JOURNALD-PERSISTENT" "linux" "systemd journal stored persistently" "not_assessed" "no systemd on this host (for example Alpine/OpenRC); check syslog forwarding instead"
  }
} else {
  Add-TelemetryCheck "D0-MACOS-UNIFIED-LOG" "macos" "macOS unified logging retention reviewed" "not_assessed" "unified logging is always on; retention and forwarding need a manual review"
}

# Cloud and identity-plane telemetry is measured by the read-only cloud collectors (Tier 2 credentials).
# Placeholders are written as not_assessed and never overwrite a collector's pass/fail.
foreach ($ph in @(
  @("D0-AWS-CLOUDTRAIL-MULTIREGION", "AWS CloudTrail multi-region management-event trail"),
  @("D0-AWS-CLOUDTRAIL-DATA-EVENTS", "AWS CloudTrail data events (S3/Lambda/DynamoDB) recorded"),
  @("D0-AZ-ACTIVITY-LOG-DIAG", "Azure subscription Activity Log exported by a diagnostic setting"),
  @("D0-ENTRA-DIAG-SETTINGS", "Entra ID sign-in and audit logs exported by a diagnostic setting"))) {
  Add-TelemetryCheck $ph[0] "cloud" $ph[1] "not_assessed" "measured only by the read-only cloud collectors (axoltek.cloud.cloud_posture) when cloud reader credentials are supplied"
}

$telemetryDir = Join-Path $EngagementDir "findings"
if (-not (Test-Path $telemetryDir)) { New-Item -ItemType Directory -Path $telemetryDir -Force | Out-Null }
$telemetryPath = Join-Path $telemetryDir "telemetry-prereqs.json"
$mergedChecks = [ordered]@{}
if (Test-Path $telemetryPath) {
  try {
    $prev = Get-Content $telemetryPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $prevFileSyn = ("$($prev.synthetic)" -eq 'True')
    foreach ($c in @($prev.checks)) {
      if ($c -and $c.id) {
        # Legacy checks without a per-check stamp inherit the file-level flag they were written under.
        $cSyn = if ($null -ne $c.PSObject.Properties['synthetic']) { ("$($c.synthetic)" -eq 'True') } else { $prevFileSyn }
        $row = [ordered]@{ id = "$($c.id)"; domain = "$($c.domain)"; description = "$($c.description)"; status = "$($c.status)"; evidence = "$($c.evidence)"; synthetic = $cSyn }
        if ($null -ne $c.PSObject.Properties['applicable'] -and "$($c.applicable)" -eq 'False') { $row['applicable'] = $false }
        $mergedChecks["$($c.id)"] = $row
      }
    }
  } catch { Write-Host "  [warn] existing telemetry-prereqs.json unreadable; rewriting it." -ForegroundColor DarkYellow }
}
foreach ($c in $telemetryChecks) {
  $old = $mergedChecks[$c.id]
  if ($old) {
    if ($c.synthetic -and -not $old.synthetic) { continue }   # demo data never replaces a real result
    if (($c.synthetic -eq $old.synthetic) -and $c.status -eq 'not_assessed' -and $old.status -in @('pass', 'fail')) { continue }
  }
  $mergedChecks[$c.id] = $c
}
$telemetryDoc = [ordered]@{
  schema       = "axoltek.telemetry-prereqs/1"
  generated_at = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
  synthetic    = [bool](@($mergedChecks.Values | Where-Object { $_.synthetic }).Count -gt 0)   # any-synthetic; readers filter per check
  checks       = @($mergedChecks.Values)
}
Save-PostureJson ($telemetryDoc | ConvertTo-Json -Depth 5) $telemetryPath
$tFail = @($telemetryChecks | Where-Object { $_.status -eq 'fail' }).Count
$tPass = @($telemetryChecks | Where-Object { $_.status -eq 'pass' }).Count
$tNa   = @($telemetryChecks | Where-Object { $_.status -eq 'not_assessed' }).Count
Write-Host ("    Telemetry prerequisites:      {0} pass, {1} fail, {2} not assessed" -f $tPass, $tFail, $tNa) -ForegroundColor $(if ($tFail -gt 0) { "Yellow" } else { "Green" })

if ($script:writeErrors -gt 0) {
  Write-Host "`nExpanded scope discovery finished with $($script:writeErrors) posture file write error(s); see above." -ForegroundColor Red
  exit 1
}
Write-Host "`nExpanded scope discovery complete. Posture records saved to assets/." -ForegroundColor Green
