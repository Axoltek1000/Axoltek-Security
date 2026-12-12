# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors

<#
.SYNOPSIS
  Offline regression harness for the Invoke-SafeScan.ps1 argument/target policy (no Pester,
  no network, no tool execution).

.DESCRIPTION
  The guard's policy checks run inline at script scope and end in `exit`, so they cannot be
  dot-sourced in isolation. Every case therefore calls the real Invoke-SafeScan.ps1 with
  -CheckOnly in a child process of the same PowerShell edition. -CheckOnly runs every policy
  check (STOP flag, window, rate cap, prohibited patterns, allowlist + derived tier,
  target-injection walk, approvals, scope containment) and exits before the tool lookup and
  execution step, so no scanner is ever started.

  Each run uses a throwaway engagement directory under the system temp folder containing:
    - scope.json: authorized owner, a testing window open now, maxRatePps 100,
      inScopeCidrs 192.0.2.0/24 (RFC 5737 TEST-NET-1), outOfScope 192.0.2.200.
      Only IPv4 literals are used, so the guard performs no DNS lookups.
    - scope-name-*.json: variants for the DNS pinning / rebinding cases. Their only name is
      'localhost', which resolves locally and deterministically to 127.0.0.1 (no network);
      these are the only cases allowed to write RESOLVE lines to the activity log.
    - approvals.json: one Tier-2 approval (nuclei -dast against http://192.0.2.10).
    - no STOP file, except in the one case that tests it.

  Expected results: "allow" = exit 0; "deny" = exit 2 (the guard's policy-denial code) and
  the output matches the case's reason pattern. Afterwards the harness asserts that the
  evidence folder is empty (nothing executed) and removes the temp directory.

  Exit code: 0 = every case passed; 1 = at least one case failed or the harness broke.
  Works on Windows PowerShell 5.1 and PowerShell 7+.

.PARAMETER KeepTemp    Keep the temp engagement directory for inspection.
.PARAMETER TempParent  Parent folder for the temp directory (default: the system temp folder).

.EXAMPLE
  pwsh -NoProfile -File tools/tests/Test-GuardArgs.ps1
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools\tests\Test-GuardArgs.ps1
#>
[CmdletBinding()]
param(
  [switch]$KeepTemp,
  [string]$TempParent = ''
)
$ErrorActionPreference = 'Stop'

$repoRoot  = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$guard     = Join-Path $repoRoot 'tools\runner\Invoke-SafeScan.ps1'
$hostExe   = (Get-Process -Id $PID).Path
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
if (-not (Test-Path -LiteralPath $guard)) { Write-Host "Invoke-SafeScan.ps1 not found at $guard" -ForegroundColor Red; exit 1 }

$tempParentDir = if ($TempParent) { $TempParent } else { [IO.Path]::GetTempPath() }
$tempRoot = [IO.Path]::GetFullPath((Join-Path $tempParentDir ("guard-harness-" + [guid]::NewGuid().ToString('N').Substring(0, 12))))
if ($tempRoot.StartsWith([IO.Path]::GetFullPath($repoRoot), [StringComparison]::OrdinalIgnoreCase)) {
  Write-Host "Refusing to use a temp directory inside the repository: $tempRoot" -ForegroundColor Red; exit 1
}
$engDir      = Join-Path $tempRoot 'engagement'
$scopePath   = Join-Path $engDir 'scope.json'
$badRateScope = Join-Path $engDir 'scope-bad-rate.json'
$nameDenyScope   = Join-Path $engDir 'scope-name-deny.json'
$nameAllowScope  = Join-Path $engDir 'scope-name-allow.json'
$nameDomainScope = Join-Path $engDir 'scope-name-domain.json'
$nameOosScope    = Join-Path $engDir 'scope-name-oos.json'
$stopPath    = Join-Path $engDir 'STOP'

$script:failures = 0
$script:passes = 0
function Write-Result([bool]$ok, [string]$name, [string]$detail) {
  if ($ok) { $script:passes++; Write-Host "  PASS  $name" }
  else { $script:failures++; Write-Host "  FAIL  $name -- $detail" -ForegroundColor Red }
}

function Quote-Ps([string]$s) { return "'" + $s.Replace("'", "''") + "'" }

# Runs the guard with -CheckOnly in a child process; returns @{ ExitCode; Output }
function Invoke-Guard([string]$tool, [string]$target, [string[]]$toolArgs, [int]$tier, [string]$taskId, [string]$scope) {
  $argExpr = if ($toolArgs -and $toolArgs.Count -gt 0) { '@(' + (($toolArgs | ForEach-Object { Quote-Ps $_ }) -join ',') + ')' } else { '@()' }
  $cmd = "`$ErrorActionPreference = 'Stop'; try { & $(Quote-Ps $guard) -Tool $(Quote-Ps $tool) -Target $(Quote-Ps $target) " +
         "-ToolArgs $argExpr -Tier $tier -TaskId $(Quote-Ps $taskId) -ScopePath $(Quote-Ps $scope) " +
         "-EngagementDir $(Quote-Ps $engDir) -CheckOnly; exit `$LASTEXITCODE } catch { Write-Output ('HARNESS-EXCEPTION: ' + `$_.Exception.Message); exit 99 }"
  $b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
  $out = & $hostExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $b64 2>&1 | Out-String
  return @{ ExitCode = $LASTEXITCODE; Output = $out }
}

function Test-Case([hashtable]$c) {
  if ($c.ContainsKey('WindowsOnly') -and $c.WindowsOnly -and -not ($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows)) {
    Write-Host "  SKIP  $($c.Name) (Windows-only tool)"; return
  }
  # A Windows-only tool is refused outright on other platforms, before its own argument rules run: the case must
  # still be denied there, just for that reason.
  if ($c.ContainsKey('WindowsOnlyDeny') -and $c.WindowsOnlyDeny -and -not ($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows)) {
    $c = $c.Clone(); $c.Reason = 'runs only on windows'
  }
  $tier  = if ($c.ContainsKey('Tier')) { [int]$c.Tier } else { 1 }
  $task  = if ($c.ContainsKey('TaskId')) { "$($c.TaskId)" } else { '' }
  $scope = if ($c.ContainsKey('Scope')) { "$($c.Scope)" } else { $scopePath }
  $tArgs = if ($c.ContainsKey('Args')) { [string[]]$c.Args } else { @() }
  $r = Invoke-Guard $c.Tool $c.Target $tArgs $tier $task $scope
  $last = (($r.Output.Trim() -split "`r?`n") | Where-Object { $_ -match 'DENIED|HARNESS-EXCEPTION|WARN' } | Select-Object -First 1)
  if (-not $last) { $last = (($r.Output.Trim() -split "`r?`n") | Select-Object -Last 1) }
  if ($c.Expect -eq 'allow') {
    Write-Result ($r.ExitCode -eq 0) "[allow] $($c.Name)" "exit $($r.ExitCode): $last"
  } else {
    $ok = ($r.ExitCode -eq 2) -and ($r.Output -match $c.Reason)
    Write-Result $ok "[deny ] $($c.Name)" "exit $($r.ExitCode), expected 2 matching /$($c.Reason)/: $last"
  }
}

Write-Host "Guard argument-policy harness ($($PSVersionTable.PSEdition) $($PSVersionTable.PSVersion)) - temp engagement: $engDir"
try {
  New-Item -ItemType Directory -Path $engDir -Force | Out-Null
  $now = [datetimeoffset]::Now
  $fmt = 'yyyy-MM-ddTHH:mm:sszzz'
  $scope = [ordered]@{
    engagement    = 'Guard regression harness (synthetic, RFC 5737 only)'
    authorizedBy  = 'Harness Owner - offline regression test'
    window        = [ordered]@{ start = $now.AddHours(-1).ToString($fmt); end = $now.AddDays(1).ToString($fmt) }
    maxRatePps    = 100
    inScopeCidrs  = @('192.0.2.0/24')
    inScopeHosts  = @()
    inScopeDomains = @()
    outOfScope    = @('192.0.2.200')
    prohibitedPatterns = @()
    tier3Governance = [ordered]@{ enabled = $false; socNotified = $false; changeWindowTicket = '' }
  }
  [IO.File]::WriteAllText($scopePath, ($scope | ConvertTo-Json -Depth 5), $utf8NoBom)
  $scope.maxRatePps = 'fast'
  [IO.File]::WriteAllText($badRateScope, ($scope | ConvertTo-Json -Depth 5), $utf8NoBom)
  $scope.maxRatePps = 100
  # DNS pinning / rebinding fixtures: 'localhost' always resolves to loopback 127.0.0.1
  $scope.inScopeHosts = @('localhost')
  [IO.File]::WriteAllText($nameDenyScope, ($scope | ConvertTo-Json -Depth 5), $utf8NoBom)
  $scope.inScopeCidrs = @('192.0.2.0/24', '127.0.0.1/32')
  [IO.File]::WriteAllText($nameAllowScope, ($scope | ConvertTo-Json -Depth 5), $utf8NoBom)
  $scope.outOfScope = @('192.0.2.200', '127.0.0.1')
  [IO.File]::WriteAllText($nameOosScope, ($scope | ConvertTo-Json -Depth 5), $utf8NoBom)
  $scope.inScopeCidrs = @('192.0.2.0/24'); $scope.inScopeHosts = @(); $scope.inScopeDomains = @('localhost'); $scope.outOfScope = @('192.0.2.200')
  [IO.File]::WriteAllText($nameDomainScope, ($scope | ConvertTo-Json -Depth 5), $utf8NoBom)
  # ---- Fixtures for the AI-adversary defence guard lane (S-2, OAST, S-7, OWN, AI-3) ----
  # A local folder stands in for a repository (path targets never touch the network); 100.128.0.0/16 is
  # globally routable but unused here: CheckOnly never sends a packet, it only exercises the ownership gate.
  $repoDir = Join-Path $tempRoot 'repo'
  New-Item -ItemType Directory -Path $repoDir -Force | Out-Null
  [IO.File]::WriteAllText((Join-Path $repoDir 'README.txt'), 'harness repository', $utf8NoBom)
  $otherDir = Join-Path $tempRoot 'other'
  New-Item -ItemType Directory -Path $otherDir -Force | Out-Null
  function New-HarnessScope([hashtable]$extra) {
    $b = [ordered]@{
      engagement = 'Guard regression harness (synthetic)'; authorizedBy = 'Harness Owner - offline regression test'
      window = [ordered]@{ start = $now.AddHours(-1).ToString($fmt); end = $now.AddDays(1).ToString($fmt) }
      maxRatePps = 100; inScopeCidrs = @('192.0.2.0/24'); inScopeHosts = @(); inScopeDomains = @(); outOfScope = @('192.0.2.200')
      prohibitedPatterns = @(); tier3Governance = [ordered]@{ enabled = $false; socNotified = $false; changeWindowTicket = '' }
    }
    foreach ($k in $extra.Keys) { $b[$k] = $extra[$k] }
    return $b
  }
  function Write-HarnessScope([string]$path, [hashtable]$extra) { [IO.File]::WriteAllText($path, ((New-HarnessScope $extra) | ConvertTo-Json -Depth 6), $utf8NoBom) }
  $ownTokenH = 'axv-0123456789abcdef0123456789abcdef'
  $ownTokenShaH = 'f075f863bb0fc8056a1962b62c830e745ddf6ddaddd74d922817ff1cc55c31f8'   # sha256 of the token (Python-computed)
  $pathsScope      = Join-Path $engDir 'scope-paths.json'
  $verifyScope     = Join-Path $engDir 'scope-verify.json'
  $oastScope       = Join-Path $engDir 'scope-oast.json'
  $oastStrictScope = Join-Path $engDir 'scope-oast-strict.json'
  $oastPublicScope = Join-Path $engDir 'scope-oast-public.json'
  $publicScope     = Join-Path $engDir 'scope-public.json'
  $publicNoTokScope = Join-Path $engDir 'scope-public-notoken.json'
  $engIdScope      = Join-Path $engDir 'scope-engid.json'
  $cloudAccts = @([ordered]@{ provider = 'aws'; accountId = '123456789012' }, [ordered]@{ provider = 'aws'; accountId = '210987654321' })
  Write-HarnessScope $pathsScope @{ inScopePaths = @($repoDir) }
  Write-HarnessScope $verifyScope @{ inScopePaths = @($repoDir); liveSecretVerification = [ordered]@{ enabled = $true; approvedBy = 'Harness Approver' } }
  Write-HarnessScope $oastScope @{ oast = [ordered]@{ server = 'https://oast.corp-test.internal'; token_env = 'AXOLTEK_HARNESS_OAST_TOKEN' } }
  Write-HarnessScope $oastStrictScope @{ oast = [ordered]@{ server = ''; requireExplicit = $true } }
  Write-HarnessScope $oastPublicScope @{ oast = [ordered]@{ server = 'https://abc.oast.fun' } }
  $pubCidrs = @('192.0.2.0/24', '100.128.0.0/24', '100.128.1.0/24', '100.128.2.0/24', '100.128.4.0/23')
  Write-HarnessScope $publicScope @{ inScopeCidrs = $pubCidrs; ownership = [ordered]@{ token = $ownTokenH }; cloudAccounts = $cloudAccts }
  Write-HarnessScope $publicNoTokScope @{ inScopeCidrs = $pubCidrs; cloudAccounts = $cloudAccts }
  Write-HarnessScope $engIdScope @{ engagementId = 'ENG-HARNESS-A' }
  $t3Scope = Join-Path $engDir 'scope-t3.json'
  Write-HarnessScope $t3Scope @{ tier3Governance = [ordered]@{ enabled = $true; socNotified = $true; changeWindowTicket = 'CHG-HARNESS-T3' } }
  # Ownership cache: 100.128.0.0/24 + 100.128.4.0/24 + 100.128.5.0/24 valid, 100.128.1.0/24 expired (31 days),
  # 100.128.2.0/24 made with another token, aws:123456789012 valid; aws:210987654321 has no record
  $isoNow = [datetimeoffset]::UtcNow
  function New-OwnRec([string]$subject, [string]$kind, [string]$method, [int]$ageDays, [string]$tsha) {
    $at = $isoNow.AddDays(-$ageDays)
    return [ordered]@{ subject = $subject; kind = $kind; method = $method; verified = $true; verifiedAt = $at.ToString('yyyy-MM-ddTHH:mm:ssZ'); expiresAt = $at.AddDays(30).ToString('yyyy-MM-ddTHH:mm:ssZ'); tokenSha256 = $tsha; evidence = 'harness fixture'; recordedBy = $null; checked = @() }
  }
  $ownDir = Join-Path $engDir 'ownership'
  New-Item -ItemType Directory -Path $ownDir -Force | Out-Null
  $ownCacheDoc = [ordered]@{ schema = 'axoltek.ownership/v1'; updatedAt = $isoNow.ToString('yyyy-MM-ddTHH:mm:ssZ'); records = @(
    (New-OwnRec '100.128.0.0/24' 'ipblock' 'dns-txt-reverse' 1 $ownTokenShaH),
    (New-OwnRec '100.128.4.0/24' 'ipblock' 'dns-txt-reverse' 2 $ownTokenShaH),
    (New-OwnRec '100.128.5.0/24' 'ipblock' 'dns-txt-reverse' 2 $ownTokenShaH),
    (New-OwnRec '100.128.1.0/24' 'ipblock' 'dns-txt-reverse' 31 $ownTokenShaH),
    (New-OwnRec '100.128.2.0/24' 'ipblock' 'dns-txt-reverse' 1 ('0' * 64)),
    (New-OwnRec 'aws:123456789012' 'cloud' 'cloud-tenant' 3 $ownTokenShaH)
  ) }
  [IO.File]::WriteAllText((Join-Path $ownDir 'ownership-verification.json'), ($ownCacheDoc | ConvertTo-Json -Depth 6), $utf8NoBom)

  # argsSha256 values computed by tools/axoltek/guard/args_hash.py (cross-language check of the canonical form)
  $shaDast = '66c16d65c5121d000a7e218bff5dbb6805b919f087b161b16ced6e440b8f8cdb'          # @('-dast')
  $shaHealth = '0dc034b03ea82450b999d6075775e029a8c9fd73fbada46cb731a67261bf98d5'        # @('--healthcheck')
  $shaThVerify = 'b45f40e230f44fc4a23478e98c73f1f9b000e78c2342adbaaff4c1c6db4b1fa9'      # @('filesystem','--only-verified')
  function New-Approval([string]$id, [string]$tool, [string]$target, [hashtable]$extra) {
    $a = [ordered]@{ taskId = $id; tool = $tool; target = $target; tier = 2; status = 'APPROVED'
      approvedBy = 'Harness Approver'; approvedAt = $now.AddMinutes(-10).ToString($fmt); expiresAt = $now.AddHours(2).ToString($fmt) }
    if ($extra) { foreach ($k in $extra.Keys) { $a[$k] = $extra[$k] } }
    return $a
  }
  # Non-ASCII names built from code points so this file stays ASCII: fullwidth 'Jane Doe', and two distinct CJK names.
  $fwJaneDoe = -join ([char[]](0xFF2A, 0xFF41, 0xFF4E, 0xFF45, 0x20, 0xFF24, 0xFF4F, 0xFF45))
  $cjkA = -join ([char[]](0x674E, 0x96F7)); $cjkB = -join ([char[]](0x738B, 0x82B3))
  $approvals = [ordered]@{
    tasks = @(
      [ordered]@{
        taskId = 'T2-HARNESS-DAST-01'; tool = 'nuclei'; target = 'http://192.0.2.10'; tier = 2; status = 'APPROVED'
        approvedBy = 'Harness Approver'; approvedAt = $now.AddMinutes(-10).ToString($fmt); expiresAt = $now.AddHours(2).ToString($fmt)
      },
      (New-Approval 'T2-HARNESS-BOUND-01' 'nuclei' 'http://192.0.2.10' @{ argsSha256 = $shaDast }),
      (New-Approval 'T2-HARNESS-ENGID-01' 'nuclei' 'http://192.0.2.10' @{ argsSha256 = $shaDast; engagementId = 'ENG-HARNESS-A' }),
      (New-Approval 'T2-HARNESS-PING-01' 'pingcastle' '192.0.2.10' @{ argsSha256 = $shaHealth }),
      (New-Approval 'T2-HARNESS-TH-VERIFY-01' 'trufflehog' $repoDir @{ argsSha256 = $shaThVerify }),
      (New-Approval 'T2-HARNESS-TH-UNBOUND-01' 'trufflehog' $repoDir @{}),
      # Tier-3 "same person" normalisation: casefold + drop all whitespace and punctuation
      (New-Approval 'T3-HARNESS-SOD-OK' 'nuclei' 'http://192.0.2.10' @{ tier = 3; argsSha256 = $shaDast; approvedBy = 'Jane Doe'; cisoSignoffBy = 'John Roe'; rollbackPlan = 'harness rollback' }),
      (New-Approval 'T3-HARNESS-SOD-SPACES' 'nuclei' 'http://192.0.2.10' @{ tier = 3; argsSha256 = $shaDast; approvedBy = 'Jane Doe'; cisoSignoffBy = 'jane  doe'; rollbackPlan = 'harness rollback' }),
      (New-Approval 'T3-HARNESS-SOD-DOT' 'nuclei' 'http://192.0.2.10' @{ tier = 3; argsSha256 = $shaDast; approvedBy = 'Jane Doe'; cisoSignoffBy = 'Jane.Doe'; rollbackPlan = 'harness rollback' }),
      (New-Approval 'T3-HARNESS-SOD-JOINED' 'nuclei' 'http://192.0.2.10' @{ tier = 3; argsSha256 = $shaDast; approvedBy = 'Jane Doe'; cisoSignoffBy = 'JaneDoe'; rollbackPlan = 'harness rollback' }),
      (New-Approval 'T3-HARNESS-SOD-PUNCT' 'nuclei' 'http://192.0.2.10' @{ tier = 3; argsSha256 = $shaDast; approvedBy = ' jane-doe '; cisoSignoffBy = 'JANE_DOE.'; rollbackPlan = 'harness rollback' }),
      # An empty same-person key ('-', '...') is not a name; fullwidth forms fold (NFKC); uncased scripts stay distinct
      (New-Approval 'T3-HARNESS-SOD-CISODASH' 'nuclei' 'http://192.0.2.10' @{ tier = 3; argsSha256 = $shaDast; approvedBy = 'Jane Operator'; cisoSignoffBy = '-'; rollbackPlan = 'harness rollback' }),
      (New-Approval 'T3-HARNESS-SOD-BYDOTS' 'nuclei' 'http://192.0.2.10' @{ tier = 3; argsSha256 = $shaDast; approvedBy = '...'; cisoSignoffBy = 'Jane Operator'; rollbackPlan = 'harness rollback' }),
      (New-Approval 'T3-HARNESS-SOD-FULLWIDTH' 'nuclei' 'http://192.0.2.10' @{ tier = 3; argsSha256 = $shaDast; approvedBy = 'Jane Doe'; cisoSignoffBy = $fwJaneDoe; rollbackPlan = 'harness rollback' }),
      (New-Approval 'T3-HARNESS-SOD-CJK' 'nuclei' 'http://192.0.2.10' @{ tier = 3; argsSha256 = $shaDast; approvedBy = $cjkA; cisoSignoffBy = $cjkB; rollbackPlan = 'harness rollback' })
    )
  }
  [IO.File]::WriteAllText((Join-Path $engDir 'approvals.json'), ($approvals | ConvertTo-Json -Depth 5), $utf8NoBom)

  $T = '192.0.2.10'; $U = 'http://192.0.2.10'
  $cases = @(
    # ---- Positive controls (prove the fixture itself is valid) ----
    @{ Name = 'nmap -sV -p 80,443 in scope';               Expect = 'allow'; Tool = 'nmap';   Target = $T; Args = @('-sV', '-p', '80,443') }
    @{ Name = 'nmap --max-rate 50 (under cap)';            Expect = 'allow'; Tool = 'nmap';   Target = $T; Args = @('-sT', '--max-rate', '50') }
    @{ Name = 'nuclei -tags cve at Tier 1';                Expect = 'allow'; Tool = 'nuclei'; Target = $U; Args = @('-tags', 'cve') }
    @{ Name = 'httpx -title at Tier 1';                    Expect = 'allow'; Tool = 'httpx';  Target = $U; Args = @('-title') }
    @{ Name = 'nuclei -dast at Tier 2 with approval';      Expect = 'allow'; Tool = 'nuclei'; Target = $U; Args = @('-dast'); Tier = 2; TaskId = 'T2-HARNESS-DAST-01' }

    # ---- Target-injecting flags / extra targets ----
    @{ Name = 'nmap -iL file';                             Expect = 'deny'; Tool = 'nmap';   Target = $T; Args = @('-iL', 'targets.txt');            Reason = 'target-injecting|-iL' }
    @{ Name = 'nmap -iLfile (attached)';                   Expect = 'deny'; Tool = 'nmap';   Target = $T; Args = @('-iLtargets.txt');                Reason = 'target-injecting|-iL' }
    @{ Name = 'nmap -iR random targets';                   Expect = 'deny'; Tool = 'nmap';   Target = $T; Args = @('-iR', '10');                     Reason = 'target-injecting|-iR' }
    @{ Name = 'nmap -sI idle-scan zombie';                 Expect = 'deny'; Tool = 'nmap';   Target = $T; Args = @('-sI', '198.51.100.20');          Reason = 'target-injecting|idle-scan' }
    @{ Name = 'nmap --proxies';                            Expect = 'deny'; Tool = 'nmap';   Target = $T; Args = @('--proxies', 'http://198.51.100.1:8080'); Reason = 'target-injecting' }
    @{ Name = 'nmap -b FTP bounce';                        Expect = 'deny'; Tool = 'nmap';   Target = $T; Args = @('-b', 'ftp.example.test');        Reason = 'target-injecting|bounce' }
    @{ Name = 'nmap positional extra target';              Expect = 'deny'; Tool = 'nmap';   Target = $T; Args = @('-sT', '198.51.100.7');           Reason = 'positional argument' }
    @{ Name = 'nmap -- ends option parsing';               Expect = 'deny'; Tool = 'nmap';   Target = $T; Args = @('--', '198.51.100.7');            Reason = 'ends option parsing' }
    @{ Name = 'nmap --script-args newtargets';             Expect = 'deny'; Tool = 'nmap';   Target = $T; Args = @('--script-args', 'newtargets');   Reason = 'newtargets' }
    @{ Name = 'nmap -D decoy value naming an address';           Expect = 'deny'; Tool = 'nmap';   Target = $T; Args = @('-D', '198.51.100.9');            Reason = 'names an address' }
    @{ Name = 'nuclei -u extra target';                    Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-u', 'http://198.51.100.9');     Reason = 'target-injecting' }
    @{ Name = 'nuclei -l list';                            Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-l', 'hosts.txt');               Reason = 'target-injecting' }
    @{ Name = 'httpx -l list';                             Expect = 'deny'; Tool = 'httpx';  Target = $U; Args = @('-l', 'hosts.txt');               Reason = 'target-injecting' }

    # ---- GUARD-01: attached '--flag=value' form gets the same checks; config/proxy/resolver flags refused ----
    @{ Name = 'nuclei -config=<yaml> (attached)';          Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-config=C:/x/evil.yaml');       Reason = 'GUARD-01' }
    @{ Name = 'nuclei -config <yaml> (separate)';          Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-config', 'C:/x/evil.yaml');    Reason = 'GUARD-01' }
    @{ Name = 'nuclei -proxy=http://8.8.8.8:8080';         Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-proxy=http://8.8.8.8:8080');   Reason = 'GUARD-01' }
    @{ Name = 'nuclei -tp=profile.yaml';                   Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-tp=profile.yaml');             Reason = 'GUARD-01' }
    @{ Name = 'nuclei -resolvers=r.txt';                   Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-resolvers=r.txt');             Reason = 'GUARD-01' }
    @{ Name = 'httpx -config=x.yaml';                      Expect = 'deny'; Tool = 'httpx';  Target = $U; Args = @('-config=x.yaml');               Reason = 'GUARD-01' }
    @{ Name = 'httpx -http-proxy=http://203.0.113.9:8080'; Expect = 'deny'; Tool = 'httpx';  Target = $U; Args = @('-http-proxy=http://203.0.113.9:8080'); Reason = 'GUARD-01' }
    @{ Name = 'nmap --dns-servers=8.8.8.8 (attached)';     Expect = 'deny'; Tool = 'nmap';   Target = $T; Args = @('-sn', '--dns-servers=8.8.8.8'); Reason = 'GUARD-01' }
    @{ Name = 'nmap --dns-s=8.8.8.8 (abbreviated)';        Expect = 'deny'; Tool = 'nmap';   Target = $T; Args = @('-sn', '--dns-s=8.8.8.8');       Reason = 'GUARD-01' }
    @{ Name = 'nmap --datadir=C:/x';                       Expect = 'deny'; Tool = 'nmap';   Target = $T; Args = @('-sn', '--datadir=C:/x');        Reason = 'GUARD-01' }
    @{ Name = 'nuclei -H=<value naming an address>';       Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-H=http://198.51.100.9');       Reason = 'names an address' }
    @{ Name = 'nmap --exclude=192.0.2.200 (exclusion ok)'; Expect = 'allow'; Tool = 'nmap';  Target = $T; Args = @('-sT', '--exclude=192.0.2.200') }
    @{ Name = 'httpx -p=8080 (ports, not proxy)';          Expect = 'allow'; Tool = 'httpx'; Target = $U; Args = @('-p=8080') }

    # ---- GUARD-04: tool output files confined to <eng>/evidence or <eng>/assets ----
    @{ Name = 'nmap -oN evidence-manifest.jsonl';          Expect = 'deny'; Tool = 'nmap';   Target = $T; Args = @('-sn', '-oN', (Join-Path $engDir 'evidence\evidence-manifest.jsonl')); Reason = 'protected engagement file' }
    @{ Name = 'nmap -oX scope.json';                       Expect = 'deny'; Tool = 'nmap';   Target = $T; Args = @('-sn', '-oX', (Join-Path $engDir 'scope.json'));  Reason = 'outside the engagement evidence/assets' }
    @{ Name = 'nmap -oG activity-log.md';                  Expect = 'deny'; Tool = 'nmap';   Target = $T; Args = @('-sn', '-oG', (Join-Path $engDir 'activity-log.md')); Reason = 'outside the engagement evidence/assets' }
    @{ Name = 'nmap -oN outside the engagement';           Expect = 'deny'; Tool = 'nmap';   Target = $T; Args = @('-sn', '-oN', (Join-Path $tempRoot 'x.txt'));     Reason = 'outside the engagement evidence/assets' }
    @{ Name = 'nmap -oN traversal out of evidence';        Expect = 'deny'; Tool = 'nmap';   Target = $T; Args = @('-sn', '-oN', (Join-Path $engDir 'evidence\..\approvals.json')); Reason = 'outside the engagement evidence/assets' }
    @{ Name = 'nmap -oNfile (attached output path)';       Expect = 'deny'; Tool = 'nmap';   Target = $T; Args = @('-sn', '-oNC:/Windows/Temp/x.txt');             Reason = 'attached path' }
    @{ Name = 'nuclei -o=<outside> (attached)';            Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-tags', 'cve', ('-o=' + (Join-Path $tempRoot 'n.jsonl'))); Reason = 'outside the engagement evidence/assets' }
    @{ Name = 'nmap -oG <eng>/assets/x.gnmap';             Expect = 'allow'; Tool = 'nmap';  Target = $T; Args = @('-sn', '-oG', (Join-Path $engDir 'assets\discovery_x.gnmap')) }
    @{ Name = 'nuclei -o <eng>/evidence/nuclei_x.jsonl';   Expect = 'allow'; Tool = 'nuclei'; Target = $U; Args = @('-tags', 'cve', '-jsonl', '-o', (Join-Path $engDir 'evidence\nuclei_x.jsonl')) }

    # ---- Rate cap ----
    @{ Name = 'nmap --max-rate 1e3 (exponent)';            Expect = 'deny'; Tool = 'nmap';   Target = $T; Args = @('--max-rate', '1e3');             Reason = 'not a plain decimal rate' }
    @{ Name = 'nmap --max-rate=abc (non-numeric)';         Expect = 'deny'; Tool = 'nmap';   Target = $T; Args = @('--max-rate=abc');                Reason = 'not a plain decimal rate' }
    @{ Name = 'nuclei -rl 0x10 (hex)';                     Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-rl', '0x10');                   Reason = 'not a plain decimal rate' }
    @{ Name = 'nmap --max-rate 5000 over scope cap 100';   Expect = 'deny'; Tool = 'nmap';   Target = $T; Args = @('--max-rate', '5000');            Reason = 'exceeds scope maxRatePps' }
    @{ Name = 'scope.maxRatePps non-numeric';              Expect = 'deny'; Tool = 'nmap';   Target = $T; Args = @('-sT'); Scope = $badRateScope;     Reason = 'maxRatePps .* is not a positive integer' }
    @{ Name = 'nmap -T5 timing';                           Expect = 'deny'; Tool = 'nmap';   Target = $T; Args = @('-T5');                           Reason = 'prohibited|T5' }

    # ---- Derived minimum tier (caller cannot under-declare) ----
    @{ Name = 'nuclei -tags=fuzz at Tier 1';               Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-tags=fuzz');                    Reason = 'requires Tier 2' }
    @{ Name = 'nuclei -tags fuzz at Tier 1';               Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-tags', 'fuzz');                 Reason = 'requires Tier 2' }
    @{ Name = 'nuclei -dast at Tier 1';                    Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-dast');                         Reason = 'requires Tier 2' }
    @{ Name = 'nuclei --dast at Tier 1';                   Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('--dast');                        Reason = 'requires Tier 2' }
    @{ Name = 'nuclei -headless at Tier 1';                Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-headless');                     Reason = 'requires Tier 2' }
    @{ Name = 'nmap --script vuln at Tier 1';              Expect = 'deny'; Tool = 'nmap';   Target = $T; Args = @('--script', 'vuln');              Reason = 'requires Tier 2' }
    @{ Name = 'nuclei -tags=fuzz at Tier 2, no approval';  Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-tags=fuzz'); Tier = 2; TaskId = 'T2-HARNESS-NOAPPROVAL-01'; Reason = 'requires explicit, unexpired human approval' }
    @{ Name = 'Tier 2 approval does not cover another tool'; Expect = 'deny'; Tool = 'nmap'; Target = $T; Args = @('-sT'); Tier = 2; TaskId = 'T2-HARNESS-DAST-01'; Reason = 'different tool/target' }

    # ---- Non-canonical / octal IPv4 and scope containment ----
    @{ Name = 'octal dotted target 0300.0000.0002.0012';   Expect = 'deny'; Tool = 'nmap';   Target = '0300.0000.0002.0012'; Args = @('-sT');        Reason = 'canonical' }
    @{ Name = 'leading-zero octet 192.0.2.010';            Expect = 'deny'; Tool = 'nmap';   Target = '192.0.2.010'; Args = @('-sT');                Reason = 'canonical' }
    @{ Name = 'octal URL host http://0300.0.2.10/';        Expect = 'deny'; Tool = 'nuclei'; Target = 'http://0300.0.2.10/'; Args = @('-tags', 'cve'); Reason = 'canonical' }
    @{ Name = 'integer IPv4 3221225994';                   Expect = 'deny'; Tool = 'nmap';   Target = '3221225994'; Args = @('-sT');                 Reason = 'canonical' }
    @{ Name = 'hex IPv4 0xC0.0.2.10';                      Expect = 'deny'; Tool = 'nmap';   Target = '0xC0.0.2.10'; Args = @('-sT');                Reason = 'canonical' }
    @{ Name = 'outside every in-scope range';              Expect = 'deny'; Tool = 'nmap';   Target = '198.51.100.5'; Args = @('-sT');               Reason = 'not within any in-scope' }
    @{ Name = 'explicit out-of-scope host';                Expect = 'deny'; Tool = 'nmap';   Target = '192.0.2.200'; Args = @('-sT');                Reason = 'out-of-scope|OUT of scope' }
    @{ Name = 'CIDR overlapping out-of-scope host';        Expect = 'deny'; Tool = 'nmap';   Target = '192.0.2.0/24'; Args = @('-sT');               Reason = 'overlaps out-of-scope' }
    @{ Name = 'IPv6 target';                               Expect = 'deny'; Tool = 'nmap';   Target = '2001:db8::1'; Args = @('-sT');                Reason = 'IPv6' }

    # ---- DNS pinning / rebinding (only 'localhost', which resolves locally to 127.0.0.1) ----
    @{ Name = 'inScopeHosts name -> loopback outside scope (nmap)';   Expect = 'deny'; Tool = 'nmap';   Target = 'localhost'; Args = @('-sT'); Scope = $nameDenyScope;  Reason = 'resolves to 127\.0\.0\.1 \(127\.0\.0\.0/8 loopback\)' }
    @{ Name = 'inScopeHosts name -> loopback outside scope (nuclei URL)'; Expect = 'deny'; Tool = 'nuclei'; Target = 'http://localhost:8080/'; Args = @('-tags', 'cve'); Scope = $nameDenyScope; Reason = 'resolves to 127\.0\.0\.1 \(127\.0\.0\.0/8 loopback\)' }
    @{ Name = 'inScopeHosts name -> loopback outside scope (httpx URL)'; Expect = 'deny'; Tool = 'httpx'; Target = 'http://localhost/'; Args = @('-title'); Scope = $nameDenyScope; Reason = 'possible DNS rebinding' }
    @{ Name = 'loopback IP literal not in scope (no DNS)';            Expect = 'deny'; Tool = 'nmap';   Target = '127.0.0.1'; Args = @('-sT'); Scope = $nameDenyScope;  Reason = 'not within any in-scope' }
    @{ Name = 'inScopeHosts name -> loopback inside inScopeCidrs (nmap)'; Expect = 'allow'; Tool = 'nmap'; Target = 'localhost'; Args = @('-sT'); Scope = $nameAllowScope }
    @{ Name = 'inScopeHosts name -> loopback inside inScopeCidrs (nuclei URL)'; Expect = 'allow'; Tool = 'nuclei'; Target = 'http://localhost:8080/'; Args = @('-tags', 'cve'); Scope = $nameAllowScope }
    @{ Name = 'inScopeHosts name resolving to an outOfScope IP';      Expect = 'deny'; Tool = 'nmap';   Target = 'localhost'; Args = @('-sT'); Scope = $nameOosScope;   Reason = 'resolves to 127\.0\.0\.1 which falls in out-of-scope' }
    @{ Name = 'inScopeDomains name resolving outside the ranges';     Expect = 'deny'; Tool = 'nmap';   Target = 'localhost'; Args = @('-sT'); Scope = $nameDomainScope; Reason = 'matches inScopeDomains but resolves to 127\.0\.0\.1' }
    @{ Name = 'unlisted name (resolves, still not in scope)';         Expect = 'deny'; Tool = 'nmap';   Target = 'localhost'; Args = @('-sT');                          Reason = 'not within any in-scope' }

    # ---- Allowlist ----
    @{ Name = 'tool not on the allowlist';                 Expect = 'deny'; Tool = 'curl';   Target = $T; Args = @();                                Reason = 'not in the guard allowlist' }
    @{ Name = 'tool given as a path';                      Expect = 'deny'; Tool = 'C:\tools\nmap.exe'; Target = $T; Args = @('-sT');                Reason = 'bare allowlisted name' }

    # ---- S-2: defensive read-only tools (data/guard/defensive-tools.json) ----
    @{ Name = 'gitleaks dir <repo> at Tier 1';             Expect = 'allow'; Tool = 'gitleaks'; Target = $repoDir; Args = @('dir'); Scope = $pathsScope }
    @{ Name = 'gitleaks detect --no-banner (path via --source)'; Expect = 'allow'; Tool = 'gitleaks'; Target = $repoDir; Args = @('detect', '--no-banner'); Scope = $pathsScope }
    @{ Name = 'gitleaks git -c config value';              Expect = 'allow'; Tool = 'gitleaks'; Target = $repoDir; Args = @('git', '-c', 'gitleaks.toml'); Scope = $pathsScope }
    @{ Name = 'gitleaks without a subcommand';             Expect = 'deny'; Tool = 'gitleaks'; Target = $repoDir; Args = @('--no-banner'); Scope = $pathsScope; Reason = 'allowed read-only subcommands' }
    @{ Name = 'gitleaks protect (not allowlisted)';        Expect = 'deny'; Tool = 'gitleaks'; Target = $repoDir; Args = @('protect'); Scope = $pathsScope;   Reason = 'allowed read-only subcommands' }
    @{ Name = 'gitleaks --source injects a path';          Expect = 'deny'; Tool = 'gitleaks'; Target = $repoDir; Args = @('detect', '--source', $otherDir); Scope = $pathsScope; Reason = 'refused: the repository path is the guard target' }
    @{ Name = 'gitleaks extra positional path';            Expect = 'deny'; Tool = 'gitleaks'; Target = $repoDir; Args = @('dir', $otherDir); Scope = $pathsScope; Reason = 'positional argument' }
    @{ Name = 'gitleaks path outside inScopePaths';        Expect = 'deny'; Tool = 'gitleaks'; Target = $otherDir; Args = @('dir'); Scope = $pathsScope;       Reason = 'not inside any scope.inScopePaths' }
    @{ Name = 'gitleaks URL target';                       Expect = 'deny'; Tool = 'gitleaks'; Target = 'https://github.com/example/repo'; Args = @('git'); Reason = 'local filesystem path, not a URL' }
    @{ Name = 'gitleaks UNC path target';                  Expect = 'deny'; Tool = 'gitleaks'; Target = '\\fileserver\share\repo'; Args = @('dir'); Reason = 'UNC/network path' }
    @{ Name = 'gitleaks missing path';                     Expect = 'deny'; Tool = 'gitleaks'; Target = (Join-Path $tempRoot 'nope'); Args = @('dir'); Reason = 'does not exist' }
    @{ Name = 'trufflehog filesystem --no-verification';   Expect = 'allow'; Tool = 'trufflehog'; Target = $repoDir; Args = @('filesystem', '--no-verification'); Scope = $pathsScope }
    @{ Name = 'trufflehog filesystem (guard forces --no-verification)'; Expect = 'allow'; Tool = 'trufflehog'; Target = $repoDir; Args = @('filesystem', '--json'); Scope = $pathsScope }
    @{ Name = 'trufflehog git (file:// of the path)';      Expect = 'allow'; Tool = 'trufflehog'; Target = $repoDir; Args = @('git', '--no-verification'); Scope = $pathsScope }
    @{ Name = 'trufflehog github (remote source)';         Expect = 'deny'; Tool = 'trufflehog'; Target = $repoDir; Args = @('github', '--org=example'); Scope = $pathsScope; Reason = 'allowed read-only subcommands' }
    @{ Name = 'trufflehog --only-verified at Tier 1';      Expect = 'deny'; Tool = 'trufflehog'; Target = $repoDir; Args = @('filesystem', '--only-verified'); Scope = $verifyScope; Reason = 'requires Tier 2' }
    @{ Name = 'trufflehog --results=verified at Tier 1';   Expect = 'deny'; Tool = 'trufflehog'; Target = $repoDir; Args = @('filesystem', '--results=verified,unknown'); Scope = $verifyScope; Reason = 'requires Tier 2' }
    @{ Name = 'trufflehog live verification without scope opt-in'; Expect = 'deny'; Tool = 'trufflehog'; Target = $repoDir; Args = @('filesystem', '--only-verified'); Tier = 2; TaskId = 'T2-HARNESS-TH-VERIFY-01'; Scope = $pathsScope; Reason = 'liveSecretVerification\.enabled = true' }
    @{ Name = 'trufflehog verification requested and disabled'; Expect = 'deny'; Tool = 'trufflehog'; Target = $repoDir; Args = @('filesystem', '--only-verified', '--no-verification'); Scope = $verifyScope; Reason = 'both request and disable' }
    @{ Name = 'trufflehog --verifier (custom endpoint)';   Expect = 'deny'; Tool = 'trufflehog'; Target = $repoDir; Args = @('filesystem', '--verifier=https://198.51.100.9/v'); Scope = $pathsScope; Reason = 'custom verifier' }
    @{ Name = 'trufflehog Tier-2 verification, unbound approval'; Expect = 'deny'; Tool = 'trufflehog'; Target = $repoDir; Args = @('filesystem', '--only-verified'); Tier = 2; TaskId = 'T2-HARNESS-TH-UNBOUND-01'; Scope = $verifyScope; Reason = 'bound to the exact arguments' }
    @{ Name = 'trufflehog Tier-2 verification, opt-in + bound approval'; Expect = 'allow'; Tool = 'trufflehog'; Target = $repoDir; Args = @('filesystem', '--only-verified'); Tier = 2; TaskId = 'T2-HARNESS-TH-VERIFY-01'; Scope = $verifyScope }
    @{ Name = 'trufflehog --no-no-verification (kingpin negation)'; Expect = 'deny'; Tool = 'trufflehog'; Target = $repoDir; Args = @('filesystem', '--no-verification', '--no-no-verification'); Scope = $pathsScope; Reason = 're-enable live secret verification' }
    @{ Name = 'trufflehog --no-verification=false';        Expect = 'deny'; Tool = 'trufflehog'; Target = $repoDir; Args = @('filesystem', '--no-verification=false'); Scope = $pathsScope; Reason = 're-enable live secret verification' }
    @{ Name = 'trufflehog @file argument expansion';       Expect = 'deny'; Tool = 'trufflehog'; Target = $repoDir; Args = @('filesystem', '--include-paths', '@args.txt'); Scope = $pathsScope; Reason = "starts with '@'" }
    @{ Name = 'gitleaks --log-opts --ext-diff';            Expect = 'deny'; Tool = 'gitleaks'; Target = $repoDir; Args = @('git', '--log-opts', '--all --ext-diff'); Scope = $pathsScope; Reason = 'refused \(matches' }
    @{ Name = 'trivy fs --severity HIGH,CRITICAL';         Expect = 'allow'; Tool = 'trivy'; Target = $repoDir; Args = @('fs', '--severity', 'HIGH,CRITICAL') }
    @{ Name = 'trivy config';                              Expect = 'allow'; Tool = 'trivy'; Target = $repoDir; Args = @('config') }
    @{ Name = 'trivy image alpine:3.20';                   Expect = 'allow'; Tool = 'trivy'; Target = 'alpine:3.20'; Args = @('image', '--scanners', 'vuln') }
    @{ Name = 'trivy server mode';                         Expect = 'deny'; Tool = 'trivy'; Target = $repoDir; Args = @('server'); Reason = 'allowed read-only subcommands' }
    @{ Name = 'trivy repo (remote)';                       Expect = 'deny'; Tool = 'trivy'; Target = $repoDir; Args = @('repo'); Reason = 'allowed read-only subcommands' }
    @{ Name = 'trivy fs --server (client mode)';           Expect = 'deny'; Tool = 'trivy'; Target = $repoDir; Args = @('fs', '--server=http://198.51.100.9:4954'); Reason = 'remote Trivy server' }
    @{ Name = 'trivy fs --db-repository';                  Expect = 'deny'; Tool = 'trivy'; Target = $repoDir; Args = @('fs', '--db-repository=ghcr.io/evil/db'); Reason = 'supply-chain risk' }
    @{ Name = 'trivy fs -o plugin=x (runs a plugin)';      Expect = 'deny'; Tool = 'trivy'; Target = $repoDir; Args = @('fs', '-o', 'plugin=x'); Reason = 'refused \(matches' }
    @{ Name = 'trivy fs --password in argv';               Expect = 'deny'; Tool = 'trivy'; Target = $repoDir; Args = @('fs', '--password=hunter2'); Reason = 'credentials must not be passed' }
    @{ Name = 'trivy image URL reference';                 Expect = 'deny'; Tool = 'trivy'; Target = 'http://registry.example/x'; Args = @('image'); Reason = 'not a valid container image reference' }
    @{ Name = 'osv-scanner -r <path> (no subcommand)';     Expect = 'allow'; Tool = 'osv-scanner'; Target = $repoDir; Args = @('-r') }
    @{ Name = 'osv-scanner scan source -r <path>';         Expect = 'allow'; Tool = 'osv-scanner'; Target = $repoDir; Args = @('scan', 'source', '-r') }
    @{ Name = 'osv-scanner fix (modifies files)';          Expect = 'deny'; Tool = 'osv-scanner'; Target = $repoDir; Args = @('fix'); Reason = 'positional argument' }
    @{ Name = 'osv-scanner --serve';                       Expect = 'deny'; Tool = 'osv-scanner'; Target = $repoDir; Args = @('--serve'); Reason = 'local HTTP server' }
    @{ Name = 'testssl.sh in-scope URL at Tier 1';         Expect = 'allow'; Tool = 'testssl.sh'; Target = 'https://192.0.2.10:443'; Args = @('--severity', 'LOW') }
    @{ Name = 'testssl alias in-scope host';               Expect = 'allow'; Tool = 'testssl'; Target = $T; Args = @('-p') }
    @{ Name = 'testssl.sh --file mass testing';            Expect = 'deny'; Tool = 'testssl.sh'; Target = $T; Args = @('--file', 'hosts.txt'); Reason = 'mass testing from a file' }
    @{ Name = 'testssl.sh --mx';                           Expect = 'deny'; Tool = 'testssl.sh'; Target = $T; Args = @('--mx'); Reason = 'every MX host' }
    @{ Name = 'testssl.sh --ip <other address>';           Expect = 'deny'; Tool = 'testssl.sh'; Target = $T; Args = @('--ip=198.51.100.9'); Reason = 'is not allowed \(must match' }
    @{ Name = 'testssl.sh --openssl custom binary';        Expect = 'deny'; Tool = 'testssl.sh'; Target = $T; Args = @('--openssl=/tmp/x'); Reason = 'custom OpenSSL binary' }
    @{ Name = 'testssl.sh --phone-out at Tier 1';          Expect = 'deny'; Tool = 'testssl.sh'; Target = $T; Args = @('--phone-out'); Reason = 'requires Tier 2' }
    @{ Name = 'testssl.sh out-of-scope target';            Expect = 'deny'; Tool = 'testssl.sh'; Target = '198.51.100.5'; Args = @(); Reason = 'not within any in-scope' }
    @{ Name = 'prowler aws (listed + ownership recorded)'; Expect = 'allow'; Tool = 'prowler'; Target = 'aws:123456789012'; Args = @('aws', '--checks', 'iam_root_mfa_enabled', 's3_bucket_public_access'); Scope = $publicScope }
    @{ Name = 'scout aws (listed + ownership recorded)';   Expect = 'allow'; Tool = 'scout'; Target = 'aws:123456789012'; Args = @('aws', '--profile', 'audit-ro'); Scope = $publicScope }
    @{ Name = 'scoutsuite alias';                          Expect = 'allow'; Tool = 'scoutsuite'; Target = 'aws:123456789012'; Args = @('aws'); Scope = $publicScope }
    @{ Name = 'prowler -B output bucket (write)';          Expect = 'deny'; Tool = 'prowler'; Target = 'aws:123456789012'; Args = @('aws', '-B', 'evil-bucket'); Scope = $publicScope; Reason = 'write action on the account' }
    @{ Name = 'prowler --fixer';                           Expect = 'deny'; Tool = 'prowler'; Target = 'aws:123456789012'; Args = @('aws', '--fixer'); Scope = $publicScope; Reason = 'fixers change the cloud account' }
    @{ Name = 'prowler dashboard subcommand';              Expect = 'deny'; Tool = 'prowler'; Target = 'aws:123456789012'; Args = @('dashboard'); Scope = $publicScope; Reason = 'allowed read-only subcommands' }
    @{ Name = 'prowler provider/target mismatch';          Expect = 'deny'; Tool = 'prowler'; Target = 'azure:tenant-1'; Args = @('aws'); Scope = $publicScope; Reason = 'does not match the cloud target provider' }
    @{ Name = 'prowler account not in cloudAccounts';      Expect = 'deny'; Tool = 'prowler'; Target = 'aws:999999999999'; Args = @('aws'); Scope = $publicScope; Reason = 'not listed in scope.cloudAccounts' }
    @{ Name = 'prowler listed account, no ownership record'; Expect = 'deny'; Tool = 'prowler'; Target = 'aws:210987654321'; Args = @('aws'); Scope = $publicScope; Reason = 'Test-Ownership.ps1 -RecordCloud' }
    @{ Name = 'prowler multi-value naming an address';     Expect = 'deny'; Tool = 'prowler'; Target = 'aws:123456789012'; Args = @('aws', '--checks', 'a', 'http://198.51.100.9/'); Scope = $publicScope; Reason = 'names an address' }
    @{ Name = 'scout --secret-access-key in argv';         Expect = 'deny'; Tool = 'scout'; Target = 'aws:123456789012'; Args = @('aws', '--secret-access-key=x'); Scope = $publicScope; Reason = 'credentials must not be passed' }
    @{ Name = 'prowler --output-buck (argparse abbreviation)'; Expect = 'deny'; Tool = 'prowler'; Target = 'aws:123456789012'; Args = @('aws', '--output-buck', 'evil-bucket'); Scope = $publicScope; Reason = 'abbreviates the refused flag' }
    @{ Name = 'prowler --security-h (argparse abbreviation)'; Expect = 'deny'; Tool = 'prowler'; Target = 'aws:123456789012'; Args = @('aws', '--security-h'); Scope = $publicScope; Reason = 'abbreviates the refused flag' }
    @{ Name = 'prowler -Bbucket (attached short value)';   Expect = 'deny'; Tool = 'prowler'; Target = 'aws:123456789012'; Args = @('aws', '-Bevil-bucket'); Scope = $publicScope; Reason = 'attached value or combined options' }
    @{ Name = 'scout --secret-access (argparse abbreviation)'; Expect = 'deny'; Tool = 'scout'; Target = 'aws:123456789012'; Args = @('aws', '--secret-access=x'); Scope = $publicScope; Reason = 'abbreviates the refused flag' }
    @{ Name = 'pingcastle at Tier 1 (DC: never auto)';     Expect = 'deny'; Tool = 'pingcastle'; Target = $T; Args = @('--healthcheck'); WindowsOnlyDeny = $true; Reason = 'requires Tier 2' }
    @{ Name = 'pingcastle without --healthcheck';          Expect = 'deny'; Tool = 'pingcastle'; Target = $T; Args = @('--level', 'Full'); Tier = 2; TaskId = 'T2-HARNESS-PING-01'; WindowsOnlyDeny = $true; Reason = 'requires --healthcheck' }
    @{ Name = 'pingcastle --explore-trust';                Expect = 'deny'; Tool = 'pingcastle'; Target = $T; Args = @('--healthcheck', '--explore-trust'); Tier = 2; TaskId = 'T2-HARNESS-PING-01'; WindowsOnlyDeny = $true; Reason = 'accepts only these flags' }
    @{ Name = 'pingcastle --server injects a target';      Expect = 'deny'; Tool = 'pingcastle'; Target = $T; Args = @('--healthcheck', '--server', 'dc2.example.test'); Tier = 2; TaskId = 'T2-HARNESS-PING-01'; WindowsOnlyDeny = $true; Reason = 'do not pass --server' }
    @{ Name = 'pingcastle --healthcheck, bound Tier-2 approval'; Expect = 'allow'; Tool = 'pingcastle'; Target = $T; Args = @('--healthcheck'); Tier = 2; TaskId = 'T2-HARNESS-PING-01'; WindowsOnly = $true }

    # ---- OAST: no ProjectDiscovery public interactsh servers (requirement row 17) ----
    @{ Name = 'nuclei -ni';                                Expect = 'allow'; Tool = 'nuclei'; Target = $U; Args = @('-tags', 'cve', '-ni') }
    @{ Name = 'nuclei -ni then -ni=false';                 Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-tags', 'cve', '-ni', '-ni=false'); Reason = 'would re-enable interactsh' }
    @{ Name = 'nuclei -iserver oast.pro';                  Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-tags', 'cve', '-iserver', 'oast.pro'); Reason = 'public \(or empty\) interactsh' }
    @{ Name = 'nuclei -iserver https://abc.oast.fun';      Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-iserver', 'https://abc.oast.fun'); Scope = $oastScope; Reason = 'public \(or empty\) interactsh' }
    @{ Name = 'nuclei -interactsh-server=interact.sh';     Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-interactsh-server=interact.sh'); Scope = $oastScope; Reason = 'public \(or empty\) interactsh' }
    @{ Name = 'nuclei -iserver x.interactsh.com';          Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-iserver', 'x.interactsh.com'); Scope = $oastScope; Reason = 'public \(or empty\) interactsh' }
    @{ Name = 'nuclei -iserver = scope.oast.server';       Expect = 'allow'; Tool = 'nuclei'; Target = $U; Args = @('-tags', 'cve', '-iserver', 'https://oast.corp-test.internal'); Scope = $oastScope }
    @{ Name = 'nuclei -iserver + -itoken (self-hosted)';   Expect = 'allow'; Tool = 'nuclei'; Target = $U; Args = @('-iserver', 'https://oast.corp-test.internal', '-itoken', 'HARNESS-SECRET-TOKEN-1'); Scope = $oastScope }
    @{ Name = 'nuclei -iserver other than scope.oast';     Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-iserver', 'https://oast.elsewhere.internal'); Scope = $oastScope; Reason = 'does not match scope\.oast\.server' }
    @{ Name = 'nuclei -iserver without scope.oast';        Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-iserver', 'https://oast.corp-test.internal'); Reason = 'requires scope\.oast\.server' }
    @{ Name = 'scope.oast.server is a public interactsh host'; Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-ni'); Scope = $oastPublicScope; Reason = 'scope\.oast\.server .* public' }
    @{ Name = 'nuclei without -ni/-iserver, requireExplicit'; Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-tags', 'cve'); Scope = $oastStrictScope; Reason = 'requireExplicit' }
    @{ Name = 'itoken is masked in the denial log';        Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-iserver', 'https://oast.corp-test.internal', '-itoken', 'HARNESS-SECRET-TOKEN-2', '-T5'); Scope = $oastScope; Reason = '-itoken \*\*\*' }

    # ---- S-7: exploit-payload template denylist (version detection only) ----
    @{ Name = 'nuclei -id CVE-2021-44228 (payload)';       Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-id', 'CVE-2021-44228'); Reason = 'exploit-payload denylist' }
    @{ Name = 'nuclei -id lower-case cve-2022-22965';      Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-id', 'cve-2022-22965'); Reason = 'exploit-payload denylist' }
    @{ Name = 'nuclei -id list containing a payload id';   Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-id=CVE-2099-0001,CVE-2021-41773'); Reason = 'exploit-payload denylist' }
    @{ Name = 'nuclei -t .../CVE-2021-44228.yaml';         Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-t', 'http/cves/2021/CVE-2021-44228.yaml'); Reason = 'exploit-payload denylist' }
    @{ Name = 'nuclei -t http/rce/ path pattern';          Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-t', 'http/rce/some-template.yaml'); Reason = 'denylist pattern' }
    @{ Name = 'nuclei -tags cve,rce';                      Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-tags', 'cve,rce'); Reason = 'selects exploit-payload templates' }
    @{ Name = 'nuclei -id version-detection template';     Expect = 'allow'; Tool = 'nuclei'; Target = $U; Args = @('-id', 'CVE-2099-0001') }

    # ---- AI-3: approvals bound to the exact argument vector (argsSha256) ----
    @{ Name = 'Tier-2 approval bound to these args';       Expect = 'allow'; Tool = 'nuclei'; Target = $U; Args = @('-dast'); Tier = 2; TaskId = 'T2-HARNESS-BOUND-01' }
    @{ Name = 'Tier-2 approval bound to other args';       Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-dast', '-severity', 'high'); Tier = 2; TaskId = 'T2-HARNESS-BOUND-01'; Reason = 'different argument vector' }
    @{ Name = 'Tier-2 approval for another engagementId';  Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-dast'); Tier = 2; TaskId = 'T2-HARNESS-ENGID-01'; Reason = 'bound to engagementId' }
    @{ Name = 'Tier-2 approval for this engagementId';     Expect = 'allow'; Tool = 'nuclei'; Target = $U; Args = @('-dast'); Tier = 2; TaskId = 'T2-HARNESS-ENGID-01'; Scope = $engIdScope }

    # ---- OWN: public targets need a valid ownership record; private/LAN never ----
    @{ Name = 'public IP, valid reverse-zone record';      Expect = 'allow'; Tool = 'nmap'; Target = '100.128.0.10'; Args = @('-sT'); Scope = $publicScope }
    @{ Name = 'public /24, valid record';                  Expect = 'allow'; Tool = 'nmap'; Target = '100.128.0.0/24'; Args = @('-sT'); Scope = $publicScope }
    @{ Name = 'public /23, every /24 verified';            Expect = 'allow'; Tool = 'nmap'; Target = '100.128.4.0/23'; Args = @('-sT'); Scope = $publicScope }
    @{ Name = 'public IP, record older than 30 days';      Expect = 'deny'; Tool = 'nmap'; Target = '100.128.1.10'; Args = @('-sT'); Scope = $publicScope; Reason = 'no valid ownership verification.*_axoltek-verify\.1\.128\.100\.in-addr\.arpa' }
    @{ Name = 'public IP, record made with another token'; Expect = 'deny'; Tool = 'nmap'; Target = '100.128.2.10'; Args = @('-sT'); Scope = $publicScope; Reason = 'no valid ownership verification' }
    @{ Name = 'public IP, no ownership.token in scope';    Expect = 'deny'; Tool = 'nmap'; Target = '100.128.0.10'; Args = @('-sT'); Scope = $publicNoTokScope; Reason = 'no ownership\.token.*Test-Ownership\.ps1 -NewToken' }
    @{ Name = 'public URL target (nuclei) needs proof too'; Expect = 'deny'; Tool = 'nuclei'; Target = 'http://100.128.1.10/'; Args = @('-ni'); Scope = $publicScope; Reason = 'no valid ownership verification' }
    @{ Name = 'private/documentation target needs no proof'; Expect = 'allow'; Tool = 'nmap'; Target = $T; Args = @('-sT'); Scope = $publicNoTokScope }

    # ---- Tier-3 separation of duties: one "same person" rule (casefold, strip whitespace + punctuation) ----
    @{ Name = 'Tier-3 two different people';               Expect = 'allow'; Tool = 'nuclei'; Target = $U; Args = @('-dast'); Tier = 3; TaskId = 'T3-HARNESS-SOD-OK'; Scope = $t3Scope }
    @{ Name = 'Tier-3 same person, extra spaces/case';     Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-dast'); Tier = 3; TaskId = 'T3-HARNESS-SOD-SPACES'; Scope = $t3Scope; Reason = 'same person' }
    @{ Name = 'Tier-3 same person, Jane.Doe';              Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-dast'); Tier = 3; TaskId = 'T3-HARNESS-SOD-DOT'; Scope = $t3Scope; Reason = 'same person' }
    @{ Name = 'Tier-3 same person, JaneDoe';               Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-dast'); Tier = 3; TaskId = 'T3-HARNESS-SOD-JOINED'; Scope = $t3Scope; Reason = 'same person' }
    @{ Name = 'Tier-3 same person, punctuation variants';  Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-dast'); Tier = 3; TaskId = 'T3-HARNESS-SOD-PUNCT'; Scope = $t3Scope; Reason = 'same person' }
    @{ Name = 'Tier-3 punctuation-only CISO (-)';          Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-dast'); Tier = 3; TaskId = 'T3-HARNESS-SOD-CISODASH'; Scope = $t3Scope; Reason = 'lacks cisoSignoffBy' }
    @{ Name = 'Tier-3 punctuation-only approver (...)';    Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-dast'); Tier = 3; TaskId = 'T3-HARNESS-SOD-BYDOTS'; Scope = $t3Scope; Reason = 'no recorded approver' }
    @{ Name = 'Tier-3 same person, fullwidth CISO (NFKC)'; Expect = 'deny'; Tool = 'nuclei'; Target = $U; Args = @('-dast'); Tier = 3; TaskId = 'T3-HARNESS-SOD-FULLWIDTH'; Scope = $t3Scope; Reason = 'same person' }
    @{ Name = 'Tier-3 two distinct CJK names allowed';     Expect = 'allow'; Tool = 'nuclei'; Target = $U; Args = @('-dast'); Tier = 3; TaskId = 'T3-HARNESS-SOD-CJK'; Scope = $t3Scope }
  )

  Write-Host ""
  foreach ($c in $cases) { Test-Case $c }

  # STOP flag (created, tested, removed)
  [IO.File]::WriteAllText($stopPath, 'harness stop', $utf8NoBom)
  try { Test-Case @{ Name = 'STOP flag present'; Expect = 'deny'; Tool = 'nmap'; Target = $T; Args = @('-sT'); Reason = 'STOP flag present' } }
  finally { Remove-Item -LiteralPath $stopPath -Force -ErrorAction SilentlyContinue }
  Test-Case @{ Name = 'STOP flag removed again'; Expect = 'allow'; Tool = 'nmap'; Target = $T; Args = @('-sT') }

  # ---- OWN: tools/Test-Ownership.ps1 with injected DNS/HTTP (no network) and the guard reading its cache ----
  $ownTool = Join-Path $repoRoot 'tools\Test-Ownership.ps1'
  $ownEng = Join-Path $tempRoot 'own-eng'
  New-Item -ItemType Directory -Path $ownEng -Force | Out-Null
  $ownScope = Join-Path $ownEng 'scope.json'
  Write-HarnessScope $ownScope @{ inScopeCidrs = @('192.0.2.0/24', '100.129.0.0/24'); inScopeHosts = @('100.129.1.7'); cloudAccounts = @([ordered]@{ provider = 'aws'; accountId = '123456789012' }) }
  function Invoke-OwnTool([string]$extraArgs) {
    $cmd = "`$ErrorActionPreference = 'Stop'; try { & $(Quote-Ps $ownTool) -ScopePath $(Quote-Ps $ownScope) $extraArgs *>&1 | Out-String -Width 400; exit `$LASTEXITCODE } catch { Write-Output ('HARNESS-EXCEPTION: ' + `$_.Exception.Message); exit 99 }"
    $b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
    $out = & $hostExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $b64 2>&1 | Out-String
    return @{ ExitCode = $LASTEXITCODE; Output = $out }
  }
  $r = Invoke-OwnTool '-NewToken'
  $tokNow = "$(([IO.File]::ReadAllText($ownScope) | ConvertFrom-Json).ownership.token)"
  Write-Result ($r.ExitCode -eq 0 -and $tokNow -match '^axv-[0-9a-f]{32}$') 'Test-Ownership -NewToken writes ownership.token into scope.json' "exit $($r.ExitCode) token '$tokNow' $($r.Output)"
  $r = Invoke-OwnTool '-NewToken'
  $tokAgain = "$(([IO.File]::ReadAllText($ownScope) | ConvertFrom-Json).ownership.token)"
  Write-Result ($r.ExitCode -eq 0 -and $tokAgain -eq $tokNow -and $r.Output -match 'Existing ownership token') 'Test-Ownership -NewToken keeps an existing token' "exit $($r.ExitCode): $($r.Output)"
  $r = Invoke-OwnTool '-Verify -TxtResolver { param($n) @() } -HttpFetcher { param($u) $null }'
  Write-Result ($r.ExitCode -eq 1 -and $r.Output -match 'FAIL\s+ipblock\s+100\.129\.0\.0/24') 'Test-Ownership -Verify fails without the TXT record (injected resolver)' "exit $($r.ExitCode): $($r.Output)"
  $resolver = "{ param(`$n) if (`$n -eq '_axoltek-verify.0.129.100.in-addr.arpa' -or `$n -eq '1.129.100.in-addr.arpa') { 'axoltek-verify=$tokNow' } else { @() } }"
  $r = Invoke-OwnTool "-Verify -TxtResolver $resolver -HttpFetcher { param(`$u) `$null }"
  Write-Result ($r.ExitCode -eq 0 -and $r.Output -match 'PASS\s+ipblock\s+100\.129\.0\.0/24' -and $r.Output -match 'PASS\s+ipblock\s+100\.129\.1\.7/32') 'Test-Ownership -Verify passes with the reverse-zone TXT records' "exit $($r.ExitCode): $($r.Output)"
  $r = Invoke-OwnTool '-RecordCloud -CloudTarget aws:123456789012 -ObservedAccountId 999999999999 -RecordedBy "Harness Operator"'
  Write-Result ($r.ExitCode -eq 1) 'Test-Ownership -RecordCloud refuses a different observed account' "exit $($r.ExitCode): $($r.Output)"
  $r = Invoke-OwnTool '-RecordCloud -CloudTarget aws:123456789012 -ObservedAccountId 123456789012 -RecordedBy "Harness Operator"'
  Write-Result ($r.ExitCode -eq 0) 'Test-Ownership -RecordCloud records a matching account' "exit $($r.ExitCode): $($r.Output)"
  $wellKnown = "{ param(`$u) if (`$u -eq 'https://100.129.1.7/.well-known/axoltek-verify.txt') { '$tokNow' } else { `$null } }"
  $r = Invoke-OwnTool "-Verify -TxtResolver { param(`$n) @() } -HttpFetcher $wellKnown"
  Write-Result ($r.Output -match 'PASS\s+host\s+100\.129\.1\.7') 'Test-Ownership -Verify accepts the .well-known file for a single IP' "exit $($r.ExitCode): $($r.Output)"
  # The guard accepts what Test-Ownership verified (cache written by the PowerShell twin)
  $gOwn = @{ Name = 'guard reads the Test-Ownership cache'; Tool = 'nmap'; Target = '100.129.0.20'; Args = @('-sT'); Scope = $ownScope }
  $rg = Invoke-Guard $gOwn.Tool $gOwn.Target $gOwn.Args 1 '' $ownScope
  $gLast = (($rg.Output.Trim() -split "`r?`n") | Where-Object { $_ -match 'DENIED' } | Select-Object -First 1)
  # Invoke-Guard uses the harness engagement dir; point a second run at the ownership engagement instead
  $cmdG = "`$ErrorActionPreference = 'Stop'; & $(Quote-Ps $guard) -Tool nmap -Target 100.129.0.20 -ToolArgs @('-sT') -Tier 1 -ScopePath $(Quote-Ps $ownScope) -EngagementDir $(Quote-Ps $ownEng) -CheckOnly; exit `$LASTEXITCODE"
  $outG = & $hostExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmdG))) 2>&1 | Out-String
  Write-Result ($LASTEXITCODE -eq 0) 'guard allows a public target verified by Test-Ownership -Verify' "exit $LASTEXITCODE`: $outG"
  Write-Result ($rg.ExitCode -eq 2 -and $gLast -match 'ownership') 'the same target is refused against an engagement without that cache' "exit $($rg.ExitCode): $gLast"
  $cmdG = "`$ErrorActionPreference = 'Stop'; & $(Quote-Ps $guard) -Tool prowler -Target aws:123456789012 -ToolArgs @('aws') -Tier 1 -ScopePath $(Quote-Ps $ownScope) -EngagementDir $(Quote-Ps $ownEng) -CheckOnly; exit `$LASTEXITCODE"
  $outG = & $hostExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmdG))) 2>&1 | Out-String
  Write-Result ($LASTEXITCODE -eq 0) 'guard allows a cloud account recorded by Test-Ownership -RecordCloud' "exit $LASTEXITCODE`: $outG"

  # ---- Test-Scope.ps1 wiring (ownership / OAST) ----
  $scopeLinter = Join-Path $repoRoot 'tools\Test-Scope.ps1'
  $tsOut = & $hostExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $scopeLinter -ScopePath $ownScope 2>&1 | Out-String
  Write-Result ($tsOut -match 'PASS\s+ownership verified: 100\.129\.0\.0/24' -and $tsOut -match 'PASS\s+ownership verified: cloud aws:123456789012') 'Test-Scope reports verified ownership from the cache' $tsOut
  $tsOut = & $hostExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $scopeLinter -ScopePath $publicNoTokScope -EngagementDir $engDir 2>&1 | Out-String
  Write-Result ($LASTEXITCODE -eq 1 -and $tsOut -match 'no ownership\.token') 'Test-Scope fails public targets without ownership.token' $tsOut
  $tsOut = & $hostExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $scopeLinter -ScopePath $publicScope -EngagementDir $engDir 2>&1 | Out-String
  Write-Result ($tsOut -match 'FAIL\s+public target 100\.128\.1\.0/24 has no valid ownership proof - add DNS TXT "axoltek-verify=axv-0123456789abcdef0123456789abcdef" at _axoltek-verify\.1\.128\.100\.in-addr\.arpa') 'Test-Scope names the exact TXT record for an expired proof' $tsOut
  $tsOut = & $hostExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $scopeLinter -ScopePath $oastPublicScope 2>&1 | Out-String
  Write-Result ($tsOut -match 'FAIL\s+oast\.server .* public ProjectDiscovery interactsh host') 'Test-Scope refuses a public interactsh oast.server' $tsOut

  # Nothing was executed: no evidence written, and the audit log shows only check-only decisions
  $evDir = Join-Path $engDir 'evidence'
  $evFiles = @(if (Test-Path -LiteralPath $evDir) { Get-ChildItem -LiteralPath $evDir -Recurse -File })
  Write-Result ($evFiles.Count -eq 0) 'no evidence files written (no tool executed)' "found $($evFiles.Count) file(s)"
  $logPath = Join-Path $engDir 'activity-log.md'
  $log = if (Test-Path -LiteralPath $logPath) { [IO.File]::ReadAllText($logPath) } else { '' }
  Write-Result ($log -match 'CHECKONLY-APPROVED') 'activity log records CHECKONLY-APPROVED decisions' 'no CHECKONLY-APPROVED line'
  Write-Result ($log -notmatch '(?m)^- \S+\s+(RUN|DONE|DRYRUN|ERROR)\b') 'activity log has no execution lines (RUN/DONE/DRYRUN/ERROR)' 'found an execution line'
  # DNS lookups happen only for the 'localhost' name cases: every RESOLVE line must name it, and
  # -CheckOnly never reaches the PIN step or the pre-execution re-resolution
  $resolveLines = @([regex]::Matches($log, '(?m)^- \S+\s+RESOLVE\b.*$') | ForEach-Object { $_.Value.TrimEnd() })
  $foreignResolve = @($resolveLines | Where-Object { $_ -notmatch '^- \S+\s+RESOLVE localhost ' })
  Write-Result ($foreignResolve.Count -eq 0) 'RESOLVE lines only for the localhost name cases (IP-only cases do no DNS)' "unexpected: $($foreignResolve -join ' | ')"
  Write-Result ($resolveLines.Count -gt 0 -and @($resolveLines | Where-Object { $_ -notmatch 'resolvedName=localhost pinnedIps=127\.0\.0\.1$' }).Count -eq 0) 'name cases log RESOLVE with resolvedName/pinnedIps' "lines: $($resolveLines -join ' | ')"
  Write-Result ($log -notmatch '(?m)^- \S+\s+(PIN\b|RESOLVE \S+ \(pre-execution)') 'no PIN / pre-execution re-resolution under -CheckOnly' 'found a PIN or pre-execution RESOLVE line'
  Write-Result ($log -notmatch 'HARNESS-SECRET-TOKEN') 'interactsh token never reaches the activity log (masked as ***)' 'found the token in activity-log.md'
  Write-Result ($log -match 'nuclei OAST: neither -ni nor -iserver given; added -ni') 'guard records the -ni it adds to nuclei runs' 'no OAST NOTE line'
  Write-Result ($log -match 'OWNERSHIP-VERIFIED ip 100\.128\.0\.10') 'activity log records OWNERSHIP-VERIFIED decisions' 'no OWNERSHIP-VERIFIED line'
  Write-Result ($log -match 'APPROVAL-UNBOUND task=T2-HARNESS-DAST-01') 'unbound Tier-2 approvals are logged (AI-3 backward compatibility)' 'no APPROVAL-UNBOUND line'
  $defDir = Join-Path $engDir 'evidence\defensive'
  Write-Result (-not (Test-Path -LiteralPath $defDir)) 'CheckOnly creates no defensive output folders' "found $defDir"
}
catch {
  $script:failures++
  Write-Host "  FAIL  harness error: $($_.Exception.Message)" -ForegroundColor Red
}
finally {
  if ($KeepTemp) { Write-Host "Temp engagement kept at $tempRoot" }
  elseif (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue }
}
if (-not $KeepTemp) { Write-Result (-not (Test-Path -LiteralPath $tempRoot)) 'temp directory removed' $tempRoot }

Write-Host ""
if ($script:failures -eq 0) {
  Write-Host "RESULT: PASS ($($script:passes) checks)" -ForegroundColor Green
  exit 0
}
Write-Host "RESULT: FAIL ($($script:failures) failed, $($script:passes) passed)" -ForegroundColor Red
exit 1
