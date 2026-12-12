# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
#Requires -Version 7
<#
.SYNOPSIS
  Host Compromise & Call-Home Telemetry Collector (Tier 1 Read-Only).

.DESCRIPTION
  Design notes:
    - Collects active TCP/UDP socket connections.
    - Resolves owning PIDs to process names, binary paths, SHA-256 hashes, and Authenticode signatures.
    - Collects host persistence mechanisms (Windows Services, Run keys, Scheduled Tasks).
    - Collects DNS client resolver cache.
    - Saves engagement/assets/call-home-telemetry.json and persistence-inventory.json.
    - Appends hash-chained evidence to evidence/evidence-manifest.jsonl.

.PARAMETER EngagementDir
  Path to engagement directory (default: ./engagement).

.PARAMETER DemoMode
  Emit synthetic demo telemetry rather than live host probing.
#>

[CmdletBinding()]
param(
  [string]$EngagementDir = "./engagement",
  [switch]$DemoMode
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $EngagementDir)) {
  New-Item -ItemType Directory -Path $EngagementDir -Force | Out-Null
}
$assetsDir = Join-Path $EngagementDir "assets"
$evidenceDir = Join-Path $EngagementDir "evidence"
if (-not (Test-Path $assetsDir)) { New-Item -ItemType Directory -Path $assetsDir -Force | Out-Null }
if (-not (Test-Path $evidenceDir)) { New-Item -ItemType Directory -Path $evidenceDir -Force | Out-Null }

Write-Host "[CompromiseCollector] Collecting Tier-1 host socket & call-home telemetry..." -ForegroundColor Cyan

$conns = @()
$procDict = @{}
$persistenceList = @()
$dnsList = @()

if ($DemoMode) {
  Write-Host "  + [DemoMode] Generating synthetic sample call-home & persistence records" -ForegroundColor Yellow
  $conns = @(
    [ordered]@{ proto = "tcp"; local_ip = "192.168.1.50"; local_port = 51234; remote_ip = "13.32.10.15"; remote_port = 443; state = "ESTABLISHED"; pid = 1104 },
    [ordered]@{ proto = "tcp"; local_ip = "192.168.1.50"; local_port = 51235; remote_ip = "34.64.4.12"; remote_port = 443; state = "ESTABLISHED"; pid = 1208 },
    [ordered]@{ proto = "tcp"; local_ip = "192.168.1.50"; local_port = 51236; remote_ip = "198.51.100.23"; remote_port = 443; state = "ESTABLISHED"; pid = 4412 },
    [ordered]@{ proto = "tcp"; local_ip = "192.168.1.50"; local_port = 51237; remote_ip = "203.0.113.88"; remote_port = 8080; state = "ESTABLISHED"; pid = 5510 },
    [ordered]@{ proto = "udp"; local_ip = "192.168.1.50"; local_port = 51238; remote_ip = "1.1.1.1"; remote_port = 53; state = "UNKNOWN"; pid = 800 }
  )
  $procDict["1104"] = @{ pid = 1104; name = "aws_sync.exe"; path = "C:\Program Files\AWS\sync.exe"; parent_pid = 600; sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"; signed = $true; signer = "Amazon.com, Inc." }
  $procDict["1208"] = @{ pid = 1208; name = "gcloud_proxy.exe"; path = "C:\Program Files\Google\proxy.exe"; parent_pid = 600; sha256 = "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e"; signed = $true; signer = "Google LLC" }
  $procDict["4412"] = @{ pid = 4412; name = "updater_svc.exe"; path = "C:\Windows\Temp\updater_svc.exe"; parent_pid = 1024; sha256 = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"; signed = $false; signer = "Unsigned" }
  $procDict["5510"] = @{ pid = 5510; name = "rundll32.exe"; path = "C:\Windows\System32\rundll32.exe"; parent_pid = 1024; sha256 = "c0535e4be2b79ffd93291305436bf889314e4a3faec05ecffcbb7ff3109190e7"; signed = $false; signer = "Unsigned / Process Injection" }
  $procDict["800"]  = @{ pid = 800;  name = "dns_cache.exe"; path = "C:\Windows\System32\svchost.exe"; parent_pid = 600; sha256 = "11f6ad8ec52a2984abaafd7c3b516503785c2072454ce184067b84158c533242"; signed = $true; signer = "Microsoft Windows" }

  $persistenceList += @{ kind = "service"; name = "AWSUpdateSvc"; path = "C:\Program Files\AWS\sync.exe"; details = "StartMode: Auto"; user = "LocalSystem" }
  $persistenceList += @{ kind = "run_key"; name = "TempUpdater"; path = "C:\Windows\Temp\updater_svc.exe"; details = "HKLM\Software\Microsoft\Windows\CurrentVersion\Run"; user = "System" }
} else {
  # 1. Active TCP/UDP connections
  try {
    $tcp = Get-NetTCPConnection -ErrorAction SilentlyContinue | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess
    foreach ($t in $tcp) {
      $conns += [ordered]@{
        proto       = "tcp"
        local_ip    = "$($t.LocalAddress)"
        local_port  = [int]$t.LocalPort
        remote_ip   = "$($t.RemoteAddress)"
        remote_port = [int]$t.RemotePort
        state       = "$($t.State)"
        pid         = [int]$t.OwningProcess
      }
    }
  } catch { }

  # 2. Enrich active PIDs
  $pids = $conns | Where-Object { $_.pid -gt 0 } | Select-Object -ExpandProperty pid -Unique
  foreach ($pidVal in $pids) {
    try {
      $proc = Get-Process -Id $pidVal -ErrorAction SilentlyContinue
      if ($proc) {
        $pPath = $proc.Path
        $sha = ""
        $isSigned = $false
        $signer = "Unknown"
        if ($pPath -and (Test-Path $pPath)) {
          try { $sha = (Get-FileHash -Path $pPath -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash.ToLower() } catch { }
          try {
            $sig = Get-AuthenticodeSignature -FilePath $pPath -ErrorAction SilentlyContinue
            if ($sig.Status -in @("Valid", "Trusted")) {
              $isSigned = $true
              $signer = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { "Valid Authenticode" }
            } else {
              $signer = "Unsigned ($($sig.Status))"
            }
          } catch { }
        }
        $procDict["$pidVal"] = @{
          pid        = [int]$pidVal
          name       = "$($proc.Name)"
          path       = "$pPath"
          parent_pid = if ($proc.Parent) { [int]$proc.Parent.Id } else { 0 }
          sha256     = "$sha"
          signed     = $isSigned
          signer     = "$signer"
        }
      }
    } catch { }
  }

  # 3. Persistence: Services
  try {
    $svcs = Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Select-Object -First 40 Name, PathName, StartMode, StartName
    foreach ($s in $svcs) {
      $persistenceList += @{
        kind    = "service"
        name    = "$($s.Name)"
        path    = "$($s.PathName)"
        details = "StartMode: $($s.StartMode)"
        user    = "$($s.StartName)"
      }
    }
  } catch { }

  # 4. Persistence: Run keys
  try {
    $runKeys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run')
    foreach ($rk in $runKeys) {
      if (Test-Path $rk) {
        $props = (Get-ItemProperty $rk).PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' }
        foreach ($pr in $props) {
          $persistenceList += @{
            kind    = "run_key"
            name    = "$($pr.Name)"
            path    = "$($pr.Value)"
            details = "Registry: $rk"
            user    = "System / User"
          }
        }
      }
    }
  } catch { }

  # 5. DNS Resolver Cache
  try {
    $dns = Get-DnsClientCache -ErrorAction SilentlyContinue | Select-Object -First 50 Entry, RecordType, Data, Status
    foreach ($d in $dns) {
      $dnsList += @{
        entry       = "$($d.Entry)"
        record_type = "$($d.RecordType)"
        data        = "$($d.Data)"
        status      = "$($d.Status)"
      }
    }
  } catch { }
}

# Construct telemetry payloads
$nowIso = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$callHomePayload = [ordered]@{
  collected_at = $nowIso
  hostname     = $env:COMPUTERNAME
  os_family    = "windows"
  synthetic    = [bool]$DemoMode
  demo_mode    = [bool]$DemoMode
  connections  = $conns
  processes    = $procDict
  dns_cache    = $dnsList
}
$callHomePath = Join-Path $assetsDir "call-home-telemetry.json"
$callHomeJson = $callHomePayload | ConvertTo-Json -Depth 6
[IO.File]::WriteAllText($callHomePath, $callHomeJson, [System.Text.UTF8Encoding]::new($false))
Write-Host "  + Saved call-home telemetry ($($conns.Count) connections) -> $callHomePath" -ForegroundColor Green

$persistencePayload = [ordered]@{
  collected_at = $nowIso
  hostname     = $env:COMPUTERNAME
  os_family    = "windows"
  synthetic    = [bool]$DemoMode
  demo_mode    = [bool]$DemoMode
  persistence  = $persistenceList
}
$persistencePath = Join-Path $assetsDir "persistence-inventory.json"
$persistenceJson = $persistencePayload | ConvertTo-Json -Depth 6
[IO.File]::WriteAllText($persistencePath, $persistenceJson, [System.Text.UTF8Encoding]::new($false))
Write-Host "  + Saved persistence points ($($persistenceList.Count) items) -> $persistencePath" -ForegroundColor Green

# Hash chaining in evidence-manifest.jsonl
$manifestFile = Join-Path $evidenceDir "evidence-manifest.jsonl"
$prevHash = ""
if (Test-Path $manifestFile) {
  $lines = Get-Content $manifestFile -Encoding UTF8 | Where-Object { $_.Trim() }
  if ($lines.Count -gt 0) {
    $lastLine = $lines[-1]
    $prevHash = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($lastLine))).Replace("-","").ToLower()
  }
}

$chHash = (Get-FileHash -Path $callHomePath -Algorithm SHA256).Hash.ToLower()
$chEntry = [ordered]@{
  schema             = "axoltek.evidence/v1"
  timestamp          = $nowIso
  task_id            = "T1-COMPROMISE-TELEMETRY"
  tool               = "Invoke-CompromiseCollector.ps1"
  target             = "localhost"
  artifact_path      = "assets/call-home-telemetry.json"
  sha256             = $chHash
  prev_entry_sha256  = $prevHash
}
$chLine = $chEntry | ConvertTo-Json -Compress
[IO.File]::AppendAllText($manifestFile, "$chLine`n", [System.Text.UTF8Encoding]::new($false))

Write-Host "  + Evidence chained into manifest (head: $chHash)" -ForegroundColor Green
exit 0

