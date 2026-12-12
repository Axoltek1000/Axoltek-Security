# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
<#
.SYNOPSIS
  Autonomous Pre-Flight Environment Grounding & Dynamic Scope Adapter.
  Fingerprints the operating environment (Hardware, Network Architecture, Wi-Fi, Identity)
  and dynamically generates or adapts an engagement scope without static placeholder errors.

.DESCRIPTION
  Performs real-time, non-intrusive environment sensing:
    1. Hardware & GPU Profile: Detects dedicated VRAM, system RAM, and recommends the optimal
       local Ollama model (e.g. 8B on 8GB GPU vs 3B on CPU) or Cloud SSO.
    2. Network Archetype Classification:
       - HOME_SOHO: 1-2 subnets, Workgroup, Wi-Fi primary, standard gateway.
       - SMALL_BUSINESS: 1-3 subnets, cloud-first (M365/Workspace), dual SSID.
       - MID_SIZE_HYBRID: 3-10 subnets/VLANs, Active Directory domain joined, on-prem DC.
       - ENTERPRISE_COMPLEX: Multi-tier, multi-cloud, segmented routing domains.
    3. Live Network Telemetry: Primary interface, IPv4 address, subnet mask, CIDR prefix,
       default gateway IP/MAC, active ARP neighbors, and Wi-Fi security (SSID, WPA2 vs WPA3).
    4. Dynamic Scope Scaffolding: Injects real CIDRs and targets into scope.json while
       purging fictitious template placeholders (e.g. company-example.co.nz).
    5. Governance & Signatas: Records Company Name, Tier 1/2 Approver, and Tier 3 Dual
       Company Directors, with optional digital signature tracking via Signatas (www.signatas.com).

.PARAMETER EngagementDir   Target engagement folder (default: ./engagement).
.PARAMETER CompanyName     Assessed company or organization name.
.PARAMETER ApproverName    Suggested approver; recorded only under proposedApprovers (authorizedBy stays empty).
.PARAMETER Director1Name   Suggested Tier 3 director; recorded only under proposedApprovers.
.PARAMETER Director2Name   Suggested Tier 3 director; recorded only under proposedApprovers.
.PARAMETER SignatasUrl     Optional Signatas verification link or document ID (www.signatas.com).
.PARAMETER PresetTemplate  Optional base preset file from scopes/ directory.
.PARAMETER ApplyToScope    Write the PROPOSED scope. If engagement/scope.json already exists it is never
                           overwritten; the proposal goes to scope.proposed.json instead.
.PARAMETER Force           With -ApplyToScope, replace an existing scope.json (a timestamped .bak is kept).
                           Interactive use only; automated callers must not pass it.
#>
[CmdletBinding()]
param(
  [string]$EngagementDir = "./engagement",
  [string]$CompanyName = "",
  [string]$ApproverName = "",
  [string]$Director1Name = "",
  [string]$Director2Name = "",
  [string]$SignatasUrl = "",
  [string]$PresetTemplate = "",
  [switch]$ApplyToScope,
  [switch]$Force
)

$ErrorActionPreference = "SilentlyContinue"

# -----------------------------------------------------------------------------
# 1. Hardware & GPU Telemetry (Cross-platform Python + Windows CIM fallback)
# -----------------------------------------------------------------------------
$gpuName   = "Standard Display Controller"
$gpuVramGb = 0.0
$ramGb     = $null
$hasProfile = $false

# Prefer cross-platform Axoltek Hardware Profiler when Python is available
try {
  $toolsDir = Split-Path -Parent $MyInvocation.MyCommand.Path
  $pyCmd = Get-Command python, python3, py -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($pyCmd) {
    $script = "import sys, json; sys.path.insert(0, r'$toolsDir'); from axoltek.bootstrap.profiler import profile_system; print(json.dumps(profile_system().to_dict()))"
    $profJson = & $pyCmd.Source -c $script 2>$null
    if ($profJson) {
      $pObj = ConvertFrom-Json $profJson
      $gpuList = @($pObj.gpus)
      if ($gpuList.Count -gt 0) {
        $gpuName = $gpuList[0].name
        $gpuVramGb = [double]$gpuList[0].vram_gb
      }
      $ramGb = [double]$pObj.ram_total_gb
      $hasProfile = $true
    }
  }
} catch { }

if (-not $hasProfile -and ($PSVersionTable.PSEdition -ne 'Core' -or $IsWindows)) {
  try {
    $vcList = Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue
    foreach ($vc in $vcList) {
      if ($vc.Name -match 'NVIDIA|Radeon|GeForce|RTX|GTX|Arc') {
        $gpuName = $vc.Name
        # Try dedicated VRAM from registry or CIM
        $vramBytes = [double]$vc.AdapterRAM
        if ($vramBytes -le 0 -or $vramBytes -ge 4294967295) {
          # Check dedicated video memory from registry for 64-bit VRAM
          try {
            $reg = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\0*" -ErrorAction SilentlyContinue
            foreach ($r in $reg) {
              if ($r.HardwareInformation_DedicatedVideoMemorySize) {
                $vramBytes = [double]$r.HardwareInformation_DedicatedVideoMemorySize
                break
              }
            }
          } catch { }
        }
        if ($vramBytes -gt 0) {
          $gpuVramGb = [math]::Round($vramBytes / 1GB, 1)
        }
        # Common 8 GB mobile/desktop GPUs report truncated VRAM via WMI; normalise to 8 GB.
        if ($gpuVramGb -le 4.0 -and $gpuName -match '3060|3070|4060|4070|5060') {
          $gpuVramGb = 8.0 # Standard 8GB mobile/desktop VRAM
        }
        break
      }
    }
  } catch { }

  try {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    if ($os.TotalVisibleMemorySize) {
      $ramGb = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1)
    }
  } catch { }
}

# Determine Recommended Local AI Model Profile
$modelTier = "TIER_A_DEDICATED_GPU"
# Only models from data/model-catalog.json whose licence allows business use are named here; the setup wizard
# makes the real per-role choice under the selected AI policy (licence, origin and hardware checked there).
$recommendedModel = "llama3.2:3b"
$modelReason = "Dedicated GPU detected; runs 3B-8B quantized catalogue models (Llama 3.2 3B, Qwen 2.5 Coder 7B) fully in VRAM."

if ($gpuVramGb -ge 6.0) {
  $modelTier = "TIER_A_DEDICATED_GPU"
  $recommendedModel = "llama3.2:3b"
  $modelReason = "$($gpuVramGb)GB GPU detected. Catalogue models that fit: llama3.2:3b, qwen2.5-coder:7b. The setup wizard picks per role under your AI policy."
} elseif ($ramGb -le 16.0) {
  $modelTier = "TIER_B_CPU_LOW_RAM"
  $recommendedModel = "llama3.2:3b"
  $modelReason = "Low-spec / CPU-only environment. Recommended: llama3.2:3b (about 2GB), or an online AI service if you allow one in the setup wizard."
} else {
  $modelTier = "TIER_B_CPU_MID_RAM"
  $recommendedModel = "llama3.2:3b"
  $modelReason = "CPU execution with $($ramGb)GB RAM. Use a small 3B catalogue model (llama3.2:3b) or an allowed online AI service to keep the computer responsive."
}

# -----------------------------------------------------------------------------
# 2. Network & Wi-Fi Architecture Sensing
# -----------------------------------------------------------------------------
# Unknown values stay empty/$null; nothing is filled with a plausible-looking default.
$activeInterface = ""
$activeIp = ""
$cidrPrefix = $null
$detectedCidr = $null
$defaultGateway = ""
$gatewayMac = ""
$coverageNotes = @()

if ($PSVersionTable.PSEdition -ne 'Core' -or $IsWindows) {
  try {
    # Find default IPv4 route. Windows picks the route with the lowest RouteMetric + InterfaceMetric.
    $defRoute = Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
      Where-Object { $_.NextHop -and $_.NextHop -ne "0.0.0.0" } |
      Sort-Object { [int]$_.RouteMetric + [int]$_.InterfaceMetric } |
      Select-Object -First 1

    if ($defRoute) {
      $defaultGateway = $defRoute.NextHop
      $ifIndex = $defRoute.InterfaceIndex
      $ipObj = Get-NetIPAddress -InterfaceIndex $ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1
      if ($ipObj) {
        $activeIp = $ipObj.IPAddress
        $cidrPrefix = $ipObj.PrefixLength
        $activeInterface = $ipObj.InterfaceAlias
      }
    }
  } catch { }
} else {
  # Linux and macOS cross-platform route and IP discovery
  try {
    if (Get-Command "ip" -ErrorAction SilentlyContinue) {
      $ipRouteOut = ip route get 1.1.1.1 2>$null
      if ($ipRouteOut -match 'via\s+([0-9.]+)\s+dev\s+([a-zA-Z0-9_.-]+)\s+src\s+([0-9.]+)') {
        $defaultGateway = $Matches[1]
        $activeInterface = $Matches[2]
        $activeIp = $Matches[3]
      }
      if ($activeInterface) {
        $ipAddrOut = ip -o -f inet addr show dev $activeInterface 2>$null
        if ($ipAddrOut -match 'inet\s+([0-9.]+)/([0-9]+)') {
          $cidrPrefix = [int]$Matches[2]
        }
      }
    } elseif (Get-Command "netstat" -ErrorAction SilentlyContinue) {
      $gwLine = netstat -rn -f inet 2>$null | Select-String 'default' | Select-Object -First 1
      if ($gwLine -match 'default\s+([0-9.]+)\s+.*?([a-zA-Z0-9]+)$') {
        $defaultGateway = $Matches[1]
        $activeInterface = $Matches[2]
      }
      if ($activeInterface -and (Get-Command "ifconfig" -ErrorAction SilentlyContinue)) {
        $ifOut = ifconfig $activeInterface 2>$null
        if ($ifOut -match 'inet\s+([0-9.]+)\s+netmask\s+0x([0-9a-fA-F]{8})') {
          $activeIp = $Matches[1]
          $maskHex = [Convert]::ToUInt32($Matches[2], 16)
          $bits = 0
          while ($maskHex -gt 0) { $bits += ($maskHex -band 1); $maskHex = $maskHex -shr 1 }
          $cidrPrefix = $bits
        }
      }
    }
  } catch { }
}

# Calculate network CIDR (byte-wise mask; no guessed fallback)
$detectedCidr = $null
if ($activeIp -and $defaultGateway -and $null -ne $cidrPrefix -and $cidrPrefix -ge 22 -and $cidrPrefix -le 32) {
  try {
    $ipB = [System.Net.IPAddress]::Parse($activeIp).GetAddressBytes()
    $net = for ($i = 0; $i -lt 4; $i++) {
      $bits = [math]::Max(0, [math]::Min(8, $cidrPrefix - 8 * $i))
      $m = if ($bits -eq 0) { 0 } else { (0xFF -shl (8 - $bits)) -band 0xFF }
      $ipB[$i] -band $m
    }
    $detectedCidr = '{0}.{1}.{2}.{3}/{4}' -f $net[0], $net[1], $net[2], $net[3], $cidrPrefix
  } catch {
    $detectedCidr = $null
  }
} elseif ($null -ne $cidrPrefix -and $cidrPrefix -lt 22) {
  Write-Warning "Detected /$cidrPrefix is too broad to auto-scope; define inScopeCidrs manually."
  $coverageNotes += "IPv4 prefix /$cidrPrefix is too broad to auto-scope; inScopeCidrs left empty."
}
if (-not $activeIp) { $coverageNotes += "No IPv4 default route found; IPv4 subnet not detected." }

# IPv6 awareness: record global addresses and the IPv6 default gateway. IPv6 is never auto-scoped
# (a /64 cannot be swept), so hosts reachable only over IPv6 are a coverage gap unless declared manually.
$ipv6Addresses = @()
$ipv6Gateway = ""
try {
  $ipv6Addresses = @(Get-NetIPAddress -AddressFamily IPv6 -ErrorAction Stop |
    Where-Object { $_.PrefixOrigin -ne 'WellKnown' -and "$($_.IPAddress)" -notmatch '^(fe80:|::1$)' -and $_.AddressState -eq 'Preferred' } |
    ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" } | Select-Object -Unique)
  $r6 = Get-NetRoute -DestinationPrefix "::/0" -ErrorAction SilentlyContinue |
    Where-Object { $_.NextHop -and $_.NextHop -ne "::" } |
    Sort-Object { [int]$_.RouteMetric + [int]$_.InterfaceMetric } | Select-Object -First 1
  if ($r6) { $ipv6Gateway = "$($r6.NextHop)" }
} catch { $coverageNotes += "IPv6 configuration could not be read: $($_.Exception.Message)" }
if ($ipv6Addresses.Count -gt 0 -or $ipv6Gateway) {
  $coverageNotes += "IPv6 is active (global addresses: $($ipv6Addresses.Count)); IPv6 targets are not auto-scoped and are NOT covered unless added to inScopeHosts manually."
}

# Resolve Gateway MAC from ARP table
try {
  if ($defaultGateway) {
    $gwNeighbor = Get-NetNeighbor -IPAddress $defaultGateway -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($gwNeighbor) { $gatewayMac = $gwNeighbor.LinkLayerAddress }
  }
} catch { }

# Scan active ARP neighbors for live LAN device count
$liveNeighborIps = @()
try {
  $neighbors = Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.State -in @('Reachable', 'Permanent', 'Stale') -and $_.IPAddress -notmatch '^(224\.|239\.|255\.|127\.|169\.254)' }
  $liveNeighborIps = @($neighbors | ForEach-Object { $_.IPAddress } | Select-Object -Unique)
} catch { }

# Wi-Fi Specific Telemetry. $null = not determined (never a guessed "good" or "bad" value).
$wifiDetails = [ordered]@{
  isWifiConnected    = $null
  ssid               = ""
  bssid              = ""
  authentication     = ""
  cipher             = ""
  band               = ""
  channel            = ""
  radioType          = ""
  wpa3Capable        = $null   # connected network negotiated WPA3/SAE ($true) or a non-WPA3 mode ($false)
  pmfConfigured      = $null   # not measured by this tool
  parseStatus        = "not attempted"
}

# Connection state from the adapter media type (NdisPhysicalMedium 9 = native 802.11): locale-independent.
try {
  $wlanAdapters = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.NdisPhysicalMedium -eq 9 })
  $wifiDetails.isWifiConnected = [bool](@($wlanAdapters | Where-Object { "$($_.Status)" -eq 'Up' }).Count)
} catch { }

try {
  $wlanRaw = netsh wlan show interfaces 2>$null
  if ($wlanRaw -and $wifiDetails.isWifiConnected -ne $false) {
    $wlanText = $wlanRaw -join "`n"
    # netsh labels are localised: only English output is parsed. Anything else is recorded as
    # "not determined" so a parse failure can never become a finding. Detect English using labels
    # that only exist in English - 'State' AND 'Authentication' - and NOT 'SSID', which is the same
    # token in German/French/etc. and would let localised output pass as English with empty fields.
    $isEnglish = ($wlanText -match '(?m)^\s*State\s*:') -and ($wlanText -match '(?m)^\s*Authentication\s*:')
    if ($isEnglish) {
      if ($null -eq $wifiDetails.isWifiConnected) { $wifiDetails.isWifiConnected = [bool]($wlanText -match '(?m)^\s*State\s*:\s*connected\s*$') }
      if ($wifiDetails.isWifiConnected) {
        if ($wlanText -match '(?m)^\s*SSID\s*:\s*([^\r\n]+)') { $wifiDetails.ssid = $Matches[1].Trim() }
        if ($wlanText -match '(?m)^\s*AP BSSID\s*:\s*([^\r\n]+)') { $wifiDetails.bssid = $Matches[1].Trim() }
        if ($wlanText -match '(?m)^\s*Authentication\s*:\s*([^\r\n]+)') { $wifiDetails.authentication = $Matches[1].Trim() }
        if ($wlanText -match '(?m)^\s*Cipher\s*:\s*([^\r\n]+)') { $wifiDetails.cipher = $Matches[1].Trim() }
        if ($wlanText -match '(?m)^\s*Band\s*:\s*([^\r\n]+)') { $wifiDetails.band = $Matches[1].Trim() }
        if ($wlanText -match '(?m)^\s*Channel\s*:\s*([^\r\n]+)') { $wifiDetails.channel = $Matches[1].Trim() }
        if ($wlanText -match '(?m)^\s*Radio type\s*:\s*([^\r\n]+)') { $wifiDetails.radioType = $Matches[1].Trim() }
      }
      $wifiDetails.parseStatus = "parsed (English netsh output)"
    } else {
      # Non-English netsh output: do not guess. isWifiConnected keeps its adapter-derived value; if
      # Get-NetAdapter failed it stays $null (never inferred from an unparseable netsh State line).
      $wifiDetails.parseStatus = "not determined (non-English netsh output)"
      $coverageNotes += "Wi-Fi details not determined: netsh output is not in English."
    }
    # Guard: the connection is known (adapter) but authentication could not be parsed - treat as
    # not determined rather than leaving authentication silently empty.
    if ($wifiDetails.isWifiConnected -and -not "$($wifiDetails.authentication)".Trim() -and $wifiDetails.parseStatus -eq "parsed (English netsh output)") {
      $wifiDetails.parseStatus = "not determined (non-English netsh output)"
      $coverageNotes += "Wi-Fi connected but authentication not parsed from netsh output (possibly non-English)."
    }
  }
  # WPA3 is judged only from the authentication the CONNECTED network negotiated. The client NIC's
  # capability (or Wi-Fi 6 support) says nothing about the access point, so it is never used here.
  if ($wifiDetails.authentication) {
    $wifiDetails.wpa3Capable = [bool]($wifiDetails.authentication -match 'WPA3|SAE')
  }
} catch { $coverageNotes += "Wi-Fi details not determined: $($_.Exception.Message)" }

# -----------------------------------------------------------------------------
# 3. Identity & Organization Archetype Classification
# -----------------------------------------------------------------------------
$partOfDomain = $false
$domainName = ""
$workgroupName = "WORKGROUP"
try {
  $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
  $partOfDomain = [bool]$cs.PartOfDomain
  if ($partOfDomain) {
    $domainName = $cs.Domain
  } else {
    $workgroupName = if ($cs.Workgroup) { $cs.Workgroup } else { "WORKGROUP" }
  }
} catch { }

# Subnet count across all non-loopback active adapters
$activeSubnetCount = 1
try {
  $activeIps = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.InterfaceAlias -notmatch 'Loopback' -and $_.IPAddress -notmatch '^169\.254\.' }
  $activeSubnetCount = @($activeIps).Count
} catch { }

# Classify Archetype
$archetype = "HOME_SOHO"
$archetypeTitle = "Home / Small Office (Workgroup)"
$archetypeDescription = "Standalone workgroup with 1-2 local subnets, Wi-Fi primary, standard consumer/ISP gateway. Enterprise Active Directory and external DMARC modules do not apply."
$suggestedPresetId = "tier1-smb-office-and-remote-baseline"

if ($partOfDomain) {
  if ($activeSubnetCount -ge 5 -or $liveNeighborIps.Count -gt 50) {
    $archetype = "ENTERPRISE_COMPLEX"
    $archetypeTitle = "Enterprise Multi-Tier & Regulated Environment"
    $archetypeDescription = "Domain-joined infrastructure with complex multi-tier segmentation, enterprise PKI, and directory services."
    $suggestedPresetId = "tier3-fortune500-purple-team-canary-hardening"
  } else {
    $archetype = "MID_SIZE_HYBRID"
    $archetypeTitle = "Mid-Market Hybrid Active Directory"
    $archetypeDescription = "Domain-joined estate with on-premises domain controllers, internal PKI/ADCS, and segmented departmental VLANs."
    $suggestedPresetId = "tier2-midmarket-hybrid-ad-and-vlan"
  }
} else {
  # Workgroup
  if ($activeSubnetCount -gt 2 -or $liveNeighborIps.Count -gt 15) {
    $archetype = "SMALL_BUSINESS"
    $archetypeTitle = "Small Business / Branch Office (Cloud-First)"
    $archetypeDescription = "Multiple business subnets or VLANs operating in cloud-first/workgroup mode without on-prem Active Directory."
    $suggestedPresetId = "tier1-smb-office-and-remote-baseline"
  } else {
    $archetype = "HOME_SOHO"
    $archetypeTitle = "Home Network / Micro-Office Baseline"
    $archetypeDescription = "Single home/SOHO subnet, consumer/ISP gateway router, WPA2/WPA3 Wi-Fi, and endpoint hardening focus."
    $suggestedPresetId = "tier1-smb-office-and-remote-baseline"
  }
}

# -----------------------------------------------------------------------------
# 4. Formulate Dynamic Scope Scaffolding
# -----------------------------------------------------------------------------
$targetHosts = @()
if ($defaultGateway) { $targetHosts += $defaultGateway }
if ($activeIp) { $targetHosts += $activeIp }
$targetHosts = @($targetHosts | Select-Object -Unique)

$finalCompany = if ($CompanyName) { $CompanyName.Trim() } else { "Local Estate ($($env:COMPUTERNAME))" }
# Grounding NEVER fills approval/attestation fields (authorizedBy, disclosureApprovedBy,
# director names): those stay empty so Test-Scope fails closed until a human signs scope.json.
# Names supplied by the caller are recorded only under the non-authoritative proposedApprovers key.
$proposedApprover  = if ($ApproverName) { $ApproverName.Trim() } else { "" }
$proposedDirector1 = if ($Director1Name) { $Director1Name.Trim() } else { "" }
$proposedDirector2 = if ($Director2Name) { $Director2Name.Trim() } else { "" }

# InScopeDomains: Purge mock template domain! Only include if explicitly provided or machine joined domain
$inScopeDomains = @()
if ($partOfDomain -and $domainName) {
  $inScopeDomains += $domainName
}

$dynamicScope = [ordered]@{
  '$comment'            = "AXOLTEK DYNAMIC ENVIRONMENT-GROUNDED SCOPE - PROPOSAL generated from live sensors. Review before use."
  presetId              = $suggestedPresetId
  organizationProfile   = $archetypeTitle
  companyName           = $finalCompany
  engagement            = "$finalCompany Security Posture & Wi-Fi Hygiene Assessment"
  authorizedBy          = ""
  proposedApprovers     = @{
    '$comment' = "NOT an approval. Names suggested by the operator at generation time; never read as authorization."
    approver   = $proposedApprover
    director1  = $proposedDirector1
    director2  = $proposedDirector2
  }
  environmentArchetype  = $archetype
  window                = @{
    start = (Get-Date).ToString("yyyy-MM-ddTHH:mm:sszzz")
    end   = (Get-Date).AddHours(8).ToString("yyyy-MM-ddTHH:mm:sszzz")
  }
  stopFlagPath          = (Join-Path $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($EngagementDir) "STOP")
  maxRatePps            = 400
  inScopeCidrs          = @($detectedCidr | Where-Object { $_ })
  inScopeHosts          = $targetHosts
  inScopeDomains        = $inScopeDomains
  outOfScope            = @()
  prohibitedPatterns    = @("nse-brute", "--fuzz")
  groundingTelemetry    = @{
    detectedAt          = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")
    hardwareProfile     = @{
      gpuName           = $gpuName
      gpuVramGb         = $gpuVramGb
      systemRamGb       = $ramGb
      modelTier         = $modelTier
      recommendedModel  = $recommendedModel
      modelReason       = $modelReason
    }
    networkProfile      = @{
      activeInterface   = $activeInterface
      activeIp          = $(if ($activeIp) { $activeIp } else { $null })
      subnetCidr        = $detectedCidr
      defaultGateway    = $defaultGateway
      gatewayMac        = $gatewayMac
      liveDeviceCount   = $liveNeighborIps.Count
      liveDeviceIps     = $liveNeighborIps
      ipv6Addresses     = $ipv6Addresses
      ipv6DefaultGateway = $ipv6Gateway
      coverageNotes     = $coverageNotes
    }
    wifiProfile         = $wifiDetails
    identityProfile     = @{
      partOfDomain      = $partOfDomain
      domainName        = $domainName
      workgroupName     = $workgroupName
    }
  }
  tier3Governance       = @{
    enabled                           = $false
    socNotified                       = $false
    changeWindowTicket                = ""
    director1Name                     = ""
    director2Name                     = ""
    signatasVerificationUrl           = if ($SignatasUrl) { $SignatasUrl.Trim() } else { "" }
    signatasStatus                    = if ($SignatasUrl) { "TRACKED_VIA_SIGNATAS" } else { "INTERNAL_DUAL_SIGN_OFF" }
    isolatedOrHardenedTargetConfirmed = $false
    maxDurationMinutes                = 30
  }
  reporting             = @{
    credentialDisclosure         = "masked"
    classification               = "IN CONFIDENCE"
    disclosureApprovedBy         = ""
    requireResetBeforeDisclosure = $true
  }
  notes                 = "Dynamically tailored for $archetypeTitle. Probing subnet $(if ($detectedCidr) { $detectedCidr } else { '(none auto-detected; define inScopeCidrs manually)' }) and router $defaultGateway. External spoofing and ADCS checks pruned for non-domain workgroup."
}

# -----------------------------------------------------------------------------
# 5. Output and Optional Application (K9: Folded into scope-proposals.json)
# -----------------------------------------------------------------------------
$scopePath    = Join-Path $EngagementDir "scope.json"
$propPath     = Join-Path $EngagementDir "scope-proposals.json"
$applied      = $false
$proposalIds  = @()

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

function Write-JsonAtomic([string]$Path, $Object) {
  $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
  $tmp  = "$full.tmp-$PID"
  [IO.File]::WriteAllText($tmp, ($Object | ConvertTo-Json -Depth 10), (New-Object System.Text.UTF8Encoding($false)))
  Move-Item -LiteralPath $tmp -Destination $full -Force
}

function Get-ScopeProposalId([string]$kind, [string]$value) {
  $sha = [Security.Cryptography.SHA256]::Create()
  try { $h = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes("$kind|$value")) } finally { $sha.Dispose() }
  return "SP-" + (-join ($h[0..5] | ForEach-Object { $_.ToString('x2') }))
}

function Add-ScopeProposalDirect([string]$EngDir, [string]$Kind, [string]$Value, [string]$Reason, [string]$Evidence) {
  $pPath = Join-Path $EngDir 'scope-proposals.json'
  $lock = Enter-ScopeProposalsLock $EngDir
  if ($null -eq $lock) { Write-Warning "scope-proposals.json is locked by another process; no proposal recorded."; return $null }
  try {
    $rows = New-Object System.Collections.Generic.List[object]
    if (Test-Path -LiteralPath $pPath) {
      $loaded = $null
      try { $loaded = Get-Content -LiteralPath $pPath -Raw -Encoding UTF8 | ConvertFrom-Json } catch {}
      if ($loaded -and "$($loaded.schema)" -eq 'axoltek.scope-proposals/1' -and $loaded.PSObject.Properties['proposals']) {
        foreach ($q in @($loaded.proposals)) {
          if ($null -eq $q) { continue }
          $row = [ordered]@{}
          foreach ($pp in $q.PSObject.Properties) { $row[$pp.Name] = if ($pp.Value -is [datetime]) { $pp.Value.ToUniversalTime().ToString('o') } else { $pp.Value } }
          $rows.Add($row)
        }
      }
    }
    $known = @{}
    foreach ($r in $rows) { if ("$($r['id'])") { $known["$($r['id'])"] = $true } }
    $id = Get-ScopeProposalId $Kind $Value
    if (-not $known.ContainsKey($id)) {
      $rows.Add([ordered]@{
        id = $id
        status = 'PENDING'
        kind = $Kind
        value = $Value
        source = 'grounding'
        reason = $Reason
        evidence = $Evidence
        proposedAt = (Get-Date).ToUniversalTime().ToString('o')
        decidedBy = ''
        decidedAt = ''
      })
      $doc = [ordered]@{
        schema = 'axoltek.scope-proposals/1'
        updatedAt = (Get-Date).ToUniversalTime().ToString('o')
        proposals = @($rows)
      }
      Write-JsonAtomic $pPath $doc
      return $id
    }
    return $null
  } finally {
    Exit-ScopeProposalsLock $lock
  }
}

if ($ApplyToScope) {
  if (-not (Test-Path $EngagementDir)) { New-Item -ItemType Directory -Path $EngagementDir -Force | Out-Null }
  
  if (-not (Test-Path $scopePath)) {
    # Initialize baseline scope scaffold with EMPTY authorizedBy
    $initScope = $dynamicScope
    $initScope.authorizedBy = ""
    if ($detectedCidr) {
      $initScope.inScopeCidrs = @()
    }
    $fsScope = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($scopePath)
    [IO.File]::WriteAllText($fsScope, ($initScope | ConvertTo-Json -Depth 8), (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "  + Initialized baseline scope scaffold: $scopePath (authorizedBy is EMPTY until signed)" -ForegroundColor Yellow
  }

  if ($detectedCidr) {
    $curScope = $null
    try { $curScope = Get-Content -LiteralPath $scopePath -Raw -Encoding UTF8 | ConvertFrom-Json } catch {}
    $curCidrs = @($curScope.inScopeCidrs | Where-Object { $_ })
    $isInitial = ($curCidrs.Count -eq 0 -or ($curCidrs.Count -eq 1 -and $curCidrs[0] -in @('192.168.1.0/24', '10.0.0.0/24')))
    $kind = if ($isInitial) { 'initialScope' } else { 'addCidr' }

    $pid1 = Add-ScopeProposalDirect -EngDir $EngagementDir -Kind $kind -Value $detectedCidr `
      -Reason "Detected local IPv4 subnet on interface $activeInterface" `
      -Evidence "Gateway: $defaultGateway, Active IP: $activeIp, Archetype: $archetypeTitle"
    if ($pid1) {
      $proposalIds += $pid1
      Write-Host "  + Scope proposal $pid1 added for subnet $detectedCidr ($kind)" -ForegroundColor Cyan
    }
  }

  if ($defaultGateway -and $defaultGateway -notmatch '^(127\.|0\.)') {
    $pid2 = Add-ScopeProposalDirect -EngDir $EngagementDir -Kind 'addHost' -Value $defaultGateway `
      -Reason "Discovered default gateway router for subnet" `
      -Evidence "MAC: $gatewayMac, Interface: $activeInterface"
    if ($pid2) {
      $proposalIds += $pid2
      Write-Host "  + Scope proposal $pid2 added for gateway $defaultGateway (addHost)" -ForegroundColor Cyan
    }
  }

  $applied = ($proposalIds.Count -gt 0)
}

# Return JSON representation for CLI / GUI consumers
$outputObj = [ordered]@{
  ok                   = $true
  applied              = $applied
  proposedPath         = $proposedPath
  archetype            = $archetype
  archetypeTitle       = $archetypeTitle
  archetypeDescription = $archetypeDescription
  suggestedPresetId    = $suggestedPresetId
  hardware             = $dynamicScope.groundingTelemetry.hardwareProfile
  network              = $dynamicScope.groundingTelemetry.networkProfile
  wifi                 = $dynamicScope.groundingTelemetry.wifiProfile
  identity             = $dynamicScope.groundingTelemetry.identityProfile
  scope                = $dynamicScope
}

$outputObj | ConvertTo-Json -Depth 8
