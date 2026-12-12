# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
#Requires -Version 7
<#
.SYNOPSIS
  Axoltek Standard Probe Library for AI Discovery Scripts (Phase P4).

.DESCRIPTION
  Design notes:
    - Provides safe, brokered probe primitives to discovery scripts running in isolated child processes.
    - All network communication routes exclusively through the loopback Guard Broker.
    - Asset reading is scoped to vetted engagement assets (assets/*.json).
    - Evidence writing is locked to engagement/evidence/scripts/ with SHA-256 computation.
#>

$ErrorActionPreference = "Stop"

function Invoke-GuardedProbe {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory=$true)][string]$Target,
    [Parameter(Mandatory=$true)][int]$Port,
    [Parameter(Mandatory=$true)][ValidateSet("Banner", "HTTP-GET", "HTTP-HEAD", "TLS-Cert", "SMB-Negotiate")][string]$ProbeType,
    [string]$Payload = "",
    [int]$TimeoutMs = 5000
  )

  $brokerPort = $env:AXOLTEK_BROKER_PORT
  $brokerToken = $env:AXOLTEK_BROKER_TOKEN

  if (-not $brokerPort) {
    throw "AXOLTEK_BROKER_PORT environment variable is not configured. Probing requires an active Guard Broker."
  }

  $url = "http://127.0.0.1:$brokerPort/probe"
  $bodyObj = [ordered]@{
    target = $Target
    port = $Port
    probe_type = $ProbeType
    payload = $Payload
    timeout_ms = $TimeoutMs
  }
  $bodyJson = $bodyObj | ConvertTo-Json -Compress

  $headers = @{}
  if ($brokerToken) {
    $headers["Authorization"] = "Bearer $brokerToken"
  }
  $headers["Content-Type"] = "application/json"

  try {
    # Call broker over loopback
    $response = Invoke-RestMethod -Uri $url -Method Post -Headers $headers -Body $bodyJson -TimeoutSec ([Math]::Max(10, [int]($TimeoutMs / 1000) + 5))
    return $response
  } catch {
    Write-Warning "Guard Broker probe error on target $Target : $($_.Exception.Message)"
    return [PSCustomObject]@{
      ok = $false
      target = $Target
      port = $Port
      probe_type = $ProbeType
      status = "ERROR"
      error = $_.Exception.Message
      banner = ""
      latency_ms = 0
    }
  }
}

function Read-EngagementAsset {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory=$true)][string]$Name
  )

  # Path traversal / control file guard
  if ($Name -match '\.\.' -or $Name -match '[\\/]') {
    throw "Asset name must be a simple identifier without directory separators: '$Name'"
  }
  if ($Name -match '^(scope|approvals|operator|t2-policy|policy-usage|hitl-decisions|hitl-queue|cosign|ai-decisions|retention|ai-config|presence)$') {
    throw "Access to control asset '$Name' is forbidden for discovery scripts."
  }

  $engDir = $env:AXOLTEK_ENGAGEMENT_DIR
  if (-not $engDir) { $engDir = "." }

  $fileName = if ($Name.EndsWith(".json")) { $Name } else { "$Name.json" }
  $assetPath = Join-Path (Join-Path $engDir "assets") $fileName

  if (-not (Test-Path -LiteralPath $assetPath)) {
    return $null
  }

  $raw = Get-Content -LiteralPath $assetPath -Raw -Encoding UTF8
  return ($raw | ConvertFrom-Json)
}

function Write-ScriptEvidence {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory=$true)][string]$ArtifactName,
    [Parameter(Mandatory=$true)][string]$Content,
    [ValidateSet("json", "txt")][string]$Format = "json"
  )

  if ($ArtifactName -match '\.\.' -or $ArtifactName -match '[\\/]') {
    throw "Artifact name must not contain directory separators or parent references: '$ArtifactName'"
  }

  $engDir = $env:AXOLTEK_ENGAGEMENT_DIR
  if (-not $engDir) { $engDir = "." }

  $scriptsDir = Join-Path (Join-Path $engDir "evidence") "scripts"
  if (-not (Test-Path -LiteralPath $scriptsDir)) {
    [void](New-Item -ItemType Directory -Path $scriptsDir -Force)
  }

  $fileName = "$ArtifactName.$Format"
  $outPath = Join-Path $scriptsDir $fileName

  [IO.File]::WriteAllText($outPath, $Content, [System.Text.Encoding]::UTF8)

  # Compute SHA-256
  $bytes = [System.Text.Encoding]::UTF8.GetBytes($Content)
  $hasher = [System.Security.Cryptography.SHA256]::Create()
  $hashBytes = $hasher.ComputeHash($bytes)
  $sha256 = -join ($hashBytes | ForEach-Object { $_.ToString("x2") })

  # Register with Guard Broker if available
  $brokerPort = $env:AXOLTEK_BROKER_PORT
  if ($brokerPort) {
    try {
      $url = "http://127.0.0.1:$brokerPort/evidence"
      $body = [ordered]@{
        artifact = "evidence/scripts/$fileName"
        sha256 = $sha256
        kind = "ai_script"
      } | ConvertTo-Json -Compress
      $headers = @{ "Content-Type" = "application/json" }
      if ($env:AXOLTEK_BROKER_TOKEN) { $headers["Authorization"] = "Bearer $env:AXOLTEK_BROKER_TOKEN" }
      [void](Invoke-RestMethod -Uri $url -Method Post -Headers $headers -Body $body -TimeoutSec 5)
    } catch {
      # Fallback non-fatal
    }
  }

  return [PSCustomObject]@{
    path = $outPath
    relativePath = "evidence/scripts/$fileName"
    sha256 = $sha256
    bytes = $bytes.Length
  }
}

