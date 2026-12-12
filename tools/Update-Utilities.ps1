# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
<#
.SYNOPSIS
  Check and update security tooling (signatures/templates and portable binaries).

.DESCRIPTION
  - Safe, non-breaking template update for Nuclei (nuclei -update-templates)
  - GitHub releases version checker for portable binaries (Hashcat, John the Ripper, Trivy, Nuclei)
  - Interactive or prompted upgrade with explicit confirmation [Y/N].
  - -UpdateCveFeed: NVD 2.0 feeds + EPSS. Each file is downloaded to a temp file, checked (gzip magic,
    then `python -m axoltek.intel.feed_fetch --validate nvd`) and only then moved into place; a bad or
    partial download never replaces the previous copy.
  - -UpdateVulnContent: runtime-only vulnerability content (MSRC CVRF, OSV.dev ecosystem dumps,
    endoflife.date) via `python -m axoltek.intel.vuln_content_sync`. All download safety and validation
    lives in Python (axoltek.intel.feed_fetch); this script only checks and passes arguments.

.EXAMPLE
  ./Update-Utilities.ps1 -Check
  ./Update-Utilities.ps1 -UpdateTemplates
  ./Update-Utilities.ps1 -UpgradeTool hashcat
  ./Update-Utilities.ps1 -UpdateVulnContent -VulnSources "msrc,eol"
  ./Update-Utilities.ps1 -UpdateVulnContent -VulnSources osv -OsvEcosystems "Debian:12,Ubuntu:22.04:LTS"
  ./Update-Utilities.ps1 -UpdateVulnContent -VulnSources osv -EngagementDir engagements/example
#>
[CmdletBinding()]
param(
  [switch]$Check,
  [switch]$UpdateTemplates,
  [switch]$UpdateThreatIntel,
  [switch]$UpdateCveFeed,
  [string]$NvdFeedBase = "https://nvd.nist.gov/feeds/json/cve/2.0",
  [int]$NvdFromYear = 2002,
  [switch]$UpdateVulnContent,
  [string]$VulnSources = "msrc,osv,eol",
  [string]$OsvEcosystems = "",
  [string]$EngagementDir = "",
  [int]$MsrcMonths = 24,
  [string]$UpgradeTool = "",
  [switch]$NonInteractive
)

$toolsDir = $PSScriptRoot
$repoRoot = Split-Path -Parent $toolsDir
$utilDir  = Join-Path $repoRoot "Utilities"

# Auto-discover local utilities into PATH so nuclei and others can be run
$subdirs = Get-ChildItem -Path $utilDir -Directory -Recurse -ErrorAction SilentlyContinue
foreach ($d in $subdirs) {
  if (Get-ChildItem -Path $d.FullName -Filter "*.exe" -File -ErrorAction SilentlyContinue) {
    if (-not ($env:PATH -split ';' -contains $d.FullName)) {
      $env:PATH = "$($d.FullName);$env:PATH"
    }
  }
}

function Write-Step([string]$msg) {
  Write-Host "[Update-Utilities] $msg" -ForegroundColor Cyan
}

# Script-level exit code: any failed step sets it, and every exit path below returns it, so a failure in
# an earlier switch is not lost when later switches run.
$overallExit = 0

# 0. Update Threat Intelligence Cache (Phase P5)
if ($UpdateThreatIntel) {
  Write-Step "Checking & updating offline threat intelligence feeds..."
  $intelCacheDir = Join-Path $repoRoot "data/intel-cache"
  if (-not (Test-Path $intelCacheDir)) { New-Item -ItemType Directory -Path $intelCacheDir -Force | Out-Null }

  $feeds = @(
    @{ Name = "CISA KEV"; Url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"; File = "cisa_kev.json" },
    @{ Name = "Tor Exit Nodes"; Url = "https://check.torproject.org/torbulkexitlist"; File = "tor_exit_nodes.txt" },
    @{ Name = "abuse.ch Feodo Tracker"; Url = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"; File = "feodo_tracker.json" }
  )

  # SC-11: download to a temp file, validate the content (a captive portal / proxy error page served
  # with HTTP 200 must never replace a feed), then move it into place atomically. A failed or invalid
  # download leaves the existing seed file untouched.
  function Test-IntelFeedContent([string]$file, [string]$path) {
    $text = [IO.File]::ReadAllText($path)
    if (-not $text.Trim()) { return "empty download" }
    switch ($file) {
      'cisa_kev.json' {
        try { $j = $text | ConvertFrom-Json } catch { return "not JSON" }
        if (-not $j.vulnerabilities -or @($j.vulnerabilities).Count -lt 1) { return "no 'vulnerabilities' array" }
      }
      'feodo_tracker.json' {
        try { $j = $text | ConvertFrom-Json } catch { return "not JSON" }
        if ($null -eq $j -or -not ($j -is [array] -or $j.PSObject.Properties.Count -gt 0)) { return "unexpected JSON shape" }
      }
      'tor_exit_nodes.txt' {
        $lines = @($text -split "`r?`n" | Where-Object { $_.Trim() -and -not $_.Trim().StartsWith('#') })
        if ($lines.Count -lt 1) { return "no addresses" }
        $badLine = $lines | Where-Object { $_.Trim() -notmatch '^(\d{1,3}(\.\d{1,3}){3}|[0-9a-fA-F:]+)$' } | Select-Object -First 1
        if ($badLine) { return "line is not an IP address" }
      }
    }
    return $null
  }

  foreach ($feed in $feeds) {
    $dest = Join-Path $intelCacheDir $feed.File
    $tmp = "$dest.download-$PID.tmp"
    Write-Host "  -> Fetching $($feed.Name)..." -ForegroundColor Gray
    try {
      $client = New-Object System.Net.WebClient
      $client.Headers.Add("User-Agent", "Axoltek-Intel-Sync/1.0")
      $client.DownloadFile($feed.Url, $tmp)
      $why = Test-IntelFeedContent $feed.File $tmp
      if ($why) {
        Write-Host "     [REJECTED] $($feed.Name): downloaded content is invalid ($why); the existing file was kept." -ForegroundColor Yellow
      } else {
        Move-Item -LiteralPath $tmp -Destination $dest -Force
        Write-Host "     Downloaded $($feed.Name) successfully." -ForegroundColor Green
      }
    } catch {
      Write-Host "     [OFFLINE] $($feed.Name) fetch skipped: $($_.Exception.Message)" -ForegroundColor Yellow
    } finally {
      if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    }
  }

  Write-Step "Threat intelligence update check complete."
  if (-not $Check -and -not $UpdateTemplates -and -not $UpgradeTool -and -not $UpdateCveFeed -and -not $UpdateVulnContent) { exit $overallExit }
}

# Python helpers for the feed switches. Download safety and validation live in Python
# (axoltek.intel.feed_fetch) so pytest covers them.
function Get-AxoltekPython {
  $cmd = Get-Command python -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($cmd) { return $cmd.Source }
  return $null
}

# One safe download through `python -m axoltek.intel.feed_fetch --fetch`: HTTPS only, host allow-list
# checked on every redirect hop, streamed size cap, temp file + validator + atomic os.replace. Any
# failure leaves the previous copy of $dest in place. Returns @{ Ok = bool; Detail = string }.
function Invoke-SafeFeedFetch([string]$py, [string]$feed, [string]$url, [string]$dest) {
  $out = & $py -m axoltek.intel.feed_fetch --fetch $feed $url $dest 2>&1 | Out-String
  return @{ Ok = ($LASTEXITCODE -eq 0); Detail = $out.Trim() }
}

# 0b. Update the offline NVD CVE feed + EPSS, then compile the product->CVE index (roadmap #8).
# This is the dataset cpe_match.NvdIndex / vuln_correlate use to turn nmap -sV versions into CVEs.
if ($UpdateCveFeed) {
  Write-Step "Updating offline NVD CVE feed + EPSS (software-version -> CVE correlation)..."
  $intelCacheDir = Join-Path $repoRoot "data/intel-cache"
  $nvdDir = Join-Path $intelCacheDir "nvd"
  $rawDir = Join-Path $nvdDir "raw"

  # Early refusal with a clear message; feed_fetch re-checks every URL (and every redirect) against
  # ALLOWED_HOSTS["nvd"]: HTTPS, nvd.nist.gov, default port, no credentials in the URL.
  $nvdUri = $null
  if (-not [Uri]::TryCreate($NvdFeedBase, [UriKind]::Absolute, [ref]$nvdUri) -or $nvdUri.Scheme -ne 'https' -or
      $nvdUri.Host -ne 'nvd.nist.gov' -or -not $nvdUri.IsDefaultPort -or $nvdUri.UserInfo) {
    Write-Host "  [REFUSED] -NvdFeedBase must be an https://nvd.nist.gov/ URL (default port, no user info); nothing was downloaded." -ForegroundColor Red
    exit 2
  }
  $py = Get-AxoltekPython
  if (-not $py) {
    Write-Host "  [REFUSED] Python was not found, so downloads cannot be validated; nothing was replaced." -ForegroundColor Red
    exit 1
  }
  $env:PYTHONPATH = $toolsDir
  New-Item -ItemType Directory -Path $rawDir -Force | Out-Null

  # EPSS full scores (manager.py loads epss_scores-current.csv.gz) - also closes the gap that
  # -UpdateThreatIntel never refreshed EPSS. Validated as gzip with a cve,epss CSV header.
  $epssDest = Join-Path $intelCacheDir "epss_scores-current.csv.gz"
  $r = Invoke-SafeFeedFetch $py "epss" "https://epss.cyentia.com/epss_scores-current.csv.gz" $epssDest
  if ($r.Ok) {
    Write-Host "  -> EPSS scores updated." -ForegroundColor Green
  } else {
    Write-Host "  [REJECTED] EPSS: $($r.Detail); the existing copy was kept." -ForegroundColor Yellow
  }

  # NVD 2.0 JSON feeds: modified + recent (fast deltas) and per-year history. Best-effort per file.
  # Each file goes through feed_fetch --fetch nvd (512 MiB cap, gzip magic, JSON with a
  # 'vulnerabilities' list, atomic replace). Any failure keeps the previous copy.
  $thisYear = (Get-Date).Year
  $files = @("nvdcve-2.0-modified.json.gz", "nvdcve-2.0-recent.json.gz")
  for ($y = $NvdFromYear; $y -le $thisYear; $y++) { $files += "nvdcve-2.0-$y.json.gz" }
  $ok = 0
  $rejected = 0
  $first = $true
  foreach ($f in $files) {
    # >= 1 s between requests to one host (each --fetch is a separate process, so pace here too).
    if (-not $first) { Start-Sleep -Seconds 1 }
    $first = $false
    $dest = Join-Path $rawDir $f
    $r = Invoke-SafeFeedFetch $py "nvd" "$($NvdFeedBase.TrimEnd('/'))/$f" $dest
    if ($r.Ok) {
      $ok++
      Write-Host "  -> $f" -ForegroundColor Gray
    } else {
      $rejected++
      Write-Host "  [REJECTED] $f : $($r.Detail); the existing copy was kept." -ForegroundColor Yellow
    }
  }
  Write-Host "  Downloaded and validated $ok / $($files.Count) NVD feed file(s); $rejected rejected or failed." -ForegroundColor Green
  if ($ok -eq 0) {
    Write-Host "  No feeds downloaded (offline?). Place NVD 2.0 *.json(.gz) files in:" -ForegroundColor Yellow
    Write-Host "    $rawDir" -ForegroundColor Yellow
    Write-Host "  then re-run; the index is built from whatever is present." -ForegroundColor Yellow
  }

  # Compile raw feeds -> compact product-index.json (always runs; builds from whatever is present).
  Write-Host "  Building product-index.json (offline)..." -ForegroundColor Gray
  $built = $false
  try {
    & $py -m axoltek.intel.nvd_build
    $built = ($LASTEXITCODE -eq 0)
  } catch {
    Write-Host "  [warn] index build failed: $($_.Exception.Message)" -ForegroundColor Yellow
  }
  if (-not $built) { Write-Host "  [warn] product-index.json was not rebuilt." -ForegroundColor Yellow }
  # Stamp freshness (manifest.json sources.nvd.fetched_at; the nvd entry and its licence labels are
  # pre-registered) only when new validated data arrived and the index was rebuilt.
  $indexPath = Join-Path $nvdDir "product-index.json"
  if ($built -and $ok -gt 0 -and (Test-Path -LiteralPath $indexPath)) {
    $sha = (Get-FileHash -LiteralPath $indexPath -Algorithm SHA256).Hash.ToLowerInvariant()
    & $py -m axoltek.intel.feed_fetch --record-fetch nvd "nvd/product-index.json" --cache-dir $intelCacheDir --sha256 $sha --source-url $NvdFeedBase | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Host "  [warn] could not record the NVD fetch time in manifest.json." -ForegroundColor Yellow }
  }
  # Automation must see a failed update: nothing new validated, or the index was not rebuilt.
  if (($ok -eq 0 -and $rejected -gt 0) -or -not $built) { $overallExit = 1 }
  Write-Step "NVD CVE feed update complete."
  if (-not $Check -and -not $UpdateTemplates -and -not $UpgradeTool -and -not $UpdateVulnContent) { exit $overallExit }
}

# 0c. Runtime-only vulnerability content (credentialed-depth design 5.8): MSRC CVRF, OSV.dev ecosystem
# dumps and endoflife.date into data/intel-cache/{msrc,osv,eol}/ (gitignored, never packaged).
# This block only checks and passes arguments; downloading, validation, atomic replace and freshness
# stamping all happen in python -m axoltek.intel.vuln_content_sync (tested by pytest).
if ($UpdateVulnContent) {
  Write-Step "Updating vulnerability content (MSRC / OSV / endoflife.date)..."
  $intelCacheDir = Join-Path $repoRoot "data/intel-cache"
  $pyArgs = @("-m", "axoltek.intel.vuln_content_sync", "--cache-dir", $intelCacheDir)
  $sources = @($VulnSources -split ',' | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ })
  if ($sources.Count -eq 0) {
    Write-Host "  [REFUSED] -VulnSources is empty (use msrc, osv and/or eol)." -ForegroundColor Red
    exit 2
  }
  foreach ($s in $sources) {
    if ($s -notin @('msrc', 'osv', 'eol')) {
      Write-Host "  [REFUSED] unknown source '$s' in -VulnSources (use msrc, osv and/or eol)." -ForegroundColor Red
      exit 2
    }
    if ($pyArgs -notcontains "--$s") { $pyArgs += "--$s" }
  }
  if ($OsvEcosystems) {
    if ($OsvEcosystems -notmatch '^[A-Za-z0-9 .:,_+-]{1,400}$') {
      Write-Host "  [REFUSED] -OsvEcosystems contains unexpected characters." -ForegroundColor Red
      exit 2
    }
    $pyArgs += @("--ecosystems", $OsvEcosystems)
  }
  if ($EngagementDir) {
    if (-not (Test-Path -LiteralPath $EngagementDir -PathType Container)) {
      Write-Host "  [REFUSED] -EngagementDir is not a folder: $EngagementDir" -ForegroundColor Red
      exit 2
    }
    $pyArgs += @("--auto-from", (Resolve-Path -LiteralPath $EngagementDir).Path)
  }
  if ($MsrcMonths -lt 1 -or $MsrcMonths -gt 120) {
    Write-Host "  [REFUSED] -MsrcMonths must be between 1 and 120." -ForegroundColor Red
    exit 2
  }
  $pyArgs += @("--msrc-months", "$MsrcMonths")

  $py = Get-AxoltekPython
  if (-not $py) {
    Write-Host "  [REFUSED] Python was not found; nothing was downloaded." -ForegroundColor Red
    exit 1
  }
  if (-not (Test-Path -LiteralPath (Join-Path $toolsDir "axoltek/intel/vuln_content_sync.py"))) {
    Write-Host "  [REFUSED] axoltek.intel.vuln_content_sync is not present in this checkout; nothing was run." -ForegroundColor Red
    exit 1
  }
  $env:PYTHONPATH = $toolsDir
  & $py @pyArgs
  $vulnExit = $LASTEXITCODE
  if ($vulnExit -ne 0) {
    $overallExit = $vulnExit
    Write-Host "  [warn] vulnerability content sync finished with exit code $vulnExit; existing data was kept for failed sources." -ForegroundColor Yellow
  }
  Write-Step "Vulnerability content update complete."
  if (-not $Check -and -not $UpdateTemplates -and -not $UpgradeTool) { exit $overallExit }
}

# 1. Update Nuclei Templates
if ($UpdateTemplates) {
  Write-Step "Checking & updating Nuclei vulnerability templates..."
  # Identity-checked full path (runner/ToolResolve.ps1): never a same-named program that is not nuclei.
  . (Join-Path $PSScriptRoot 'runner/ToolResolve.ps1')
  $nuclei = Resolve-AxoltekTool 'nuclei'
  if (-not $nuclei.Path) {
    if ($nuclei.Impostor) { Write-Host "A different program named nuclei was found ($($nuclei.Impostor)); install $($nuclei.Expect)." -ForegroundColor Yellow }
    else { Write-Host "Nuclei scanner not found on PATH or in Utilities." -ForegroundColor Yellow }
    exit 1
  }
  Write-Host "Running: nuclei -update-templates" -ForegroundColor Gray
  & $nuclei.Path -update-templates
  if ($LASTEXITCODE -ne 0) {
    $overallExit = 1
    Write-Host "  [warn] nuclei -update-templates exited with code $LASTEXITCODE." -ForegroundColor Yellow
  } else {
    Write-Step "Nuclei templates updated successfully."
  }
  if (-not $Check -and -not $UpgradeTool) { exit $overallExit }
}

# 2. Check Tool Versions
if ($Check -or (-not $UpdateTemplates -and -not $UpgradeTool)) {
  Write-Step "Checking portable and system utility versions..."

  $tools = @(
    @{ Name = "nuclei"; Repo = "projectdiscovery/nuclei"; FolderPattern = "" },
    @{ Name = "hashcat"; Repo = "hashcat/hashcat"; FolderPattern = "hashcat-*" },
    @{ Name = "john"; Repo = "openwall/john"; FolderPattern = "*JtR*" },
    @{ Name = "trivy"; Repo = "aquasecurity/trivy"; FolderPattern = "trivy-*" }
  )

  $table = @()
  foreach ($t in $tools) {
    $currentVer = "Not installed"
    # Check portable Utilities folder
    if ($t.FolderPattern -and (Test-Path $utilDir)) {
      $found = Get-ChildItem -Path $utilDir -Filter $t.FolderPattern -Directory | Select-Object -First 1
      if ($found) {
        if ($found.Name -match '(\d+\.\d+(\.\d+)?)') { $currentVer = $Matches[1] }
        else { $currentVer = "installed ($($found.Name))" }
      }
    }
    # Check system PATH
    if ($currentVer -eq "Not installed") {
      if (-not (Get-Command Resolve-AxoltekTool -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'runner/ToolResolve.ps1') }
      $rp = (Resolve-AxoltekTool $t.Name).Path
      if ($rp) {
        try {
          $vOut = & $rp --version 2>&1 | Out-String
          if ($vOut -match '(\d+\.\d+(\.\d+)?)') { $currentVer = $Matches[1] }
          else { $currentVer = "installed (PATH)" }
        } catch { $currentVer = "installed" }
      }
    }

    # Query latest GitHub release
    $latestVer = "Unknown"
    $latestUrl = ""
    try {
      $apiUrl = "https://api.github.com/repos/$($t.Repo)/releases/latest"
      $req = [System.Net.HttpWebRequest]::Create($apiUrl)
      $req.UserAgent = "Axoltek-Security-Platform"
      $req.Timeout = 6000
      $resp = $req.GetResponse()
      $stream = $resp.GetResponseStream()
      $reader = New-Object System.IO.StreamReader($stream)
      $json = $reader.ReadToEnd() | ConvertFrom-Json
      $reader.Close(); $resp.Close()
      $latestVer = ("$($json.tag_name)" -replace '^v','')
      $latestUrl = "$($json.html_url)"
    } catch {
      $latestVer = "Check failed (rate-limit / offline)"
    }

    $status = if ($currentVer -eq "Not installed") { "Not Installed" }
              elseif ($latestVer -like "*failed*") { "Offline / Unchecked" }
              elseif ($currentVer -eq $latestVer) { "Up to date [OK]" }
              else { "Update available ($latestVer)" }

    $table += [PSCustomObject]@{
      Tool           = $t.Name
      Installed      = $currentVer
      LatestRelease  = $latestVer
      Status         = $status
      ReleaseUrl     = $latestUrl
    }
  }

  $table | Format-Table -AutoSize
}

# 3. Interactive Upgrade confirmation
if ($UpgradeTool) {
  Write-Step "Checking upgrade for: $UpgradeTool"
  $matched = $tools | Where-Object { $_.Name -ieq $UpgradeTool }
  if (-not $matched) {
    Write-Host "Tool '$UpgradeTool' is not in the managed utilities list." -ForegroundColor Red
    exit 1
  }
  Write-Host "Latest release URL: https://github.com/$($matched.Repo)/releases/latest" -ForegroundColor Cyan
  if ($NonInteractive) {
    Write-Host "Non-interactive mode: binary downloads must be confirmed manually." -ForegroundColor Yellow
    exit $overallExit
  }
  $confirm = Read-Host "Would you like to open the release download page in your browser? [Y/N]"
  if ($confirm -match '^[yY]') {
    Start-Process "https://github.com/$($matched.Repo)/releases/latest"
  }
}

exit $overallExit
