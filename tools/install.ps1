# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
<#
.SYNOPSIS
  Installs the free / open-source assessment tools referenced by the Enterprise
  Security Posture Playbook, driven by tools.json. Windows-first.

.DESCRIPTION
  Only tools flagged cost=free are auto-installed. Commercial / freeware tools are
  listed with guidance but never auto-installed. Nothing is installed without an
  available package manager. Use -DryRun first to see exactly what would run.

.PARAMETER Category
  Comma-separated categories to install (see tools.json "categories").
  Default: core. Use 'all' for every free tool.

.PARAMETER List
  List tools (optionally filtered by -Category) and exit. No changes made.

.PARAMETER DryRun
  Print the install commands that WOULD run, without running them.

.PARAMETER ToolsHome
  Where git clones and verified downloads go (default: ~/.axoltek-tools). Never the current
  directory, so third-party code never ends up inside the playbook repository.

.NOTES
  Supply-chain rules (SEC-25):
  - tools.json values are never executed as a command string (no Invoke-Expression); each manager is
    called directly with an argument array, and package ids are validated first.
  - 'go install' entries must pin a version ('@vX.Y.Z'); '@latest' or unpinned entries are refused.
  - git entries need a "git_ref" (tag), "git_commit" (the 40-hex commit that tag points to) and an https URL;
    the clone is shallow at that tag, and it is deleted (install fails) unless its HEAD is exactly git_commit:
    a tag name alone is not an integrity check (it can be moved, and 'git clone --branch' prefers a same-named
    branch). An entry without git_commit is refused before cloning. Same rule as install.sh and gui_server.
  - "download" entries need a "sha256": a download without a pinned hash is refused (fail closed), and
    a hash mismatch deletes the file. Downloads are only saved, never executed or extracted (the separate
    "installer" kind below is the only one that opens a program, after hash + signature checks).
  - "release" entries (official GitHub release assets) need an https://github.com/<org>/<repo>/releases/download/
    URL, a pinned "sha256", "archive" (zip | tar.gz) and the "bin" (*.exe) to take out of it. The archive is
    hash-checked BEFORE it is opened, only that one binary is extracted (no path traversal: the destination
    name is ours, never the archive's), it is copied to <ToolsHome>/bin and it is never executed.
  - "installer" entries are a publisher's own signed setup program (today: the official Nmap installer, because
    winget only carries Nmap 7.80). The URL must be an allow-listed official download (https://nmap.org/dist/*.exe
    or a GitHub release asset), the file must match the pinned "sha256" AND carry a valid Authenticode signature
    from the pinned "signer". Only then is the publisher's installer window opened (never silently, never with
    our arguments): it needs the user's clicks and administrator approval (UAC). The verified file stays open
    with FileShare.Read while it runs, so it cannot be swapped after the checks. A cancelled UAC prompt or a
    cancelled installer is reported with installerCode 1223 (ERROR_CANCELLED).
  - "pipx_python" (for example "3.13") is passed as 'pipx install --python <version>' for tools that do not
    support the newest Python yet; "git_submodules": true adds --recurse-submodules --shallow-submodules.
  - "prefer" (optional, per OS block): an ordered list of manager names tried BEFORE the global $priority
    order; the rest of $priority follows unchanged and without duplicates. Only exact names from $priority
    count; anything else (unknown manager, non-string, duplicate, a non-list value) is ignored, so the
    reviewed global order stays the fallback. Same rule as install.sh (manager_order) and
    gui_server.install_order; no Windows entry uses it today.
  - "git_bin" / "git_bin_cwd" (launcher for a git clone) are applied by install.sh only (Linux / macOS); this
    script has no Windows git entries and never writes launchers.
  - A package manager that is not installed is never installed by this script; the tool is then reported
    as needing that manager (-Tool mode exits 2), with the manual steps shown by the GUI's (i) button.
  - Chocolatey is only used from an elevated (Administrator) session; it is skipped otherwise.
  - Optional "<manager>_version" fields (winget_version, pipx_version, pip_version, psmodule_version,
    scoop_version, choco_version) pin those managers too.
  - P3 supply chain: pip / pipx / psmodule entries come from open registries with no signed
    manifest, so an entry WITHOUT a <manager>_version pin is refused unless -AllowUnpinned is
    passed (the operator then accepts "newest release" explicitly). Install-Module only uses
    -Force (which suppresses the untrusted-repository prompt) for a pinned -RequiredVersion.
    winget / scoop / choco manifests carry installer hashes, so they stay allowed unpinned.

.PARAMETER AllowUnpinned
  Accept pip / pipx / psmodule entries that have no version pin in tools.json (newest release).
  - Every install's exit code is checked; a failed install is reported as failed, not installed.

.NOTES
  -Tool mode (one-click install from the GUI) ends with one machine-readable line
    AXOLTEK_RESULT {"status":"installed|manual|needs_manager|refused|failed|dryrun","reason":"..."}
  and exit code 0 installed (or dry run), 1 failed, 2 nothing installed (manual / needs a package manager),
  3 refused by a supply-chain rule. Category mode keeps 0 / 1 (easy-run checks it).

.EXAMPLE
  ./install.ps1 -List
  ./install.ps1 -Category core -DryRun
  ./install.ps1 -Category recon,cloud,identity
  ./install.ps1 -Category all -DryRun
#>
[CmdletBinding()]
param(
  [string[]]$Category = @("core"),
  [string]$Tool = "",            # install exactly one tool by its tools.json id (one-click install); overrides -Category
  [switch]$List,
  [switch]$DryRun,
  [string]$ToolsHome = (Join-Path $HOME '.axoltek-tools'),
  [switch]$AllowUnpinned
)

$ErrorActionPreference = "Stop"
$manifestPath = Join-Path $PSScriptRoot "tools.json"
if (-not (Test-Path $manifestPath)) { throw "tools.json not found next to this script." }
$manifest = Get-Content $manifestPath -Raw | ConvertFrom-Json
# NB: PowerShell variable names are case-insensitive, so the -Tool param ($Tool) and a loop variable
# named $tool are the SAME variable. Use $toolFilter below so a per-tool filter never collides with a loop var.
$toolFilter = "$Tool".Trim()
$toolFilterId = $toolFilter.ToLower()

# Clones and downloads must never land inside the playbook repository (or the current directory by accident).
$repoRoot = (Resolve-Path (Split-Path $PSScriptRoot -Parent)).Path.TrimEnd('\', '/')
$ToolsHome = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ToolsHome)
if ($ToolsHome.TrimEnd('\', '/') -ieq $repoRoot -or $ToolsHome.StartsWith($repoRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
  throw "-ToolsHome '$ToolsHome' is inside the playbook repository; choose a folder outside it."
}

$wanted = $Category | ForEach-Object { $_ -split "," } | ForEach-Object { $_.Trim().ToLower() } | Where-Object { $_ }
$allCats = $wanted -contains "all"

function Test-Cmd($name) { [bool](Get-Command $name -ErrorAction SilentlyContinue) }
function Test-Elevated {
  try {
    if ($IsWindows -or $env:OS -eq 'Windows_NT') {
      $id = [Security.Principal.WindowsIdentity]::GetCurrent()
      return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
  } catch { Write-Verbose "elevation check failed: $($_.Exception.Message)" }
  return $false
}
$elevated = Test-Elevated

# Detect available package managers once.
$mgr = [ordered]@{
  winget   = Test-Cmd winget
  scoop    = Test-Cmd scoop
  choco    = Test-Cmd choco
  pipx     = Test-Cmd pipx
  pip      = (Test-Cmd pip) -or (Test-Cmd pip3)
  psmodule = $true            # Install-Module is always available in PS
  go       = Test-Cmd go
  git      = Test-Cmd git
}

Write-Host "Detected package managers:" -ForegroundColor Cyan
$mgr.GetEnumerator() | ForEach-Object { Write-Host ("  {0,-9} {1}" -f $_.Key, ($(if ($_.Value) {'yes'} else {'no'}))) }
Write-Host ""

# Build the install plan for a tool's windows install block, by manager preference. A plan is an executable
# plus an ARGUMENT ARRAY (never a command string), so nothing from tools.json is ever parsed as PowerShell.
# A pinned official release (URL + SHA-256 in tools.json) is preferred over Scoop / Chocolatey community packages,
# which Axoltek does not pin. Keep in step with gui_server.INSTALL_PRIORITY['windows'].
$priority = @("winget","release","installer","scoop","choco","pipx","pip","psmodule","go","git","download")
$safeId = '^[A-Za-z0-9][A-Za-z0-9._@/:+=-]{0,199}$'   # no spaces, quotes, ';', '&', '|', '$' or leading '-'
# Official vendor setup programs only (keep in step with gui_server._INSTALLER_URL_RE).
$installerUrl = '^https://(nmap\.org/dist/[A-Za-z0-9._-]+\.exe|github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/releases/download/[A-Za-z0-9_.+-]+/[A-Za-z0-9_.+-]+\.exe)$'
$safeSigner = '^[A-Za-z0-9][A-Za-z0-9 .,&()-]{1,99}$'
# A '<bucket>/<app>' Scoop id needs that bucket added first. Axoltek never adds a bucket (never changes the
# user's package-manager setup): a missing bucket is reported with the exact 'scoop bucket add' to run.
function Test-ScoopBucket([string]$Bucket) {
  $root = if ($env:SCOOP) { $env:SCOOP } else { Join-Path $HOME 'scoop' }
  return (Test-Path -LiteralPath (Join-Path (Join-Path $root 'buckets') $Bucket) -PathType Container)
}
function Get-BlockValue($block, [string]$name) { $p = $block.PSObject.Properties[$name]; if ($p) { "$($p.Value)".Trim() } else { '' } }
# The block's valid "prefer" names (exact, case-sensitive matches of $priority, first occurrence only), then the
# rest of $priority. Anything else in "prefer" is ignored. Keep in step with install.sh manager_order and
# gui_server.install_order.
function Get-InstallOrder($block) {
  $front = [System.Collections.Generic.List[string]]::new()
  $p = $block.PSObject.Properties['prefer']
  if ($p -and $p.Value -is [array]) {
    foreach ($x in $p.Value) {
      if ($x -is [string] -and $priority -ccontains $x -and -not $front.Contains($x)) { $front.Add($x) }
    }
  }
  return @($front) + @($priority | Where-Object { -not $front.Contains($_) })
}
function Resolve-Install($tool) {
  $win = $tool.install.windows
  if (-not $win) { return $null }
  $why = @()
  $missing = @()
  foreach ($m in (Get-InstallOrder $win)) {
    $val = $win.PSObject.Properties[$m]
    if (-not $val) { continue }
    if ($m -notin @('download', 'release', 'installer') -and -not $mgr[$m]) { $missing += $m; continue }   # manager not present: never installed for you
    if ($m -eq 'choco' -and -not $elevated) { $why += "Chocolatey needs an Administrator terminal (skipped: this session is not elevated)"; $missing += $m; continue }
    if ($m -eq 'release') {
      $rl = $val.Value
      $url = Get-BlockValue $rl 'url'; $sha = (Get-BlockValue $rl 'sha256').ToLower(); $arc = Get-BlockValue $rl 'archive'; $bin = Get-BlockValue $rl 'bin'
      if ($url -notmatch '^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/releases/download/[A-Za-z0-9_.+-]+/[A-Za-z0-9_.+-]+$') { $why += "release URL is not an official GitHub release asset"; continue }
      if ($sha -notmatch '^[0-9a-f]{64}$') { $why += "release has no pinned sha256 in tools.json (refused: fail closed)"; continue }
      if ($arc -notin @('zip', 'tar.gz')) { $why += "release archive type '$arc' is not supported"; continue }
      if ($bin -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.exe$') { $why += "release bin '$bin' is not a plain .exe name"; continue }
      $file = Split-Path ([uri]$url).AbsolutePath -Leaf
      $ver = Split-Path (Split-Path ([uri]$url).AbsolutePath -Parent) -Leaf
      $work = Join-Path (Join-Path $ToolsHome $tool.id) $ver
      return @{ mgr=$m; kind='release'; url=$url; sha256=$sha; archive=$arc; bin=$bin; dest=(Join-Path $work $file); work=$work
                display="download $url (sha256 $sha), extract $bin to $(Join-Path $ToolsHome 'bin') (not executed)" }
    }
    if ($m -eq 'installer') {
      $il = $val.Value
      $url = Get-BlockValue $il 'url'; $sha = (Get-BlockValue $il 'sha256').ToLower(); $signer = Get-BlockValue $il 'signer'
      if ($url -notmatch $installerUrl) { $why += "installer URL is not an allow-listed official vendor download"; continue }
      if ($sha -notmatch '^[0-9a-f]{64}$') { $why += "installer has no pinned sha256 in tools.json (refused: fail closed)"; continue }
      if ($signer -notmatch $safeSigner) { $why += "installer has no expected Authenticode signer in tools.json (refused)"; continue }
      $file = Split-Path ([uri]$url).AbsolutePath -Leaf
      return @{ mgr=$m; kind='installer'; url=$url; sha256=$sha; signer=$signer; file=$file
                display="download $url (sha256 $sha), check the Authenticode signature ($signer), then open the publisher's installer window (it needs your clicks and administrator approval)" }
    }
    if ($m -eq 'download') {
      $dl = $val.Value
      $url = Get-BlockValue $dl 'url'; $sha = (Get-BlockValue $dl 'sha256').ToLower(); $file = Get-BlockValue $dl 'file'
      if ($url -notmatch '^https://') { $why += "download URL is not https"; continue }
      if ($sha -notmatch '^[0-9a-f]{64}$') { $why += "download has no pinned sha256 in tools.json (refused: fail closed)"; continue }
      if ($file -notmatch '^[A-Za-z0-9._-]+$') { $file = Split-Path ([uri]$url).AbsolutePath -Leaf }
      return @{ mgr=$m; kind='download'; url=$url; sha256=$sha; dest=(Join-Path (Join-Path $ToolsHome $tool.id) $file); display="download $url (sha256 $sha)" }
    }
    $id = "$($val.Value)".Trim()
    if ($id -notmatch $safeId) { $why += "$m id '$id' contains unsafe characters"; continue }
    if ($m -eq 'scoop' -and $id -match '^([A-Za-z0-9._-]+)/' -and -not (Test-ScoopBucket $Matches[1])) {
      $bk = $Matches[1]
      $why += "Scoop's official '$bk' bucket is not added on this computer (run: scoop bucket add $bk)"; $missing += "scoop $bk bucket"; continue
    }
    $ver = Get-BlockValue $win ("{0}_version" -f $m)
    if ($ver -and $ver -notmatch '^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$') { $why += "$m version '$ver' is invalid"; continue }
    if (-not $ver -and $m -in @('pip','pipx','psmodule') -and -not $AllowUnpinned) {
      $why += "$m package '$id' has no ${m}_version pin in tools.json (refused; pass -AllowUnpinned to accept the newest release)"
      continue
    }
    $plan = switch ($m) {
      "winget"   { $a = @('install', '--id', $id, '-e', '--source', 'winget', '--accept-source-agreements', '--accept-package-agreements', '--disable-interactivity'); if ($ver) { $a += @('--version', $ver) }; @{ exe='winget'; args=$a } }
      "scoop"    { @{ exe='scoop'; args=@('install', $(if ($ver) { "$id@$ver" } else { $id })) } }
      "choco"    { $a = @('install', $id, '-y'); if ($ver) { $a += @('--version', $ver) }; @{ exe='choco'; args=$a } }
      "pipx"     {
        $py = Get-BlockValue $win 'pipx_python'
        if ($py -and $py -notmatch '^3\.[0-9]{1,2}$') { $why += "pipx_python '$py' is invalid"; $null }
        else { $a = @('install'); if ($py) { $a += @('--python', $py) }; $a += $(if ($ver) { "$id==$ver" } else { $id }); @{ exe='pipx'; args=$a } }
      }
      "pip"      { $pipExe = if (Test-Cmd pip) { 'pip' } else { 'pip3' }; @{ exe=$pipExe; args=@('install', '--user', $(if ($ver) { "$id==$ver" } else { $id })) } }
      "psmodule" { @{ exe=''; kind='psmodule'; args=@(); module=$id; version=$ver } }
      "go"       {
        # Pinned versions only: '@latest' (or no version) silently installs whatever is newest.
        if ($id -notmatch '@v\d+(\.\d+){0,2}([-+][A-Za-z0-9.]+)?$') { $why += "go module '$id' is not pinned to a version (refused)"; $null }
        else { @{ exe='go'; args=@('install', $id) } }
      }
      "git"      {
        $ref = Get-BlockValue $win 'git_ref'
        if ($id -notmatch '^https://') { $why += "git URL is not https"; $null }
        elseif ($ref -notmatch '^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$') { $why += "git clone of '$id' has no pinned git_ref tag (refused)"; $null }
        elseif ((Get-BlockValue $win 'git_commit') -cnotmatch '^[0-9a-f]{40}$') { $why += "git clone of '$id' has no pinned git_commit (40 hex characters; refused)"; $null }
        else {
          $a = @('clone', '--depth', '1')
          if ("$((Get-BlockValue $win 'git_submodules'))" -ieq 'true') { $a += @('--recurse-submodules', '--shallow-submodules') }
          @{ exe='git'; args=($a + @('--branch', $ref, '--', $id, (Join-Path $ToolsHome $tool.id))); commit=(Get-BlockValue $win 'git_commit') }
        }
      }
    }
    if (-not $plan) { continue }
    $plan['mgr'] = $m
    if (-not $plan.ContainsKey('kind')) { $plan['kind'] = 'exe' }
    $plan['display'] = if ($plan.kind -eq 'psmodule') { "Install-Module -Name $id -Scope CurrentUser -Repository PSGallery" + $(if ($ver) { " -RequiredVersion $ver" } else { '' }) } else { ($plan.exe + ' ' + ($plan.args -join ' ')) }
    return $plan
  }
  if ($missing.Count) {
    $names = (@($missing | Select-Object -Unique)) -join ' or '
    $extra = if ($why.Count) { " (" + ($why -join '; ') + ")" } else { '' }
    return @{ mgr=''; kind='needs_manager'; display="needs $names, which is not available or not usable in this session$extra; Axoltek never installs a package manager for you" }
  }
  if ($why.Count) { return @{ mgr=''; kind='refused'; display=($why -join '; ') } }
  return $null
}

# Takes exactly ONE named binary out of a verified archive. The output path is ours (never a name or path
# from the archive), entries with '..' or an absolute path are ignored, and a link/reparse point is refused.
function Expand-ReleaseBinary([string]$Archive, [string]$Kind, [string]$Bin, [string]$OutFile, [string]$WorkDir, [IO.Stream]$Stream = $null) {
  $unsafe = '(^|[\\/])\.\.([\\/]|$)'
  if ($Kind -eq 'zip') {
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    # With -Stream, the archive is read from the very handle that was hashed (no reopen between check and use).
    $zip = if ($Stream) { $Stream.Position = 0; New-Object IO.Compression.ZipArchive($Stream, [IO.Compression.ZipArchiveMode]::Read, $true) } else { [IO.Compression.ZipFile]::OpenRead($Archive) }
    try {
      $hits = @($zip.Entries | Where-Object { $_.Name -ieq $Bin -and $_.FullName -notmatch $unsafe -and $_.FullName -notmatch '^([A-Za-z]:|[\\/])' })
      if ($hits.Count -ne 1) { throw "expected exactly one $Bin in the archive, found $($hits.Count)" }
      [IO.Compression.ZipFileExtensions]::ExtractToFile($hits[0], $OutFile, $true)
    } finally { $zip.Dispose() }
    return
  }
  # Prefer Windows' own bsdtar: a GNU tar earlier on PATH (Git for Windows) misreads "C:" as a remote host.
  $sysTar = if ($env:SystemRoot) { Join-Path (Join-Path $env:SystemRoot 'System32') 'tar.exe' } else { '' }
  $tarExe = if ($sysTar -and (Test-Path -LiteralPath $sysTar)) { Get-Command $sysTar } else { Get-Command tar -ErrorAction SilentlyContinue }
  if (-not $tarExe) { throw "tar (built into Windows 10+) is needed to open $Kind archives" }
  $members = @(& $tarExe.Source -tzf $Archive | Where-Object { (($_ -split '[\\/]')[-1]) -ieq $Bin -and $_ -notmatch $unsafe -and $_ -notmatch '^([A-Za-z]:|[\\/])' })
  if ($members.Count -ne 1) { throw "expected exactly one $Bin in the archive, found $($members.Count)" }
  # bsdtar treats a member argument as a pattern: refuse wildcard characters instead of matching extra entries.
  if ($members[0] -match '[\*\?\[\]]') { throw "archive member name '$($members[0])' contains wildcard characters (refused)" }
  $tmp = Join-Path $WorkDir ('x-' + [guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path $tmp -Force | Out-Null
  try {
    & $tarExe.Source -xzf $Archive -C $tmp -- $members[0]
    if ($LASTEXITCODE -ne 0) { throw "tar could not extract $($members[0])" }
    $ext = Get-Item -LiteralPath (Join-Path $tmp $members[0]) -Force
    if ($ext.PSIsContainer -or ($ext.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "$Bin in the archive is not a regular file" }
    Copy-Item -LiteralPath $ext.FullName -Destination $OutFile -Force
  } finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
}

# Runs one plan; returns $true only when the installer itself reported success.
function Invoke-InstallPlan($plan) {
  switch ($plan.kind) {
    'psmodule' {
      $p = @{ Name = $plan.module; Scope = 'CurrentUser'; Repository = 'PSGallery'; ErrorAction = 'Stop' }   # no -AllowClobber
      # -Force suppresses the untrusted-repository prompt, so it is only used for a pinned version.
      if ($plan.version) { $p['RequiredVersion'] = $plan.version; $p['Force'] = $true }
      else {
        # Unpinned: never answer the "untrusted repository" prompt on the operator's behalf. There is no console
        # in a one-click install, so stop with clear guidance instead of hanging on an invisible prompt.
        $repo = Get-PSRepository -Name PSGallery -ErrorAction SilentlyContinue
        if (-not $repo -or $repo.InstallationPolicy -ne 'Trusted') {
          throw "PowerShell Gallery is not a trusted repository on this PC, so Install-Module would ask for confirmation. Run it yourself in PowerShell: Install-Module -Name $($plan.module) -Scope CurrentUser -Repository PSGallery"
        }
      }
      Install-Module @p
      return $true
    }
    'release' {
      # Download into a fresh private folder, then hash and extract through ONE handle opened with
      # FileShare.Read: nothing can replace or rewrite the archive between the SHA-256 check and the extraction.
      $dl = Join-Path ([IO.Path]::GetTempPath()) ('axoltek-dl-' + [guid]::NewGuid().ToString('N'))
      New-Item -ItemType Directory -Path $dl -Force | Out-Null
      try {
        $arch = Join-Path $dl (Split-Path $plan.dest -Leaf)
        Write-Host "    downloading $($plan.url)" -ForegroundColor Gray
        Invoke-WebRequest -Uri $plan.url -OutFile $arch -UseBasicParsing -ErrorAction Stop
        $fs = [IO.File]::Open($arch, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        try {
          $hasher = [Security.Cryptography.SHA256]::Create()
          try { $got = (-join ($hasher.ComputeHash($fs) | ForEach-Object { $_.ToString('x2') })) } finally { $hasher.Dispose() }
          if ($got -ne $plan.sha256) {
            throw "SHA-256 mismatch for $($plan.url) (expected $($plan.sha256), got $got); file deleted, nothing extracted."
          }
          Write-Host "    SHA-256 verified ($got)" -ForegroundColor Gray
          $binDir = Join-Path $ToolsHome 'bin'
          if (-not (Test-Path $binDir)) { New-Item -ItemType Directory -Path $binDir -Force | Out-Null }
          $outFile = Join-Path $dl $plan.bin       # our name, never a path taken from the archive
          Expand-ReleaseBinary -Archive $arch -Kind $plan.archive -Bin $plan.bin -OutFile $outFile -WorkDir $dl -Stream $fs
        } finally { $fs.Dispose() }
        Copy-Item -LiteralPath $outFile -Destination (Join-Path $binDir $plan.bin) -Force
        Write-Host "    extracted $($plan.bin) to $binDir (not executed)" -ForegroundColor Gray
      } finally { Remove-Item -LiteralPath $dl -Recurse -Force -ErrorAction SilentlyContinue }
      return $true
    }
    'installer' {
      # Publisher's signed setup program: verify the pinned SHA-256 and the Authenticode signer on ONE handle that
      # stays open (FileShare.Read) until the installer exits, then open the installer window for the user.
      $dl = Join-Path ([IO.Path]::GetTempPath()) ('axoltek-dl-' + [guid]::NewGuid().ToString('N'))
      New-Item -ItemType Directory -Path $dl -Force | Out-Null
      try {
        $exe = Join-Path $dl $plan.file
        Write-Host "    downloading $($plan.url)" -ForegroundColor Gray
        Invoke-WebRequest -Uri $plan.url -OutFile $exe -UseBasicParsing -ErrorAction Stop
        $fs = [IO.File]::Open($exe, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        try {
          $hasher = [Security.Cryptography.SHA256]::Create()
          try { $got = (-join ($hasher.ComputeHash($fs) | ForEach-Object { $_.ToString('x2') })) } finally { $hasher.Dispose() }
          if ($got -ne $plan.sha256) { throw "SHA-256 mismatch for $($plan.url) (expected $($plan.sha256), got $got); nothing was run." }
          Write-Host "    SHA-256 verified ($got)" -ForegroundColor Gray
          $sig = Get-AuthenticodeSignature -LiteralPath $exe
          $cn = if ($sig.SignerCertificate) { $sig.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) } else { '' }
          if ("$($sig.Status)" -ne 'Valid' -or $cn -ne $plan.signer) {
            throw "the installer's Authenticode signature is not valid for '$($plan.signer)' (status $($sig.Status), signer '$cn'); nothing was run."
          }
          Write-Host "    signature verified ($cn)" -ForegroundColor Gray
          Write-Host "    opening the publisher's installer: follow its window and approve the Windows permission prompt (UAC)" -ForegroundColor Yellow
          try {
            $p = Start-Process -FilePath $exe -PassThru -ErrorAction Stop
          } catch {
            $e = $_.Exception; $native = 0
            while ($e) { if ($e -is [ComponentModel.Win32Exception]) { $native = $e.NativeErrorCode; break }; $e = $e.InnerException }
            if ($native -eq 1223 -or "$($_.Exception.Message)" -match 'cancel') { $script:installerCode = 1223; throw "the Windows permission prompt (UAC) was cancelled; nothing was installed." }
            throw
          }
          $null = $p.Handle          # keep the process handle so the exit code stays readable
          $p.WaitForExit()
          $rc = $p.ExitCode
        } finally { $fs.Dispose() }
        if ($rc -eq 1) { $script:installerCode = 1223; throw "the installer window was cancelled; nothing was installed." }   # NSIS: cancelled by the user
        if ($rc -ne 0) { $script:installerCode = $rc; throw "the installer exited with code $rc" }
        Write-Host "    the publisher's installer finished" -ForegroundColor Gray
      } finally { Remove-Item -LiteralPath $dl -Recurse -Force -ErrorAction SilentlyContinue }
      return $true
    }
    'download' {
      $dir = Split-Path $plan.dest -Parent
      if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
      Invoke-WebRequest -Uri $plan.url -OutFile $plan.dest -UseBasicParsing -ErrorAction Stop
      $got = (Get-FileHash -LiteralPath $plan.dest -Algorithm SHA256).Hash.ToLower()
      if ($got -ne $plan.sha256) {
        Remove-Item -LiteralPath $plan.dest -Force -ErrorAction SilentlyContinue
        throw "SHA-256 mismatch for $($plan.url) (expected $($plan.sha256), got $got); file deleted."
      }
      Write-Host "    verified and saved to $($plan.dest) (not executed)" -ForegroundColor Gray
      return $true
    }
    default {
      if ($plan.mgr -eq 'git') {
        $dest = $plan.args[-1]
        if (Test-Path $dest) { throw "$dest already exists; remove it or update it manually." }
        if (-not (Test-Path $ToolsHome)) { New-Item -ItemType Directory -Path $ToolsHome -Force | Out-Null }
      }
      $global:LASTEXITCODE = 0
      & $plan.exe @($plan.args)
      $rc = $LASTEXITCODE
      # winget: "already installed" / "no applicable upgrade" are not failures
      if ($plan.mgr -eq 'winget' -and $rc -in @(-1978335189, -1978335135)) { Write-Host "    already installed" -ForegroundColor Gray; return $true }
      if ($rc -ne 0) { $script:installerCode = $rc; throw "$($plan.exe) exited with code $rc" }
      if ($plan.mgr -eq 'git') {
        # The tag is only a name: the clone must be exactly the reviewed commit, or it is deleted (fail closed).
        $global:LASTEXITCODE = 0
        $got = "$(& git -C $dest rev-parse --verify -q 'HEAD^{commit}' 2>$null)".Trim()
        if ($got -cne $plan.commit) {
          Remove-Item -LiteralPath $dest -Recurse -Force -ErrorAction SilentlyContinue
          throw "the clone is commit '$got', not the pinned $($plan.commit); it was deleted."
        }
        Write-Host "    verified: HEAD is the pinned commit $($plan.commit)" -ForegroundColor Gray
      }
      return $true
    }
  }
}

# -Tool installs exactly one tool by id (one-click install from the GUI); otherwise filter by category.
if ($toolFilter) {
  $selected = $manifest.tools | Where-Object { "$($_.id)".ToLower() -eq $toolFilterId }
  if (-not $selected) { Write-Host "No tool with id '$toolFilter' in tools.json." -ForegroundColor Red; exit 1 }
} else {
  $selected = $manifest.tools | Where-Object { $allCats -or ($wanted -contains $_.category) }
}

if ($List) {
  Write-Host "Tools" ($(if ($allCats) {"(all)"} else {"in: $($wanted -join ', ')"})) -ForegroundColor Cyan
  $selected | Sort-Object category, id | ForEach-Object {
    Write-Host ("  [{0,-11}] {1,-28} {2,-8} {3}" -f $_.category, $_.name, $_.cost, $_.purpose)
  }
  Write-Host "`nCommercial / reference only (never auto-installed):" -ForegroundColor DarkYellow
  $manifest.commercial_reference_only | ForEach-Object { Write-Host ("  {0} - {1}" -f $_.name, $_.note) }
  return
}

Write-Host "WARNING: install only tools you are authorized to run on this machine." -ForegroundColor Yellow
Write-Host ("Mode: {0}" -f ($(if ($DryRun) {"DRY RUN (no changes)"} else {"INSTALL"}))) -ForegroundColor Yellow
Write-Host ""

$done=@(); $skipped=@(); $manual=@(); $failed=@()
$script:installerCode = 0
$resultStatus = ''; $resultReason = ''
foreach ($pkg in @($selected | Sort-Object -Property category, id)) {
  if ($pkg.cost -ne "free") { $manual += "$($pkg.name) [$($pkg.cost)] - see $($pkg.url)"; continue }
  $plan = Resolve-Install $pkg
  $noteObj = if ($pkg.install.windows) { $pkg.install.windows.PSObject.Properties["note"] } else { $null }
  if (-not $plan) {
    $note = if ($noteObj) { $noteObj.Value } else { "no Windows package method; see $($pkg.url)" }
    $manual += "$($pkg.name) - $note"
    $resultStatus = 'manual'; $resultReason = "$note"
    continue
  }
  if ($plan.kind -eq 'needs_manager') {
    Write-Host ("x {0}  {1}" -f $pkg.name, $plan.display) -ForegroundColor DarkYellow
    $manual += "$($pkg.name) - $($plan.display); see $($pkg.url)"
    $resultStatus = 'needs_manager'; $resultReason = $plan.display
    continue
  }
  if ($plan.kind -eq 'refused') {
    Write-Host ("x {0}  refused: {1}" -f $pkg.name, $plan.display) -ForegroundColor DarkYellow
    $manual += "$($pkg.name) - not auto-installed ($($plan.display)); see $($pkg.url)"
    $resultStatus = 'refused'; $resultReason = $plan.display
    continue
  }
  Write-Host ("-> {0}  ({1})" -f $pkg.name, $plan.mgr) -ForegroundColor Green
  Write-Host ("    {0}" -f $plan.display) -ForegroundColor Gray
  if ($DryRun) { $skipped += $pkg.name; continue }
  try { if (Invoke-InstallPlan $plan) { $done += $pkg.name } }
  catch { Write-Host ("    FAILED: {0}" -f $_.Exception.Message) -ForegroundColor Red; $failed += $pkg.name; $manual += "$($pkg.name) - install failed, do manually: $($pkg.url)"; $resultReason = $_.Exception.Message }
}

Write-Host "`n===== Summary =====" -ForegroundColor Cyan
if ($done)    { Write-Host ("Installed ({0}): {1}" -f $done.Count, ($done -join ', ')) -ForegroundColor Green }
if ($failed)  { Write-Host ("FAILED ({0}): {1}" -f $failed.Count, ($failed -join ', ')) -ForegroundColor Red }
if ($skipped) { Write-Host ("Would install ({0}): {1}" -f $skipped.Count, ($skipped -join ', ')) -ForegroundColor Gray }
if ($manual)  { Write-Host "Manual / guidance:" -ForegroundColor DarkYellow; $manual | ForEach-Object { Write-Host "  - $_" } }
Write-Host "`nTip: no winget/scoop/choco? Install one first (scoop.sh or chocolatey.org), then re-run." -ForegroundColor DarkGray
# A failed install must not look like success to a caller (easy-run checks this), and an explicit 0 stops
# a winget 'already installed' code (-1978335189) left in $LASTEXITCODE from being read as a failure.
if ($toolFilter) {
  # One-click mode: one machine-readable result line, and never exit 0 when nothing was installed.
  $status = if ($failed) { 'failed' } elseif ($done) { 'installed' } elseif ($skipped) { 'dryrun' } elseif ($resultStatus) { $resultStatus } else { 'manual' }
  $code = switch ($status) { 'installed' { 0 } 'dryrun' { 0 } 'failed' { 1 } 'refused' { 3 } default { 2 } }
  $reasonOut = ("$resultReason" -replace '[\x00-\x1f]', ' ')
  if ($reasonOut.Length -gt 400) { $reasonOut = $reasonOut.Substring(0, 400) }
  Write-Output ('AXOLTEK_RESULT ' + (@{ status = $status; reason = $reasonOut; tool = $toolFilterId; installerCode = [int64]$script:installerCode } | ConvertTo-Json -Compress))
  exit $code
}
if ($failed) { exit 1 } else { exit 0 }
