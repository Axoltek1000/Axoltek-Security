# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
<#
.SYNOPSIS
  Build the Windows native installer (.exe) for the Axoltek platform (roadmap #3).

.DESCRIPTION
  Produces a self-contained Windows installer that needs NO pre-installed Python:
    1. Downloads the official Windows embeddable Python (pinned version + SHA-256) into a staging tree.
    2. Enables site-packages in the embeddable runtime and pip-installs runtime-requirements.txt
       (the GUI/report deps only - no pytest).
    3. Stages the platform files the GUI needs at run time (tools/, scopes/, data/ without the NVD feed cache,
       examples/sample-engagement, docs/) next to the runtime.
    4. Compiles windows/axoltek.iss with Inno Setup (iscc) into dist/Axoltek-Setup-<version>.exe.

  Run on Windows with Inno Setup 6 installed (iscc on PATH). Internet access is needed for step 1-2.
  Nothing here is pushed or published; it only produces a local installer artifact.

.PARAMETER PythonVersion   Embeddable Python version to bundle (REQUIRED). Use the newest patch release of a
                            branch that python.org still ships Windows embeddable builds for (3.13 or later;
                            3.12 is source-only security releases now). Older than MinPythonVersion is refused.
.PARAMETER SignCommand      Authenticode sign command for Inno Setup, with $f for the file, e.g.
                            'signtool sign /fd sha256 /tr http://timestamp.example /td sha256 /a $f'. The
                            installer AND its uninstaller are signed (SignedUninstaller=yes).
.PARAMETER AllowUnsigned    Build without -SignCommand (local test builds only; do not distribute).
.PARAMETER PythonSha256     SHA-256 of the embeddable zip (REQUIRED - verify from python.org; fail closed).
.PARAMETER GetPipUrl        get-pip.py URL (default: the bootstrap.pypa.io copy). Pin it to a specific copy you reviewed.
.PARAMETER GetPipSha256     SHA-256 of that get-pip.py (REQUIRED - fail closed, like the Python zip; SC-07).
.PARAMETER SkipPublicExport Stage from the working tree instead of the leak-gated public export (NOT for
                            distribution builds; SC-08).
.PARAMETER Version          Product/installer version string (default: the VERSION file; the build refuses without it).
.PARAMETER OutDir           Output directory for the installer (default: <repo>/dist).
#>
[CmdletBinding()]
param(
  [string]$PythonVersion = "",
  [string]$PythonSha256  = "",
  [string]$Version       = "",
  [string]$OutDir        = "",
  [string]$GetPipUrl     = "https://bootstrap.pypa.io/get-pip.py",
  [string]$GetPipSha256  = "",
  [switch]$SkipPublicExport,
  [string]$SignCommand   = "",
  [switch]$AllowUnsigned
)
# P3 (OWASP A06): never default to an outdated runtime. The floor is raised with each release.
$MinPythonVersion = [version]"3.13.0"
$ErrorActionPreference = "Stop"
$pkgDir  = $PSScriptRoot
$repo    = (Resolve-Path (Join-Path $pkgDir "..\..")).Path
$stage   = Join-Path $pkgDir "build\stage"
$pyDir   = Join-Path $stage "python"
if (-not $Version) {
  $vf = Join-Path $repo "VERSION"
  # VERSION is the single product version (tests check it equals axoltek.__version__); never guess one.
  if (-not (Test-Path -LiteralPath $vf)) { throw "VERSION file not found at $vf (refusing to build with a guessed version)." }
  $Version = (Get-Content -LiteralPath $vf -Raw).Trim()
  if (-not $Version) { throw "VERSION file is empty (refusing)." }
}
if (-not $OutDir) { $OutDir = Join-Path $repo "dist" }
if ($PythonVersion -notmatch '^\d+\.\d+\.\d+$') {
  throw "Pass -PythonVersion X.Y.Z (the newest security patch of a branch with Windows embeddable builds, >= $MinPythonVersion)."
}
if ([version]$PythonVersion -lt $MinPythonVersion) {
  throw "Python $PythonVersion is older than the release floor $MinPythonVersion (outdated stdlib security fixes). Refusing."
}
if (-not $SignCommand -and -not $AllowUnsigned) {
  throw "Pass -SignCommand (Authenticode signing of the elevated installer) or -AllowUnsigned for a local test build."
}
if (-not $PythonSha256) {
  throw "Pass -PythonSha256 (the SHA-256 of the python-$PythonVersion-embed-amd64.zip from python.org). Fail closed: we never run an unverified runtime."
}
if (-not $GetPipSha256) {
  throw "Pass -GetPipSha256 (the SHA-256 of the get-pip.py you reviewed at $GetPipUrl). Fail closed: we never run an unverified installer (SC-07)."
}

Write-Host "[1/4] Fetching embeddable Python $PythonVersion ..." -ForegroundColor Cyan
Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $pyDir -Force | Out-Null
$zip = Join-Path $stage "python-embed.zip"
$url = "https://www.python.org/ftp/python/$PythonVersion/python-$PythonVersion-embed-amd64.zip"
Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing
$got = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
if ($got -ne $PythonSha256.ToLower()) { throw "Python zip SHA-256 mismatch: expected $PythonSha256, got $got (refusing)." }
Expand-Archive $zip -DestinationPath $pyDir -Force

Write-Host "[2/4] Enabling site-packages + installing runtime deps ..." -ForegroundColor Cyan
# Uncomment 'import site' in the embeddable ._pth so pip-installed packages are importable.
Get-ChildItem $pyDir -Filter "python*._pth" | ForEach-Object {
  (Get-Content $_.FullName) -replace '^\s*#\s*import site', 'import site' | Set-Content $_.FullName
}
$getpip = Join-Path $stage "get-pip.py"
Invoke-WebRequest -Uri $GetPipUrl -OutFile $getpip -UseBasicParsing
$gotPip = (Get-FileHash $getpip -Algorithm SHA256).Hash.ToLower()
if ($gotPip -ne $GetPipSha256.ToLower()) { throw "get-pip.py SHA-256 mismatch: expected $GetPipSha256, got $gotPip (refusing)." }
& (Join-Path $pyDir "python.exe") $getpip --no-warn-script-location
if ($LASTEXITCODE -ne 0) { throw "get-pip.py failed (exit $LASTEXITCODE)" }
# SC-07: every runtime dependency (including transitive ones) is hash-locked; wheels only, no sdist builds.
& (Join-Path $pyDir "python.exe") -m pip install --no-warn-script-location --require-hashes --only-binary=:all: -r (Join-Path $pkgDir "runtime-requirements.txt")
if ($LASTEXITCODE -ne 0) { throw "hash-locked dependency install failed (exit $LASTEXITCODE)" }

Write-Host "[3/4] Staging platform files ..." -ForegroundColor Cyan
# SC-08: stage from the leak-gated public export (same exclusions + scanner as the GitHub release), never
# from the raw working tree, so internal docs, ignored agent state and local runs cannot ship.
$src = $repo
if (-not $SkipPublicExport) {
  $src = Join-Path $stage "public-export"
  & (Join-Path $repo "tools\Export-PublicRelease.ps1") -Destination $src -Force
  if (-not (Test-Path -LiteralPath (Join-Path $src "tools"))) { throw "public export failed; refusing to build from the working tree" }
} else {
  Write-Warning "-SkipPublicExport: staging from the working tree (local test builds only; do not distribute)."
}
$app = Join-Path $stage "app"
New-Item -ItemType Directory -Path $app -Force | Out-Null
foreach ($item in @("tools", "scopes", "docs")) {
  if (Test-Path -LiteralPath (Join-Path $src $item)) { Copy-Item (Join-Path $src $item) (Join-Path $app $item) -Recurse -Force }
}
# Data: every catalogue, policy and schema under data/ (model policy, remediation commands, controls,
# guard, alerting, intel seeds...). The heavy NVD feed (data/intel-cache/nvd/) and the runtime-only
# vulnerability-content caches (msrc/, osv/, eol/, advisories/: third-party data, never redistributed) are left out;
# the operator syncs them.
if (Test-Path -LiteralPath (Join-Path $src "data")) {
  Copy-Item (Join-Path $src "data") (Join-Path $app "data") -Recurse -Force
  foreach ($runtimeCache in @("nvd", "msrc", "osv", "eol", "advisories")) {
    $cacheDir = Join-Path $app (Join-Path "data\intel-cache" $runtimeCache)
    if (Test-Path -LiteralPath $cacheDir) { Remove-Item -LiteralPath $cacheDir -Recurse -Force }
  }
}
if (Test-Path -LiteralPath (Join-Path $src "examples")) { Copy-Item (Join-Path $src "examples") (Join-Path $app "examples") -Recurse -Force }
# Legal files (LICENSE, NOTICE, DISCLAIMER.md, THIRD-PARTY-NOTICES.md, TRADEMARKS.md,
# CLA.md, SECURITY.md, SUPPORT.md and LICENSES/, plus the bundled CPython's and every wheel's own licence
# files in LICENSES/third-party/ (THIRD-PARTY-NOTICES.md section 2).
& (Join-Path $pyDir "python.exe") (Join-Path $pkgDir "collect_licenses.py") --src $src --app $app `
  --site-packages (Join-Path $pyDir "Lib\site-packages") --python-home $pyDir
if ($LASTEXITCODE -ne 0) { throw "staging the legal files failed (exit $LASTEXITCODE); refusing to build an installer without them" }
# Drop dev-only cruft from the staged tree.
Get-ChildItem $app -Recurse -Directory -Include "__pycache__", "tests", ".pytest_cache" -ErrorAction SilentlyContinue |
  Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

Write-Host "[4/4] Compiling installer with Inno Setup ..." -ForegroundColor Cyan
$iscc = (Get-Command iscc -ErrorAction SilentlyContinue)
if (-not $iscc) { throw "Inno Setup 'iscc' not found on PATH. Install Inno Setup 6 (jrsoftware.org) and retry." }
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$isccArgs = @("/DMyAppVersion=$Version", "/DStageDir=$stage", "/DOutputDir=$OutDir")
if ($SignCommand) {
  $isccArgs += @("/Saxoltek=$SignCommand", "/DSignToolName=axoltek")
} else {
  Write-Warning "UNSIGNED installer (-AllowUnsigned): local testing only, do not distribute."
}
& $iscc.Source @isccArgs (Join-Path $pkgDir "windows\axoltek.iss")
if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed (exit $LASTEXITCODE)" }
$exe = Join-Path $OutDir "Axoltek-Setup-$Version.exe"
# P3 (SSDF PS.2.1): publish checksums + the bundled runtime version (SBOM input) next to the installer.
$sum = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLower()
Set-Content -LiteralPath (Join-Path $OutDir "SHA256SUMS-windows.txt") -Value "$sum  Axoltek-Setup-$Version.exe" -Encoding ascii
@{ component = "CPython embeddable runtime"; version = $PythonVersion; sha256 = $PythonSha256.ToLower();
   signed = [bool]$SignCommand } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $OutDir "bundled-runtime-windows.json") -Encoding utf8
Write-Host "Done. Installer in $OutDir (Axoltek-Setup-$Version.exe), SHA256SUMS-windows.txt written." -ForegroundColor Green
