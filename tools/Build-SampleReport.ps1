# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
<#
.SYNOPSIS
  Rebuild the public sample report from the fictional examples/sample-engagement folder.

.DESCRIPTION
  1. Renders the sample on a throwaway copy with a frozen clock and fixed example machine / account
     names (python -m axoltek.report.sample_build). Only these files are written back:
       examples/sample-engagement/report/posture-report.html, posture-report.md,
       remediation-report.html, report-model.json
     and docs/samples/axoltek-sample-posture-report.html (a copy of the posture report).
  2. Unless -SkipDocs: prints the report to docs/samples/axoltek-sample-posture-report.pdf (A4, light theme,
     backgrounds on) and takes preview screenshots with headless Chrome / Edge
     (tools/tests/render-sample-report.mjs), converts them to WebP with ffmpeg
     (docs/samples/sample-report-preview.webp and sample-report-preview-dark.webp) and replaces the
     PDF metadata with neutral values (PyMuPDF via uv).
  3. Privacy gate: every written file is scanned. Any IPv4 address outside 10.50.0.0/16, the RFC 5737
     documentation ranges, 127.0.0.0/8 and 169.254.169.254, or this computer's own machine / account
     name or home folder, fails the build.

  The real engagement/ folder is never read or written. Run tools/Export-PublicRelease.ps1 -AuditOnly
  afterwards as the final release gate.

.PARAMETER Now
  Frozen report clock (ISO 8601). Keep the default for a byte-identical rebuild.

.PARAMETER SkipDocs
  Only rebuild the report files (no PDF, screenshots or WebP).

.PARAMETER Python
  Python interpreter with the report packages (jinja2, jsonschema, cryptography). Default: python on PATH,
  else uv with tools/packaging/runtime-requirements.txt.

.EXAMPLE
  ./tools/Build-SampleReport.ps1
#>
param(
  [string]$Now = '2026-12-11T00:00:00+00:00',
  [switch]$SkipDocs,
  [string]$Python,
  [string]$Ffmpeg
)
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path $PSScriptRoot -Parent
$docsDir = Join-Path $repoRoot 'docs/samples'
$env:PYTHONPATH = Join-Path $repoRoot 'tools'
$env:PYTHONDONTWRITEBYTECODE = '1'

# ---- Python launcher (same rule as build-report.ps1: a Python whose report deps import, else uv)
$launcher = $null
$cands = @()
if ($Python) { $cands += $Python }
foreach ($c in @('python', 'python3', 'py')) { $g = Get-Command $c -ErrorAction SilentlyContinue; if ($g) { $cands += $g.Source } }
foreach ($c in $cands) {
  & $c -c "import jinja2, jsonschema, cryptography" 2>$null
  if ($LASTEXITCODE -eq 0) { $launcher = @($c); break }
}
if (-not $launcher) {
  if (-not (Get-Command uv -ErrorAction SilentlyContinue)) { throw 'Needs Python with jinja2, jsonschema and cryptography, or the uv launcher.' }
  $launcher = @('uv', 'run', '--no-project', '--with-requirements', (Join-Path $PSScriptRoot 'packaging/runtime-requirements.txt'), 'python')
}
function Invoke-Py([string[]]$PyArgs) {
  $exe = $launcher[0]; $pre = @(); if ($launcher.Count -gt 1) { $pre = $launcher[1..($launcher.Count - 1)] }
  & $exe @pre @PyArgs
  if ($LASTEXITCODE -ne 0) { throw "python $($PyArgs -join ' ') failed (exit $LASTEXITCODE)" }
}

Push-Location $repoRoot
try {
  Write-Host 'Building the sample report from examples/sample-engagement (fictional data)...' -ForegroundColor Cyan
  Invoke-Py @('-m', 'axoltek.report.sample_build', '--now', $Now, '--docs-dir', $docsDir)
  $written = @(
    'examples/sample-engagement/report/posture-report.html', 'examples/sample-engagement/report/posture-report.md',
    'examples/sample-engagement/report/remediation-report.html', 'examples/sample-engagement/report/report-model.json',
    'docs/samples/axoltek-sample-posture-report.html') | ForEach-Object { Join-Path $repoRoot $_ }

  if (-not $SkipDocs) {
    $node = Get-Command node -ErrorAction SilentlyContinue
    if (-not $node) { throw 'node (Node.js 22+) is needed for the PDF and screenshots; use -SkipDocs to skip them.' }
    if (-not $Ffmpeg) {
      $f = Get-Command ffmpeg -ErrorAction SilentlyContinue
      $Ffmpeg = if ($f) { $f.Source } elseif (Test-Path 'C:\ffmpeg\bin\ffmpeg.exe') { 'C:\ffmpeg\bin\ffmpeg.exe' } else { $null }
    }
    if (-not $Ffmpeg) { throw 'ffmpeg is needed for the WebP previews (or pass -Ffmpeg <path>); use -SkipDocs to skip them.' }
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("axoltek-sample-shots-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
      & $node.Source (Join-Path $PSScriptRoot 'tests/render-sample-report.mjs') --html (Join-Path $docsDir 'axoltek-sample-posture-report.html') --out-dir $tmp
      if ($LASTEXITCODE -ne 0) { throw "render-sample-report.mjs failed (exit $LASTEXITCODE)" }
      foreach ($pair in @(@('sample-report-preview.png', 'sample-report-preview.webp'), @('sample-report-preview-dark.png', 'sample-report-preview-dark.webp'))) {
        $dst = Join-Path $docsDir $pair[1]
        # -map_metadata -1: no metadata in the WebP; lossy quality 82 keeps text sharp at a small size.
        & $Ffmpeg -hide_banner -loglevel error -y -i (Join-Path $tmp $pair[0]) -map_metadata -1 -c:v libwebp -quality 82 -compression_level 6 $dst
        if ($LASTEXITCODE -ne 0) { throw "ffmpeg failed for $($pair[0])" }
        $written += $dst
      }
      $pdf = Join-Path $docsDir 'axoltek-sample-posture-report.pdf'
      Copy-Item -LiteralPath (Join-Path $tmp 'axoltek-sample-posture-report.pdf') -Destination $pdf -Force
      # Neutral PDF metadata (the browser writes its own creator string and the build time).
      if (-not (Get-Command uv -ErrorAction SilentlyContinue)) { throw 'uv is needed to clean the PDF metadata (PyMuPDF).' }
      # run_path in isolated mode: only the stdlib + PyMuPDF are needed, not the report packages.
      $runner = "import runpy, sys; sys.argv = ['sample_build', '--scrub-pdf', sys.argv[1]]; runpy.run_path(r'" + (Join-Path $PSScriptRoot 'axoltek/report/sample_build.py') + "', run_name='__main__')"
      & uv run --no-project --with 'pymupdf==2.2' python -I -c $runner $pdf
      if ($LASTEXITCODE -ne 0) { throw 'PDF metadata clean-up failed' }
      $written += $pdf
    } finally {
      Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
  }

  Write-Host 'Privacy scan of every written file...' -ForegroundColor Cyan
  if ($SkipDocs) {
    Invoke-Py (@('-m', 'axoltek.report.sample_build', '--scan') + $written)
  } else {
    # With PyMuPDF, so the PDF's decoded text layer and metadata are scanned too (not its compressed bytes).
    $scanRunner = "import runpy, sys; sys.argv = ['sample_build', '--scan'] + sys.argv[1:]; runpy.run_path(r'" + (Join-Path $PSScriptRoot 'axoltek/report/sample_build.py') + "', run_name='__main__')"
    & uv run --no-project --with 'pymupdf==2.2' python -I -c $scanRunner @written
    if ($LASTEXITCODE -ne 0) { throw 'Privacy scan found problems (see PRIVACY lines above); do not publish these files.' }
  }
  Write-Host 'Sample report rebuilt. Final gate: ./tools/Export-PublicRelease.ps1 -AuditOnly' -ForegroundColor Green
} finally {
  Pop-Location
}
