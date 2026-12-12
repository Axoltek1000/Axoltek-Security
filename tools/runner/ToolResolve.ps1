# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
# ToolResolve.ps1 - dot-sourced helper: resolve an assessment tool to the FULL PATH of the real binary.
#
# Why: several tools share a bare name with unrelated programs. A Python virtualenv's Scripts folder ships an
# 'httpx.exe' (the httpx HTTP-client CLI) that is not ProjectDiscovery httpx; a bare-name lookup runs
# whichever comes first on PATH. tools/tools.json entries with detect.identity
#   { "args": ["-version"], "match": "<regex>" }
# are therefore resolved here exactly as tools/gui_server.py detect_tool_info() does:
#   1. candidates, in order: ~/.axoltek-tools/bin (verified release installs), then every PATH folder;
#      on Windows only '<name>.exe' (a .bat/.cmd stub would run through cmd.exe), never the current folder;
#   2. each candidate is run once with ONLY the version flags from tools.json (no shell, stdin closed,
#      5 s timeout, killed on timeout) and accepted when its output matches the regex (case-insensitive,
#      multi-line, ANSI colour codes stripped);
#   3. results are cached for the session (path + size + timestamp).
# Callers invoke the returned full path, never the bare name.
#
# Why a resolved path instead of PREPENDING ~/.axoltek-tools/bin to PATH: that folder is user-writable. Put
# first on PATH it would let any same-named file dropped there shadow pwsh, python, git or nmap for this
# session and every child process (a previous review flagged user-writable PATH prefixes). Here it is only
# consulted for tools that carry an identity check, and even a binary from that folder must pass the check.
# Entries without detect.identity keep the plain Get-Command lookup (unchanged behaviour).

$script:AxoToolIdentityCache = @{}
$script:AxoToolsJsonCache = $null
$script:AxoToolResolveRoot = $PSScriptRoot

function Get-AxoToolsJsonEntry([string]$Name) {
  if ($null -eq $script:AxoToolsJsonCache) {
    $script:AxoToolsJsonCache = @()
    $p = Join-Path $PSScriptRoot '..\tools.json'
    if (-not (Test-Path -LiteralPath $p)) { $p = Join-Path $PSScriptRoot 'tools.json' }
    try { $script:AxoToolsJsonCache = @((Get-Content -LiteralPath $p -Raw -Encoding UTF8 | ConvertFrom-Json).tools) } catch { $script:AxoToolsJsonCache = @() }
  }
  $leaf = ([IO.Path]::GetFileName("$Name").ToLowerInvariant()) -replace '\.exe$', ''
  foreach ($t in $script:AxoToolsJsonCache) {
    if ("$($t.id)" -ceq $leaf) { return $t }
    if ($t.detect -and $t.detect.bin) { foreach ($b in @($t.detect.bin)) { if ("$b".ToLowerInvariant() -ceq $leaf) { return $t } } }
  }
  return $null
}

function Get-AxoToolIdentitySpec($Entry) {
  if (-not $Entry -or -not $Entry.detect -or -not $Entry.detect.identity) { return $null }
  $id = $Entry.detect.identity
  $argv = @($id.args | ForEach-Object { "$_" })
  if ($argv.Count -lt 1 -or $argv.Count -gt 3) { return $null }
  foreach ($a in $argv) { if ($a -cnotmatch '^-{1,2}[A-Za-z][A-Za-z-]{0,23}$') { return $null } }
  $pat = "$($id.match)"
  if ($pat.Length -lt 1 -or $pat.Length -gt 200) { return $null }
  try { $rx = [regex]::new($pat, [Text.RegularExpressions.RegexOptions]'IgnoreCase, Multiline') } catch { return $null }
  return [pscustomobject]@{ Args = $argv; Rx = $rx; Expect = "$($id.expect)" }
}

function Test-AxoToolIdentity([string]$Exe, $Spec) {
  try { $fi = Get-Item -LiteralPath $Exe -ErrorAction Stop } catch { return $false }
  $key = "{0}|{1}|{2}|{3}" -f $fi.FullName.ToLowerInvariant(), $fi.Length, $fi.LastWriteTimeUtc.Ticks, $Spec.Rx.ToString()
  if ($script:AxoToolIdentityCache.ContainsKey($key)) { return $script:AxoToolIdentityCache[$key] }
  $ok = $false
  $proc = $null
  $work = $null
  try {
    # A fresh folder of our own as the working directory, never the shared temp folder itself: some tools load
    # code relative to it (Nikto takes plugins from $PWD/plugins), and /tmp is writable by every user.
    $work = Join-Path ([IO.Path]::GetTempPath()) ('axoltek-id-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -ItemType Directory -Path $work -ErrorAction Stop)
    $psi = [Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $fi.FullName
    # Windows PowerShell 5.1 (.NET Framework) has no ArgumentList; the flags are validated '-name' tokens
    # (no spaces or quotes), so joining them is exact there.
    if ($psi.PSObject.Properties['ArgumentList']) { foreach ($a in $Spec.Args) { [void]$psi.ArgumentList.Add($a) } }
    else { $psi.Arguments = ($Spec.Args -join ' ') }
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.RedirectStandardInput = $true
    $psi.WorkingDirectory = $work
    if (-not $IsWindows -and $null -ne $IsWindows) { $psi.Environment['PWD'] = $work }
    foreach ($k in @('ANTHROPIC_API_KEY', 'GEMINI_API_KEY', 'GOOGLE_API_KEY', 'OPENAI_API_KEY')) { [void]$psi.Environment.Remove($k) }
    $proc = [Diagnostics.Process]::Start($psi)
    $proc.StandardInput.Close()
    $so = $proc.StandardOutput.ReadToEndAsync()
    $se = $proc.StandardError.ReadToEndAsync()
    if (-not $proc.WaitForExit(5000)) {
      try { $proc.Kill($true) } catch { try { $proc.Kill() } catch {} }
    } else {
      [void][Threading.Tasks.Task]::WaitAll(@($so, $se), 2000)
      $out = ("$($so.Result)`n$($se.Result)")
      if ($out.Length -gt 65536) { $out = $out.Substring(0, 65536) }
      $out = $out -replace "\x1b\[[0-9;?]*[A-Za-z]", ''
      $ok = $Spec.Rx.IsMatch($out)
    }
  } catch { $ok = $false } finally {
    if ($proc) { $proc.Dispose() }
    if ($work) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
  }
  $script:AxoToolIdentityCache[$key] = $ok
  return $ok
}

# Returns @{ Path = <full path or ''>; Impostor = <first same-named program that failed the check or ''>;
#            Expect = <what to install>; Checked = <$true when an identity check applied> }
function Resolve-AxoltekTool([string]$Name) {
  $res = [pscustomobject]@{ Path = ''; Impostor = ''; Expect = ''; Checked = $false }
  if (-not $Name) { return $res }
  $entry = Get-AxoToolsJsonEntry $Name
  $spec = Get-AxoToolIdentitySpec $entry
  if (-not $spec -or ($Name -match '[\\/]')) {
    $c = Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($c) { $res.Path = $c.Source }
    return $res
  }
  $res.Checked = $true
  $res.Expect = $spec.Expect
  $bins = @(if ($entry.detect.bin) { @($entry.detect.bin) } else { @("$($entry.id)") })
  $dirs = @((Join-Path (Join-Path $HOME '.axoltek-tools') 'bin')) + @($env:PATH -split [IO.Path]::PathSeparator)
  $seen = @{}
  foreach ($b in $bins) {
    $leaf = if ($IsWindows -or $env:OS -eq 'Windows_NT') { if ("$b" -match '\.exe$') { "$b" } else { "$b.exe" } } else { "$b" }
    foreach ($d in $dirs) {
      $d = "$d".Trim().Trim('"')
      if (-not $d -or -not [IO.Path]::IsPathRooted($d)) { continue }
      $cand = [IO.Path]::GetFullPath((Join-Path $d $leaf))
      $k = $cand.ToLowerInvariant()
      if ($seen.ContainsKey($k)) { continue }
      $seen[$k] = $true
      if (-not (Test-Path -LiteralPath $cand -PathType Leaf)) { continue }
      if (Test-AxoToolIdentity $cand $spec) { $res.Path = $cand; $res.Impostor = ''; return $res }
      if (-not $res.Impostor) { $res.Impostor = $cand }
    }
  }
  return $res
}

# $true when the real tool is available (identity-checked where tools.json defines it).
function Test-AxoltekTool([string]$Name) { return [bool](Resolve-AxoltekTool $Name).Path }
