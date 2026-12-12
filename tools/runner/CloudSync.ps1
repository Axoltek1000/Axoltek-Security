# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
<#
.SYNOPSIS
  Shared cloud-sync helpers (DOM-15), dot-sourced by run-engagement.ps1, easy-run.ps1,
  new-engagement.ps1 and check-prereqs.ps1.

.DESCRIPTION
  Mirrors axoltek/trust/cloud_sync.py (detect_cloud_provider): keep the two marker lists in step,
  otherwise the GUI could allow a run that the runner blocks (or the reverse).
  - Get-CloudSyncProvider <path>  -> provider name, or $null when the path is not in a synced folder
                                     (junctions/symlinks are resolved: the link and its target are both checked).
  - Get-LocalEngagementsRoot      -> the per-user, non-synced engagements folder the GUI also uses.
#>

# Junctions and symlinks are resolved, so C:\work\eng -> %OneDrive%\eng is still recognised as OneDrive. Both
# the path as given and its resolved target are checked; either one inside a synced folder is enough.
function Get-CloudSyncProvider([string]$Path) {
  if (-not $Path) { return $null }
  try { $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path) } catch { $full = $Path }
  $hit = Get-CloudSyncProviderFromText $full
  if ($hit) { return $hit }
  $resolved = Resolve-CloudSyncLinkPath $full
  if ($resolved -and $resolved -ne $full) { return (Get-CloudSyncProviderFromText $resolved) }
  return $null
}

# Walks the path from its root and replaces every existing junction/symlink component by its final target
# (bounded, so a link loop cannot hang the runner). Any error leaves the path as it was.
function Resolve-CloudSyncLinkPath([string]$Full) {
  try {
    $root = [IO.Path]::GetPathRoot($Full)
    if (-not $root) { return $Full }
    $cur = $root
    $hops = 0
    foreach ($seg in @($Full.Substring($root.Length) -split '[\\/]+' | Where-Object { $_ })) {
      $cur = Join-Path $cur $seg
      while ($hops -lt 40 -and (Test-Path -LiteralPath $cur)) {
        $it = Get-Item -LiteralPath $cur -Force -ErrorAction Stop
        if (-not $it.LinkType) { break }
        $hops++
        $target = $null
        if ($it.PSObject.Methods['ResolveLinkTarget']) {
          try { $r = $it.ResolveLinkTarget($true); if ($r) { $target = $r.FullName } } catch { $target = $null }
        }
        if (-not $target -and $it.Target) {
          $target = "$(@($it.Target)[0])" -replace '^\\\?\?\\', ''
          if (-not [IO.Path]::IsPathRooted($target)) { $target = Join-Path (Split-Path $cur -Parent) $target }
        }
        if (-not $target) { break }
        $cur = [IO.Path]::GetFullPath($target)
      }
    }
    return $cur
  } catch { return $Full }
}

function Get-CloudSyncProviderFromText([string]$full) {
  if (-not $full) { return $null }
  $norm = $full.ToLowerInvariant().TrimEnd('\', '/')

  # 1. Sync-client roots published in the environment (OneDrive Known Folder Move sets %OneDrive%).
  foreach ($pair in @(@('OneDrive', 'OneDrive'), @('OneDriveCommercial', 'OneDrive'), @('OneDriveConsumer', 'OneDrive'), @('Dropbox', 'Dropbox'))) {
    $r = [Environment]::GetEnvironmentVariable($pair[0])
    if ($r) {
      $rNorm = $r.ToLowerInvariant().TrimEnd('\', '/')
      if ($norm -eq $rNorm -or $norm.StartsWith($rNorm + '\') -or $norm.StartsWith($rNorm + '/')) { return $pair[1] }
    }
  }

  $parts = @(($full -split '[\\/]+') | Where-Object { $_ } | ForEach-Object { $_.Trim().ToLowerInvariant() })

  # 2. Box Drive's default: a "Box" folder directly in the user's home (a "box" folder elsewhere is not a sync client).
  $homeBox = (Join-Path $HOME 'Box').ToLowerInvariant()
  if ($norm -eq $homeBox -or $norm.StartsWith($homeBox + '\') -or $norm.StartsWith($homeBox + '/')) { return 'Box' }

  # 3. Google Drive for desktop: a virtual drive (G:) whose first folder is "My Drive".
  if ($full -match '^[A-Za-z]:' -and $parts.Count -ge 2 -and $parts[1] -in @('my drive', 'shared drives')) { return 'Google Drive' }

  # 4. macOS File Provider folders: ~/Library/CloudStorage/<Provider>-<account>.
  for ($i = 1; $i -lt $parts.Count - 1; $i++) {
    if ($parts[$i] -eq 'cloudstorage' -and $parts[$i - 1] -eq 'library') {
      $nxt = $parts[$i + 1]
      $map = [ordered]@{ 'onedrive' = 'OneDrive'; 'googledrive' = 'Google Drive'; 'dropbox' = 'Dropbox'; 'box' = 'Box';
                         'icloud' = 'iCloud Drive'; 'pcloud' = 'pCloud'; 'synologydrive' = 'Synology Drive' }
      foreach ($k in $map.Keys) { if ($nxt -eq $k -or $nxt.StartsWith("$k-")) { return $map[$k] } }
      return 'Cloud storage'
    }
  }

  # 5. Folder-name markers (exact, "<marker> - <org>" or "<marker>-<org>").
  $markers = [ordered]@{
    'onedrive' = 'OneDrive'; 'dropbox' = 'Dropbox'; 'google drive' = 'Google Drive'; 'googledrive' = 'Google Drive';
    'icloud drive' = 'iCloud Drive'; 'iclouddrive' = 'iCloud Drive'; 'mobile documents' = 'iCloud Drive';
    'box sync' = 'Box'; 'pcloud' = 'pCloud'; 'pcloud drive' = 'pCloud'; 'owncloud' = 'ownCloud'; 'nextcloud' = 'Nextcloud';
    'synologydrive' = 'Synology Drive'; 'synology drive' = 'Synology Drive'
  }
  foreach ($p in $parts) {
    foreach ($m in $markers.Keys) {
      if ($p -eq $m -or $p.StartsWith("$m -") -or $p.StartsWith("$m-")) { return $markers[$m] }
    }
  }
  return $null
}

function Get-LocalEngagementsRoot {
  # Same folder as gui_server.local_engagements_root(): never roams and is not moved by OneDrive.
  if ($IsWindows -or $env:OS -eq 'Windows_NT') {
    $base = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $HOME 'AppData\Local' }
    return (Join-Path (Join-Path $base 'Axoltek') 'engagements')
  }
  if ($IsMacOS) { return (Join-Path $HOME 'Library/Application Support/Axoltek/engagements') }
  $xdg = $env:XDG_DATA_HOME
  $base = if ($xdg -and [IO.Path]::IsPathRooted($xdg)) { $xdg } else { Join-Path $HOME '.local/share' }
  return (Join-Path (Join-Path $base 'axoltek') 'engagements')
}
