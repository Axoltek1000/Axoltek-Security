# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
<#
.SYNOPSIS
  Compute the argsSha256 that binds a Tier-2/3 approval to one exact argument vector (AI-3, row 6).

.DESCRIPTION
  approvals.json entries may carry "argsSha256". When present, Invoke-SafeScan.ps1 and
  invoke-safescan.sh refuse a run whose ToolArgs hash differently. Canonical form (identical to
  tools/axoltek/guard/args_hash.py and the bash guard): each argument as UTF-8 followed by one NUL
  byte, concatenated in order, SHA-256, lower-case hex. Hash the arguments exactly as the caller
  passes them to the guard (before the guard adds its own rate caps, -etags, -ni or output paths).

  With -AsApprovalFields the script prints the JSON fields to paste into the approval entry
  (taskId, tool, target, argsSha256 and, if given, engagementId). It never writes approvals.json:
  recording an approval stays a human action (run-engagement.ps1 -ApproveTask or the GUI).

.EXAMPLE
  pwsh tools/runner/Get-ArgsSha256.ps1 -ToolArgs '-tags','cve','-jsonl'
.EXAMPLE
  pwsh tools/runner/Get-ArgsSha256.ps1 -ToolArgs '-dast' -TaskId T2-NUCLEI-X -Tool nuclei -Target http://10.0.0.5 -AsApprovalFields
#>
[CmdletBinding()]
param(
  [string[]]$ToolArgs = @(),
  [string]$TaskId = '',
  [string]$Tool = '',
  [string]$Target = '',
  [string]$EngagementId = '',
  [switch]$AsApprovalFields
)
$ErrorActionPreference = 'Stop'

function Get-ArgsSha256Hex([string[]]$argv) {
  $enc = New-Object System.Text.UTF8Encoding($false)
  $ms = New-Object System.IO.MemoryStream
  foreach ($a in @($argv)) {
    $s = "$a"
    if ($s.Contains([string][char]0)) { throw "arguments cannot contain NUL" }
    $b = $enc.GetBytes($s)
    $ms.Write($b, 0, $b.Length)
    $ms.WriteByte(0)
  }
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try { return (($sha.ComputeHash($ms.ToArray()) | ForEach-Object { $_.ToString('x2') }) -join '') }
  finally { $sha.Dispose(); $ms.Dispose() }
}

$hash = Get-ArgsSha256Hex $ToolArgs
if ($AsApprovalFields) {
  $o = [ordered]@{ taskId = $TaskId; tool = $Tool; target = $Target; argsSha256 = $hash }
  if ($EngagementId) { $o.engagementId = $EngagementId }
  ConvertTo-Json -InputObject $o
} else {
  $hash
}
