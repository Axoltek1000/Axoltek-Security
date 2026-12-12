# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
#Requires -Version 7
<#
.SYNOPSIS
  Wave 0 script gate: runs the AST allowlist (tools/gate/Test-ScriptAst.ps1) and adds the
  literal probe-argument rule (AST-11-PROBE-ARGS), in one PowerShell process.

.DESCRIPTION
  Every Invoke-GuardedProbe call must:
    - use named parameters only (no positional values, no splatting, no "-Name:value" form,
      no abbreviated parameter names);
    - give -ProbeType as a literal from the ProbeLibrary set;
    - give -Port as a literal whole number 1-65535;
    - give -Target either as a literal string or exactly as $AxoltekArgs.Target, the value the
      sandbox runner loads from a validated JSON argument file. Targets are never pasted into
      the script text by the agent.
  When -AllowedTargetsJson is given, every literal -Target must be one of those values.
  Assigning to $AxoltekArgs is forbidden.

  AST-12-CONSTRUCT (an allowlist, not a denylist): only a short list of plain string/collection
  methods may be called; computed member names, .psobject and friends, drive variables such as
  ${function:...}, $ExecutionContext/$Host, ForEach-Object/Where-Object with anything but an in-place
  script block, Get-Content of a computed path, and any other mention of Invoke-GuardedProbe or
  $AxoltekArgs (than a direct command call / a plain .Target or .Port read) are refused.

  The output also lists the literal probes ("probes": [{probeType, port, target}]) so the risk class
  is derived from the syntax tree and the broker can be bound to exactly these probes.

  Output is one compact JSON object: { "valid": bool, "violations": [ {rule,message,line,column,text} ] }.
  Any internal problem produces valid=false (the gate fails closed).
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$ScriptPath,
  [Parameter(Mandatory = $true)][string]$BaseValidator,
  [string]$AllowedTargetsJson = ""
)

$ErrorActionPreference = 'Stop'

function Write-GateResult {
  param([bool]$Valid, $Violations, $Probes = @())
  $out = [ordered]@{ valid = $Valid; violations = @($Violations); probes = @($Probes) }
  $out | ConvertTo-Json -Depth 6 -Compress
}

function New-Violation {
  param([string]$Rule, [string]$Message, $Node)
  $line = 0; $col = 0; $text = ""
  if ($Node) {
    $line = $Node.Extent.StartLineNumber
    $col = $Node.Extent.StartColumnNumber
    $text = $Node.Extent.Text
  }
  [PSCustomObject]@{ rule = $Rule; message = $Message; line = $line; column = $col; text = $text }
}

try {
  if (-not (Test-Path -LiteralPath $BaseValidator)) {
    Write-GateResult $false @(New-Violation 'AST-00-GATE-UNAVAILABLE' 'The script checker is missing, so the script is refused.' $null)
    exit 0
  }
  if (-not (Test-Path -LiteralPath $ScriptPath)) {
    Write-GateResult $false @(New-Violation 'AST-00-GATE-ERROR' 'The script to check could not be found.' $null)
    exit 0
  }

  # 1. Base AST allowlist.
  $baseText = (& $BaseValidator -ScriptPath $ScriptPath | Out-String)
  $base = $baseText | ConvertFrom-Json
  if ($null -eq $base -or $null -eq $base.valid) {
    Write-GateResult $false @(New-Violation 'AST-00-GATE-ERROR' 'The script checker returned no verdict, so the script is refused.' $null)
    exit 0
  }
  $violations = [System.Collections.Generic.List[object]]::new()
  foreach ($v in @($base.violations)) { if ($null -ne $v) { $violations.Add($v) } }

  # 2. Literal probe-argument rule.
  $content = [IO.File]::ReadAllText($ScriptPath, [System.Text.Encoding]::UTF8)
  $tokens = $null; $perr = $null
  $ast = [System.Management.Automation.Language.Parser]::ParseInput($content, [ref]$tokens, [ref]$perr)

  $allowedTargets = $null
  if ($AllowedTargetsJson) {
    $allowedTargets = @($AllowedTargetsJson | ConvertFrom-Json) | ForEach-Object { [string]$_ }
  }

  $probeTypes = @('Banner', 'HTTP-GET', 'HTTP-HEAD', 'TLS-Cert', 'SMB-Negotiate')
  $knownParams = @('Target', 'Port', 'ProbeType', 'Payload', 'TimeoutMs')
  $rule = 'AST-11-PROBE-ARGS'

  $probes = [System.Collections.Generic.List[object]]::new()
  $probeNameElements = [System.Collections.Generic.HashSet[object]]::new()
  $commands = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)
  foreach ($cmd in $commands) {
    $name = $cmd.GetCommandName()
    if (-not $name -or $name -ne 'Invoke-GuardedProbe') { continue }
    [void]$probeNameElements.Add($cmd.CommandElements[0])
    $els = $cmd.CommandElements
    $seen = @{}
    for ($i = 1; $i -lt $els.Count; $i++) {
      $e = $els[$i]
      if ($e -is [System.Management.Automation.Language.VariableExpressionAst] -and $e.Splatted) {
        $violations.Add((New-Violation $rule 'Probe arguments must be written out, not splatted.' $e)); continue
      }
      if ($e -is [System.Management.Automation.Language.CommandParameterAst]) {
        $pname = $e.ParameterName
        $canon = $knownParams | Where-Object { $_ -eq $pname } | Select-Object -First 1
        if (-not $canon) {
          $violations.Add((New-Violation $rule "Unknown or shortened probe parameter '-$pname'. Use the full name." $e)); continue
        }
        if ($null -ne $e.Argument) {
          $violations.Add((New-Violation $rule "Write '-$canon value' (with a space), not '-${canon}:value'." $e)); continue
        }
        if (($i + 1) -ge $els.Count -or $els[$i + 1] -is [System.Management.Automation.Language.CommandParameterAst]) {
          $violations.Add((New-Violation $rule "Probe parameter '-$canon' has no value." $e)); continue
        }
        if ($seen.ContainsKey($canon)) {
          $violations.Add((New-Violation $rule "Probe parameter '-$canon' is given twice." $e))
        }
        $seen[$canon] = $els[$i + 1]
        $i++
        continue
      }
      $violations.Add((New-Violation $rule 'Probe arguments must be named (no positional values).' $e))
    }

    foreach ($req in @('ProbeType', 'Target', 'Port')) {
      if (-not $seen.ContainsKey($req)) {
        $violations.Add((New-Violation $rule "Invoke-GuardedProbe needs a literal -$req." $cmd))
      }
    }

    if ($seen.ContainsKey('ProbeType')) {
      $v = $seen['ProbeType']
      if (-not ($v -is [System.Management.Automation.Language.StringConstantExpressionAst]) -or -not ($probeTypes -contains $v.Value)) {
        $violations.Add((New-Violation $rule "-ProbeType must be one of: $($probeTypes -join ', '), written literally." $v))
      }
    }
    if ($seen.ContainsKey('Port')) {
      $v = $seen['Port']
      $okPort = ($v -is [System.Management.Automation.Language.ConstantExpressionAst]) -and
                -not ($v -is [System.Management.Automation.Language.StringConstantExpressionAst]) -and
                ($v.Value -is [int]) -and ($v.Value -ge 1) -and ($v.Value -le 65535)
      if (-not $okPort) {
        $violations.Add((New-Violation $rule '-Port must be a literal whole number from 1 to 65535.' $v))
      }
    }
    if ($seen.ContainsKey('Target')) {
      $v = $seen['Target']
      $okTarget = $false
      if ($v -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
        if ($null -eq $allowedTargets -or ($allowedTargets -contains $v.Value)) { $okTarget = $true }
        else {
          $violations.Add((New-Violation $rule "Target '$($v.Value)' is not in the validated argument file." $v)); $okTarget = $true
        }
      } elseif ($v -is [System.Management.Automation.Language.MemberExpressionAst] -and
                -not ($v -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) -and
                -not $v.Static -and
                $v.Expression -is [System.Management.Automation.Language.VariableExpressionAst] -and
                $v.Expression.VariablePath.UserPath -eq 'AxoltekArgs' -and
                $v.Member -is [System.Management.Automation.Language.StringConstantExpressionAst] -and
                $v.Member.Value -eq 'Target') {
        $okTarget = $true
      }
      if (-not $okTarget) {
        $violations.Add((New-Violation $rule '-Target must be a literal or exactly $AxoltekArgs.Target.' $v))
      }
    }
    foreach ($opt in @('Payload', 'TimeoutMs')) {
      if ($seen.ContainsKey($opt)) {
        $v = $seen[$opt]
        if (-not ($v -is [System.Management.Automation.Language.ConstantExpressionAst])) {
          $violations.Add((New-Violation $rule "-$opt must be a literal value." $v))
        }
      }
    }
    # The literal probe facts, for risk (from the syntax tree, never from raw text) and the broker binding.
    $pt = $null; $pp = $null; $tg = $null
    if ($seen.ContainsKey('ProbeType') -and $seen['ProbeType'] -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $pt = [string]$seen['ProbeType'].Value }
    if ($seen.ContainsKey('Port') -and $seen['Port'] -is [System.Management.Automation.Language.ConstantExpressionAst]) { $pp = $seen['Port'].Value }
    if ($seen.ContainsKey('Target')) {
      if ($seen['Target'] -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $tg = [string]$seen['Target'].Value } else { $tg = '$AxoltekArgs.Target' }
    }
    $probes.Add([ordered]@{ probeType = $pt; port = $pp; target = $tg })
  }

  # 2b. AST-12-CONSTRUCT: around the probe primitive only plain, harmless constructs are allowed.
  #     (An allowlist: anything that could call the probe another way, or change the argument
  #     object the runner provides, is refused.)
  $rule12 = 'AST-12-CONSTRUCT'
  $safeMethods = @('ToString', 'Trim', 'TrimStart', 'TrimEnd', 'ToLower', 'ToUpper', 'ToLowerInvariant',
                   'ToUpperInvariant', 'Split', 'Replace', 'Contains', 'StartsWith', 'EndsWith', 'Substring',
                   'IndexOf', 'LastIndexOf', 'PadLeft', 'PadRight', 'Equals', 'CompareTo', 'ContainsKey',
                   'ContainsValue')
  $metaMembers = @('psobject', 'psbase', 'psadapted', 'psextended', 'pstypenames')
  $forbiddenVars = @('ExecutionContext', 'Host', 'PSCmdlet', 'MyInvocation')
  $scriptBlockOnly = @('ForEach-Object', 'foreach', '%', 'Where-Object', 'where', '?')
  $scriptBlockParams = @('Process', 'Begin', 'End', 'FilterScript')
  $readCommands = @('Get-Content', 'gc', 'cat')
  foreach ($n in $ast.FindAll({ $true }, $true)) {
    if ($n -is [System.Management.Automation.Language.MemberExpressionAst]) {
      if (-not ($n.Member -is [System.Management.Automation.Language.StringConstantExpressionAst])) {
        $violations.Add((New-Violation $rule12 'Member names must be written out, not computed.' $n)); continue
      }
      $mname = [string]$n.Member.Value
      if ($metaMembers -contains $mname) {
        $violations.Add((New-Violation $rule12 "The member '$mname' is not allowed." $n)); continue
      }
      if ($n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and -not ($safeMethods -contains $mname)) {
        $violations.Add((New-Violation $rule12 "Calling the method '$mname' is not allowed." $n)); continue
      }
    }
    elseif ($n -is [System.Management.Automation.Language.VariableExpressionAst]) {
      $vp = $n.VariablePath
      if ($vp.IsDriveQualified) {
        $violations.Add((New-Violation $rule12 'Drive variables such as ${function:...} or ${variable:...} are not allowed.' $n)); continue
      }
      $uq = ([string]$vp.UserPath) -replace '^[^:]*:', ''
      if ($forbiddenVars -contains $uq) {
        $violations.Add((New-Violation $rule12 "The variable `$$uq is not allowed." $n)); continue
      }
      if ($uq -eq 'AxoltekArgs') {
        $par = $n.Parent
        $okUse = ($par -is [System.Management.Automation.Language.MemberExpressionAst]) -and
                 -not ($par -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) -and
                 -not $par.Static -and [object]::ReferenceEquals($par.Expression, $n) -and
                 ($par.Member -is [System.Management.Automation.Language.StringConstantExpressionAst]) -and
                 (@('Target', 'Port') -contains [string]$par.Member.Value) -and
                 -not $vp.IsGlobal -and -not $vp.IsScript -and -not $vp.IsPrivate
        if (-not $okUse) {
          $violations.Add((New-Violation $rule12 '$AxoltekArgs may only be read as $AxoltekArgs.Target or $AxoltekArgs.Port.' $n))
        }
      }
    }
    elseif ($n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or
            $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) {
      $sv = [string]$n.Value
      if ($sv -match '(?i)GuardedProbe' -and -not $probeNameElements.Contains($n)) {
        $violations.Add((New-Violation $rule12 'Invoke-GuardedProbe may only be called directly as a command.' $n)); continue
      }
      if ($sv -match '(?i)AxoltekArgs' -or $sv -match '(?i)(function|variable|alias)\s*:' -or $sv -match '(?i)(Variable|Function|Alias|Environment)::') {
        $violations.Add((New-Violation $rule12 'Text that points at PowerShell functions or variables is not allowed.' $n)); continue
      }
    }
    elseif ($n -is [System.Management.Automation.Language.CommandAst]) {
      $cn = $n.GetCommandName()
      if (-not $cn) { continue }
      if ($scriptBlockOnly -contains $cn) {
        $els = $n.CommandElements
        $isWhere = @('Where-Object', 'where', '?') -contains $cn
        for ($i = 1; $i -lt $els.Count; $i++) {
          $e = $els[$i]
          if ($e -is [System.Management.Automation.Language.CommandParameterAst]) {
            if ($scriptBlockParams -contains $e.ParameterName) {
              if ($null -ne $e.Argument -and -not ($e.Argument -is [System.Management.Automation.Language.ScriptBlockExpressionAst])) {
                $violations.Add((New-Violation $rule12 "-$($e.ParameterName) must be a script block written in place." $e))
              }
              continue
            }
            if ($isWhere) { continue }   # Where-Object Name -eq 'x' comparison form
            $violations.Add((New-Violation $rule12 "'$cn -$($e.ParameterName)' is not allowed; use a script block." $e)); continue
          }
          if ($e -is [System.Management.Automation.Language.ScriptBlockExpressionAst]) { continue }
          if ($isWhere -and $e -is [System.Management.Automation.Language.ConstantExpressionAst]) { continue }
          $violations.Add((New-Violation $rule12 "'$cn' takes only a script block written in place." $e))
        }
      }
      elseif ($readCommands -contains $cn) {
        foreach ($e in @($n.CommandElements | Select-Object -Skip 1)) {
          if ($e -is [System.Management.Automation.Language.CommandParameterAst]) { continue }
          if (-not ($e -is [System.Management.Automation.Language.StringConstantExpressionAst])) {
            $violations.Add((New-Violation $rule12 "'$cn' may only read a path written out literally." $e))
          }
        }
      }
    }
  }

  # 3. The runner-provided argument variable is read-only for scripts.
  $assigns = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true)
  foreach ($a in $assigns) {
    $left = $a.Left
    while ($left -is [System.Management.Automation.Language.ConvertExpressionAst] -or
           $left -is [System.Management.Automation.Language.AttributedExpressionAst]) { $left = $left.Child }
    $vars = @($left.FindAll({ param($n) $n -is [System.Management.Automation.Language.VariableExpressionAst] }, $true))
    if ($left -is [System.Management.Automation.Language.VariableExpressionAst]) { $vars += $left }
    foreach ($vv in $vars) {
      if ($vv.VariablePath.UserPath -match '(^|:)AxoltekArgs$') {
        $violations.Add((New-Violation $rule 'Scripts may not change $AxoltekArgs.' $a)); break
      }
    }
  }

  $isValid = ($base.valid -eq $true) -and ($violations.Count -eq 0)
  Write-GateResult $isValid $violations $probes
  exit 0
}
catch {
  Write-GateResult $false @(New-Violation 'AST-00-GATE-ERROR' "The script checker failed, so the script is refused." $null)
  exit 0
}
