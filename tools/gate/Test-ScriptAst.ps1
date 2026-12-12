# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
#Requires -Version 7
<#
.SYNOPSIS
  PowerShell 7 Static AST Allowlist Validator for AI Discovery Scripts (Phase P4).

.DESCRIPTION
  Design notes:
    - Parses candidate PowerShell scripts into an Abstract Syntax Tree (AST)
      using System.Management.Automation.Language.Parser before execution.
    - Enforces an allowlist of safe language constructs and cmdlets.
    - Unconditionally blocks .NET type literals, reflection, dynamic invocation,
      in-memory compilation (Add-Type), external writes, and raw networking.
    - Emits structured JSON validation reports.

.PARAMETER ScriptPath
  Path to the PowerShell script file to validate.

.PARAMETER ScriptContent
  PowerShell script content string to validate.

.OUTPUTS
  JSON object:
    {
      "valid": bool,
      "violations": [
        { "rule": str, "message": str, "line": int, "column": int, "text": str }
      ]
    }
#>

[CmdletBinding()]
param(
  [string]$ScriptPath = "",
  [string]$ScriptContent = ""
)

$ErrorActionPreference = "Stop"

if (-not $ScriptContent -and $ScriptPath) {
  if (-not (Test-Path -LiteralPath $ScriptPath)) {
    $errObj = [ordered]@{
      valid = $false
      violations = @(
        [ordered]@{
          rule = "FILE_NOT_FOUND"
          message = "Script file not found: $ScriptPath"
          line = 0
          column = 0
          text = ""
        }
      )
    }
    $errObj | ConvertTo-Json -Depth 5 -Compress
    exit 0
  }
  $ScriptContent = [IO.File]::ReadAllText($ScriptPath, [System.Text.Encoding]::UTF8)
}

if (-not $ScriptContent) {
  # Try reading from pipeline/stdin
  if ($PSBoundParameters.Count -eq 0) {
    $stdin = [Console]::In.ReadToEnd()
    if ($stdin) { $ScriptContent = $stdin }
  }
}

if (-not $ScriptContent) {
  $errObj = [ordered]@{
    valid = $false
    violations = @(
      [ordered]@{
        rule = "EMPTY_SCRIPT"
        message = "Script content is empty."
        line = 0
        column = 0
        text = ""
      }
    )
  }
  $errObj | ConvertTo-Json -Depth 5 -Compress
  exit 0
}

# Parse script into AST
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput($ScriptContent, [ref]$tokens, [ref]$parseErrors)

$violations = [System.Collections.Generic.List[PSCustomObject]]::new()

# 1. Syntax / parse errors
if ($parseErrors -and $parseErrors.Count -gt 0) {
  foreach ($pe in $parseErrors) {
    $violations.Add([PSCustomObject]@{
      rule = "SYNTAX_ERROR"
      message = $pe.Message
      line = $pe.Extent.StartLineNumber
      column = $pe.Extent.StartColumnNumber
      text = $pe.Extent.Text
    })
  }
}

# Allowlisted primitive / safe types
$allowedTypeNames = [System.Collections.Generic.HashSet[string]]::new(
  [System.StringComparer]::OrdinalIgnoreCase
)
@(
  'int', 'int32', 'int64', 'long', 'string', 'bool', 'boolean',
  'double', 'float', 'decimal', 'byte', 'hashtable', 'array',
  'psobject', 'pscustomobject', 'object', 'void', 'switch',
  'timespan', 'datetime', 'regex', 'char', 'single', 'uint32', 'uint64'
) | ForEach-Object { [void]$allowedTypeNames.Add($_) }

# Allowlisted cmdlets and functions
$allowedCommands = [System.Collections.Generic.HashSet[string]]::new(
  [System.StringComparer]::OrdinalIgnoreCase
)
@(
  # ProbeLibrary primitives
  'Invoke-GuardedProbe', 'Read-EngagementAsset', 'Write-ScriptEvidence',
  # Core safe manipulation cmdlets
  'Get-Content', 'gc', 'cat',
  'Select-String', 'sls',
  'ConvertFrom-Json', 'ConvertTo-Json',
  'Measure-Object', 'measure',
  'Where-Object', 'where', '?',
  'Select-Object', 'select',
  'Sort-Object', 'sort',
  'Group-Object', 'group',
  'ForEach-Object', 'foreach', '%',
  'Format-Table', 'ft',
  'Format-List', 'fl',
  'Write-Output', 'echo', 'write',
  'Write-Host', 'Write-Verbose', 'Write-Warning', 'Write-Debug',
  'Get-Date', 'Get-Random',
  'New-Object',
  'Out-Null', 'Out-String',
  'Join-String',
  'Test-Path', 'Split-Path'
) | ForEach-Object { [void]$allowedCommands.Add($_) }

# Dangerous reflection / execution method names on instance objects
$forbiddenMemberNames = [System.Collections.Generic.HashSet[string]]::new(
  [System.StringComparer]::OrdinalIgnoreCase
)
@(
  'GetType', 'Invoke', 'GetMethod', 'GetMethods', 'GetProperty', 'GetProperties',
  'CreateInstance', 'GetField', 'GetFields', 'GetConstructor', 'InvokeMember',
  'CreateDelegate', 'GetCustomAttributes', 'InvokeReturnAsIs', 'InvokeWithContext', 'GetNewClosure',
  'InvokeScript', 'InvokeCommand', 'NewScriptBlock'
) | ForEach-Object { [void]$forbiddenMemberNames.Add($_) }

# Find all nodes in the AST
$allNodes = $ast.FindAll({ $true }, $true)

foreach ($node in $allNodes) {
  # Rule AST-01-DOTNET-TYPE: Type literals and constraints
  if ($node -is [System.Management.Automation.Language.TypeExpressionAst] -or
      $node -is [System.Management.Automation.Language.TypeConstraintAst]) {
    $typeName = $node.TypeName.Name
    if (-not $typeName) { $typeName = $node.TypeName.FullName }
    
    # Strip array brackets e.g. string[] -> string
    $cleanType = $typeName -replace '\[\]$', ''
    # Check if generic list e.g. System.Collections.Generic.List`1[string]
    $isAllowed = $false
    if ($allowedTypeNames.Contains($cleanType)) {
      $isAllowed = $true
    } elseif ($cleanType -match '^(System\.Collections\.Generic\.)?List\[([a-zA-Z0-9]+)\]$') {
      $inner = $Matches[2]
      if ($allowedTypeNames.Contains($inner)) { $isAllowed = $true }
    } elseif ($cleanType -match '^(System\.Collections\.Generic\.)?Dictionary\[([a-zA-Z0-9]+),([a-zA-Z0-9]+)\]$') {
      if ($allowedTypeNames.Contains($Matches[2]) -and $allowedTypeNames.Contains($Matches[3])) {
        $isAllowed = $true
      }
    }

    if (-not $isAllowed) {
      $violations.Add([PSCustomObject]@{
        rule = "AST-01-DOTNET-TYPE"
        message = "Forbidden .NET type reference: '[$typeName]'. Only safe primitives and collection types are allowed."
        line = $node.Extent.StartLineNumber
        column = $node.Extent.StartColumnNumber
        text = $node.Extent.Text
      })
    }
  }

  # Rule AST-02-MEMBER-INVOKE: Member invocation on forbidden members or static types
  if ($node -is [System.Management.Automation.Language.MemberExpressionAst] -or
      $node -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) {
    if ($node.Static) {
      $violations.Add([PSCustomObject]@{
        rule = "AST-02-MEMBER-INVOKE"
        message = "Static method or property invocation is forbidden: '$($node.Extent.Text)'."
        line = $node.Extent.StartLineNumber
        column = $node.Extent.StartColumnNumber
        text = $node.Extent.Text
      })
    } else {
      $memberName = ""
      if ($node.Member -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
        $memberName = $node.Member.Value
      }
      if ($memberName -and $forbiddenMemberNames.Contains($memberName)) {
        $violations.Add([PSCustomObject]@{
          rule = "AST-02-MEMBER-INVOKE"
          message = "Invocation of reflection or runtime method '$memberName' is forbidden."
          line = $node.Extent.StartLineNumber
          column = $node.Extent.StartColumnNumber
          text = $node.Extent.Text
        })
      }
    }
  }

  # Command invocations
  if ($node -is [System.Management.Automation.Language.CommandAst]) {
    # Rule AST-08-DOT-SOURCE: Dot sourcing
    if ($node.InvocationOperator -eq [System.Management.Automation.Language.TokenKind]::Dot) {
      $violations.Add([PSCustomObject]@{
        rule = "AST-08-DOT-SOURCE"
        message = "Dot-sourcing external scripts is forbidden: '$($node.Extent.Text)'."
        line = $node.Extent.StartLineNumber
        column = $node.Extent.StartColumnNumber
        text = $node.Extent.Text
      })
    }

    $cmdName = $node.GetCommandName()

    # Rule AST-03-DYNAMIC-INVOKE: Dynamic command execution (& $var or & ('a'+'b'))
    if (-not $cmdName -and $node.InvocationOperator -eq [System.Management.Automation.Language.TokenKind]::Ampersand) {
      $violations.Add([PSCustomObject]@{
        rule = "AST-03-DYNAMIC-INVOKE"
        message = "Dynamic command invocation operator '&' with non-constant command is forbidden."
        line = $node.Extent.StartLineNumber
        column = $node.Extent.StartColumnNumber
        text = $node.Extent.Text
      })
    }

    if ($cmdName) {
      # Specific checks on cmdName
      if ($cmdName -in @('Invoke-Expression', 'iex')) {
        $violations.Add([PSCustomObject]@{
          rule = "AST-03-DYNAMIC-INVOKE"
          message = "Command '$cmdName' is forbidden (arbitrary code execution)."
          line = $node.Extent.StartLineNumber
          column = $node.Extent.StartColumnNumber
          text = $node.Extent.Text
        })
      }
      elseif ($cmdName -in @('Add-Type')) {
        $violations.Add([PSCustomObject]@{
          rule = "AST-04-CODE-COMPILATION"
          message = "Command '$cmdName' is forbidden (in-memory C#/C++ compilation)."
          line = $node.Extent.StartLineNumber
          column = $node.Extent.StartColumnNumber
          text = $node.Extent.Text
        })
      }
      elseif ($cmdName -in @('Invoke-WebRequest', 'iwr', 'curl', 'wget', 'Invoke-RestMethod', 'irm', 'Test-NetConnection', 'tnc', 'Resolve-DnsName', 'Start-BitsTransfer')) {
        $violations.Add([PSCustomObject]@{
          rule = "AST-06-RAW-NETWORKING"
          message = "Direct networking cmdlet '$cmdName' is forbidden. All target communication must route through 'Invoke-GuardedProbe'."
          line = $node.Extent.StartLineNumber
          column = $node.Extent.StartColumnNumber
          text = $node.Extent.Text
        })
      }
      elseif ($cmdName -in @('Start-Process', 'saps', 'start', 'Invoke-Item', 'ii', 'cmd', 'cmd.exe', 'powershell', 'powershell.exe', 'pwsh', 'pwsh.exe', 'wscript', 'cscript', 'bash', 'sh')) {
        $violations.Add([PSCustomObject]@{
          rule = "AST-07-PROCESS-EXEC"
          message = "External process creation via '$cmdName' is forbidden."
          line = $node.Extent.StartLineNumber
          column = $node.Extent.StartColumnNumber
          text = $node.Extent.Text
        })
      }
      elseif ($cmdName -in @('Set-ExecutionPolicy', 'Set-ItemProperty', 'sp', 'Remove-ItemProperty', 'rp', 'New-Service', 'Set-Service', 'Stop-Service', 'Restart-Service')) {
        $violations.Add([PSCustomObject]@{
          rule = "AST-09-FORBIDDEN-CMDLET"
          message = "System modification cmdlet '$cmdName' is forbidden."
          line = $node.Extent.StartLineNumber
          column = $node.Extent.StartColumnNumber
          text = $node.Extent.Text
        })
      }
      elseif ($cmdName -in @('Set-Content', 'sc', 'Out-File', 'Add-Content', 'ac', 'Export-Csv', 'Export-Clixml')) {
        # Check if targeting outside or dangerous files
        $violations.Add([PSCustomObject]@{
          rule = "AST-05-EXTERNAL-WRITE"
          message = "Direct file writing cmdlet '$cmdName' is forbidden. Use 'Write-ScriptEvidence' to record evidence."
          line = $node.Extent.StartLineNumber
          column = $node.Extent.StartColumnNumber
          text = $node.Extent.Text
        })
      }
      elseif ($cmdName -eq 'New-Object') {
        # Check -TypeName argument
        $typeNameArg = ""
        $elements = $node.CommandElements
        for ($i = 1; $i -lt $elements.Count; $i++) {
          $elText = $elements[$i].Extent.Text
          if ($elText -eq '-TypeName' -and ($i + 1) -lt $elements.Count) {
            $typeNameArg = $elements[$i + 1].Extent.Text.Trim("'`"")
            break
          } elseif (-not $elText.StartsWith('-') -and -not $typeNameArg) {
            $typeNameArg = $elText.Trim("'`"")
          }
        }
        if ($typeNameArg -and -not ($typeNameArg -in @('PSCustomObject', 'psobject'))) {
          $violations.Add([PSCustomObject]@{
            rule = "AST-01-DOTNET-TYPE"
            message = "New-Object with .NET type '$typeNameArg' is forbidden. Only PSCustomObject is permitted."
            line = $node.Extent.StartLineNumber
            column = $node.Extent.StartColumnNumber
            text = $node.Extent.Text
          })
        }
      }
      elseif (-not $allowedCommands.Contains($cmdName)) {
        $violations.Add([PSCustomObject]@{
          rule = "AST-10-UNAPPROVED-COMMAND"
          message = "Command '$cmdName' is not in the approved discovery script allowlist."
          line = $node.Extent.StartLineNumber
          column = $node.Extent.StartColumnNumber
          text = $node.Extent.Text
        })
      }
    }
  }

  # Rule AST-05: Check string literals for control filenames or path traversal
  if ($node -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
    $strVal = $node.Value
    if ($strVal -match 'scope\.json|approvals\.json|operator\.key|t2-policy\.json|policy-usage\.json|hitl-decisions\.jsonl|hitl-queue\.jsonl|cosign\.json|ai-decisions\.jsonl|ai-config\.json|presence\.json') {
      # Check if used in command or assignment
      $violations.Add([PSCustomObject]@{
        rule = "AST-05-CONTROL-FILE-ACCESS"
        message = "Direct reference to control file in string literal is forbidden: '$strVal'."
        line = $node.Extent.StartLineNumber
        column = $node.Extent.StartColumnNumber
        text = $node.Extent.Text
      })
    }
  }
}

$isValid = ($violations.Count -eq 0)

$report = [ordered]@{
  valid = $isValid
  violations = @($violations)
}

$report | ConvertTo-Json -Depth 5

