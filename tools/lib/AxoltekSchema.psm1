# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
<#
.SYNOPSIS
  Small JSON-Schema checker for the Axoltek scope and findings schemas (Milestone 3 Wave E,
  docs/dev/MILESTONE3-WAVE-DE-CONTRACT.md 3.7). PowerShell 5.1 compatible, ASCII only.

.DESCRIPTION
  Supports exactly the keywords data/scope.schema.json and data/findings.schema.json use:
  type, properties, required, additionalProperties, items, enum, const, pattern, minimum, maximum,
  minItems, maxItems, minLength, maxLength, uniqueItems, format (date-time only), $schema, $id, title,
  description. A schema with any other keyword is refused: the result is one issue with Code
  'schema_unsupported' (fail closed, so a future schema change can never silently stop being enforced).

  Issues are objects {Path, Code}: Path is a JSON pointer ("" = the whole document), Code is one of
  type, required, additional, enum, pattern, range, length, items, format, const, unique. They match
  the Python checker tools/axoltek/schema_check.py (a parity test runs the same corpus through both).
  Values of the document are never copied into an issue.
#>

Set-StrictMode -Version 2.0

$script:Supported = @('type', 'properties', 'required', 'additionalProperties', 'items', 'enum', 'const', 'pattern',
  'minimum', 'maximum', 'minItems', 'maxItems', 'minLength', 'maxLength', 'uniqueItems', 'format', '$schema', '$id',
  'title', 'description')
$script:DateTimeRx = '^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(\.\d+)?([Zz]|([+-])(\d{2}):(\d{2}))$'

function Test-AxIsObject($v) {
  if ($null -eq $v) { return $false }
  if ($v -is [System.Collections.IDictionary]) { return $true }
  return ($v.GetType().FullName -eq 'System.Management.Automation.PSCustomObject')
}

function Test-AxIsArray($v) {
  if ($null -eq $v) { return $false }
  if ($v -is [string]) { return $false }
  if (Test-AxIsObject $v) { return $false }
  return ($v -is [System.Collections.IList])
}

function Test-AxIsNumber($v) {
  if ($null -eq $v -or $v -is [bool]) { return $false }
  return ($v -is [int] -or $v -is [long] -or $v -is [double] -or $v -is [decimal] -or $v -is [single] -or
    $v -is [int16] -or $v -is [byte] -or $v -is [sbyte] -or $v -is [uint16] -or $v -is [uint32] -or
    $v -is [uint64] -or $v -is [System.Numerics.BigInteger])
}

function Test-AxIsString($v) {
  # pwsh 7.0-7.4 ConvertFrom-Json turns ISO date strings into [datetime]; they were strings in the file.
  return ($v -is [string] -or $v -is [datetime] -or $v -is [datetimeoffset])
}

function Get-AxProps($obj) {
  if ($obj -is [System.Collections.IDictionary]) { return @($obj.Keys | ForEach-Object { [string]$_ }) }
  return @($obj.PSObject.Properties | ForEach-Object { $_.Name })
}

function Get-AxProp($obj, [string]$name) {
  if ($obj -is [System.Collections.IDictionary]) { return , $obj[$name] }
  $p = $obj.PSObject.Properties[$name]
  if ($null -eq $p) { return $null }
  return , $p.Value
}

function Test-AxHasProp($obj, [string]$name) {
  if ($obj -is [System.Collections.IDictionary]) { return $obj.Contains($name) }
  foreach ($p in $obj.PSObject.Properties) { if ($p.Name -ceq $name) { return $true } }
  return $false
}

function Test-AxType($v, [string]$t) {
  switch ($t) {
    'null' { return ($null -eq $v) }
    'boolean' { return ($v -is [bool]) }
    'string' { return (Test-AxIsString $v) }
    'object' { return (Test-AxIsObject $v) }
    'array' { return (Test-AxIsArray $v) }
    'number' { return (Test-AxIsNumber $v) }
    'integer' {
      if (-not (Test-AxIsNumber $v)) { return $false }
      if ($v -is [double] -or $v -is [single] -or $v -is [decimal]) { return ([math]::Floor([double]$v) -eq [double]$v) }
      return $true
    }
  }
  return $false
}

function ConvertTo-AxCanon($v) {
  # A canonical text of a JSON value (for enum / const / uniqueItems); 1 and 1.0 compare equal, true and 1 do not.
  if ($null -eq $v) { return 'null' }
  if ($v -is [bool]) { if ($v) { return 'true' } else { return 'false' } }
  if (Test-AxIsNumber $v) { return 'n:' + ([double]$v).ToString('R', [Globalization.CultureInfo]::InvariantCulture) }
  if ($v -is [datetime]) { return 's:' + $v.ToString('o', [Globalization.CultureInfo]::InvariantCulture) }
  if ($v -is [datetimeoffset]) { return 's:' + $v.ToString('o', [Globalization.CultureInfo]::InvariantCulture) }
  if ($v -is [string]) { return 's:' + ($v -replace '\\', '\\\\' -replace '"', '\"') }
  if (Test-AxIsObject $v) {
    $names = @(Get-AxProps $v)
    [Array]::Sort($names, [StringComparer]::Ordinal)
    $parts = @()
    foreach ($n in $names) { $parts += ('"' + ($n -replace '\\', '\\\\' -replace '"', '\"') + '":' + (ConvertTo-AxCanon (Get-AxProp $v $n))) }
    return '{' + ($parts -join ',') + '}'
  }
  if (Test-AxIsArray $v) {
    $parts = @()
    foreach ($x in $v) { $parts += (ConvertTo-AxCanon $x) }
    return '[' + ($parts -join ',') + ']'
  }
  return 's:' + [string]$v
}

function New-AxSet { return , (New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)) }

function Get-AxCodePoints([string]$s) {
  $n = 0
  foreach ($ch in $s.ToCharArray()) { if (-not [char]::IsLowSurrogate($ch)) { $n++ } }
  return $n
}

function Test-AxDateTime($v) {
  if ($v -is [datetime] -or $v -is [datetimeoffset]) { return $true }
  $m = [regex]::Match([string]$v, $script:DateTimeRx)
  if (-not $m.Success) { return $false }
  try {
    $null = New-Object DateTime ([int]$m.Groups[1].Value), ([int]$m.Groups[2].Value), ([int]$m.Groups[3].Value), ([int]$m.Groups[4].Value), ([int]$m.Groups[5].Value), ([int]$m.Groups[6].Value)
  } catch { return $false }
  if ($m.Groups[9].Success -and $m.Groups[9].Value) {
    if ([int]$m.Groups[10].Value -gt 23 -or [int]$m.Groups[11].Value -gt 59) { return $false }
  }
  return $true
}

function Get-AxUnsupported($schema, [string]$where) {
  if ($schema -is [bool]) { return $null }
  if (-not (Test-AxIsObject $schema)) { if ($where) { return $where } else { return '/' } }
  foreach ($k in (Get-AxProps $schema)) {
    if ($script:Supported -cnotcontains $k) { return "$where/$k" }
    $val = Get-AxProp $schema $k
    if ($k -ceq 'properties') {
      if (-not (Test-AxIsObject $val)) { return "$where/properties" }
      foreach ($pn in (Get-AxProps $val)) {
        $bad = Get-AxUnsupported (Get-AxProp $val $pn) "$where/properties/$pn"
        if ($bad) { return $bad }
      }
    } elseif (($k -ceq 'items' -or $k -ceq 'additionalProperties') -and -not ($val -is [bool])) {
      $bad = Get-AxUnsupported $val "$where/$k"
      if ($bad) { return $bad }
    } elseif ($k -ceq 'format' -and [string]$val -cne 'date-time') {
      return "$where/format"
    }
  }
  return $null
}

function ConvertTo-AxPointerPart([string]$s) { return ($s -replace '~', '~0' -replace '/', '~1') }

function Add-AxIssue($list, [string]$path, [string]$code) {
  [void]$list.Add([pscustomobject]@{ Path = $path; Code = $code })
}

function Test-AxNode($v, $schema, [string]$path, $out) {
  if ($schema -is [bool]) { if (-not $schema) { Add-AxIssue $out $path 'type' }; return }
  $has = New-AxSet
  foreach ($k in (Get-AxProps $schema)) { $has[$k] = $true }

  if ($has.ContainsKey('type')) {
    $types = Get-AxProp $schema 'type'
    $ok = $false
    foreach ($t in $types) { if (Test-AxType $v ([string]$t)) { $ok = $true; break } }
    if (-not $ok) { Add-AxIssue $out $path 'type' }
  }
  if ($has.ContainsKey('enum')) {
    $c = ConvertTo-AxCanon $v
    $hit = $false
    $enumVals = Get-AxProp $schema 'enum'
    foreach ($e in $enumVals) { if ((ConvertTo-AxCanon $e) -ceq $c) { $hit = $true; break } }
    if (-not $hit) { Add-AxIssue $out $path 'enum' }
  }
  if ($has.ContainsKey('const')) {
    if ((ConvertTo-AxCanon (Get-AxProp $schema 'const')) -cne (ConvertTo-AxCanon $v)) { Add-AxIssue $out $path 'const' }
  }
  if (Test-AxIsString $v) {
    $sv = $null
    if ($v -is [string]) { $sv = $v }
    if ($null -ne $sv) {
      if ($has.ContainsKey('pattern') -and -not [regex]::IsMatch($sv, [string](Get-AxProp $schema 'pattern'))) { Add-AxIssue $out $path 'pattern' }
      $len = Get-AxCodePoints $sv
      if ($has.ContainsKey('minLength') -and $len -lt [double](Get-AxProp $schema 'minLength')) { Add-AxIssue $out $path 'length' }
      if ($has.ContainsKey('maxLength') -and $len -gt [double](Get-AxProp $schema 'maxLength')) { Add-AxIssue $out $path 'length' }
    }
    if ($has.ContainsKey('format') -and -not (Test-AxDateTime $v)) { Add-AxIssue $out $path 'format' }
  }
  if (Test-AxIsNumber $v) {
    if ($has.ContainsKey('minimum') -and [double]$v -lt [double](Get-AxProp $schema 'minimum')) { Add-AxIssue $out $path 'range' }
    if ($has.ContainsKey('maximum') -and [double]$v -gt [double](Get-AxProp $schema 'maximum')) { Add-AxIssue $out $path 'range' }
  }
  if (Test-AxIsArray $v) {
    $n = @($v).Count
    if ($has.ContainsKey('minItems') -and $n -lt [double](Get-AxProp $schema 'minItems')) { Add-AxIssue $out $path 'items' }
    if ($has.ContainsKey('maxItems') -and $n -gt [double](Get-AxProp $schema 'maxItems')) { Add-AxIssue $out $path 'items' }
    if ($has.ContainsKey('uniqueItems') -and (Get-AxProp $schema 'uniqueItems') -eq $true) {
      $seen = New-AxSet
      $dup = $false
      foreach ($x in $v) { $c = ConvertTo-AxCanon $x; if ($seen.ContainsKey($c)) { $dup = $true; break }; $seen[$c] = $true }
      if ($dup) { Add-AxIssue $out $path 'unique' }
    }
    if ($has.ContainsKey('items')) {
      $isch = Get-AxProp $schema 'items'
      $i = 0
      foreach ($x in $v) { Test-AxNode $x $isch "$path/$i" $out; $i++ }
    }
  }
  if (Test-AxIsObject $v) {
    $names = @(Get-AxProps $v)
    if ($has.ContainsKey('required')) {
      $reqVals = Get-AxProp $schema 'required'
      foreach ($r in $reqVals) { if (-not (Test-AxHasProp $v ([string]$r))) { Add-AxIssue $out $path 'required' } }
    }
    $props = $null
    if ($has.ContainsKey('properties')) { $props = Get-AxProp $schema 'properties' }
    $known = New-AxSet
    if ($null -ne $props) { foreach ($pn in (Get-AxProps $props)) { $known[$pn] = $true } }
    foreach ($nm in $names) {
      $child = Get-AxProp $v $nm
      $cpath = $path + '/' + (ConvertTo-AxPointerPart $nm)
      if ($known.ContainsKey($nm)) {
        Test-AxNode $child (Get-AxProp $props $nm) $cpath $out
      } elseif ($has.ContainsKey('additionalProperties')) {
        $ap = Get-AxProp $schema 'additionalProperties'
        if ($ap -is [bool]) {
          if (-not $ap) { Add-AxIssue $out $path 'additional' }
        } else {
          Test-AxNode $child $ap $cpath $out
        }
      }
    }
  }
}

function Test-AxoltekJsonSchema {
  <#
  .SYNOPSIS
    Validate a parsed JSON document against a parsed schema. Writes issue objects {Path, Code} to the pipeline
    (unique, sorted). A schema with an unsupported keyword returns one issue with Code 'schema_unsupported'.
  #>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory = $true)][AllowNull()][AllowEmptyString()][AllowEmptyCollection()][object]$Document,
    [Parameter(Mandatory = $true)][object]$Schema
  )
  $bad = Get-AxUnsupported $Schema ''
  if ($bad) { return [pscustomobject]@{ Path = ''; Code = 'schema_unsupported' } }
  $out = New-Object System.Collections.ArrayList
  Test-AxNode $Document $Schema '' $out
  $seen = New-AxSet
  $uniq = @()
  foreach ($i in $out) {
    $k = $i.Path + [char]0 + $i.Code
    if (-not $seen.ContainsKey($k)) { $seen[$k] = $true; $uniq += $i }
  }
  $sorted = @($uniq | Sort-Object -Property @{ Expression = { $_.Path }; Ascending = $true }, @{ Expression = { $_.Code }; Ascending = $true })
  # Emit the issues one by one: callers wrap the call in @(...), so no issue means an empty array.
  foreach ($s in $sorted) { $s }
}

function ConvertFrom-AxoltekJson {
  <#
  .SYNOPSIS
    Parse JSON text keeping date strings as strings where this PowerShell allows it (7.5+ -DateKind String;
    5.1 never converts; 7.0-7.4 convert, and the checker then treats the [datetime] as the string it was).
  #>
  [CmdletBinding()]
  param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
  $cmd = Get-Command ConvertFrom-Json
  $a = @{}
  if ($cmd.Parameters.ContainsKey('DateKind')) { $a['DateKind'] = 'String' }
  if ($cmd.Parameters.ContainsKey('NoEnumerate')) { $a['NoEnumerate'] = $true }
  return , ($Text | ConvertFrom-Json @a)
}

Export-ModuleMember -Function Test-AxoltekJsonSchema, ConvertFrom-AxoltekJson
