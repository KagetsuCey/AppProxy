[CmdletBinding()]
param(
    [switch]$Check
)

$ErrorActionPreference = "Stop"

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$SchemaPath = Join-Path $Root "src\protocol\shared_layout.json"
$CppOutPath = Join-Path $Root "src\native\AppProxy.Common\SharedLayout.g.h"
$CsOutPath = Join-Path $Root "src\AppProxy.Core\Services\SharedLayout.g.cs"

if (-not (Test-Path $SchemaPath)) {
    throw "Shared layout schema not found: $SchemaPath"
}

$schema = Get-Content -Path $SchemaPath -Raw -Encoding UTF8 | ConvertFrom-Json

function Parse-UInt64Value {
    param($Raw)
    if ($Raw -is [string]) {
        $s = $Raw.Trim()
        if ($s.StartsWith("0x", [System.StringComparison]::OrdinalIgnoreCase)) {
            return [System.Convert]::ToUInt64($s.Substring(2), 16)
        }
        return [System.Convert]::ToUInt64($s, 10)
    }
    return [System.Convert]::ToUInt64($Raw)
}

function Get-PrimitiveSize {
    param([string]$TypeName)
    switch ($TypeName) {
        "uint8"  { return 1 }
        "char"   { return 1 }
        "uint16" { return 2 }
        "uint32" { return 4 }
        "uint64" { return 8 }
        default  { throw "Unsupported primitive type '$TypeName' in shared_layout.json" }
    }
}

function Get-CppPrimitiveType {
    param([string]$TypeName)
    switch ($TypeName) {
        "uint8"  { return "uint8_t" }
        "char"   { return "char" }
        "uint16" { return "uint16_t" }
        "uint32" { return "uint32_t" }
        "uint64" { return "uint64_t" }
        default  { throw "Unsupported C++ primitive type '$TypeName'" }
    }
}

function Get-CsPrimitiveType {
    param([string]$TypeName)
    switch ($TypeName) {
        "uint8"  { return "byte" }
        "char"   { return "byte" }
        "uint16" { return "ushort" }
        "uint32" { return "uint" }
        "uint64" { return "ulong" }
        default  { throw "Unsupported C# primitive type '$TypeName'" }
    }
}

function Escape-CLiteral {
    param([string]$Text)
    return $Text.Replace('\', '\\').Replace('"', '\"')
}

# Build constant lookup table
$constMap = @{}
foreach ($c in $schema.constants) {
    $constMap[$c.name] = Parse-UInt64Value $c.value
}

function Resolve-FieldCount {
    param($Field)
    if ($null -ne $Field.PSObject.Properties['count'] -and $null -ne $Field.count) {
        return [int]$Field.count
    }
    if ($null -ne $Field.PSObject.Properties['countConst'] -and -not [string]::IsNullOrWhiteSpace($Field.countConst)) {
        $cname = [string]$Field.countConst
        if (-not $constMap.ContainsKey($cname)) {
            throw "Unknown constant '$cname' referenced by field '$($Field.name)'"
        }
        return [int]$constMap[$cname]
    }
    return 1
}

# Compute exact Pack=1 sizes and field offsets for every struct
$structLayouts = [ordered]@{}
foreach ($prop in $schema.structs.PSObject.Properties) {
    $sName = $prop.Name
    $sDef = $prop.Value
    $offset = 0
    $fieldLayouts = New-Object System.Collections.Generic.List[object]
    foreach ($f in $sDef.fields) {
        $elemSize = Get-PrimitiveSize $f.type
        $count = Resolve-FieldCount $f
        $fieldSize = $elemSize * $count
        $fieldLayouts.Add([PSCustomObject]@{
            Name       = [string]$f.name
            CsName     = [string]$f.csName
            Type       = [string]$f.type
            Count      = $count
            CountConst = if ($null -ne $f.PSObject.Properties['countConst']) { [string]$f.countConst } else { "" }
            Offset     = $offset
            Size       = $fieldSize
        })
        $offset += $fieldSize
    }
    $structLayouts[$sName] = [PSCustomObject]@{
        Name    = $sName
        CppName = [string]$sDef.cppName
        CsName  = [string]$sDef.csName
        Size    = $offset
        Fields  = $fieldLayouts
    }
}

$headerSize = $structLayouts["SharedHeader"].Size
$runningOffset = $headerSize
$arrayLayouts = New-Object System.Collections.Generic.List[object]
foreach ($arr in $schema.sharedStateArrays) {
    $elemLayout = $structLayouts[$arr.elementStruct]
    $countVal = [int]$constMap[$arr.countConst]
    $arrBytes = $elemLayout.Size * $countVal
    $arrayLayouts.Add([PSCustomObject]@{
        Name          = [string]$arr.name
        CsOffsetConst = [string]$arr.csOffsetConst
        ElementStruct = [string]$arr.elementStruct
        CppElemType   = $elemLayout.CppName
        CountConst    = [string]$arr.countConst
        CppCountConst = ($schema.constants | Where-Object { $_.name -eq $arr.countConst }).cppName
        CountValue    = $countVal
        Offset        = $runningOffset
        TotalBytes    = $arrBytes
    })
    $runningOffset += $arrBytes
}
$totalSharedBytes = $runningOffset

# Compute deterministic 64-bit layoutHash from canonical schema + computed offsets
$canon = New-Object System.Text.StringBuilder
[void]$canon.AppendLine("schemaVersion:$($schema.schemaVersion)")
foreach ($c in $schema.constants) {
    $val = Parse-UInt64Value $c.value
    [void]$canon.AppendLine("const:$($c.name):$($c.type):$val")
}
[void]$canon.AppendLine("fakeIpv6Prefix:$(($schema.fakeIpv6Prefix | ForEach-Object { $_ }) -join ',')")
foreach ($ipProp in $schema.ipcNames.PSObject.Properties) {
    [void]$canon.AppendLine("ipc:$($ipProp.Name)=$($ipProp.Value)")
}
foreach ($e in $schema.enums) {
    [void]$canon.AppendLine("enum:$($e.name):$($e.underlying):$($e.flags)")
    foreach ($m in $e.members) {
        $mVal = if ($null -ne $m.PSObject.Properties['bit'] -and $null -ne $m.bit) { "bit=$($m.bit)" } else { "val=$($m.value)" }
        [void]$canon.AppendLine("  member:$($m.name):$($m.cppName):$mVal")
    }
}
foreach ($sKey in $structLayouts.Keys) {
    $sl = $structLayouts[$sKey]
    [void]$canon.AppendLine("struct:$($sl.Name):size=$($sl.Size)")
    foreach ($fl in $sl.Fields) {
        [void]$canon.AppendLine("  field:$($fl.Name):$($fl.Type):count=$($fl.Count):offset=$($fl.Offset):size=$($fl.Size)")
    }
}
foreach ($al in $arrayLayouts) {
    [void]$canon.AppendLine("array:$($al.Name):$($al.ElementStruct):count=$($al.CountValue):offset=$($al.Offset):bytes=$($al.TotalBytes)")
}
[void]$canon.AppendLine("totalSharedBytes:$totalSharedBytes")

$sha = [System.Security.Cryptography.SHA256]::Create()
try {
    $hashBytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($canon.ToString()))
}
finally {
    $sha.Dispose()
}

[uint64]$layoutHash = 0
for ($i = 0; $i -lt 8; $i++) {
    $layoutHash = ($layoutHash -shl 8) -bor [uint64]$hashBytes[$i]
}
$layoutHashHex = $layoutHash.ToString("X16")

# ---------------- Generate C++ Header (SharedLayout.g.h) ----------------
$cpp = New-Object System.Text.StringBuilder
[void]$cpp.AppendLine("// <auto-generated>")
[void]$cpp.AppendLine("// Generated from src/protocol/shared_layout.json by scripts/generate_shared_layout.ps1.")
[void]$cpp.AppendLine("// Do not edit manually. Re-run scripts/generate_shared_layout.ps1 after modifying the schema.")
[void]$cpp.AppendLine("// </auto-generated>")
[void]$cpp.AppendLine("#pragma once")
[void]$cpp.AppendLine("")
[void]$cpp.AppendLine("#include <cstddef>")
[void]$cpp.AppendLine("#include <cstdint>")
[void]$cpp.AppendLine("")
[void]$cpp.AppendLine("namespace AppProxy::IPC {")
[void]$cpp.AppendLine("")

foreach ($c in $schema.constants) {
    $cppType = Get-CppPrimitiveType $c.type
    $valStr = if ($c.value -is [string] -and $c.value.StartsWith("0x", [System.StringComparison]::OrdinalIgnoreCase)) {
        "$($c.value)u"
    } else {
        "$($c.value)"
    }
    $commentPart = if ($null -ne $c.PSObject.Properties['comment'] -and -not [string]::IsNullOrWhiteSpace($c.comment)) {
        " // $($c.comment)"
    } else {
        ""
    }
    [void]$cpp.AppendLine("constexpr $cppType $($c.cppName) = $valStr;$commentPart")
}

[void]$cpp.AppendLine("constexpr uint64_t kSharedLayoutHash = 0x${layoutHashHex}ULL;")
[void]$cpp.AppendLine("constexpr uint32_t kHeaderSize = ${headerSize}u;")
[void]$cpp.AppendLine("constexpr uint32_t kTotalSharedBytes = ${totalSharedBytes}u;")
[void]$cpp.AppendLine("")

$prefixHex = ($schema.fakeIpv6Prefix | ForEach-Object { "0x{0:X2}" -f [int]$_ }) -join ", "
[void]$cpp.AppendLine("inline constexpr uint8_t kFakeIpv6Prefix[12] = { $prefixHex };")
[void]$cpp.AppendLine("")

foreach ($ipProp in $schema.ipcNames.PSObject.Properties) {
    $esc = Escape-CLiteral ([string]$ipProp.Value)
    [void]$cpp.AppendLine("inline constexpr wchar_t k$($ipProp.Name)W[] = L`"$esc`";")
    [void]$cpp.AppendLine("inline constexpr char k$($ipProp.Name)[] = `"$esc`";")
}
[void]$cpp.AppendLine("")

foreach ($e in $schema.enums) {
    $cppUnderlying = Get-CppPrimitiveType $e.underlying
    [void]$cpp.AppendLine("enum $($e.cppName) : $cppUnderlying {")
    for ($mi = 0; $mi -lt $e.members.Count; $mi++) {
        $m = $e.members[$mi]
        $rhs = if ($null -ne $m.PSObject.Properties['bit'] -and $null -ne $m.bit) {
            "1u << $($m.bit)"
        } else {
            "$($m.value)"
        }
        [void]$cpp.AppendLine("    $($m.cppName) = $rhs,")
    }
    [void]$cpp.AppendLine("};")
    [void]$cpp.AppendLine("")
}

[void]$cpp.AppendLine("#pragma pack(push, 1)")
foreach ($sKey in $structLayouts.Keys) {
    $sl = $structLayouts[$sKey]
    [void]$cpp.AppendLine("struct $($sl.CppName) {")
    foreach ($fl in $sl.Fields) {
        $cppType = Get-CppPrimitiveType $fl.Type
        if ($fl.Count -gt 1) {
            $dim = if (-not [string]::IsNullOrEmpty($fl.CountConst)) {
                ($schema.constants | Where-Object { $_.name -eq $fl.CountConst }).cppName
            } else {
                "$($fl.Count)"
            }
            [void]$cpp.AppendLine("    $cppType $($fl.Name)[$dim];")
        }
        else {
            [void]$cpp.AppendLine("    $cppType $($fl.Name);")
        }
    }
    [void]$cpp.AppendLine("};")
    [void]$cpp.AppendLine("")
}

[void]$cpp.AppendLine("struct SharedState {")
foreach ($fl in $structLayouts["SharedHeader"].Fields) {
    $cppType = Get-CppPrimitiveType $fl.Type
    [void]$cpp.AppendLine("    $cppType $($fl.Name);")
}
foreach ($al in $arrayLayouts) {
    [void]$cpp.AppendLine("    $($al.CppElemType) $($al.Name)[$($al.CppCountConst)];")
}
[void]$cpp.AppendLine("};")
[void]$cpp.AppendLine("#pragma pack(pop)")
[void]$cpp.AppendLine("")

foreach ($sKey in $structLayouts.Keys) {
    $sl = $structLayouts[$sKey]
    [void]$cpp.AppendLine("static_assert(sizeof($($sl.CppName)) == $($sl.Size), `"$($sl.CppName) layout mismatch`");")
    foreach ($fl in $sl.Fields) {
        [void]$cpp.AppendLine("static_assert(offsetof($($sl.CppName), $($fl.Name)) == $($fl.Offset), `"$($sl.CppName)::$($fl.Name) offset mismatch`");")
    }
}
foreach ($fl in $structLayouts["SharedHeader"].Fields) {
    [void]$cpp.AppendLine("static_assert(offsetof(SharedState, $($fl.Name)) == offsetof(SharedHeader, $($fl.Name)), `"SharedState header field $($fl.Name) mismatch`");")
}
foreach ($al in $arrayLayouts) {
    [void]$cpp.AppendLine("static_assert(offsetof(SharedState, $($al.Name)) == $($al.Offset), `"SharedState::$($al.Name) offset mismatch`");")
}
[void]$cpp.AppendLine("static_assert(sizeof(SharedState) == kTotalSharedBytes, `"SharedState total size mismatch`");")
[void]$cpp.AppendLine("")
[void]$cpp.AppendLine("} // namespace AppProxy::IPC")

# ---------------- Generate C# Source (SharedLayout.g.cs) ----------------
$cs = New-Object System.Text.StringBuilder
[void]$cs.AppendLine("// <auto-generated>")
[void]$cs.AppendLine("// Generated from src/protocol/shared_layout.json by scripts/generate_shared_layout.ps1.")
[void]$cs.AppendLine("// Do not edit manually. Re-run scripts/generate_shared_layout.ps1 after modifying the schema.")
[void]$cs.AppendLine("// </auto-generated>")
[void]$cs.AppendLine("#nullable enable")
[void]$cs.AppendLine("")
[void]$cs.AppendLine("using System.Runtime.InteropServices;")
[void]$cs.AppendLine("")
[void]$cs.AppendLine("namespace AppProxy.Core.Services;")
[void]$cs.AppendLine("")

foreach ($e in $schema.enums) {
    $csUnderlying = Get-CsPrimitiveType $e.underlying
    if ($e.flags) {
        [void]$cs.AppendLine("[Flags]")
    }
    [void]$cs.AppendLine("public enum $($e.csName) : $csUnderlying")
    [void]$cs.AppendLine("{")
    for ($mi = 0; $mi -lt $e.members.Count; $mi++) {
        $m = $e.members[$mi]
        $rhs = if ($null -ne $m.PSObject.Properties['bit'] -and $null -ne $m.bit) {
            "1u << $($m.bit)"
        } else {
            "$($m.value)"
        }
        $comma = if ($mi -lt $e.members.Count - 1) { "," } else { "" }
        [void]$cs.AppendLine("    $($m.name) = $rhs$comma")
    }
    [void]$cs.AppendLine("}")
    [void]$cs.AppendLine("")
}

[void]$cs.AppendLine("public static class SharedLayoutConstants")
[void]$cs.AppendLine("{")
foreach ($c in $schema.constants) {
    $csType = if ($c.name -in @("MaxSessions", "MaxFakeIps", "MaxNatSlots", "FakeIpDomainMaxBytes", "NatTargetAddrBytes")) {
        "int"
    } else {
        Get-CsPrimitiveType $c.type
    }
    $valStr = if ($c.value -is [string] -and $c.value.StartsWith("0x", [System.StringComparison]::OrdinalIgnoreCase)) {
        if ($csType -eq "uint") { "$($c.value)u" } else { "$($c.value)" }
    } else {
        "$($c.value)"
    }
    [void]$cs.AppendLine("    public const $csType $($c.name) = $valStr;")
}
[void]$cs.AppendLine("    public const ulong SharedLayoutHash = 0x${layoutHashHex}UL;")
[void]$cs.AppendLine("")
[void]$cs.AppendLine("    public const int HeaderSize = $headerSize;")
[void]$cs.AppendLine("    public const int SessionEntrySize = $($structLayouts['SessionEntry'].Size);")
[void]$cs.AppendLine("    public const int FakeIpEntrySize = $($structLayouts['FakeIpEntry'].Size);")
[void]$cs.AppendLine("    public const int NatEntrySize = $($structLayouts['NatEntry'].Size);")
[void]$cs.AppendLine("")
foreach ($al in $arrayLayouts) {
    [void]$cs.AppendLine("    public const int $($al.CsOffsetConst) = $($al.Offset);")
}
[void]$cs.AppendLine("    public const int TotalSharedBytes = $totalSharedBytes;")
[void]$cs.AppendLine("")
foreach ($ipProp in $schema.ipcNames.PSObject.Properties) {
    $esc = Escape-CLiteral ([string]$ipProp.Value)
    [void]$cs.AppendLine("    public const string $($ipProp.Name) = `"$esc`";")
}
[void]$cs.AppendLine("}")
[void]$cs.AppendLine("")

foreach ($sKey in $structLayouts.Keys) {
    $sl = $structLayouts[$sKey]
    [void]$cs.AppendLine("[StructLayout(LayoutKind.Sequential, Pack = 1)]")
    [void]$cs.AppendLine("public unsafe struct $($sl.CsName)")
    [void]$cs.AppendLine("{")
    foreach ($fl in $sl.Fields) {
        $csType = Get-CsPrimitiveType $fl.Type
        if ($fl.Count -gt 1) {
            $dim = if (-not [string]::IsNullOrEmpty($fl.CountConst)) {
                "SharedLayoutConstants.$($fl.CountConst)"
            } else {
                "$($fl.Count)"
            }
            [void]$cs.AppendLine("    public fixed $csType $($fl.CsName)[$dim];")
        }
        else {
            [void]$cs.AppendLine("    public $csType $($fl.CsName);")
        }
    }
    [void]$cs.AppendLine("}")
    [void]$cs.AppendLine("")
}

$cppText = $cpp.ToString() -replace "`r?`n", "`r`n"
$csText = $cs.ToString() -replace "`r?`n", "`r`n"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Sync-GeneratedFile {
    param(
        [string]$Path,
        [string]$ExpectedContent
    )

    $existing = $null
    if (Test-Path $Path) {
        $existing = [System.IO.File]::ReadAllText($Path, $utf8NoBom)
    }

    if ($existing -ceq $ExpectedContent) {
        return $false
    }

    if ($Check) {
        throw "Generated file is out of date: $Path. Run scripts/generate_shared_layout.ps1."
    }

    $dir = Split-Path -Path $Path -Parent
    if (-not [string]::IsNullOrEmpty($dir) -and -not (Test-Path $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    [System.IO.File]::WriteAllText($Path, $ExpectedContent, $utf8NoBom)
    return $true
}

$cppChanged = Sync-GeneratedFile -Path $CppOutPath -ExpectedContent $cppText
$csChanged = Sync-GeneratedFile -Path $CsOutPath -ExpectedContent $csText

if ($Check) {
    Write-Host "Shared layout check passed (LayoutHash=0x$layoutHashHex, TotalSharedBytes=$totalSharedBytes)."
}
else {
    Write-Host "Shared layout generated (LayoutHash=0x$layoutHashHex, TotalSharedBytes=$totalSharedBytes, C++ updated=$cppChanged, C# updated=$csChanged)."
}
