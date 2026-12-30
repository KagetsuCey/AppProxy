[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$OutputDir = ""
)

$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $Root

function Resolve-Version {
    param([string]$RequestedVersion)
    if (-not [string]::IsNullOrWhiteSpace($RequestedVersion)) {
        $trimmed = $RequestedVersion.Trim()
        if ($trimmed -notmatch '^\d+\.\d+\.\d+$') {
            throw "Invalid -Version '$trimmed'. Expected three-part numeric version like 1.3.0."
        }
        return $trimmed
    }

    $propsPath = Join-Path $Root "Directory.Build.props"
    if (Test-Path $propsPath) {
        [xml]$propsXml = Get-Content $propsPath -Raw
        $nodes = $propsXml.SelectNodes("//PropertyGroup/AppProxyVersion")
        foreach ($node in $nodes) {
            $v = "$($node.InnerText)".Trim()
            if ($v -match '^\d+\.\d+\.\d+$') {
                return $v
            }
        }
    }

    return "1.0.0"
}

function Test-ExtensionScripts {
    param([Parameter(Mandatory = $true)][string]$ExtensionDir)

    $jsFiles = Get-ChildItem -Path $ExtensionDir -Filter "*.js" -File -Recurse
    $nodeCmd = Get-Command node -ErrorAction SilentlyContinue

    foreach ($js in $jsFiles) {
        $content = Get-Content -Path $js.FullName -Raw
        if ($content -match '\binnerHTML\b') {
            throw "Security check failed: '$($js.FullName)' contains forbidden innerHTML."
        }
        if ($nodeCmd) {
            & $nodeCmd.Source --check $js.FullName
            if ($LASTEXITCODE -ne 0) {
                throw "JS syntax check failed for '$($js.FullName)'."
            }
        }
    }
}

function New-ExtensionArchive {
    param(
        [Parameter(Mandatory = $true)][string]$SourceDir,
        [Parameter(Mandatory = $true)][string]$ArchivePath,
        [Parameter(Mandatory = $true)][string]$TargetVersion,
        [Parameter(Mandatory = $true)][ValidateSet("chromium", "firefox")][string]$Flavor
    )

    $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("appproxy-ext-" + $Flavor + "-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

    try {
        $sourceResolved = (Resolve-Path $SourceDir).Path.TrimEnd('\', '/')
        foreach ($file in [System.IO.Directory]::GetFiles($sourceResolved, "*", [System.IO.SearchOption]::AllDirectories)) {
            $rel = $file.Substring($sourceResolved.Length).TrimStart('\', '/')
            $target = Join-Path $tempDir $rel
            $parent = Split-Path -Path $target -Parent
            if (-not (Test-Path $parent)) {
                New-Item -ItemType Directory -Path $parent -Force | Out-Null
            }
            [System.IO.File]::Copy($file, $target, $true)
        }

        $manifestPath = Join-Path $tempDir "manifest.json"
        if (-not (Test-Path $manifestPath)) {
            throw "Missing manifest.json in $SourceDir"
        }

        $manifest = Get-Content -Path $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
        $manifest.version = $TargetVersion

        if ($Flavor -eq "chromium") {
            # Chrome Web Store & Edge Add-ons require removing the unpacked development "key" field.
            if ($manifest.PSObject.Properties.Match("key").Count -gt 0) {
                $manifest.PSObject.Properties.Remove("key")
            }
        }
        elseif ($Flavor -eq "firefox") {
            if (-not $manifest.browser_specific_settings.gecko.id) {
                throw "Firefox manifest missing browser_specific_settings.gecko.id"
            }
            if ($manifest.permissions -notcontains "alarms") {
                throw "Firefox manifest missing 'alarms' permission."
            }
            if ($manifest.browser_specific_settings.gecko.data_collection_permissions.required -notcontains "none") {
                throw "Firefox manifest missing data_collection_permissions.required=['none']."
            }
        }

        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($manifestPath, ($manifest | ConvertTo-Json -Depth 12) + "`n", $utf8NoBom)

        if (Test-Path $ArchivePath) {
            Remove-Item -Path $ArchivePath -Force
        }

        $zipStream = [System.IO.File]::Open($ArchivePath, [System.IO.FileMode]::Create)
        $zip = New-Object System.IO.Compression.ZipArchive($zipStream, [System.IO.Compression.ZipArchiveMode]::Create, $false)
        try {
            $tempResolved = (Resolve-Path $tempDir).Path.TrimEnd('\', '/')
            foreach ($file in [System.IO.Directory]::GetFiles($tempResolved, "*", [System.IO.SearchOption]::AllDirectories) | Sort-Object) {
                $rel = $file.Substring($tempResolved.Length).TrimStart('\', '/')
                # Always use POSIX forward slashes for Chrome Web Store / Edge / AMO compatibility.
                $entryName = $rel -replace '\\', '/'
                [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                    $zip,
                    $file,
                    $entryName,
                    [System.IO.Compression.CompressionLevel]::Optimal) | Out-Null
            }
        }
        finally {
            $zip.Dispose()
            $zipStream.Dispose()
        }

        # Verify generated archive manifest
        $verifyZip = [System.IO.Compression.ZipFile]::OpenRead($ArchivePath)
        try {
            $manifestEntry = $verifyZip.GetEntry("manifest.json")
            if (-not $manifestEntry) {
                throw "Verification failed: manifest.json missing at root of $ArchivePath"
            }
            $reader = New-Object System.IO.StreamReader($manifestEntry.Open(), $utf8NoBom)
            try {
                $packed = $reader.ReadToEnd() | ConvertFrom-Json
            }
            finally {
                $reader.Dispose()
            }
            if ($Flavor -eq "chromium" -and $packed.PSObject.Properties.Match("key").Count -gt 0) {
                throw "Verification failed: Chromium store package must not contain 'key'."
            }
            if ($packed.version -ne $TargetVersion) {
                throw "Verification failed: manifest version '$($packed.version)' != '$TargetVersion'."
            }
        }
        finally {
            $verifyZip.Dispose()
        }
    }
    finally {
        if (Test-Path $tempDir) {
            Remove-Item -Path $tempDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

$AppVersion = Resolve-Version -RequestedVersion $Version
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $Root "artifacts\extensions"
}
if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

$ChromiumSrc = Join-Path $Root "extension\chromium"
$FirefoxSrc = Join-Path $Root "extension\firefox"

Write-Host "========================================" -ForegroundColor Cyan
Write-Host " AppProxy Extension Packaging (v$AppVersion)" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan

Write-Host "[1/3] Validating extension scripts..."
Test-ExtensionScripts -ExtensionDir $ChromiumSrc
Test-ExtensionScripts -ExtensionDir $FirefoxSrc

$ChromiumZip = Join-Path $OutputDir "AppProxy-Extension-Chromium-v$AppVersion-store.zip"
$FirefoxZip = Join-Path $OutputDir "AppProxy-Extension-Firefox-v$AppVersion.zip"

Write-Host "[2/3] Creating store-ready ZIP archives..."
New-ExtensionArchive -SourceDir $ChromiumSrc -ArchivePath $ChromiumZip -TargetVersion $AppVersion -Flavor "chromium"
New-ExtensionArchive -SourceDir $FirefoxSrc -ArchivePath $FirefoxZip -TargetVersion $AppVersion -Flavor "firefox"

Write-Host "[3/3] Generating SHA256SUMS.txt..."
$checksumPath = Join-Path $OutputDir "SHA256SUMS.txt"
$lines = foreach ($artifact in @($ChromiumZip, $FirefoxZip)) {
    $hash = (Get-FileHash -Path $artifact -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $([System.IO.Path]::GetFileName($artifact))"
}
[System.IO.File]::WriteAllLines($checksumPath, $lines, (New-Object System.Text.UTF8Encoding($false)))

Write-Host ""
Write-Host "Extension packages ready:" -ForegroundColor Green
Write-Host "  Chromium (CWS/Edge): $ChromiumZip"
Write-Host "  Firefox  (AMO)     : $FirefoxZip"
Write-Host "  SHA-256 Sums       : $checksumPath"
Write-Host ""
Write-Host "Reminder: After Chrome Web Store / Edge Add-ons assigns official 32-char extension IDs," -ForegroundColor Yellow
Write-Host "add them to NativeMessagingRegistryService.cs allowed_origins so store builds can connect." -ForegroundColor Yellow
