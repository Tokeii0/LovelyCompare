<#
.SYNOPSIS
    Builds the LovelyCompare Windows installer (Inno Setup 6) or portable ZIP distribution bundle.

.DESCRIPTION
    Verifies `lovelycompare.exe` exists (optionally building with `-BuildRelease`),
    compiles `installer\LovelyCompare.iss` with `ISCC.exe` when Inno Setup 6 is installed,
    and falls back to (or also creates when `-Portable` is set) a self-contained portable
    ZIP archive under `dist\` accompanied by a SHA-256 checksum file.

.PARAMETER ExePath
    Path to the release `lovelycompare.exe`. Defaults to `target\release\lovelycompare.exe`.

.PARAMETER Version
    Distribution version string. Defaults to `0.1.0`.

.PARAMETER OutputDir
    Output directory for installer and portable bundle artifacts. Defaults to `dist`.

.PARAMETER BuildRelease
    If specified, runs `cargo build --release -p lc-app` before packaging.

.PARAMETER PortableOnly
    If specified, skips `ISCC.exe` even when installed and produces only the portable ZIP bundle.

.EXAMPLE
    .\scripts\build-installer.ps1
    .\scripts\build-installer.ps1 -BuildRelease -Version 0.1.0
    .\scripts\build-installer.ps1 -PortableOnly
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$ExePath,

    [Parameter(Mandatory = $false)]
    [string]$Version = '0.1.0',

    [Parameter(Mandatory = $false)]
    [string]$OutputDir,

    [Parameter(Mandatory = $false)]
    [switch]$BuildRelease,

    [Parameter(Mandatory = $false)]
    [switch]$PortableOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($ExePath)) {
    $ExePath = Join-Path $repoRoot 'target\release\lovelycompare.exe'
}
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $repoRoot 'dist'
}

$resolvedExe = [System.IO.Path]::GetFullPath($ExePath)
$resolvedOut = [System.IO.Path]::GetFullPath($OutputDir)
$issPath = Join-Path $repoRoot 'installer\LovelyCompare.iss'
$iconPath = Join-Path $repoRoot 'assets\lovelycompare.ico'
$readmePath = Join-Path $repoRoot 'README.md'
$registerScript = Join-Path $repoRoot 'scripts\register-windows-context-menu.ps1'
$unregisterScript = Join-Path $repoRoot 'scripts\unregister-windows-context-menu.ps1'

if ($BuildRelease) {
    Write-Host 'Building release binary: cargo build --release -p lc-app' -ForegroundColor Cyan
    Push-Location $repoRoot
    try {
        & cargo build --release -p lc-app
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
}

if (-not (Test-Path -LiteralPath $resolvedExe -PathType Leaf)) {
    throw "Release executable not found at '$resolvedExe'. Run 'cargo build --release -p lc-app' or pass -BuildRelease."
}

foreach ($required in @($issPath, $iconPath, $readmePath, $registerScript, $unregisterScript)) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "Required packaging asset not found: '$required'"
    }
}

if (-not (Test-Path -LiteralPath $resolvedOut -PathType Container)) {
    New-Item -ItemType Directory -Path $resolvedOut -Force | Out-Null
}

function Find-InnoSetupCompiler {
    $cmd = Get-Command 'ISCC.exe' -ErrorAction SilentlyContinue
    if ($null -ne $cmd) {
        return $cmd.Source
    }
    $candidates = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
        (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe'),
        (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe')
    )
    foreach ($candidate in $candidates) {
        if (-not [string]::IsNullOrWhiteSpace($candidate) -and (Test-Path -LiteralPath $candidate -PathType Leaf)) {
            return $candidate
        }
    }
    return $null
}

function Write-Sha256Manifest {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath
    )
    $hash = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $leaf = Split-Path -Leaf $FilePath
    $checksumPath = "$FilePath.sha256"
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($checksumPath, "$hash  $leaf`n", $utf8NoBom)
    Write-Host "  SHA-256 : $hash ($checksumPath)" -ForegroundColor DarkGray
}

function New-PortableZipBundle {
    param(
        [string]$ExeFile,
        [string]$DistDir,
        [string]$AppVersion
    )
    $stageName = "LovelyCompare-$AppVersion-win64-portable"
    $stageDir = Join-Path $DistDir $stageName
    $zipPath = Join-Path $DistDir "$stageName.zip"

    if (Test-Path -LiteralPath $stageDir) {
        Remove-Item -LiteralPath $stageDir -Recurse -Force
    }
    if (Test-Path -LiteralPath $zipPath) {
        Remove-Item -LiteralPath $zipPath -Force
    }

    New-Item -ItemType Directory -Path (Join-Path $stageDir 'assets') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $stageDir 'scripts') -Force | Out-Null

    Copy-Item -LiteralPath $ExeFile -Destination (Join-Path $stageDir 'lovelycompare.exe') -Force
    Copy-Item -LiteralPath $iconPath -Destination (Join-Path $stageDir 'assets\lovelycompare.ico') -Force
    Copy-Item -LiteralPath $readmePath -Destination (Join-Path $stageDir 'README.md') -Force
    Copy-Item -LiteralPath $registerScript -Destination (Join-Path $stageDir 'scripts\register-windows-context-menu.ps1') -Force
    Copy-Item -LiteralPath $unregisterScript -Destination (Join-Path $stageDir 'scripts\unregister-windows-context-menu.ps1') -Force

    Compress-Archive -Path (Join-Path $stageDir '*') -DestinationPath $zipPath -CompressionLevel Optimal -Force
    Remove-Item -LiteralPath $stageDir -Recurse -Force

    Write-Host "Created portable distribution bundle: $zipPath" -ForegroundColor Green
    Write-Sha256Manifest -FilePath $zipPath
    return $zipPath
}

$iscc = if ($PortableOnly) { $null } else { Find-InnoSetupCompiler }

if ($null -ne $iscc) {
    Write-Host "Found Inno Setup 6 compiler: $iscc" -ForegroundColor Cyan
    & $iscc "/DMyAppVersion=$Version" "/O$resolvedOut" $issPath
    if ($LASTEXITCODE -ne 0) {
        throw "ISCC.exe failed with exit code $LASTEXITCODE"
    }
    $setupExe = Join-Path $resolvedOut "LovelyCompare-Setup-$Version-x64.exe"
    if (Test-Path -LiteralPath $setupExe -PathType Leaf) {
        Write-Host "Built Inno Setup installer: $setupExe" -ForegroundColor Green
        Write-Sha256Manifest -FilePath $setupExe
    } else {
        Write-Warning "ISCC completed, but expected installer was not found at '$setupExe'."
    }
} else {
    if (-not $PortableOnly) {
        Write-Warning 'Inno Setup 6 (ISCC.exe) was not found on PATH or standard install locations; falling back to portable ZIP bundle.'
    }
    [void](New-PortableZipBundle -ExeFile $resolvedExe -DistDir $resolvedOut -AppVersion $Version)
}
