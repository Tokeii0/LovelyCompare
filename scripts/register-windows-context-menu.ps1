<#
.SYNOPSIS
    Registers LovelyCompare context menu entries in Windows Explorer (HKCU, no administrator privileges required).

.DESCRIPTION
    Creates two Windows Explorer context menu entries for files, folders, and folder backgrounds
    under HKCU:\Software\Classes:
      1. "LovelyCompare: 设为左侧对比项"
         Saves the clicked path to %APPDATA%\LovelyCompare\shell_left_pick.txt.
      2. "LovelyCompare: 与已选左侧项对比"
         Launches lovelycompare.exe with the saved left path and the clicked path.

.PARAMETER ExePath
    Path to lovelycompare.exe. Defaults to `target\release\lovelycompare.exe` relative to the repository root.

.EXAMPLE
    .\scripts\register-windows-context-menu.ps1
    .\scripts\register-windows-context-menu.ps1 -ExePath "D:\Tools\LovelyCompare\lovelycompare.exe"
    .\scripts\register-windows-context-menu.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $false)]
    [string]$ExePath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($ExePath)) {
    $ExePath = Join-Path $repoRoot 'target\release\lovelycompare.exe'
}

$resolvedExePath = [System.IO.Path]::GetFullPath($ExePath)
if (-not (Test-Path -LiteralPath $resolvedExePath -PathType Leaf)) {
    Write-Warning "LovelyCompare executable not found at '$resolvedExePath'. Build it first with 'cargo build --release' or re-run with -ExePath."
}

$appDataDir = Join-Path $env:APPDATA 'LovelyCompare'
$handlerScriptPath = Join-Path $appDataDir 'shell-context-handler.ps1'

$handlerContent = @'
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('SetLeft', 'CompareWithLeft')]
    [string]$Action,

    [Parameter(Mandatory = $true)]
    [string]$TargetPath,

    [Parameter(Mandatory = $false)]
    [string]$ExePath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Show-LovelyCompareNotice {
    param(
        [string]$Message,
        [int]$IconFlag = 48
    )
    try {
        $shell = New-Object -ComObject WScript.Shell
        [void]$shell.Popup($Message, 0, 'LovelyCompare', $IconFlag)
    } catch {
        Write-Warning $Message
    }
}

# Handle Explorer passing drive roots like "D:\" which CRT argv parsing turns into 'D:"'
$normalizedTarget = $TargetPath.Trim().TrimEnd('"')
if ($normalizedTarget -match '^[A-Za-z]:$') {
    $normalizedTarget = "$normalizedTarget\"
}

$appDataDir = Join-Path $env:APPDATA 'LovelyCompare'
$leftPickFile = Join-Path $appDataDir 'shell_left_pick.txt'

if ($Action -eq 'SetLeft') {
    if (-not (Test-Path -LiteralPath $appDataDir -PathType Container)) {
        New-Item -ItemType Directory -Path $appDataDir -Force | Out-Null
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($leftPickFile, $normalizedTarget, $utf8NoBom)
    exit 0
}

if (-not (Test-Path -LiteralPath $leftPickFile -PathType Leaf)) {
    Show-LovelyCompareNotice -Message "尚未选择左侧对比项。请先右键目标文件或文件夹并选择「LovelyCompare: 设为左侧对比项」。"
    exit 1
}

$utf8 = New-Object System.Text.UTF8Encoding($false)
$leftPath = [System.IO.File]::ReadAllText($leftPickFile, $utf8).Trim()
if ([string]::IsNullOrWhiteSpace($leftPath)) {
    Show-LovelyCompareNotice -Message "已保存的左侧对比项为空。请重新选择「LovelyCompare: 设为左侧对比项」。"
    exit 1
}

if ([string]::IsNullOrWhiteSpace($ExePath) -or -not (Test-Path -LiteralPath $ExePath -PathType Leaf)) {
    Show-LovelyCompareNotice -Message "未找到 LovelyCompare 可执行文件：$ExePath`n请先执行 cargo build --release 或重新运行 register-windows-context-menu.ps1 -ExePath。" -IconFlag 16
    exit 1
}

function Format-Win32CommandLineArg {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Value
    )
    # Windows PowerShell 5.1 joins Start-Process -ArgumentList with spaces without quoting.
    # Quote explicitly using Windows CommandLineToArgvW / CRT rules:
    # 1. Escape embedded double quotes and double any immediately preceding backslashes.
    # 2. Double trailing backslashes so drive roots (e.g. D:\) become "D:\\" instead of escaping the closing quote.
    $escaped = [regex]::Replace($Value, '(\\*)"', '$1$1\"')
    $escaped = [regex]::Replace($escaped, '(\\+)$', '$1$1')
    return '"' + $escaped + '"'
}

$argumentLine = (Format-Win32CommandLineArg -Value $leftPath) + ' ' + (Format-Win32CommandLineArg -Value $normalizedTarget)
Start-Process -FilePath $ExePath -ArgumentList $argumentLine
'@

if ($PSCmdlet.ShouldProcess($handlerScriptPath, 'Write LovelyCompare Explorer context menu helper script')) {
    if (-not (Test-Path -LiteralPath $appDataDir -PathType Container)) {
        New-Item -ItemType Directory -Path $appDataDir -Force | Out-Null
    }
    # Write with UTF-8 BOM so Windows PowerShell 5.1 reads Chinese notice strings cleanly.
    $utf8Bom = New-Object System.Text.UTF8Encoding($true)
    [System.IO.File]::WriteAllText($handlerScriptPath, $handlerContent, $utf8Bom)
}

$setLeftLabel = 'LovelyCompare: 设为左侧对比项'
$compareLabel = 'LovelyCompare: 与已选左侧项对比'
$iconValue = "$resolvedExePath,0"

$targets = @(
    @{ BaseKey = 'HKCU:\Software\Classes\*\shell'; Placeholder = '%1' },
    @{ BaseKey = 'HKCU:\Software\Classes\Directory\shell'; Placeholder = '%1' },
    @{ BaseKey = 'HKCU:\Software\Classes\Directory\Background\shell'; Placeholder = '%V' }
)

foreach ($target in $targets) {
    $baseKey = $target.BaseKey
    $placeholder = $target.Placeholder

    $setLeftKey = Join-Path $baseKey 'LovelyCompare.SetLeft'
    $setLeftCmdKey = Join-Path $setLeftKey 'command'
    $setLeftCommand = "powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$handlerScriptPath`" -Action SetLeft -TargetPath `"$placeholder`""

    if ($PSCmdlet.ShouldProcess($setLeftKey, "Register '$setLeftLabel'")) {
        New-Item -Path $setLeftCmdKey -Force | Out-Null
        Set-ItemProperty -LiteralPath $setLeftKey -Name '(Default)' -Value $setLeftLabel
        Set-ItemProperty -LiteralPath $setLeftKey -Name 'MUIVerb' -Value $setLeftLabel
        Set-ItemProperty -LiteralPath $setLeftKey -Name 'Icon' -Value $iconValue
        Set-ItemProperty -LiteralPath $setLeftCmdKey -Name '(Default)' -Value $setLeftCommand
    }

    $compareKey = Join-Path $baseKey 'LovelyCompare.CompareWithLeft'
    $compareCmdKey = Join-Path $compareKey 'command'
    $compareCommand = "powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$handlerScriptPath`" -Action CompareWithLeft -ExePath `"$resolvedExePath`" -TargetPath `"$placeholder`""

    if ($PSCmdlet.ShouldProcess($compareKey, "Register '$compareLabel'")) {
        New-Item -Path $compareCmdKey -Force | Out-Null
        Set-ItemProperty -LiteralPath $compareKey -Name '(Default)' -Value $compareLabel
        Set-ItemProperty -LiteralPath $compareKey -Name 'MUIVerb' -Value $compareLabel
        Set-ItemProperty -LiteralPath $compareKey -Name 'Icon' -Value $iconValue
        Set-ItemProperty -LiteralPath $compareCmdKey -Name '(Default)' -Value $compareCommand
    }
}

Write-Host "Registered LovelyCompare Windows Explorer context menu entries (HKCU)." -ForegroundColor Green
Write-Host "  Executable : $resolvedExePath"
Write-Host "  Helper     : $handlerScriptPath"
Write-Host "  Left pick  : $(Join-Path $appDataDir 'shell_left_pick.txt')"
