<#
.SYNOPSIS
    Unregisters LovelyCompare context menu entries from Windows Explorer (HKCU, no administrator privileges required).

.DESCRIPTION
    Cleanly removes all HKCU:\Software\Classes registry keys created by
    register-windows-context-menu.ps1 as well as the transient shell helper script
    in %APPDATA%\LovelyCompare (preserving user config, sessions, rules, and history).

.PARAMETER KeepSavedSelection
    If specified, retains %APPDATA%\LovelyCompare\shell_left_pick.txt.

.EXAMPLE
    .\scripts\unregister-windows-context-menu.ps1
    .\scripts\unregister-windows-context-menu.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $false)]
    [switch]$KeepSavedSelection
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$keysToRemove = @(
    'HKCU:\Software\Classes\*\shell\LovelyCompare.SetLeft',
    'HKCU:\Software\Classes\*\shell\LovelyCompare.CompareWithLeft',
    'HKCU:\Software\Classes\Directory\shell\LovelyCompare.SetLeft',
    'HKCU:\Software\Classes\Directory\shell\LovelyCompare.CompareWithLeft',
    'HKCU:\Software\Classes\Directory\Background\shell\LovelyCompare.SetLeft',
    'HKCU:\Software\Classes\Directory\Background\shell\LovelyCompare.CompareWithLeft'
)

$removedCount = 0
foreach ($keyPath in $keysToRemove) {
    if (Test-Path -LiteralPath $keyPath) {
        if ($PSCmdlet.ShouldProcess($keyPath, 'Remove HKCU Explorer context menu key')) {
            Remove-Item -LiteralPath $keyPath -Recurse -Force
            $removedCount++
        }
    }
}

$appDataDir = Join-Path $env:APPDATA 'LovelyCompare'
$handlerScriptPath = Join-Path $appDataDir 'shell-context-handler.ps1'
if (Test-Path -LiteralPath $handlerScriptPath -PathType Leaf) {
    if ($PSCmdlet.ShouldProcess($handlerScriptPath, 'Remove Explorer context menu helper script')) {
        Remove-Item -LiteralPath $handlerScriptPath -Force
    }
}

if (-not $KeepSavedSelection) {
    $leftPickFile = Join-Path $appDataDir 'shell_left_pick.txt'
    if (Test-Path -LiteralPath $leftPickFile -PathType Leaf) {
        if ($PSCmdlet.ShouldProcess($leftPickFile, 'Remove saved left-pick path file')) {
            Remove-Item -LiteralPath $leftPickFile -Force
        }
    }
}

Write-Host "Unregistered LovelyCompare Windows Explorer context menu entries ($removedCount registry key(s) removed)." -ForegroundColor Green
