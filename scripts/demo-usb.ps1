#requires -version 5.1
<#
.SYNOPSIS
    生成演示用「模拟 U 盘」目录（无硬件也能演示完整链路）。
.DESCRIPTION
    造 4 个文件：一个 autorun.inf（蠕虫入口）、一个双扩展名伪装文件、
    一份正常 PDF 与一份说明文件，用来演示「插盘 → 弹窗 → 发现 2 项威胁」。
.PARAMETER Root
    输出目录，默认 <repo>\.devdata\demo-usb
.EXAMPLE
    scripts\demo-usb.ps1
#>
[CmdletBinding()]
param(
    [string]$Root = ''
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($Root)) {
    $Root = Join-Path $repo '.devdata\demo-usb'
}

if (Test-Path $Root) { Remove-Item $Root -Recurse -Force }
New-Item -ItemType Directory -Force -Path (Join-Path $Root '资料') | Out-Null

# 典型的 U 盘蠕虫入口
@"
[autorun]
open=setup.exe
icon=setup.exe
"@ | Set-Content (Join-Path $Root 'autorun.inf') -Encoding utf8

# 双扩展名伪装：肉眼像 PDF，实际是 exe
"%PDF-1.4 (demo placeholder)
This file pretends to be a PDF but is an executable." | Set-Content (Join-Path $Root '发票.pdf.exe') -Encoding utf8

# 干净文件
'月度报表（正常文件）' | Set-Content (Join-Path $Root '资料\report.pdf') -Encoding utf8
'U 盘说明：本盘用于演示 USBAV-Log' | Set-Content (Join-Path $Root 'readme.txt') -Encoding utf8

Write-Host "演示盘已生成: $Root" -ForegroundColor Green
Get-ChildItem $Root -Recurse -File | ForEach-Object {
    Write-Host ("  {0,-16} {1,6} B" -f $_.Name, $_.Length)
}

Write-Host ""
Write-Host "演示方式（任选其一）：" -ForegroundColor Cyan
Write-Host "  1) 无界面扫描（看结论）："
Write-Host "     `$env:USBAV_DB_PATH='<repo>\.devdata\demo.db'"
Write-Host "     src-tauri\target\debug\usbav-log.exe --scan `"$Root`""
Write-Host ""
Write-Host "  2) 图形界面（看弹窗与进度）："
Write-Host "     `$env:USBAV_DEBUG_FAKE_USB='1'"
Write-Host "     `$env:USBAV_FAKE_USB_ROOT=`"$Root`""
Write-Host "     `$env:USBAV_DB_PATH='<repo>\.devdata\demo.db'"
Write-Host "     scripts\build-env.bat pnpm tauri dev"
Write-Host ""
Write-Host "  3) 真实 U 盘：插入后自动扫描，无需任何环境变量（安装版/绿色版均可）" -ForegroundColor Cyan
