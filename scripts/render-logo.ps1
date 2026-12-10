#requires -version 5.1
<#
.SYNOPSIS
    把 assets/logo 下的 SVG 渲染成 PNG（无外部依赖，复用本机 Edge/Chrome 无头模式）。
.DESCRIPTION
    不写死任何盘符：浏览器路径通过注册表 App Paths + PATH + 环境变量目录探测。
    输出目录：assets/logo/png
.EXAMPLE
    scripts\render-logo.ps1
#>
[CmdletBinding()]
param(
    [int]$TimeoutSeconds = 45
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$logoDir = Join-Path $root 'assets\logo'
$pngDir = Join-Path $logoDir 'png'
$cacheDir = Join-Path $root '.cache\logo-render'
New-Item -ItemType Directory -Force -Path $pngDir, $cacheDir | Out-Null

function Find-Browser {
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe'
    )
    foreach ($k in $keys) {
        $p = (Get-ItemProperty -Path $k -ErrorAction SilentlyContinue).'(default)'
        if ($p -and (Test-Path $p)) { return $p }
    }
    foreach ($n in 'msedge.exe', 'chrome.exe') {
        $cmd = Get-Command $n -ErrorAction SilentlyContinue
        if ($cmd) { return $cmd.Source }
    }
    $bases = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:LOCALAPPDATA) | Where-Object { $_ }
    foreach ($b in $bases) {
        foreach ($rel in 'Microsoft\Edge\Application\msedge.exe', 'Google\Chrome\Application\chrome.exe') {
            $p = Join-Path $b $rel
            if (Test-Path $p) { return $p }
        }
    }
    return $null
}

$browser = Find-Browser
if (-not $browser) {
    throw "未找到 Edge/Chrome，无法渲染 SVG（也可以直接用浏览器打开 assets\logo\preview-brand.html 截图）"
}
Write-Host "浏览器: $browser" -ForegroundColor Cyan

$jobs = @(
    @{ Svg = 'usbav-log-mark.svg'; Png = 'mark-1024.png'; W = 1024; H = 1024 },
    @{ Svg = 'usbav-log-mark.svg'; Png = 'mark-512.png'; W = 512; H = 512 },
    @{ Svg = 'usbav-log-mark.svg'; Png = 'mark-256.png'; W = 256; H = 256 },
    @{ Svg = 'usbav-log-mark-small.svg'; Png = 'mark-small-128.png'; W = 128; H = 128 }
)

function Invoke-Shot([string]$uri, [string]$out, [int]$w, [int]$h, [int]$idx) {
    $profile = Join-Path $cacheDir "profile-$idx"
    if (Test-Path $profile) { Remove-Item $profile -Recurse -Force -ErrorAction SilentlyContinue }
    $args = @(
        '--headless=new', '--disable-gpu', '--hide-scrollbars',
        '--no-first-run', '--no-default-browser-check',
        "--user-data-dir=$profile", '--force-device-scale-factor=1',
        '--virtual-time-budget=2000',
        "--window-size=$w,$h", "--screenshot=$out", $uri
    )
    $p = Start-Process -FilePath $browser -ArgumentList $args -PassThru -WindowStyle Hidden
    if (-not $p.WaitForExit($TimeoutSeconds * 1000)) {
        try { $p.Kill() } catch { }
        Write-Warning "渲染超时: $out"
    }
    if (-not (Test-Path $out)) { Write-Warning "未生成: $out" }
    else { Write-Host ("  OK {0} ({1} KB)" -f (Split-Path -Leaf $out), [math]::Round((Get-Item $out).Length / 1KB, 1)) -ForegroundColor Green }
}

$i = 0
foreach ($j in $jobs) {
    $i++
    $uri = 'file:///' + ((Join-Path $logoDir $j.Svg) -replace '\\', '/')
    Invoke-Shot $uri (Join-Path $pngDir $j.Png) $j.W $j.H $i
}

# 品牌展示图（深色）
$sheetUri = 'file:///' + ((Join-Path $logoDir 'preview-brand.html') -replace '\\', '/')
$sheetOut = Join-Path $root 'docs\assets\brand-sheet.png'
Invoke-Shot $sheetUri $sheetOut 1400 900 99

Write-Host "完成。图标再生成：scripts\build-env.bat pnpm tauri icon assets\logo\png\mark-1024.png" -ForegroundColor Cyan
