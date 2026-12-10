#requires -version 5.1
<#
.SYNOPSIS
    把 ClamAV 放进 USBAV-Log 的 tools\clamav，程序会自动启用 clamav 引擎。
.DESCRIPTION
    - 需要 ClamAV Windows 版压缩包（官方发布页下载；本仓库不内置可执行文件）
    - 脚本把 clamscan.exe 及其 DLL 复制到 tools\clamav\
    - 病毒库放到 tools\clamav\database\（main.cvd/daily.cvd/bytecode.cvd）
    - 可用 -CvdFrom 指定已有 cvd 目录，避免重复下载
.EXAMPLE
    scripts\install-clamav.ps1 -Zip D:\downloads\clamav-1.4.2.win.x64.zip
.EXAMPLE
    scripts\install-clamav.ps1 -DatabaseOnly -CvdFrom .devdata\cvd
#>
[CmdletBinding()]
param(
    [string]$Zip = "",
    [string]$Dest = "",
    [switch]$DatabaseOnly,
    [string]$CvdFrom = "",
    [switch]$SkipDownload
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
if (-not $Dest) { $Dest = Join-Path $root "src-tauri\tools\clamav" }
$dbDir = Join-Path $Dest "database"
New-Item -ItemType Directory -Force -Path $Dest, $dbDir | Out-Null

Write-Host "[1/3] 目标目录: $Dest" -ForegroundColor Cyan

if (-not $DatabaseOnly) {
    if (-not $Zip -or -not (Test-Path $Zip)) {
        throw "缺少 ClamAV 压缩包：请用 -Zip 指定 clamav-*.win.x64.zip（从官方发布页下载）"
    }
    $tmp = Join-Path $env:TEMP ("clamav_" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    Write-Host "[2/3] 解压 $Zip ..." -ForegroundColor Cyan
    Expand-Archive -Path $Zip -DestinationPath $tmp -Force
    $scan = Get-ChildItem $tmp -Recurse -Filter "clamscan.exe" | Select-Object -First 1
    if (-not $scan) { throw "压缩包里没有 clamscan.exe，确认下载的是 Windows x64 版" }
    $base = $scan.Directory.FullName
    Copy-Item (Join-Path $base "clamscan.exe") $Dest -Force
    Get-ChildItem $base -Filter "*.dll" -ErrorAction SilentlyContinue | Copy-Item -Destination $Dest -Force
    Write-Host "   已复制: $($scan.Name) + $((Get-ChildItem $base -Filter '*.dll').Count) 个 DLL" -ForegroundColor Green
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
} else {
    Write-Host "[2/3] 仅安装病毒库（不复制 clamscan.exe）" -ForegroundColor Yellow
}

Write-Host "[3/3] 准备病毒库 ..." -ForegroundColor Cyan
$files = @("main.cvd", "daily.cvd", "bytecode.cvd")
if ($CvdFrom -and (Test-Path $CvdFrom)) {
    foreach ($f in $files) {
        $src = Join-Path $CvdFrom $f
        if (Test-Path $src) {
            Copy-Item $src (Join-Path $dbDir $f) -Force
            Write-Host "   复制 $f ($([math]::Round((Get-Item $src).Length/1MB,1)) MB)" -ForegroundColor Green
        }
    }
} elseif (-not $SkipDownload) {
    $ua = "ClamAV/1.4.0 (OS: windows)"
    foreach ($f in $files) {
        $out = Join-Path $dbDir $f
        Write-Host "   下载 $f ..." -ForegroundColor Cyan
        & curl.exe -s -L --max-time 900 -A $ua -o $out "https://database.clamav.net/$f"
        if (Test-Path $out) {
            Write-Host "   $f ($([math]::Round((Get-Item $out).Length/1MB,1)) MB)" -ForegroundColor Green
        }
    }
}

$exe = Join-Path $Dest "clamscan.exe"
if (Test-Path $exe) {
    Write-Host "验证版本：" -ForegroundColor Cyan
    & $exe --version
    Write-Host "`n完成。程序启动时会自动识别 tools\clamav\clamscan.exe 并启用 clamav 引擎。" -ForegroundColor Green
    Write-Host "若要随安装包分发，请把 src-tauri/tools/clamav 加入 tauri.conf.json 的 bundle.resources。" -ForegroundColor Yellow
} else {
    Write-Host "`n当前只装了病毒库，还没有 clamscan.exe；把官方 Windows 包解压后重跑 -Zip 即可启用。" -ForegroundColor Yellow
}
