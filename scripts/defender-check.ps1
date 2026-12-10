#requires -version 5.1
<#
.SYNOPSIS
    Defender 引擎连通性检查：服务状态 + 病毒库 + 用 EICAR 标准测试文件实扫一次。
.DESCRIPTION
    不修改任何系统设置，只在工作区 .devdata 下临时造一个 EICAR 测试文件，
    调用 USBAV-Log 的 --scan 无界面模式验证「Defender 检出 → 威胁名/路径解析」是否正常。
    注意：实时防护可能在写入瞬间就拦下并隔离该文件，这本身就是检查通过的证据。
.PARAMETER Exe
    USBAV-Log 可执行文件路径，默认取 src-tauri\target\debug\usbav-log.exe
.EXAMPLE
    scripts\defender-check.ps1
#>
[CmdletBinding()]
param(
    [string]$Exe = ''
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($Exe)) {
    $candidates = @(
        (Join-Path $repo 'src-tauri\target\debug\usbav-log.exe'),
        (Join-Path $repo 'src-tauri\target\release\usbav-log.exe'),
        (Join-Path $repo 'USBAV-Log.exe')
    )
    $Exe = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $Exe -or -not (Test-Path $Exe)) { throw "找不到 usbav-log.exe，请用 -Exe 指定" }

Write-Host "=== 1. Defender 状态 ===" -ForegroundColor Cyan
try {
    Get-MpComputerStatus | Select-Object AMServiceEnabled, RealTimeProtectionEnabled,
        AntivirusEnabled, AntivirusSignatureVersion, AntivirusSignatureLastUpdated |
        Format-List
} catch {
    Write-Warning "读取 Defender 状态失败：$($_.Exception.Message)"
}

Write-Host "=== 2. 造 EICAR 测试盘 ===" -ForegroundColor Cyan
$work = Join-Path $repo '.devdata\defender-check'
if (Test-Path $work) { Remove-Item $work -Recurse -Force }
# 「U 盘」单独一个子目录：日志与数据库放在外层，避免扫描时把自己的日志也扫进去
$root = Join-Path $work 'usb'
New-Item -ItemType Directory -Force -Path $root | Out-Null
$eicar = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
Set-Content -Path (Join-Path $root 'eicar-check.com') -Value $eicar -Encoding ascii -NoNewline
Start-Sleep -Seconds 2
Write-Host "  文件仍存在：$(Test-Path (Join-Path $root 'eicar-check.com'))（被实时防护隔离也属正常）"

Write-Host "=== 3. 用 USBAV-Log 扫描 ===" -ForegroundColor Cyan
$env:USBAV_DB_PATH = Join-Path $work 'check.db'
$log = Join-Path $work 'scan.log'
$proc = Start-Process -FilePath $Exe -ArgumentList '--scan', $root -PassThru -Wait `
    -RedirectStandardOutput $log -RedirectStandardError (Join-Path $work 'scan.err') -WindowStyle Hidden
Get-Content $log -Encoding UTF8

Write-Host "=== 4. 结论 ===" -ForegroundColor Cyan
$content = Get-Content $log -Encoding UTF8 -Raw
if ($content -match 'engine=defender') {
    Write-Host "  PASS：Defender 参与了扫描并给出威胁明细" -ForegroundColor Green
} elseif ($content -match 'defender:') {
    Write-Host "  注意：Defender 已参与，但本次未返回威胁明细（见上方 engines 行）" -ForegroundColor Yellow
} else {
    Write-Host "  FAIL：Defender 未参与（见 engines / engine_errors 行）" -ForegroundColor Red
}

# 清理（EICAR 文件可能已被隔离）
Remove-Item $root -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "临时目录已清理：$root"
