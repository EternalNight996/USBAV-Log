#requires -version 5.1
<#
.SYNOPSIS
    USBAV-Log 一键打包：构建 -> 收集安装包/绿色版 -> 生成校验清单。
.DESCRIPTION
    不写死任何机器路径：仓库根目录由脚本位置推导，构建工具由 build-env.bat 自动探测。
.PARAMETER SkipBuild
    跳过构建，直接用已有产物重新收集（改文档/改版本号时省时间）。
.EXAMPLE
    scripts\package.ps1
.EXAMPLE
    scripts\package.ps1 -SkipBuild
#>
[CmdletBinding()]
param(
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$confPath = Join-Path $root 'src-tauri\tauri.conf.json'
if (-not (Test-Path $confPath)) { throw "找不到 $confPath" }

$conf = Get-Content $confPath -Raw -Encoding UTF8 | ConvertFrom-Json
$version = $conf.version
$outDir = Join-Path $root "release\$version"
Write-Host "[1/4] 版本 $version" -ForegroundColor Cyan

if (-not $SkipBuild) {
    $bat = Join-Path $root 'scripts\build-env.bat'
    Write-Host "[2/4] 构建（NSIS）..." -ForegroundColor Cyan
    & $bat pnpm tauri build --bundles nsis
    if ($LASTEXITCODE -ne 0) { throw "构建失败（exit $LASTEXITCODE）" }
} else {
    Write-Host "[2/4] 跳过构建" -ForegroundColor Yellow
}

$releaseExe = Join-Path $root 'src-tauri\target\release\usbav-log.exe'
if (-not (Test-Path $releaseExe)) { throw "缺少产物 $releaseExe" }

$nsisDir = Join-Path $root 'src-tauri\target\release\bundle\nsis'
$setup = $null
if (Test-Path $nsisDir) {
    $setup = Get-ChildItem $nsisDir -Filter '*.exe' |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
}

New-Item -ItemType Directory -Force -Path $outDir | Out-Null

if ($setup) {
    $setupName = "USBAV-Log_${version}_x64-setup.exe"
    Copy-Item $setup.FullName (Join-Path $outDir $setupName) -Force
    Write-Host "    安装包: $setupName ($([math]::Round($setup.Length/1MB,1)) MB)" -ForegroundColor Green
} else {
    Write-Warning "未找到 NSIS 安装包（可能未安装 NSIS 依赖或构建被跳过）"
}

# 绿色版：exe + 空 data 目录（启动后自动落到 data\usbav.db）
Write-Host "    生成绿色版..." -ForegroundColor Cyan
$stage = Join-Path $root 'release\.staging'
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path (Join-Path $stage 'data') | Out-Null
# 必须放一个占位文件：Compress-Archive 会丢弃空目录，而便携模式靠 data 目录是否存在来判定
"本目录保存 USBAV-Log 的数据库与运行数据，请勿删除。" | Set-Content (Join-Path $stage 'data\README.txt') -Encoding utf8
Copy-Item $releaseExe (Join-Path $stage 'USBAV-Log.exe') -Force

$portableReadme = @"
USBAV-Log $version · 绿色版使用说明
------------------------------------
1. 解压到任意可写目录（不要放在只读共享盘）。
2. 双击 USBAV-Log.exe 即可，数据保存在本目录 data\ 下。
3. 想放到别处：设置环境变量 USBAV_DB_PATH 指向目标 db 文件。
4. 现场排查：命令行执行  USBAV-Log.exe --probe
5. 作者：梦神
"@
$portableReadme | Set-Content (Join-Path $stage '使用说明.txt') -Encoding utf8

$doc = Join-Path $root 'docs\04-快速上线组合方案.md'
if (Test-Path $doc) { Copy-Item $doc (Join-Path $stage '部署与上线.md') -Force }

$zip = Join-Path $outDir "USBAV-Log_${version}_portable.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
# 离线特征库跟着便携版一起走（exe 同级 tools\signatures\watchlist.bin）
$toolsSrc = Join-Path $root 'src-tauri\tools'
if (Test-Path $toolsSrc) {
  Copy-Item -Path $toolsSrc -Destination (Join-Path $stage 'tools') -Recurse -Force
}
Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip
Remove-Item $stage -Recurse -Force
Write-Host "    绿色版: $(Split-Path -Leaf $zip) ($([math]::Round((Get-Item $zip).Length/1MB,1)) MB)" -ForegroundColor Green

Write-Host "[3/4] 生成 SHA256 校验..." -ForegroundColor Cyan
$hashes = Get-ChildItem $outDir -File |
    Where-Object { $_.Extension -in '.exe', '.zip' } |
    ForEach-Object { "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash)  $($_.Name)" }
$hashes | Set-Content (Join-Path $outDir 'SHA256SUMS.txt') -Encoding utf8
$hashes | ForEach-Object { Write-Host "    $_" }

Write-Host "[4/4] 完成 -> $outDir" -ForegroundColor Green
Get-ChildItem $outDir | Select-Object Name, @{n = 'MB'; e = { [math]::Round($_.Length / 1MB, 1) } } | Format-Table
