# 模块基线 · 记上传基线
# 用法: .\tools\mark-uploaded.ps1 [-Root <模块目录>]
# 作用: 把当前 versionCode 写进 <模块目录>\.upload-baseline（一行纯数字）。
#       tools\check.ps1 第 ⑧ 项据此算「距上次上传升了几个版本」，满 5 个提醒推仓库。
#       推完 Release 就跑一次。没推就跑，等于把「还没上传」记成「刚上传完」，提醒会被推迟，
#       所以它不是打包流程的一部分，只在真的传完之后手动执行。
param([string]$Root = '')

$ErrorActionPreference = 'Stop'

# 默认取本脚本上一级（tools\ 的父目录就是模块根）。
if ([string]::IsNullOrWhiteSpace($Root)) {
    $Root = Split-Path -Parent $PSScriptRoot
}
if (-not (Test-Path -LiteralPath $Root -PathType Container)) {
    Write-Output "[FAIL] 模块目录不存在: $Root"
    exit 1
}
$Root = (Resolve-Path -LiteralPath $Root).Path

$mp = Join-Path $Root 'module.prop'
if (-not (Test-Path -LiteralPath $mp)) {
    Write-Output "[FAIL] 找不到 $mp"
    exit 1
}

# versionCode 是基线唯一的取值来源：check.ps1 只认它是纯数字，读不到就无法记账。
$mc = Select-String -LiteralPath $mp -Pattern '^\s*versionCode\s*=\s*(\d+)' | Select-Object -First 1
if (-not $mc) {
    Write-Output "[FAIL] module.prop 里没有 versionCode，无法记基线"
    exit 1
}
$code = [int]$mc.Matches[0].Groups[1].Value
if ($code -le 0) {
    Write-Output "[FAIL] versionCode 取值异常: $code"
    exit 1
}

$bf = Join-Path $Root '.upload-baseline'
$old = '（无）'
if (Test-Path -LiteralPath $bf) {
    $t = (Get-Content -LiteralPath $bf -Raw -ErrorAction SilentlyContinue)
    if ($null -ne $t -and $t.Trim()) { $old = $t.Trim() }
}

# 不带 BOM：check.ps1 用 '^\d+$' 判内容，BOM 会让这条正则不匹配，反被判成"内容不是数字"。
[IO.File]::WriteAllText($bf, "$code`n", (New-Object Text.UTF8Encoding($false)))

Write-Output "[ OK ] 上传基线已写入: $code（旧基线: $old）"
Write-Output "       文件: $bf"
Write-Output "       之后每升 5 个 versionCode，check.ps1 会提醒该推仓库了"
exit 0
