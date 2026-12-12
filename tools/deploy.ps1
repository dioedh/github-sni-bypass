# 一键装机：把打包好的 zip 推到手机并安装，然后回读校验
# 用法:
#   .\deploy.ps1                  自动取 dist 下最新的 zip
#   .\deploy.ps1 -Zip ..\dist\x.zip
#   .\deploy.ps1 -NoClean         装完不删手机上的临时包
#
# 只做安装与校验，绝不重启设备。
param(
    [string]$Zip = '',
    [switch]$NoClean,
    [switch]$Start,
    [string]$Adb = ''
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot

# ---- 1. 找 adb ----
if ([string]::IsNullOrWhiteSpace($Adb)) {
    $cands = @(
        'C:\Users\83845\platform-tools\adb.exe',
        (Join-Path $env:LOCALAPPDATA 'Android\Sdk\platform-tools\adb.exe')
    )
    $Adb = $cands | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $Adb) {
        $cmd = Get-Command adb -ErrorAction SilentlyContinue
        if ($cmd) { $Adb = $cmd.Source }
    }
}
if (-not $Adb -or -not (Test-Path -LiteralPath $Adb)) { throw '找不到 adb.exe，用 -Adb 指定路径' }

# ---- 2. 找 zip ----
if ([string]::IsNullOrWhiteSpace($Zip)) {
    $dist = Join-Path $Root 'dist'
    if (-not (Test-Path -LiteralPath $dist)) { throw "没有 dist 目录，先打包：$dist" }
    $Zip = (Get-ChildItem -LiteralPath $dist -Filter *.zip |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName
    if (-not $Zip) { throw 'dist 下没有 zip，先打包' }
}
if (-not (Test-Path -LiteralPath $Zip)) { throw "找不到包：$Zip" }
$Zip = (Resolve-Path -LiteralPath $Zip).Path

# ---- 3. 从 zip 内的 module.prop 取 id/version（以实际产物为准）----
Add-Type -AssemblyName System.IO.Compression.FileSystem
try {
    $za = [IO.Compression.ZipFile]::OpenRead($Zip)
} catch {
    throw "不是有效的 zip 文件：$Zip"
}
try {
    $entry = $za.Entries | Where-Object { $_.FullName -eq 'module.prop' } | Select-Object -First 1
    if (-not $entry) { throw "zip 里没有 module.prop，不是合法模块：$Zip" }
    $sr = New-Object IO.StreamReader($entry.Open())
    $propText = $sr.ReadToEnd()
    $sr.Dispose()
} finally {
    $za.Dispose()
}

$prop = @{}
foreach ($l in ($propText -split "`n")) {
    if ($l -match '^\s*([A-Za-z0-9_.-]+)\s*=(.*)$') { $prop[$Matches[1]] = $Matches[2].Trim() }
}
$id = $prop['id']
$ver = $prop['version']
$code = $prop['versionCode']
if (-not $id) { throw 'module.prop 里没有 id' }

Write-Output "[目标] $id  $ver (versionCode $code)"
Write-Output "[包]   $Zip"

# adb 把进度与提示写到 stderr；PS 5.1 在 Stop 下会把 stderr 当成终止性错误。
# 这一段只放宽原生程序的错误提升，后面每一步都自己查 $LASTEXITCODE 或输出内容。
$ErrorActionPreference = 'Continue'

# ---- 4. 设备检查 ----
$devList = @((& $Adb devices 2>&1) | Where-Object { $_ -match 'device\s*$' } | ForEach-Object { $_.Trim() })
# 只认首行：多设备同时连着时，不猜该装到哪台
if ($devList.Count -eq 0) { throw '没有已连接的设备（adb devices 为空）' }
if ($devList.Count -gt 1) {
    throw ("发现多台设备，请先只连一台：`n  " + ($devList -join "`n  "))
}
Write-Output "[设备] $($devList[0])"

# ---- 5. 推送 ----
$remote = "/data/local/tmp/$id-deploy.zip"
Write-Output "[推送] -> $remote"
& $Adb push $Zip $remote 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'adb push 失败' }

# ---- 6. 安装 ----
Write-Output '[安装] magisk --install-module'
$install = & $Adb shell "su -c 'magisk --install-module $remote'" 2>&1
$install | ForEach-Object { Write-Output "  $_" }
if ($install -match '! |Installation failed|Failed!') { throw '安装器报告失败，检查上面的输出' }

# ---- 7. 回读校验 ----
$modDir = "/data/adb/modules/$id"
$real = & $Adb shell "su -c 'cat $modDir/module.prop 2>/dev/null'" 2>&1
if (-not $real -or $real -match 'No such file') {
    throw "安装后找不到模块目录：$modDir"
}

$rp = @{}
foreach ($l in $real) {
    if ($l -match '^\s*([A-Za-z0-9_.-]+)\s*=(.*)$') { $rp[$Matches[1]] = $Matches[2].Trim() }
}

# ---- 7.2 在装模块不会覆盖活动目录（v4.1.7 修，v4.2.1 改整目录替换）----
# magisk --install-module 在模块「已安装且未被禁用」时不会改写 /data/adb/modules/<id>，
# 新文件落在 /data/adb/modules_update/<id> 等下次开机才切过去。旧脚本只看 module.prop 就报
# 「已落位」，结果活动目录里仍是上一版 .sh，热重启后跑的还是旧逻辑（实测 hosts-conf.sh 少 788 字节）。
# v4.2.1 起按骨架的做法整目录替换：原来按白名单拷 *.sh/config.conf/lib/page，
# 唯独不拷 bin/，导致新编译的 ghrp 永远进不了活动目录（本模块禁止真重启，等于永不生效）。
$stage = "/data/adb/modules_update/$id"
$hasStage = & $Adb shell "su -c 'test -d $stage && echo yes'" 2>&1
if ("$hasStage".Trim() -eq 'yes') {
    Write-Output "[同步] 暂存区 -> 活动目录（整目录替换）：$stage -> $modDir"
    & $Adb shell "su -c 'set -e; rm -rf $modDir; mv $stage $modDir; rm -f $modDir/update $modDir/remove; chmod 755 $modDir/bin/* 2>/dev/null; chmod 755 $modDir/*.sh 2>/dev/null; chmod 755 $modDir/page/cgi-bin/*.cgi 2>/dev/null'" 2>&1 | Out-Null
    $real = & $Adb shell "su -c 'cat $modDir/module.prop 2>/dev/null'" 2>&1
    $rp = @{}
    foreach ($l in $real) {
        if ($l -match '^\s*([A-Za-z0-9_.-]+)\s*=(.*)$') { $rp[$Matches[1]] = $Matches[2].Trim() }
    }
    $binInfo = (& $Adb shell "su -c 'ls -l $modDir/bin/ghrp 2>/dev/null'" 2>&1) -join ''
    if ($binInfo.Trim()) { Write-Output "[二进制] $($binInfo.Trim())" }
}
if ($rp['version'] -ne $ver) {
    throw "版本不一致：期望 $ver，实际 $($rp['version'])"
}
Write-Output "[校验] 落位正常：$modDir  version=$($rp['version']) versionCode=$($rp['versionCode'])"

# ---- 7.3 文件级对账（v4.2.9）----
# 只按 module.prop 判「已落位」是不可靠的：magisk --install-module 在模块已启用时
# 有时连 modules_update 都不生成，脚本照样报「落位正常」，活动目录里却还是上一版
# （实测 cover.sh 少了 800 多字节，热重启跑的是旧逻辑，改了半天不生效）。
# 这里按包内清单逐个比 md5，不一致的直接覆盖，保证热验证看到的就是刚打出来的包。
$za2 = [IO.Compression.ZipFile]::OpenRead($Zip)
$relAll = @()
try {
    foreach ($e in $za2.Entries) { if (-not $e.FullName.EndsWith('/')) { $relAll += $e.FullName } }
} finally { $za2.Dispose() }
$relLocal = @()
foreach ($r in $relAll) {
    if ($r -in @('update', 'remove')) { continue }
    # 安装器侧文件不落到活动目录：META-INF 是刷入脚本，common/ 是安装期公共脚本，
    # 这两个目录比 md5 永远对不上，属于预期差异。
    if ($r -match '^(META-INF|common)/') { continue }
    if (Test-Path -LiteralPath (Join-Path $Root $r)) { $relLocal += $r }
}
$remoteArgs = ($relLocal | ForEach-Object { "$modDir/$_" }) -join ' '
$md5out = & $Adb shell "su -c 'md5sum $remoteArgs 2>/dev/null'" 2>&1
$devMap = @{}
foreach ($l in $md5out) {
    if ("$l" -match '^([0-9a-f]{32})\s+(/.+)$') { $devMap[$Matches[2].Trim()] = $Matches[1] }
}
$need = @()
foreach ($r in $relLocal) {
    $lm = (Get-FileHash -LiteralPath (Join-Path $Root $r) -Algorithm MD5).Hash.ToLower()
    $dm = $devMap["$modDir/$r"]
    if ($dm -ne $lm) { $need += $r }
}
if ($need.Count -eq 0) {
    Write-Output "[对账] $($relLocal.Count) 个文件与包一致"
} else {
    Write-Output "[对账] $($need.Count)/$($relLocal.Count) 个文件不一致，逐个覆盖"
    foreach ($r in $need) {
        $src = Join-Path $Root $r
        $tmp = '/data/local/tmp/ghsni-up-' + ($r -replace '[\\/]', '_')
        & $Adb push $src $tmp 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "push 失败：$r" }
        & $Adb shell "su -c 'cp $tmp $modDir/$r && rm -f $tmp'" 2>&1 | Out-Null
        Write-Output "       + $r"
    }
    $md5out2 = & $Adb shell "su -c 'md5sum $remoteArgs 2>/dev/null'" 2>&1
    $devMap2 = @{}
    foreach ($l in $md5out2) {
        if ("$l" -match '^([0-9a-f]{32})\s+(/.+)$') { $devMap2[$Matches[2].Trim()] = $Matches[1] }
    }
    $bad = 0
    foreach ($r in $relLocal) {
        $lm = (Get-FileHash -LiteralPath (Join-Path $Root $r) -Algorithm MD5).Hash.ToLower()
        if ($devMap2["$modDir/$r"] -ne $lm) { $bad++; Write-Output "       ! 仍不一致：$r" }
    }
    if ($bad -gt 0) { throw "对账失败：$bad 个文件覆盖后仍不一致" }
    Write-Output "[对账] 覆盖后全部一致（$($relLocal.Count) 个）"
}
& $Adb shell "su -c 'chmod 755 $modDir/bin/* 2>/dev/null; chmod 755 $modDir/*.sh 2>/dev/null'" 2>&1 | Out-Null

# ---- 7.5 热启动（可选）：不重启设备直接把常驻进程拉起来 ----
# 骨架默认只装到磁盘、等下次开机生效。本模块的验证流程禁止真重启，
# 所以加一个开关：-Start 时调模块自己的 service.sh（它自带旧实例清理），
# 等预热结束后回读三进程与状态目录。
if ($Start) {
    Write-Output '[启动] service.sh（热启动，不重启设备）'
    & $Adb shell "su -c 'cd $modDir && nohup sh service.sh >/dev/null 2>&1 &'" 2>&1 | Out-Null
    Write-Output '[等待] 70 秒，等预热与两进程就位'
    Start-Sleep -Seconds 70
    $ps = & $Adb shell "su -c 'pgrep -f ciadpi | wc -l; pgrep -f sentinel.sh | wc -l'" 2>&1
    $nums = @($ps | ForEach-Object { ($_ -replace '\s','') } | Where-Object { $_ -match '^\d+$' })
    if ($nums.Count -ge 2) {
        Write-Output ("[进程] ciadpi={0} sentinel={1}" -f $nums[0], $nums[1])
        $ok = (([int]$nums[0]) -ge 1) -and (([int]$nums[1]) -ge 1)
    } else { $ok = $false }
    $st = & $Adb shell "su -c 'ls /data/adb/ghsni 2>/dev/null | wc -l'" 2>&1
    $n = (($st -join '') -replace '\s','')
    Write-Output "[状态] /data/adb/ghsni 条目 $n"
    if (-not $ok) { throw '热启动后进程不全，看 /data/adb/ghsni/log' }
    Write-Output '[校验] 两进程俱在'
}
# ---- 8. 清理临时包 ----
if (-not $NoClean) {
    & $Adb shell "su -c 'rm -f $remote'" 2>&1 | Out-Null
    Write-Output '[清理] 已删除手机上的临时包'
}

Write-Output ''
Write-Output '安装完成。模块在下次开机生效（本脚本不会重启设备）。'