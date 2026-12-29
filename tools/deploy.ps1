# 一键装机：把 dist 下的 zip 装进手机，走 Magisk 官方安装器
#
# 用法:
#   .\deploy.ps1               装最新包（与在 Magisk 里手动刷 zip 完全同一条路径）
#   .\deploy.ps1 -Activate     装完立刻生效：合并 modules_update、删 update 标记、拉起 service.sh
#   .\deploy.ps1 -Zip <路径>   指定包
#   .\deploy.ps1 -NoClean      保留手机上的临时 zip
#   .\deploy.ps1 -Adb <路径>   指定 adb.exe
#   .\deploy.ps1 -Device <序列号>  指定设备（默认自动选唯一在线设备）
#
# 为什么坚持走官方安装器：
#   customize.sh 里有 REPLACE 处理、set_perm_recursive 权限、API/架构校验、
#   modules_update 中转、update 标记。自己解压落位能快半秒，但模块带 system/
#   时权限和挂载状态就是错的。这里只压 adb 往返，安装流程一步不省。
#
# 关于"生效"：
#   Magisk 的标准语义是装进 /data/adb/modules_update/<id>，重启时合并进 modules。
#   -Activate 在电脑侧先判断模块有没有实质 system 替换：
#     没有 -> 直接合并到 modules、删 update 标记、热启动 service.sh，立刻生效；
#     有   -> 拒绝热激活并说明必须重启，避免挂载状态与 Magisk 预期不一致。
#
# 本脚本绝不重启设备。

param(
    [string]$Zip = '',
    [switch]$Activate,
    [switch]$NoClean,
    [string]$Adb = '',
    [string]$Device = ''
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot

function Now { [DateTime]::Now.ToString('HH:mm:ss.fff') }
function Step($msg) { Write-Output ("[{0}] {1}" -f (Now), $msg) }

$total = [Diagnostics.Stopwatch]::StartNew()

# ---- 1. 找 adb ----
if ([string]::IsNullOrWhiteSpace($Adb)) {
    $cands = @(
        'C:\Users\83845\platform-tools\adb.exe',
        (Join-Path $env:LOCALAPPDATA 'Android\Sdk\platform-tools\adb.exe')
    )
    $Adb = $cands | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $Adb) {
        $c = Get-Command adb -ErrorAction SilentlyContinue
        if ($c) { $Adb = $c.Source }
    }
}
if (-not $Adb -or -not (Test-Path -LiteralPath $Adb)) { throw '找不到 adb.exe，用 -Adb 指定路径' }

# ---- 1b. 选设备 ----
# 机器上常常同时挂着手机和模拟器，不带 -s 的 adb 会直接 "more than one device"，
# 脚本连第一步都过不去。这里统一解析一次，后面所有 adb 调用都带 -s。
$online = @(& $Adb devices 2>&1 | ForEach-Object { if ("$_" -match '^(\S+)\s+device\s*$') { $Matches[1] } })
if ([string]::IsNullOrWhiteSpace($Device)) {
    if ($online.Count -eq 1) {
        $Device = $online[0]
    } elseif ($online.Count -eq 0) {
        throw '没有在线设备：先 adb connect 或插上数据线'
    } else {
        throw ("有 $($online.Count) 台在线设备，用 -Device 指定一台：`n" + ($online -join "`n"))
    }
} elseif ($online -notcontains $Device) {
    throw "设备 $Device 不在线。当前在线：`n$($online -join "`n")"
}
Step "设备 $Device"

# 设备命令统一走 base64：把整段 sh 原样交给设备执行。
# 不能再用 "su -c '...'" 拼字符串 —— 命令里带 > /dev/null 2>&1 & 时，
# 会被 PowerShell、adb、sh 中的某一层吃掉，表现是"打印了 ACTIVATED 但脚本根本没跑"，
# 这种失败不报错、不留痕，是最难查的一类。
# 同时必须压成 LF：here-string 带来的 \r 会让 sh 报 unexpected 'do' 之类的假语法错误。
function Dev([string]$cmd) {
    $c = $cmd -replace "`r`n", "`n" -replace "`r", "`n"
    $b = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($c))
    # 超长命令不能塞进 adb shell 参数：有长度上限，超了会被截断，后半段静默丢失。
    # 这里退化成 push 脚本再执行，路径固定，执行完立刻删。
    if ($b.Length -gt 24576) {
        $tmp = Join-Path $env:TEMP ('devcmd-' + [guid]::NewGuid().ToString('N') + '.sh')
        [IO.File]::WriteAllText($tmp, $c, (New-Object Text.UTF8Encoding($false)))
        & $Adb -s $Device push $tmp '/data/local/tmp/devcmd.sh' 2>&1 | Out-Null
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        $o2 = & $Adb -s $Device shell "su -c 'sh /data/local/tmp/devcmd.sh'; rm -f /data/local/tmp/devcmd.sh" 2>&1
        return @($o2 | ForEach-Object { "$_" })
    }    $o = & $Adb -s $Device shell "echo $b | base64 -d | su -c sh" 2>&1
    return @($o | ForEach-Object { "$_" })
}

# ---- 2. 找 zip ----
if ([string]::IsNullOrWhiteSpace($Zip)) {
    $dist = Join-Path $Root 'dist'
    if (-not (Test-Path -LiteralPath $dist)) { throw "没有 dist 目录，先打包：$dist" }
    $Zip = (Get-ChildItem -LiteralPath $dist -Filter *.zip |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName
    if (-not $Zip) { throw 'dist 下没有 zip，先打包' }
}
$distDir = Join-Path $Root 'dist'
$distZipCount = @(Get-ChildItem -LiteralPath $distDir -Filter *.zip -File -ErrorAction SilentlyContinue).Count
if ($distZipCount -le 1) { Write-Output "[提示] dist 只有 $distZipCount 个 zip，没有上一版包作回退锚点；本次出问题只能改代码回退，建议动手改之前先打一个基线包留存（执行者约束 §28）" }
if (-not (Test-Path -LiteralPath $Zip)) { throw "找不到包：$Zip" }
$Zip = (Resolve-Path -LiteralPath $Zip).Path
$zipSize = [math]::Round((Get-Item -LiteralPath $Zip).Length / 1KB, 1)

# ---- 3. 从 zip 内读 module.prop，并判断有没有实质 system 替换 ----
Add-Type -AssemblyName System.IO.Compression.FileSystem
$za = [IO.Compression.ZipFile]::OpenRead($Zip)
try {
    $entry = $za.Entries | Where-Object { $_.FullName -eq 'module.prop' } | Select-Object -First 1
    if (-not $entry) { throw "zip 里没有 module.prop，不是合法模块：$Zip" }
    $sr = New-Object IO.StreamReader($entry.Open())
    $propText = $sr.ReadToEnd()
    $sr.Dispose()

    # 只看 system/ 下除占位文件之外、真正有内容的条目
    $sysReal = @($za.Entries | Where-Object {
        $_.FullName -match '^system/' -and
        $_.FullName -notmatch '/placeholder$' -and
        $_.Length -gt 0
    })
    $hasSystem = ($sysReal.Count -gt 0)
} finally { $za.Dispose() }

$prop = @{}
foreach ($l in ($propText -split "`n")) {
    if ($l -match '^\s*([A-Za-z0-9_.-]+)\s*=(.*)$') { $prop[$Matches[1]] = $Matches[2].Trim() }
}
$id = $prop['id']; $ver = $prop['version']; $code = $prop['versionCode']
if (-not $id) { throw 'module.prop 里没有 id' }
if ($id -cnotmatch '^[a-z][a-z0-9._-]*$') { throw "module.prop 的 id 不合法：$id（小写字母开头，只允许 a-z 0-9 . _ -）" }

Write-Output "[目标] $id  $ver (versionCode $code)"
Write-Output "[包]   $(Split-Path $Zip -Leaf)  $zipSize KB"
Write-Output ("[替换] " + $(if ($hasSystem) { "含 $($sysReal.Count) 个 system 文件，需要重启生效" } else { '无 system 替换，可热激活' }))

$modDir = "/data/adb/modules/$id"
$updDir = "/data/adb/modules_update/$id"
$remote = "/data/local/tmp/$id.install.zip"

# ---- 4. 推送 ----
$tPush = [Diagnostics.Stopwatch]::StartNew()
& $Adb -s $Device push $Zip $remote 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) {
    $devs = (& $Adb devices 2>&1) -join "`n"
    throw "adb push 失败（多设备请先只连一台）。当前设备：`n$devs"
}
$tPush.Stop()
Step ("推送 {0} ms" -f $tPush.ElapsedMilliseconds)

# ---- 5. 安装 + 回读 + 清理，一次 shell 完成 ----
$tInst = [Diagnostics.Stopwatch]::StartNew()
$clean = if ($NoClean) { '' } else { "rm -f $remote" }
# 回读优先 modules，退回 modules_update —— 新装模块文件在 update 目录
$cmd = "magisk --install-module $remote; echo __MB_MARK__; cat $modDir/module.prop 2>/dev/null; echo __MB_UPD__; cat $updDir/module.prop 2>/dev/null; $clean"
$out = Dev $cmd
$tInst.Stop()

$lines = @($out)
$markIdx = -1; $updIdx = -1
for ($i = 0; $i -lt $lines.Count; $i++) {
    if ($lines[$i] -match '__MB_MARK__') { $markIdx = $i }
    if ($lines[$i] -match '__MB_UPD__') { $updIdx = $i }
}
$installLog = if ($markIdx -ge 0) { $lines[0..($markIdx - 1)] } else { $lines }
$propMain = if ($markIdx -ge 0 -and $updIdx -gt ($markIdx + 1)) { $lines[($markIdx + 1)..($updIdx - 1)] }
            elseif ($markIdx -ge 0) { $lines[($markIdx + 1)..($lines.Count - 1)] } else { @() }
$propUpd = if ($updIdx -ge 0) { $lines[($updIdx + 1)..($lines.Count - 1)] } else { @() }

Step ("安装 {0} ms" -f $tInst.ElapsedMilliseconds)

function Parse-Prop($arr) {
    $h = @{}
    foreach ($l in $arr) { if ($l -match '^\s*([A-Za-z0-9_.-]+)\s*=(.*)$') { $h[$Matches[1]] = $Matches[2].Trim() } }
    return $h
}
$rpMain = Parse-Prop $propMain
$rpUpd = Parse-Prop $propUpd

if (-not $rpMain['version'] -and -not $rpUpd['version']) {
    $log = ($installLog | Out-String).Trim()
    throw ("安装后既没有 $modDir 也没有 $updDir 的 module.prop，模块没落位。`n安装器输出：`n$log")
}
$seenVer = if ($rpUpd['version']) { $rpUpd['version'] } else { $rpMain['version'] }
$seenCode = if ($rpUpd['versionCode']) { $rpUpd['versionCode'] } else { $rpMain['versionCode'] }
if ($seenVer -ne $ver) { throw "版本不一致：期望 $ver，实际 $seenVer" }
$where = if ($rpUpd['version']) { 'modules_update（待重启合并）' } else { 'modules（已落位）' }
Step ("校验通过 version=$seenVer versionCode=$seenCode 位置=$where")

# ---- 6. 热激活（可选）----
$activated = $false
if ($Activate) {
    if ($hasSystem) {
        Write-Output '[激活] 模块含 system 替换，热激活会导致挂载状态与 Magisk 预期不一致'
        Write-Output '[激活] 已跳过，必须重启设备后才生效（本次不重启）'
    } else {
        $tAct = [Diagnostics.Stopwatch]::StartNew()
        # 完全替换：删掉 modules 里的旧目录（含 update 标记），把 update 目录整体搬过去
        # 必须用绝对路径执行 service.sh：脚本里的 MODDIR 兜底是 ${0%/*}，
        # 传 "sh service.sh" 时 $0 不含斜杠，兜底会算出 "service.sh" 这个假路径，
        # 打点写不进 run/，动态检测就永远显示"没执行"。Magisk 自己也是传绝对路径。
        $act = "set -e; " +
               "if [ -d $updDir ]; then rm -rf $modDir; mv $updDir $modDir; fi; " +
               "rm -f $modDir/update; " +
               "cd $modDir; if [ -f $modDir/service.sh ]; then ( if command -v setsid >/dev/null 2>&1; then setsid sh $modDir/service.sh >/dev/null 2>&1 & else nohup sh $modDir/service.sh >/dev/null 2>&1 & fi ); fi; " +
               "echo ACTIVATED"
        $ao = Dev $act
        $tAct.Stop()
        if (($ao | Out-String) -match 'ACTIVATED') {
            $activated = $true
            Step ("热激活 {0} ms（已合并到 modules 并拉起 service.sh）" -f $tAct.ElapsedMilliseconds)
        } else {
            Write-Output ('[激活] 失败：' + (($ao | Out-String).Trim()))
        }
    }
}

$total.Stop()
Write-Output ''
Write-Output ("[完成] {0}  ->  {1}" -f $id, $modDir)
$state = if ($activated) { '（已热激活，未重启设备）' } elseif ($hasSystem) { '（含 system 替换，重启后生效，未重启设备）' } else { '（已装好，重启后生效；要立刻生效加 -Activate）' }
Write-Output ("[总耗时] {0:N2} 秒{1}" -f $total.Elapsed.TotalSeconds, $state)
