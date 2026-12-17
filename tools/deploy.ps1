# 一键装机：把打包好的 zip 推到手机并安装，然后回读校验
# 用法:
#   .\deploy.ps1                  自动取 dist 下最新的 zip
#   .\deploy.ps1 -Zip ..\dist\x.zip
#   .\deploy.ps1 -NoClean         装完不删手机上的临时包
#   .\deploy.ps1 -Start           装完热启动 service.sh（不重启设备）
#   .\deploy.ps1 -Device <序列号> 指定设备（默认自动选唯一在线设备）
#
# 只做安装与校验，绝不重启设备。
param(
    [string]$Zip = '',
    [switch]$NoClean,
    [switch]$Start,
    [string]$Adb = '',
    [string]$Device = ''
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

# ---- 1b. 选设备：多设备必须带 -s，否则 adb 直接 more than one device ----
$online = @(& $Adb devices 2>&1 | ForEach-Object { if ("$_" -match '^(\S+)\s+device\s*$') { $Matches[1] } })
if ([string]::IsNullOrWhiteSpace($Device)) {
    if ($online.Count -eq 1) { $Device = $online[0] }
    elseif ($online.Count -eq 0) { throw '没有在线设备：先 adb connect 或插上数据线' }
    else { throw ("有 $($online.Count) 台在线设备，用 -Device 指定一台：`n" + ($online -join "`n")) }
} elseif ($online -notcontains $Device) {
    throw "设备 $Device 不在线。当前在线：`n$($online -join "`n")"
}

# 设备命令统一走 base64：整段 sh 压 LF 后 base64，设备侧 echo <b64> | base64 -d | su -c sh。
# 不再用 "su -c '...'" 拼字符串——引号、$、重定向、管道会被 PowerShell / adb / sh 某一层吃掉，
# 表现是"打印了成功但脚本根本没跑"，不报错、不留痕。
function Dev([string]$cmd) {
    $c = $cmd -replace "`r`n", "`n" -replace "`r", "`n"
    $b = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($c))
    $o = & $Adb -s $Device shell "echo $b | base64 -d | su -c sh" 2>&1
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
Write-Output "[设备] $Device"

# adb 把进度与提示写到 stderr；PS 5.1 在 Stop 下会把 stderr 当成终止性错误。
# 这一段只放宽原生程序的错误提升，后面每一步都自己查 $LASTEXITCODE 或输出内容。
$ErrorActionPreference = 'Continue'

# ---- 4. 推送 ----
$remote = "/data/local/tmp/$id-deploy.zip"
Write-Output "[推送] -> $remote"
& $Adb -s $Device push $Zip $remote 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'adb push 失败' }

# ---- 5. 安装 ----
Write-Output '[安装] magisk --install-module'
$install = Dev "magisk --install-module $remote"
$install | ForEach-Object { Write-Output "  $_" }
if ($install -match '! |Installation failed|Failed!') { throw '安装器报告失败，检查上面的输出' }

# ---- 6. 回读校验 ----
$modDir = "/data/adb/modules/$id"
$real = Dev "cat $modDir/module.prop 2>/dev/null"
if (-not $real -or ($real -join '') -match 'No such file') {
    throw "安装后找不到模块目录：$modDir"
}

$rp = @{}
foreach ($l in $real) {
    if ($l -match '^\s*([A-Za-z0-9_.-]+)\s*=(.*)$') { $rp[$Matches[1]] = $Matches[2].Trim() }
}

# ---- 6.2 在装模块不会覆盖活动目录（v4.1.7 修，v4.2.1 改整目录替换）----
# magisk --install-module 在模块「已安装且未被禁用」时不会改写 /data/adb/modules/<id>，
# 新文件落在 /data/adb/modules_update/<id> 等下次开机才切过去。旧脚本只看 module.prop 就报
# 「已落位」，结果活动目录里仍是上一版 .sh，热重启后跑的还是旧逻辑。
# v4.2.1 起整目录替换：白名单拷贝会漏掉 bin/，导致新编译的二进制永远进不了活动目录。
$stage = "/data/adb/modules_update/$id"
$hasStage = Dev "test -d $stage && echo yes"
if ("$hasStage".Trim() -eq 'yes') {
    Write-Output "[同步] 暂存区 -> 活动目录（整目录替换）：$stage -> $modDir"
    $act = "set -e; rm -rf $modDir; mv $stage $modDir; rm -f $modDir/update $modDir/remove; " +
           "chmod 755 $modDir/bin/* 2>/dev/null; chmod 755 $modDir/*.sh 2>/dev/null; " +
           "chmod 755 $modDir/page/cgi-bin/*.cgi 2>/dev/null"
    Dev $act | Out-Null
    $real = Dev "cat $modDir/module.prop 2>/dev/null"
    $rp = @{}
    foreach ($l in $real) {
        if ($l -match '^\s*([A-Za-z0-9_.-]+)\s*=(.*)$') { $rp[$Matches[1]] = $Matches[2].Trim() }
    }
    $binInfo = (Dev "ls -l $modDir/bin/ghrp 2>/dev/null") -join ''
    if ($binInfo.Trim()) { Write-Output "[二进制] $($binInfo.Trim())" }
}
if ($rp['version'] -ne $ver) {
    throw "版本不一致：期望 $ver，实际 $($rp['version'])"
}
Write-Output "[校验] 落位正常：$modDir  version=$($rp['version']) versionCode=$($rp['versionCode'])"

# ---- 6.3 文件级对账（v4.2.9）----
# 只按 module.prop 判「已落位」不可靠：按包内清单逐个比 md5，不一致的直接覆盖。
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
$md5out = Dev "md5sum $remoteArgs 2>/dev/null"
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
        & $Adb -s $Device push $src $tmp 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "push 失败：$r" }
        Dev "cp $tmp $modDir/$r && rm -f $tmp" | Out-Null
        Write-Output "       + $r"
    }
    $md5out2 = Dev "md5sum $remoteArgs 2>/dev/null"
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
Dev "chmod 755 $modDir/bin/* 2>/dev/null; chmod 755 $modDir/*.sh 2>/dev/null" | Out-Null

# ---- 6.5 热启动（可选）：不重启设备直接把常驻进程拉起来 ----
# 骨架默认只装到磁盘、等下次开机生效。本模块验证流程禁止真重启，所以加 -Start：
# 调模块自己的 service.sh（自带旧实例清理），拉起后立即回读进程，不空等周期赌预热。
if ($Start) {
    Write-Output '[启动] service.sh（热启动，不重启设备）'
    # v4.8.6：service.sh 改成「按 PID 选主」（老实例活着时新实例直接 exit 3），
    # 热启动要生效必须先停掉现有实例，否则装完跑的还是旧进程里的旧函数。
    # 停机走模块自己的 --stop 子命令：归属判据只有 lib/proc.sh 一份，脚本里再写一遍 pkill 会漂移
    # （相对路径起的实例 pkill 匹配不到，实测漏杀后两份实例并存）。
    Dev "sh $modDir/service.sh --stop 2>/dev/null; sleep 1" | Out-Null
    # 前台同步跑，不用 setsid + & 后台派生。后台派生后立刻 pgrep，进程还没派生完就判「不全」并 throw
    # （实测 v5.1.8 装完三进程全空、服务实际在 14 秒后才起来）：判据在赌派生速度，不验代码路径。
    # 改成前台等 service.sh 自己走完（它内部等到 443 真监听才返回），返回后立刻查一次，deploy 不再空等。
    # GHSNI_FAST 跳过「等开机完成最多 2 分钟」那段，热启动不需要它。
    # 变量不能叫 $start：switch 参数 $Start 与它是同一个变量（PowerShell 变量名不分大小写），
    # 赋值会触发「String 转 SwitchParameter」的类型异常，热启动整段静默失效。
    $startCmd = "cd $modDir; GHSNI_FAST=1 sh $modDir/service.sh"
    $svcOut = Dev $startCmd
    # service.sh 已在前台跑完（内部等到 443 监听才返回），进程派生已完成，这里立刻回读就是结果。
    $ps = Dev "pgrep -f ciadpi | wc -l; pgrep -f sentinel.sh | wc -l; pgrep -f 'bin/ghrp' | wc -l"
    $nums = @($ps | ForEach-Object { ($_ -replace '\s','') } | Where-Object { $_ -match '^\d+$' })
    if ($nums.Count -ge 3) {
        Write-Output ("[进程] ciadpi={0} sentinel={1} ghrp={2}" -f $nums[0], $nums[1], $nums[2])
        $ok = (([int]$nums[0]) -ge 1) -and (([int]$nums[1]) -ge 1) -and (([int]$nums[2]) -ge 1)
    } else { $ok = $false }
    $st = Dev "ls /data/adb/ghsni 2>/dev/null | wc -l"
    $n = (($st -join '') -replace '\s','')
    Write-Output "[状态] /data/adb/ghsni 条目 $n"
    if (-not $ok) { throw '热启动后进程不全，看 /data/adb/ghsni/log' }
    Write-Output '[校验] 三进程俱在'
    # 进程数只能证明「有东西在跑」，证明不了跑的是刚装进去的那份二进制。
    # 实测 v5.1.7 装完三进程俱在，bin/ghrp 已是新指纹，而运行中的 ghrp 还是上一版进程
    # （--stop 当时只停脚本实例、不停常驻进程，热启动被 _svc_ready 判就绪后 exit 3 让位）。
    # 这里直接拿运行中进程的 /proc/<pid>/exe 与模块里的二进制比对内容，不同就是切换失败。
    # 用 here-string 原样给 sh，不在 PowerShell 双引号里拼 $1 / 引号：PowerShell 先展开再交给
    # base64，`$1` 漏一个反引号就变成 awk '{print }'，实测报 sh:<stdin>:noclosingquote。
    $liveScript = @'
p=$(pidof ghrp | head -1)
if [ -n "$p" ] && [ -r /proc/$p/exe ]; then sha256sum /proc/$p/exe | cut -d' ' -f1; else echo none; fi
'@
    $live = Dev $liveScript
    $liveHash = (($live -join '') -replace '\s','').ToLower()
    $disk = Dev "sha256sum $modDir/bin/ghrp | cut -d' ' -f1"
    $diskHash = (($disk -join '') -replace '\s','').ToLower()
    if ($liveHash -ne $diskHash) {
        throw ("运行中的 ghrp 不是刚装的二进制：进程=" + $liveHash + " 磁盘=" + $diskHash + "，热启动没换成新版")
    }
    Write-Output ("[校验] 运行中的 ghrp 与模块二进制一致：" + $diskHash.Substring(0,12))
}

# ---- 7. 清理临时包 ----
if (-not $NoClean) {
    Dev "rm -f $remote" | Out-Null
    Write-Output '[清理] 已删除手机上的临时包'
}

Write-Output ''
Write-Output '安装完成。模块在下次开机生效（本脚本不会重启设备）。'
