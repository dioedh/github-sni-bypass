# 模块基线 · 装机后运行时检测
# suite: 26
#
# 用法:
#   .\tools\verify.ps1                      # 读 module.prop 的 id，自动选唯一在线设备
#   .\tools\verify.ps1 -Device 192.168.1.60:5555
#   .\tools\verify.ps1 -Id mymodule -NoProbe
#   .\tools\verify.ps1 -Json                # 机器可读输出
#
# 与 check.ps1 的分工，边界很硬：
#   check.ps1  = 打包前，只看本地文件，不碰设备（静态）
#   verify.ps1 = 装机后，只看设备状态，不读源码（动态）
#   两者互不调用，互不依赖。check 过不代表能跑，verify 过不代表包是对的。
#
# 判定依据来自骨架内置的生命周期打点：
#   每个阶段执行时写 /data/adb/<id>/run/<stage>.start 和 .end
#     没有 .start        -> 这一段本次开机从未执行
#     有 .start 无 .end  -> 中途退出，或被 post-fs-data 的 10 秒上限强杀
#   打点里的 boot_id 与本次开机不符 -> 那是上一次开机留下的，本次没跑
#   写点不在模块目录里：模块目录升级时整体替换，放在里面的运行数据会丢。
# 如果模块把打点整段删了，本脚本只能说"未见执行记录"，无法定位卡在哪一步。
#
# 效果验收走文件协议：模块根目录必须有 verify.sh，每行输出
#   「名称|OK|说明」 或 「名称|FAIL|说明」，退出码 0 表示全部通过。
# 这个格式只属于本线（zip 型）。另一条骨架（apk 型）走日志协议，
# 它的检测脚本和格式在这里一律不适用，不要混用，也不要照着改过去。
# 骨架不知道每个模块的功能语义，所以不预设任何检查项，只认格式。
#
# 本脚本只读设备，唯一写操作是推送探针到 /data/local/tmp 并在结束后删除。
# 绝不重启设备。

param(
    [string]$Root = '',
    [string]$Id = '',
    [string]$Adb = '',
    [string]$Device = '',
    [switch]$NoProbe,
    [switch]$Json,
    [switch]$Save,
    [int]$RssLimitMB = 512
)

$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($Root)) { $Root = Split-Path -Parent $PSScriptRoot }
$Root = (Resolve-Path -LiteralPath $Root).Path

# ---- 0. 本地 module.prop ----
$propPath = Join-Path $Root 'module.prop'
if (-not (Test-Path -LiteralPath $propPath)) { throw "找不到 $propPath，请在模块目录下运行" }
$prop = @{}
foreach ($l in (Get-Content -LiteralPath $propPath -Encoding UTF8)) {
    if ($l -match '^\s*([A-Za-z0-9_.-]+)\s*=(.*)$') { $prop[$Matches[1]] = $Matches[2].Trim() }
}
if ([string]::IsNullOrWhiteSpace($Id)) { $Id = $prop['id'] }
if ([string]::IsNullOrWhiteSpace($Id)) { throw 'module.prop 里没有 id，用 -Id 指定' }
# 与 check.ps1 同口径：小写字母开头，只允许 a-z 0-9 . _ -。
# check 已经卡掉的 id，这里不该再放行，否则打包前被拒、检测时又认。
if ($Id -cnotmatch '^[a-z][a-z0-9._-]*$') { throw "id 不合法: $Id（小写字母开头，只允许 a-z 0-9 . _ -）" }
$localVer = $prop['version']
$localCode = $prop['versionCode']

# ---- 1. adb 与设备 ----
if ([string]::IsNullOrWhiteSpace($Adb)) {
    $cands = @(
        'C:\Users\83845\platform-tools\adb.exe',
        (Join-Path $env:LOCALAPPDATA 'Android\Sdk\platform-tools\adb.exe')
    )
    $Adb = $cands | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $Adb) { $c = Get-Command adb -ErrorAction SilentlyContinue; if ($c) { $Adb = $c.Source } }
}
if (-not $Adb -or -not (Test-Path -LiteralPath $Adb)) { throw '找不到 adb.exe，用 -Adb 指定路径' }

$devices = @(& $Adb devices 2>&1 |
    Where-Object { $_ -match '^\S+\s+device$' } |
    ForEach-Object { ($_ -split '\s+')[0] })
if ($devices.Count -eq 0) { throw '没有在线设备（无线调试先 adb connect）' }
if ([string]::IsNullOrWhiteSpace($Device)) {
    if ($devices.Count -gt 1) { throw ("有多台设备，用 -Device 指定：" + ($devices -join ', ')) }
    $Device = $devices[0]
}
if ($devices -notcontains $Device) { throw "设备 $Device 不在在线列表：$($devices -join ', ')" }

$hasBase64 = (((& $Adb -s $Device shell 'which base64' 2>&1) -join '')).Trim()
if (-not $hasBase64) { throw '设备上没有 base64，无法安全传命令（toybox 自带，缺了说明系统被裁剪）' }

# 设备命令统一走 base64：避免引号、$、反引号在 adb shell 与 su 之间被层层解析
# 必须先压成 LF：Windows 上的 here-string 带 CRLF，sh 收到 \r 会把 "do" 当成 "do\r"，
# 报 unexpected 'do' 这种看不出原因的语法错误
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

# 下面所有命令都走 su -c。su 不可用时输出只是一行错误文本，会被后面的检查
# 读成"取不到值"，错误信息指错方向，所以先单独确认一次。
$uid = ((Dev 'id -u') -join '').Trim()
if ($uid -ne '0') { throw "设备上 su 不可用（id -u 返回 '$uid'），运行时检测需要 root" }

$modDir = "/data/adb/modules/$Id"
$updDir = "/data/adb/modules_update/$Id"
$dataDir = "/data/adb/$Id"      # 模块数据根：打点/日志/缓存都在这，模块目录只放代码
$runDir = "$dataDir/run"

$rows = New-Object System.Collections.Generic.List[object]
function Add-Row([string]$level, [string]$stage, [string]$msg) {
    $rows.Add([pscustomobject]@{ Level = $level; Stage = $stage; Msg = $msg })
}

# ---- 2. 本次开机的标识与开机时长 ----
$upTxt = ((Dev 'cat /proc/uptime') -join ' ').Trim()
if ([string]::IsNullOrWhiteSpace($upTxt)) { throw '读不到设备开机时长（/proc/uptime 为空），无法判断本次开机' }
$upSec = 0.0
$upFirst = @($upTxt -split '\s+' | Where-Object { $_ }) | Select-Object -First 1
[void][double]::TryParse([string]$upFirst, [ref]$upSec)
$uptimeH = [math]::Round($upSec / 3600.0, 1)

# 本次开机的身份只认 boot_id，不碰时钟：设备时间本身可能没对齐，post-fs-data 阶段写下的时钟时间
# 更是脏的（实测 pfd.end 写的是 48137274，1971 年），拿它比"本次开机时刻"就必然判成"本次没跑过"，
# 真跑过也看不见。boot_id 每次重启都会换，是唯一不受时钟影响的开机标识。
$bootIdNow = ((Dev 'cat /proc/sys/kernel/random/boot_id') -join '').Trim()
if ($bootIdNow -notmatch '^[0-9a-fA-F][0-9a-fA-F-]{15,}$') { throw "读不到设备 boot_id：$bootIdNow" }

# "开机后多久"同样用打点里的开机秒数（/proc/uptime）算，不碰时钟
function RelUp([long]$up) {
    if ($up -lt 0) { return '—' }
    if ($up -lt 60) { return "开机后 $up 秒" }
    if ($up -lt 3600) { return "开机后 $([math]::Round($up/60.0)) 分钟" }
    return "开机后 $([math]::Round($up/3600.0,1)) 小时"
}

# ---- 3. 落位与启用状态（一次取全）----
$stateScript = @'
D=/data/adb/modules/__ID__
U=/data/adb/modules_update/__ID__
for p in "$D/module.prop" "$U/module.prop"; do
  if [ -f "$p" ]; then echo "PROP $p"; else echo "NOPROP $p"; fi
done
for m in disable remove update; do
  if [ -f "$D/$m" ]; then echo "FLAG $m 1"; else echo "FLAG $m 0"; fi
done
if [ -f "$D/module.prop" ]; then echo "VER $(sed -n 's/^version=//p' "$D/module.prop" | head -n 1)"; fi
echo "END"
'@ -replace '__ID__', $Id

$st = Dev $stateScript
# 必须整行精确比较：输出里 "NOPROP /path" 含有 "PROP /path" 这个子串，
# 用 -match 做子串匹配会把"没装"判成"装了"，这条错得很隐蔽
$hasMain = @($st | Where-Object { $_ -eq "PROP $modDir/module.prop" }).Count -gt 0
$hasUpd = @($st | Where-Object { $_ -eq "PROP $updDir/module.prop" }).Count -gt 0
$flag = @{ disable = $false; remove = $false; update = $false }
foreach ($line in $st) {
    if ($line -match '^FLAG (\w+) 1$') { $flag[$Matches[1]] = $true }
}
# 版本行必须带 VER 前缀单独取：不加前缀时"END 的上一行"可能是 FLAG 行，
# module.prop 没有 version 时会读到 "FLAG update 0"，然后误报版本不一致
$devVer = ''
foreach ($line in $st) {
    if ($line -match '^VER (.+)$') { $devVer = $Matches[1].Trim(); break }
}

if ($hasMain) {
    $msg = "已落位 $modDir"
    if ($devVer -and $localVer -and $devVer -ne $localVer) { $msg += "（设备 $devVer / 本地 $localVer 不一致）" }
    Add-Row 'PASS' '安装' $msg
} elseif ($hasUpd) {
    Add-Row 'WARN' '安装' "还在 $updDir，尚未合并进 modules（需要重启）"
} else {
    Add-Row 'FAIL' '安装' "设备上没有 $Id，模块未安装"
}

if (-not $hasMain -and -not $hasUpd) {
    Add-Row 'SKIP' '启用' '未安装，跳过'
} elseif ($flag.disable) {
    Add-Row 'FAIL' '启用' '存在 disable 标记：模块被管理器禁用，所有脚本都不会执行'
} elseif ($flag.remove) {
    Add-Row 'FAIL' '启用' '存在 remove 标记：模块标记为待卸载（删掉该文件可恢复）'
} elseif ($flag.update) {
    Add-Row 'WARN' '启用' '存在 update 标记：本次开机用的是旧版本，重启后才切到新版本'
} else {
    Add-Row 'PASS' '启用' '未被禁用'
}

# ---- 4. 生命周期打点 ----
$markScript = @'
R=/data/adb/__ID__/run
for s in pfd svc boot; do
  for k in start end; do
    f=$R/$s.$k
    if [ -f "$f" ]; then echo "MARK $s.$k $(cat "$f" 2>/dev/null | tr -d '\n')"; fi
  done
done
echo "MARKEND"
'@ -replace '__ID__', $Id

$mk = Dev $markScript
$mark = @{}
foreach ($line in $mk) {
    # 新格式：<boot_id> <开机秒数> [退出码]。首字段必须原样对上本次 boot_id 才算本次执行。
    if ($line -match '^MARK (\w+)\.(\w+) ([0-9a-fA-F][0-9a-fA-F-]{15,}) (\d+)(?: (-?\d+))?$') {
        $rcv = -1
        if ("$($Matches[5])" -ne '') { $rcv = [int]$Matches[5] }
        $mark["$($Matches[1]).$($Matches[2])"] = @{ Boot = $Matches[3]; Up = [long]$Matches[4]; Rc = $rcv; Legacy = $false }
    } elseif ($line -match '^MARK (\w+)\.(\w+) (\d+)(?: (\d+))?$') {
        # 旧格式：时钟时间戳。信息留着让报告说清楚，但不认成本次执行——它本来就是脏的
        $rcv = -1
        if ("$($Matches[4])" -ne '') { $rcv = [int]$Matches[4] }
        $mark["$($Matches[1]).$($Matches[2])"] = @{ Boot = ''; Up = -1; Rc = $rcv; Legacy = $true }
    }
}

$stageName = @{ pfd = 'post-fs-data'; svc = 'service'; boot = 'boot-completed' }
# 只判"模块里确实有这个脚本"的阶段：模块只留 service.sh 是合法形态（骨架也允许按需删），
# 不能因为它没写 post-fs-data.sh 就报"本次未执行"。
$stageFile = @{ pfd = 'post-fs-data.sh'; svc = 'service.sh'; boot = 'boot-completed.sh' }
$stageExists = @{}
foreach ($k in $stageFile.Keys) {
    $stageExists[$k] = Test-Path -LiteralPath (Join-Path $Root $stageFile[$k])
}
$execParts = @()
$neverRan = @()
$halfRan = @()
foreach ($s in @('pfd', 'svc', 'boot')) {
    if (-not $stageExists[$s]) { continue }
    $stKey = "$s.start"
    if (-not $mark.ContainsKey($stKey)) { continue }
    if ($mark[$stKey].Boot -ne $bootIdNow) { continue }   # boot_id 对不上＝上次开机写的，不算本次执行
    $txt = "$($stageName[$s]) $(RelUp $mark[$stKey].Up)"
    if ($mark.ContainsKey("$s.end") -and $mark["$s.end"].Boot -eq $bootIdNow) {
        $rc = $mark["$s.end"].Rc
        if ($rc -ge 0) { $txt += " (退出码 $rc)" }
        $txt += ' ✓'
    } elseif ($s -eq 'svc') {
        # service 阶段天生常驻：supervisor 在死循环里不出来，永远不会写 svc.end。
        # 骨架模板注释写的也是"这是设计如此"，所以不能把缺 end 当异常，
        # 否则每个常驻模块每次检测都白挂一条警告。跑没跑看 start，活着没活着看进程段。
        $txt += ' 常驻运行（无结束标记属正常）'
    } else {
        $txt += ' 无结束标记'
        $halfRan += $stageName[$s]
    }
    $execParts += $txt
}
foreach ($s in @('pfd', 'svc', 'boot')) {
    if (-not $stageExists[$s]) { continue }
    # 文件不存在，或 boot_id 不是本次开机的，都算"本次没执行"
    $k = "$s.start"
    $valid = $mark.ContainsKey($k) -and ($mark[$k].Boot -eq $bootIdNow)
    if (-not $valid) { $neverRan += $stageName[$s] }
}

if (-not $hasMain -and -not $hasUpd) {
    Add-Row 'SKIP' '执行' '未安装，跳过'
} elseif ($execParts.Count -eq 0) {
    # 先分清"模块压根没集成打点"和"集成了但没跑"：
    # 前者是旧模块，本脚本无从而知，判失败属于冤枉；
    # 后者才是真问题，必须报出来。
    $traceMarked = $false
    foreach ($n in @('post-fs-data.sh', 'service.sh', 'boot-completed.sh')) {
        $pp = Join-Path $Root $n
        if (Test-Path -LiteralPath $pp) {
            $tt = Get-Content -LiteralPath $pp -Raw -Encoding UTF8
            if ($tt -match '(pfd|svc|boot)\.start') { $traceMarked = $true }
        }
    }
    if (-not $traceMarked) {
        Add-Row 'SKIP' '执行' '该模块的生命周期脚本里没有打点标记，无法判断执行状态（要启用动态检测，从 模块基线 重新取脚本）'
    } elseif ($mark.Keys.Count -gt 0) {
        $legacy = @($mark.Keys | Where-Object { $mark[$_].Legacy }).Count -gt 0
        $hint = if ($legacy) { '（run/ 里是旧格式的时钟打点，新版打点写 boot_id）' } else { '' }
        Add-Row 'FAIL' '执行' ("有过执行记录，但都不是本次开机写的；本次开机一次都没跑" + $hint)
    } else {
        Add-Row 'FAIL' '执行' "run/ 下没有任何打点（$dataDir/run）：本次开机从未执行（热激活后未重启，或该目录不可写）"
    }
} else {
    # 有阶段跑过，但也有阶段本次没跑 / 没写结束标记，都不算全通过
    $lvl = if ($halfRan.Count -gt 0 -or $neverRan.Count -gt 0) { 'WARN' } else { 'PASS' }
    $msg = $execParts -join ' · '
    if ($neverRan.Count -gt 0) { $msg += '；本次未执行：' + ($neverRan -join '、') }
    Add-Row $lvl '执行' $msg
}

# ---- 5. 进程 ----
# 只查 NAME 会漏掉绝大多数 zip 型模块：常驻进程往往是 "sh /data/adb/modules/<id>/xxx.sh"，
# NAME 是 sh / busybox，只有 ARGS（命令行）里才有模块名。旧的只查 NAME 实现，
# 对这类模块永远返回"没找到"，等于这一段白跑。先查 ARGS，取不到再退回 NAME。
$psOut = @(Dev "ps -A -o PID,ARGS 2>/dev/null | grep -i -- '$Id' | grep -v grep | head -n 5")
$psOut = @($psOut | Where-Object { $_ -match '\S' })
if ($psOut.Count -eq 0) {
    $psOut = @(Dev "ps -A -o PID,NAME 2>/dev/null | grep -i -- '$Id' | grep -v grep | head -n 5")
    $psOut = @($psOut | Where-Object { $_ -match '\S' })
}
if (-not $hasMain) {
    Add-Row 'SKIP' '进程' '未安装，跳过'
} elseif ($psOut.Count -gt 0) {
    Add-Row 'PASS' '进程' ("命中 " + $psOut.Count + " 个：" + (($psOut | ForEach-Object { $_.Trim() }) -join ' / '))
} else {
    Add-Row 'SKIP' '进程' "没找到命令行或名字含 $Id 的进程（仅作参考：daemon 改名或只在启动期短暂存在，属正常）"
}

  # ---- 5.5 单实例、内存、IPv6 ----
  # 双实例不报错：两个进程都活着，抢同一个端口/锁文件，现象是随机不可用。
  # 已出过：加速器 dnsfilter 两个实例相隔 5 秒启动，白名单从此不生效。
  # 同一命令行出现两次就是双实例；服务脚本与内核是不同命令行，不算重复。
  # shell 服务脚本的主进程、main 子 shell、内存守护子进程命令行完全相同（argv 都是 service.sh），
  # 只看"命令行重复"会把正常父子进程判成双实例（dns-filter 实测被误报成 3 个）。
  # 真判据：两份进程互不为祖先才算独立实例。靠 PPID 链判。
  $ppMap = @{}
  foreach ($ln in @(Dev "ps -A -o PID,PPID 2>/dev/null")) {
      $c = @(($ln -split '\s+') | Where-Object { $_ })
      if ($c.Count -ge 2 -and $c[0] -match '^\d+$' -and $c[1] -match '^\d+$') { $ppMap[$c[0]] = $c[1] }
  }
  $procRows = @()
  foreach ($ln in $psOut) {
      $m = [regex]::Match($ln, '^\s*(\d+)\s+(.+)$')
      if ($m.Success) { $procRows += [pscustomobject]@{ Pid = $m.Groups[1].Value; Cmd = $m.Groups[2].Value.Trim() } }
  }
  $dupReal = @()
  foreach ($g in @($procRows | Group-Object -Property Cmd | Where-Object { $_.Count -gt 1 })) {
      $pids = @($g.Group | ForEach-Object { $_.Pid })
      $roots = @($pids | Where-Object { $pp = $ppMap[$_]; -not ($pp -and ($pids -contains $pp)) })
      if ($roots.Count -gt 1) { $dupReal += [pscustomobject]@{ Cmd = $g.Name; Roots = $roots } }
  }
  if ($dupReal.Count -gt 0) {
      Add-Row 'FAIL' '单实例' ("同一命令行有 " + $dupReal[0].Roots.Count + " 份独立实例（pid " + ($dupReal[0].Roots -join ',') + "）：" + $dupReal[0].Cmd + "；双实例会抢端口/抢锁")
  } elseif ($procRows.Count -gt 0) {
      Add-Row 'PASS' '单实例' ("无独立重复实例（" + $procRows.Count + " 个进程；同命令行的父子进程不算）")
  } else {
      Add-Row 'SKIP' '单实例' '没有命中进程，跳过'
  }

  # 内存：VmRSS 是进程真实占用。上限默认 512 MB，-RssLimitMB 可调。
  # mosdns 曾涨到 7.45 GB 把设备拖到 swap 打满、adb 反复掉线，属必须拦的一类。
  $rssRows = @()
  foreach ($ln in $psOut) {
      # ps 的 PID 列是右对齐的，行首带空格：直接 -split '\s+' 会把首元素切成空串，
      # 所有 pid 被判为非数字，整段沉默地退化成 SKIP（实测 4 个常驻进程全丢）。
      $p1 = [regex]::Match($ln, '^\s*(\d+)').Groups[1].Value
      if ($p1 -match '^\d+$') {
          $rssTxt = ((Dev "awk '/^VmRSS/{print `$2}' /proc/$p1/status 2>/dev/null") -join '').Trim()
          if ($rssTxt -match '^\d+$') { $rssRows += [pscustomobject]@{ Pid = $p1; KB = [int]$rssTxt } }
      }
  }
  if ($rssRows.Count -gt 0) {
      $sumKB = ($rssRows | Measure-Object -Property KB -Sum).Sum
      $mb = [math]::Round($sumKB / 1024.0, 1)
      if ($mb -gt $RssLimitMB) {
          Add-Row 'FAIL' '内存' ("常驻进程合计 $mb MB，超过上限 $RssLimitMB MB（" + (($rssRows | ForEach-Object { 'pid ' + $_.Pid + ' ' + [math]::Round($_.KB / 1024.0, 1) + ' MB' }) -join ' / ') + "）")
      } else {
          Add-Row 'PASS' '内存' ("常驻进程合计 $mb MB，上限 $RssLimitMB MB")
      }
  } else {
      Add-Row 'SKIP' '内存' '取不到 VmRSS（进程已退出或 /proc 不可读）'
  }

  # IPv4 / IPv6 双栈：流量类模块两栈必须成对。只接管一栈，另一栈的流量就绕过分流直连出去，
  # 现象是"部分站点能开、部分打不开"。判据与 check.ps1 第 25 段同源，不各写一套。
  # 设备全局关了 v6 时不存在 v6 绕行，只看 v4 由谁管。
  $v6 = ((Dev 'cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null') -join '').Trim()
  $dsSh = ''
  foreach ($f in @(Get-ChildItem -LiteralPath $Root -Recurse -Filter *.sh -File -ErrorAction SilentlyContinue)) {
      $dsSh += [IO.File]::ReadAllText($f.FullName) + "`n"
  }
  # 族别证据只在代码里找，注释不算（与 check.ps1 第 25 段同一口径）：整行 # 注释、
  # 行内空白后的 # 都先剥掉。出过：一句「不再按 ip6tables nat 表排除 v6」的说明就把
  # 实际靠 hosts ::1 接管的模块判成两栈成对。
  $dsCode = (($dsSh -split "`r?`n") | ForEach-Object {
      $t = $_ -replace '^\s*#.*$', ''
      $k = $t.IndexOf(' #')
      if ($k -ge 0) { $t = $t.Substring(0, $k) }
      $t
  }) -join "`n"
  $dsCarries = [bool]($dsCode -match '(?i)iptables|ip6tables|ip\s+rule|ip\s+route|dnsmasq|mosdns|resolv\.conf|sing-box|mihomo|clash')
  $dsV4 = [bool]($dsCode -match '(?i)(?<![0-9a-z])iptables|inet4|\bip\s+-4\s')
  # v6 证据只认真实接管形态；hosts/反代监听 ::1 属于反射代模块的正规 v6 接管，必须认。
  $dsV6 = [bool]($dsCode -match '(?i)ip6tables|inet6|disable_ipv6|ENABLE_V6|\bip\s+-6\s|(?<![0-9a-fA-F:])::1(?![0-9a-fA-F:])')
  $dsAgn = [bool]($dsCode -match '(?i)\bip\s+(rule|route)\b')
  $dsTun = [bool]($dsCode -match '(?is)(sing-box|mihomo|clash).{0,400}?tun')
  # 豁免是范围声明、不是接管证据，允许写在注释里，匹配原始文本 $dsSh；
  # 族别证据仍只认剥离注释后的 $dsCode（与 check.ps1 第 25 段同口径）。
  $dsEx = [bool]($dsSh -match '(?i)仅\s*ipv4|只(?:支持|处理)\s*ipv4|ipv4[\s-]*only|不支持\s*ipv6|无\s*ipv6|v6[_\s-]?unsupported')
  if (-not $dsCarries) {
      Add-Row 'SKIP' '双栈' '模块不改防火墙/路由/DNS，不承载流量，IPv4/IPv6 双栈不适用'
  } elseif ($v6 -eq '1') {
      if ($dsV4 -or $dsAgn -or $dsTun) {
          Add-Row 'PASS' '双栈' '设备已全局禁用 IPv6（disable_ipv6=1），IPv4 侧由模块接管，v6 不存在绕行'
      } else {
          Add-Row 'WARN' '双栈' '设备已全局禁用 IPv6，但模块脚本里没有任何 IPv4 接管动作'
      }
  } elseif ($dsV4 -and ($dsV6 -or $dsAgn -or $dsTun)) {
      Add-Row 'PASS' '双栈' 'IPv4 与 IPv6 成对接管（v4/v6 规则都在，设备 v6 未禁用也不缺口）'
  } elseif ($dsV4 -and $dsEx) {
      Add-Row 'PASS' '双栈' '只接管 IPv4，已显式声明上游不支持 IPv6：符合"可以才做"'
  } elseif ($dsV4) {
      Add-Row 'FAIL' '双栈' '处理流量的模块却对 IPv6 无任何处置：设备 IPv6 未禁用（disable_ipv6=0），v6 流量会绕过分流直连出去'
  } elseif ($dsV6) {
      Add-Row 'FAIL' '双栈' '只接管了 IPv6：没有任何 IPv4 动作，v4 主流量反而没被接管'
  } else {
      Add-Row 'WARN' '双栈' '设备 IPv6 未禁用，且脚本里两栈都没有接管动作，确认模块是否该管流量'
  }
# ---- 6. 功能探针 ----
# 结果协议：模块根目录的 verify.sh 每行输出 名称|OK|说明 或 名称|FAIL|说明，退出码 0 表示全通过。
# 骨架只认这个格式，不关心检查了什么内容——通用性靠协议，不靠预设模块类型。
$probe = Join-Path $Root 'verify.sh'

# 功能段跑两遍的场景：模块内核重载或重启（failopen 交接、热激活、内核自愈）时
# 会有约十秒的出站空窗，这期间功能项成片返回 000/超时。第一次就判 FAIL 等于把
# 环境抖动记成模块缺陷，也会让发布检测在"刚装完立刻验"时稳定假红。
# 所以 FAIL 后触发一次模块入口，再复测一次；模块自己的 verify.sh 负责等自身内核就绪。
function Invoke-ProbeOnce {
    param([string]$Local, [string]$Remote)
    & $Adb -s $Device push $Local $Remote 2>&1 | Out-Null
    $pc = @'
export MODDIR=__MOD__
export MODPATH=__MOD__
export MODID=__ID__
sh /data/local/tmp/__ID__.probe.sh 2>&1
echo "__RC__$?"
'@ -replace '__MOD__', $modDir -replace '__ID__', $Id
    $po = Dev $pc
    Dev "rm -f $Remote" | Out-Null
    $rc = $null
    $body = New-Object System.Collections.Generic.List[string]
    foreach ($line in $po) {
        if ($line -match '^__RC__(\d+)$') { $rc = [int]$Matches[1]; continue }
        if ($line.Trim()) { $body.Add($line.Trim()) }
    }
    return [pscustomobject]@{ Rc = $rc; Body = $body }
}

function Resolve-ProbeResult {
    param($R)
    # 只认 "名称|OK|说明" 与 "名称|FAIL|说明"，其余输出一律忽略（模块可以随便打调试信息）
    $items = @()
    foreach ($line in $R.Body) {
        if ($line -match '^\s*([^|]+?)\s*\|\s*(OK|FAIL)\s*\|\s*(.*)$') {
            $items += [pscustomobject]@{ Name = $Matches[1]; Good = ($Matches[2] -eq 'OK'); Msg = $Matches[3].Trim() }
        }
    }
    # 解析条数必须和实际打出来的结果行数一致。输出经过某些管道（后台作业、非 UTF-8 控制台）
    # 时中文会被转成乱码，连名字后面的第一个 | 都可能被并进多字节字符里，
    # 那一行就匹配不上而被静默丢掉——7 条只认出 5 条，照样报"全部通过"，等于给假绿。
    # 判据只取"看着像结果、却不符合完整协议"的行，不用总数相减：
    # 协议允许模块随便打调试信息，调试文本里若带了 "OK|"，按总数减会误判成本身出错。
    $loose = @($R.Body | Where-Object {
        $_ -match '(OK|FAIL)\s*\|' -and $_ -notmatch '^\s*([^|]+?)\s*\|\s*(OK|FAIL)\s*\|\s*(.*)$'
    })
    if ($items.Count -gt 0 -and $loose.Count -gt 0) {
        return @{ Level = 'FAIL'; Msg = ("有 {0} 行看着像结果却不符合「名称|OK|说明」：{1}；逐条结果不可信，多半是输出被截断或编码损坏" -f $loose.Count, (($loose | Select-Object -First 2) -join ' / ')) }
    }
    if ($items.Count -eq 0) {
        $tail = if ($R.Body.Count -gt 0) { ($R.Body | Select-Object -Last 3) -join ' | ' } else { '（无输出）' }
        return @{ Level = 'FAIL'; Msg = "verify.sh 没有按约定输出「名称|OK|说明」，功能未验收：$tail" }
    }
    $bad = @($items | Where-Object { -not $_.Good })
    $names = ($items | ForEach-Object { $_.Name }) -join '、'
    if ($bad.Count -gt 0) {
        $detail = ($bad | Select-Object -First 3 | ForEach-Object { "$($_.Name)：$($_.Msg)" }) -join '；'
        return @{ Level = 'FAIL'; Msg = ("{0} 项中 {1} 项失败：{2}" -f $items.Count, $bad.Count, $detail) }
    }
    # 退出码行必须存在：协议要求脚本末尾 echo "__RC__$?"。
    # 缺这一行说明脚本根本没跑到结尾（adb 掉线、被 kill、sh 语法错），
    # 这时前面打出来的几条结果不能当结论——否则「只打出 2 项」会被判成
    # "2 项全部通过"（2026-12-30 实机踩到：开机回线抖动把 6 项截成 2 项，报绿）。
    if ($null -eq $R.Rc) {
        return @{ Level = 'FAIL'; Msg = ("输出不完整：{0} 项结果之后没有 __RC__ 退出码行，脚本没跑到结尾（掉线/被杀/语法错），不能当通过" -f $items.Count) }
    }
    if ($R.Rc -ne 0) {
        return @{ Level = 'FAIL'; Msg = ("{0} 项都报 OK，但脚本退出码是 {1}，前后矛盾" -f $items.Count, $R.Rc) }
    }
    return @{ Level = 'PASS'; Msg = ("{0} 项全部通过：{1}" -f $items.Count, $names) }
}

if ($NoProbe) {
    Add-Row 'SKIP' '功能' '已用 -NoProbe 跳过'
} elseif (-not (Test-Path -LiteralPath $probe)) {
    Add-Row 'FAIL' '功能' '模块根目录没有 verify.sh，功能效果未验收'
} elseif (-not $hasMain) {
    Add-Row 'SKIP' '功能' '未安装，跳过'
} else {
    $remote = "/data/local/tmp/$Id.probe.sh"
    $v = Resolve-ProbeResult (Invoke-ProbeOnce $probe $remote)
    if ($v.Level -eq 'FAIL') {
        # 首轮失败通常不是真失败，而是模块入口还没跑起来。这里不空等一个周期，
        # 直接触发一次模块启动入口（service.sh / start.sh），再立刻复测。
        $first = $v.Msg
        $hit = $null
        foreach ($c in @('service.sh', 'common/service.sh', 'start.sh', 'common/start.sh')) {
            if (Test-Path -LiteralPath (Join-Path $Root ($c -replace '/', '\'))) { $hit = $c; break }
        }
        if ($hit) {
            # 后台脱离执行：入口脚本可能是常驻进程，前台跑会把这条 adb 调用拖死
            $o = @(Dev ("cd $modDir 2>/dev/null; if [ -f $modDir/$hit ]; then ( sh $modDir/$hit >/dev/null 2>&1 & ); echo TRIGGERED; else echo NOENTRY; fi"))
            $trig = if (($o -join '') -match 'TRIGGERED') { "已触发 $hit" } else { "触发 $hit 未生效" }
        } else {
            $trig = '模块没有 service.sh / start.sh 可触发'
        }
        $v2 = Resolve-ProbeResult (Invoke-ProbeOnce $probe $remote)
        if ($v2.Level -eq 'PASS') {
            $v = @{ Level = 'PASS'; Msg = ("首轮失败（$first）；$trig，原地复测通过：" + $v2.Msg) }
        } else {
            $v = @{ Level = 'FAIL'; Msg = ("首轮失败（$first）；$trig，原地复测仍失败（" + $v2.Msg + "）") }
        }
    }
    Add-Row $v.Level '功能' $v.Msg
}

# ---- 7. 日志 ----
# 模块的持久数据、日志和 run/ 打点都在 /data/adb/<id>/ 下，模块目录里只有代码。
# 只扫模块目录时，这些记录一条都看不到，只能退回 logcat 碰运气。
if ($hasMain) {
    $logScript = @'
logcat -d -t 4000 2>/dev/null | grep -i -- "__ID__" | tail -n 10
for f in /data/adb/__ID__/run/*.log /data/adb/__ID__/log/*.log /data/adb/__ID__/*.log; do
  [ -f "$f" ] && echo "== $f" && tail -n 5 "$f"
done
echo "LOGEND"
'@ -replace '__ID__', $Id
    $lg = @(Dev $logScript)
    $logLines = @($lg | Where-Object { $_ -match '\S' -and $_ -notmatch '^LOGEND$' })
    if ($logLines.Count -gt 0) {
        Add-Row 'PASS' '日志' ("最近 " + $logLines.Count + " 行，末行：" + ($logLines[-1].Trim()))
    } else {
        Add-Row 'SKIP' '日志' 'logcat 与 run/*.log、/data/adb/<id>/log 都没有该模块的近期输出'
    }
} else {
    Add-Row 'SKIP' '日志' '未安装，跳过'
}

# ---- 8. 结论 ----
$fails = @($rows | Where-Object { $_.Level -eq 'FAIL' })
$warns = @($rows | Where-Object { $_.Level -eq 'WARN' })

$verdict = if ($fails.Count -eq 0 -and $warns.Count -eq 0) {
    $probeRow = $rows | Where-Object { $_.Stage -eq '功能' } | Select-Object -First 1
    if ($probeRow -and $probeRow.Level -eq 'PASS') {
        '模块已安装、已启用，本次开机正常执行，功能验收通过'
    } else {
        '模块已安装、已启用，本次开机正常执行（功能未验收）'
    }
} elseif ($fails.Count -gt 0) {
    '有问题：' + (($fails | ForEach-Object { "$($_.Stage) - $($_.Msg)" }) -join '；')
} else {
    '基本正常，有提示：' + (($warns | ForEach-Object { "$($_.Stage) - $($_.Msg)" }) -join '；')
}

if ($Json) {
    [pscustomobject]@{
        id        = $Id
        device    = $Device
        version   = $localVer
        versionCode = $localCode
        uptimeH   = $uptimeH
        rows      = $rows
        fails     = $fails.Count
        warns     = $warns.Count
        verdict   = $verdict
    } | ConvertTo-Json -Depth 4
} else {
    Write-Output ''
    Write-Output ("模块 {0}  {1} (versionCode {2})" -f $Id, $localVer, $localCode)
    Write-Output ("设备 {0}   已开机 {1} 小时" -f $Device, $uptimeH)
    Write-Output ''
    $i = 0
    foreach ($r in $rows) {
        $i++
        $tag = switch ($r.Level) {
            'PASS' { '通过' } 'FAIL' { '失败' } 'WARN' { '提示' } default { '跳过' }
        }
        Write-Output ("[{0}] {1,-10} {2}   {3}" -f $i, $r.Stage, $tag, $r.Msg)
    }
    Write-Output ''
    Write-Output ('--- 结论：' + $verdict)
    $total = @($rows | Where-Object { $_.Level -ne 'SKIP' }).Count
    Write-Output ("--- {0} 项检测：{1} 失败, {2} 提示" -f $total, $fails.Count, $warns.Count)
}

# ---- 结果留档（-Save）：把本次判定原样写到 dist\verify-<id>-<时间戳>.json ----
# 出问题时可以拿"上次好的那份"对比，比重新跑一次有信息量。
if ($Save) {
    $obj = [pscustomobject]@{
        id          = $Id
        device      = $Device
        version     = $localVer
        versionCode = $localCode
        uptimeH     = $uptimeH
        rows        = $rows
        fails       = $fails.Count
        warns       = $warns.Count
        verdict     = $verdict
    }
    $distDir = Join-Path $Root 'dist'
    if (-not (Test-Path -LiteralPath $distDir)) { New-Item -ItemType Directory -Path $distDir -Force | Out-Null }
    $fp = Join-Path $distDir ('verify-{0}-{1}.json' -f $Id, (Get-Date -Format 'yyyyMMdd-HHmmss'))
    [IO.File]::WriteAllText($fp, ($obj | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
    Write-Output ('[留档] ' + $fp)
}

if ($fails.Count -gt 0) { exit 1 } else { exit 0 }