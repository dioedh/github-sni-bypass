# 模块基线 · 热重启：停掉本模块当前入口进程，后台脱离重拉 service.sh，探活一次
#
# 用法:
#   .\tools\restart.ps1                    # 读 module.prop 的 id，自动选唯一在线设备
#   .\tools\restart.ps1 -Id mymodule -Device 192.168.1.60:5555
#
# 口径（执行者约束 §15）：
#   - 只热重启本模块入口进程 / 热加载：重启的是进程，不碰设备重启（真重启只归验收流程，见 §15）。
#   - 动作秒级返回：不长 sleep、不空轮询、不前台阻塞 adb；探活只做一次有界短探。
#   - 与 verify.ps1 分工：restart 只负责重启并看进程回没回来，不做功能验收。
#
# 协议：每行 名称|OK|说明 或 名称|WARN|说明；探活无进程记 WARN，不拦退出码。

param(
    [string]$Root = '',
    [string]$Id = '',
    [string]$Adb = '',
    [string]$Device = ''
)

$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($Root)) { $Root = Split-Path -Parent $PSScriptRoot }
$Root = (Resolve-Path -LiteralPath $Root).Path

# ---- 1. 本地 module.prop ----
$propPath = Join-Path $Root 'module.prop'
if (-not (Test-Path -LiteralPath $propPath)) { throw "找不到 $propPath，请在模块目录下运行" }
$prop = @{}
foreach ($l in (Get-Content -LiteralPath $propPath -Encoding UTF8)) {
    if ($l -match '^\s*([A-Za-z0-9_.-]+)\s*=(.*)$') { $prop[$Matches[1]] = $Matches[2].Trim() }
}
if ([string]::IsNullOrWhiteSpace($Id)) { $Id = $prop['id'] }
if ([string]::IsNullOrWhiteSpace($Id)) { throw 'module.prop 里没有 id，用 -Id 指定' }
# 与 check.ps1 / verify.ps1 同口径：小写字母开头，只允许 a-z 0-9 . _ -。
if ($Id -cnotmatch '^[a-z][a-z0-9._-]*$') { throw "id 不合法: $Id（小写字母开头，只允许 a-z 0-9 . _ -）" }

# ---- 2. adb 与设备 ----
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

# ---- 3. 设备命令统一走 base64：避免引号、$、反引号被 adb/su 层层解析 ----
function Dev([string]$cmd) {
    $c = $cmd -replace "`r`n", "`n" -replace "`r", "`n"
    $b = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($c))
    if ($b.Length -gt 24576) {
        $tmp = Join-Path $env:TEMP ('devcmd-' + [guid]::NewGuid().ToString('N') + '.sh')
        [IO.File]::WriteAllText($tmp, $c, (New-Object Text.UTF8Encoding($false)))
        & $Adb -s $Device push $tmp '/data/local/tmp/devcmd.sh' 2>&1 | Out-Null
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        $o2 = & $Adb -s $Device shell "su -c 'sh /data/local/tmp/devcmd.sh'; rm -f /data/local/tmp/devcmd.sh" 2>&1
        return @($o2 | ForEach-Object { "$_" })
    }
    $o = & $Adb -s $Device shell "echo $b | base64 -d | su -c sh" 2>&1
    return @($o | ForEach-Object { "$_" })
}

$uid = ((Dev 'id -u') -join '').Trim()
if ($uid -ne '0') { throw "设备上 su 不可用（id -u 返回 '$uid'），热重启需要 root" }

$modDir = "/data/adb/modules/$Id"

# 设备侧：定位旧入口进程 -> TERM -> 短等退出 -> KILL 兜底 -> 后台脱离重拉 service.sh -> 探活一次。
# 短等只用于进程退出（各 1 秒），不是空轮询；探活只做一次，不反复重试、不等状态周期。
$sh = @'
ID='__ID__'
MOD='/data/adb/modules/__ID__'
pids=$(ps -A -o PID,ARGS 2>/dev/null | grep -E "/data/adb/modules/$ID" | grep -v grep | awk '{print $1}')
for p in $pids; do kill -TERM $p 2>/dev/null; done
sleep 1
for p in $pids; do kill -0 $p 2>/dev/null && kill -9 $p 2>/dev/null; done
if [ -f "$MOD/service.sh" ]; then
  cd "$MOD"
  if command -v setsid >/dev/null 2>&1; then
    setsid sh "$MOD/service.sh" >/dev/null 2>&1 &
  else
    nohup sh "$MOD/service.sh" >/dev/null 2>&1 &
  fi
  echo RELAUNCHED
else
  echo NOSERVICE
fi
sleep 1
new=$(ps -A -o PID,ARGS 2>/dev/null | grep -E "/data/adb/modules/$ID" | grep -v grep | awk '{print $1}')
if [ -n "$new" ]; then echo "ALIVE $new"; else echo DEAD; fi
'@
$sh = $sh.Replace('__ID__', $Id)

$out = @(Dev $sh)
$joined = ($out -join ' ')

$hasService = $joined -notmatch 'NOSERVICE'
$alive = $joined -match 'ALIVE'
$alivePids = ''
if ($joined -match 'ALIVE\s+([0-9 ,]+)') { $alivePids = $Matches[1].Trim() }

if (-not $hasService) {
    Write-Output '重启|WARN|模块没有 service.sh，未重拉入口（纯配置型模块可忽略）'
} elseif ($alive) {
    Write-Output ("重启|OK|已热重启入口进程并探活返回（pid " + $alivePids + "）；未重启设备")
} else {
    Write-Output '重启|WARN|已重拉 service.sh，但探活未见本模块进程（可能无常驻进程，或入口没起来，需 verify 复核）'
}

exit 0
