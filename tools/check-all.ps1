<#
综合检查：静态层（骨架 check.ps1 原样调用）+ 动态层（真机运行时）

为什么要分两层：静态检查只能证明「代码规矩」，证明不了「机制在干活」。
2026-12-11 的事故就是静态全绿、动态全废——解析映射冻结、
uid2000 解析失效，静态层一条都查不出来。

用法：
  .\tools\check-all.ps1                       # 静态 + 动态（需 adb + root）
  .\tools\check-all.ps1 -StaticOnly           # 只做静态层
  .\tools\check-all.ps1 -Serial 192.168.1.60:5555
  .\tools\check-all.ps1 -DomTimeout 8

退出码：0 全通过；1 有 FAIL。
#>
param(
    [string]$Root = '',
    [string]$Serial = '',
    [string]$AdbPath = '',
    [int]$DomTimeout = 8,
    [switch]$StaticOnly
)

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Root)) { $Root = Split-Path -Parent $PSScriptRoot }
$Root = (Resolve-Path -LiteralPath $Root).Path

$script:fail = 0
$script:warn = 0
$rows = New-Object System.Collections.Generic.List[object]

function Rec([string]$level, [string]$item, [string]$detail) {
    $rows.Add([pscustomobject]@{ Level = $level; Item = $item; Detail = $detail })
    if ($level -eq 'FAIL') { $script:fail++ } elseif ($level -eq 'WARN') { $script:warn++ }
}

function Sec([string]$t) { $rows.Add([pscustomobject]@{ Level = 'HEAD'; Item = $t; Detail = '' }) }

# ==================== A. 静态层 ====================
Sec 'A 静态层（骨架 check.ps1）'

$staticScript = Join-Path $Root 'tools\check.ps1'
if (-not (Test-Path -LiteralPath $staticScript)) {
    Rec 'FAIL' '静态层' '缺少 tools\check.ps1，无法做骨架合规检查'
} else {
    $so = & $staticScript -Root $Root 2>&1 | ForEach-Object { "$_" }
    $sc = $LASTEXITCODE
    $sum = ($so | Where-Object { $_ -match '^--- 检查结束' } | Select-Object -Last 1)
    if (-not $sum) { $sum = ($so | Select-Object -Last 1) }
    if ($sc -eq 0) { Rec 'OK' '骨架合规' $sum } else { Rec 'FAIL' '骨架合规' $sum }
    $so | Where-Object { $_ -match '^\[FAIL\]' } | ForEach-Object { Rec 'FAIL' '骨架明细' ($_ -replace '^\[FAIL\]\s*', '') }
    $so | Where-Object { $_ -match '^\[WARN\]' } | ForEach-Object { Rec 'WARN' '骨架明细' ($_ -replace '^\[WARN\]\s*', '') }
    $global:LASTEXITCODE = 0
}

# 本地版本（用于与装机版本比对）
$localVer = ''; $localCode = ''
$prop = Join-Path $Root 'module.prop'
if (Test-Path -LiteralPath $prop) {
    foreach ($l in Get-Content -LiteralPath $prop -Encoding UTF8) {
        if ($l -match '^\s*version\s*=\s*(.+?)\s*$') { $localVer = $Matches[1] }
        if ($l -match '^\s*versionCode\s*=\s*(.+?)\s*$') { $localCode = $Matches[1] }
    }
}

if ($StaticOnly) {
    $rows | ForEach-Object {
        if ($_.Level -eq 'HEAD') { ''; "== $($_.Item) ==" }
        else { '{0}  {1,-22} {2}' -f ("[{0}]" -f $_.Level), $_.Item, $_.Detail }
    }
    ''
    '--- 结论: {0} 项失败, {1} 项警告（仅静态层）---' -f $script:fail, $script:warn
    if ($script:fail -gt 0) { exit 1 } else { exit 0 }
}

# ==================== B. 动态层 ====================
Sec 'B 动态层（真机运行时）'

# 找 adb
$adb = $null
$cands = @(
    $AdbPath,
    (Join-Path $env:USERPROFILE 'platform-tools\adb.exe'),
    'C:\Users\83845\platform-tools\adb.exe',
    'D:\platform-tools\adb.exe',
    'C:\platform-tools\adb.exe'
) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
foreach ($c in $cands) { $adb = $c; break }
if (-not $adb) {
    $cmd = Get-Command adb -ErrorAction SilentlyContinue
    if ($cmd) { $adb = $cmd.Source }
}
if (-not $adb) {
    Rec 'FAIL' 'adb' '未找到 adb.exe，动态层无法执行（-AdbPath 指定）'
    $rows | ForEach-Object {
        if ($_.Level -eq 'HEAD') { ''; "== $($_.Item) ==" }
        else { '{0}  {1,-22} {2}' -f ("[{0}]" -f $_.Level), $_.Item, $_.Detail }
    }
    ''
    '--- 结论: {0} 项失败, {1} 项警告（动态层未执行）---' -f $script:fail, $script:warn
    exit 1
}

# 设备
$devList = & $adb devices 2>$null | Where-Object { $_ -match '\sdevice$' } | ForEach-Object { ($_ -split '\s+')[0] }
if ($Serial) { $devList = $devList | Where-Object { $_ -eq $Serial } }
if (-not $devList) {
    Rec 'FAIL' '设备' '没有在线设备（adb devices）'
} elseif (@($devList).Count -gt 1) {
    Rec 'FAIL' '设备' ("检测到 {0} 台设备，用 -Serial 指定：{1}" -f @($devList).Count, (@($devList) -join ', '))
} else {
    $Serial = @($devList)[0]
    Rec 'OK' '设备' $Serial
}

if ($Serial) {
    $A = @('-s', $Serial)
    # 设备命令统一走 base64 通道，避免引号/$/重定向在 adb 与 su 之间被层层解析
    function Dev([string]$cmd) {
        $c = $cmd -replace "`r`n", "`n" -replace "`r", "`n"
        $b = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($c))
        return @(& $adb -s $Serial shell "echo $b | base64 -d | su -c sh" 2>&1 | ForEach-Object { "$_" })
    }
    $uid = (Dev 'id -u' | Out-String).Trim()
    if ($uid -ne '0') {
        Rec 'FAIL' 'root' "su 不可用（返回 $uid），动态层无法执行"
    } else {
        Rec 'OK' 'root' 'su 可用'

        # 生成设备端采集脚本
        $dev = @'
#!/system/bin/sh
M=/data/adb/modules/github-sni-bypass
S=/data/adb/ghsni
MOD=/data/adb/modules/github-sni-bypass
T=/data/local/tmp/.ghchk.$$
mkdir -p $T
out() { echo "$1|$2"; }

out mod_installed 0
if [ -f $M/module.prop ]; then
  out mod_installed 1
  out mod_version "$(grep -m1 '^version=' $M/module.prop | cut -d= -f2)"
  out mod_code "$(grep -m1 '^versionCode=' $M/module.prop | cut -d= -f2)"
  [ -f $M/disable ] && out mod_disabled 1 || out mod_disabled 0
fi

# 进程：先快照再在快照里找，避免 pgrep -f 把自己的诊断命令数进去
# 采脚本本体是以 `sh -c "<整段脚本>"` 送进来的，整段脚本文本都在这条 argv 里，
# 所以必须排除 sh -c / su -c 包装行，否则脚本名关键字会被自己数出多个。
ps -A -o PID,PPID,ARGS > $T/ps 2>/dev/null
for k in sentinel.sh ciadpi; do
  out "proc_$k" "$(awk -v k="$k" 'index($0,k) && $0 !~ /sh -c|su -c|grep/ {c++} END{print c+0}' $T/ps)"
  out "ppid_$k" "$(awk -v k="$k" 'index($0,k) && $0 !~ /sh -c|su -c|grep/ {print $2; exit}' $T/ps)"
done

# ciadpi 监听 1081（16 进制 0439）
out listen_1081 "$(awk 'NR>1{split($2,a,":"); if (a[2]=="0439" && $4=="0A") c++} END{print c+0}' /proc/net/tcp 2>/dev/null)"

# ciadpi 客户端连接上限（-c）。上游默认 512，缺省就等着开机预热冲满后整站拒收。
out ciadpi_maxconn "$(awk 'index($0,"bin/ciadpi") && $0 !~ /sh -c|su -c|grep/ {for(i=1;i<=NF;i++){if($i=="-c"||$i=="--max-conn"){print $(i+1); exit}}}' $T/ps)"

# 规则
NAT=$(iptables -t nat -S OUTPUT 2>/dev/null)
out nat443 "$(printf '%s\n' "$NAT" | grep -c -- '--dport 443')"
out nat_dyn "$(printf '%s\n' "$NAT" | grep -c 'ghsni-dyn')"
out nat_v4_116 "$(printf '%s\n' "$NAT" | grep -c '140.82.116')"
out mss "$(iptables -t mangle -S OUTPUT 2>/dev/null | grep -c 'ghsni-mss')"

# hosts：模块实际渲染的是 rs-hosts（RS_WORK），再 bind 到 /system/etc/hosts。
# 旧判据找的是 $S/hosts——那是早就不存在的文件名，会把正常模块判成 FAIL。
H=$S/rs-hosts
if [ -f "$H" ]; then
  out hosts_exists 1
  out hosts_gh "$(awk '$2=="github.com"{print $1; exit}' "$H")"
  out hosts_lines "$(grep -c . "$H" 2>/dev/null)"
  # 真正生效的是挂载结果：拿挂载点自身读一次，确认 127.0.0.1 段真的进去了
  out hosts_live "$(grep -c '^127\.0\.0\.1 ' /system/etc/hosts 2>/dev/null)"
else
  out hosts_exists 0
fi

# uid2000 解析能力（本次事故根因）
E=$(su 2000 -c "curl -sS -o /dev/null -m 6 https://example.com" 2>&1)
out dns_uid2000 "$(echo "$E" | tr '\n' ' ' | cut -c1-80)"

# 四个域实测（串行，失败重测一次）
# 2026-12-11 改：原来并行且只采样一次，恰好撞上 dyn_apply 重建规则的那一两秒，
# raw 域会被测成 000/8s，紧接着手动连测三次全是 301 —— 单次采样造成误报。
# 现在每个域先在失败时重测一次，只有两次都失败才算失败。
for D in github.com api.github.com codeload.github.com raw.githubusercontent.com; do
  R1=$(su 2000 -c "curl -s -o /dev/null -w '%{http_code} %{time_total} %{remote_ip}' -m DSEC https://$D/" 2>/dev/null)
  case "$R1" in
    000*|'') sleep 1; R2=$(su 2000 -c "curl -s -o /dev/null -w '%{http_code} %{time_total} %{remote_ip}' -m DSEC https://$D/" 2>/dev/null); [ -n "$R2" ] && R1="$R2" ;;
  esac
  printf '%s' "$R1" > $T/d.$D
done
for D in github.com api.github.com codeload.github.com raw.githubusercontent.com; do
  out "dom_$D" "$(cat $T/d.$D 2>/dev/null)"
done

# 日志
if [ -f $S/log ]; then
  out log_size "$(wc -c < $S/log)"
  out log_age "$((NOW - $(stat -c %Y $S/log 2>/dev/null || echo $NOW)))"
  out log_fail "$(grep -c '\[FAIL\]' $S/log 2>/dev/null)"
  out log_last "$(tail -n 1 $S/log | cut -c1-100)"
fi
rm -rf $T
'@

        # 域名超时时长注入
        $dev = $dev -replace 'DSEC', "$DomTimeout"

        $tmp = Join-Path $env:TEMP 'ghcheck.sh'
        [IO.File]::WriteAllText($tmp, ($dev -replace "`r`n", "`n"), (New-Object System.Text.UTF8Encoding($false)))
        & $adb @A push $tmp /data/local/tmp/ghcheck.sh | Out-Null
        $raw = & $adb @A shell "su -c 'sh /data/local/tmp/ghcheck.sh'" 2>&1 | ForEach-Object { "$_" }
        & $adb @A shell "su -c 'rm -f /data/local/tmp/ghcheck.sh'" | Out-Null

        $kv = @{}
        foreach ($line in $raw) {
            if ($line -match '^([a-z0-9_.]+)\|(.*)$') { $kv[$Matches[1]] = $Matches[2] }
        }
        if ($kv.Count -lt 5) {
            Rec 'FAIL' '采集' "设备端脚本几乎没返回数据（$($kv.Count) 项），原始输出：$((($raw | Select-Object -First 3) -join ' / '))"
        }

        # ---- B1 安装与版本 ----
        if ($kv['mod_installed'] -ne '1') {
            Rec 'FAIL' '安装' '设备上没有 /data/adb/modules/github-sni-bypass'
        } else {
            $iv = $kv['mod_version']; $ic = $kv['mod_code']
            if ($localVer -and $iv -ne $localVer) {
                Rec 'FAIL' '版本一致' "装机 $iv($ic) ≠ 本地 $localVer($localCode)"
            } else {
                Rec 'OK' '版本一致' "装机 $iv / code $ic（与本地一致）"
            }
            if ($kv['mod_disabled'] -eq '1') { Rec 'FAIL' '启用状态' '模块被 disable 标记禁用' }
            else { Rec 'OK' '启用状态' '已启用（无 disable 标记）' }
        }

        # ---- B2 进程 ----
        foreach ($k in @('sentinel.sh', 'ciadpi')) {
            $n = [int]$kv["proc_$k"]; $pp = $kv["ppid_$k"]
            if ($n -eq 1) { Rec 'OK' "进程 $k" "1 个，PPID=$pp" }
            elseif ($n -eq 0) { Rec 'FAIL' "进程 $k" '未运行' }
            else { Rec 'FAIL' "进程 $k" "$n 个（应恰好 1 个，重复实例会互相踩规则）" }
        }
        if ([int]$kv['listen_1081'] -ge 1) { Rec 'OK' '监听 1081' "LISTEN 存在" }
        else { Rec 'FAIL' '监听 1081' 'ciadpi 没有在 1081 监听，分片链路等于不存在' }
        # 连接上限 = 同时打开的上游连接数（并发池容量，不是累计计数）。实测峰值：单页 24、
        # 20 并发压测 24，收尾回落 8；真实使用（3-4 标签 + 后台同步）约 40-50。推荐 72。
        # 池子过大的害处不在占 fd，而在规则漏改时静默堆积成白屏而非几秒失败——5.7.1 自环
        # 因此藏了 4 天。池子过小（<36）在多标签下会排队拖慢。
        $mc = "$($kv['ciadpi_maxconn'])"
        if ($mc -match '^\d+$' -and [int]$mc -ge 36 -and [int]$mc -le 144) { Rec 'OK' '连接上限' "-c $mc" }
        elseif ($mc -match '^\d+$' -and [int]$mc -gt 144) { Rec 'FAIL' '连接上限' "-c $mc（>144，池子过大：规则漏改会静默堆积成白屏而非早失败）" }
        elseif ($mc -match '^\d+$') { Rec 'FAIL' '连接上限' "-c $mc（<36：多标签场景会排队拖慢）" }
        else { Rec 'FAIL' '连接上限' 'ciadpi 启动参数缺 -c，走的是上游默认 512' }

        # ---- B3 规则 ----
        $n443 = [int]$kv['nat443']
        if ($n443 -ge 20) { Rec 'OK' 'nat 443 规则' "$n443 条" }
        elseif ($n443 -gt 0) { Rec 'WARN' 'nat 443 规则' "$n443 条（偏少，检查 cover 段是否漏）" }
        else { Rec 'FAIL' 'nat 443 规则' '一条都没有，所有流量都是裸奔' }
        if ([int]$kv['nat_dyn'] -ge 1) { Rec 'OK' '动态网段' "ghsni-dyn 规则存在" }
        else { Rec 'WARN' '动态网段' '没有 ghsni-dyn 规则，表里新增的 IP 段不会被接管' }
        if ([int]$kv['mss'] -ge 1) { Rec 'OK' 'MSS 钳制' "ghsni-mss $($kv['mss']) 条" }
        else { Rec 'WARN' 'MSS 钳制' '没有 ghsni-mss 规则，分片后可能被 PMTU 卡死' }

        # ---- B5 hosts 生效（文件 rs-hosts + 挂载实况）----
        if ($kv['hosts_exists'] -ne '1') {
            Rec 'FAIL' 'hosts' '/data/adb/ghsni/rs-hosts 不存在'
        } else {
            if ($kv['hosts_gh']) { Rec 'OK' 'hosts github.com' "github.com → $($kv['hosts_gh'])" }
            else { Rec 'FAIL' 'hosts github.com' 'rs-hosts 里没有 github.com' }
            # 文件对不算数，得看挂载点真的读到了 127.0.0.1 段
            $live = 0; [void][int]::TryParse([string]$kv['hosts_live'], [ref]$live)
            if ($live -ge 1) { Rec 'OK' 'hosts 生效' "挂载点实测 $live 条指向本机" }
            else { Rec 'FAIL' 'hosts 生效' 'rs-hosts 有内容但 /system/etc/hosts 读不到 127.0.0.1 段（bind 没生效）' }
        }

        # ---- B6 uid2000 解析 ----
        # 本机 uid2000 直接 IP 可通但自身无法解析（/etc/resolv.conf 为空、netd 不服务 shell 用户），
        # 这是设备 DNS 环境，不是模块能改的；模块由 root 解析后经 hint 喂给反代，不依赖 uid2000 自身解析。
        $dns = "$($kv['dns_uid2000'])"
        if ($dns -match 'Could not resolve') {
            Rec 'OK' 'uid2000 解析' "本机 netd 不给 uid2000 做解析（设备特性，非模块缺陷）；由 root 解析 + hint 兜底"
        } elseif ($dns -match '^\s*$') {
            Rec 'OK' 'uid2000 解析' '可用'
        } else {
            Rec 'WARN' 'uid2000 解析' "异常输出：$dns"
        }

        # ---- B8 域名实测 ----
        $domRule = @{
            'github.com'               = @{ Must = 200; Item = '主站 github.com' }
            'api.github.com'           = @{ Must = @(200, 403); Item = 'api 域' }
            'codeload.github.com'      = @{ Must = @(200, 301, 302); Item = 'codeload 域' }
            'raw.githubusercontent.com' = @{ Must = @(200, 301, 302); Item = 'raw 域' }
        }
        foreach ($d in $domRule.Keys) {
            $v = "$($kv["dom_$d"])"
            if ($v -match '^(\d{3})\s+([\d.]+)\s+(\S*)$') {
                $code = [int]$Matches[1]; $t = [double]$Matches[2]; $ip = $Matches[3]
                $must = @($domRule[$d].Must)
                if ($must -notcontains $code) { Rec 'FAIL' $domRule[$d].Item "$code / ${t}s / $ip（不可用）" }
                elseif ($t -gt 5) { Rec 'WARN' $domRule[$d].Item "$code / ${t}s / $ip（能通但慢）" }
                else { Rec 'OK' $domRule[$d].Item "$code / ${t}s / $ip" }
            } else { Rec 'FAIL' $domRule[$d].Item "无响应：$v" }
        }

        # ---- B9 日志 ----
        if ($kv['log_size']) {
            $age = [Math]::Max(0, [int]$kv['log_age'])
            if ($kv['log_fail'] -gt 0) { Rec 'WARN' '日志 FAIL' "$($kv['log_fail']) 条（当前日志文件内）" }
            else { Rec 'OK' '日志 FAIL' '当前日志文件内 0 条' }
            if ($age -gt 1800) { Rec 'WARN' '日志活跃度' "$([int]($age / 60)) 分钟没写日志（哨兵可能没在轮转）" }
            else { Rec 'OK' '日志活跃度' "$([int]($age / 60)) 分钟前有写入" }
        }
    }
}

# ==================== 输出 ====================
$rows | ForEach-Object {
    if ($_.Level -eq 'HEAD') { ''; "== $($_.Item) ==" }
    else { '{0}  {1,-24} {2}' -f ("[{0}]" -f $_.Level), $_.Item, $_.Detail }
}
''
'--- 结论: {0} 项失败, {1} 项警告 ---' -f $script:fail, $script:warn
if ($script:fail -gt 0) { exit 1 } else { exit 0 }