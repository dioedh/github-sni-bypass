#!/system/bin/sh
# ---------------------------------------------------------------------------
# selfcheck.sh —— 模块自检链（骨架自带，§38）
#
# 为什么长在模块里：模块是独立产物，交付出去以后没有执行者、没有 PC、没有 adb。
# 检测要是只能靠人在外面一条条敲命令触发，那这个模块就永远得带着一个"操作员"。
# 所以检测链放在模块自己身上：开机后自己按下面的顺序跑一遍，结论落盘；
# 执行者 / 用户只读结论，不代跑、不逐项触发。
#
# 结论文件：/data/adb/<id>/run/selfcheck.txt
#   第 1 行：<boot_id> <开机秒数> <模块版本>        ← 不带时钟时间（开机早期时钟没对齐）
#   中间行：名称|OK|说明   或   名称|FAIL|说明
#   最后行：结论|OK|n 项全通过 耗时 Ns   或   结论|FAIL|m 项失败 耗时 Ns
# 退出码：0 = 全 OK；非 0 = 有 FAIL
#
# 边界（和 §26 / §36 分开）：
#   - 一次开机只跑一次（同一 boot_id 有标记就跳过），跑完就退出，不常驻、不循环、不做拉活；
#   - 每项都有上限，超时按 FAIL 记，绝不把开机卡住；
#   - 只读为主：不改系统状态、不改模块判定依据（§30），发现坏了只写结论，不自行"修好再说"。
#
# 加自己的检查项：照着 _item 的用法往下加，顺序就是你想让它跑的先后。
# ---------------------------------------------------------------------------
: "${MODDIR:=${0%/*}}"
: "${MODPATH:=$MODDIR}"

umask 022

# ---- 认身份：优先用安装期注入的 MODID，没有才从 MODDIR 推 ----
_ID=''
if [ -n "$MODID" ]; then
  _ID=$MODID
else
  case "$MODDIR" in
    /data/adb/modules/*) _ID=${MODDIR#/data/adb/modules/} ;;
  esac
fi
case "$_ID" in
  ''|[!a-z]*|*[!a-z0-9._-]*) _ID='' ;;
esac
[ -n "$_ID" ] || exit 0

_RUN=/data/adb/$_ID/run
mkdir -p "$_RUN" 2>/dev/null || exit 0
_OUT="$_RUN/selfcheck.txt"

_BOOT=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
[ -n "$_BOOT" ] || _BOOT='unknown'

# 同一开机只跑一次：标记存在即退出（热重启重拉、两路拉起都靠这个去重）
_MARK="$_RUN/selfcheck.$_BOOT"
if [ -e "$_MARK" ]; then
  exit 0
fi
# 单实例：抢不到锁说明另一份正在跑，直接退。
# 但锁可能是上一次被打断（kill -9、重启、adb 会话断开）留下的死锁：
# 那种情况下 trap 不会执行，锁目录就一直留着，之后每次开机自检都撞锁、静默跳过，
# 结论文件永远停在旧版本上（2026-12-31 实测：装 493 却读到 491 那次的结论）。
# 所以锁里记 pid 与时间；抢不到时先判持有者是否还活着、锁是否已老化，
# 确认是死锁才清掉重抢，活锁一律不碰。
_LOCK="$_RUN/selfcheck.lock"
_LOCK_TTL=300

# 锁的持有进程还活着吗（没写 pid 或 pid 已死都算不活）
_lock_holder_alive() {
  _p=$(cat "$_LOCK/pid" 2>/dev/null)
  [ -n "$_p" ] || return 1
  kill -0 "$_p" 2>/dev/null || return 1
  return 0
}

# 锁是不是死的：持有者已不在，且锁本身已经老过 TTL 才认死。
# 老化的意义：有人刚建了锁、还没来得及写 pid 的那一瞬间不能被误清。
_lock_is_stale() {
  if _lock_holder_alive; then
    return 1
  fi
  _now=$(date +%s 2>/dev/null)
  _mt=$(stat -c %Y "$_LOCK" 2>/dev/null)
  [ -n "$_now" ] || return 1
  [ -n "$_mt" ] || return 1
  [ $((_now - _mt)) -ge "$_LOCK_TTL" ] || return 1
  return 0
}

if ! mkdir "$_LOCK" 2>/dev/null; then
  if _lock_is_stale; then
    rm -rf "$_LOCK" 2>/dev/null
    mkdir "$_LOCK" 2>/dev/null || exit 0
  else
    exit 0
  fi
fi
echo "$$" > "$_LOCK/pid" 2>/dev/null
trap 'rm -rf "$_LOCK" 2>/dev/null' EXIT INT TERM

_VER=$(sed -n 's/^version=//p' "$MODDIR/module.prop" 2>/dev/null | head -n 1)
_UP0=$(cut -d. -f1 /proc/uptime 2>/dev/null)
: > "$_OUT" 2>/dev/null || exit 0
echo "$_BOOT $_UP0 $_VER" >> "$_OUT"

_FAIL=0
_OKS=0

# 每项上限（秒）：超时直接判 FAIL，不把开机拖住
_TIMEBOX=20
# 取回项要等网络就绪并真取页面，单独给更长上限
_TIMEBOX_FETCH=150
# 换网恢复项：等引擎消费标记（含一趟 30s ticker）+ 恢复窗口 100s，留余量
_TIMEBOX_SWITCH=150

# _item [-t 秒] <名称> <命令...>   —— 退出码 0 记 OK，否则记 FAIL
# 失败时把 diag 诊断并进说明列：结论里直接带"是哪一环断的"，不用再登设备逐项翻
_item() {
  _tb=$_TIMEBOX
  if [ "$1" = "-t" ]; then
    _tb=$2
    shift 2
  fi
  _name=$1
  shift
  # 名称不许带竖线：结论是 `名称|状态|说明` 三段制，名称里再出现 | 会让读结论的一方切错列
  _name=$(printf '%s' "$_name" | tr '|' '_')
  if command -v timeout >/dev/null 2>&1; then
    if timeout "$_tb" "$@" >/dev/null 2>&1; then _r=OK; else _r=FAIL; fi
  else
    if "$@" >/dev/null 2>&1; then _r=OK; else _r=FAIL; fi
  fi
  if [ "$_r" = "OK" ]; then
    _OKS=$((_OKS + 1))
    echo "$_name|OK|通过" >> "$_OUT"
  else
    _FAIL=$((_FAIL + 1))
    _d=$(sh "$MODDIR/lib/probe.sh" diag 2>/dev/null | tr '\n' ' ' | tr '|' '/')
    echo "$_name|FAIL|退出码非 0 或超时（上限 ${_tb}s）；诊断 ${_d}" >> "$_OUT"
  fi
}

# ---- 检查项：从下面开始按顺序加 ----
# 只留三项功能判据（2026-12-31 加第三项；旧的存在性七项已于 2026-12-30 删）：
#   1 接管在位：流量进得来
#   2 取回可用：进来了出得去（首页 + 页面真实引用的静态资源）
#   3 换网恢复：换了网络还能自己回到可用（模块自带 refresh.now 入口打标 + 限时取回）
# 引擎进程、端口、证书、上游地址这些前提条件不进判据，失败时由 diag 附在说明里。

# 1) 接管在位：GHFAST 挂在 nat OUTPUT，链内地址覆盖清单域达到下限，且无重复地址
_item '接管在位' sh "$MODDIR/lib/probe.sh" redirect

# 2) 取回可用：等网络就绪后，引擎走本机 443 取首页并抽样 3 条 githubassets 资源
_item -t "$_TIMEBOX_FETCH" '取回可用' sh "$MODDIR/lib/probe.sh" fetch

# 3) 换网恢复：打一次换网等价标记（refresh.now → markStale），等引擎消费后限时取回
#    真断网（关 WiFi / 开 WiFi）不进这一项：自检每次开机都跑，切网会把用户网络切断一次，
#    且 Android 的 WiFi 重连时间不可控，失败时可能把手机留在没网状态。
#    真切换由 PC 侧验收轮发起（先切网、再跑本项），本项只验"标记之后能不能回到可用"。
_item -t "$_TIMEBOX_SWITCH" '换网恢复' sh "$MODDIR/lib/probe.sh" switch

# ---- 检查项到此结束 ----

# 结论行：一行读完就知道这次开机自检过没过
_UP1=$(cut -d. -f1 /proc/uptime 2>/dev/null)
_DT=$(( ${_UP1:-0} - ${_UP0:-0} ))
if [ "$_FAIL" -eq 0 ]; then
  echo "结论|OK|${_OKS} 项全通过 耗时 ${_DT}s" >> "$_OUT"
else
  echo "结论|FAIL|${_FAIL} 项失败 耗时 ${_DT}s" >> "$_OUT"
fi

# 标记这次开机已经自检过（放在最后：中途被杀就下次开机重跑，不留"跑过"的假记录）
echo "$_UP1" > "$_MARK" 2>/dev/null

if [ "$_FAIL" -eq 0 ]; then
  exit 0
fi
exit 1
