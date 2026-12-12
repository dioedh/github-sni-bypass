#!/system/bin/sh
# v2.3.0 兜底层：主路径（iptables 定点重定向 -> ciadpi）失效时的自动降级，以及一键净空/还原。
# 设计原则（Mint 式）：按需、非全局、随时回滚、尽量少改底层。
#   proxy  = 主路径正常：GitHub 网段 443 重定向到本机代理，其余流量不碰
#   direct = 代理不可用：摘掉全部重定向，GitHub 回落纯直连（加速表 hosts 仍生效，零底层改动）
#   off    = 用户主动净空：无重定向、无代理、无哨兵，保留加速表 hosts（最轻的兜底态）
#   purge  = 完全还原：off + 解绑 hosts + 清动态 /32，等同模块从未接管
# 绝对化：用相对路径启动（cd 到模块目录后 sh ./service.sh）时 "${0%/*}" 是 "."，
# 会让「按模块路径找进程」这类判断全部失效——实测哨兵被数成 0 个、重复实例清不掉。
MODDIR=$(cd "${0%/*}" 2>/dev/null && pwd)
[ -f "$MODDIR/module.prop" ] || MODDIR=/data/adb/modules/github-sni-bypass
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
[ -f "$MODDIR/lib/env.sh" ] && . "$MODDIR/lib/env.sh"
CIPORT=${CIPORT:-1081}
FBS=/data/adb/ghsni/fb
FBT=/data/adb/ghsni/fb-try
PIDS=${GHSNI_TMP:-/data/local/tmp}/ciadpi.pid
SVCLOCK=${GHSNI_TMP:-/data/local/tmp}/ghsni-svc.lock.d
FBLOCK=${GHSNI_TMP:-/data/local/tmp}/ghsni-fb.lock.d
LOG=/data/adb/ghsni/log

# v3.3.1：日志统一走容量守卫（唯一实现在 hosts-conf.sh 的 pb_log_cap）
[ -f "$MODDIR/probe.sh" ] && . "$MODDIR/probe.sh" 2>/dev/null
[ -f "$MODDIR/hosts-conf.sh" ] && . "$MODDIR/hosts-conf.sh" 2>/dev/null
logf() { type pb_log_cap >/dev/null 2>&1 && pb_log_cap; echo "$(date '+%F %T') [fb] $*" >> "$LOG"; }

fb_rules() {
  iptables -t nat -S OUTPUT 2>/dev/null | grep -- '--dport 443' | grep -c -- "--to-ports $CIPORT"
}
fb_alive() { [ -n "$(pidof ciadpi 2>/dev/null)" ]; }
fb_mode() { _m=$(cat "$FBS" 2>/dev/null); [ -z "$_m" ] && _m=proxy; echo "$_m"; }

# 摘掉所有指向本端口的 443 重定向与 MSS clamp（不动其它模块的规则），输出摘掉的 443 条数
fb_clear() {
  _n=0
  while :; do
    _l=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -- '--dport 443' | grep -- "--to-ports $CIPORT" | head -n 1)
    [ -z "$_l" ] && break
    set -- $_l; shift
    iptables -t nat -D "$@" 2>/dev/null || break
    _n=$((_n+1))
  done
  iptables -t mangle -S OUTPUT 2>/dev/null | grep -- 'ghsni-mss' > /data/local/tmp/.fb.mss 2>/dev/null
  if [ -s /data/local/tmp/.fb.mss ]; then
    while read -r _l; do
      set -- $_l; shift
      iptables -t mangle -D "$@" 2>/dev/null
    done < /data/local/tmp/.fb.mss
  fi
  rm -f /data/local/tmp/.fb.mss
  echo "$_n"
}

fb_start_proxy() { # 走 service.sh 重建代理与规则
  # v3.9.0：必须带 GHSNI_NO_SENTINEL=1。原来这里漏了，于是每跑一次 fallback 巡检，
  # service.sh 就再拉起一个哨兵；实测累积到 3 个实例（7792 / 30645 / 17112）互相并发改规则。
  # 哨兵只有一个管理者：开机交给 service.sh 拉，之后由哨兵自己维持。
  ( cd "$MODDIR" && GHSNI_NO_SENTINEL=1 GHSNI_FAST=1 sh ./service.sh >/dev/null 2>&1 )
}

fb_stop_all() {
  for p in $(pidof ciadpi); do kill -9 "$p" 2>/dev/null; done
  rm -f "$PIDS"
  if [ -f /data/adb/ghsni/st.pid ]; then
    kill -9 "$(cat /data/adb/ghsni/st.pid)" 2>/dev/null
    rm -f /data/adb/ghsni/st.pid
  fi
}

# 自动降级判定：只有「代理死了但规则还挂着」才是真故障——此时 GitHub 443 全被重定向到
# 没人监听的端口，连接瞬间被拒，比不通更糟。其余情况保持不动，避免和 service.sh 抢动作。
guard() {
  [ "${ST_FB:-1}" = "1" ] || return 0
  [ -d "$SVCLOCK" ] && return 0          # service.sh 正在重建，别插一脚
  if ! mkdir "$FBLOCK" 2>/dev/null; then
    _lp=$(cat "$FBLOCK/pid" 2>/dev/null)
    [ -n "$_lp" ] && [ -r "/proc/$_lp/cmdline" ] && return 0
    # v3.7.5：空 pid 不能立刻当残留清掉——那是 mkdir 成功到写 pid 之间的窗口，
    # 清掉会让两个 guard 并行（与 gh520 的野锁同一类问题）。只有目录陈旧超过 60 秒才算残留。
    _mt=$(stat -c %Y "$FBLOCK" 2>/dev/null)
    case "${_mt:-}" in ''|*[!0-9]*) _mt=0 ;; esac
    if [ "$_mt" -gt 0 ] && [ $(( $(date +%s) - _mt )) -le 60 ]; then return 0; fi
    rm -rf "$FBLOCK"; mkdir "$FBLOCK" 2>/dev/null || return 0
  fi
  echo $$ > "$FBLOCK/pid" 2>/dev/null
  _mode=$(fb_mode)
  _r=$(fb_rules)

  if [ "$_mode" = "off" ]; then            # 用户净空后不自动接管，等手动 on
    [ "$_r" -gt 0 ] && { _n=$(fb_clear); logf "净空态下发现 $_n 条残留重定向，已摘掉"; }
    rm -rf "$FBLOCK"; return 0
  fi

  if fb_alive; then
    if [ "$_r" -eq 0 ]; then
      logf "代理在跑但 443 规则为 0，重建主路径"
      fb_start_proxy
      [ "$(fb_rules)" -gt 0 ] && { echo proxy > "$FBS"; logf "主路径已重建"; }
    elif [ "$_mode" != "proxy" ]; then
      echo proxy > "$FBS"
      logf "已从 $_mode 回到 proxy 主路径（规则 $_r 条）"
    fi
  else
    if [ "$_r" -gt 0 ]; then
      _n=$(fb_clear)
      echo direct > "$FBS"
      if type pages_rules_purge >/dev/null 2>&1; then pages_rules_purge; fi
      type ghrp_out_purge >/dev/null 2>&1 && ghrp_out_purge

      logf "代理不在但还有 $_n 条重定向（会让 GitHub 全断），已摘掉 → direct 纯直连兜底"
    fi
    _now=$(date +%s); _last=$(cat "$FBT" 2>/dev/null); _last=${_last:-0}
    if [ $(( _now - _last )) -ge "${ST_FB_TRY_EVERY:-300}" ] 2>/dev/null; then
      echo "$_now" > "$FBT"
      logf "direct 态尝试恢复主路径"
      fb_start_proxy
      if fb_alive && [ "$(fb_rules)" -gt 0 ]; then
        echo proxy > "$FBS"; logf "已恢复 proxy 主路径"
      else
        logf "恢复失败，继续保持 direct"
      fi
    fi
  fi
  rm -rf "$FBLOCK"
}

case "$1" in
  on)
    echo proxy > "$FBS"; rm -f "$FBT"
    fb_start_proxy
    _r=$(fb_rules); _p=$(pidof ciadpi 2>/dev/null | awk '{print $1}')
    if [ -n "$_p" ] && [ "$_r" -gt 0 ]; then
      logf "手动恢复：proxy 主路径就绪（代理 $_p，规则 $_r 条）"
      echo "已恢复分流：代理 pid=$_p，443 规则 $_r 条"
    else
      logf "手动恢复失败：代理=${_p:-无} 规则=$_r"
      echo "恢复失败：代理=${_p:-无} 规则=$_r（详情见模块日志）"
    fi
    ;;
  off)
    _n=$(fb_clear)
    fb_stop_all
    echo off > "$FBS"
    logf "一键净空：摘掉 $_n 条重定向，停代理与哨兵；加速表 hosts 保留（sh fallback.sh on 可恢复）"
    echo "已净空：摘掉 $_n 条重定向、停代理与哨兵。GitHub 走直连，加速表 hosts 保留。"
    ;;
  purge)
    _n=$(fb_clear)
    fb_stop_all
    echo off > "$FBS"
    if [ -f "$MODDIR/resolve.sh" ]; then
      . "$MODDIR/resolve.sh"
      rs_release >/dev/null 2>&1
    fi
    if [ -f "$MODDIR/hosts-conf.sh" ]; then
      . "$MODDIR/hosts-conf.sh"
      dyn_purge >/dev/null 2>&1
    fi
    logf "完全还原：摘掉 $_n 条重定向，停代理/哨兵，解绑 hosts 与动态 /32"
    echo "已完全还原：规则、代理、哨兵、hosts、动态 /32 全部清掉（模块仍在，可 on 恢复）。"
    ;;
  status)
    _m=$(fb_mode); _r=$(fb_rules)
    _p=$(pidof ciadpi 2>/dev/null | awk '{print $1}')
    _h=$(grep -c . /system/etc/hosts 2>/dev/null)
    echo "MODE=$_m;RULES=$_r;PID=${_p:--};HOSTS=$_h"
    ;;
  guard) guard ;;
  drop) # service.sh 内部专用：代理起不来时立刻摘规则（此时服务锁在，guard 会被挡）
    _n=$(fb_clear)
    echo direct > "$FBS"
    if type pages_rules_purge >/dev/null 2>&1; then pages_rules_purge; fi
      type ghrp_out_purge >/dev/null 2>&1 && ghrp_out_purge

    logf "service 启动失败，已摘掉 $_n 条重定向 → direct"
    echo "$_n"
    ;;
  *)
    echo "用法：sh fallback.sh on | off | purge | status | guard"
    ;;
esac

