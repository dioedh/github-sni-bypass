#!/system/bin/sh
# desync.sh —— TLS 分片「切法」轮换（v1.6.5）
#
# 背景：链路层的临时封锁除了按 IP 密度，还可能按「分片形态」指纹化。
# 固定 -r 1+s:4 的段长/顺序/总长都是特征，一旦被识别，换 IP 也救不回来。
# 这里维护一组切法预设，哨兵在「换过 IP 仍不通 / 连续 3 秒级 RST」时切下一套，
# 并把「哪套在什么时间有效」落到状态文件，方便后面对比。
#
# 用法：
#   sh desync.sh show                 当前切法与历史统计
#   sh desync.sh tail                 输出当前切法参数（给 service.sh 拼命令行）
#   sh desync.sh set <名字>           切到指定预设（带有效性校验，失败就回滚）
#   sh desync.sh next                 切到下一个可用预设
#   sh desync.sh auto [<原因>]        受冷却/次数限制的自动切换（哨兵调这个）
#   sh desync.sh test                 逐个校验预设参数能不能被 ciadpi 接受
#
# 状态文件：/data/adb/ghsni/desync
#   cur <名字>            当前生效
#   since <时间戳>        本次切换时间
#   sw <t1> <t2> ...      最近切换时间（用于限频，最多留 6 个）
#   bad <名字> <时间戳>   校验失败的预设（24h 内不再尝试）
# 绝对化：用相对路径启动（cd 到模块目录后 sh ./service.sh）时 "${0%/*}" 是 "."，
# 会让「按模块路径找进程」这类判断全部失效——实测哨兵被数成 0 个、重复实例清不掉。
MODDIR=$(cd "${0%/*}" 2>/dev/null && pwd)
[ -f "$MODDIR/module.prop" ] || MODDIR=/data/adb/modules/github-sni-bypass
# 分层耗时观测：probe.sh 只定义函数，载入后才有 stg（未载入时调用方都用 type 守卫）
[ -f "$MODDIR/probe.sh" ] && . "$MODDIR/probe.sh"
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
[ -f "$MODDIR/lib/env.sh" ] && . "$MODDIR/lib/env.sh"

LOG=${GHSNI_LOG:-/data/adb/ghsni/log}
STATE=${GHSNI_DESYNC_STATE:-/data/adb/ghsni/desync}
CIPORT=${CIPORT:-1081}
ARGS_BASE=${ARGS_BASE:-"-E -i 127.0.0.1"}
# 两次切换最短间隔（秒），默认 600；6 小时内最多切 ST_DESYNC_MAX 次，默认 3
GAP=${ST_DESYNC_GAP:-600}
MAXSW=${ST_DESYNC_MAX:-3}
BAD_TTL=${ST_DESYNC_BAD_TTL:-86400}
DEF_LIST="r4|-r 1+s:4
r2|-r 1+s:2
s1|-s 1+s
sf|-s 1+s -f 1+s -t 8"
LIST=${ST_DESYNC_LIST:-$DEF_LIST}

# v3.3.1：日志统一走容量守卫（唯一实现在 hosts-conf.sh 的 pb_log_cap）
[ -f "$MODDIR/probe.sh" ] && . "$MODDIR/probe.sh" 2>/dev/null
[ -f "$MODDIR/hosts-conf.sh" ] && . "$MODDIR/hosts-conf.sh" 2>/dev/null
log() { type pb_log_cap >/dev/null 2>&1 && pb_log_cap; echo "$(date '+%F %T') [ds] $*" >> "$LOG"; }

# 预设表按行解析：名字|参数
preset_names() {
  printf '%s\n' "$LIST" | while IFS='|' read -r n a; do
    [ -z "$n" ] && continue
    case "$n" in \#*) continue ;; esac
    printf '%s\n' "$n"
  done
}
preset_args() { # 名字 -> 参数
  printf '%s\n' "$LIST" | while IFS='|' read -r n a; do
    [ "$n" = "$1" ] && { printf '%s\n' "$a"; break; }
  done
}
first_name() { preset_names | head -n 1; }

st_get() { # key
  awk -v k="$1" '$1 == k { $1 = ""; sub(/^ /, ""); print; exit }' "$STATE" 2>/dev/null
}
st_set() { # key value
  if [ -f "$STATE" ]; then
    awk -v k="$1" -v v="$2" '
      $1 == k { next }
      { print }
      END { print k, v }
    ' "$STATE" > "$STATE.new" && mv -f "$STATE.new" "$STATE"
  else
    printf '%s %s\n' "$1" "$2" > "$STATE"
  fi
}

cur_name() {
  c=$(st_get cur)
  [ -z "$c" ] && { c=$(first_name); st_set cur "$c"; st_set since "$(date +%s)"; }
  printf '%s\n' "$c"
}
cur_tail() {
  n=$(cur_name); a=$(preset_args "$n")
  [ -z "$a" ] && { n=$(first_name); a=$(preset_args "$n"); }
  printf '%s\n' "$a"
}

bad_ts() { # 名字 -> 时间戳（0 = 不在坏名单或已过期）
  t=$(awk -v n="$1" '$1 == "bad" && $2 == n { print $3; exit }' "$STATE" 2>/dev/null)
  [ -z "$t" ] && { echo 0; return; }
  now=$(date +%s)
  if [ $((now - t)) -ge "$BAD_TTL" ] 2>/dev/null; then echo 0; else echo "$t"; fi
}
mark_bad() { # 名字
  awk -v n="$1" '$1 == "bad" { next } { print }' "$STATE" 2>/dev/null > "$STATE.new"
  [ -f "$STATE.new" ] && mv -f "$STATE.new" "$STATE"
  st_set bad "$1 $(date +%s)"
}

# 参数有效性校验：换临时端口起一次 ciadpi，2 秒内活着就算参数被接受。
# 端口用 CIPORT+100，避开正在跑的实例；无论成败都杀干净，不留残留进程。
d_validate() { # 参数串
  tp=$((CIPORT + 100))
  pf=${GHSNI_TMP:-/data/local/tmp}/.ghsni-dvt.pid
  lf=${GHSNI_TMP:-/data/local/tmp}/.ghsni-dvt.log
  rm -f "$pf" "$lf"
  "$MODDIR/bin/ciadpi" $ARGS_BASE -p "$tp" $1 -D -w "$pf" > "$lf" 2>&1
  sleep 2
  p=$(cat "$pf" 2>/dev/null)
  if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then
    kill -9 "$p" 2>/dev/null
    rm -f "$pf"
    return 0
  fi
  rm -f "$pf"
  return 1
}

# 切到指定预设：先校验，通过才写状态并重拉 service.sh；不通过就回滚（状态不动）
d_switch() { # 名字 [原因]
  # v1.6.5 修正：先归一化状态（状态文件被删/缺 cur 时补写默认），
  # 否则 set 一个非法预设会留下「只有 bad 记录、没有 cur」的文件
  _c=$(cur_name)
  n=$1; why=${2:-手动}
  a=$(preset_args "$n")
  if [ -z "$a" ]; then echo "没有这个预设：$n（可选：$(preset_names | tr '\n' ' '))"; return 1; fi
  if ! d_validate "$a"; then
    mark_bad "$n"
    log "切法 $n 参数校验失败（ciadpi 不接受 $a），已记进坏名单，保持当前切法"
    echo "切法 $n 校验失败：ciadpi 不接受这组参数，已跳过（详见 /data/adb/ghsni/dvt.log）"
    return 2
  fi
  old=$(cur_name)
  st_set cur "$n"
  st_set since "$(date +%s)"
  # 分层耗时观测：每次切法变更留一行。重排分片表时按「真被用到 / 真救回来」排，而不是按历史习惯排
  type stg >/dev/null 2>&1 && stg desync 0 "切法 ${old:-?} -> $n（$why）"
  # 记录最近切换时间（最多留 6 个）
  h=$(st_get sw)
  set -- $h $(date +%s); n_all=$#
  [ "$n_all" -gt 6 ] && shift $((n_all - 6))
  st_set sw "$*"
  log "切法切换：$old → $n（$why，参数 $a）"
  # 重拉代理让新参数生效（GHSNI_FAST 跳过开机等待，GHSNI_NO_SENTINEL 避免再拉一个哨兵）
  GHSNI_FAST=1 GHSNI_NO_SENTINEL=1 sh "$MODDIR/service.sh" >> "$LOG" 2>&1
  rc=$?
  if [ "$rc" = "3" ]; then
    log "切法切换后重拉被互斥锁挡住（另一个 service.sh 正在跑），等它自己起来"
    echo "已切到 $n，但重拉被另一个实例挡住（exit 3），代理稍后由它拉起"
    return 0
  fi
  if [ "$rc" != "0" ]; then
    log "切法 $n 重拉失败（service.sh exit $rc），回滚到 $old"
    st_set cur "$old"
    echo "切到 $n 后重拉失败（exit $rc），已回滚到 $old"
    return 1
  fi
  echo "已切到 $n：$a"
  return 0
}

# 下一个可用预设：按列表顺序找下一个，跳过坏名单
d_next_name() { # 当前名字
  names=$(preset_names)
  total=$(printf '%s\n' "$names" | grep -c .)
  [ "$total" -le 1 ] && return 1
  cur=$1
  idx=$(printf '%s\n' "$names" | grep -n -x "$cur" | cut -d: -f1)
  [ -z "$idx" ] && idx=0
  k=0
  while [ "$k" -lt "$total" ]; do
    k=$((k + 1))
    idx=$((idx + 1))
    [ "$idx" -gt "$total" ] && idx=1
    n=$(printf '%s\n' "$names" | sed -n "${idx}p")
    [ "$n" = "$cur" ] && continue
    [ "$(bad_ts "$n")" != "0" ] && continue
    printf '%s\n' "$n"
    return 0
  done
  return 1
}

# 限频：距上次切换不足 GAP，或 6 小时内已切满 MAXSW 次 → 不切
rate_ok() {
  now=$(date +%s)
  last=$(st_get since); [ -z "$last" ] && last=0
  [ $((now - last)) -lt "$GAP" ] 2>/dev/null && { echo "距上次切换仅 $((now - last))s（<${GAP}s），本轮不切"; return 1; }
  # v1.6.5 修正：把状态文件里所有 sw 行、所有时间戳都算上。
  # 以前只读 st_get 的第一行（正常写入是「一行 sw 多个时间戳」，
  # 但旧格式/手改/异常写入可能出现多行，那时上限计数会失真）
  win=0
  for t in $(awk '$1 == "sw" { for (i = 2; i <= NF; i++) print $i }' "$STATE" 2>/dev/null); do
    [ $((now - t)) -lt 21600 ] 2>/dev/null && win=$((win + 1))
  done
  [ "$win" -ge "$MAXSW" ] 2>/dev/null && { echo "6 小时内已切 ${win} 次（上限 ${MAXSW}），本轮不切"; return 1; }
  return 0
}

d_auto() { # [原因]
  why=${1:-自动}
  out=$(rate_ok) || { echo "$out"; log "切法轮换跳过：$out"; return 1; }
  nx=$(d_next_name "$(cur_name)") || { echo "没有可选的下一个切法"; return 1; }
  d_switch "$nx" "$why"
  return $?
}

d_show() {
  printf '%-6s %-32s %s\n' "名字" "参数" "状态"
  printf '%s\n' "$LIST" | while IFS='|' read -r n a; do
    [ -z "$n" ] && continue
    s=""
    [ "$n" = "$(cur_name)" ] && s="← 当前"
    [ "$(bad_ts "$n")" != "0" ] && s="$s 坏名单"
    printf '%-6s %-32s %s\n' "$n" "$a" "$s"
  done
  echo "状态文件：$STATE"
  echo "当前 $(cur_name)（since $(st_get since)）"
  echo "最近切换：$(st_get sw)"
}

case "$1" in
  tail)    cur_tail ;;
  show)    d_show ;;
  set)
    [ -z "$2" ] && { echo "用法：sh desync.sh set <名字>"; exit 1; }
    # v1.6.5 修正：d_switch 的返回码必须透出去（以前被脚本末尾覆盖成 0，调用方分不清「切了」和「被拒」）
    d_switch "$2" "手动"; exit $? ;;
  next)
    nx=$(d_next_name "$(cur_name)") || { echo "没有可选的下一个切法"; exit 1; }
    d_switch "$nx" "手动 next"; exit $? ;;
  auto)
    d_auto "${2:-自动}"; exit $? ;;
  test)
    ok=0; bad=0
    for n in $(preset_names); do
      a=$(preset_args "$n")
      if d_validate "$a"; then echo "  $n 可用：$a"; ok=$((ok + 1));
      else echo "  $n 不可用：$a"; bad=$((bad + 1)); fi
    done
    echo "可用 $ok 个，不可用 $bad 个"
    [ "$bad" = "0" ] ;;
  *)
    echo "用法：sh desync.sh show | tail | set <名字> | next | auto [<原因>] | test" ;;
esac

