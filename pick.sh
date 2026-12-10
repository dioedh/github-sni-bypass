#!/system/bin/sh
# pick.sh —— 候选 IP 并发测速选优（v1.6.9）
#
# v1.6.9 重构：探测实现已统一收进 probe.sh，这里只剩 CLI 与候选来源，
# 不再自带一份 curl 判定（以前那份和 rotate.sh / gh520.sh / sentinel.sh 口径不一样）。
#
# 只读：不改 hosts、不改钉定、不写 cache_ok、不写坏名单。
#
# 用法：
#   sh pick.sh                          测 raw 域全部候选（默认）
#   sh pick.sh raw|avatars|objects|release
#   sh pick.sh all                      四个钉定域各测一遍
#   sh pick.sh <域名> <ip> [ip...]      只测指定 IP
#   sh pick.sh -q raw                   只输出最优 IP（脚本调用）
#   sh pick.sh -t -c 2 raw              机器可读表 + 前 2 名二次确认（rotate.sh 用）
#
#   -q / --quiet   只输出最优 IP
#   -t / --table   只输出「ip|alive|响应码|耗时|速度|临时路由」每行一条
#   -c N           对首轮最快的前 N 个再打一次（间隔 3 秒），两次都可用才算
MODDIR=${0%/*}
[ "$MODDIR" = "$0" ] && MODDIR=/data/adb/modules/github-sni-bypass
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
[ -f "$MODDIR/probe.sh" ] && . "$MODDIR/probe.sh"
[ -f "$MODDIR/hosts-conf.sh" ] && . "$MODDIR/hosts-conf.sh" 2>/dev/null

[ -f "$MODDIR/lib/state.sh" ] && . "$MODDIR/lib/state.sh" && state_init

QUIET=0; TABLE=0; CONF=${ST_PICK_CONFIRM:-0}
TMPX=/data/adb/ghsni/pick-rows

fullname() { # 别名 -> 全名
  case "$1" in
    raw|raw.githubusercontent.com) echo raw.githubusercontent.com ;;
    avatars|avatars.githubusercontent.com) echo avatars.githubusercontent.com ;;
    objects|objects.githubusercontent.com) echo objects.githubusercontent.com ;;
    release|release-assets|release-assets.githubusercontent.com) echo release-assets.githubusercontent.com ;;
    *) echo "$1" ;;
  esac
}

cands_for() { # 域全名 -> 候选列表
  echo 185.199.108.133
  echo 185.199.109.133
  echo 185.199.110.133
  echo 185.199.111.133
  if [ -f "$STATE" ]; then
    awk -v d="$1" '$1 == d {print $2}' "$STATE" 2>/dev/null
  fi
  [ -f "$POOL" ] && cat "$POOL" 2>/dev/null
}

pick() { # 域 [ip...]
  d=$(fullname "$1"); shift
  if [ $# -gt 0 ]; then
    ips="$*"
  else
    # 非 raw 域不收 Fastly 段 —— 该段对 avatars / objects 不稳（v1.5.4 实测），
    # 判定统一用 probe.sh 的 pb_is_fastly，不再各写一份正则。
    ips=$(cands_for "$d" | awk -v dom="$d" 'NF && !s[$0]++' | while read -r ip; do
      case "$dom" in
        raw*) echo "$ip" ;;
        *) case "$ip" in 151.101.*) ;; *) echo "$ip" ;; esac ;;
      esac
    done)
  fi
  [ -z "$ips" ] && { echo "没有候选可测"; return 1; }

  [ "$TABLE" = "1" ] || echo "并发测速 ${d}（并发 ${PB_CONC} / 单次 ${PB_TO}s / 低于 ${PB_MIN_KBPS}KB/s 不算可用）："
  rows=$(pb_batch "$d" $ips)

  # 二次确认：首轮最快的前 CONF 个再打一次（间隔 3 秒），不过就把 alive 改成 0
  if [ "$CONF" -gt 0 ] 2>/dev/null && [ -n "$rows" ]; then
    top=$(echo "$rows" | awk -F'|' -v n="$CONF" '$2 == 1 {print $1}' | head -n "$CONF")
    if [ -n "$top" ]; then
      [ "$TABLE" = "1" ] || echo "二次确认（前 ${CONF} 名各再打一次，两次都可用才算）："
      echo "$rows" > "$TMPX"
      for ip in $top; do
        if pb_stable "$d" "$ip" 2 3; then
          [ "$TABLE" = "1" ] || echo "  $ip 二次通过"
        else
          [ "$TABLE" = "1" ] || echo "  $ip 二次未通过，剔除"
          awk -F'|' -v ip="$ip" 'BEGIN{OFS="|"} $1 == ip {$2 = 0} {print}' "$TMPX" > "$TMPX.2" && mv "$TMPX.2" "$TMPX"
        fi
      done
      rows=$(sort -t'|' -k2,2nr -k4,4n "$TMPX")
      rm -f "$TMPX"
    fi
  fi

  [ -z "$rows" ] && { [ "$TABLE" = "1" ] || echo "  全部无响应"; return 1; }

  best=""
  echo "$rows" | while IFS='|' read -r ip al code t spd a; do
    [ -z "$ip" ] && continue
    # 临时补的 /32 用完撤掉（已在钉定里的除外）
    if [ "$a" = "1" ] && ! awk -v ip="$ip" '$1 == ip {f=1} END {exit(f?0:1)}' "$STATE" 2>/dev/null; then
      pb_drop_route "$ip"
    fi
  done

  [ "$TABLE" = "1" ] && { echo "$rows"; return 0; }

  while IFS='|' read -r ip al code t spd a; do
    [ -z "$ip" ] && continue
    if [ "$al" = "1" ]; then
      if [ -z "$best" ]; then best=$ip; mark="  ← 最优"; else mark=""; fi
      printf "  %-18s %-4s %8ss %9sKB/s%s\n" "$ip" "$code" "$t" "$spd" "$mark"
    else
      printf "  %-18s %-4s %8ss %9sKB/s  ← 不可用\n" "$ip" "$code" "$t" "$spd"
    fi
  done <<EOF2
$rows
EOF2

  if [ -n "$best" ]; then
    if [ "$QUIET" = "1" ]; then echo "$best"; else echo "最快：$best"; fi
    return 0
  fi
  echo "没有一个候选可用"
  return 1
}

while [ $# -gt 0 ]; do
  case "$1" in
    -q|--quiet) QUIET=1; shift ;;
    -t|--table) TABLE=1; QUIET=1; shift ;;
    -c|--confirm) CONF=$2; shift 2 ;;
    --) shift; break ;;
    *) break ;;
  esac
done
[ -z "$CONF" ] && CONF=0

case "$1" in
  "")
    pick raw ;;
  all)
    for d in raw avatars objects release; do pick "$d"; echo; done ;;
  -h|--help)
    sed -n '2,22p' "$0" ;;
  *)
    # 带 IP 参数时必须 "$@" 透传，别写成 pick "${1:-raw}"——那样会把后面给的 IP 全吞掉。
    pick "$@" ;;
esac
