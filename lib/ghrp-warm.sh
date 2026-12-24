#!/system/bin/sh
# 冷启首撞预热（从 lib/ghrp.sh 的内联子壳拆出来的独立脚本）。
#
# 为什么独立成文件：同 lib/ghrp-snap.sh 的注释——子壳继承 service.sh 的 argv，
# 主进程退出后成孤儿就被单实例判据认成「第二份 service.sh」。
#
# 为什么内部并发用 `sh -c` 而不是 `( … ) &`：
#   括号子壳的 argv 会继承本脚本（`sh …/ghrp-warm.sh`），一批 6 路就产生 6 个同命令行
#   兄弟进程；父进程若在它们退出前先结束，孤儿又互不为祖先，还是会被判多实例。
#   `sh -c '…' _ <模块目录> <域> <失败标记>` 把域名写进命令行，每条命令行都不一样，
#   分组天然不会撞车；argv 里也不含 service.sh。
#
# 语义与原内联子壳一致：每个受管域各撞一发，让坏边缘在用户请求之前就被标记掉；
# 每 6 路一批、批内 wait 收齐（原来逐个串行 35 域实测 82 秒，就是「开机要挂好久」的来源）。
MODDIR=${0%/*}
MODDIR=${MODDIR%/*}
[ -f "$MODDIR/conf/config.conf" ] && . "$MODDIR/conf/config.conf"
. "$MODDIR/lib/env.sh"

LOG=${LOG:-${STATE_DIR:-/data/adb/github-sni-bypass}/log}
log() { echo "$(date '+%F %T') $*" >> "$LOG"; }

command -v curl >/dev/null 2>&1 || exit 0
[ -f "$STATE_DIR/ca/ca.crt" ] || [ -f "${STATE_DIR:-/data/adb/github-sni-bypass}/ca/ca.crt" ] || exit 0
_ca=${STATE_DIR:-/data/adb/github-sni-bypass}/ca/ca.crt

_w_flag=/data/local/tmp/ghsni-warm.fail
: > "$_w_flag" 2>/dev/null
_w_n=0
_w_i=0
for _d in $(printf '%s' "${GHRP_DOMAINS:-}" | tr ',' ' '); do
  _w_n=$((_w_n + 1))
  sh -c 'curl -s -o /dev/null --max-time 8 --cacert "$1" --resolve "$2:443:127.0.0.1" "https://$2/" 2>/dev/null || echo "$2" >> "$3"' \
    _ "$_ca" "$_d" "$_w_flag" &
  _w_i=$((_w_i + 1))
  if [ "$_w_i" -ge 6 ]; then
    wait
    _w_i=0
  fi
done
wait
_w_fail=$(grep -c . "$_w_flag" 2>/dev/null || echo 0)
rm -f "$_w_flag" 2>/dev/null
log "预热完成：$_w_n 域各撞一次，失败 ${_w_fail:-0}"
