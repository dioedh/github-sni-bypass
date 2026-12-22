#!/system/bin/sh
# 快照后台重建（从 lib/ghrp.sh 的内联子壳拆出来的独立脚本）。
#
# 为什么必须独立成文件（2026-12-22 终极检测实测）：
#   子壳 fork 自 service.sh 会继承同一个 argv（`sh …/service.sh`）。主进程启动完成就退出，
#   这些还在跑的子壳变成 PPID=1 的孤儿，ps 里就是「第二份、第三份 service.sh」。
#   verify 的单实例判据按命令行分组、按 PPID 链判祖先——孤儿互不为祖先，当场判 FAIL
#   （现场读数：pid 11821 / 11869 / 11883 / 11915 四份同 argv）。
#   独立文件后 argv 是 ghrp-snap.sh，即使成孤儿也不会冒充服务主进程。
#
# 语义与原内联子壳完全一致：启动已经完成，这里只把重建结果写回 hint-all 并热喂 ghrp，
# 不占启动窗口；失败只留日志，旧快照仍是本轮实测过的值，不会把上游池放空。
MODDIR=${0%/*}
MODDIR=${MODDIR%/*}
[ -f "$MODDIR/conf/config.conf" ] && . "$MODDIR/conf/config.conf"
. "$MODDIR/lib/env.sh"
. "$MODDIR/lib/hint.sh"

LOG=${LOG:-${STATE_DIR:-/data/adb/github-sni-bypass}/log}
log() { echo "$(date '+%F %T') $*" >> "$LOG"; }

_live=$1
# 路径只由调用方（lib/ghrp.sh 的 ghrp_start）给：本脚本不猜 ghrp 的池文件位置，
# 没有参数就直接退出——猜错路径等于把重建结果写到没人读的地方。
[ -n "$_live" ] || exit 0

# 单实例：重建一轮要跑几分钟，热重启时上一轮还没退、service.sh 又起一份，
# 两份同 argv 并发写同一个池（verify [5] 现场：pid 5992 / 8117 两份 ghrp-snap.sh）。
# 判活是唯一可靠口径：kill -9 不执行任何 trap，靠 trap 清锁必然留下死锁；
# 这里只认「文件里的 pid 还在 /proc 里」，pid 已死就接管，不存在永久卡住。
_lk="${GHSNI_TMP:-/data/local/tmp}/ghsni-snap.pid"
if [ -f "$_lk" ]; then
  _op=$(cat "$_lk" 2>/dev/null)
  case "$_op" in ''|*[!0-9]*) _op=0 ;; esac
  if [ "$_op" -gt 0 ] && [ "$_op" != "$$" ] && [ -d "/proc/$_op" ]; then
    exit 0
  fi
fi
echo $$ > "$_lk" 2>/dev/null
trap 'rm -f "$_lk" 2>/dev/null' EXIT INT TERM HUP

_rb_hint=$(hint_get 2>/dev/null)
seed_get >/dev/null 2>&1
if [ -n "$_rb_hint" ]; then
  cp -f "${STATE_DIR:-/data/adb/github-sni-bypass}/hint-all" "$_live" 2>/dev/null
  chmod 0755 "$_live" 2>/dev/null
  log "ghrp 快照后台重建完成，已热喂 $_live（ghrp 20s 内换池）"
else
  log "ghrp WARN 快照后台重建为空，沿用启动快照"
fi
