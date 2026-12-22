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


# 单实例：用内核文件锁（toybox flock）代替「读 pid 文件 → 查 /proc → 写 pid 文件」。
# 旧写法三步不原子：慢启动期间两个实例能同时通过检查、各跑一条重建链；任一份卡在慢操作上，
# pid 文件就指向不干活的进程，其余实例全被挡住，重建永久停摆。
# 2026-12-22 现场：pid 749 休眠、CPU 0、无子进程却占着锁；同时 16698→16703→12444 另跑一条链。
# flock 由内核保证互斥、进程消失即自动释放，不依赖 trap，也不可能被僵尸占锁。
_lk="${GHSNI_TMP:-/data/local/tmp}/ghsni-snap.lock"
rm -f "${GHSNI_TMP:-/data/local/tmp}/ghsni-snap.pid" 2>/dev/null
_fo=
for _p in flock /system/bin/flock /system/xbin/flock; do
  command -v "$_p" >/dev/null 2>&1 && { _fo=$_p; break; }
done
if [ -z "$_fo" ]; then
  log "ghrp-snap 错误：系统缺少 flock，无法保证单实例，本轮放弃重建"
  exit 1
fi
exec 9>"$_lk" 2>/dev/null || exit 1
"$_fo" -n 9 || exit 0

_rb_hint=$(hint_get 2>/dev/null)
seed_get >/dev/null 2>&1
if [ -n "$_rb_hint" ]; then
  cp -f "${STATE_DIR:-/data/adb/github-sni-bypass}/hint-all" "$_live" 2>/dev/null
  chmod 0755 "$_live" 2>/dev/null
  log "ghrp 快照后台重建完成，已热喂 $_live（ghrp 20s 内换池）"
else
  log "ghrp WARN 快照后台重建为空，沿用启动快照"
fi
