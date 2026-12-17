#!/system/bin/sh
# lib/ffwatch.sh —— 等火狐退出后补写第三方根开关的看护进程（独立入口）
#
# 独立成文件的原因见 lib/fftrust.sh 顶部：看护必须有自己的 argv，
# 才能和 service.sh 区分开，单实例判据也才数得清。
# 单实例靠 /data/adb/ghsni/ffwatch.lock 目录锁：mkdir 是原子的，抢不到就退出。
# 锁里记 pid：上次被 kill -9 留下的死锁，靠 kill -0 判活后清掉，不会永久挡住下一轮。
# 轮询 5 秒 × 720 = 最长 1 小时；火狐一直不退（用户挂后台）就放弃，下次 service 启动再挂。

MODDIR=$(cd "${0%/*}" 2>/dev/null && pwd)
[ -f "$MODDIR/module.prop" ] || MODDIR=/data/adb/modules/github-sni-bypass
LOG=/data/adb/ghsni/log

log() { echo "$(date '+%F %T') $*" >> "$LOG"; }

[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
[ -f "$MODDIR/lib/fftrust.sh" ] && . "$MODDIR/lib/fftrust.sh"
type ff_pref >/dev/null 2>&1 || exit 0

LOCK=/data/adb/ghsni/ffwatch.lock
if ! mkdir "$LOCK" 2>/dev/null; then
  _old=$(cat "$LOCK/pid" 2>/dev/null)
  if [ -n "$_old" ] && kill -0 "$_old" 2>/dev/null; then
    exit 0
  fi
  # 死锁（上次被强杀）：清掉重抢，否则本轮永远不补写
  rm -rf "$LOCK" 2>/dev/null
  mkdir "$LOCK" 2>/dev/null || exit 0
fi
echo $$ > "$LOCK/pid" 2>/dev/null
trap 'rm -rf "$LOCK" 2>/dev/null' EXIT INT TERM HUP

_ffw=0
while pidof "$FF_PKG" >/dev/null 2>&1 && [ "$_ffw" -lt 720 ]; do
  sleep 5
  _ffw=$((_ffw+1))
done
pidof "$FF_PKG" >/dev/null 2>&1 && exit 0
ff_pref
log "火狐已退出，补写第三方根开关（含 Gecko 企业根）"
