#!/system/bin/sh
# lib/warmup.sh —— 启动预热（独立入口，独立 argv）
#
# 从 service.sh 的内联子壳拆出来的原因同当年拆 lib/ffwatch.sh（该文件已于 v5.7.2 并入哨兵删除）：
# fork 出来的子壳继承父进程 argv，命令行仍是 `sh …/service.sh`，每热重启就多留一个同 argv 的壳，
# 撞单实例判据、白耗电。独立成文件后 argv 是 warmup.sh，归属判据数得清。
# 单实例锁：mkdir 原子；上次被 kill -9 留下的死锁靠 kill -0 判活后清掉。

MODDIR=$(cd "${0%/*}" 2>/dev/null && pwd)
[ -f "$MODDIR/module.prop" ] || MODDIR=/data/adb/modules/github-sni-bypass
LOG=/data/adb/github-sni-bypass/log
log() { echo "$(date '+%F %T') $*" >> "$LOG"; }

[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"

LOCK=/data/adb/github-sni-bypass/warmup.lock
if ! mkdir "$LOCK" 2>/dev/null; then
  _old=$(cat "$LOCK/pid" 2>/dev/null)
  if [ -n "$_old" ] && kill -0 "$_old" 2>/dev/null; then
    exit 0
  fi
  rm -rf "$LOCK" 2>/dev/null
  mkdir "$LOCK" 2>/dev/null || exit 0
fi
echo $$ > "$LOCK/pid" 2>/dev/null
trap 'rm -rf "$LOCK" 2>/dev/null' EXIT INT TERM HUP

sleep 6
_wu_t=${ST_WARMUP_T:-8}
_wu_ok=0
_wu_bad=""
# 清单直接取 config.conf 的 GHRP_DOMAINS，不再手抄一份：以前这里抄了 18 个域，
# 注释还写着「两个 gist 域不进这一轮」，而清单里明明有这两个域——加域时要改两处，
# 漏一处就是静默漂移（§7 单一真源：这个值要改的时候只许改一个地方）。
_wu_list=$(printf '%s' "${GHRP_DOMAINS}" | tr ',' ' ')
[ -n "$_wu_list" ] || { log "预热跳过：config.conf 的 GHRP_DOMAINS 为空"; exit 0; }

# 落盘快照复用（v5.9.1）：ghrp 每次建连都会把「域 → 好 IP」写进 /data/local/tmp/ghsni-hint。
# 上一轮留下的快照只要新鲜且覆盖面够，开机/热重启就该直接接管，不该再联网重扫一遍——
# 重扫是逐域 GET 全正文（github.com 首页 533KB × 35 域 ≈ 15MB/次），在蜂窝上是纯浪费。
# 只有「首次安装（无快照）」「快照过期」「快照缺域」三种情况才真去建池。
HINT=/data/local/tmp/ghsni-hint
HINT_TTL=${ST_HINT_TTL:-86400}
_wu_need=$(printf '%s\n' $_wu_list | grep -c .)
if [ -f "$HINT" ] && [ "$_wu_need" -gt 0 ]; then
  _hint_t=$(date -r "$HINT" +%s 2>/dev/null || echo 0)
  [ "$_hint_t" -gt 0 ] 2>/dev/null || _hint_t=0
  _age=$(( $(date +%s) - _hint_t ))
  _have=0
  for _wd in $_wu_list; do
    grep -q "^$_wd " "$HINT" 2>/dev/null && _have=$((_have + 1))
  done
  if [ "$_age" -lt "$HINT_TTL" ] && [ "$_have" -ge $(( _wu_need * 9 / 10 )) ]; then
    printf '%s %s\n' "$(date +%s 2>/dev/null)" "$_have" > /data/adb/github-sni-bypass/warm.stamp 2>/dev/null
    log "预热跳过：复用落盘快照（$_have/$_wu_need 域，${_age}s 前），不联网"
    exit 0
  fi
  log "预热建池：快照不可用（覆盖 $_have/$_wu_need 域，${_age}s 前，TTL ${HINT_TTL}s）"
fi

for _wd in $_wu_list; do
  _wc=$(su 2000 -c "curl -s -o /dev/null -m $_wu_t -w '%{http_code} %{time_total}' https://$_wd/" 2>/dev/null)
  case "$_wc" in
    2*|3*|4*) _wu_ok=$((_wu_ok + 1)) ;;
    *) _wu_bad="$_wu_bad $_wd(${_wc%% *})" ;;
  esac
done
log "预热：$_wu_ok 个域已把 -A 参数写进 IP 缓存${_wu_bad:+；仍不通：$_wu_bad}"
# 预热证据另存一个戳。日志按大小轮转（ghsni.log → .1），一次轮转就把
# 「预热已跑」这条唯一证据切走，检测侧只能看到"没预热"。
printf '%s %s\n' "$(date +%s 2>/dev/null)" "$_wu_ok" > /data/adb/github-sni-bypass/warm.stamp 2>/dev/null
