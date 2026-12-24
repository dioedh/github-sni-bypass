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

[ -f "$MODDIR/conf/config.conf" ] && . "$MODDIR/conf/config.conf"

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

# 等 ghrp 把 443 与解析接管挂上去。旧实现硬编码 6s，而 service.sh 起 ciadpi 时已有
# 「等到 pidof 命中」的等待，ghrp 就绪实测在 2–3s，多出来的纯属白等，故降到 3s 并留配置口。
sleep "${ST_WARMUP_DELAY:-3}"
_wu_t=${ST_WARMUP_T:-8}
_wu_ok=0
_wu_bad=""
# 清单直接取 config.conf 的 GHRP_DOMAINS，不再手抄一份：以前这里抄了 18 个域，
# 注释还写着「两个 gist 域不进这一轮」，而清单里明明有这两个域——加域时要改两处，
# 漏一处就是静默漂移（§7 单一真源：这个值要改的时候只许改一个地方）。
_wu_list=$(printf '%s' "${GHRP_DOMAINS}" | tr ',' ' ')
[ -n "$_wu_list" ] || { log "预热跳过：conf/config.conf 的 GHRP_DOMAINS 为空"; exit 0; }

# 落盘快照复用（v5.9.1）：ghrp 每次建连都会把「域 → 好 IP」写进 /data/local/tmp/ghsni/hint。
# 上一轮留下的快照只要新鲜且覆盖面够，开机/热重启就该直接接管，不该再联网重扫一遍——
# 重扫是逐域 GET 全正文（github.com 首页 533KB × 35 域 ≈ 15MB/次），在蜂窝上是纯浪费。
#
# v5.9.7 根因修（2026-12-21 22:04 现场）：旧实现快照新鲜就 `exit 0`，把两件本来就不同的事
# 当成了一件——
#   ① 要不要重建 IP 池（贵，看快照）；
#   ② 要不要给 ciadpi 撞出分片参数表（便宜，与快照无关）。
# ciadpi 的 `-A` 参数按目标 IP 缓存、且 `-y` 那份表启动时被截断、退出也不回写（现场实测：
# 优雅 TERM 停掉后 /data/adb/github-sni-bypass/ciadpi.params 仍是 0 字节、mtime 不变），
# 所以每次重启它都是冷表。快照一新鲜就跳过预热，等于每次开机都没人替用户撞第一枪，
# 首枪必然落在「这条 IP 还没试过参数、静默丢包等超时」上——bootprobe.log 记的就是
# `up=3s..up=16s` 全 000，直到某个请求碰巧把参数学出来才 200。
# 因此：快照只决定「建不建池」，撞参数表这一轮永远要跑，且用 `-r 0-0` 只要 1 字节正文，
# 36 域 6 路并发的代价是几秒、几百字节，换来开机后第一枪就可点。
HINT=/data/local/tmp/ghsni/hint
HINT_TTL=${ST_HINT_TTL:-86400}
_wu_light=0
_wu_need=$(printf '%s\n' $_wu_list | grep -c .)
if [ -f "$HINT" ] && [ "$_wu_need" -gt 0 ]; then
  _hint_t=$(date -r "$HINT" +%s 2>/dev/null || echo 0)
  [ "$_hint_t" -gt 0 ] 2>/dev/null || _hint_t=0
  _age=$(( $(date +%s) - _hint_t ))
  # 快照必须晚于本次系统启动：真重启后 WiFi/蜂窝重新附着，快照是旧链路写的候选，
  # 在新链路上大多失效。现场（2026-12-23 20:38:59）：快照 4s 前（重启前一刻）写的、
  # 覆盖 36/36 域，被当新鲜接管，紧接着 github.com 16 候选反复全灭、连续 502。
  # 用 uptime 反推启动时刻，比快照晚即判旧链路：热重启（只重启 ghrp）不受影响。
  _boot_up=$(awk '{print int($1)}' /proc/uptime 2>/dev/null || echo 0)
  [ "$_boot_up" -gt 0 ] 2>/dev/null || _boot_up=0
  _boot_at=$(( $(date +%s) - _boot_up ))
  _have=0
  for _wd in $_wu_list; do
    grep -q "^$_wd " "$HINT" 2>/dev/null && _have=$((_have + 1))
  done
  if [ "$_hint_t" -lt "$_boot_at" ] 2>/dev/null; then
    log "预热建池：快照早于本次系统启动（快照 ${_hint_t} < 启动 ${_boot_at}），旧链路候选不接管"
  elif [ "$_age" -lt "$HINT_TTL" ] && [ "$_have" -ge $(( _wu_need * 9 / 10 )) ]; then
    _wu_light=1
    log "预热：快照可用（$_have/$_wu_need 域，${_age}s 前），跳过建池，只撞分片参数表"
  else
    log "预热建池：快照不可用（覆盖 $_have/$_wu_need 域，${_age}s 前，TTL ${HINT_TTL}s）"
  fi
fi

# 并发预热（v5.9.7 根因修）。旧实现 36 个域串行、每域最多 -m 8s：现场 bootprobe.log
# 记的是「服务起来后 up=3s..up=24s 全是 000，up=25s 才第一个 200」，也就是开机后要有
# 二十多秒才点得开 GitHub。这二十几秒不是等网络，是等 ciadpi 把每个目标 IP 的分片参数
# 现场试出来（它按 IP 缓存、冷启动为空），串行的代价就是 36 份等待叠加。
# 改成 6 路并发（ST_WARMUP_PARA 可调）：总等待从「域数 × 单域耗时」降到「域数 / 路数 × 单域耗时」，
# 且并发上限压在 ciadpi 的连接上限（ST_CIADPI_MAXCONN）之下，不会把它自己打满。
_WU_OUT=/data/local/tmp/ghsni/warm.out
: > "$_WU_OUT" 2>/dev/null
[ -w "$_WU_OUT" ] || _WU_OUT=/data/adb/github-sni-bypass/warm.out
: > "$_WU_OUT" 2>/dev/null
_WU_PARA=${ST_WARMUP_PARA:-6}
case "$_WU_PARA" in ''|*[!0-9]*) _WU_PARA=6 ;; esac
[ "$_WU_PARA" -lt 1 ] 2>/dev/null && _WU_PARA=1
[ "$_WU_PARA" -gt 12 ] 2>/dev/null && _WU_PARA=12
_wu_n=0
# 只有 1 字节正文（-r 0-0）：预热要的是「真实 TLS 握手 + 首响应头」这一次往返，
# ciadpi 就在这一趟里把分片参数学下来；正文多少它不关心。取 1 字节既触发同样的
# 握手路径，又不会像旧实现那样把 533KB 首页在开机窗口里再拖一遍。
_wu_rr=""
[ "$_wu_light" = "1" ] && _wu_rr="-r 0-0"
for _wd in $_wu_list; do
  (
    _wc=$(su 2000 -c "curl -s -o /dev/null -m $_wu_t $_wu_rr -w '%{http_code}' https://$_wd/" 2>/dev/null)
    case "$_wc" in
      2*|3*|4*) echo "OK $_wd -" >> "$_WU_OUT" 2>/dev/null ;;
      *) echo "NO $_wd ${_wc:-000}" >> "$_WU_OUT" 2>/dev/null ;;
    esac
  ) </dev/null >/dev/null 2>&1 &
  _wu_n=$((_wu_n + 1))
  [ $((_wu_n % _WU_PARA)) -eq 0 ] && wait
done
wait
while read -r _wu_st _wu_d _wu_cd; do
  case "$_wu_st" in
    OK) _wu_ok=$((_wu_ok + 1)) ;;
    NO) _wu_bad="$_wu_bad $_wu_d($_wu_cd)" ;;
  esac
done < "$_WU_OUT"
rm -f "$_WU_OUT" 2>/dev/null
log "预热：$_wu_ok 个域已把 -A 参数写进 IP 缓存${_wu_bad:+；仍不通：$_wu_bad}"
# 预热证据另存一个戳。日志按大小轮转（ghsni.log → .1），一次轮转就把
# 「预热已跑」这条唯一证据切走，检测侧只能看到"没预热"。
printf '%s %s\n' "$(date +%s 2>/dev/null)" "$_wu_ok" > /data/adb/github-sni-bypass/warm.stamp 2>/dev/null
