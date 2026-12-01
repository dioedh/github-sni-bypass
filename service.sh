#!/system/bin/sh
MODDIR=${0%/*}
[ "$MODDIR" = "$0" ] && MODDIR=/data/adb/modules/github-sni-bypass
LOG=/data/adb/ghsni.log
PIDFILE=${GHSNI_TMP:-/data/local/tmp}/ciadpi.pid

log() { echo "$(date '+%F %T') $*" >> "$LOG"; }

[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
CIPORT=${CIPORT:-1081}
ARGS_BASE=${ARGS_BASE:-"-E -i 127.0.0.1"}
# v1.6.5：分片参数改由 desync.sh 提供（切法轮换）。ST_DESYNC=0 时才用 config 里的整串 ARGS
if [ "${ST_DESYNC:-1}" = "1" ] && [ -f "$MODDIR/desync.sh" ]; then
  TAIL=$(sh "$MODDIR/desync.sh" tail 2>/dev/null)
  [ -z "$TAIL" ] && TAIL="-r 1+s:4"
  ARGS="$ARGS_BASE -p $CIPORT $TAIL"
else
  ARGS=${ARGS:-"$ARGS_BASE -p $CIPORT -r 1+s:4"}
fi

# v1.5.7：握手参数自适应。ciadpi 自带 -A：检测到 torst / redirect / ssl_err 时就地换 desync
# 参数（-s / -f / -o 之类轮着试），-u 把试出来的参数按 IP 缓存住，避免每次都重试。
if [ "${ST_ARG_AUTO:-0}" = "1" ]; then
  ARGS="$ARGS -A ${ST_ARG_AUTO_SPEC:-t,r,s,n} -L ${ST_ARG_AUTO_MODE:-2} -T ${ST_ARG_AUTO_T:-5} -u ${ST_ARG_AUTO_CACHE:-3600}"
fi

# v1.4.9：service.sh 加互斥。它开头会「杀掉所有 ciadpi 再启动」，
# 两个实例撞在一起时，先起的那个刚起来就被后来的杀掉，后来的又抢不到端口，
# 结果是两头空（日志里表现为「ERROR ciadpi 启动失败」+ 几秒没代理）。
# v1.5.1：抢锁改成「建目录」——mkdir 是原子的，不会出现两个实例同时看到「没锁」
# 再把 pid 写进同名文件（给排查和体检看）。.d 目录存在就代表锁被占。
LOCK=${GHSNI_TMP:-/data/local/tmp}/ghsni-svc.lock
LOCKD="$LOCK.d"
if ! mkdir "$LOCKD" 2>/dev/null; then
  lp=$(cat "$LOCK" 2>/dev/null)
  if [ -n "$lp" ] && [ -r "/proc/$lp/cmdline" ] && \
     tr '\0' ' ' < "/proc/$lp/cmdline" 2>/dev/null | grep -q 'service\.sh'; then
    log "另一个 service.sh 正在跑（pid=$lp），本次直接退出（exit 3）"
    exit 3
  fi
  # 残留锁（上个实例被 kill -9）：清掉再抢一次
  rm -rf "$LOCKD"; rm -f "$LOCK"
  if ! mkdir "$LOCKD" 2>/dev/null; then
    log "抢锁失败（另一个实例刚抢到），本次退出（exit 3）"
    exit 3
  fi
fi
echo $$ > "$LOCK"
trap 'rm -f "$LOCK"; rmdir "$LOCKD" 2>/dev/null' EXIT INT TERM

chmod 755 "$MODDIR/bin/ciadpi" 2>/dev/null

# v1.4.5：开机顺手清一次超长日志（哨兵 tick 里也会调）
if [ -f "$MODDIR/hosts-conf.sh" ]; then
  . "$MODDIR/hosts-conf.sh"
  log_rotate
fi

# 等开机完成，最多 2 分钟；哨兵重拉代理时带 GHSNI_FAST，跳过等待直接干活
if [ -z "$GHSNI_FAST" ]; then
  i=0
  while [ "$(getprop sys.boot_completed)" != "1" ] && [ $i -lt 60 ]; do
    sleep 2; i=$((i+1))
  done
  sleep 15
  # v1.4.7：清掉重启前的探测缓存/冷却。以前开机首轮 tick 会「复用 X 秒前的结论」，
  # 把最该验的那一次跳过（实测重启后 5 分钟还在用重启前的结论）
  if [ "$(cut -d. -f1 /proc/uptime 2>/dev/null)" -lt 300 ] 2>/dev/null; then
    rm -f /data/adb/ghsni-probe
    log "已清掉重启前的探测缓存"
  fi
fi

# 停掉旧实例
if [ -f "$PIDFILE" ]; then
  kill -9 "$(cat "$PIDFILE")" 2>/dev/null
  rm -f "$PIDFILE"
fi
for p in $(pidof ciadpi); do kill -9 "$p" 2>/dev/null; done
sleep 1

# 启动透明代理
# v2.4.0：清掉被中断的 pb_batch 临时目录。pb_batch 正常结束会自删，但进程被 kill -9
# 或检测中途断开时来不及，会留下 /data/local/tmp/.ghsni-pb.<pid> 累积占用。
# 此刻哨兵尚未拉起、不会并发探测，删是安全的。
rm -rf "${GHSNI_TMP:-/data/local/tmp}"/.ghsni-pb.* 2>/dev/null
"$MODDIR/bin/ciadpi" $ARGS -D -w "$PIDFILE"
sleep 2

if [ -z "$(pidof ciadpi)" ]; then
  log "ERROR ciadpi 启动失败（端口 $CIPORT 可能被占用，或 bin/ciadpi 不可执行）"
  # v2.3.0：代理起不来时绝不能把重定向留着——443 全指到无人监听的端口会瞬间被拒，比不通更糟。
  # 摘干净并标 direct，GitHub 回落纯直连；哨兵会在 ST_FB_TRY_EVERY 后再试拉起。
  [ -f "$MODDIR/fallback.sh" ] && sh "$MODDIR/fallback.sh" drop >/dev/null 2>&1
  exit 1
fi
log "ciadpi started pid=$(cat "$PIDFILE" 2>/dev/null) args=$ARGS"
echo proxy > /data/adb/ghsni-fb 2>/dev/null

# 重建 iptables 规则（幂等）
# v1.6.1：统一先清「所有指到本端口的 443 规则」再重建。
# 以前只删 GH_CIDRS 精确规则 + 动态表里的，rotate.sh 探测候选时临时补的 /32
# （185.199.108~111.133、151.101.16/112.133 之类）会永久留在表里；
# 151.101.* 是 Fastly 共享边缘，留着等于把别的网站也劫持进 ciadpi。
n_del=0
while :; do
  line=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -- "--dport 443" | grep -- "--to-ports $CIPORT" | head -n 1)
  [ -z "$line" ] && break
  set -- $line
  shift
  iptables -t nat -D "$@" 2>/dev/null || break
  n_del=$((n_del + 1))
done
[ "$n_del" -gt 0 ] && log "规则重建：已清掉 $n_del 条旧 443 规则（含历史残留 /32）"
# v2.2.1：裸的 uid 0 例外必须清掉。它无条件 RETURN 全部 root TCP，一旦占住链首，
# root 身份 App 的 TCP DNS(53) 就被拦在本链之外，后面的 DNS 过滤规则永远轮不到。
while iptables -t nat -D OUTPUT -p tcp -m owner --uid-owner 0 -j RETURN 2>/dev/null; do :; done

# uid 0 是代理自己的上游连接，必须绕过重定向，否则死循环；
# 但 53 端口要放过，否则 root 的 TCP DNS 不经过滤。链首已是该版本就不重复插。
_first=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -m1 -- '-A OUTPUT')
case "$_first" in
  *'! --dport 53'*'--uid-owner 0'*) ;;
  *) iptables -t nat -I OUTPUT 1 -p tcp ! --dport 53 -m owner --uid-owner 0 -j RETURN ;;
esac

# v1.6.3：本模块规则插到链首（位置 2，位置 1 留给 uid 0 例外），确保优先于其它模块的 443 规则
n=0
for c in $GH_CIDRS; do
  if iptables -t nat -I OUTPUT 2 -p tcp -d "$c" --dport 443 -j REDIRECT --to-ports "$CIPORT" 2>/dev/null; then
    n=$((n+1))
  else
    log "WARN iptables 规则添加失败：$c"
  fi
done
log "iptables: GitHub $n 个网段 443 -> $CIPORT ready（已插链首，优先于其它模块）"

# v1.4.3：补上 hosts 里不在 GH_CIDRS 的 GitHub IP（/32 动态规则）
if [ -f "$MODDIR/hosts-conf.sh" ]; then
  . "$MODDIR/hosts-conf.sh"
  dyn_apply
  log "iptables: 动态 /32 规则 $(cat /data/adb/ghsni-dyn 2>/dev/null | wc -l) 条"
fi

# v1.6.5：MSS clamp——把 GitHub 443 的 TCP MSS 压小，让 ClientHello 天生跨多个 TCP 段。
# 和 TLS 层分片是两层手段，可以叠加；它影响的是「握手包在传输层就被拆开」，
# 只作用于本模块接管的网段，不碰其它网站。规则带 comment 便于精确清理与卸载。
# v1.6.5 修正：清理必须放在开关判断之外——否则把 ST_MSS 改成 0 后旧规则会一直留着，
# 用户以为「关了」，实际限制还在。现在不论开关都先清一遍，开着再重建。
mss_val=${ST_MSS_VAL:-1024}
iptables -t mangle -S OUTPUT 2>/dev/null | grep -- 'ghsni-mss' | while read -r line; do
  set -- $line
  shift
  iptables -t mangle -D "$@" 2>/dev/null
done >/dev/null 2>&1
if [ "${ST_MSS:-1}" = "1" ]; then
  n_mss=0
  for c in $GH_CIDRS; do
    # v1.6.5 修正：TCPMSS 只接受命中 SYN 的规则，缺 --tcp-flags 时内核直接 Invalid argument
    iptables -t mangle -I OUTPUT 1 -p tcp -d "$c" --dport 443 --tcp-flags SYN,RST SYN -m comment --comment ghsni-mss -j TCPMSS --set-mss "$mss_val" 2>/dev/null && n_mss=$((n_mss + 1))
  done
  if [ "$n_mss" -gt 0 ]; then
    log "mangle: MSS clamp 已挂 $n_mss 个网段（mss=$mss_val）"
    echo "$mss_val" > /data/adb/ghsni-mss-val 2>/dev/null
  else
    log "WARN MSS clamp 一条都没挂上（内核或 iptables 不支持 TCPMSS？已跳过，不影响重定向）"
  fi
else
  # v1.6.9：状态文件与实际一致——关闭时写 0，别让旧的 1024 留在这里误导排查
  echo 0 > /data/adb/ghsni-mss-val 2>/dev/null
  log "mangle: MSS clamp 已关闭（并已清掉旧规则）"
fi

# 后台写 DNS 钉定（只走 hosts，不碰任何其他模块）
sh "$MODDIR/dns-sync.sh" >> "$LOG" 2>&1 &

# 开机同步 GitHub加速表（超过 GHACC_MAX_AGE 才拉，未同步过则立刻拉）
if [ "${GHACC:-1}" = "1" ] && [ -f "$MODDIR/gh520.sh" ]; then
  sh "$MODDIR/gh520.sh" maybe >/dev/null 2>> "$LOG" &
fi

# 启动哨兵；GHSNI_NO_SENTINEL 由哨兵自己重跑 service.sh 时设置，避免递归拉起
if [ -z "$GHSNI_NO_SENTINEL" ]; then
  sh "$MODDIR/sentinel.sh" >> "$LOG" 2>&1 &
  log "sentinel spawned"
fi
