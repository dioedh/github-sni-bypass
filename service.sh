#!/system/bin/sh
MODDIR=${0%/*}
[ "$MODDIR" = "$0" ] && MODDIR=/data/adb/modules/github-sni-bypass
LOG=/data/adb/ghsni.log
PIDFILE=/data/local/tmp/ciadpi.pid

log() { echo "$(date '+%F %T') $*" >> "$LOG"; }

[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
CIPORT=${CIPORT:-1081}
ARGS=${ARGS:-"-E -i 127.0.0.1 -p $CIPORT -r 1+s:4"}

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
"$MODDIR/bin/ciadpi" $ARGS -D -w "$PIDFILE"
sleep 2

if [ -z "$(pidof ciadpi)" ]; then
  log "ERROR ciadpi 启动失败"
  exit 1
fi
log "ciadpi started pid=$(cat "$PIDFILE" 2>/dev/null) args=$ARGS"

# 重建 iptables 规则（幂等）
# 先清掉「全量 443」老规则（v1.3.4 及以前），再清本版本的按网段规则
while iptables -t nat -D OUTPUT -p tcp --dport 443 -j REDIRECT --to-ports "$CIPORT" 2>/dev/null; do :; done
while iptables -t nat -D OUTPUT -p tcp -m owner --uid-owner 0 -j RETURN 2>/dev/null; do :; done
for c in $GH_CIDRS; do
  while iptables -t nat -D OUTPUT -p tcp -d "$c" --dport 443 -j REDIRECT --to-ports "$CIPORT" 2>/dev/null; do :; done
done

# uid 0 是代理自己的上游连接，必须绕过重定向，否则死循环
iptables -t nat -I OUTPUT 1 -p tcp -m owner --uid-owner 0 -j RETURN

# v1.3.5：只重定向 GitHub 网段，其它网站的 443 完全不动（否则浏览器会被分片搞坏）
n=0
for c in $GH_CIDRS; do
  if iptables -t nat -A OUTPUT -p tcp -d "$c" --dport 443 -j REDIRECT --to-ports "$CIPORT" 2>/dev/null; then
    n=$((n+1))
  else
    log "WARN iptables 规则添加失败：$c"
  fi
done
log "iptables: GitHub $n 个网段 443 -> $CIPORT ready"

# v1.4.3：补上 hosts 里不在 GH_CIDRS 的 GitHub IP（/32 动态规则）
if [ -f "$MODDIR/hosts-conf.sh" ]; then
  . "$MODDIR/hosts-conf.sh"
  dyn_apply
  log "iptables: 动态 /32 规则 $(cat /data/adb/ghsni-dyn 2>/dev/null | wc -l) 条"
fi

# 后台写 DNS 钉定（只走 hosts，不碰任何其他模块）
sh "$MODDIR/dns-sync.sh" >> "$LOG" 2>&1 &

# 开机同步 GitHub520 表（超过 GH520_MAX_AGE 才拉，未同步过则立刻拉）
if [ "${GH520:-1}" = "1" ] && [ -f "$MODDIR/gh520.sh" ]; then
  sh "$MODDIR/gh520.sh" maybe >> "$LOG" 2>&1 &
fi

# 启动哨兵；GHSNI_NO_SENTINEL 由哨兵自己重跑 service.sh 时设置，避免递归拉起
if [ -z "$GHSNI_NO_SENTINEL" ]; then
  sh "$MODDIR/sentinel.sh" >> "$LOG" 2>&1 &
  log "sentinel spawned"
fi
