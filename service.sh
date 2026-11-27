#!/system/bin/sh
MODDIR=${0%/*}
LOG=/data/adb/ghsni.log
PIDFILE=/data/local/tmp/ciadpi.pid

log() { echo "$(date '+%F %T') $*" >> "$LOG"; }

[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
CIPORT=${CIPORT:-1081}
ARGS=${ARGS:-"-E -i 127.0.0.1 -p $CIPORT -r 1+s:4"}

chmod 755 "$MODDIR/bin/ciadpi" 2>/dev/null

# 等开机完成，最多 2 分钟
i=0
while [ "$(getprop sys.boot_completed)" != "1" ] && [ $i -lt 60 ]; do
  sleep 2; i=$((i+1))
done
sleep 15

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
while iptables -t nat -D OUTPUT -p tcp --dport 443 -j REDIRECT --to-ports "$CIPORT" 2>/dev/null; do :; done
while iptables -t nat -D OUTPUT -p tcp -m owner --uid-owner 0 -j RETURN 2>/dev/null; do :; done

# uid 0 是代理自己的上游连接，必须绕过重定向，否则死循环
iptables -t nat -I OUTPUT 1 -p tcp -m owner --uid-owner 0 -j RETURN
iptables -t nat -A OUTPUT -p tcp --dport 443 -j REDIRECT --to-ports "$CIPORT"
log "iptables: 443 -> $CIPORT ready"

# 后台同步 DNS 钉定（AGH 可能还没起来，脚本内部会重试）
sh "$MODDIR/dns-sync.sh" >> "$LOG" 2>&1 &

# 启动哨兵；GHSNI_NO_SENTINEL 由哨兵自己重跑 service.sh 时设置，避免递归拉起
if [ -z "$GHSNI_NO_SENTINEL" ]; then
  sh "$MODDIR/sentinel.sh" >> "$LOG" 2>&1 &
  log "sentinel spawned"
fi
