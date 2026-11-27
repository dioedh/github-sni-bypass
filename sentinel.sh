#!/system/bin/sh
# v1.3 哨兵：定时自检 GitHub 连通性
#   代理进程/iptables 规则丢失 → 重跑 service.sh
#   连续失败达到阈值      → rotate.sh auto 换节点后复测
MODDIR=${0%/*}
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"

LOG=/data/adb/ghsni.log
STPID=/data/local/tmp/ghsni-st.pid
INTERVAL=${ST_INTERVAL:-3600}
THRESHOLD=${ST_FAILS:-3}
TEST_URL=${ST_URL:-https://raw.githubusercontent.com/}

log() { echo "$(date '+%F %T') [st] $*" >> "$LOG"; }

# 单实例：pid 文件里的进程还活着就退出
if [ -f "$STPID" ]; then
  old=$(cat "$STPID" 2>/dev/null)
  if [ -n "$old" ] && kill -0 "$old" 2>/dev/null; then
    log "哨兵已在运行 pid=$old，本次退出"
    exit 0
  fi
fi
echo $$ > "$STPID"
log "哨兵启动 pid=$$ interval=${INTERVAL}s threshold=$THRESHOLD url=$TEST_URL"

probe() {
  # 必须以非 root 身份探测：root 命中 uid0 RETURN，会绕开 443 重定向
  code=$(su 2000 -c "curl -s -o /dev/null -m 10 -w '%{http_code}' $TEST_URL" 2>/dev/null)
  [ -z "$code" ] && code=000
  echo "$code"
}

healthy() {
  case "$1" in
    200|204|301|302) return 0 ;;
    *) return 1 ;;
  esac
}

fails=0
while true; do
  sleep "$INTERVAL"

  # 代理或规则丢了先修（带 GHSNI_NO_SENTINEL，避免 service.sh 再拉一个哨兵）
  if [ -z "$(pidof ciadpi)" ] || ! iptables -t nat -S OUTPUT 2>/dev/null | grep -q -- "--dport 443"; then
    log "检测到代理进程或重定向规则缺失，重跑 service.sh"
    GHSNI_NO_SENTINEL=1 sh "$MODDIR/service.sh" &
    sleep 20
  fi

  code=$(probe)
  if healthy "$code"; then
    if [ "$fails" -gt 0 ]; then
      log "已恢复 http=$code，失败计数清零"
    fi
    fails=0
    continue
  fi

  fails=$((fails+1))
  log "探测失败 http=$code（连续第 $fails 次）"

  if [ "$fails" -ge "$THRESHOLD" ]; then
    log "连续 $fails 次失败，执行 rotate.sh auto"
    sh "$MODDIR/rotate.sh" auto >> "$LOG" 2>&1
    sleep 10
    code=$(probe)
    log "轮换后复测 http=$code"
    fails=0
  fi
done
