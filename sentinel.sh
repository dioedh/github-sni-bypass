#!/system/bin/sh
# 哨兵：定时自检 GitHub 连通性
#   v1.3  代理进程/iptables 规则丢失 → 重跑 service.sh
#         连续失败达到阈值 → rotate.sh auto 换节点后复测
#   v1.3.3 探测改成「下载 + 计时」，握手通了但被限速也算失败
#          每轮顺带校验钉定 IP 是否还活着，死了自动换
MODDIR=${0%/*}
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"

LOG=/data/adb/ghsni.log
STPID=/data/local/tmp/ghsni-st.pid
INTERVAL=${ST_INTERVAL:-3600}
THRESHOLD=${ST_FAILS:-3}
TEST_URL=${ST_URL:-https://raw.githubusercontent.com/dioedh/github-sni-bypass/main/LICENSE}
MIN_KBPS=${ST_MIN_KBPS:-10}
PINCHECK=${ST_PINCHECK:-1}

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
log "哨兵启动 pid=$$ interval=${INTERVAL}s threshold=$THRESHOLD min=${MIN_KBPS}KB/s pincheck=$PINCHECK"
log "探测目标 $TEST_URL"

probe() {
  # 输出 "code size time"，以 uid 2000 执行（root 命中 uid0 RETURN 会绕开重定向）
  out=$(su 2000 -c "curl -s -o /dev/null -m 20 --max-filesize 400000 -w '%{http_code} %{size_download} %{time_total}' $TEST_URL" 2>/dev/null)
  [ -z "$out" ] && out="000 0 0"
  echo "$out"
}

kbps() { # size time
  awk -v s="$1" -v t="$2" 'BEGIN { if (t+0 <= 0) print 0; else printf "%.1f", (s+0)/1024/(t+0) }'
}

healthy() {
  case "$1" in 200|204|301|302) return 0 ;; *) return 1 ;; esac
}

pincheck() {
  [ "$PINCHECK" = "1" ] || return 0
  out=$(sh "$MODDIR/rotate.sh" verify 2>&1)
  echo "$(date '+%F %T') [st] $out" >> "$LOG"
}

fails=0

# 开机后先校验一次钉定，避免死节点一直撑到第一轮探测（AGH 起来需要点时间）
(sleep 45; pincheck) &

while true; do
  sleep "$INTERVAL"

  # 代理或规则丢了先修（带 GHSNI_NO_SENTINEL，避免 service.sh 再拉一个哨兵）
  if [ -z "$(pidof ciadpi)" ] || ! iptables -t nat -S OUTPUT 2>/dev/null | grep -q -- "--dport 443"; then
    log "检测到代理进程或重定向规则缺失，重跑 service.sh"
    GHSNI_NO_SENTINEL=1 sh "$MODDIR/service.sh" &
    sleep 20
  fi

  set -- $(probe)
  code=$1; size=$2; time=$3
  [ -z "$code" ] && code=000
  rate=$(kbps "$size" "$time")

  if healthy "$code"; then
    if [ "$MIN_KBPS" != "0" ] && awk -v r="$rate" -v m="$MIN_KBPS" 'BEGIN{exit !(r+0 < m+0)}'; then
      fails=$((fails+1))
      log "探测通过但速度过慢 http=$code ${rate}KB/s < ${MIN_KBPS}KB/s（连续第 $fails 次）"
    else
      if [ "$fails" -gt 0 ]; then log "已恢复 http=$code ${rate}KB/s，失败计数清零"; fi
      fails=0
      pincheck
      continue
    fi
  else
    fails=$((fails+1))
    log "探测失败 http=$code ${rate}KB/s（连续第 $fails 次）"
  fi

  if [ "$fails" -ge "$THRESHOLD" ]; then
    log "连续 $fails 次失败，执行 rotate.sh auto"
    sh "$MODDIR/rotate.sh" auto >> "$LOG" 2>&1
    sleep 10
    set -- $(probe)
    log "轮换后复测 http=$1 ${2}B/$3s"
    fails=0
  fi
done
