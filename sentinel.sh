#!/system/bin/sh
# 哨兵：定时自检 GitHub 连通性
#   v1.3  代理进程/iptables 规则丢失 → 重跑 service.sh
#         连续失败达到阈值 → rotate.sh auto 换节点后复测
#   v1.3.3 探测改成「下载 + 计时」，握手通了但被限速也算失败
#          每轮顺带校验钉定 IP 是否还活着，死了自动换
MODDIR=${0%/*}
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
# v1.3.7：借用 hosts-conf.sh 里的探测状态读写（cache_ok / cooldown_until）
[ -f "$MODDIR/hosts-conf.sh" ] && . "$MODDIR/hosts-conf.sh"

LOG=/data/adb/ghsni.log
STPID=/data/local/tmp/ghsni-st.pid
INTERVAL=${ST_INTERVAL:-3600}
THRESHOLD=${ST_FAILS:-3}
TEST_URL=${ST_URL:-https://raw.githubusercontent.com/dioedh/github-sni-bypass/main/bin/ciadpi}
MIN_KBPS=${ST_MIN_KBPS:-20}
PINCHECK=${ST_PINCHECK:-1}

log() { echo "$(date '+%F %T') [st] $*" >> "$LOG"; }

# 单实例：pid 文件里的进程还活着、且确实是 sentinel.sh 才退出
# v1.3.5：只靠 kill -0 会被「重启后 pid 被别的进程重新占用」骗到（例如微信占了旧 pid），
#         结果开机时哨兵误判「已在运行」直接退出，自检永远不启动。这里加命令行校验。
if [ -f "$STPID" ]; then
  old=$(cat "$STPID" 2>/dev/null)
  if [ -n "$old" ] && kill -0 "$old" 2>/dev/null \
     && tr '\0' ' ' < "/proc/$old/cmdline" 2>/dev/null | grep -q 'sentinel.sh'; then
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

# 3 秒级 RST 的限速特征（v1.3.7 实测：封禁期间耗时稳定卡在 3.05s 左右）
throttle_like() { # 耗时（秒）
  awk -v t="$1" 'BEGIN{exit !(t+0 >= 2.5 && t+0 <= 4.2)}'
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

# 开机后先校验一次钉定，避免死节点一直撑到第一轮探测（开机初期网络还没稳）
(sleep 45; pincheck) &

while true; do
  # v1.3.10：退避必须决定「下一次探测在多久之后」，不能先 sleep 一整个 INTERVAL
  # 再看冷却——否则 ST_INTERVAL=3600 时 30/60 秒的退避等于不存在，一次瞬时失败要等一小时重试。
  left=$(pr_cooldown_left)
  if [ "$left" -gt 0 ] 2>/dev/null; then
    [ "$left" -gt 180 ] && left=180
    log "冷却中（还剩 ${left}s），${left}s 后补测"
    sleep "$left"
  else
    sleep "$INTERVAL"
  fi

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

  # v1.3.7：000 + 耗时约 3 秒 → 链路限速，不是节点死。只冷却、不换节点
  if [ "$code" = "000" ] && throttle_like "$time"; then
    pr_set cooldown_until $(( $(date +%s) + 120 ))
    log "探测返回 000 且耗时 ${time}s（3 秒级 RST 特征）→ 判为链路限速，进 120s 冷却，不换节点"
    fails=0
    continue
  fi

  if healthy "$code"; then
    if [ "$MIN_KBPS" != "0" ] && awk -v r="$rate" -v m="$MIN_KBPS" 'BEGIN{exit !(r+0 < m+0)}'; then
      fails=$((fails+1))
      log "探测通过但速度过慢 http=$code ${rate}KB/s < ${MIN_KBPS}KB/s（连续第 $fails 次）"
    else
      if [ "$fails" -gt 0 ]; then log "已恢复 http=$code ${rate}KB/s，失败计数清零"; fi
      fails=0
      # v1.3.7：探测成功就刷新共享缓存，10 分钟内 verify 不再重复打同一批地址
      pr_set cache_ok "$(date +%s)"
      pr_set cooldown_until 0
      # 每轮顺带检查 GitHub520 表是否需要刷新（距上次超过 GH520_MAX_AGE 才拉）
      [ -f "$MODDIR/gh520.sh" ] && sh "$MODDIR/gh520.sh" maybe >> "$LOG" 2>&1
      # 顺带校验 hosts 里 github.com 的 IP 是否还通（自动表给的 IP 会被限速/失效）
      [ -f "$MODDIR/gh520.sh" ] && sh "$MODDIR/gh520.sh" check >> "$LOG" 2>&1
      pincheck
      continue
    fi
  else
    fails=$((fails+1))
    log "探测失败 http=$code ${rate}KB/s（连续第 $fails 次）"
  fi

  if [ "$fails" -ge "$THRESHOLD" ]; then
    log "连续 $fails 次失败，执行 rotate.sh auto"
    # rotate 自身受冷却拦截时会直接返回；这里先清冷却，保证阈值到了真的会换节点
    pr_set cooldown_until 0
    sh "$MODDIR/rotate.sh" auto >> "$LOG" 2>&1
    sleep 10
    set -- $(probe)
    log "轮换后复测 http=$1 ${2}B/$3s"
    fails=0
  else
    # v1.3.7：未到阈值才做退避（30s / 60s），避免失败后立刻又打一轮把自己锁更久
    cd=$((30 * fails))
    [ "$cd" -gt 120 ] && cd=120
    pr_set cooldown_until $(( $(date +%s) + cd ))
  fi
done
