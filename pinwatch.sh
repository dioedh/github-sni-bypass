#!/system/bin/sh
# pinwatch.sh —— 钉定看门狗（v3.4.3）
#
# 为什么要有它：实测 github.com 钉定 20.26.156.215 期间，该 IP 整段不可达
# （同刻别的 GitHub IP 直连与经模块都是 200），但哨兵的钉定校验把主站按
# 「旁路，不参与钉定判定」跳过、520 表的定向校验要等一次同步（最长 2 小时），
# 结果是主机名在整个窗口里全 000——用户看到的就是「页面打不开，等半天也不行」。
# 换 IP 的逻辑本身是好的，缺的是「多久发现它死了」。
#
# v3.4.1：探测从「TCP 建连」升级为「走真实路径的 TLS 请求」。
# 原因：实测出现「TCP 443 建得上、但 TLS 直接被掐」的 IP，TCP 探测恒绿、看门狗永不动作，
# 用户侧照样 000。现在用 su 2000 + curl（和浏览器同一条代理链路），只取响应码，
# 2xx/3xx/4xx 都算链路通（4xx 说明 TLS 与边缘正常），000 才算失败。
# 7 个域并行探测，单轮约 4~5 秒，周期 30 秒。
#
# 只读探测 + 触发既有重选入口，不改任何别的模块规则。

MODDIR=${0%/*}
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
[ "${ST_PINWATCH:-1}" = "1" ] || exit 0
LOG=${GHSNI_LOG:-/data/adb/ghsni.log}
PIDF=/data/local/tmp/pinwatch.pid
INT=${ST_PINWATCH_INT:-30}
COOL=${ST_PINWATCH_COOL:-180}
NEED=${ST_PINWATCH_FAIL:-2}
PTO=${ST_PINWATCH_TO:-4}
HOSTS=/system/etc/hosts
WORK=/data/adb/ghsni-pw.$$

log() { echo "$(date '+%F %T') [pw] $*" >> "$LOG"; }

# 单实例
if [ -f "$PIDF" ]; then
  _old=$(cat "$PIDF" 2>/dev/null)
  if [ -n "$_old" ] && [ -d "/proc/$_old" ] && [ "$_old" != "$$" ]; then
    exit 0
  fi
fi
echo $$ > "$PIDF"
mkdir -p "$WORK" 2>/dev/null

cleanup() { rm -rf "$WORK"; }
# v3.4.3：TERM/INT 必须真的退出。原来只挂 cleanup，收到 TERM 清完目录又回到主循环，kill 不掉。
trap cleanup EXIT
trap 'cleanup; exit 0' INT TERM

# v3.4.2：Android 的默认路由在 per-network 表里，主表看不到 default，原来的判断恒假、整轮被跳过。
net_up() { ip route get 1.1.1.1 2>/dev/null | grep -q ' via '; }

cool_left() {
  f="/data/adb/ghsni-pwcool-$(echo "$1" | tr '.' '_')"
  [ -f "$f" ] || { echo 0; return; }
  last=$(cat "$f" 2>/dev/null)
  case "$last" in ''|*[!0-9]*) echo 0; return ;; esac
  left=$(( last + COOL - $(date +%s) ))
  [ "$left" -lt 0 ] && left=0
  echo "$left"
}

fail_add() {
  f="/data/adb/ghsni-pwfail-$(echo "$1" | tr '.' '_')"
  n=$(cat "$f" 2>/dev/null)
  case "$n" in ''|*[!0-9]*) n=0 ;; esac
  n=$((n + 1)); echo "$n" > "$f"; echo "$n"
}
fail_clr() { rm -f "/data/adb/ghsni-pwfail-$(echo "$1" | tr '.' '_')" 2>/dev/null; }

# v3.4.4：一个 IP 死了，钉在它上面的所有域一起坏。
# 实测 5 个资源域（user-images / media / camo / private-user-images / …）同时钉在
# 185.199.111.154，该 IP 网络侧整段失效（root 直连也 000），每个域各自等 2 轮（60 秒）
# 才换，且换的时候还可能被重新选回同一个 IP。这里把确认失败的 IP 记进全局坏名单
# （rotate.sh 的 POOL_BAD，干净候选全不通时才会重测它），一次失败全域名受益。
mark_bad() { # $1 = ip
  case "$1" in ''|*[!0-9.]*) return 0 ;; esac
  _bf=${POOL_BAD:-/data/adb/ghsni-pool-bad}
  grep -qxF "$1" "$_bf" 2>/dev/null && return 0
  echo "$1" >> "$_bf" 2>/dev/null
  _bn=$(wc -l < "$_bf" 2>/dev/null)
  case "$_bn" in ''|*[!0-9]*) return 0 ;; esac
  if [ "$_bn" -gt 200 ]; then tail -n 200 "$_bf" > "$_bf.t" 2>/dev/null && mv -f "$_bf.t" "$_bf" 2>/dev/null; fi
}

repin() {
  case "$1" in
    github.com)
      log "看门狗：github.com 连续不通，触发主站重选"
      sh "$MODDIR/gh520.sh" check >> "$LOG" 2>&1 ;;
    *)
      _bip=$(awk -v x="$1" '$2 == x {print $1; exit}' "$HOSTS" 2>/dev/null)
      [ -n "$_bip" ] && mark_bad "$_bip"
      log "看门狗：$1 连续不通，触发单域重选（$_bip 已记入全局坏名单）"
      sh "$MODDIR/rotate.sh" reprobe "$1" >> "$LOG" 2>&1 ;;
  esac
  date +%s > "/data/adb/ghsni-pwcool-$(echo "$1" | tr '.' '_')"
}

# 一次探测：真实路径，输出响应码
probe() { # domain -> 写入 $WORK/<域>
  c=$(su 2000 -c "curl -s -o /dev/null -m $PTO -w '%{http_code}' 'https://$1/'" 2>/dev/null </dev/null)
  echo "${c:-000}" > "$WORK/$1"
}

log "看门狗启动 pid=$$ interval=${INT}s 阈值=${NEED} 冷却=${COOL}s 探测=${PTO}s(TLS)"

while :; do
  sleep "$INT"
  net_up || continue
  rm -f "$WORK"/* 2>/dev/null
  _list=""
  for d in github.com api.github.com raw.githubusercontent.com avatars.githubusercontent.com \
           objects.githubusercontent.com release-assets.githubusercontent.com codeload.github.com; do
    ip=$(awk -v x="$d" '$2 == x {print $1; exit}' "$HOSTS" 2>/dev/null)
    [ -z "$ip" ] && continue
    case "$ip" in *:*) continue ;; esac
    _list="$_list $d"
    probe "$d" &
  done
  wait
  # v3.4.2：整链不通（全部 000）时不动手。此时换谁都一样，盲目换只会把可用 IP 换掉，
  # 还会把好节点记进坏名单——「网络断了」和「这个 IP 死了」必须分开处置。
  _tot=0; _ok=0
  for d in $_list; do
    _tot=$((_tot + 1))
    case "$(cat "$WORK/$d" 2>/dev/null)" in 2*|3*|4*) _ok=$((_ok + 1)) ;; esac
  done
  if [ "$_tot" -ge 5 ] && [ "$_ok" -eq 0 ]; then
    log "看门狗：$_tot 个钉定全域不通（疑似整链抖动），本轮不换 IP"
    continue
  fi
  for d in $_list; do
    ip=$(awk -v x="$d" '$2 == x {print $1; exit}' "$HOSTS" 2>/dev/null)
    c=$(cat "$WORK/$d" 2>/dev/null)
    case "$c" in
      2*|3*|4*) fail_clr "$d"; continue ;;
    esac
    left=$(cool_left "$d")
    n=$(fail_add "$d")
    # v3.4.4：单点故障立即换。同一轮里 7 个域至少 4 个正常，只有它 000，说明链路没问题、
    # 是这个 IP 死了；再等第二次确认（30 秒）只会白拖一段 000。实测主站 IP 整段漂移时，
    # 每轮 30 秒的空窗就是这样堆出来的。
    if [ "$_tot" -ge 5 ] && [ "$_ok" -ge 4 ]; then
      log "看门狗：$d $ip 不通（${c:-000}）而其余 ${_ok}/${_tot} 正常，判单点故障，立即换"
      fail_clr "$d"
      repin "$d"
      continue
    fi
    if [ "$left" -gt 0 ]; then
      # v3.4.4：冷却期内连续 4 次（≈2 分钟）仍不通，说明上次换的那个 IP 也是死的，
      # 继续等冷却只是把 000 拖长；此时强制再换一次。
      if [ "$n" -ge 4 ]; then
        log "看门狗：$d $ip 冷却期内已连续 $n 次不通，强制再换一次"
        fail_clr "$d"
        repin "$d"
        continue
      fi
      log "看门狗：$d $ip 不通（${c:-000}，第 $n 次），冷却剩 ${left}s，不动"
      continue
    fi
    if [ "$n" -ge "$NEED" ]; then
      fail_clr "$d"
      repin "$d"
    else
      log "看门狗：$d $ip 不通（${c:-000}，第 $n 次），再确认一次"
    fi
  done
done
