#!/system/bin/sh
MODDIR=${0%/*}
[ "$MODDIR" = "$0" ] && MODDIR=/data/adb/modules/github-sni-bypass
LOG=/data/adb/ghsni.log
PIDFILE=${GHSNI_TMP:-/data/local/tmp}/ciadpi.pid

log() { type pb_log_cap >/dev/null 2>&1 && pb_log_cap; echo "$(date '+%F %T') $*" >> "$LOG"; }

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
  # v3.0.6：固定睡 15s 改成网络就绪探测。ping 得通就立刻开工，最多兜底 15s，
  # 完全没网时与旧行为一致（等满 15s）。探测目标是国内公共 DNS，不碰 GitHub，
  # 也不受本模块的 hosts / 443 重定向影响（此时 ciadpi 还没起）。
  _n=0
  while [ $_n -lt 15 ]; do
    ping -c 1 -W 1 223.5.5.5 >/dev/null 2>&1 && break
    _n=$((_n+1)); sleep 1
  done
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
# v3.0.6：等旧实例真正退出再起新的，最多 3s；kill -9 后通常 0.2s 内就没了
_i=0
while [ $_i -lt 15 ] && [ -n "$(pidof ciadpi)" ]; do sleep 0.2; _i=$((_i+1)); done

# 启动透明代理
# v2.4.0：清掉被中断的 pb_batch 临时目录。pb_batch 正常结束会自删，但进程被 kill -9
# 或检测中途断开时来不及，会留下 /data/local/tmp/.ghsni-pb.<pid> 累积占用。
# 此刻哨兵尚未拉起、不会并发探测，删是安全的。
rm -rf "${GHSNI_TMP:-/data/local/tmp}"/.ghsni-pb.* 2>/dev/null
"$MODDIR/bin/ciadpi" $ARGS -D -w "$PIDFILE"
# v3.0.6：等 pidfile 落地且进程活着再往下走，最多 3s（原来固定睡 2s）。
# 只认「进程存在」不算数，尾部仍用 pidof 复核；这里只是把固定等待换成条件等待。
_i=0
while [ $_i -lt 30 ]; do
  _p=$(cat "$PIDFILE" 2>/dev/null)
  [ -n "$_p" ] && [ -n "$(pidof ciadpi)" ] && break
  sleep 0.1; _i=$((_i+1))
done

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
# v3.0.5：uid 0 例外的维护统一走 probe.sh 的 ipt_uid0_sync（清光再插一条，天然幂等），
# 这里不再各自实现一份删除+插入。
[ -f "$MODDIR/probe.sh" ] && . "$MODDIR/probe.sh"
ipt_uid0_sync \
  || log "WARN uid 0 例外规则同步失败（iptables 权限或表被锁定）"

# v3.2.7：按锚点插入，不再写死位置 2。原实现假定「uid0 放行在第 1 行」，
# 但本机 gsnishaper 在 nat OUTPUT 链首插了自己的 GSNI_NAT，放行规则被挤到第 2 行，
# 我们再往位置 2 插，等于把 GitHub 规则全插到放行之前——root 也被重定向进代理，
# 直连探测与代理探测互相踩（实测 C04 报「8>=2，规则插到 uid0 之前」，
# 同刻 L01/L02 代理侧 000 而直连正常）。现在每条都插在 uid0 放行规则的紧后面，
# 找不到锚点就跳过并记日志，绝不盲插。
n=0
_pos=$(iptables -t nat -L OUTPUT -n --line-numbers 2>/dev/null | awk '/owner UID match 0/ {print $1 + 1; exit}')
[ -z "$_pos" ] && { _pos=0; log "WARN 未找到 uid0 放行规则，跳过 GitHub 网段规则插入"; }
for c in $GH_CIDRS; do
  [ "$_pos" = "0" ] && break
  if iptables -t nat -I OUTPUT "$_pos" -p tcp -m owner ! --uid-owner 0 -d "$c" --dport 443 -j REDIRECT --to-ports "$CIPORT" 2>/dev/null; then
    n=$((n+1))
    _pos=$((_pos + 1))
  else
    log "WARN iptables 规则添加失败：$c"
  fi
done
log "iptables: GitHub $n 个网段 443 -> $CIPORT ready（插在 uid0 放行之后）"

# v3.3.8：堵 QUIC 旁路（根因之一）。
# GitHub 的 Fastly 段通过 Alt-Svc 通告 h3，Chrome / Firefox 会先用 UDP/443 打 QUIC。
# 本模块只接管 TCP 443，QUIC 包既不 REDIRECT 也不被策略路由，等于走裸链；
# 碰上按 SNI 的封锁就是「几百毫秒到几秒空等 → 回落 TCP」，叠加 TCP 侧的概率性 RST，
# 表现就是「有时候发布页/资源就是加载不开」。
# 这里对 GitHub 网段的 UDP/443 直接 REJECT（带 icmp-port-unreachable，浏览器立即回落 TCP），
# 让所有 GitHub 流量都回到模块的分片路径。只作用于 GitHub 网段，不动其它网站的 QUIC。
# 清旧再建（改过网段/关掉开关都不会留残规则），comment 便于精确清理。
iptables -S OUTPUT 2>/dev/null | grep -- 'ghsni-quic' | while read -r line; do
  set -- $line
  shift
  iptables -D "$@" 2>/dev/null
done >/dev/null 2>&1
if [ "${ST_QUIC_REJECT:-1}" = "1" ]; then
  n_q=0
  for c in $GH_CIDRS; do
    iptables -I OUTPUT 1 -p udp -d "$c" --dport 443 -m comment --comment ghsni-quic \
      -j REJECT --reject-with icmp-port-unreachable 2>/dev/null && n_q=$((n_q + 1))
  done
  log "iptables: QUIC(UDP/443) 已拒 $n_q 个网段，浏览器回落 TCP"
fi

# v1.4.3：补上 hosts 里不在 GH_CIDRS 的 GitHub IP（/32 动态规则）
if [ -f "$MODDIR/hosts-conf.sh" ]; then
  . "$MODDIR/hosts-conf.sh"
  # v3.3.6：先清测速残留规则，再同步动态网段——残留会排在 uid0 之前，root 出站被拽进代理
  race_cleanup
  dyn_apply
  log "iptables: 动态 /32 规则 $(cat /data/adb/ghsni-dyn 2>/dev/null | wc -l) 条"
  # v3.4.4：清孤儿——旧格式（无 comment）遗留、状态文件里又不认识的 /32 443 规则。
  # 重启/异常中断时 kernel 规则会跨进程存活，旧逻辑只按 DYNSTATE 删，孤儿会一直堆（实测 33 条 vs 应有 24 条）。
  _keep=$(printf '%s\n' $GH_CIDRS; cat /data/adb/ghsni-dyn 2>/dev/null)
  iptables -t nat -S OUTPUT 2>/dev/null | grep -- '--dport 443' | grep -v -- '--comment ghsni-dyn' | grep -v -- '--comment ghsni-race' | while read -r _ol; do
    _od=$(printf '%s\n' "$_ol" | sed -n 's/.*-d \([0-9][0-9.]*\/[0-9]*\) .*/\1/p')
    [ -n "$_od" ] || continue
    printf '%s\n' "$_keep" | grep -qxF "$_od" && continue
    # 落在 GH_CIDRS 网段内的一律保留（githubassets 优选会插 185.199.x.215/32，属静态 /22 覆盖范围，
    # 精确字符串比对会把它们误判成孤儿）
    _cont=$(awk -v ip="$_od" -v list="$GH_CIDRS" '
      function i2n(s, a) { split(s, a, "."); return ((a[1]*256+a[2])*256+a[3])*256+a[4] }
      BEGIN {
        split(ip, q, "/"); ipn = i2n(q[1]); n = split(list, c, " "); r = 0
        for (i = 1; i <= n; i++) {
          if (c[i] == "") continue
          split(c[i], p, "/"); b = (p[2] == "" ? 32 : p[2]); dv = 2 ^ (32 - b)
          if (int(ipn / dv) == int(i2n(p[1]) / dv)) { r = 1; break }
        }
        print r
      }')
    [ "$_cont" = "1" ] && continue
    set -- $_ol; shift
    iptables -D "$@" 2>/dev/null && log "iptables: 清孤儿动态规则 $_od"
  done
  # v3.3.8：动态 /32（Fastly / S3 等不在 GH_CIDRS 的 GitHub IP）同样堵 UDP/443，
  # 否则 release-assets 这类走 Fastly 的域，浏览器仍会先打 QUIC 再回落。
  # v3.4.4：动态规则用 -dyn 标记，便于运行期 dyn_quic_sync 精确增删，不碰静态 /32
  for _ip in $(cat /data/adb/ghsni-dyn 2>/dev/null); do
    iptables -C OUTPUT -p udp -d "$_ip/32" --dport 443 -m comment --comment ghsni-quic-dyn \
      -j REJECT --reject-with icmp-port-unreachable 2>/dev/null \
      || iptables -I OUTPUT 1 -p udp -d "$_ip/32" --dport 443 -m comment --comment ghsni-quic-dyn \
           -j REJECT --reject-with icmp-port-unreachable 2>/dev/null
  done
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
# v3.2.6：拉起前先按「本模块路径」清掉还活着的旧哨兵，保证全局只有一个实例。
# 原来只是 `sh sentinel.sh &`：重启脚本、热加载、手工 sh service.sh 叠加时，
# 旧实例仍在跑，新实例又被拉起，实测同刻有两个（pid 2588 与 6671），
# 表现为 pidfile 与实际不符、日志双写、两套判定并发改钉定。
# 只认 /data/adb/modules/github-sni-bypass/sentinel.sh 这一个路径，
# 不动隔壁 agh-coexist 的同名脚本。
if [ -z "$GHSNI_NO_SENTINEL" ]; then
  _old=$(ps -A -o PID,ARGS 2>/dev/null | grep -F "$MODDIR/sentinel.sh" | grep -v grep | awk -v me="$$" '$1 != me {print $1}')
  if [ -n "$_old" ]; then
    for _p in $_old; do kill -9 "$_p" 2>/dev/null; done
    log "清理重复哨兵：$(echo $_old | tr '\n' ' ')"
    sleep 1
  fi
  sh "$MODDIR/sentinel.sh" >> "$LOG" 2>&1 &
  log "sentinel spawned"
fi

# v3.1.0：开机钉定自愈。hosts 里的内容段钉定是持久化的，重启后那个 IP 可能已经死了
# （实测 avatars / objects 钉在 185.199.109.133 时直连与代理全 000，而 108.154 / 111.154 都 200），
# 而哨兵的资源域快检要等一个巡检周期。这里在代理与规则就绪后复验四个内容域，
# 只对确实不通的域走单域重选。串行执行：重选要写 hosts，并发会争同一把写锁（实测两路并发时
# avatars 选中了可用 IP 却没写进去）。全程后台，不拖慢启动。
if [ -z "$GHSNI_NO_SENTINEL" ]; then
  (
    sleep 5
    for _cd in raw.githubusercontent.com avatars.githubusercontent.com objects.githubusercontent.com release-assets.githubusercontent.com; do
      _ci=$(pr_get_fixed "$_cd")
      [ -z "$_ci" ] && continue
      _cc=$(su 2000 -c "curl -s -o /dev/null -m 4 -w '%{http_code}' https://$_cd/" 2>/dev/null)
      case "$_cc" in 2*|3*|4*) continue ;; esac
      pb_logf start "开机自愈：$_cd 钉定 $_ci 不通（${_cc:-000}），单域重选"
      sh "$MODDIR/rotate.sh" reprobe "$_cd" >> "$LOG" 2>&1
    done
  ) &
fi

# v3.4.0：钉定看门狗。哨兵的钉定校验把主站按「旁路」跳过、520 定向校验又要等一次同步，
# 实测出现「github.com 钉定 IP 已整段不可达、主机名全 000 却没人换」的长窗口。
# 看门狗用 TCP 建连（最便宜）30 秒巡检一遍钉定域，连续 2 次建不上就立刻单域重选。
if [ -z "$GHSNI_NO_SENTINEL" ] && [ "${ST_PINWATCH:-1}" = "1" ] && [ -f "$MODDIR/pinwatch.sh" ]; then
  _oldpw=$(ps -A -o PID,ARGS 2>/dev/null | grep -F "$MODDIR/pinwatch.sh" | grep -v grep | awk -v me="$$" '$1 != me {print $1}')
  if [ -n "$_oldpw" ]; then
    for _p in $_oldpw; do kill -9 "$_p" 2>/dev/null; done
    log "清理旧看门狗：$(echo $_oldpw | tr '\n' ' ')"
  fi
  sh "$MODDIR/pinwatch.sh" >> "$LOG" 2>&1 &
  log "pinwatch spawned"
fi

# v3.3.9：启动预热。ciadpi 的 -A 结果按 IP 缓存（-u 3600），但缓存冷启动是空的：
# 用户第一次访问某个钉定 IP 时，ciadpi 才现场试参，静默丢弃要等满 -T 秒，
# 用户看到的就是「点开发布页先转半天」。这里在规则就绪后逐域打一发，
# 把每个钉定 IP 的可用参数提前探出来写进缓存，之后用户点击直接命中。
# 顺序执行（并发会让 ciadpi 同时试参，反而互相拖慢），全程后台，不影响启动。
if [ "${ST_WARMUP:-1}" = "1" ] && [ -z "$GHSNI_NO_SENTINEL" ]; then
  (
    sleep 6
    _wu_t=${ST_WARMUP_T:-8}
    _wu_ok=0
    _wu_bad=""
    _wu_list="github.com api.github.com raw.githubusercontent.com avatars.githubusercontent.com objects.githubusercontent.com release-assets.githubusercontent.com codeload.github.com github.githubassets.com user-images.githubusercontent.com camo.githubusercontent.com media.githubusercontent.com pkg-containers.githubusercontent.com collector.github.com github.io githubstatus.com api.individual.githubcopilot.com"
    for _wd in $_wu_list; do
      _wc=$(su 2000 -c "curl -s -o /dev/null -m $_wu_t -w '%{http_code} %{time_total}' https://$_wd/" 2>/dev/null)
      case "$_wc" in
        2*|3*|4*) _wu_ok=$((_wu_ok + 1)) ;;
        *) _wu_bad="$_wu_bad $_wd(${_wc%% *})" ;;
      esac
    done
    log "预热：$_wu_ok 个域已把 -A 参数写进 IP 缓存${_wu_bad:+；仍不通：$_wu_bad}"
  ) &
fi

