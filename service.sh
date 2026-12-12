#!/system/bin/sh
# 绝对化：用相对路径启动（cd 到模块目录后 sh ./service.sh）时 "${0%/*}" 是 "."，
# 会让「按模块路径找进程」这类判断全部失效——实测哨兵被数成 0 个、重复实例清不掉。
# 骨架规范要求优先用 MMT 注入的 MODDIR，只有没注入时才自己算。
[ -n "$MODDIR" ] || MODDIR=$(cd "${0%/*}" 2>/dev/null && pwd)
[ -f "$MODDIR/module.prop" ] || MODDIR=/data/adb/modules/github-sni-bypass
# 骨架打点：执行段靠这两个文件判断，缺了装上去测不出跑没跑（不要删）
# 打点写在 /data/adb/<id>/run，不能写模块目录：升级是整目录替换，写在里面会随包一起被换掉，
# tools\verify.ps1 第 [3] 项就永远读不到 svc.start。
# id 从模块目录名取，不写死：改名或换装载位置都不会指错。
RUNDIR=/data/adb/$(basename "$MODDIR")/run
mkdir -p "$RUNDIR" 2>/dev/null
date +%s > "$RUNDIR/svc.start" 2>/dev/null
LOG=/data/adb/ghsni/log
PIDFILE=${GHSNI_TMP:-/data/local/tmp}/ciadpi.pid

log() { type pb_log_cap >/dev/null 2>&1 && pb_log_cap; echo "$(date '+%F %T') $*" >> "$LOG"; }

# 本地反代：只听 127.0.0.1，出站直连真实 IP，不经任何第三方。
# 必须降权到普通 uid：nat 表里 uid0 是 RETURN 例外，root 出站是裸连，
# 等于绕过本模块的分片链路，反代就白跑了。
start_ghrp() {
  [ "${GHRP_ENABLE:-0}" = "1" ] || { log "反代未开启（GHRP_ENABLE=0）"; return 0; }
  [ -x "$MODDIR/bin/ghrp" ] || { log "ERROR 反代二进制缺失，跳过"; return 1; }
  _gp=${GHRP_PORT:-443}
  chmod 711 /data/adb/ghsni 2>/dev/null
  : >> /data/adb/ghsni/ghrp.log 2>/dev/null; chmod 666 /data/adb/ghsni/ghrp.log 2>/dev/null
  for p in $(pidof ghrp); do kill -9 "$p" 2>/dev/null; done
  _i=0
  while [ $_i -lt 15 ] && [ -n "$(pidof ghrp)" ]; do sleep 0.2; _i=$((_i+1)); done
  _gp_hint=$(hint_get 2>/dev/null)
  nohup "$MODDIR/bin/ghrp" -addr "127.0.0.1:$_gp" -ca /data/adb/ghsni/ca \
    -log /data/adb/ghsni/ghrp.log -uid 2000 \
    -allow "${GHRP_ALLOW:-github.com,githubusercontent.com,githubassets.com,github.dev,ghcr.io}" \
    -pass="${GHRP_PASSTHROUGH:-1}" \
    -hint "$_gp_hint" \
    -seed "${GHRP_SEED:-140.82.112.3 140.82.112.4 140.82.113.3 140.82.113.4 140.82.114.3 140.82.114.4 20.205.243.166}" \
    </dev/null >/dev/null 2>&1 &
  _i=0
  while [ $_i -lt 30 ]; do
    netstat -tln 2>/dev/null | grep -q "127.0.0.1:$_gp" && break
    sleep 0.1; _i=$((_i+1))
  done
  if netstat -tln 2>/dev/null | grep -q "127.0.0.1:$_gp"; then
    log "ghrp started pid=$(pidof ghrp) port=$_gp"
    return 0
  fi
  log "ERROR ghrp 未监听 $_gp，hosts 保持真实 IP"
  return 1
}

[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
[ -f "$MODDIR/lib/env.sh" ] && . "$MODDIR/lib/env.sh"
CIPORT=${CIPORT:-1081}

# v3.7.0：开机先回收死垃圾。上次会话被强杀（SIGKILL）时 probe 的
# 工作目录来不及自清，一天下来能留几十项。
type state_gc >/dev/null 2>&1 && state_gc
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

# ---- 分层耗时观测的起点（只读时间，不改变任何分支）----
# probe.sh 只定义函数，先载入才能用 pb_now_ms / stg
[ -f "$MODDIR/probe.sh" ] && . "$MODDIR/probe.sh"
_SVC_BOOT0=$(pb_now_ms 2>/dev/null || echo 0)
_svc_now() { pb_now_ms 2>/dev/null || echo 0; }
_svc_mark() { echo "$_SVC_BOOT0"; }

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
    rm -f /data/adb/ghsni/probe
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
# 或检测中途断开时来不及，会留下 /data/adb/ghsni/pb.<pid> 累积占用。
# 此刻哨兵尚未拉起、不会并发探测，删是安全的。
rm -rf "${GHSNI_TMP:-/data/local/tmp}"/.ghsni-pb.* 2>/dev/null
# v3.7.5：pb_batch 的中间目录在 v3.1 之后迁到了状态目录（${PB_TMP:-/data/adb/ghsni/pb}.$$），
# 上面那条只清旧位置，真实残留一直没人清。这里按新位置补一条。
rm -rf "${STATE_DIR:-/data/adb/ghsni}"/pb.* 2>/dev/null
_t_ci=$(_svc_now)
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
[ "$STAGE_LOG" = "1" ] && stg boot $(( $(_svc_now) - _t_ci )) "ciadpi 启动"
echo proxy > /data/adb/ghsni/fb 2>/dev/null

# 反代要在 ciadpi 之后起：它自己的出站也走 ciadpi 的分片链路。
_t_gh=$(_svc_now)
start_ghrp
[ "$STAGE_LOG" = "1" ] && stg boot $(( $(_svc_now) - _t_gh )) "反代启动"

# 重建 iptables 规则（幂等）
# v3.6.7：三族规则（nat 443 / QUIC / MSS）整体搬进 lib/cover.sh 的唯一实现对账，
# 这里只负责「uid0 例外同步 → 交对对账」。原来的「先清光全部 443 规则再重建」
# 也一起去掉了：对账只补缺、只删失效，启动期间不会出现 443 全裸的窗口。
[ -f "$MODDIR/probe.sh" ] && . "$MODDIR/probe.sh"
_t_ru=$(_svc_now)
ipt_uid0_sync \
  || log "WARN uid 0 例外规则同步失败（iptables 权限或表被锁定）"
# 链序收口：外模块（实测 autoegress 的 AE_OUT）会把整条跳转插到 OUTPUT 链首，
# 本模块的 443 REDIRECT 就永远轮不到。这里把外部跳转降到最后，只改顺序。
ipt_foreign_demote && log "链序：外部跳转已降到本模块规则之后"

if type cover_rules_sync >/dev/null 2>&1; then
  cover_rules_sync force
  type ghrp_out_sync >/dev/null 2>&1 && ghrp_out_sync
  log "iptables: $(cover_rules_status 2>/dev/null)（插在 uid0 放行之后）"
  [ "$STAGE_LOG" = "1" ] && stg boot $(( $(_svc_now) - _t_ru )) "规则对账"
else
  log "ERROR lib/cover.sh 未载入，规则无法对账"
fi

# 解析纠正：本机系统 DNS 对 github.com 返回被污染地址，靠 IP 规则救不了。
# 这一层只把 GitHub 域名指到当场探测通过的官方 IP，放后台跑——单轮要串行探几十次，
# 不能卡在启动路径上。旧版本挂上去的 hosts 覆盖由 resolve.sh 自己处理（渲染前先 umount）。
if [ -f "$MODDIR/resolve.sh" ]; then
  . "$MODDIR/resolve.sh"
  ( sh "$MODDIR/resolve.sh" sync ) >> "$LOG" 2>&1 &
fi

# v1.4.3：补上不在 GH_COVER 的 GitHub IP（/32 动态规则）
if [ -f "$MODDIR/hosts-conf.sh" ]; then
  . "$MODDIR/hosts-conf.sh"
  # v3.3.6：先清测速残留规则，再同步动态网段——残留会排在 uid0 之前，root 出站被拽进代理
  race_cleanup
  dyn_apply
  log "iptables: 动态 /32 规则 $(cat /data/adb/ghsni/dyn 2>/dev/null | wc -l) 条"
  # v3.4.4：清孤儿——旧格式（无 comment）遗留、状态文件里又不认识的 /32 443 规则。
  # 重启/异常中断时 kernel 规则会跨进程存活，旧逻辑只按 DYNSTATE 删，孤儿会一直堆（实测 33 条 vs 应有 24 条）。
  _keep=$(printf '%s\n' $GH_COVER; cat /data/adb/ghsni/dyn 2>/dev/null)
  # v3.5.1：GH_COVER 是多行字符串，必须单行化再给 awk（裸换行会让 awk 报 newline in string，
  # 归属判定恒假 → 落在云端网段里的动态 /32 被误当孤儿删掉）
  _cfl=$(cidr_flat 2>/dev/null || printf '%s\n' $GH_COVER | tr '\n' ' ')
  iptables -t nat -S OUTPUT 2>/dev/null | grep -- '--dport 443' | grep -v -- '--comment ghsni-dyn' | grep -v -- '--comment ghsni-race' | grep -v -- '--comment ghsni-pages' | while read -r _ol; do
    _od=$(printf '%s\n' "$_ol" | sed -n 's/.*-d \([0-9][0-9.]*\/[0-9]*\) .*/\1/p')
    [ -n "$_od" ] || continue
    printf '%s\n' "$_keep" | grep -qxF "$_od" && continue
    # 落在 GH_COVER 网段内的一律保留（githubassets 优选会插 185.199.x.215/32，属静态 /22 覆盖范围，
    # 精确字符串比对会把它们误判成孤儿）
    _cont=$(awk -v ip="$_od" -v list="$_cfl" '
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
  # v3.3.8：动态 /32（Fastly / S3 等不在 GH_COVER 的 GitHub IP）同样堵 UDP/443，
  # 否则 release-assets 这类走 Fastly 的域，浏览器仍会先打 QUIC 再回落。
  # v3.4.4：动态规则用 -dyn 标记，便于运行期 dyn_quic_sync 精确增删，不碰静态 /32
  for _ip in $(cat /data/adb/ghsni/dyn 2>/dev/null); do
    iptables -C OUTPUT -p udp -d "$_ip/32" --dport 443 -m comment --comment ghsni-quic-dyn \
      -j REJECT --reject-with icmp-port-unreachable 2>/dev/null \
      || iptables -I OUTPUT 1 -p udp -d "$_ip/32" --dport 443 -m comment --comment ghsni-quic-dyn \
           -j REJECT --reject-with icmp-port-unreachable 2>/dev/null
  done
  # v3.5.4：最后统一对账一次——运行期补的 /32（Fastly 151.101.x 这类）走的是
  # pb_ensure_route 的无注释路径，云端网段和动态名单两处都不认，QUIC 会漏（C05 实测漏 1 条）。
  # pb_quic_reconcile 以 nat 443 实际目标为唯一来源补齐，并清掉目标已消失的孤儿。
  if type pb_quic_reconcile >/dev/null 2>&1; then
    _qrec=$(pb_quic_reconcile 2>/dev/null)
    case "$_qrec" in ''|*[!0-9]*) _qrec=0 ;; esac
    [ "$_qrec" -gt 0 ] && log "iptables: 补 $_qrec 个动态 /32 的 QUIC 拦截"
  fi
fi

# v3.6.7：动态 /32 刚写进 nat，MSS 的期望集是「覆盖网段 + nat 实际目标」，
# 所以这里要再对账一次（force，跳过上面的快路径）。三族规则的实现只有 lib/cover.sh 一份。
if type cover_rules_sync >/dev/null 2>&1; then
  cover_rules_sync force
  type ghrp_out_sync >/dev/null 2>&1 && ghrp_out_sync
  log "iptables: 动态项并入后 $(cover_rules_status 2>/dev/null)"
  if type pages_rules_sync >/dev/null 2>&1; then pages_rules_sync; fi
fi

# 后台同步 GitHub 加速表（超过 GHACC_MAX_AGE 才拉，未同步过则立刻拉）
if [ "${GHACC:-1}" = "1" ] && [ -f "$MODDIR/gh520.sh" ]; then
  sh "$MODDIR/gh520.sh" maybe >/dev/null 2>> "$LOG" &
fi

# 启动哨兵；GHSNI_NO_SENTINEL 由哨兵自己重跑 service.sh 时设置，避免递归拉起
# v3.2.6：拉起前先按「本模块路径」清掉还活着的旧哨兵，保证全局只有一个实例。
# 原来只是 `sh sentinel.sh &`：重启脚本、热加载、手工 sh service.sh 叠加时，
# 旧实例仍在跑，新实例又被拉起，实测同刻有两个（pid 2588 与 6671），
# 表现为 pidfile 与实际不符、日志双写、两套判定并发改规则。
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

# v3.3.9：启动预热。ciadpi 的 -A 结果按 IP 缓存（-u 3600），但缓存冷启动是空的：
# 用户第一次访问某个目标 IP 时，ciadpi 才现场试参，静默丢弃要等满 -T 秒，
# 用户看到的就是「点开发布页先转半天」。这里在规则就绪后逐域打一发，
# 把每个目标 IP 的可用参数提前探出来写进缓存，之后用户点击直接命中。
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
    # v3.6.7：预热证据另存一个戳。日志按大小轮转（ghsni.log → .1），
    # 一次轮转就把「预热已跑」这条唯一证据切走，检测侧只能看到"没预热"。
    printf '%s %s\n' "$(date +%s 2>/dev/null)" "$_wu_ok" > /data/adb/ghsni/warm.stamp 2>/dev/null
  ) &
fi
[ "$STAGE_LOG" = "1" ] && stg boot $(( $(_svc_now) - _SVC_BOOT0 )) "启动全程（到 svc.end）"
date +%s > "$RUNDIR/svc.end" 2>/dev/null
