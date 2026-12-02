#!/system/bin/sh
# 哨兵：定时自检 GitHub 连通性
#   v1.3  代理进程/iptables 规则丢失 → 重跑 service.sh
#         连续失败达到阈值 → rotate.sh auto 换节点后复测
#   v1.3.3 探测改成「下载 + 计时」，握手通了但被限速也算失败
#          每轮顺带校验钉定 IP 是否还活着，死了自动换
MODDIR=${0%/*}
[ "$MODDIR" = "$0" ] && MODDIR=/data/adb/modules/github-sni-bypass
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
# v1.6.9：探测底层统一走 probe.sh（以前这里自带一份 curl 与 throttle / classify 判定）
[ -f "$MODDIR/probe.sh" ] && . "$MODDIR/probe.sh"
# v1.3.7：借用 hosts-conf.sh 里的探测状态读写（cache_ok / cooldown_until）
[ -f "$MODDIR/hosts-conf.sh" ] && . "$MODDIR/hosts-conf.sh"

# LOG 由 hosts-conf.sh 定义（v2.1.7 路径集中）
STPID=/data/local/tmp/ghsni-st.pid
INTERVAL=${ST_INTERVAL:-3600}
THRESHOLD=${ST_FAILS:-3}
TEST_URL=${ST_URL:-https://raw.githubusercontent.com/dioedh/github-sni-bypass/main/LICENSE}
TEST_URL2=${ST_URL2:-https://api.github.com/}
MIN_KBPS=${ST_MIN_KBPS:-20}
PINCHECK=${ST_PINCHECK:-1}
CIPORT=${CIPORT:-1081}
# v1.4.7：主探测目标连续多少轮靠兜底通过，就单独给 raw 换一次钉定
VIAFB_MAX=${ST_VIAFB_MAX:-3}

log() { pb_logf st "$*"; }

# 单实例：pid 文件里的进程还活着、且确实是 sentinel.sh 才退出
# v3.1.1：先用 mkdir 锁收口。原来的单实例完全依赖 pidfile，只要 pidfile 被删/被旧值覆盖（热加载、
# 手动重启、并发安装），就可能同时起两个哨兵：一个持有 pidfile、另一个在跑，停止/卸载只杀掉前者。
# 实测 v3.1.1 装机瞬间 pidfile=31857、实际=645 就是这么来的。
STLOCK=/data/local/tmp/ghsni-st.lock
if ! mkdir "$STLOCK" 2>/dev/null; then
  _lp=$(cat "$STLOCK/pid" 2>/dev/null)
  if [ -n "$_lp" ] && kill -0 "$_lp" 2>/dev/null \
     && tr '\0' ' ' < "/proc/$_lp/cmdline" 2>/dev/null | grep -q 'sentinel'; then
    log "哨兵已在运行 pid=$_lp（启动锁），本次退出"
    exit 0
  fi
  rm -rf "$STLOCK" 2>/dev/null
  mkdir "$STLOCK" 2>/dev/null || { log "启动锁不可用，本次退出"; exit 0; }
fi
echo $$ > "$STLOCK/pid"
trap 'rm -rf "$STLOCK" 2>/dev/null' EXIT INT TERM
# v1.3.5：只靠 kill -0 会被「重启后 pid 被别的进程重新占用」骗到（例如微信占了旧 pid），
#         结果开机时哨兵误判「已在运行」直接退出，自检永远不启动。这里加命令行校验。
if [ -f "$STPID" ]; then
  # v1.4.7：原来只看一眼就退出，遇过「旧进程正在退、kill -0 还没失效」的竞态，
  # 新实例直接退出，结果一个哨兵都没有。这里等两秒再确认一次。
  old=$(cat "$STPID" 2>/dev/null)
  for w in 1 2 3; do
    if [ -n "$old" ] && kill -0 "$old" 2>/dev/null \
       && tr '\0' ' ' < "/proc/$old/cmdline" 2>/dev/null | grep -q 'sentinel.sh'; then
      [ "$w" = "3" ] && { log "哨兵已在运行 pid=$old，本次退出"; exit 0; }
      sleep 2
    else
      break
    fi
  done
fi
echo $$ > "$STPID"
log "哨兵启动 pid=$$ interval=${INTERVAL}s threshold=$THRESHOLD min=${MIN_KBPS}KB/s pincheck=$PINCHECK"
log "探测目标 $TEST_URL"

fetch_url() { pb_curl "$1" "${2:-20}"; }

# v1.4.5：主探测目标（仓库里的 LICENSE）出问题不该让哨兵误报全灭，
# 主目标不通时用 api.github.com 兜一层，且该轮跳过速率判定（api 的响应本来就小）。
# 输出 "code size time fallback"
probe() {
  out=$(fetch_url "$TEST_URL")
  case "${out%% *}" in
    200|204|301|302) echo "$out 0"; return 0 ;;
  esac
  # 兜底目标只给 10 秒：它的作用是判断「是不是只有一个域不通」，
  # 卡死时不该陪着主目标一起耗满 20 秒
  out2=$(fetch_url "$TEST_URL2" 10)
  case "${out2%% *}" in
    200|204|301|302) echo "$out2 1"; return 0 ;;
  esac
  echo "$out 0"
}

kbps() { # size time
  awk -v s="$1" -v t="$2" 'BEGIN { if (t+0 <= 0) print 0; else printf "%.1f", (s+0)/1024/(t+0) }'
}

# v1.4.5：规则检查改成「15 个网段逐条 -C」，不能只看有没有任意一条 443 规则
# （静态规则被清掉、只剩动态 /32 时，旧判据依然返回「有」，自愈就失效了）
rules_ok() {
  for c in $GH_CIDRS; do
    iptables -t nat -C OUTPUT -p tcp -m owner ! --uid-owner 0 -d "$c" --dport 443 -j REDIRECT --to-ports "$CIPORT" 2>/dev/null \
      || { log "重定向规则缺失：$c"; return 1; }
  done
  return 0
}

# v1.4.5：hosts bind 是否还在。rotate.sh verify 用的是 --resolve，绕过了 hosts，
# 挂载掉了它也照样全绿，所以得单独看挂载和标记。
hosts_ok() {
  [ "${HOSTS_PIN:-1}" = "1" ] || return 0
  mount 2>/dev/null | grep -q " /system/etc/hosts " || return 1
  grep -q ">>> ghsni pin >>>" /system/etc/hosts 2>/dev/null || return 1
  return 0
}

# 3 秒级 RST 的限速特征（v1.3.7 实测：封禁期间耗时稳定卡在 3.05s 左右）
# v1.6.5：上界由 4.2s 放宽到 7.4s。实测限速期也会出现 6s 左右的「慢死」（codeload 实测 6.0s），
# 原来的 4.2~7.5s 区间既不算 THROTTLE 也不算 TIMEOUT（classify 会落进 BLACK，而 tick 里没有 BLACK 分支），
# 结果这类失败被当成普通失败处理：不计入限速计数、不触发切法轮换、也不按限速退避。
# 现在 2.5~7.4s 统一按限速处理，≥7.5s 仍是 TIMEOUT（黑洞/丢包）。
throttle_like() { # 耗时（秒）
  pb_throttle_like "$1"
}

# v1.5.5：失败类型细分。原来只认「000 + 3 秒耗时」一种，握手阶段被秒断和超时都被
# 当成普通失败，攒够 3 次就去换节点——可这两类换节点根本治不好，还多打一轮请求。
#   RST      000 + ≤1.2s：握手阶段即被重置（按名字/链路精确阻断的特征）
#   THROTTLE 000 + 2.5~7.4s：链路限速/慢死，等冷却自己好
#   TIMEOUT  000 + ≥7.5s：黑洞/丢包
#   SLOW     正常码但速率低于 ST_MIN_KBPS
classify() { # code time rate
  pb_classify "$1" "$2" "$3"
}

healthy() {
  case "$1" in 200|204|301|302) return 0 ;; *) return 1 ;; esac
}

pincheck() {
  [ "$PINCHECK" = "1" ] || return 0
  # v1.4.5：tick 里用 light 模式，只做端到端判定（3 次 curl），不再叠加 3 次裸链 tcptest，
  # 把每天的探测请求量砍一半
  out=$(sh "$MODDIR/rotate.sh" verify light 2>&1)
  # 多行结论逐行带时间戳，否则只有第一行有，后面的读数没法对时间
  echo "$out" | sed "s|^|$(date '+%F %T') [st] |" >> "$LOG"
}

fails=0
# v1.5.3：轮换失败的连续次数，用于 10/30/60 分钟退避；long_wait 用来跨过冷却上限
rot_fails=0
long_wait=0
# v1.4.7：失败到阈值时先重拉一次代理（ciadpi 进程在但转发卡死的情况换节点治不好），
# 这个标记保证「重启」只做一次，重启后还失败才换节点
restarted=0
# v1.4.7：主目标连续靠兜底通过的轮数
viafb_streak=0
# v1.5.5：握手阶段即被重置的连续次数（区分瞬时抖动与精确阻断）
rst_streak=0
# v1.6.5：连续出现「3 秒级限速特征」的次数（到阈值就换切法）
thr_streak=0
# v1.6.7：换过切法但限速特征还在的次数。实测坏钉定和链路限速在单轮里长得一样（都是 000 @3s），
# 只换切法治不了「IP 已经死了」，所以换 ST_IP_ROTATE_AFTER 次切法仍不通时，单独重选 raw 的钉定。
sw_streak=0
# v1.5.5：候选池动态发现的最短间隔（秒）
DISCOVER_AGE=${ST_DISCOVER_AGE:-21600}

# v1.4.3：钉定校验与 github.com 复检独立于探测节奏。
# v1.5.3：改成自适应——正常时用 ST_PINCHECK_EVERY_OK（默认 1 小时），
# 出现失败/轮换失败就收紧到 ST_PINCHECK_EVERY（默认 5 分钟）。
# 依据：限速是按请求密度触发的，每 15 分钟一轮复检本身就在给自己加负载。
PIN_OK=${ST_PINCHECK_EVERY_OK:-3600}
PIN_FAIL=${ST_PINCHECK_EVERY:-300}
PIN_EVERY=$PIN_OK
now=$(date +%s)
# 开机 45 秒先校验一次：那会儿网络刚起来，钉定的死节点不该撑到第一轮探测
next_pin=$((now + 45))
log "钉定校验间隔：正常 ${PIN_OK}s / 失败后 ${PIN_FAIL}s（0 = 跟着探测走）"

pin_tighten() {
  [ "$PIN_FAIL" = "0" ] && return 0
  [ "$PIN_EVERY" = "$PIN_FAIL" ] && return 0
  PIN_EVERY=$PIN_FAIL
  next_pin=$(( $(date +%s) + PIN_FAIL ))
  log "钉定校验收紧到 ${PIN_FAIL}s"
}
pin_relax() {
  [ "$PIN_EVERY" = "$PIN_OK" ] && return 0
  PIN_EVERY=$PIN_OK
  next_pin=$(( $(date +%s) + PIN_OK ))
  log "钉定校验放宽回 ${PIN_OK}s"
}

# v1.5.4：进程/规则存活巡检。原来这段只在「整轮探测之后」跑一次，默认
# ST_INTERVAL=3600 时 ciadpi 挂掉最长要等一小时才被发现、才被拉回来（实测杀进程后
# 200 秒无恢复）。现在挂进 tick，分片睡眠每 60 秒一片就查一次。
# 重拉本身带冷却（ST_REVIVE_COOLDOWN），避免服务起不来时每分钟反复重拉。
REVIVE_COOL=${ST_REVIVE_COOLDOWN:-120}
revive_at=0
revive_guard() {
  [ -z "$(pidof ciadpi)" ] || ! rules_ok || return 0
  now=$(date +%s)
  [ "$now" -lt "${revive_at:-0}" ] 2>/dev/null && return 0
  log "巡检：代理进程或重定向规则缺失，重拉 service.sh"
  GHSNI_NO_SENTINEL=1 sh "$MODDIR/service.sh" >> "$LOG" 2>&1
  rc=$?
  [ "$rc" = "3" ] && log "重拉被互斥锁挡住（另一个 service.sh 正在跑）"
  revive_at=$((now + REVIVE_COOL))
  return 0
}

# v1.5.5：候选池动态发现。写死的 5 个 IP 一旦被撤掉或被限死，轮换就无处可去，
# 只能干等。触发条件：连续两轮轮换失败（强制），或距上次发现超过 ST_DISCOVER_AGE。
# 每次只打一遍种子、种子之间间隔 ST_DISCOVER_GAP 秒，不在限速期自己加压。
maybe_discover() { # [强制级别]
  [ "${ST_DISCOVER:-1}" = "1" ] || return 0
  n=$(date +%s)
  last=$(cat "$DISC_AT" 2>/dev/null)
  [ -z "$last" ] && last=0
  if [ "${1:-0}" -lt 2 ] && [ "$n" -lt $((last + DISCOVER_AGE)) ]; then return 0; fi
  log "候选池发现：开始探测种子（距上次 ${last} 共 $((n - last))s）"
  sh "$MODDIR/rotate.sh" discover >> "$LOG" 2>&1
  date +%s > "$DISC_AT" 2>/dev/null
  return 0
}

# v1.6.5：切法轮换。链路层如果按「分片形态」指纹化，换 IP 治不好，只能换切法。
# 冷却/次数限制都在 desync.sh 里面做（GAP 默认 600s、6 小时最多 3 次），这里只管触发。
desync_auto() { # 原因
  [ "${ST_DESYNC:-1}" = "1" ] || return 0
  [ -f "$MODDIR/desync.sh" ] || return 0
  log "切法轮换：$1"
  sh "$MODDIR/desync.sh" auto "$1" 2>&1 | sed "s|^|$(date '+%F %T') [ds] |" >> "$LOG"
  return 0
}

# v2.2.3：IPv6 备用通道巡检。
# 主路是 IPv4 走 ciadpi 分片；IPv6 只能直连（内核无 nat6、ciadpi 透明模式不认 IPv6），
# 所以这里只做一件事：某个双栈域的 IPv4 窗口失败达阈值时，按 PIN_LIST6 顺序实测候选，
# 通的那个才切过去。切回 IPv4 由 rotate.sh verify 完成（它会把不可用的钉定判死并换回 v4），
# 两处不各写一套回切逻辑，避免互相覆盖。
V6_NEXT=0
v6_try_pool() { # 域名 候选串 -> 0 = 切成功
  # v3.2.0：决策权收到 rotate.sh。哨兵只负责「判定这个域该换了」，换成哪个由 reprobe 统一决定
  # （它内部已是「当前钉定不通/过慢 → 先试同域 IPv6 → 再试 v4 候选」）。两处不再各选一套、互相覆盖。
  _vd=$1
  [ -f "$MODDIR/rotate.sh" ] || return 1
  sh "$MODDIR/rotate.sh" reprobe "$_vd" >>"$LOG" 2>&1
  _vrc=$?
  [ "$_vrc" -eq 0 ] && log "IPv6：$_vd 已由统一决策入口完成重选"
  return $_vrc
}

# v2.2.6：已在 IPv6 的域做段内自愈。
# 起因（实测）：Fastly 四个 anycast 段可用性随时间漂移——raw 的 8000 段从可通变成连续 000，
# 8003 稳、8001 通、8002 时通时断。原来 v6_guard 对已走 IPv6 的域直接跳过，钉上的段失效后
# 该域会一直 000，只能等 rotate 判死回切 IPv4；在「IPv4 已死、只剩 IPv6 逃生」时等于通道断掉。
# 三段处理：①当前段仍活 → 不动；②当前段死了 → 同域其它候选里重选；③全部不通 → 回切 IPv4。
v6_selfheal() { # 域名 当前IPv6 候选串
  _hd=$1; _hcur=$2; _hp=$3; _hto=${ST_V6_TO:-10}
  set -- $(pb_one "$_hd" "$_hcur" "$_hto")
  if pb_alive "$_hd" "$1" "$2" "$3"; then return 0; fi
  log "IPv6：$_hd 当前段 $_hcur 不可用（http=$1 ${3}s），交给统一决策入口重选"
  # v3.2.0：重选交给 rotate.sh（同一套候选顺序与判活口径），哨兵不再自己挑段。
  if sh "$MODDIR/rotate.sh" reprobe "$_hd" >>"$LOG" 2>&1; then
    log "IPv6：$_hd 已由统一决策入口完成重选"
    return 0
  fi
  # 统一入口也选不出来：删掉该域钉定，回落加速表/系统默认 IPv4。删除走 pin_del（同一把锁），
  # 不再自己 awk 重写状态表——那条裸写路径正是「并发覆盖」的来源之一。
  pin_del "$_hd" && log "IPv6：$_hd 所有段均不可用，已回切 IPv4 默认解析"
  if [ -f "${PINWIN:-/data/adb/ghsni-pinwin}" ]; then
    awk -v d="$_hd" '$1 != d' "$PINWIN" > "$PINWIN.new" 2>/dev/null && mv "$PINWIN.new" "$PINWIN"
  fi
  return 1
}

v6_guard() {
  [ "${ST_V6:-1}" = "1" ] || return 0
  [ -n "$PIN_LIST6" ] || return 0
  [ -f "$MODDIR/hosts-conf.sh" ] || return 0
  _th=${ST_PIN_WIN_FAIL:-3}
  printf '%s\n' "$PIN_LIST6" | while IFS= read -r _line; do
    _d=${_line%%=*}
    _pool=${_line#*=}
    [ -z "$_d" ] && continue
    [ "$_pool" = "$_line" ] && continue
    _cur=$(awk -v d="$_d" '$1 == d {print $2; exit}' "$STATE" 2>/dev/null)
    # v2.2.6：已走 IPv6 的域不再直接跳过，改为段内自愈（当前段已死就换同域其它段，
    # 全部不通再回切 IPv4）。否则钉上的段一旦失效，该域会一直 000，只能等 rotate 判死。
    case "$_cur" in
      *:*) v6_selfheal "$_d" "$_cur" "$_pool"; continue ;;
    esac
    # 窗口失败数：PINWIN 里该域最近 _th 轮的记录中 0（失败）的个数
    _nf=$(awk -v d="$_d" '$1 == d {print $2; exit}' "${PINWIN:-/data/adb/ghsni-pinwin}" 2>/dev/null | tail -c "$_th" | tr -cd '0' | wc -c | tr -d ' ')
    [ "${_nf:-0}" -ge "$_th" ] 2>/dev/null || continue
    log "IPv4：$_d 最近 ${_th} 轮失败 $_nf 次（≥${_th}），尝试切 IPv6 备用通道"
    v6_try_pool "$_d" "$_pool"
  done
  return 0
}

# v1.6.3：优先级维护（ST_PRIO=1 默认开）
# 目标：nat OUTPUT 第 1 行是本模块的 uid 0 例外，紧随其后是本模块的 443 重定向。
# 别的模块若用 -I OUTPUT 1 插队，会把我们挤到后面 → 同一 IP 会被对方先劫走，这里拉回来。
prio_guard() {
  case "${ST_PRIO:-1}" in 0|off|no) return 0 ;; esac
  # v3.3.6：判据由「首行是不是 uid 0」改为「规格对不对、条数是不是 1」。
  # 旧判据取第一条 -A OUTPUT 比对，但 coexisting 模块（googledirect）常年把
  # `-A OUTPUT -j GSNI_NAT` 插在第 1 行，首行永远不是我们的规则 → 每轮都判「需要重建」，
  # 实测 63 秒一次、单日 76 次清插，白抢 xtables 锁（agh-coexist / gsnishaper 也在改 nat 表）并刷日志。
  # 而 v3.3.5 起 443 重定向全部带「! --uid-owner 0」，root 出站已不匹配本模块，这条 RETURN 只是双保险，
  # 位置无关紧要；真正要守的是「恰好一条 + 规格带 ! --dport 53」（否则 root 的 TCP DNS 会被一起 RETURN）。
  _un=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -- '--uid-owner 0' | grep -- '-j RETURN' | grep -c -- '! --dport 53')
  if [ "${_un:-0}" != "1" ]; then
    # v3.0.5：改为调用公共实现（清光再插一条，带锁），不再自带一份删不掉的旧规格。
    ipt_uid0_sync && log "优先级：uid 0 例外已重建为带 DNS(53) 放行的版本（原 ${_un:-0} 条）"
  fi
  _r443=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -m1 -- '--dport 443')
  [ -z "$_r443" ] && return 0
  case "$_r443" in
    *"--to-ports $CIPORT") return 0 ;;
  esac
  log "优先级：本模块 443 规则被别的模块插队（当前链首 443 指向别处），重新插回链首"
  for c in $GH_CIDRS; do
    while iptables -t nat -D OUTPUT -p tcp -m owner ! --uid-owner 0 -d "$c" --dport 443 -j REDIRECT --to-ports "$CIPORT" 2>/dev/null; do :; done
    _p0=$(dyn_ret_pos 2>/dev/null)
    [ -z "$_p0" ] && _p0=0
    [ "$_p0" = "0" ] && _p0=2
    iptables -t nat -I OUTPUT "$_p0" -p tcp -m owner ! --uid-owner 0 -d "$c" --dport 443 -j REDIRECT --to-ports "$CIPORT" 2>/dev/null
  done
  # v3.2.9：上面这一轮插完，再把链序收口一次（uid0 RETURN 必须仍在所有 REDIRECT 之前）
  ipt_uid0_ensure >/dev/null 2>&1 && : || log "优先级：uid 0 例外被顶到重定向之后，已拉回链首"
}

tick() {
  # v2.4.0：代理/规则健康判定收敛到唯一负责人 fallback.sh 的 guard（每 60s 一次，
  # 它处理「代理死但规则还挂着」这个真故障，并在 direct 态按 ST_FB_TRY_EVERY 重试恢复）。
  # 只有把兜底层整体关掉（ST_FB=0）时，才由哨兵自己承担这项巡检，避免两处重复判断。
  if [ "${ST_FB:-1}" = "1" ]; then :; else revive_guard; fi
  # v1.6.3：优先级维护——本模块要让位给别的模块时自动抢回链首
  # v3.3.0：先校验一遍链序（uid0 例外必须在所有 REDIRECT 之前），被顶下去就拉回来。
  # 这一步很便宜（两次 iptables -L），但能挡住「规则越插越多把放行顶到链尾」这类渐进性自环。
  ipt_uid0_ensure >/dev/null 2>&1
  [ $? = 1 ] && log "规则链序：uid 0 例外被顶到重定向之后，已拉回链首"
  prio_guard
  # v1.6.1：候选池坏名单自动维护——攒到上限就整体清空，下次发现会重新试这些地址，
  # 避免坏名单长期压死候选池（以前只能手动删文件）
  if [ -f "$POOL_BAD" ]; then
    pbn=$(wc -l < "$POOL_BAD" 2>/dev/null)
    if [ "${pbn:-0}" -ge "${ST_POOLBAD_MAX:-5}" ] 2>/dev/null; then
      : > "$POOL_BAD" 2>/dev/null
      log "候选池坏名单已攒到 $pbn 条（上限 ${ST_POOLBAD_MAX:-5}），已自动清空，下次发现会重新试这些地址"
    fi
  fi
  # v1.6.8：github.com 主站单独走短周期（默认 ST_GH_CHECK_EVERY=300s）。它死了四个钉定域
  # 仍然全绿，pincheck 不会失败，PIN_EVERY 就一直是 1 小时；再配上 ST_STALL_MAX=2，最慢要
  # 2 小时才换 IP。所以这段必须放在 PIN_EVERY 的 early return 之前，不能挂在它后面。
  if [ "${GHACC:-1}" = "1" ] && [ -f "$MODDIR/gh520.sh" ]; then
    now_g=$(date +%s)
    if [ "${GH_NEXT:-0}" -le "$now_g" ] 2>/dev/null; then
      GH_NEXT=$((now_g + ${ST_GH_CHECK_EVERY:-120}))
      sh "$MODDIR/gh520.sh" check >/dev/null 2>> "$LOG" || pin_tighten
    fi
  fi
  # v1.6.10：钉定域（raw / avatars / objects / release-assets）也走独立短周期，默认 600s。
  # 以前它们只能等 PIN_EVERY（正常 3600s）：一个钉定 IP 死了，页面要挂到 1 小时才有机会被换。
  # 这里只负责「尽快发现」，换不换由 rotate.sh 的窗口失败率决定（单轮抖动不换）。
  if [ "${ST_PINCHECK:-1}" = "1" ] && [ -f "$MODDIR/rotate.sh" ]; then
    now_p=$(date +%s)
    if [ "${PIN_NEXT:-0}" -le "$now_p" ] 2>/dev/null; then
      PIN_NEXT=$((now_p + ${ST_PIN_CHECK_EVERY:-600}))
      pincheck
    fi
  fi
  # v2.1.4：默认关闭（ST_POOL_TICK=0 时整段跳过），改由 discover 按需现场测，平时不占连接。
  # v1.6.11：候选池慢爬——每 ST_POOL_TICK 秒测 ST_POOL_BATCH 个种子，环形轮转（一圈 = 种子数/BATCH×TICK）。
  # 挂在 60s 分片 tick 里，与已有探测共用同一个 radio 活跃窗口，边际耗电接近 0；
  # 不在 tick 外另起进程，避免沉睡期反复唤醒无线。判死活不判快慢，快慢交给实时竞速。
  if [ "${ST_POOL_TICK:-0}" -gt 0 ] 2>/dev/null && [ -f "$MODDIR/rotate.sh" ]; then
    now_pt=$(date +%s)
    if [ "${PT_NEXT:-0}" -le "$now_pt" ] 2>/dev/null; then
      PT_NEXT=$((now_pt + ${ST_POOL_TICK:-60}))
      sh "$MODDIR/rotate.sh" pooltick "${ST_POOL_BATCH:-1}" >> "$LOG" 2>&1
    fi
  fi
  # v2.3.0：兜底自检（默认 60s）。只处理一种真故障——代理死了但 443 重定向还挂着，
  # 那时 GitHub 全被导向无人监听的端口、秒拒，比不通更糟。轻量：两次 iptables -S + pidof。
  if [ "${ST_FB:-1}" = "1" ] && [ -f "$MODDIR/fallback.sh" ]; then
    now_f=$(date +%s)
    if [ "${FB_NEXT:-0}" -le "$now_f" ] 2>/dev/null; then
      FB_NEXT=$((now_f + ${ST_FB_EVERY:-60}))
      sh "$MODDIR/fallback.sh" guard >> "$LOG" 2>&1
    fi
  fi
  # v2.2.3：IPv6 备用通道巡检（默认 600s）
  if [ "${ST_V6:-1}" = "1" ] && [ -n "$PIN_LIST6" ]; then
    now_v=$(date +%s)
    if [ "${V6_NEXT:-0}" -le "$now_v" ] 2>/dev/null; then
      V6_NEXT=$((now_v + ${ST_V6_EVERY:-600}))
      v6_guard
    fi
  fi
  [ "$PIN_EVERY" = "0" ] && return 0
  now=$(date +%s)
  [ "$now" -lt "$next_pin" ] 2>/dev/null && return 0
  next_pin=$((now + PIN_EVERY))
  log_rotate
  # v1.4.5：hosts 挂载掉了没人管的情况，这里补上
  if ! hosts_ok; then
    log "hosts bind 不在了（或标记丢失），重写并重挂"
    ( . "$MODDIR/hosts-conf.sh" 2>/dev/null; write_hosts ) >> "$LOG" 2>&1
  fi
  # v1.6.10：短周期（ST_PIN_CHECK_EVERY）刚跑过就不在这里重复校验
  if [ "${PIN_NEXT:-0}" -le "$(date +%s)" ] 2>/dev/null; then
    pincheck
  else
    log "钉定校验已由短周期覆盖（PIN_NEXT 未到期），本次不重复"
  fi
  # v1.4.7：动态 /32 同步挪到 GHACC 判断外面。以前 GHACC=0 时动态规则丢了没人补，
  # 而 rules_ok 只校验那 15 个静态网段，看不见动态的那几条。
  ( . "$MODDIR/hosts-conf.sh" 2>/dev/null; dyn_apply ) >> "$LOG" 2>&1
}

while true; do
  # v3.1.0：每轮重写 pidfile。原来是「启动时写一次」，热加载/手动重启后如果旧 pidfile 还留在
  # /data/local/tmp（杀掉旧进程不会清它），新哨兵虽然写了新 pid，但只要有别的入口把文件盖回旧值，
  # 或旧文件在竞态里被保留，就会出现「pidfile=旧 pid、实际=新 pid」，卸载/停止按旧 pid 杀不掉。
  # 每轮重写一次，最迟一个循环就自愈，成本一次小文件写。
  echo $$ > "$STPID" 2>/dev/null
  # v1.4.8：日志轮转挪到循环开头。原来只在 tick 里跑，PIN_EVERY=0 时 tick 直接返回，
  # 日志会无限长
  log_rotate
  # v1.3.10：退避必须决定「下一次探测在多久之后」，不能先 sleep 一整个 INTERVAL
  # 再看冷却——否则 ST_INTERVAL=3600 时 30/60 秒的退避等于不存在，一次瞬时失败要等一小时才重试。
  left=$(pr_cooldown_left)
  if [ "$left" -gt 0 ] 2>/dev/null; then
    [ "$left" -gt 180 ] && left=180
    log "冷却中（还剩 ${left}s），${left}s 后补测"
    wait_s=$left
  else
    wait_s=$INTERVAL
  fi
  # v1.5.3：轮换失败的长退避（10/30/60 分钟）不能被冷却的 180s 上限截断
  if [ "${long_wait:-0}" -gt "$wait_s" ] 2>/dev/null; then
    wait_s=$long_wait
    log "长退避：${wait_s}s 后再试"
  fi
  long_wait=0
  # 分片睡（每片最多 60 秒），片与片之间检查钉定校验是否到期
  slept=0
  while [ "$slept" -lt "$wait_s" ]; do
    step=60
    [ $((wait_s - slept)) -lt 60 ] && step=$((wait_s - slept))
    sleep "$step"
    slept=$((slept + step))
    tick
  done

  # v2.4.0：这里的「检测代理/规则 → 重跑 service.sh」已删除。
  # 同一判断每 60s 由 fallback.sh guard 做一次（更严谨：只在代理死且规则仍在时才动手，
  # 并带 direct 态恢复节流）。两处各判一次会互相抢动作，且冷却时间不同。

  set -- $(probe)
  code=$1; size=$2; time=$3; viafb=$4
  [ -z "$code" ] && code=000
  rate=$(kbps "$size" "$time")

  # v1.5.5：按失败类型分开处置（握手秒断 / 超时不再当成「节点死」去换节点）
  cls=$(classify "$code" "$time" "$rate")

  case "$cls" in
    RST)
      rst_streak=$((rst_streak + 1))
      if [ "$rst_streak" -ge 2 ]; then
        pr_set cooldown_until $(( $(date +%s) + 300 ))
        log "探测 000 且 ${time}s 内即被重置（连续第 $rst_streak 次）→ 按名字精确阻断的特征，换节点无用，进 300s 冷却"
        pin_tighten
        fails=0
        continue
      fi
      pr_set cooldown_until $(( $(date +%s) + 60 ))
      log "探测 000 且 ${time}s 内即被重置（第 1 次）→ 可能是瞬时抖动，60s 后补测，暂不换节点"
      fails=0
      continue
      ;;
    TIMEOUT)
      pr_set cooldown_until $(( $(date +%s) + 300 ))
      log "探测超时（${time}s）→ 链路黑洞/丢包，进 300s 冷却，不换节点"
      pin_tighten
      fails=0
      continue
      ;;
  esac

  # v1.3.7：000 + 耗时约 3 秒 → 链路限速，不是节点死。只冷却、不换节点
  if [ "$code" = "000" ] && throttle_like "$time"; then
    cd=$(cd_set 120)
    log "探测返回 000 且耗时 ${time}s（3 秒级 RST 特征）→ 判为链路限速，进 ${cd}s 冷却，不换节点"
    # v1.6.5：限速特征连续出现，说明按 IP 换节点（或单一切法）已经压不住，试下一套切法
    thr_streak=$((thr_streak + 1))
    if [ "$thr_streak" -ge "${ST_DESYNC_RST:-2}" ]; then
      desync_auto "连续 ${thr_streak} 次 3 秒级限速特征"
      if [ "$?" = "0" ]; then
        thr_streak=0
        # v1.6.7：切法换了但下一轮还是 000 @3s，就不再指望切法——坏多数是 IP，单独重选 raw
        sw_streak=$((sw_streak + 1))
        if [ "$sw_streak" -ge "${ST_IP_ROTATE_AFTER:-2}" ]; then
          log "已换 ${sw_streak} 次切法仍 3 秒级不通 → 判为 raw 钉定已死，单独重选 raw"
          sh "$MODDIR/rotate.sh" reprobe raw.githubusercontent.com >> "$LOG" 2>&1
          sw_streak=0
        fi
      fi
    fi
    # v1.5.3：限速也是一种故障信号，把钉定校验收紧，尽早发现被连带打死的钉定
    pin_tighten
    fails=0
    continue
  fi

  if healthy "$code"; then
    # v1.4.8：重拉代理这个动作是一轮故障一次，不是一辈子一次。
    # 只要这一轮通了（哪怕靠 api 兜底通的，也说明代理在转发），就把标记复位，
    # 否则下次真卡死时会跳过「先重拉」直接去换节点，治不好还白换一个。
    restarted=0
    # v1.5.5：通了就把「握手秒断」计数清零
    rst_streak=0
    # v1.6.5：通了说明这套切法能用，限速计数归零
    thr_streak=0
    # v1.6.7：通了也说明钉定是活的，把「换切法无救」的计数一起清零
    sw_streak=0
    if [ "$viafb" = "1" ]; then
      viafb_streak=$((viafb_streak + 1))
      log "主探测目标不通，api.github.com 兜底通过 http=$code，本轮跳过速率判定（连续第 $viafb_streak 次）"
      # v1.4.7：兜底不能把主目标彻底掩盖。连续 N 轮都靠 api 撑着，就单独给 raw 换一次钉定
      if [ "$viafb_streak" -ge "$VIAFB_MAX" ] 2>/dev/null; then
        log "主目标连续 $viafb_streak 轮不通，单独给 raw 重选钉定"
        sh "$MODDIR/rotate.sh" reprobe raw.githubusercontent.com >> "$LOG" 2>&1
        viafb_streak=0
      fi
    else
      viafb_streak=0
    fi
    if [ "$MIN_KBPS" != "0" ] && [ "$viafb" != "1" ] && awk -v r="$rate" -v m="$MIN_KBPS" 'BEGIN{exit !(r+0 < m+0)}'; then
      fails=$((fails+1))
      log "探测通过但速度过慢 http=$code ${rate}KB/s < ${MIN_KBPS}KB/s（连续第 $fails 次）"
      pin_tighten
    else
      if [ "$fails" -gt 0 ]; then log "已恢复 http=$code ${rate}KB/s，失败计数清零"; fi
      fails=0
      # v1.5.3：这一轮通了，钉定校验放回正常节奏
      pin_relax
      # v1.3.7：探测成功就刷新冷却
      # v1.4.8：探测只测了 raw 一个域，不能拿它当「钉定全部可用」的结论，
      # 所以单独记 probe_ok；verify 只认自己写的 cache_ok，免得钉定校验被跳过
      pr_set probe_ok "$(date +%s)"
      # v1.5.7：通了就把逐级冷却复位（下次再被限速又从 120s 起）
      cd_reset
      # 每轮顺带检查 GitHub加速表是否需要刷新（距上次超过 GHACC_MAX_AGE 才拉）
      [ -f "$MODDIR/gh520.sh" ] && sh "$MODDIR/gh520.sh" maybe >/dev/null 2>> "$LOG"
      # v1.4.3：github.com 复检和钉定校验挪到 tick（默认 15 分钟一次），这里只在关闭 tick 时兜底
      if [ "$PIN_EVERY" = "0" ]; then
        [ -f "$MODDIR/gh520.sh" ] && sh "$MODDIR/gh520.sh" check >/dev/null 2>> "$LOG"
        pincheck
      fi
      continue
    fi
  else
    fails=$((fails+1))
    viafb_streak=0
    log "探测失败 http=$code ${rate}KB/s（连续第 $fails 次）"
    pin_tighten
  fi

  if [ "$fails" -ge "$THRESHOLD" ]; then
    # v1.4.7：先判断是不是代理自己卡死了。进程在、规则在，但转发不通时，
    # 换节点永远换不好，重拉一次 service.sh 才有用。
    if [ "$restarted" = "0" ]; then
      log "连续 $fails 次失败，先重拉代理（service.sh）再看是不是节点问题"
      # v1.5.0：被互斥锁挡住（exit 3）说明另一个实例正在拉，这一轮不算「重拉完成」，
      # 否则会把 restarted 置 1，下次直接跳去 rotate.sh auto 换节点（换节点治不好卡死）
      GHSNI_FAST=1 GHSNI_NO_SENTINEL=1 sh "$MODDIR/service.sh" >> "$LOG" 2>&1
      rc=$?
      if [ "$rc" = "3" ]; then
        log "重拉被互斥锁挡住（另一个 service.sh 正在跑），本轮保留失败计数"
        pr_set cooldown_until $(( $(date +%s) + 30 ))
        continue
      fi
      restarted=1
      fails=0
      # v3.0.6：固定睡 5s 改成等代理真就绪（进程在 + 端口在听），最多 5s。
      # 没有 netstat 的机型退化为只判进程，仍然最多等 5s，不比旧行为差。
      _i=0
      while [ $_i -lt 25 ]; do
        if [ -n "$(pidof ciadpi)" ]; then
          command -v netstat >/dev/null 2>&1 || break
          netstat -tln 2>/dev/null | grep -q ":$(( ${CIPORT:-1081} )) " && break
        fi
        sleep 0.2; _i=$((_i+1))
      done
      pr_set cooldown_until $(( $(date +%s) + 30 ))
      continue
    fi
    log "重拉代理后仍连续 $fails 次失败，执行 rotate.sh auto"
    restarted=0
    # rotate 自身受冷却拦截时会直接返回；这里先清冷却，保证阈值到了真的会换节点
    pr_set cooldown_until 0
    pr_set cd_step 0
    sh "$MODDIR/rotate.sh" auto >> "$LOG" 2>&1
    rot_rc=$?
    sleep 10
    set -- $(probe)
    log "轮换后复测 http=$1 ${2}B/$3s"
    if [ "$rot_rc" != "0" ]; then
      # v1.5.3：候选全不可用（限速期）时不再干等下一个探测周期，按 10/30/60 分钟退避重试
      rot_fails=$((rot_fails + 1))
      case "$rot_fails" in
        1) rb=600 ;;
        2) rb=1800 ;;
        *) rb=3600 ;;
      esac
      long_wait=$rb
      log "本轮轮换失败（rc=$rot_rc，连续第 $rot_fails 次），${rb}s 后再试"
      pin_tighten
      # v1.5.5：连续两轮换不动了，说明写死的候选已经不适用，跑一次低密度发现
      maybe_discover "$rot_fails"
    else
      rot_fails=0
      case "$1" in
        200|204|301|302) : ;;
        *)
          long_wait=120; log "轮换成功但复测仍不通，120s 后补测"
          # v1.6.5：换了 IP 还不行，方向从「节点」转到「切法」
          desync_auto "换 IP 后复测仍不通（http=$1）" ;;
      esac
    fi
    fails=0
  else
    # v1.3.7：未到阈值才做退避（30s / 60s），避免失败后立刻又打一轮把自己锁更久
    cd=$((30 * fails))
    [ "$cd" -gt 120 ] && cd=120
    pr_set cooldown_until $(( $(date +%s) + cd ))
  fi
done
