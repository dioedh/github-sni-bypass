#!/system/bin/sh
# 哨兵：定时自检 GitHub 连通性
#   v1.3  代理进程/iptables 规则丢失 → 重跑 service.sh
#   v1.3.3 探测改成「下载 + 计时」，握手通了但被限速也算失败
# 绝对化：用相对路径启动（cd 到模块目录后 sh ./service.sh）时 "${0%/*}" 是 "."，
# 会让「按模块路径找进程」这类判断全部失效——实测哨兵被数成 0 个、重复实例清不掉。
MODDIR=$(cd "${0%/*}" 2>/dev/null && pwd)
[ -f "$MODDIR/module.prop" ] || MODDIR=/data/adb/modules/github-sni-bypass
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
[ -f "$MODDIR/lib/env.sh" ] && . "$MODDIR/lib/env.sh"
# v1.6.9：探测底层统一走 probe.sh（以前这里自带一份 curl 与 throttle / classify 判定）
[ -f "$MODDIR/probe.sh" ] && . "$MODDIR/probe.sh"
# v1.3.7：借用 hosts-conf.sh 里的探测状态读写（cache_ok / cooldown_until）
[ -f "$MODDIR/hosts-conf.sh" ] && . "$MODDIR/hosts-conf.sh"

# LOG 由 hosts-conf.sh 定义（v2.1.7 路径集中）
STPID=/data/adb/ghsni/st.pid
INTERVAL=${ST_INTERVAL:-3600}
THRESHOLD=${ST_FAILS:-3}
TEST_URL=${ST_URL:-https://raw.githubusercontent.com/dioedh/github-sni-bypass/main/LICENSE}
TEST_URL2=${ST_URL2:-https://api.github.com/}
MIN_KBPS=${ST_MIN_KBPS:-20}
CIPORT=${CIPORT:-1081}

log() { pb_logf st "$*"; }

# 单实例：内核 flock 原子占锁。
# v3.9.0 重构：原来用 mkdir 锁 + pidfile 双重判断，有两个真漏洞——
#   1) mkdir 锁的 EXIT trap 会被子 shell 继承，任一子进程退出就把锁目录删掉，
#      于是别的实例又能进来（实测同刻 3 个哨兵：7792 / 30645 / 17112）；
#   2) pidfile 只有一份，谁后写谁赢，停服务和卸载只杀得到最后一个。
# flock 由内核保证：进程一死锁立刻释放，不依赖任何清理动作。
STPID=/data/adb/ghsni/st.pid
# 单实例：按 PID 顺序选主，不依赖任何外部锁工具。
# v3.9.1 重构：旧版用 mkdir 锁 + pidfile 双判，有两个真漏洞——
#   1) mkdir 锁的 EXIT trap 被子 shell 继承，任一子进程退出就把锁目录删掉，
#      于是别的实例又能进来（实测同刻 3 个哨兵：7792 / 30645 / 17112）；
#   2) pidfile 只有一份，谁后写谁赢，停服务/卸载只杀得到最后一个。
# 本机 toybox flock 只支持 `flock fd` 形式且实测报 Bad file descriptor，不能用，
# 所以改判定式：先扫同模块哨兵，只要存在 PID 比我小的实例，我立刻退出；
# 比我新的（残留/重复）直接清掉。启动方向单一，没有抢占竞态。
_me=$$
_peer=""
for _p in $(ps -A -o PID,ARGS 2>/dev/null | grep -F "$MODDIR/sentinel.sh" | grep -v grep | awk '{print $1}'); do
  [ "$_p" = "$_me" ] && continue
  if [ "$_p" -lt "$_me" ]; then
    _peer="$_p"
  else
    kill -9 "$_p" 2>/dev/null
  fi
done
if [ -n "$_peer" ]; then
  log "哨兵已在运行 pid=$_peer，本次退出（pid=$$）"
  exit 0
fi
echo $$ > "$STPID"
log "哨兵启动 pid=$$ interval=${INTERVAL}s threshold=$THRESHOLD min=${MIN_KBPS}KB/s"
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
  for c in $GH_COVER; do
    iptables -t nat -C OUTPUT -p tcp -m owner ! --uid-owner 0 -d "$c" --dport 443 -j REDIRECT --to-ports "$CIPORT" 2>/dev/null \
      || { log "重定向规则缺失：$c"; return 1; }
  done
  return 0
}

# v3.8.1：hosts 接管已删除，hosts_ok 一并移除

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

fails=0
# v1.4.7：失败到阈值时先重拉一次代理（ciadpi 进程在但转发卡死的情况换节点治不好），
# 这个标记保证「重启」只做一次，重启后还失败才进冷却
restarted=0
# v1.4.7：主目标连续靠兜底通过的轮数
viafb_streak=0
# v1.5.5：握手阶段即被重置的连续次数（区分瞬时抖动与精确阻断）
rst_streak=0
# v1.6.5：连续出现「3 秒级限速特征」的次数（到阈值就换切法）
thr_streak=0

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

# v1.6.5：切法轮换。链路层如果按「分片形态」指纹化，换 IP 治不好，只能换切法。
# 冷却/次数限制都在 desync.sh 里面做（GAP 默认 600s、6 小时最多 3 次），这里只管触发。
desync_auto() { # 原因
  [ "${ST_DESYNC:-1}" = "1" ] || return 0
  [ -f "$MODDIR/desync.sh" ] || return 0
  log "切法轮换：$1"
  sh "$MODDIR/desync.sh" auto "$1" 2>&1 | sed "s|^|$(date '+%F %T') [ds] |" >> "$LOG"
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
  # 外模块整条跳转压在链首时，443 规则条数一切正常、顺序却是死的：每轮都要把它降下去。
  ipt_order_guard
  case "$?" in
    1) log "优先级：外部跳转压在本模块规则之上，已降到链尾" ;;
  esac
  [ -z "$_r443" ] && return 0
  case "$_r443" in
    *"--to-ports $CIPORT") return 0 ;;
  esac
  log "优先级：本模块 443 规则被别的模块插队（当前链首 443 指向别处），重新插回链首"
  for c in $GH_COVER; do
    while iptables -t nat -D OUTPUT -p tcp -m owner ! --uid-owner 0 -d "$c" --dport 443 -j REDIRECT --to-ports "$CIPORT" 2>/dev/null; do :; done
    _p0=$(dyn_ret_pos 2>/dev/null)
    [ -z "$_p0" ] && _p0=0
    [ "$_p0" = "0" ] && _p0=2
    # v3.4.8：锚点由 dyn_ret_pos → redir_anchor 负责，恒在 uid0 与所有 ghsni-direct 之后。
    # 这里不再按「最后一条 443」二次覆盖：443 被整批删掉重建的瞬间，那个值会落到直连条之前，
    # 直接把直连放行顶成死规则（C14 越位=1 就是这条路径）。
    iptables -t nat -C OUTPUT -p tcp -m owner ! --uid-owner 0 -d "$c" --dport 443 -j REDIRECT --to-ports "$CIPORT" 2>/dev/null || iptables -t nat -I OUTPUT "$_p0" -p tcp -m owner ! --uid-owner 0 -d "$c" --dport 443 -j REDIRECT --to-ports "$CIPORT" 2>/dev/null
  done
  # v3.2.9：上面这一轮插完，再把链序收口一次（uid0 RETURN 必须仍在所有 REDIRECT 之前）
  ipt_uid0_ensure >/dev/null 2>&1 && : || log "优先级：uid 0 例外被顶到重定向之后，已拉回链首"
}

# 探测失败 → 立即重算一轮解析，不等 RS_TTL。
# 实测现象：一小时窗口内同一批 GitHub IP 会被整段黑洞、随后自己恢复；
# 等 30 分钟 TTL 才能换 IP 的代价就是「明明有好 IP 却干等半小时」。
# 60 秒防抖：一次瞬时抖动不触发重算，也不会让探测变成连打。
rs_kick() {
  case "${RS_KICK:-1}" in 0|off|no) return 0 ;; esac
  [ -f "$MODDIR/resolve.sh" ] || return 0
  _now=$(date +%s)
  [ "${RS_NEXT:-0}" -gt "$_now" ] 2>/dev/null && return 0
  RS_NEXT=$((_now + 60))
  log "探测失败 → 立即重算解析（不等 TTL）"
  ( . "$MODDIR/resolve.sh" 2>/dev/null; rs_sync ) >> "$LOG" 2>&1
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
  # 反代出站规则守卫（每 60s）：外部代理模块重建自己的链时会把我们插在里面的规则一起 flush，
  # 那一分钟里反代出站会落到对方的兜底代理，证书链对不上，用户看到 api / ghcr 间歇 502。
  # ghrp_out_sync 内部全是 -C 判重，只在缺的时候写，所以常态成本是两条 -C，不产生 xtables 写压力。
  if [ "${GHRP_ENABLE:-0}" = "1" ] && type ghrp_out_sync >/dev/null 2>&1 \
     && pgrep -f "$MODDIR/bin/ghrp" >/dev/null 2>&1; then
    ghrp_out_sync
  fi
  # v1.6.8：github.com 主站单独走短周期（默认 ST_GH_CHECK_EVERY=300s）。
  if [ "${GHACC:-1}" = "1" ] && [ -f "$MODDIR/gh520.sh" ]; then
    now_g=$(date +%s)
    if [ "${GH_NEXT:-0}" -le "$now_g" ] 2>/dev/null; then
      GH_NEXT=$((now_g + ${ST_GH_CHECK_EVERY:-120}))
      sh "$MODDIR/gh520.sh" check >/dev/null 2>> "$LOG"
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
  log_rotate
  # 动态 /32 对账
  # v1.4.7：动态 /32 同步挪到 GHACC 判断外面。以前 GHACC=0 时动态规则丢了没人补，
  # 而 rules_ok 只校验那 15 个静态网段，看不见动态的那几条。
  ( . "$MODDIR/hosts-conf.sh" 2>/dev/null; dyn_apply ) >> "$LOG" 2>&1
  # 解析纠正复检：超过 RS_TTL（默认 30 分钟）重算一遍。
  # 不做长期固定——IP 死了下一轮就会被换掉，这是它与旧「钉定」的根本区别。
  if [ -f "$MODDIR/resolve.sh" ]; then
    ( . "$MODDIR/resolve.sh" 2>/dev/null; rs_due && rs_sync ) >> "$LOG" 2>&1
  fi
}

while true; do
  # v3.1.0：每轮重写 pidfile。原来是「启动时写一次」，热加载/手动重启后如果旧 pidfile 还留在
  # /data/local/tmp（杀掉旧进程不会清它），新哨兵虽然写了新 pid，但只要有别的入口把文件盖回旧值，
  # 或旧文件在竞态里被保留，就会出现「pidfile=旧 pid、实际=新 pid」，卸载/停止按旧 pid 杀不掉。
  # 每轮重写一次，最迟一个循环就自愈，成本一次小文件写。
  echo $$ > "$STPID" 2>/dev/null
  # v1.4.8：日志轮转挪到循环开头，保证每轮都收口一次，日志不会无限增长。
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
  # 分片睡（每片最多 60 秒），片与片之间跑一次巡检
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
  case "$code" in 2*|3*) : ;; *) rs_kick ;; esac
  rate=$(kbps "$size" "$time")

  # v1.5.5：按失败类型分开处置（握手秒断 / 超时不再当成「节点死」去换节点）
  cls=$(classify "$code" "$time" "$rate")

  case "$cls" in
    RST)
      rst_streak=$((rst_streak + 1))
      if [ "$rst_streak" -ge 2 ]; then
        pr_set cooldown_until $(( $(date +%s) + 300 ))
        log "探测 000 且 ${time}s 内即被重置（连续第 $rst_streak 次）→ 按名字精确阻断的特征，进 300s 冷却"
        fails=0
        continue
      fi
      pr_set cooldown_until $(( $(date +%s) + 60 ))
      log "探测 000 且 ${time}s 内即被重置（第 1 次）→ 可能是瞬时抖动，60s 后补测"
      fails=0
      continue
      ;;
    TIMEOUT)
      pr_set cooldown_until $(( $(date +%s) + 300 ))
      log "探测超时（${time}s）→ 链路黑洞/丢包，进 300s 冷却"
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
      fi
    fi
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
    if [ "$viafb" = "1" ]; then
      viafb_streak=$((viafb_streak + 1))
      log "主探测目标不通，api.github.com 兜底通过 http=$code，本轮跳过速率判定（连续第 $viafb_streak 次）"
    else
      viafb_streak=0
    fi
    if [ "$MIN_KBPS" != "0" ] && [ "$viafb" != "1" ] && awk -v r="$rate" -v m="$MIN_KBPS" 'BEGIN{exit !(r+0 < m+0)}'; then
      fails=$((fails+1))
      log "探测通过但速度过慢 http=$code ${rate}KB/s < ${MIN_KBPS}KB/s（连续第 $fails 次）"
    else
      if [ "$fails" -gt 0 ]; then log "已恢复 http=$code ${rate}KB/s，失败计数清零"; fi
      fails=0
      # v1.3.7：探测成功就刷新冷却
      # v1.4.8：探测只测了 raw 一个域，不能拿它当「全部可用」的结论，单独记 probe_ok
      pr_set probe_ok "$(date +%s)"
      # v1.5.7：通了就把逐级冷却复位（下次再被限速又从 120s 起）
      cd_reset
      # 每轮顺带检查 GitHub 加速表是否需要刷新（距上次超过 GHACC_MAX_AGE 才拉）
      [ -f "$MODDIR/gh520.sh" ] && sh "$MODDIR/gh520.sh" maybe >/dev/null 2>> "$LOG"
      continue
    fi
  else
    fails=$((fails+1))
    viafb_streak=0
    log "探测失败 http=$code ${rate}KB/s（连续第 $fails 次）"
  fi

  if [ "$fails" -ge "$THRESHOLD" ]; then
    # v1.4.7：先判断是不是代理自己卡死了。进程在、规则在，但转发不通时，
    # 重拉一次 service.sh 才有用。
    if [ "$restarted" = "0" ]; then
      log "连续 $fails 次失败，先重拉代理（service.sh）"
      # v1.5.0：被互斥锁挡住（exit 3）说明另一个实例正在拉，这一轮不算「重拉完成」，
      # 否则会把 restarted 置 1，下次直接跳过本次重拉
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
    log "重拉代理后仍连续 $fails 次失败，进冷却等待下一轮（切法轮换由限速特征触发）"
    restarted=0
    pr_set cooldown_until 0
    pr_set cd_step 0
    fails=0
  else
    # v1.3.7：未到阈值才做退避（30s / 60s），避免失败后立刻又打一轮把自己锁更久
    cd=$((30 * fails))
    [ "$cd" -gt 120 ] && cd=120
    pr_set cooldown_until $(( $(date +%s) + cd ))
  fi
done