#!/system/bin/sh
# 哨兵：定时自检 GitHub 连通性
#   v1.3  代理进程/iptables 规则丢失 → 重跑 service.sh
#   v1.3.3 探测改成「下载 + 计时」，握手通了但被限速也算失败
# 热快照 /data/local/tmp/ghsni-hint 的清理不放在这里：哨兵会重写这份文件、但 ghrp 同时在读，
# 退出即删会把活实例的唯一热重载源抽掉（实测 ghrp 日志「热重载快照读取失败 … no such file」）。
# 清理只放在「停」的两个入口：service.sh --stop 与 lib/ghrp.sh 的 ghrp_start（写前先删除旧副本）。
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
# 落地判据的唯一实现（rs_count_emit / rs_mounted / rs_sync）在 resolve.sh，这里作为库载入，
# 不在哨兵里另抄一套计数——抄一份就迟早和 resolve.sh 对不上。
[ -f "$MODDIR/resolve.sh" ] && . "$MODDIR/resolve.sh"

# LOG 由 hosts-conf.sh 定义（v2.1.7 路径集中）
STPID=/data/adb/github-sni-bypass/st.pid
INTERVAL=${ST_INTERVAL:-3600}
THRESHOLD=${ST_FAILS:-3}
TEST_URL=${ST_URL:-https://raw.githubusercontent.com/dioedh/github-sni-bypass/main/LICENSE}
TEST_URL2=${ST_URL2:-https://api.github.com/}
MIN_KBPS=${ST_MIN_KBPS:-20}
CIPORT=${CIPORT:-1081}
# 接管落点：ghrp。CIPORT 只是 ciadpi 监听口，不能再拿它当接管目标（见 config.conf 注释）
COVERPORT=${COVERPORT:-443}

log() { pb_logf st "$*"; }

# 单实例：内核 flock 原子占锁。
# v3.9.0 重构：原来用 mkdir 锁 + pidfile 双重判断，有两个真漏洞——
#   1) mkdir 锁的 EXIT trap 会被子 shell 继承，任一子进程退出就把锁目录删掉，
#      于是别的实例又能进来（实测同刻 3 个哨兵：7792 / 30645 / 17112）；
#   2) pidfile 只有一份，谁后写谁赢，停服务和卸载只杀得到最后一个。
# flock 由内核保证：进程一死锁立刻释放，不依赖任何清理动作。
STPID=/data/adb/github-sni-bypass/st.pid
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
    iptables -t nat -C OUTPUT -p tcp -m owner ! --uid-owner 0 -d "$c" --dport 443 -j REDIRECT --to-ports "$COVERPORT" 2>/dev/null \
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
  [ "$rc" = "3" ] && log "重拉被选主判据挡住（另一个 service.sh 正在跑）"
  revive_at=$((now + REVIVE_COOL))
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
  # 判据只认「接管规则」。本模块自己那条出站进 ciadpi 的
  # `-m owner --uid-owner 2000 -p tcp --dport 443 -j REDIRECT --to-ports 1081`
  # 目的端口也是 443，直接用 grep -m1 取链里第一条 443 会把它当「别人的 443」，
  # 于是每轮都判「被插队」→ 把全部接管规则删了重插（实测半小时 23 次，白抢
  # xtables 锁、日志刷满，重建窗口里规则短暂缺失）。先排除自家这条再取首条。
  _r443=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -- '--dport 443' | grep -v -- '--uid-owner 2000' | head -n 1)
  # 外模块整条跳转压在本模块 REDIRECT 之上时只报，不去挪别人的规则（§31）。
  ipt_order_guard
  case "$?" in
    1) log "优先级：有外部跳转压在本模块规则之上（不动别人的规则，只报）" ;;
  esac
  [ -z "$_r443" ] && return 0
  case "$_r443" in
    *"--to-ports $COVERPORT") return 0 ;;
  esac
  log "优先级：本模块 443 规则被别的模块插队（当前链首 443 指向别处），重新插回链首"
  for c in $GH_COVER; do
    while iptables -t nat -D OUTPUT -p tcp -m owner ! --uid-owner 0 -d "$c" --dport 443 -j REDIRECT --to-ports "$COVERPORT" 2>/dev/null; do :; done
    _p0=$(dyn_ret_pos 2>/dev/null)
    [ -z "$_p0" ] && _p0=0
    [ "$_p0" = "0" ] && _p0=2
    # 锚点由 dyn_ret_pos → redir_anchor 负责，恒在 uid0 RETURN 之后。
    # 不按「最后一条 443」二次覆盖：443 被整批删掉重建的瞬间，那个值会落到规则之前，
    # 直接把接管条顶成死规则（C14 越位=1 就是这条路径）。
    iptables -t nat -C OUTPUT -p tcp -m owner ! --uid-owner 0 -d "$c" --dport 443 -j REDIRECT --to-ports "$COVERPORT" 2>/dev/null || iptables -t nat -I OUTPUT "$_p0" -p tcp -m owner ! --uid-owner 0 -d "$c" --dport 443 -j REDIRECT --to-ports "$COVERPORT" 2>/dev/null
  done
  # v3.2.9：上面这一轮插完，再把链序收口一次（uid0 RETURN 必须仍在所有 REDIRECT 之前）
  ipt_uid0_ensure >/dev/null 2>&1 && : || log "优先级：uid 0 例外被顶到重定向之后，已拉回链首"
}

# v4.8.4：反代上游快照巡检。ghrp 上游是启动时 -hint/-seed 喂入的内存快照，二进制运行期
# 不重读磁盘；快照里那条 PoP 抖坏后手里没有新鲜备选，整域 502（日志「全部候选失败」）。
# 这里周期经本机回环反代逐域实测：连续几轮仍有域不通，就强制重建池（hint_refresh）并
# 只热重启 ghrp（ghrp_start）喂新快照——不重拉 ciadpi、不碰 iptables 规则。
# 残留限制：ghrp 二进制不支持运行期重载上游，换节点必须重启进程，这一下有断连窗口；
# 无断连的活动池实时选路要换选路实现，不在本模块二进制边界内。
HG_NEXT=0
# _hg_is_core：控制面域才计入致命陈旧；资源域（asset/static）被链路封死换池也救不回，
# 不应触发整池重建与 ghrp 重启（回归 config.conf:143「分组不触发换 IP/节点」口径）。
# DOM_CORE 为空（配置漂移）时保守判为致命，避免漏判控制面故障。
_hg_is_core() {
  [ -z "$DOM_CORE" ] && return 0
  for _hc in $DOM_CORE; do [ "$_hc" = "$1" ] && return 0; done
  return 1
}

# _hg_mark_bad：坏域按分组分桶——core 进致命计数，资源域只记观察清单。
_hg_mark_bad() {
  if _hg_is_core "$1"; then
    hg_bad=$((hg_bad + 1)); hg_badlist="$hg_badlist $1"
  else
    hg_asset_bad=$((hg_asset_bad + 1)); hg_asset_list="$hg_asset_list $1"
  fi
}

# 落地守护：受管域是否真的被 hosts 指到本机，直接量挂载点本身，不靠探针、不靠上游通不通。
# 判据只有一条：标记块内反代行数 ≥ 受管域 ×2，且 bind 源就是 rs-hosts（inode 相同）。
# 为什么必须独立于上游巡检：巡检探针带 --resolve 钉回 127.0.0.1，hosts 没接管它照样全通，
# 拿「探针不通」当触发条件等于永不触发（2026-12-17 实测：02:30 落地失败后 hosts 停在系统基线
# 8 小时，36 个域全走系统 DNS + ciadpi 直连，验收第 12 段还判 OK，因为系统基线自带 1 行 localhost）。
# 失败不放弃：每 ST_HOSTS_EVERY 秒重试，直到真正落地；落地后判据成立即静默。
hosts_guard() {
  [ "${GHRP_ENABLE:-0}" = "1" ] || return 0
  if ! type rs_count_emit >/dev/null 2>&1; then
    if [ -f "$MODDIR/resolve.sh" ]; then . "$MODDIR/resolve.sh"; else return 0; fi
  fi
  _hg_n=0
  for _hg_d in $(printf '%s' "${GHRP_DOMAINS:-}" | tr ',' '\n' | awk 'NF'); do
    rs_skip_host "$_hg_d" || _hg_n=$((_hg_n + 1))
  done
  _hg_need=$(( _hg_n * 2 ))
  [ "$_hg_need" -gt 0 ] || return 0
  _hg_now=$(date +%s)
  [ "$_hg_now" -lt "${HG_HOSTS_NEXT:-0}" ] 2>/dev/null && return 0
  HG_HOSTS_NEXT=$((_hg_now + ${ST_HOSTS_EVERY:-60}))
  _hg_got=$(rs_count_emit /system/etc/hosts 2>/dev/null)
  case "$_hg_got" in ''|*[!0-9]*) _hg_got=0 ;; esac
  if [ "$_hg_got" -ge "$_hg_need" ] && rs_mounted; then return 0; fi
  log "落地守护：hosts 只接管 $_hg_got/$_hg_need 行，重跑解析落地（ghrp=$(pidof ghrp 2>/dev/null | awk '{print $1}')）"
  sh "$MODDIR/resolve.sh" sync >> "$LOG" 2>&1
  _hg_got2=$(rs_count_emit /system/etc/hosts 2>/dev/null)
  case "$_hg_got2" in ''|*[!0-9]*) _hg_got2=0 ;; esac
  if [ "$_hg_got2" -ge "$_hg_need" ]; then
    log "落地守护：已恢复 $_hg_got2 行（受管域 $((_hg_need / 2)) 个 × 双栈）"
  else
    log "ERROR 落地守护：重跑后仍只有 $_hg_got2 行（应为 $_hg_need），下一轮再试"
  fi
}

ghrp_health_guard() {
  [ "${GHRP_ENABLE:-0}" = "1" ] || return 0
  [ -n "$(pidof ghrp)" ] || return 0
  now_hg=$(date +%s)
  # 刷新热重启节流：两次之间至少隔 ST_GHRP_RETRY_EVERY，防进程起不来时循环重启
  hg_after=$(pr_get ghrp_refresh_after 2>/dev/null)
  case "$hg_after" in ''|*[!0-9]*) hg_after=0 ;; esac
  [ "$now_hg" -lt "$hg_after" ] 2>/dev/null && return 0
  # 巡检周期门控；通过后先占坑再探测，上一轮没跑完时下一个 tick 不会并发重入
  [ "$now_hg" -lt "${HG_NEXT:-0}" ] 2>/dev/null && return 0
  HG_NEXT=$((now_hg + ${ST_GHRP_EVERY:-120}))

  hg_dom=$(sed -n 's/^GHRP_DOMAINS=//p' "$MODDIR/config.conf" 2>/dev/null | tr -d '"')
  hg_bad=0; hg_badlist=""
  hg_asset_bad=0; hg_asset_list=""
  for hg_d in $(printf '%s' "$hg_dom" | tr ',' ' '); do
    [ -z "$hg_d" ] && continue
    # 探活必须按「用户真实路径」走：受管域在 hosts 里指 127.0.0.1，但 adb shell/netd 那侧解析
    # 拿到的是真实 IP（实测 ping → 185.199.108.133），于是 curl 走的是 ciadpi 裸连而不是本机反代，
    # 一整批域被误判「不通」→ 每 2 轮触发一次热重启（15:37/15:55 两轮，用户侧就是 3.2s 断连）。
    # 加 --resolve 把探针钉回本机反代，测的才是 ghrp 本身。
    hg_r=$(su 2000 -c "curl -s -o /dev/null -w '%{http_code}' -m ${ST_GHRP_TO:-8} --resolve $hg_d:443:127.0.0.1 https://$hg_d/" 2>/dev/null)
    case "$hg_r" in
      2*|3*) ;;
      4*) case "$hg_d" in *usercontent.com|*githubassets.com) ;; *) _hg_mark_bad "$hg_d" ;; esac ;;
      *) _hg_mark_bad "$hg_d" ;;
    esac
  done

  hg_streak=$(pr_get ghrp_bad_streak 2>/dev/null)
  case "$hg_streak" in ''|*[!0-9]*) hg_streak=0 ;; esac
  if [ "$hg_bad" -gt 0 ]; then
    hg_streak=$((hg_streak + 1))
    pr_set ghrp_bad_streak "$hg_streak"
    log "上游巡检：控制面 $hg_bad 域不通:$hg_badlist（连续第 $hg_streak 轮）"
    [ "$hg_asset_bad" -gt 0 ] && log "  资源域不通（不触发重建）:$hg_asset_list"
    # 单域即时补位（v5.7.8）：某个域上游不通就立刻只重测这一个域，不等整轮陈旧计数。
    # 旧口径要连续 ST_GHRP_FAILS 轮才整表重建，那段时间该域的 4 条全死、前台一直 502。
    # 判据不变：仍是该域自己的真连接实测，凑够 HINT_CAND_MAX 条就停；
    # 补完写回 hint-all 只替换这些域的行，其它域原样保留，然后热重载给 ghrp。
    _hg_fa=$(pr_get hint_fill_after 2>/dev/null)
    case "$_hg_fa" in ''|*[!0-9]*) _hg_fa=0 ;; esac
    if [ "$now_hg" -ge "$_hg_fa" ] 2>/dev/null; then
      pr_set hint_fill_after $((now_hg + ${ST_FILL_EVERY:-300}))
      log "单域即时补位：重测$hg_badlist $hg_asset_list（每域凑够 ${HINT_CAND_MAX:-4} 条即停）"
      (
        hint_refresh $hg_badlist $hg_asset_list
        # 热快照必须落在 /data/local/tmp：/data/adb 下 adb_data_file 标签，uid2000 的 ghrp 读不到
        cp -f /data/adb/github-sni-bypass/hint-all /data/local/tmp/ghsni-hint 2>/dev/null
        chmod 0644 /data/local/tmp/ghsni-hint 2>/dev/null
      ) >/dev/null 2>&1 &
    fi
    # 落地状态不在这里判：本函数的探针带 --resolve 钉回 127.0.0.1，hosts 没接管时它照样全通，
    # 用「探针不通」当落地嫌疑的触发条件，就永远等不到触发（2026-12-17 实测：空窗 8 小时无人重落）。
    # 落地校验统一由 hosts_guard() 每 ST_HOSTS_EVERY 秒直接量 hosts 自己。
  else
    [ "$hg_streak" -gt 0 ] && log "上游巡检：控制面全部可用，失败计数清零"
    pr_set ghrp_bad_streak 0
    [ "$hg_asset_bad" -gt 0 ] && log "  资源域不通（不触发重建）:$hg_asset_list"
    return 0
  fi

  [ "$hg_streak" -lt "${ST_GHRP_FAILS:-2}" ] && return 0

  # 先占刷新节流坑，再做重建：两个并发巡检不能同时动同一份快照
  pr_set ghrp_refresh_after $((now_hg + ${ST_GHRP_RETRY_EVERY:-300}))
  # 根因：旧口径换快照必须 kill ghrp 再拉起，那一杀把在途连接全部 Reset（实测 20 次里 6 次失败）。
  # v5.0.2 起 ghrp 带 -hintfile，自己做 mtime 热重载：这里只重写文件，进程不动、连接不断。
  log "上游连续 $hg_streak 轮陈旧：重建快照并原地热重载（不重启 ghrp）"
  hint_refresh
  # 快照热文件放 /data/local/tmp：/data/adb 下是 adb_data_file 标签，降权到 uid2000 的 ghrp 读不到（实测 EACCES）。
  cp -f /data/adb/github-sni-bypass/hint-all /data/local/tmp/ghsni-hint 2>/dev/null
  chmod 0644 /data/local/tmp/ghsni-hint 2>/dev/null
  _hg_carry=$(cat /data/adb/github-sni-bypass/hint.carry 2>/dev/null)
  [ -n "$_hg_carry" ] && log "本轮 $_hg_carry 个域本轮候选全灭，按域覆盖保持沿用上轮已验活条目"
  if [ -z "$(pidof ghrp)" ]; then
    log "ghrp 进程已不在，改走拉起路径"
    ghrp_start
    hg_rc=$?
  else
    hg_rc=0
  fi
  pr_set ghrp_bad_streak 0
  [ "$hg_rc" != "0" ] && log "ERROR ghrp 快照重载后仍未就绪（rc=$hg_rc），下一轮再试"
}

# 镜像站健康巡检（失效降级，常态 ST_MIRROR_EVERY 秒，默认 300；失败后 ST_MIRROR_RETRY 秒快探）。
# 判定权为什么在哨兵：ghrp 已降权 uid2000，没有 DNS（实测 uid2000 下 curl 直接
# `Could not resolve host`，同一时刻 root 得 200/2.46s），自己连不了镜像站；而
# serveMirror 回的 302 一跳之后字节不经本进程，客户端在镜像站失败它也感知不到。
# 动作只有一个字节级文件写入，不重启进程、不动任何人的规则；ghrp 20 秒内按内容热读。
mirror_health_guard() {
  [ "${GHRP_ENABLE:-0}" = "1" ] || return 0
  [ -n "${RS_MIRROR:-}" ] || return 0
  _mh_now=$(date +%s)
  [ "${MH_NEXT:-0}" -gt "$_mh_now" ] 2>/dev/null && return 0
  # 下一次探测的间隔按结果分档：成功就按常态 ST_MIRROR_EVERY 慢探；
  # 失败就按 ST_MIRROR_RETRY 快探。这一档是必须的——常态间隔 300s 配
  # 「连续 2 次失败才降级」，若失败后仍等 300s，镜像站真挂时要 10 分钟才降到位；
  # 早期写的 1800s 更是要一小时，机制等于没用。
  MH_NEXT=$(( _mh_now + ${ST_MIRROR_RETRY:-60} ))
  _mh_state=/data/local/tmp/ghsni-mirror
  _mh_fails=/data/adb/github-sni-bypass/.mirror.fails
  # RS_MIRROR 形如「域=镜像站 域=镜像站」，取第一个镜像站主机做探针
  _mh_host=$(printf '%s' "$RS_MIRROR" | awk '{print $1}' | sed 's/.*=//')
  [ -n "$_mh_host" ] || return 0
  _mh_probe=${RS_MIRROR_PROBE:-https://raw.githubusercontent.com/dioedh/github-sni-bypass/main/LICENSE}
  _mh_code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 -I \
    "https://${_mh_host}/${_mh_probe}" 2>/dev/null)
  case "$_mh_code" in
    200|301|302|303|307|308)
      MH_NEXT=$(( _mh_now + ${ST_MIRROR_EVERY:-300} ))
      echo 0 > "$_mh_fails" 2>/dev/null
      if [ "$(cat "$_mh_state" 2>/dev/null)" != "ok" ]; then
        printf 'ok\n' > "$_mh_state" 2>/dev/null; chmod 0644 "$_mh_state" 2>/dev/null
        log "镜像站巡检：${_mh_host} 可用（code=$_mh_code），下载域恢复前缀转发"
      fi
      ;;
    *)
      _mh_n=$(cat "$_mh_fails" 2>/dev/null)
      case "$_mh_n" in ''|*[!0-9]*) _mh_n=0 ;; esac
      _mh_n=$(( _mh_n + 1 ))
      echo "$_mh_n" > "$_mh_fails" 2>/dev/null
      if [ "$_mh_n" -ge "${ST_MIRROR_FAILS:-2}" ] && [ "$(cat "$_mh_state" 2>/dev/null)" != "off" ]; then
        printf 'off\n' > "$_mh_state" 2>/dev/null; chmod 0644 "$_mh_state" 2>/dev/null
        log "镜像站巡检：${_mh_host} 连续 ${_mh_n} 次不可用（code=$_mh_code），下载域改回直连官方边缘"
      fi
      ;;
  esac
}

# 候选池周期全量刷新（ST_HINT_EVERY 秒，默认 7200）。
# 为什么需要它：池子的主路径是「当轮实测、按耗时取最快 N 条」，但重建时机过去只有
# 「ghrp 连续陈旧」这一个被动触发点，长期不重建就一直沿用旧快照——地址劣化后要等用户
# 撞上 502 才会被发现。这里补的是「什么时候重测」，判据仍只来自当轮实测：
# 不记录历史地址、不优先任何上轮结果，只有「本轮谁最快谁进池」。
# 后台执行：单次全量实测要数分钟，跟哨兵巡检串行会把整轮巡检一起堵住。
hint_periodic_guard() {
  [ "${GHRP_ENABLE:-0}" = "1" ] || return 0
  _hpg_every=${ST_HINT_EVERY:-7200}
  _hpg_now=$(date +%s)
  _hpg_last=$(pr_get hint_last_full 2>/dev/null)
  case "$_hpg_last" in ''|*[!0-9]*) _hpg_last=0 ;; esac
  [ $((_hpg_now - _hpg_last)) -ge "$_hpg_every" ] || return 0
  # 单实例：上一轮全量还没跑完就不叠第二轮（锁目录由后台子 shell 收尾时删除）
  _hpg_lk=/data/local/tmp/ghsni-hintfull.lk
  mkdir "$_hpg_lk" 2>/dev/null || return 0
  pr_set hint_last_full "$_hpg_now"
  log "候选池周期全量刷新（周期 ${_hpg_every}s）→ 后台执行"
  (
    hint_refresh
    # 热快照必须落在 /data/local/tmp：/data/adb 下 adb_data_file 标签，uid2000 的 ghrp 读不到
    cp -f /data/adb/github-sni-bypass/hint-all /data/local/tmp/ghsni-hint 2>/dev/null
    chmod 0644 /data/local/tmp/ghsni-hint 2>/dev/null
    _hpg_carry=$(cat /data/adb/github-sni-bypass/hint.carry 2>/dev/null)
    [ -n "$_hpg_carry" ] && log "周期刷新：$_hpg_carry 个域本轮候选全灭，按域覆盖沿用上轮已验活条目"
    log "候选池周期全量刷新完成"
    rmdir "$_hpg_lk" 2>/dev/null
  ) >/dev/null 2>&1 &
  return 0
}

tick() {
  # 证书监控通知不再靠轮询：lib/certack.sh 在 post-fs-data 阶段把用户 CA 登记为
  # "已确认"，CertificateMonitor 的 pending 恒为 0，通知压根不生成（源码判据见该文件）。
  # 这里不再做任何周期性 dumpsys，常态零额外开销。
  # v2.4.0：代理/规则健康判定收敛到唯一负责人 fallback.sh 的 guard（每 60s 一次，
  # 它处理「代理死但规则还挂着」这个真故障，并按 ST_FB_TRY_EVERY 节流重试拉起主路径，不回纯直连）。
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
  # 落地守护（每 ST_HOSTS_EVERY 秒）：hosts 是否真把受管域指到本机；与上游巡检分开，互不掩盖
  if [ "${GHRP_ENABLE:-0}" = "1" ] && type hosts_guard >/dev/null 2>&1; then
    hosts_guard
  fi
  # 反代上游快照巡检（v4.8.4）：连续陈旧则重建池并热重启 ghrp，只动 ghrp 不重拉主路径
  if [ "${GHRP_ENABLE:-0}" = "1" ] && type ghrp_health_guard >/dev/null 2>&1; then
    ghrp_health_guard
  fi
  # 候选池周期全量刷新：按 ST_HINT_EVERY 主动重测一遍全量候选，不依赖「撞上 502」才重建
  if [ "${GHRP_ENABLE:-0}" = "1" ] && type hint_periodic_guard >/dev/null 2>&1; then
    hint_periodic_guard
  fi
  # 镜像站健康巡检：连续不可用就把下载域降级回直连官方边缘（写状态文件，ghrp 20s 内热读）
  if [ "${GHRP_ENABLE:-0}" = "1" ] && type mirror_health_guard >/dev/null 2>&1; then
    mirror_health_guard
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
  # 动态 /32 对账：rules_ok 只校验静态网段，看不见动态的那几条，这里每轮补一次。
  ( . "$MODDIR/hosts-conf.sh" 2>/dev/null; dyn_apply ) >> "$LOG" 2>&1
  # 上游纯净度对账（第二层兜底）：按 ST_PURITY_EVERY 周期巡检，把脱离权威段的
  # 残留候选与回环段剔出 hint-all / seed / meta.cidrs，再重算可信前缀白名单。
  if type purity_reconcile >/dev/null 2>&1; then
    now_p=$(date +%s)
    if [ "${PURITY_NEXT:-0}" -le "$now_p" ] 2>/dev/null; then
      PURITY_NEXT=$((now_p + ${ST_PURITY_EVERY:-1800}))
      purity_reconcile >> "$LOG" 2>&1
    fi
  fi
  # 火狐信任巡检：用户库登记 + 企业根开关都可能被火狐自身抹掉（升级、清数据、
  # 运行中退出回写覆盖 shared_prefs），按 ST_CERT_EVERY 周期复用同一个 ff_trust 入口。
  if type ff_trust >/dev/null 2>&1 && [ "${ST_CERT:-1}" = "1" ]; then
    now_c=$(date +%s)
    if [ "${CERT_NEXT:-0}" -le "$now_c" ] 2>/dev/null; then
      CERT_NEXT=$((now_c + ${ST_CERT_EVERY:-900}))
      ff_trust >> "$LOG" 2>&1
      if type ff_pref_tick >/dev/null 2>&1; then
        ff_pref_tick
      fi
      # 同一周期顺带补一遍跨命名空间的空壳/缺库（新起的进程可能继承到旧命名空间）
      if type ca_heal_ns >/dev/null 2>&1; then
        ca_heal_ns >> "$LOG" 2>&1
      fi
    fi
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
  case "$code" in 2*|3*) : ;; *) : ;; esac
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
      # v1.5.0：被选主判据挡住（exit 3）说明另一个实例正在拉，这一轮不算「重拉完成」，
      # 否则会把 restarted 置 1，下次直接跳过本次重拉
      GHSNI_FAST=1 GHSNI_NO_SENTINEL=1 sh "$MODDIR/service.sh" >> "$LOG" 2>&1
      rc=$?
      if [ "$rc" = "3" ]; then
        log "重拉被选主判据挡住（另一个 service.sh 正在跑），本轮保留失败计数"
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
# 停机收尾：热快照只有 ghrp 在读。ghrp 已不在时才删，删的是孤儿文件；
# 循环中途绝不删——哨兵每轮重写这份文件、ghrp 同时在读，中途删会让它拿不到热重载源
# （实测日志：热重载快照读取失败 /data/local/tmp/ghsni-hint: no such file）。
if [ -z "$(pidof ghrp)" ]; then
  rm -f /data/local/tmp/ghsni-hint 2>/dev/null
  log "哨兵退出：ghrp 已不在，热快照 /data/local/tmp/ghsni-hint 已清除"
fi