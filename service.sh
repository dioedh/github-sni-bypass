#!/system/bin/sh
# 绝对化：用相对路径启动（cd 到模块目录后 sh ./service.sh）时 "${0%/*}" 是 "."，
# 会让「按模块路径找进程」这类判断全部失效——实测哨兵被数成 0 个、重复实例清不掉。
# 骨架规范要求优先用 MMT 注入的 MODDIR，只有没注入时才自己算。
[ -n "$MODDIR" ] || MODDIR=$(cd "${0%/*}" 2>/dev/null && pwd)
[ -f "$MODDIR/module.prop" ] || MODDIR=/data/adb/modules/github-sni-bypass
# 权限由进程 umask 决定，不靠调用方的默认值（adb/su 侧常见 000：mkdir 建 777、>> 建 666）
umask 022
# 骨架打点：执行段靠这两个文件判断，缺了装上去测不出跑没跑（不要删）
# 打点写在 /data/adb/<id>/run，不能写模块目录：升级是整目录替换，写在里面会随包一起被换掉，
# tools\verify.ps1 第 [3] 项就永远读不到 svc.start。
# id 从模块目录名取，不写死：改名或换装载位置都不会指错。
RUNDIR=/data/adb/$(basename "$MODDIR")/run
mkdir -p "$RUNDIR" 2>/dev/null
date +%s > "$RUNDIR/svc.start" 2>/dev/null
LOG=/data/adb/github-sni-bypass/log
PIDFILE=${GHSNI_TMP:-/data/local/tmp}/ciadpi.pid

log() { type pb_log_cap >/dev/null 2>&1 && pb_log_cap; echo "$(date '+%F %T') $*" >> "$LOG"; }

# 本地反代：只听 127.0.0.1，出站直连真实 IP，不经任何第三方。
# 必须降权到普通 uid：nat 表里 uid0 是 RETURN 例外，root 出站是裸连，
# 等于绕过本模块的分片链路，反代就白跑了。
# ghrp 启停唯一实现在 lib/ghrp.sh（开机拉起与哨兵热重启共用同一份参数拼法），
# 由 lib/env.sh 载入段 source；这里不再本地定义。

[ -f "$MODDIR/conf/config.conf" ] && . "$MODDIR/conf/config.conf"
[ -f "$MODDIR/lib/env.sh" ] && . "$MODDIR/lib/env.sh"
CIPORT=${CIPORT:-1081}

# v3.7.0：开机先回收死垃圾。上次会话被强杀（SIGKILL）时 probe 的
# 工作目录来不及自清，一天下来能留几十项。
type state_gc >/dev/null 2>&1 && state_gc
type rl_gc >/dev/null 2>&1 && rl_gc
type neg_gc >/dev/null 2>&1 && neg_gc
type sysdns_gc >/dev/null 2>&1 && sysdns_gc
# 升级前落盘的下载物（release 资产 / 源码包 / LFS）在 http/ 里占着空间，
# 写入侧的 isDownload() 只管新响应；这里开机扫一遍把旧对象清掉。
type cache_prune >/dev/null 2>&1 && cache_prune

# ---- 缓存根（唯一一处）----
# 所有跨重启状态都收在这一个目录下，但每一类各自独立成文件/子目录，互不混写：
#   http/          资源缓存（页面 JS/CSS，之前那份 ghsni.cache）
#   meta.json      官方权威网段副本      meta.src 它的来源标记
#   scan           扫描结果（域 IP 耗时 时间戳）
#   edgefail       坏边缘表（host ip 时间 存活期）
#   hint           候选池热快照
#   ciadpi.params  见下：这条不进 tmp，进 STATE_DIR 存储
#   probe          探测缓存
# 混成一个文件会出问题：任何一类的清理、格式变更都会连带毁掉其余几类。
# ciadpi.params 例外：ciadpi 以 root 起，能把文件写在 /data/adb；这份内容是每条 IP
# 实测出来的分片参数，重建要逐 IP 重试（用户侧就是"每个站第一次都转半天"），
# 属于存储不属于缓存，放 tmp 会被系统清理、且停机必须 SIGTERM 才落盘，重启一次就归零。
GHSNI_ROOT=${GHSNI_ROOT:-/data/local/tmp/ghsni}
mkdir -p "$GHSNI_ROOT" 2>/dev/null
# ghrp 以 uid 2000 跑，要能在这个根下建 http/ 并写 scan/edgefail/hint/probe。
# 用「属主给 2000 + 0770」满足它，不给 others 写位。
chown 2000:2000 "$GHSNI_ROOT" 2>/dev/null
chmod 0770 "$GHSNI_ROOT" 2>/dev/null
ARGS_BASE=${ARGS_BASE:-"-E -i 127.0.0.1"}
# 出站切法唯一真源在 config.conf 的 ST_CIADPI_EXTRA：
#   -r 1+s:4  TLS record 在 SNI 处切断并分 4 段重发（常规分片）
#   -o 1+s:1  SNI 段走 OOB（带外）乱序发送；实测这是 gist.github.com 这类
#             「SNI 被抽样 RST」的域唯一能过的通道（-f/-d 单纯假包/乱序实测无效）
ARGS=${ARGS:-"$ARGS_BASE -p $CIPORT -c ${ST_CIADPI_MAXCONN:-72} ${ST_CIADPI_EXTRA:--r 1+s:4 -o 1+s:1}"}

# 握手参数自适应。ciadpi 自带 -A：检测到 reset / redirect / ssl_err 时就地换分片
# 参数（-s / -f / -o 之类轮着试）。
# 四个值的唯一真源是 config.conf 的 ST_ARG_AUTO_*；这里不再各留一份默认值。
# 旧写法兜底 -T 5 / -u 604800，与配置里的 1 / 3600 打架，同一件事两种口径，
# 排查时看到注释写「跨重启保留」而配置只给 1 小时，会直接判错方向。
if [ "${ST_ARG_AUTO:-0}" = "1" ]; then
  # 两点别混：-y 落盘的文件才是跨重启保留的那份；-u 只管内存里那条记录活多久。
  # 根因（v5.9.6）：不给 -y 时这份缓存只在内存里，ciadpi 每次启动都是空的，
  # 开机后头两枪就必然撞在「这条 IP 还没试过参数、静默丢包等超时」上（实测 6.4s 后 502）。
  # 四个值直接取 config.conf，缺项就在这里拼出残缺参数、ciadpi 启动失败、service.sh 报 ERROR——
  # 让缺配置当场断在它该断的地方，不在旁边留一个「缺了也能跑」的口子。
  ARGS="$ARGS -A $ST_ARG_AUTO_SPEC -L $ST_ARG_AUTO_MODE -T $ST_ARG_AUTO_T -u $ST_ARG_AUTO_CACHE -y ${STATE_DIR:-/data/adb/github-sni-bypass}/ciadpi.params"
fi

# ---- 系统证书库：选主之前先装配 ----
# 为什么在选主门之前：deploy 热启动触发的那次 service.sh 走的是「主进程在位且服务已就绪」
# 分支，直接 exit 3，后面所有步骤都不执行——实测证书装配段因此一次没跑到，系统库继续空着，
# 带校验的 curl 依旧 000。装配是幂等的（已生效时两次 ls 就返回），放在门之前不会拖慢启动，
# 却保证「让位退出 / 热重启 / 正常启动」三种结局下证书都在位。实现唯一在 lib/cacert.sh。
chmod 755 "$MODDIR/bin/ciadpi" 2>/dev/null
chmod 755 "$MODDIR/bin/ghrp" 2>/dev/null
if [ -f "$MODDIR/lib/cacert.sh" ]; then
  . "$MODDIR/lib/cacert.sh"
  ca_install_all || log "WARN 系统证书库装配未完成，详见 /data/adb/github-sni-bypass/ghrp-ca.log"
  # 已经在跑的进程（Chrome、火狐、system_server）各自的挂载命名空间里可能是空壳或缺库，
  # 这一步按命名空间逐个补挂，装完包不重启也能让它们立刻拿到证书。
fi

# ---- 火狐用户库信任 ----
# 系统库那份认的是 APEX 路径，火狐按设计只收 AndroidCAStore 里 user: 前缀的条目
# （geckoview EnterpriseRoots.java），所以它要单独登记一份到 Conscrypt 用户库，
# 再把企业根开关置 true。实现唯一在 lib/fftrust.sh。
if type ff_trust >/dev/null 2>&1; then
  ff_trust
else
  log "ERROR lib/fftrust.sh 未载入，火狐信任层无法登记"
fi

# 系统那條「已安装证书授权服务 / 受到不明第三方的监控」通知：模块不能阻止它被 post，
# 但可以等价于手动划掉把它收进 snooze。开机收一次，之后由 sentinel 按周期再收。
type sys_notify_hide >/dev/null 2>&1 && sys_notify_hide

# 单实例：按 PID 选主，与 sentinel.sh（v3.9.1）同一套判据。
# v4.8.6 退役 mkdir 锁：它有两个真漏洞，2026-12-16 实测三个 service.sh 并存
# （25017 / 27391 / 9673，ghrp 被反复重建，443 出现拒绝连接窗口，验收 000）：
#   1) EXIT trap 写死在共享路径上、不校验持有者，先退出的实例会把活实例的锁目录删掉，
#      于是新实例又进得来；trap 还会被子 shell 继承，任一子进程退出同样删锁；
#   2) mkdir 成功到 echo $$ 之间有几毫秒空窗，这期间 LOCKD 在、LOCK 无内容，
#      后来的实例会判成「残锁」直接 rm -rf 再抢。
# 判定式没有抢占窗口。进程归属（谁能被算成「本模块的 service.sh」）唯一实现在
# lib/proc.sh：只按绝对路径 grep 会漏掉 `cd $MODDIR && sh ./service.sh` 起的实例，
# 实测 30392 / 30946 两份就是这么并存的。取同模块实例里最小的 pid 当主：
# 比我小就是已在运行（exit 3），只有全比我大（重复/残留）时我才接管并清掉它们。
[ -f "$MODDIR/lib/proc.sh" ] && . "$MODDIR/lib/proc.sh"
_me=$$
_pids=$(svc_pids "$MODDIR" 2>/dev/null | tr '\n' ' ')

# 停机入口：deploy 热启动前调用，按同一套归属规则停掉所有本模块实例（不看 pid 顺序）。
# 单独做成子命令而不是让 deploy 自己 pkill，是为了避免两处各写一份归属判据漂移。
# 必须放在选主之前：否则新 pid 更小时会先被判成「已在运行」直接 exit 3，什么也停不掉。
if [ "${1:-}" = "--stop" ]; then
  for _p in $_pids; do kill -9 "$_p" 2>/dev/null; done
  # 常驻进程也归本入口停：svc_pids 只认 cmdline 含 service.sh 的脚本实例，看不见
  # $MODDIR/bin/ghrp 与 $MODDIR/bin/ciadpi。deploy 热启动靠在 --stop 之后选主接管，
  # 若只停脚本实例，_svc_ready 仍判「ciadpi + ghrp 在 + 443 规则在」为就绪 → exit 3 让位，
  # 旧 ghrp 带着旧二进制继续跑（实测 v5.1.7 装完 pidof ghrp 仍是 18177、bin/ghrp 已是新指纹）。
  # 归属按 cli 里出现本模块二进制的绝对路径判，不按进程名模糊匹配（本机另有同名二进制）。
  # 读取走 lib/proc.sh 的 proc_args：旧写法 `tr '\0' ' ' < /proc/<pid>/cmdline` 在
  # 进程于 -r 检查后退出时会让 tr 无限重试 read()，实测空转 12 分钟吃满一个核（v5.5.8 修）。
  # 先 proc_sh_like 预筛 comm：全量 proc_args 扫 1069 进程 = 16s，预筛后 2s（v5.5.9）。
  for _pd in /proc/[0-9]*; do
    _pp=${_pd#/proc/}
    [ "$_pp" = "$$" ] && continue
    proc_sh_like "$_pp" || continue
    _pcl=$(proc_args "$_pp") || continue
    case "$_pcl" in
      *"$MODDIR/bin/ghrp"*|*"$MODDIR/bin/ciadpi"*|*"$MODDIR/"*"sentinel.sh"*)
        kill -9 "$_pp" 2>/dev/null ;;
    esac
  done
  for _p in $(pidof ghrp 2>/dev/null); do kill -9 "$_p" 2>/dev/null; done
  # ciadpi 只能优雅停：-y 参数表只在正常退出时写盘（唯一实现在 lib/proc.sh 的 ciadpi_stop）。
  # 这里清的是上次会话残留的实例，同样不能把参数缓存打掉。
  ciadpi_stop
  # 停机即清热文件：/data/local/tmp 是 shell_data_file，残留下来任何应用都能读到这份上游快照。
  # 清理放在停机入口，而不是等卸载，是为了「停了就不该留」——卸载也会走这里一次。
  rm -f /data/local/tmp/ghsni/hint 2>/dev/null
  # 停机要连单实例锁一起收：锁留给下一个实例当残锁处理会多一次清理往返
  rm -f "$RUNDIR/svc.lock/owner" 2>/dev/null
  rmdir "$RUNDIR/svc.lock" 2>/dev/null
  log "service.sh --stop：已按归属判据停 $(printf '%s' "$_pids" | wc -w) 个实例（调用方 pid=$$）"
  exit 0
fi

# 选主三态门（v5.0.9 根因修复）。旧口径只比 pid 年龄：更老的实例哪怕卡死、半启动、
# 残留子壳，新实例也直接 exit 3 —— 现场实测 6 份残留而 ghrp 进程为空，链路静默躺倒。
# 现在先判「在场 peer 是不是真把服务带起来了」，再决定让位还是接管：
#   1) 有 peer 还在启动窗口内（< SVC_BUSY_MAX 秒）：别打断正在启动的主进程，让位 exit 3；
#   2) 窗口外但服务真就绪（ciadpi/ghrp 在、443 规则在）：健康主进程在位，让位 exit 3；
#   3) 窗口外且服务未就绪：peer 是卡死/孤儿，清掉再接管。
_svc_ready() {
  [ -n "$(pidof ciadpi 2>/dev/null)" ] || return 1
  [ "${GHRP_ENABLE:-1}" = "0" ] && return 0
  [ -n "$(pidof ghrp 2>/dev/null)" ] || return 1
  [ "$(iptables -t nat -S OUTPUT 2>/dev/null | grep -- '--dport 443' | grep -c -- "--to-ports $COVERPORT")" -gt 0 ]
}

# v5.8.6 单实例判据重写：目录锁，只认「真持锁的那一个启动实例」。
# 根因（现场实测 2026-12-20）：旧判据把「argv 里出现 service.sh 的进程」当 peer，而 service.sh
# fork 出的子壳（lib/warmup.sh、lib/fftrust.sh 的历史注释都记着这段）argv 与父进程完全相同、
# 会长期存活（实测 PPID=1、wchan=pipe_read，存活 80/124/149 秒），于是一次热启动就多留几个壳，
# 新起的实例把它们当「启动窗口内的 peer」→ 让位 exit 3；同时 _svc_ready 此时为假（ghrp 已死），
# 结果谁也没把 ghrp 拉起来，443 无人监听（实测 GitHub 整页不通，只能手工删打点才恢复）。
# 锁的内容是「pid 秒」：持锁者只删自己那份，退出即释放；持锁者已死则清残锁后接管。
LOCKD=$RUNDIR/svc.lock
lock_owner="$LOCKD/owner"
_svc_lock_take() {
  mkdir "$LOCKD" 2>/dev/null || return 1
  echo "$$ $(date +%s)" > "$lock_owner" 2>/dev/null
  return 0
}
_svc_lock_release() {
  _lo=$(cut -d' ' -f1 "$lock_owner" 2>/dev/null)
  [ "$_lo" = "$$" ] || return 0
  rm -f "$lock_owner" 2>/dev/null
  rmdir "$LOCKD" 2>/dev/null
  return 0
}
trap '_svc_lock_release' EXIT INT TERM

# 服务已就绪时先让位，不去动锁（哨兵重拉、动作面板触发都会走到这里）
if [ -n "$_pids" ] && _svc_ready; then
  log "service.sh 主进程在位且服务已就绪，本次退出（pid=$$）"
  exit 3
fi

_lock_try=0
while :; do
  if _svc_lock_take; then break; fi
  _owner_s=$(cat "$lock_owner" 2>/dev/null)
  _op=${_owner_s%% *}; _ots=${_owner_s##* }
  case "${_op:-}" in ''|*[!0-9]*) _op=0 ;; esac
  case "${_ots:-}" in ''|*[!0-9]*) _ots=0 ;; esac
  if [ "$_op" != "0" ] && [ "$_op" != "$$" ] && [ -d "/proc/$_op" ]; then
    log "选主：锁持有者 pid=$_op 仍在运行，本次让位退出（pid=$$）"
    exit 3
  fi
  log "选主：锁持有者 pid=${_op:-?} 已不存在，清理残锁后接管（pid=$$）"
  rm -f "$lock_owner" 2>/dev/null
  rmdir "$LOCKD" 2>/dev/null
  _lock_try=$((_lock_try + 1))
  if [ "$_lock_try" -ge 3 ]; then
    log "ERROR 选主：残锁连续 3 次清理失败（$LOCKD），检查权限"
    exit 1
  fi
done

# 拿到锁之后仍要清掉带本模块 argv 的残留脚本实例：它们不持锁，但会并发改规则。
for _p in $_pids; do
  [ "$_p" = "$_me" ] && continue
  [ -d "/proc/$_p" ] || continue
  kill -9 "$_p" 2>/dev/null
done

# 上一轮被强杀时，hint_build 的 `.hb.<pid>` 工作目录来不及自删（函数末尾的 rm 走不到）：
# 现场读数（2026-12-22 17:12，pid 1960）就是热重启打断建池留下的 3.4KB 目录。
# 这里清是确定性的：此刻刚拿完锁、还没有任何 hint 在跑，不存在误删在途工作的可能。
# 原来只靠 hint_build 自己按 mmin +1440 扫，等于让一次强杀在存储里躺满一天。
rm -rf "${STATE_DIR:-/data/adb/github-sni-bypass}"/.hb.* 2>/dev/null

# ---- 分层耗时观测的起点（只读时间，不改变任何分支）----
# probe.sh 只定义函数，先载入才能用 pb_now_ms / stg
[ -f "$MODDIR/lib/probe.sh" ] && . "$MODDIR/lib/probe.sh"
_SVC_BOOT0=$(pb_now_ms 2>/dev/null || echo 0)
_svc_now() { pb_now_ms 2>/dev/null || echo 0; }

# v1.4.5：开机顺手清一次超长日志（哨兵 tick 里也会调）
if [ -f "$MODDIR/lib/hosts-conf.sh" ]; then
  . "$MODDIR/lib/hosts-conf.sh"
  log_rotate
fi

# 等开机完成，最多 2 分钟；哨兵重拉代理时带 GHSNI_FAST，跳过等待直接干活
if [ -z "$GHSNI_FAST" ]; then
  i=0
  while [ "$(getprop sys.boot_completed)" != "1" ] && [ $i -lt 60 ]; do
    sleep 2; i=$((i+1))
  done
  # v5.9.6：删掉「等 ping 通再开工」的 15s 探测。
  # 根因：代理要在 443 上接住浏览器，靠的是本机端口与 hosts，跟外网通不通无关；
  # 权威段已改成监听前从本机副本直装、不再需要联网。旧实现把「外网可达」当启动前置，
  # 开机时实测多花 10-13s（svc.start 00:48:16 → ghrp 监听 00:48:29），
  # 用户看到的就是「开机几十秒内上不了 GitHub」。没网时照常先起来，网络到了立刻能用。
  # v1.4.7：清掉重启前的探测缓存/冷却。以前开机首轮 tick 会「复用 X 秒前的结论」，
  # 把最该验的那一次跳过（实测重启后 5 分钟还在用重启前的结论）
  if [ "$(cut -d. -f1 /proc/uptime 2>/dev/null)" -lt 300 ] 2>/dev/null; then
    rm -f /data/local/tmp/ghsni/probe
    log "已清掉重启前的探测缓存"
  fi
fi

# 停掉旧实例
#
# 必须优雅停：ciadpi 的 -y 参数表只在正常退出时才写盘（实测 SIGTERM 后
# 参数文件立刻出现 750 字节、按 IP 一条；kill -9 则什么都不留）。
# 落点是 STATE_DIR（存储）：开机自启、重装模块都不丢，只有 kill -9 才会丢这一轮新学的。
# 旧实现一律 kill -9，等于每次重启都把「哪条 IP 用哪套分片参数」全丢掉，
# 开机后头几枪又得逐条现场试参（静默丢包等超时），就是那两次 502。
# 顺序：TERM → 等最多 3s → 仍在才 KILL。
if [ -f "$PIDFILE" ]; then
  _op=$(cat "$PIDFILE" 2>/dev/null)
  [ -n "$_op" ] && kill -TERM "$_op" 2>/dev/null
  rm -f "$PIDFILE"
fi
# 与停机入口同一件事：唯一实现收在 lib/proc.sh 的 ciadpi_stop（TERM → 等 3s → KILL）。
ciadpi_stop

# 启动透明代理
rm -f "${STATE_DIR:-/data/adb/github-sni-bypass}"/pb.* 2>/dev/null || true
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
  # 摘干净死端口规则，待哨兵下一轮重建主路径（不回纯直连）。
  [ -f "$MODDIR/lib/fallback.sh" ] && sh "$MODDIR/lib/fallback.sh" drop >/dev/null 2>&1
  exit 1
fi
log "ciadpi started pid=$(cat "$PIDFILE" 2>/dev/null) args=$ARGS"
[ "$STAGE_LOG" = "1" ] && stg boot $(( $(_svc_now) - _t_ci )) "ciadpi 启动"
echo proxy > /data/adb/github-sni-bypass/fb 2>/dev/null

# 反代要在 ciadpi 之后起：它自己的出站也走 ciadpi 的分片链路。
_t_gh=$(_svc_now)
# 根因（v5.8.6）：ghrp 是 443 的唯一监听者，它没起来时重定向规则若留在原地，
# 报文会被 REDIRECT 到一个无人监听的端口，表现为「整页打不开」而不是「直连不通」。
# 旧写法这里只调 ghrp_start、不看返回值，失败时规则继续留着 —— 现场实测就是黑洞。
# 现在失败即摘掉 443 接管（与 ciadpi 起不来时同一口径），并让 service.sh 以非零退出。
if ! ghrp_start; then
  log "ERROR 反代未起来：摘掉 443 接管，避免报文被重定向到无人监听的端口"
  [ -f "$MODDIR/lib/fallback.sh" ] && sh "$MODDIR/lib/fallback.sh" drop >/dev/null 2>&1
  exit 1
fi
[ "$STAGE_LOG" = "1" ] && stg boot $(( $(_svc_now) - _t_gh )) "反代启动"

# hosts 接管提到三族规则对账之前（v5.8.6 修）。
# 受管域一旦指到 127.0.0.1:443，请求就进反代了，和 443 REDIRECT 规则无关；
# 而 iptables 三族对账（force）在本机要 10–14s。旧顺序把 hosts 排在它后面，
# 开机后这段窗口里 GitHub 域名仍按系统 DNS（污染地址）直连 —— 用户看到的就是
# 「开机很久才能上 GitHub」。2026-12-20 实测：模块启动到 hosts 落地 14s，其中约 11s
# 在等规则对账；提到前面后约 2s。
# ghrp 出站是 uid 2000（见本文件 L50），不是 root。它能出网靠两件事：
#   ① 第二条 `! -d 127.0.0.0/8 + --uid-owner 2000 + dport 443 → 1081`，把它拨 GitHub 的包
#      交给 ciadpi 做 TLS 分片；
#   ② 所有 dyn / 静态覆盖规则都必须显式 `-m owner ! --uid-owner 2000` 把它排除，否则
#      第 ① 步刚送出去的包会被覆盖规则改写成「ghrp 拨 127.0.0.1:443」——自环，整站 502。
#      2026-12-21 定位的故障就是这条排除从 v4.3.4 起漏了、v5.7.1 接管 443 后放大成自环。
# 这两件事都与 hosts 落地先后无关，故先挂 hosts 不会把出站绕回自己。
if [ -f "$MODDIR/lib/resolve.sh" ]; then
  . "$MODDIR/lib/resolve.sh"
  ( sh "$MODDIR/lib/resolve.sh" sync boot ) >> "$LOG" 2>&1 &
fi

# 启动预热同样提到前面（v5.8.6）。ciadpi 的 -A 结果按 IP 缓存（-u 3600），冷启动是空的：
# 用户第一次访问某个目标 IP 时 ciadpi 才现场试参，静默丢弃要等满 -T 秒，表现为「点开先转半天」。
# 预热只发请求、不改规则（su 2000 curl 走 127.0.0.1:443 回环），不依赖 iptables 就位；
# 旧顺序把它排在 svc.end 之后（本机 22–29s），开机后头几十秒的点击全是冷的。
if [ "${ST_WARMUP:-1}" = "1" ] && [ -z "$GHSNI_NO_SENTINEL" ]; then
  nohup sh "$MODDIR/lib/warmup.sh" </dev/null >>"$LOG" 2>&1 &
fi

# 系统证书库已在选主门之前装配（见文件上部「选主之前先装配」），此处不再重复调用。
# 火狐同样走证书这条路（不是 v5.9.x 那个 1082 透传口方案，那套已废弃）：
# Gecko 读系统/用户库里的第三方根，由 lib/fftrust.sh 的 ff_trust 落地——
# 用户库双份 + Fenix 开关 + user.js 强制层，并把 user.js 打上不可变位锁死。
# 开关一旦写入就关不掉：UI 点成关、退出回写、rm 都被内核拒写。

# 重建 iptables 规则（幂等）
# v3.6.7：三族规则（nat 443 / QUIC / MSS）整体搬进 lib/cover.sh 的唯一实现对账，
# 这里只负责「uid0 例外同步 → 交对对账」。原来的「先清光全部 443 规则再重建」
# 也一起去掉了：对账只补缺、只删失效，启动期间不会出现 443 全裸的窗口。
[ -f "$MODDIR/lib/probe.sh" ] && . "$MODDIR/lib/probe.sh"
_t_ru=$(_svc_now)
ipt_uid0_sync \
  || log "WARN uid 0 例外规则同步失败（iptables 权限或表被锁定）"
# 外模块跳转压在我们规则之上时只报，不去挪别人的规则（§31）：移动别人的 iptables 条目
# 属于干扰别的模块，而且实测对方每轮都会再插回来，挪了也只是空转。

if type cover_rules_sync >/dev/null 2>&1; then
  cover_rules_sync force; _crs_rc=$?
  [ "$_crs_rc" -ne 0 ] && log "WARN 443 规则未对齐(rc=$_crs_rc)：1=插入未补齐，已跳过清理保留旧规则 2=清理后低于期望"
  type ghrp_out_sync >/dev/null 2>&1 && ghrp_out_sync
  log "iptables: $(cover_rules_status 2>/dev/null)（插在 uid0 放行之后）"
  [ "$STAGE_LOG" = "1" ] && stg boot $(( $(_svc_now) - _t_ru )) "规则对账"
else
  log "ERROR lib/cover.sh 未载入，规则无法对账"
fi

# 解析落地复核：本机系统 DNS 对 github.com 返回被污染地址，靠 IP 规则救不了。
# 主接管已在 ghrp 起来时并行跑（见上文「hosts 接管提到三族规则对账之前」），这里只复核一次：
# 规则对账耗时期间若它掉线或没落地，就地补一轮；已落地则 rs_mounted 直接返回，零开销。
if [ -f "$MODDIR/lib/resolve.sh" ]; then
  . "$MODDIR/lib/resolve.sh"
  if ! rs_mounted; then
    ( sh "$MODDIR/lib/resolve.sh" sync boot ) >> "$LOG" 2>&1 &
  fi
fi

# v1.4.3：补上不在 GH_COVER 的 GitHub IP（/32 动态规则）
if [ -f "$MODDIR/lib/hosts-conf.sh" ]; then
  . "$MODDIR/lib/hosts-conf.sh"
  dyn_apply
  log "iptables: 动态 /32 规则 $(cat /data/adb/github-sni-bypass/dyn 2>/dev/null | wc -l) 条"
  # v3.4.4：清孤儿——旧格式（无 comment）遗留、状态文件里又不认识的 /32 443 规则。
  # 重启/异常中断时 kernel 规则会跨进程存活，旧逻辑只按 DYNSTATE 删，孤儿会一直堆（实测 33 条 vs 应有 24 条）。
  _keep=$(printf '%s\n' $GH_COVER; cat /data/adb/github-sni-bypass/dyn 2>/dev/null)
  # v3.5.1：GH_COVER 是多行字符串，必须单行化再给 awk（裸换行会让 awk 报 newline in string，
  # 归属判定恒假 → 落在云端网段里的动态 /32 被误当孤儿删掉）
  _cfl=$(cidr_flat 2>/dev/null || printf '%s\n' $GH_COVER | tr '\n' ' ')
  iptables -t nat -S OUTPUT 2>/dev/null | grep -- '--dport 443' | grep -v -- '--comment ghsni-dyn' | while read -r _ol; do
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
  for _ip in $(cat /data/adb/github-sni-bypass/dyn 2>/dev/null); do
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
  cover_rules_sync force; _crs_rc=$?
  [ "$_crs_rc" -ne 0 ] && log "WARN 443 规则未对齐(rc=$_crs_rc)：1=插入未补齐，已跳过清理保留旧规则 2=清理后低于期望"
  type ghrp_out_sync >/dev/null 2>&1 && ghrp_out_sync
  log "iptables: 动态项并入后 $(cover_rules_status 2>/dev/null)"
fi

# 启动哨兵；GHSNI_NO_SENTINEL 由哨兵自己重跑 service.sh 时设置，避免递归拉起
# v3.2.6：拉起前先按「本模块路径」清掉还活着的旧哨兵，保证全局只有一个实例。
# 原来只是 `sh sentinel.sh &`：重启脚本、热加载、手工 sh service.sh 叠加时，
# 旧实例仍在跑，新实例又被拉起，实测同刻有两个（pid 2588 与 6671），
# 表现为 pidfile 与实际不符、日志双写、两套判定并发改规则。
# 只认 /data/adb/modules/github-sni-bypass/lib/sentinel.sh 这一个路径，
# 不动隔壁 agh-coexist 的同名脚本。
if [ -z "$GHSNI_NO_SENTINEL" ]; then
  _old=$(ps -A -o PID,ARGS 2>/dev/null | grep -E "$MODDIR/[^ ]*sentinel\.sh" | grep -v grep | awk -v me="$$" '$1 != me {print $1}')
  if [ -n "$_old" ]; then
    for _p in $_old; do kill -9 "$_p" 2>/dev/null; done
    log "清理重复哨兵：$(echo $_old | tr '\n' ' ')"
    sleep 1
  fi
  sh "$MODDIR/lib/sentinel.sh" >> "$LOG" 2>&1 &
  log "sentinel spawned"
fi

# 启动预热已在 hosts 接管处提前拉起（见上文「启动预热同样提到前面」），此处不再重复。
# 网络预热（v5.9.6）：只跑一次、不常驻。先只读 wifi_on / mobile_data，
# 本来就是开才重申一次 enable，网络一就绪立刻预热主页与资源。
( sh "$MODDIR/lib/netwarm.sh" >> "$LOG" 2>&1 & ) 2>/dev/null
[ "$STAGE_LOG" = "1" ] && stg boot $(( $(_svc_now) - _SVC_BOOT0 )) "启动全程（到 svc.end）"
date +%s > "$RUNDIR/svc.end" 2>/dev/null
