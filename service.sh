#!/system/bin/sh
# ---------------------------------------------------------------------------
# service：开机后期，zygote 已启动，与系统并行运行。
# 适合：常驻守护进程、定时任务、需要长期跑的逻辑。
#
# 注意：这个脚本【不是】前台进程，Magisk 在后台执行它。
#       要常驻必须自己处理循环与退出；脚本本身返回不代表进程结束。
#       不要在里面对 UI 做操作，此时用户界面可能还没就绪。
#
# MMT 安装时会自动注入 MODPATH / MODDIR / MODID，下面的兜底只在
# 原生 Magisk 模式（没有 common/functions.sh）下才真正生效。
# ---------------------------------------------------------------------------
: "${MODDIR:=${0%/*}}"
: "${MODPATH:=$MODDIR}"

# 权限由进程 umask 决定，不靠调用方的默认值（adb/su 侧常见 000：mkdir 建 777、>> 建 666）
umask 022

# ---- 动态检测：进入打点（整段可删，删掉不影响模块运行）----
# 写在模块自己的数据目录 /data/adb/<id>/run，不写模块目录（升级会整体替换）。
# 优先用安装期注入的 MODID；没有注入（原生 Magisk 模式）才从 MODDIR 推，
# 且 MODDIR 必须确实指向 /data/adb/modules/<id>，否则视为取不到。
_ID=''
if [ -n "$MODID" ]; then
  _ID=$MODID
else
  case "$MODDIR" in
    /data/adb/modules/*) _ID=${MODDIR#/data/adb/modules/} ;;
  esac
fi
# 只认合法 id：小写字母开头，只含 a-z0-9._-。手动 `sh 脚本名` 执行时
# MODDIR 会算出 "service.sh"，从别处执行会算出 "tmp"，不拦就会在
# /data/adb 下建出清不掉的垃圾目录。
case "$_ID" in
  ''|[!a-z]*|*[!a-z0-9._-]*) _ID='' ;;
esac
_RUN=/data/adb/$_ID/run
[ -n "$_ID" ] && mkdir -p "$_RUN" 2>/dev/null
# 打点不写时钟时间：首字段 boot_id（每次重启都换），第二字段开机秒数（/proc/uptime）。
# 用时钟时间会在时钟没对齐的开机早期写下脏值，verify 拿它比"本次开机时刻"就永远判没跑过。
_BOOT=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
_UP=$(cut -d. -f1 /proc/uptime 2>/dev/null)
[ -n "$_ID" ] && echo "$_BOOT $_UP" > "$_RUN/svc.start" 2>/dev/null
# ---- 打点结束 ----

# ---- 开机完成钩子：Magisk 没有 boot-completed 通道（v26.2 起连 boot-completed.d / service.d
# / post-fs-data.d 都不再执行），所以 boot-completed.sh 留在模块目录，由这里在系统真正开机完成后拉起。
# KernelSU / APatch 走原生 boot-completed.d，那时模块目录里没有这个文件，这段自然跳过——两种管理器共用一段代码。
# 上限 300 秒只为不把死循环留在设备上：超时就退出、打点自然缺失，verify 会如实报"本次未执行"，
# 不在这里假装跑成功。
if [ -n "$_ID" ] && [ -f "$MODDIR/boot-completed.sh" ]; then
  lock=/data/adb/$_ID/run/boot.lock
  # 单实例：service.sh 被热重启重拉时，上一轮的等待进程可能还等着，抢不到锁就不重复拉，
  # 否则 boot-completed 连跑两遍、打点互相覆盖。锁目录随进程退出清掉。
  if mkdir "$lock" 2>/dev/null; then
    (
      trap 'rmdir "$lock" 2>/dev/null' EXIT INT TERM
      _i=0
      while [ "$(getprop sys.boot_completed)" != "1" ]; do
        _i=$((_i + 1))
        [ "$_i" -ge 300 ] && exit 1
        sleep 1
      done
      sleep 3
      sh "$MODDIR/boot-completed.sh"
    ) &
  fi
fi

# ---- 限流库：lib/ratelimit.sh（整段可删）----
# 目标级令牌桶：同一 host/IP 在短窗口内重复才拒绝，跨目标并行不受影响（§16）。
# 模块里没有这个库时整段跳过，不影响启动。
if [ -n "$_ID" ] && [ -f "$MODDIR/lib/ratelimit.sh" ]; then
  STATE_DIR=/data/adb/$_ID
  . "$MODDIR/lib/ratelimit.sh"
  rl_gc
fi
# ---- 业务：运行期补挂 + 守护拉起 ----
# 装完包不重启设备也要生效：hosts 与证书库各补一次（两处都是幂等的）。
# 守护：service.sh 自己就是常驻入口，目录锁保证只有一个守护；
# 二进制内部还有一层 pid 锁，双保险，第二份起不来就直接退。
if [ -n "$_ID" ]; then
  STATE=/data/adb/$_ID
  export STATE
  # 与 post-fs-data 同一口径：证书挂载实现是旧模块 上一代版本 原样搬入，配置从 conf/config.conf 取。
  [ -f "$MODDIR/conf/config.conf" ] && . "$MODDIR/conf/config.conf"
  # 443 转发模式（引擎读 GHRP_MODE）：http＝反代+连接池，relay＝字节直通回退。
  export GHRP_MODE
  # 下载域镜像（引擎读 GHRP_MIRROR_HARD / GHRP_MIRROR_STATION）：照 上一代版本 的 RS_MIRROR_HARD。
  export GHRP_MIRROR_HARD GHRP_MIRROR_STATION
  if [ -f "$MODDIR/lib/hosts.sh" ]; then
    . "$MODDIR/lib/hosts.sh"
    hosts_restore
  fi
  # ---- 接管：重定向规则由引擎自己装（src/ghfast/redirect_watch.go）----
  # 启动建一次 → 内核网络事件驱动重建 → 规则为空时 30 秒补一次。
  # 脚本侧不再扮演安装角色：以前在这里建一次导致两路并发叠规则，且开机没网就只装 0 条。
  # ---- 引擎尽早起：重定向规则一装，443 就必须有人应答 ----
  # post-fs-data 已经把域名钉到回环，如果这里先挂证书（146×2 张 + certack，几秒），
  # 这段时间 443 没人听，开机后立刻打开 GitHub 就是连接被拒。
  # 引擎只依赖 CA 目录与 conf，不依赖系统证书库挂载，所以放在 hosts 之后、证书之前，
  # 后台跑，不等它，证书挂载照旧在这个进程里做。
  _svc_lock="$_RUN/ghfast-svc.lock"
  # 跨开机残留：设备异常/正常重启时 trap 不会执行，锁目录会留在 /data/adb 里；
  # 下一开机 mkdir 直接失败，整个守护循环被跳过（实测：引擎不起、443 不监听）。
  # 判据按 boot_id：锁里记的不是本次开机，就整块清掉重建。
  _bid=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
  if [ -d "$_svc_lock" ] && [ "$(cat "$_svc_lock/boot_id" 2>/dev/null)" != "$_bid" ]; then
    rm -rf "$_svc_lock" 2>/dev/null
  fi
  _ENGINE_PID=''
  if mkdir "$_svc_lock" 2>/dev/null; then
    printf '%s\n' "$_bid" > "$_svc_lock/boot_id" 2>/dev/null
    (
      trap 'rm -rf "$_svc_lock" 2>/dev/null' EXIT INT TERM
      while :; do
        "$MODDIR/bin/ghfast" -state "$STATE" -conf "$MODDIR/conf"
        sleep 3
      done
    ) &
    _ENGINE_PID=$!
    # 引擎已在后台循环里拉起（443 先有人应答），这里不再建重定向规则。
    # 规则地址要靠逐域实测拿，而开机 2 秒时 53 还没起、-addrs 一条都测不出来，
    # 装出来的链只有 owner RETURN（2026-12-30 实测：真重启后 GitHub 全程直连）。
    # 建规则的唯一执行点是 boot-completed.sh（系统开机完成、网络就绪之后）。
  fi
  if [ -f "$MODDIR/lib/cacert.sh" ]; then
    . "$MODDIR/lib/cacert.sh"
    ca_install_all
    [ -f "$MODDIR/lib/certack.sh" ] && . "$MODDIR/lib/certack.sh" && certack_apply
  fi
  # ---- 火狐信任层：旧模块 上一代版本 lib/fftrust.sh 原样搬入 ----
  # 火狐自带根库，不认系统库新增 CA；必须把 CA 登记进 Conscrypt 用户库，
  # 并把火狐「第三方证书根」开关（Fenix prefs + Gecko user.js）置 true。
  if [ -f "$MODDIR/lib/fftrust.sh" ]; then
    log() { echo "$(date '+%F %T') $*" >> "$STATE/ghrp-ca.log"; }
    . "$MODDIR/lib/fftrust.sh"
    ff_trust
  fi
  _svc_lock="$_RUN/ghfast-svc.lock"
  # 引擎已在上面（hosts 之后、证书之前）后台拉起，这里只等它，别重复拉一份。
  [ -n "$_ENGINE_PID" ] && wait "$_ENGINE_PID"
fi
# ---- 业务结束 ----

# ---- 动态检测：退出打点（整段可删）----
# 常驻型模块（末尾 exec 守护进程、或写成死循环）不会执行到这里，
# 这是设计如此：verify 只把 svc.start 当"启动过"的证据，
# 有没有真在跑靠进程和功能探针判断，不靠这个 end。
# $? 是上面最后一条命令的退出码。默认模板里上面没有业务命令，
# 记到的其实是打点自身的结果；把逻辑写进来之后它才代表你的退出码。
_rc=$?
_UP=$(cut -d. -f1 /proc/uptime 2>/dev/null)
[ -n "$_ID" ] && echo "$_BOOT $_UP $_rc" > "$_RUN/svc.end" 2>/dev/null
# ---- 打点结束 ----
