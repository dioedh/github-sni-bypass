#!/system/bin/sh
# ---------------------------------------------------------------------------
# post-fs-data：开机最早期，data 已挂载、zygote 还没起。
# 适合：挂载/替换系统文件、resetprop、准备目录。
#
# 注意：这个阶段是【阻塞】的，Magisk 给的上限约 10 秒。
#       在这里 sleep、等网络、跑重活，会直接拖慢开机甚至被强杀。
#       要等开机完成请用 boot-completed.sh，要常驻请用 service.sh。
#
# MMT 安装时会自动注入 MODPATH / MODDIR / MODID，下面的兜底只在
# 原生 Magisk 模式（没有 common/functions.sh）下才真正生效。
# ---------------------------------------------------------------------------
: "${MODDIR:=${0%/*}}"
: "${MODPATH:=$MODDIR}"

# 权限由进程 umask 决定，不靠调用方的默认值（adb/su 侧常见 000：mkdir 建 777、>> 建 666）
umask 022

# ---- 动态检测：进入打点（整段可删，删掉不影响模块运行）----
# tools/verify.ps1 靠这里判断"这一段到底跑没跑"：
#   run/ 下没有任何 pfd.* 文件  -> 这一段从未执行（没重启 / 被禁用 / 没装上）
#   有 pfd.start 没有 pfd.end   -> 脚本中途退出，或被 10 秒上限强杀
# 打点写在模块自己的数据目录 /data/adb/<id>/run，不写模块目录：
# 模块目录升级时整体替换，写里面会丢；那里只放代码。
# 两次 echo 是纯重定向，微秒级，不占这个阶段的 10 秒预算。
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
# MODDIR 会算出 "post-fs-data.sh"，从别处执行会算出 "tmp"，不拦就会在
# /data/adb 下建出清不掉的垃圾目录。
case "$_ID" in
  ''|[!a-z]*|*[!a-z0-9._-]*) _ID='' ;;
esac
_RUN=/data/adb/$_ID/run
[ -n "$_ID" ] && mkdir -p "$_RUN" 2>/dev/null
# 打点不写时钟时间：post-fs-data 阶段系统时钟还没和网络 / RTC 对齐，date +%s 会落一个
# 1971 年的脏值，verify 拿它跟"本次开机时刻"比就永远判成没跑过（真跑过也看不见）。
# 首字段写 boot_id（每次重启都换），第二字段写开机秒数（/proc/uptime，不受时钟摆布）。
_BOOT=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
_UP=$(cut -d. -f1 /proc/uptime 2>/dev/null)
[ -n "$_ID" ] && echo "$_BOOT $_UP" > "$_RUN/pfd.start" 2>/dev/null
# ---- 打点结束 ----

# ---- 业务：撤掉旧的 hosts 钉定 + 系统证书库装配 ----
# 接管方式已改为 iptables 精确重定向（lib/redirect.sh），系统 hosts 必须保持干净：
# 上一版把受管域 bind 挂到回环，别人模块读 hosts 会拿到回环地址，必须在这里撤掉。
# 证书挂载照旧，保证第一批应用起来时信任链已经就位。
if [ -n "$_ID" ]; then
  STATE=/data/adb/$_ID
  export STATE
  # 证书挂载是旧模块 上一代版本 原样搬入的实现，它按旧口径从 conf/config.conf 取 GHRP_ENABLE，
  # 这里照旧模块的调用方式先载入配置（缺文件时 cacert.sh 默认 0=跳过并写日志）。
  [ -f "$MODDIR/conf/config.conf" ] && . "$MODDIR/conf/config.conf"
  if [ -f "$MODDIR/lib/hosts.sh" ]; then
    . "$MODDIR/lib/hosts.sh"
    hosts_restore
  fi
  if [ -f "$MODDIR/lib/cacert.sh" ]; then
    . "$MODDIR/lib/cacert.sh"
    ca_install_all
    # 装配成功后把用户库里的 CA 登记为「已确认」，压掉系统那条「证书被第三方监控」通知。
    [ -f "$MODDIR/lib/certack.sh" ] && . "$MODDIR/lib/certack.sh" && certack_apply
  fi
  # ---- 提前拉起：DNS（5353）＋ 反代引擎 ----
  # Magisk 的 service.sh 实测到开机 8s 才被拉起，这里 3s 就能把两件都架起来，
  # 网络一通就能用；两条函数都是 setsid 后台起、不等任何就绪状态，不会拖住
  # post-fs-data（阻塞阶段，必须尽快返回）。service.sh 那边只做幂等补位。
  if [ -f "$MODDIR/lib/early.sh" ]; then
    . "$MODDIR/lib/early.sh"
    _early_dns
    _early_engine
  fi
  # ---- AdGuardHome 共存：抢在它启动之前把上游写好 ----
  # 它的 service.sh 在 late_start 才起（实测开机 8s），这里 3-4s 就把 YAML 写好：
  # 它启动时读到的就是「6 个基域 -> 本模块 15353」，于是本轮开机即生效——
  # 不需要去读它的随机端口、不需要 kill 它、也不需要重启它的进程（§31 别人的模块只读
  # 指的是不替对方做运维动作；写这一处域名限定上游是用户明确定下的共存机制）。
  # 本模块 15353 没在听就绝不写：把 GitHub 指到没人应答的端口比不写糟得多。
  # AGH_SELF_WAIT 给短上限：这里是阻塞阶段，不能久等（引擎刚起，正常一次 netstat 就命中）。
  if [ -f "$MODDIR/lib/agh.sh" ]; then
    AGH_SELF_WAIT=10
    export AGH_SELF_WAIT
    . "$MODDIR/lib/agh.sh"
    agh_upstream_inject
  fi
fi
# ---- 业务结束 ----

# ---- 动态检测：退出打点（整段可删）----
# 如果上面用了 exec（进程替换），这行不会执行，verify 会报"未正常结束"，属预期。
# 想让 exec 也被正确识别，把 exec 换成 命令 & 即可。
# $? 是上面最后一条命令的退出码。默认模板里上面没有业务命令，
# 记到的其实是打点自身的结果；把逻辑写进来之后它才代表你的退出码。
_rc=$?
_UP=$(cut -d. -f1 /proc/uptime 2>/dev/null)
[ -n "$_ID" ] && echo "$_BOOT $_UP $_rc" > "$_RUN/pfd.end" 2>/dev/null
# ---- 打点结束 ----
