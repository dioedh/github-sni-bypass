#!/system/bin/sh
# ---------------------------------------------------------------------------
# boot-completed：系统完全开机后才执行（sys.boot_completed=1）。
# 适合：需要系统就绪才能做的事，比如启动需要框架/网络的程序、
#       注册任务、拉起 UI。
#
# 注意：文件名必须是 boot-completed.sh。
#   - KernelSU：MMT 会把它装到 boot-completed.d，由 KSU 原生调度。
#   - Magisk：没有这个机制，MMT 会把它转到 service.d，并【自动】在外面
#     包一层 "等 sys.boot_completed=1 再 sleep 3" 的逻辑。
#   所以这里不要自己再写等待开机完成的循环，会变成等两次。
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
# 注意 Magisk 分支下本脚本会被 MMT 转到 /data/adb/service.d/，那时 MODDIR
# 指向 service.d，只能靠 MODID 认身份——所以 MODID 那条分支才是主路径。
_ID=''
if [ -n "$MODID" ]; then
  _ID=$MODID
else
  case "$MODDIR" in
    /data/adb/modules/*) _ID=${MODDIR#/data/adb/modules/} ;;
  esac
fi
# 只认合法 id：小写字母开头，只含 a-z0-9._-。取不到或不合规就整段跳过。
case "$_ID" in
  ''|[!a-z]*|*[!a-z0-9._-]*) _ID='' ;;
esac
_RUN=/data/adb/$_ID/run
[ -n "$_ID" ] && mkdir -p "$_RUN" 2>/dev/null
# 打点不写时钟时间：首字段 boot_id（每次重启都换），第二字段开机秒数（/proc/uptime）。
_BOOT=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
_UP=$(cut -d. -f1 /proc/uptime 2>/dev/null)
[ -n "$_ID" ] && echo "$_BOOT $_UP" > "$_RUN/boot.start" 2>/dev/null
# ---- 打点结束 ----

# 你的逻辑写在下面。默认什么都不做。

# ---- 接管：重定向规则不在这里装 ----
# 整链由引擎自己装（src/ghfast/redirect_watch.go）：启动建一次 → 内核网络事件
# （链路 / IPv4 地址 / IPv4 路由变化）驱动重建 → 规则为空时 30 秒补一次。
# 这里曾经也装一次，与引擎那一路并发 -F/-A，同一批地址各加一遍（35 条变 70 条，实测），
# 而且只给一次机会：开机那一刻没网就装 0 条、当天再不会重建。安装点只留引擎一处。

# ---- 自检链：模块自己跑一遍检测，结论落 run/selfcheck.txt（§38）----
# 只在这里拉一次：Magisk 下由 service.sh 等开机完成后调本脚本，KSU / APatch 走原生
# boot-completed.d，两条路都经过这里。selfcheck.sh 自己按 boot_id 去重，重拉不会跑两遍。
# 放后台：自检再慢也不挡开机完成，更不挡模块业务；执行者只读结论，不代跑。
if [ -f "$MODDIR/selfcheck.sh" ]; then
  sh "$MODDIR/selfcheck.sh" >/dev/null 2>&1 &
fi
# ---- 自检链结束 ----

# ---- 动态检测：退出打点（整段可删）----
# $? 是上面最后一条命令的退出码。默认模板里上面没有业务命令，
# 记到的其实是打点自身的结果；把逻辑写进来之后它才代表你的退出码。
_rc=$?
_UP=$(cut -d. -f1 /proc/uptime 2>/dev/null)
[ -n "$_ID" ] && echo "$_BOOT $_UP $_rc" > "$_RUN/boot.end" 2>/dev/null
# ---- 打点结束 ----
