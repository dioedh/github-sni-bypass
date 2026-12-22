#!/system/bin/sh
# lib/env.sh —— 所有入口脚本的唯一引导点
#
# 重构前每个脚本各写一遍 MODDIR 探测 + config 载入，口径已经漂移过。
# 现在只留这一处。
# 载入顺序固定：路径 → 配置 → 探测层 → 规则层 → 自更新层。
#
# v3.6.7 调整顺序的原因：meta_load 会刷新云端网段，刷新后必须当场把规则对上
# （否则新网段既不接管 443 也不做 MSS）。对账函数在 lib/cover.sh，
# 所以 cover.sh 必须在 meta.sh 之前载入；cover.sh 又依赖 probe.sh 的锚点。

if [ -z "$MODDIR" ]; then
  # 绝对化：用相对路径启动（cd 到模块目录后 sh ./service.sh）时 "${0%/*}" 是 "."，
  # 会让「按模块路径找进程」这类判断全部失效——实测哨兵被数成 0 个、重复实例清不掉。
  MODDIR=$(cd "${0%/*}" 2>/dev/null && pwd)
fi
[ -f "$MODDIR/module.prop" ] || MODDIR=/data/adb/modules/github-sni-bypass

[ -f "$MODDIR/conf/config.conf" ] && . "$MODDIR/conf/config.conf"

# 状态层（最底层）：运行期状态唯一目录 + 死垃圾回收。
# 状态目录的建目录与 0711 权限只在这里做一次，后面任何脚本读状态之前它一定已就位。
[ -f "$MODDIR/lib/state.sh" ] && . "$MODDIR/lib/state.sh" && state_init

# 探测层与规则层都只定义函数、不执行动作，先载入不会产生副作用
[ -f "$MODDIR/lib/ratelimit.sh" ] && . "$MODDIR/lib/ratelimit.sh"
[ -f "$MODDIR/lib/probe.sh" ] && . "$MODDIR/lib/probe.sh"
[ -f "$MODDIR/lib/cover.sh" ] && . "$MODDIR/lib/cover.sh"
[ -f "$MODDIR/lib/hint.sh" ] && . "$MODDIR/lib/hint.sh"
[ -f "$MODDIR/lib/ghrp.sh" ] && . "$MODDIR/lib/ghrp.sh"

# 自更新层：算出 GH_COVER / GH_META_SRC / GH_META_AGE，并在覆盖变化时对账规则
[ -f "$MODDIR/lib/meta.sh" ] && . "$MODDIR/lib/meta.sh" && meta_load

# 纯净度门：依赖上面 meta 算出的 GH_COVER / GH_V6_COVER 作权威段集
[ -f "$MODDIR/lib/purity.sh" ] && . "$MODDIR/lib/purity.sh"

# 火狐信任层：用户库登记 + 巡检 + shared_prefs 与 Gecko 开关。只定义函数，载入无副作用。
# 必须挂在这里：service.sh（开机）与 sentinel.sh（周期巡检）都要用 ff_trust，
# 各入口自己 . 一遍就会出现两处定义漂移。
[ -f "$MODDIR/lib/fftrust.sh" ] && . "$MODDIR/lib/fftrust.sh"

# 系统"证书监控"通知自动收起：service.sh 开机收一次，sentinel.sh 按周期再收
# （通知会在重启/证书变动后重新出现，且 snooze 有期限）。只定义函数，载入无副作用。
[ -f "$MODDIR/lib/notify.sh" ] && . "$MODDIR/lib/notify.sh"

# 证书库装配：只定义函数与路径变量，载入无副作用。
# service.sh 开机调 ca_install_all；装配只在 init 命名空间做一次，
# 此后新起的进程自然继承，**不再**在运行期去改任何已运行进程的命名空间
# （旧版 ca_heal_ns 会逐个 nsenter 改别人的挂载，微信掉登录就是被它波及的）。
[ -f "$MODDIR/lib/cacert.sh" ] && . "$MODDIR/lib/cacert.sh"

export MODDIR
# 段集必须导出：cover.sh 的清理段在 `iptables -S | while read` 的管道子 shell 里判断归属，
# 未导出时子 shell 读到空集，会把链上所有规则当成「不在覆盖内」删除（实测 169→36）。
export GH_COVER GH_V6_COVER