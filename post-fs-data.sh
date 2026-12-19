#!/system/bin/sh
# post-fs-data：开机最早期，赶在 zygote 之前把本地 CA 挂进系统信任区。
# 只做「打点 + 调用装配」；装配实现唯一在 lib/cacert.sh，运行期由 service.sh 复用同一份。
# 上限约 10 秒，超时会被强杀，所以这里不探测、不联网。

# 取法只有一条：MMT 注入的 MODDIR 优先，没注入才 cd+pwd 求绝对路径。
# 不能用 MODDIR=${0%/*} / MODDIR:=${0%/*}：相对启动（cd 到模块目录后 sh ./post-fs-data.sh）时
# "${0%/*}" 是 "."，既把下面的判据全变成相对路径，也会把「非空才求绝对路径」短路掉。
[ -n "$MODDIR" ] || MODDIR=$(cd "${0%/*}" 2>/dev/null && pwd)
[ -f "$MODDIR/module.prop" ] || MODDIR=/data/adb/modules/github-sni-bypass
# 权限由进程 umask 决定，不靠调用方的默认值（adb/su 侧常见 000：mkdir 建 777、>> 建 666）
umask 022
STATE=/data/adb/github-sni-bypass
# 打点必须落在 /data/adb/<id>/run（骨架 tools\verify.ps1 只认这个路径），
# 状态目录仍是 /data/adb/github-sni-bypass，两者分开。
RUN=/data/adb/github-sni-bypass/run
mkdir -p "$RUN" 2>/dev/null
date +%s > "$RUN/pfd.start" 2>/dev/null

[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"

if [ ! -f "$MODDIR/lib/cacert.sh" ]; then
  echo "$(date '+%F %T') ERROR 缺少 lib/cacert.sh，系统库未装配" >> "$STATE/ghrp-ca.log"
  date +%s > "$RUN/pfd.end" 2>/dev/null
  exit 0
fi
. "$MODDIR/lib/cacert.sh"

ca_install_all || ca_log "系统库装配未完成（原因见上方 ERROR）"

# 把用户库里的 CA 登记为"已确认"，让系统那条「已安装证书授权服务/受到不明第三方的监控」
# 通知压根不生成（依据见 lib/certack.sh 顶部注释里的 AOSP 判据）。
# 必须在这里做：zygote 之前写盘，system_server 加载登记表时就已匹配，pending 恒 0。
if [ -f "$MODDIR/lib/certack.sh" ]; then
  . "$MODDIR/lib/certack.sh"
  certack_apply || certack_log "登记未完成（不影响证书装配）"
fi

date +%s > "$RUN/pfd.end" 2>/dev/null
exit 0
