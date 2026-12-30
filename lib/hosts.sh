#!/system/bin/sh
# hosts 还原（唯一实现）：把本模块历史上写进 /system/etc/hosts 的钉定整段撤掉。
#
# 为什么只还原不再钉定：钉定会让别人模块（AdGuard 读系统 hosts）把我们写进去的
# 回环地址当成真实答案返回，两个模块在同一份 hosts 上互相污染。接管方式改为
# lib/redirect.sh 的 iptables 精确重定向后，系统 hosts 必须是干净的。
#
# 为什么要卸挂载而不是删块：上一版是 bind 挂载覆盖，卸掉挂载系统原文件即回来；
# 残留的 //deleted 空挂载会让读到的永远是那个已删除 inode，必须一并卸。
#
# 调用约定：调用方设好 MODDIR / STATE，再调 hosts_restore。
: "${STATE:=/data/adb/github-sni-bypass}"
HOSTS_TGT=/system/etc/hosts
hosts_log() { echo "$(date '+%F %T') $*" >> "$STATE/ghfast-hosts.log"; }

hosts_restore() {
  _src=$(awk -v p="$HOSTS_TGT" '$5==p {print $4; exit}' /proc/self/mountinfo 2>/dev/null)
  case "$_src" in
    *"/adb/github-sni-bypass/"*|*/deleted*)
      _old="$_src"
      nsenter -t 1 -m -- umount "$HOSTS_TGT" 2>/dev/null || umount "$HOSTS_TGT" 2>/dev/null
      _src=$(awk -v p="$HOSTS_TGT" '$5==p {print $4; exit}' /proc/self/mountinfo 2>/dev/null)
      if [ -n "$_src" ]; then
        hosts_log "ERROR 卸不掉 $HOSTS_TGT 上的挂载（源 $_src）"
        return 1
      fi
      hosts_log "$HOSTS_TGT 已还原为系统原文件（原挂载源 $_old）"
      ;;
  esac
  # 数据目录里的旧 hosts 产物不再需要，留着只会误读
  rm -f "$STATE/hosts" "$STATE/hosts.new" 2>/dev/null
  return 0
}
