#!/system/bin/sh
# 开机把 PIN_LIST 的钉定装上，只走 hosts（v1.3.4）
# 不写 AdGuardHome、不依赖任何其他模块：AGH 装没装、开没开都跟这里无关。
MODDIR=${0%/*}
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
[ -f "$MODDIR/hosts-conf.sh" ] && . "$MODDIR/hosts-conf.sh"

write_hosts
rc=$?

# 自检：挂上了 + 标签对，两个条件都满足才算生效
if [ "$HOSTS_PIN" = "0" ]; then
  echo "$(date '+%F %T') [dns] HOSTS_PIN=0，本次不写 hosts"
  exit 0
fi
if mount 2>/dev/null | grep -q " /system/etc/hosts "; then
  lab=$(ls -lZ /system/etc/hosts 2>/dev/null | awk '{print $5}')
  case "$lab" in
    *system_file*) echo "$(date '+%F %T') [dns] 生效：$(wc -l <"$STATE") 条钉定已挂到 /system/etc/hosts（$lab）" ;;
    *) echo "$(date '+%F %T') [dns] 警告：已挂载但标签是 $lab，系统会忽略这个 hosts（chcon 失败？）" ;;
  esac
  exit 0
fi
echo "$(date '+%F %T') [dns] 失败：hosts 未挂上（rc=$rc）"
exit 1
