# ---------------------------------------------------------------------------
# 模块目录之外的脚本：Magisk 侧 boot-completed.sh 会被装成
# /data/adb/service.d/<id>-boot-completed.sh，uninstall 兜底脚本也在同一目录。
# 它们不随模块目录删除，这里按 id 精确回收，避免卸载后仍被开机拉起。
# 下面按模块目录名取 id，取不到就跳过。
# ---------------------------------------------------------------------------
# Magisk 正常卸载会带 MODPATH；原生模式或异常环境里它为空，退回脚本所在目录。
# 不兜底的话 _modid 取空，整段删除被跳过，卸载后 /data/adb/<id>/ 会留一堆残留。
: "${MODPATH:=${0%/*}}"
_modid=${MODPATH##*/}

# 保留名护栏：取空、取到 . / .. 、带路径分隔符，或取到系统目录名时一律跳过，
# 避免 rm -rf /data/adb/ 或 rm -rf /data 这种灾难。
case "$_modid" in
    ""|.|..|*/*|modules|modules_update|service.d|lspd|adb|mh|bin|magisk) _modid='' ;;
esac

[ -n "$_modid" ] && rm -f "/data/adb/service.d/$_modid-boot-completed.sh" "/data/adb/service.d/$_modid-uninstall.sh" 2>/dev/null

# 先卸挂载，再删数据目录：hosts 与证书库都是 bind 到系统路径上的，
# 直接删源目录会留下指向 //deleted 的空挂载，系统信任库会读成 0 张。
# 判据按「源路径属于本模块数据目录 /adb/<id>/」认，不按二进制名认：
# 证书库源是 /adb/<id>/ca/store，hosts 源是 /adb/<id>/hosts，都不含 ghfast。
# 历史缺陷：早先写成 *ghfast*，于是三条挂载一条都没卸，紧接着删数据目录，
# 三个挂载点全变 //deleted，全机信任库归零（实测 2026-12-29）。
_unmounted_ok=1
for _t in /system/etc/hosts /system/etc/security/cacerts /apex/com.android.conscrypt/cacerts; do
  _src=$(awk -v p="$_t" '$5==p {print $4; exit}' /proc/self/mountinfo 2>/dev/null)
  [ -n "$_src" ] || continue
  case "$_src" in
    *"/adb/$_modid/"*) nsenter -t 1 -m -- umount "$_t" 2>/dev/null || umount "$_t" 2>/dev/null ;;
  esac
  # 复核：还挂在上面就绝不删数据目录，宁可留残留也不能把系统库弄成空挂载。
  _src=$(awk -v p="$_t" '$5==p {print $4; exit}' /proc/self/mountinfo 2>/dev/null)
  [ -n "$_src" ] && _unmounted_ok=0
done

# 先把 AdGuardHome 的上游还原（装过它上游就必须收回）：
# 不回滚的话卸载后 GitHub 域仍被指到 127.0.0.1:15353，模块已不存在，GitHub 会解析不到。
# 必须在停引擎之前做：回滚里要重启 AdGuardHome 让它读回原配置，那时引擎还在也不影响。
if [ -n "$_modid" ] && [ -f "$MODPATH/lib/agh.sh" ]; then
  : "${MODDIR:=$MODPATH}"
  STATE="/data/adb/$_modid"
  export STATE
  . "$MODDIR/lib/agh.sh"
  agh_upstream_rollback
fi

# 先撤重定向规则，再停进程：规则还挂在 OUTPUT 上而引擎已经被杀，
# GitHub 的 443 会全部变成连接被拒，比不接管更糟。
if [ -n "$_modid" ] && [ -f "$MODPATH/lib/redirect.sh" ]; then
  : "${MODDIR:=$MODPATH}"
  STATE="/data/adb/$_modid"
  export STATE
  . "$MODDIR/lib/redirect.sh"
  redirect_clear
fi

# 停掉常驻守护与反代进程（只认本模块路径，不误杀别人的进程）
for _p in $(pgrep -f "/data/adb/modules/$_modid/bin/ghfast" 2>/dev/null); do
  kill "$_p" 2>/dev/null
done

# certack 在 /data/local/tmp 落过 XML/ABX 中间文件，卸载一并清掉
rm -f /data/local/tmp/certack.*.xml /data/local/tmp/certack.*.abx 2>/dev/null

# 火狐层登记进 Conscrypt 用户库的那张 CA 是本模块放的，卸载一并收回（§32 卸载对称）。
# 只删与 ca.der 内容完全相同的文件，用户自己装的其它证书一律不动。
if [ -n "$_modid" ] && [ -f "/data/adb/$_modid/ca/ca.der" ]; then
  _ca_md5=$(md5sum "/data/adb/$_modid/ca/ca.der" 2>/dev/null | cut -d' ' -f1)
  if [ -n "$_ca_md5" ]; then
    for _ud in /data/misc/keychain/cacerts-added /data/misc/user/0/cacerts-added; do
      [ -d "$_ud" ] || continue
      for _uf in "$_ud"/*; do
        [ -f "$_uf" ] || continue
        [ "$(md5sum "$_uf" 2>/dev/null | cut -d' ' -f1)" = "$_ca_md5" ] && rm -f "$_uf" 2>/dev/null
      done
    done
  fi
fi

# 数据目录：模块所有运行期产物（打点、日志、缓存、CA）都在 /data/adb/<id>/，
# 卸载时整目录删掉，模块目录之外不留任何东西。
# 前提是上面三条挂载确实都卸干净了，否则保留数据目录（残留比全机信任库归零安全）。
if [ "$_unmounted_ok" = "1" ]; then
  [ -n "$_modid" ] && rm -rf "/data/adb/$_modid" 2>/dev/null
else
  echo "$(date '+%F %T') WARN 仍有挂载指向 /data/adb/$_modid，保留数据目录不删" >> "/data/adb/$_modid/uninstall.log" 2>/dev/null
fi

# Don't modify anything after this
if [ -f $INFO ]; then
  while read LINE; do
    if [ "$(echo -n $LINE | tail -c 1)" = "~" ]; then
      continue
    elif [ -f "$LINE~" ]; then
      mv -f $LINE~ $LINE
    else
      rm -f $LINE
      while true; do
        LINE=$(dirname $LINE)
        [ "$(ls -A $LINE 2>/dev/null)" ] && break 1 || rm -rf $LINE
      done
    fi
  done < $INFO
  rm -f $INFO
fi
