##########################################################################################
#
# MMT Extended Config Script
#
##########################################################################################

##########################################################################################
# Config Flags
##########################################################################################

# Uncomment and change 'MINAPI' and 'MAXAPI' to the minimum and maximum android version for your mod
# Uncomment DYNLIB if you want libs installed to vendor for oreo+ and system for anything older
# Uncomment PARTOVER if you have a workaround in place for extra partitions in regular magisk install (can mount them yourself - you will need to do this each boot as well). If unsure, keep commented
# Uncomment PARTITIONS and list additional partitions you will be modifying (other than system and vendor), for example: PARTITIONS="/odm /product /system_ext"
#MINAPI=21
#MAXAPI=25
#DYNLIB=true
#PARTOVER=true
#PARTITIONS=""

##########################################################################################
# Replace list
##########################################################################################

# List all directories you want to directly replace in the system
# Check the documentations for more info why you would need this

# Construct your list in the following format
# This is an example
REPLACE_EXAMPLE="
/system/app/Youtube
/system/priv-app/SystemUI
/system/priv-app/Settings
/system/framework
"

# Construct your own list here
REPLACE="
"

##########################################################################################
# Permissions
##########################################################################################

set_permissions() {
  # 设备侧唯一可执行文件：反代引擎。其余都是 sh，安装器统一给 0755。
  set_perm $MODPATH/bin/ghfast 0 0 0755
  set_perm_recursive $MODPATH/bin 0 0 0755 0755
  set_perm_recursive $MODPATH/conf 0 0 0755 0755
  set_perm_recursive $MODPATH/lib 0 0 0755 0755

  # Note that all files/folders in magisk module directory have the $MODPATH prefix - keep this prefix on all of your files/folders
  # Some examples:

  # For directories (includes files in them):
  # set_perm_recursive  <dirname>                <owner> <group> <dirpermission> <filepermission> <contexts> (default: u:object_r:system_file:s0)

  # set_perm_recursive $MODPATH/system/lib 0 0 0755 0755
  # set_perm_recursive $MODPATH/system/vendor/lib/soundfx 0 0 0755 0755

  # For files (not in directories taken care of above)
  # set_perm  <filename>                         <owner> <group> <permission> <contexts> (default: u:object_r:system_file:s0)

  # set_perm $MODPATH/system/lib/libart.so 0 0 0755
  # set_perm /data/local/tmp/file.txt 0 0 755
}

##########################################################################################
# 覆盖安装：清掉上一版本留在模块目录之外的脚本
##########################################################################################

# 模块目录 /data/adb/modules/<id> 升级时整体替换，里面的文件不用管。
# 会脱离模块目录的只有 KernelSU / APatch 那条路：安装器把 boot-completed.sh 复制成
# /data/adb/boot-completed.d/<id>-boot-completed.sh 并从模块目录删掉（Magisk 侧不搬，
# 留在模块目录由 service.sh 在开机完成后拉起）。旧版还在 /data/adb/service.d 里留过副本。
# 这些都在模块目录之外，升级和卸载都带不走——新版若不再提供，旧文件会一直留着，
# 而且每次开机仍被拉起，指向的却是已经被替换过的模块目录。
# uninstall 的兜底脚本也落在同一处（<id>-uninstall.sh），一并清掉重建。
#
# MODID 由安装器在此刻注入，为空则整段跳过，不会误删别人的脚本。

if [ -n "$MODID" ]; then
  rm -f "/data/adb/service.d/$MODID-boot-completed.sh" 2>/dev/null
  rm -f "/data/adb/boot-completed.d/$MODID-boot-completed.sh" 2>/dev/null
  rm -f "/data/adb/service.d/$MODID-uninstall.sh" 2>/dev/null
fi

##########################################################################################
# MMT Extended Logic - Don't modify anything after this
##########################################################################################

SKIPUNZIP=1
unzip -qjo "$ZIPFILE" 'common/functions.sh' -d $TMPDIR >&2
. $TMPDIR/functions.sh
