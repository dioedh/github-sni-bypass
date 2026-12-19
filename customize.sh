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
  # WebUI 的 CGI 必须可执行：busybox httpd 只对带执行位的文件走 CGI，
  # 装成 0644 时 /cgi-bin/run.cgi 直接 404，页面打开后没有任何数据。
  set_perm_recursive $MODPATH/page 0 0 0755 0644
  set_perm $MODPATH/page/cgi-bin/run.cgi 0 0 0755

  # bin/ 下的权限按目录内容派生，不再逐个点文件名。
  # 根因（v5.8.1 现场）：v4.9.4 起这里写的是 ghrp / ciadpi 两条 set_perm，等价于把「bin 里有几个
  # 二进制」抄了一份清单；后来新增 bin/sysdns 时清单没跟着改，它装成 0644，
  # lib/hint.sh 的 hint_sysdns 第一句 `[ -x "$_hy_bin" ] || return 1` 恒假 ——
  # 实时解析整条通道全灭，只靠官方 meta 精确地址的域（github.dev / github.githubassets.com）
  # 永远拿不到候选，hosts 却照旧把它们指向回环，实测 assets 走模块 6.0s、直连 2.0s。
  # 现在真源是 bin/ 目录本身：新增任何二进制都不需要再改这里。
  # helper dex 由 app_process 加载，不是直接执行，0644 即可；标签归 system_file。
  for _bp_bin in "$MODPATH"/bin/*; do
    [ -f "$_bp_bin" ] || continue
    case "$_bp_bin" in
      *.dex) set_perm "$_bp_bin" 0 0 0644 u:object_r:system_file:s0 ;;
      *)     set_perm "$_bp_bin" 0 0 0755 u:object_r:system_file:s0 ;;
    esac
  done

  # Note that all files/folders in magisk module directory have the $MODPATH prefix - keep this prefix on all of your files/folders
  # Some examples:
  
  # For directories (includes files in them):
  # set_perm_recursive  <dirname>                <owner> <group> <dirpermission> <filepermission> <contexts> (default: u:object_r:system_file:s0)
  
  # set_perm_recursive $MODPATH/system/lib 0 0 0755 0644
  # set_perm_recursive $MODPATH/system/vendor/lib/soundfx 0 0 0755 0644

  # For files (not in directories taken care of above)
  # set_perm  <filename>                         <owner> <group> <permission> <contexts> (default: u:object_r:system_file:s0)
  
  # set_perm $MODPATH/system/lib/libart.so 0 0 0644
  # set_perm /data/local/tmp/file.txt 0 0 644
}

##########################################################################################
# MMT Extended Logic - Don't modify anything after this
##########################################################################################

SKIPUNZIP=1
unzip -qjo "$ZIPFILE" 'common/functions.sh' -d $TMPDIR >&2
. $TMPDIR/functions.sh
