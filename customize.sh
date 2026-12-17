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

  # helper dex 由 app_process 加载，不是直接执行，0644 即可；标签归 system_file。
  set_perm $MODPATH/bin/cert-helper.dex 0 0 0644 u:object_r:system_file:s0
  # 反代与分片二进制必须可执行：打包层给 0755，安装器这里再显式落一次，
  # 不把权限全压到 service.sh 运行时补 chmod（ghrp 曾因缺这句兜底落成 0644 起不来）。
  set_perm $MODPATH/bin/ghrp 0 0 0755 u:object_r:system_file:s0
  set_perm $MODPATH/bin/ciadpi 0 0 0755 u:object_r:system_file:s0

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
