#!/system/bin/sh
# ---------------------------------------------------------------------------
# verify.sh —— 模块效果验收（每条都对应 features.md 里的同名功能）
#
# 每行输出：名称|OK|说明   或   名称|FAIL|说明
# 退出码：  0 = 全部 OK；非 0 = 有 FAIL
#
# 判据全部走 lib/probe.sh：自检链与验收共用同一套口径，不在这里另写一份。
# ---------------------------------------------------------------------------
: "${MODDIR:=${0%/*}}"
: "${MODID:=github-sni-bypass}"
: "${STATE:=/data/adb/$MODID}"

_PROBE="$MODDIR/lib/probe.sh"
_rc=0

if test -r "$MODDIR/module.prop"; then
  echo '模块文件|OK|module.prop 可读'
else
  echo '模块文件|FAIL|module.prop 不可读'
  _rc=1
fi

if sh "$_PROBE" engine >/dev/null 2>&1; then
  echo '反代引擎|OK|bin/ghfast 可执行且域名清单非空'
else
  echo '反代引擎|FAIL|bin/ghfast 不可执行或域名清单为空'
  _rc=1
fi

if sh "$_PROBE" hosts >/dev/null 2>&1; then
  echo 'hosts钉定|OK|系统 hosts 含 127.0.0.1 github.com'
else
  echo 'hosts钉定|FAIL|系统 hosts 里没有钉定行'
  _rc=1
fi

if sh "$_PROBE" cert >/dev/null 2>&1; then
  echo '证书入库|OK|CA 指纹文件在系统证书库'
else
  echo '证书入库|FAIL|系统证书库里找不到 CA 指纹文件'
  _rc=1
fi

if sh "$_PROBE" listen >/dev/null 2>&1; then
  echo '443监听|OK|内核 LISTEN 有 127.0.0.1:443 或 [::1]:443'
else
  echo '443监听|FAIL|内核 LISTEN 里没有 443'
  _rc=1
fi

if sh "$_PROBE" tls >/dev/null 2>&1; then
  echo '本地TLS|OK|用系统证书库校验叶证书通过'
else
  echo '本地TLS|FAIL|本地 443 的叶证书没通过系统信任链'
  _rc=1
fi

exit $_rc
