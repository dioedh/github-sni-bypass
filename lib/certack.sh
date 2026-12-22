#!/system/bin/sh
# lib/certack.sh —— 把用户库里的 CA 登记为"已确认"，让那条
# 「已安装证书授权服务 / 受到不明第三方的监控」通知根本不再产生（唯一实现）。
#
# 源码依据（AOSP，逐行读过，不是猜）：
#   CertificateMonitor.updateInstalledCertificates()：
#     pending = installedCerts.size() - getAcceptedCaCertificates().size()
#     pending != 0 → notifyAsUser(...)；pending == 0 → cancelAsUser(...)
#     触发点只有 ACTION_USER_STARTED / ACTION_USER_UNLOCKED /
#     KeyChain.ACTION_TRUST_STORE_CHANGED / onCertificateApprovalsChanged，没有定时器。
#     installedCerts 来自 KeyChain.getUserCaAliases()（"用户库"里的 CA），
#     accepted 来自 DevicePolicyManagerService 的 DevicePolicyData.mAcceptedCaCertificates。
#   DevicePolicyData 的落盘格式：<accepted-ca-certificate name="…"/>，根标签 <policies>。
#
# 两个落盘位置都要维护，因为不同基线读的不是同一份：
#   /data/system/users/<id>/device_policies.xml  —— AOSP 主线（Environment.getUserSystemDirectory）
#   /data/system/device_policies.xml             —— 旧式 / 部分 OEM 的 user 0 位置
# 本机实测两份都存在，所以两份都登记，谁被读都能命中。
#
# 二进制（ABX2）不手写：设备自带官方 abx2xml / xml2abx，按其原生格式往返。
# 即便格式出问题，DevicePolicyData.restore() 自己 catch 并记 "failed parsing"，
# 按默认值继续，不会拖垮 system_server。
#
# 这不是监听、不是轮询，常态零开销。

CERTACK_USER=${CERTACK_USER:-0}
CERTACK_DIR=${CERTACK_DIR:-/data/misc/keychain/cacerts-added}
CERTACK_XML=${CERTACK_XML:-/data/system/users/$CERTACK_USER/device_policies.xml}
CERTACK_LEGACY=${CERTACK_LEGACY:-/data/system/device_policies.xml}
CERTACK_LOG=${CERTACK_LOG:-/data/adb/github-sni-bypass/ghrp-ca.log}
CERTACK_TMP=${CERTACK_TMP:-/data/local/tmp}

certack_log() {
  echo "$(date '+%F %T') [certack] $*" >> "$CERTACK_LOG" 2>/dev/null
}

# 别名两形并存：KeyChain 侧是用户库文件名（<hash>.<n>），
# TrustedCertificateStore 侧带 "user:" 前缀。DevicePolicyData 的 retainAll
# 会剔掉不匹配的，所以多写不会错，命中的那个会留下。
certack_aliases() {
  [ -d "$CERTACK_DIR" ] || return 0
  for _ca_f in "$CERTACK_DIR"/*; do
    [ -f "$_ca_f" ] || continue
    _ca_n=${_ca_f##*/}
    echo "$_ca_n"
    echo "user:$_ca_n"
  done
}

certack_is_abx() {
  [ "$(head -c 3 "$1" 2>/dev/null)" = "ABX" ]
}

certack_inject_text() {
  _f=$1; _aliases=$2
  for _a in $_aliases; do
    grep -q "accepted-ca-certificate name=\"$_a\"" "$_f" 2>/dev/null && continue
    sed -i "s#</policies>#  <accepted-ca-certificate name=\"$_a\" />\n</policies>#" "$_f" 2>/dev/null || return 1
  done
  return 0
}

certack_fixattrs() {
  chown 1000:1000 "$1" 2>/dev/null
  chmod 755 "$1" 2>/dev/null
  chcon u:object_r:system_data_file:s0 "$1" 2>/dev/null
  return 0
}

# $1=目标文件；$2=不存在时是否允许新建（只有用户目录那份允许）
certack_one() {
  _t=$1
  _allow_create=$2
  _aliases=$(certack_aliases)
  [ -n "$_aliases" ] || return 0

  if [ ! -f "$_t" ]; then
    [ "$_allow_create" = "1" ] || return 0
    {
      echo "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>"
      echo "<policies>"
      printf '%s\n' "$_aliases" | while read -r _a; do
        [ -n "$_a" ] && echo "  <accepted-ca-certificate name=\"$_a\" />"
      done
      echo "</policies>"
    } > "$_t.tmp" 2>/dev/null || { certack_log "WARN 建 $_t 失败"; return 1; }
    mv -f "$_t.tmp" "$_t" 2>/dev/null
    certack_fixattrs "$_t"
    certack_log "新建 $_t 并登记"
    return 0
  fi

  if certack_is_abx "$_t"; then
    if ! command -v abx2xml >/dev/null 2>&1 || ! command -v xml2abx >/dev/null 2>&1; then
      certack_log "WARN $_t 是 ABX2 且无官方转换工具，跳过"
      return 0
    fi
    _x="$CERTACK_TMP/certack.$$.xml"
    _b="$CERTACK_TMP/certack.$$.abx"
    if ! abx2xml "$_t" "$_x" 2>/dev/null; then
      certack_log "WARN $_t 转 XML 失败，跳过"
      rm -f "$_x" "$_b"
      return 0
    fi
    certack_inject_text "$_x" "$_aliases" || { certack_log "WARN 注入 $_x 失败"; rm -f "$_x" "$_b"; return 0; }
    if xml2abx "$_x" "$_b" 2>/dev/null; then
      cp -f "$_b" "$_t" 2>/dev/null && certack_fixattrs "$_t"
      certack_log "已登记（ABX2 往返）$_t"
    else
      certack_log "WARN $_t 转回 ABX2 失败，保持原样"
    fi
    rm -f "$_x" "$_b"
    return 0
  fi

  certack_inject_text "$_t" "$_aliases" || { certack_log "WARN 注入 $_t 失败"; return 1; }
  certack_fixattrs "$_t"
  certack_log "已登记（文本）$_t"
  return 0
}

certack_apply() {
  certack_one "$CERTACK_XML" 1
  certack_one "$CERTACK_LEGACY" 0
  return 0
}
