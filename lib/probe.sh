#!/system/bin/sh
# 探针（唯一实现）：自检链与验收都调这里，禁止各自另写一套判据。
#
# 判据口径：
#   - 端口是否在听：读内核 /proc/net/tcp* 的 LISTEN（状态 0A），不靠"连一下试试"。
#   - 本地 TLS：让引擎自己用系统证书库校验一次叶证书，验的是信任链，不是"端口开着"。
#   - hosts：读系统实际生效的 /system/etc/hosts，不是我们自己的副本。
#
# 用法：sh lib/probe.sh <listen|tls|hosts|cert|engine>
: "${MODDIR:=${0%/*}/..}"
: "${STATE:=/data/adb/github-sni-bypass}"
_BIN="$MODDIR/bin/ghfast"

# 443 是否在 127.0.0.1 或 ::1 上 LISTEN
probe_listen() {
  _f=/proc/net/tcp
  _hit=0
  # local_address 里 127.0.0.1:443 = 0100007F:01BB；状态 0A = LISTEN
  awk '$2=="0100007F:01BB" && $4=="0A" {f=1} END{exit f?0:1}' /proc/net/tcp 2>/dev/null && _hit=1
  if [ "$_hit" = "0" ] && [ -r /proc/net/tcp6 ]; then
    # [::1]:443 = 00000000000000000000000001000000:01BB
    awk '$2=="00000000000000000000000001000000:01BB" && $4=="0A" {f=1} END{exit f?0:1}' /proc/net/tcp6 2>/dev/null && _hit=1
  fi
  [ "$_hit" = "1" ]
}

# 本地 443 用 github.com 做一次真实 TLS 校验（走系统证书库）
probe_tls() {
  [ -x "$_BIN" ] || return 1
  "$_BIN" -probe github.com >/dev/null 2>&1
}

# 系统生效的 hosts 里有没有钉定行
probe_hosts() {
  grep -q '^127\.0\.0\.1 github\.com$' /system/etc/hosts 2>/dev/null
}

# CA 有没有真的进了系统证书库（按指纹文件名核，不按"目录里文件多"）
probe_cert() {
  _h=$(cat "$STATE/ca/hash" 2>/dev/null)
  [ -n "$_h" ] || return 1
  [ -f "/system/etc/security/cacerts/$_h" ] || [ -f "/apex/com.android.conscrypt/cacerts/$_h" ]
}

# 引擎与清单在位
probe_engine() {
  [ -x "$_BIN" ] && [ -s "$MODDIR/conf/domains.conf" ]
}

case "$1" in
  listen) probe_listen ;;
  tls) probe_tls ;;
  hosts) probe_hosts ;;
  cert) probe_cert ;;
  engine) probe_engine ;;
  *) echo "用法: probe.sh <listen|tls|hosts|cert|engine>" >&2; exit 2 ;;
esac
