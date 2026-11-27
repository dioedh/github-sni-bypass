#!/system/bin/sh
# 用法：
#   sh rotate.sh auto                      自动挑选可用节点并重写全部钉定域名
#   sh rotate.sh set <域名> <IP>           手动钉定单条
#   sh rotate.sh test                      只测候选节点的 TCP 可达性
MODDIR=${0%/*}
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"

YAML=/data/adb/agh/bin/AdGuardHome.yaml
AGH_USER=${AGH_USER:-root}
AGH_PASS=${AGH_PASS:-root}
AUTH="$AGH_USER:$AGH_PASS"
CANDS="185.199.108.133 185.199.109.133 185.199.110.133 185.199.111.133"

PORT=$(sed -n '/^http:/,/^[a-z]/p' "$YAML" 2>/dev/null | grep -m1 'address:' | sed -E 's#.*:([0-9]+).*#\1#')
API="http://127.0.0.1:${PORT}/control"

pin() { # domain ip
  for old in $CANDS "$2"; do
    curl -s -o /dev/null -m 5 -u "$AUTH" -H 'Content-Type: application/json' -X POST -d "{\"domain\":\"$1\",\"answer\":\"$old\"}" "$API/rewrite/delete"
  done
  code=$(curl -s -o /dev/null -m 5 -u "$AUTH" -H 'Content-Type: application/json' -X POST -d "{\"domain\":\"$1\",\"answer\":\"$2\"}" -w '%{http_code}' "$API/rewrite/add")
  echo "  $1 -> $2 (http=$code)"
}

tcptest() { # ip 输出是否可建连
  t=$(curl -s -o /dev/null -k -m 4 --connect-timeout 3 --resolve "raw.githubusercontent.com:443:$1" -w '%{time_connect}' "https://raw.githubusercontent.com/" 2>/dev/null)
  echo "$t"
}

case "$1" in
  test)
    echo "候选节点 TCP 建连耗时（0.000000 表示 IP 被黑洞）："
    for ip in $CANDS; do printf "  %-18s %s\n" "$ip" "$(tcptest "$ip")"; done
    ;;
  set)
    [ -z "$2" ] || [ -z "$3" ] && { echo "用法：sh rotate.sh set <域名> <IP>"; exit 1; }
    pin "$2" "$3"
    curl -s -o /dev/null -m 5 -u "$AUTH" -X POST "$API/cache_clear"
    echo "已清除 DNS 缓存"
    ;;
  auto)
    echo "测节点："
    BEST=""
    for ip in $CANDS; do
      t=$(tcptest "$ip")
      printf "  %-18s %s\n" "$ip" "$t"
      if [ -z "$BEST" ] && [ "$t" != "0.000000" ] && [ -n "$t" ]; then BEST=$ip; fi
    done
    if [ -z "$BEST" ]; then echo "没有可用节点，稍后再试或手动 sh rotate.sh set"; exit 1; fi
    echo "选用 $BEST，重写钉定："
    echo "$PIN_LIST" | while IFS= read -r line; do
      [ -z "$line" ] && continue
      pin "${line%%=*}" "$BEST"
    done
    curl -s -o /dev/null -m 5 -u "$AUTH" -X POST "$API/cache_clear" && echo "已清除 DNS 缓存"
    ;;
  *)
    echo "用法：sh rotate.sh auto | test | set <域名> <IP>"
    ;;
esac
