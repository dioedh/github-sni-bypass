#!/system/bin/sh
# 用法：
#   sh rotate.sh auto        自动挑选可用节点并重写全部钉定域名
#   sh rotate.sh set <域名> <IP>   手动钉定单条
#   sh rotate.sh test        只测候选节点的 TCP 可达性
#   sh rotate.sh verify      校验 PIN_LIST 里的 IP 是否还可建连，有死的就自动换（v1.3.3）
MODDIR=${0%/*}
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"

YAML=/data/adb/agh/bin/AdGuardHome.yaml
AGH_USER=${AGH_USER:-root}
AGH_PASS=${AGH_PASS:-root}
AUTH="$AGH_USER:$AGH_PASS"
CANDS="185.199.108.133 185.199.109.133 185.199.110.133 185.199.111.133"

PORT=$(sed -n '/^http:/,/^[a-z]/p' "$YAML" 2>/dev/null | grep -m1 'address:' | sed -E 's#.*:([0-9]+).*#\1#')
API="http://127.0.0.1:${PORT}/control"

# 注意：tcptest 必须以 root 跑。root 命中 uid0 RETURN 不经过重定向，测到的才是
# 到目标 IP 的真实 TCP 建连；换成 uid 2000 连的是本机 1081，会得到 0.0004s 这种
# 假值，死节点也测不出来。
tcptest() { # ip 输出建连耗时，0.000000 表示 IP 不可达
  curl -s -o /dev/null -k -m 4 --connect-timeout 3 --resolve "raw.githubusercontent.com:443:$1" -w '%{time_connect}' "https://raw.githubusercontent.com/" 2>/dev/null
}

# 端到端校验：走代理（uid 2000）访问指定钉定 IP，200/301/302/404 都算被服务
e2e() { # domain ip
  su 2000 -c "curl -s -o /dev/null -m 8 --resolve $1:443:$2 -w '%{http_code}' https://$1/" 2>/dev/null
}

pin() { # domain ip
  for old in $CANDS "$2"; do
    curl -s -o /dev/null -m 5 -u "$AUTH" -H 'Content-Type: application/json' -X POST -d "{\"domain\":\"$1\",\"answer\":\"$old\"}" "$API/rewrite/delete"
  done
  code=$(curl -s -o /dev/null -m 5 -u "$AUTH" -H 'Content-Type: application/json' -X POST -d "{\"domain\":\"$1\",\"answer\":\"$2\"}" -w '%{http_code}' "$API/rewrite/add")
  echo "  $1 -> $2 (http=$code)"
}

doauto() {
  echo "测节点（tcp = 裸链建连，http = 走代理实测响应码）："
  BEST=""
  for ip in $CANDS; do
    t=$(tcptest "$ip"); [ -z "$t" ] && t=0.000000
    c=$(e2e raw.githubusercontent.com "$ip")
    printf "  %-18s tcp=%-9s http=%s\n" "$ip" "$t" "${c:-000}"
    if [ -z "$BEST" ] && [ "$t" != "0.000000" ]; then
      case "$c" in 200|301|302|404) BEST=$ip ;; esac
    fi
  done
  if [ -z "$BEST" ]; then echo "没有可用节点，稍后再试或手动 sh rotate.sh set"; return 1; fi
  echo "选用 $BEST，重写钉定："
  echo "$PIN_LIST" | while IFS= read -r line; do
    [ -z "$line" ] && continue
    pin "${line%%=*}" "$BEST"
  done
  curl -s -o /dev/null -m 5 -u "$AUTH" -X POST "$API/cache_clear" && echo "已清除 DNS 缓存"
}

case "$1" in
  test)
    echo "候选节点 TCP 建连耗时（0.000000 表示 IP 不可达）："
    for ip in $CANDS; do printf "  %-18s %s\n" "$ip" "$(tcptest "$ip")"; done
    ;;
  verify)
    echo "校验 PIN_LIST 当前钉定（tcp = 裸链建连耗时，http = 走代理后的响应码）："
    DEADF=/data/local/tmp/.ghsni-dead
    : > "$DEADF"
    echo "$PIN_LIST" | while IFS= read -r line; do
      [ -z "$line" ] && continue
      case "$line" in *=*) ;; *) continue ;; esac
      d=${line%%=*}
      ip=$(echo "${line#*=}" | tr -d ' ')
      [ -z "$d" ] && continue
      [ -z "$ip" ] && continue
      t=$(tcptest "$ip"); [ -z "$t" ] && t=0.000000
      c=$(e2e "$d" "$ip")
      printf "  %-32s %-18s tcp=%-9s http=%s\n" "$d" "$ip" "$t" "${c:-000}"
      ok=""
      case "$c" in 200|301|302|404) ok=1 ;; esac
      if [ "$t" = "0.000000" ] || [ -z "$ok" ]; then echo "$ip $d" >> "$DEADF"; fi
    done
    if [ -s "$DEADF" ]; then
      echo "不可用的钉定：$(sort -u "$DEADF" | tr '\n' ' ')"
      rm -f "$DEADF"
      echo "执行换节点"
      doauto
      exit $?
    fi
    rm -f "$DEADF"
    echo "钉定节点全部可用，无需处理"
    ;;
  set)
    [ -z "$2" ] || [ -z "$3" ] && { echo "用法：sh rotate.sh set <域名> <IP>"; exit 1; }
    pin "$2" "$3"
    curl -s -o /dev/null -m 5 -u "$AUTH" -X POST "$API/cache_clear"
    echo "已清除 DNS 缓存"
    ;;
  auto)
    doauto
    ;;
  *)
    echo "用法：sh rotate.sh auto | test | verify | set <域名> <IP>"
    ;;
esac
