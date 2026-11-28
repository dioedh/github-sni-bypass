#!/system/bin/sh
# 用法：
#   sh rotate.sh auto        自动挑选可用节点，把全部钉定指过去
#   sh rotate.sh set <域名> <IP>   手动钉定单条
#   sh rotate.sh test        只测候选节点的 TCP 可达性
#   sh rotate.sh verify      校验当前钉定是否还可建连，有死的就自动换
#
# 钉定只写 hosts（见 hosts-conf.sh），不碰 AdGuardHome。
# v1.3.7：加了探测节流（10 分钟结果缓存）和「疑似限速」识别——
#         四个候选同时 000 且耗时都在 3 秒左右时，判为链路限速而不是节点死亡，
#         只进冷却、不覆盖现有钉定（否则会把好节点换掉）。
MODDIR=${0%/*}
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
[ -f "$MODDIR/hosts-conf.sh" ] && . "$MODDIR/hosts-conf.sh"

CANDS="185.199.108.133 185.199.109.133 185.199.110.133 185.199.111.133"

# 注意：tcptest 必须以 root 跑。root 命中 uid0 RETURN 不经过重定向，测到的才是
# 到目标 IP 的真实 TCP 建连；换成 uid 2000 连的是本机 1081，会得到 0.0004s 这种
# 假值，死节点也测不出来。
tcptest() { # ip 输出建连耗时，0.000000 表示 IP 不可达
  curl -s -o /dev/null -k -m 4 --connect-timeout 3 --resolve "raw.githubusercontent.com:443:$1" -w '%{time_connect}' "https://raw.githubusercontent.com/" 2>/dev/null
}

# 端到端：走代理（uid 2000）访问指定钉定，输出 "响应码 耗时"
e2e() { # domain ip
  out=$(su 2000 -c "curl -s -o /dev/null -m 8 --resolve $1:443:$2 -w '%{http_code} %{time_total}' https://$1/" 2>/dev/null)
  [ -z "$out" ] && out="000 0"
  echo "$out"
}

# 耗时在 2.5~4.2 秒之间 → 符合「3 秒 RST」的限速特征（v1.3.7 实测值）
throttle_like() { # 秒
  awk -v t="$1" 'BEGIN{exit !(t+0 >= 2.5 && t+0 <= 4.2)}'
}

is_ok_code() {
  case "$1" in 200|301|302|404) return 0 ;; *) return 1 ;; esac
}

doauto() {
  echo "测节点（tcp = 裸链建连，http = 走代理实测响应码）："
  BEST=""; ALLFAIL=1; ALLSTALL=1
  for ip in $CANDS; do
    t=$(tcptest "$ip"); [ -z "$t" ] && t=0.000000
    set -- $(e2e raw.githubusercontent.com "$ip"); c=$1; rt=$2
    [ -z "$c" ] && c=000
    printf "  %-18s tcp=%-9s http=%s %ss\n" "$ip" "$t" "$c" "$rt"
    if is_ok_code "$c"; then
      ALLFAIL=0
      [ -z "$BEST" ] && [ "$t" != "0.000000" ] && BEST=$ip
    fi
    # 只要有一项不像「限速」特征，就排除限速判定
    if [ "$c" != "000" ] || [ "$t" != "0.000000" ] || ! throttle_like "$rt"; then ALLSTALL=0; fi
  done

  if [ "$ALLFAIL" = "1" ] && [ "$ALLSTALL" = "1" ]; then
    pr_set cooldown_until $(( $(date +%s) + 180 ))
    echo "四个候选全部 000、且耗时都在 3 秒左右 → 判为链路限速，不是节点死。"
    echo "已进入 180s 冷却，保留现有钉定不动，冷却结束后再试。"
    return 1
  fi

  if [ -z "$BEST" ]; then echo "没有可用节点，稍后再试或手动 sh rotate.sh set"; return 1; fi
  echo "选用 $BEST，写进 hosts："
  hosts_set_all "$BEST"
  pr_set cache_ok "$(date +%s)"
  echo "$(wc -l <"$STATE") 条钉定 → $BEST，已写入 hosts"
}

doverify() {
  age=$(pr_cache_age)
  if [ -n "$age" ] && [ "$age" -lt 600 ]; then
    echo "复用 ${age} 秒前的结论：钉定节点全部可用（10 分钟内不重复探测）"
    return 0
  fi

  echo "校验当前钉定（tcp = 裸链建连耗时，http = 走代理后的响应码）："
  state_init
  DEADF=/data/local/tmp/.ghsni-dead
  : > "$DEADF"
  ALLFAIL=1; ALLSTALL=1
  while read -r d ip; do
    [ -z "$d" ] && continue
    case "$d" in \#*) continue ;; esac
    [ -z "$ip" ] && continue
    t=$(tcptest "$ip"); [ -z "$t" ] && t=0.000000
    set -- $(e2e "$d" "$ip"); c=$1; rt=$2
    [ -z "$c" ] && c=000
    printf "  %-32s %-18s tcp=%-9s http=%s %ss\n" "$d" "$ip" "$t" "$c" "$rt"
    if is_ok_code "$c" && [ "$t" != "0.000000" ]; then ALLFAIL=0; fi
    if [ "$c" != "000" ] || [ "$t" != "0.000000" ] || ! throttle_like "$rt"; then ALLSTALL=0; fi
    if ! is_ok_code "$c" || [ "$t" = "0.000000" ]; then echo "$ip $d" >> "$DEADF"; fi
  done < "$STATE"

  if [ -s "$DEADF" ]; then
    echo "不可用的钉定：$(sort -u "$DEADF" | tr '\n' ' ')"
    rm -f "$DEADF"
    if [ "$ALLFAIL" = "1" ] && [ "$ALLSTALL" = "1" ]; then
      pr_set cooldown_until $(( $(date +%s) + 180 ))
      echo "全部失败且耗时就卡在 3 秒 → 判为链路限速，不换节点，已进 180s 冷却。"
      return 0
    fi
    echo "执行换节点"
    doauto
    return $?
  fi
  rm -f "$DEADF"
  pr_set cache_ok "$(date +%s)"
  echo "钉定节点全部可用，无需处理"
}

# 冷却期内一律不探测（避免重跑 service.sh / 手动操作再次撞上限速）
case "$1" in
  test|verify|auto)
    left=$(pr_cooldown_left)
    if [ "$left" -gt 0 ]; then
      echo "疑似链路限速冷却中（还剩 ${left}s），本次跳过探测"
      exit 0
    fi
    ;;
esac

case "$1" in
  test)
    echo "候选节点 TCP 建连耗时（0.000000 表示 IP 不可达）："
    for ip in $CANDS; do printf "  %-18s %s\n" "$ip" "$(tcptest "$ip")"; done
    # 注意：这里只测 TCP，不代表内容通路可用，所以不写 cache_ok（否则 verify 会被假结论骗住）
    ;;
  verify)
    doverify
    ;;
  set)
    [ -z "$2" ] || [ -z "$3" ] && { echo "用法：sh rotate.sh set <域名> <IP>"; exit 1; }
    hosts_set_one "$2" "$3"
    echo "$2 -> $3，已写入 hosts"
    ;;
  auto)
    doauto
    ;;
  *)
    echo "用法：sh rotate.sh auto | test | verify | set <域名> <IP>"
    ;;
esac
