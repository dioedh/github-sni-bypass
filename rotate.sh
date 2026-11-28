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
# v1.4.6：相对路径启动（cd 进模块目录再 sh rotate.sh）时 ${0%/*} 会退化成文件名，
# 这时落到模块实际目录，避免后面 "$MODDIR/hosts-conf.sh" 报 Not a directory
[ "$MODDIR" = "$0" ] && MODDIR=/data/adb/modules/github-sni-bypass
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
[ -f "$MODDIR/hosts-conf.sh" ] && . "$MODDIR/hosts-conf.sh"

# v1.4.6：本机实测 185.199.112.133 是一触即断（0/3），从候选里去掉；
# 109 / 110 / 111 / 108 都能过（各 5 连打全通，0.6~1.0s），按稳定性排个先后
# v1.5.3：151.101.16.133（Fastly 段）实测对 raw 域名可用（两轮 1.13s / 1.51s），
# 放最后当第五候选——只有前四个都不健康时才会轮到它，避免平时多花一次探测
CANDS="185.199.109.133 185.199.110.133 185.199.111.133 185.199.108.133 151.101.16.133"

# v1.5.4：Fastly 段只兜 raw，不许跟着 spread 一起钉到 avatars / objects。
# 依据是实测：151.101.16.133 的 raw 两轮全 000（卡 8 秒超时）、avatars 一轮 200 一轮 000、
# objects 404/000；而 185.199.108.133 的 raw 两轮 200。也就是说「raw 通了」不能推出
# 「三域都能钉」，所以这批 IP 单独列出来，只用于 raw 域。
FASTLY_IPS=${ST_FASTLY_IPS:-151.101.16.133}
is_fastly() { case " $FASTLY_IPS " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }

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

# v1.4.6：单次失败不足以下结论。这台机器上见过「一两条 3.05s 的 RST、过几分钟自己好」
# 的抽风，单次判死会来回换节点。改成 3 次里过 2 次才算活：第一次过就直接算活（只花 1 次
# 请求），第一次不过才补测两次，两次都过也算活，否则判死。
# 结果放 E2E_CODE / E2E_T
e2e_alive() { # domain ip
  set -- $(e2e "$1" "$2"); E2E_CODE=$1; E2E_T=$2
  [ -z "$E2E_CODE" ] && E2E_CODE=000
  is_ok_code "$E2E_CODE" && return 0
  # v1.5.4：首个请求就是 000 + 3 秒级耗时 → 这段已在限速态，不再补测另外两次。
  # 限速期的每一次额外请求都在给自己加负载，5 个候选 × 3 次会把限速窗口拉得更长。
  if [ "$E2E_CODE" = "000" ] && throttle_like "$E2E_T"; then return 1; fi
  ok=0
  for k in 1 2; do
    sleep 1
    set -- $(e2e "$1" "$2"); c=$1; rt=$2
    [ -z "$c" ] && c=000
    if is_ok_code "$c"; then
      ok=$((ok+1)); E2E_CODE=$c; E2E_T=$rt
    else
      E2E_CODE=$c; E2E_T=$rt
    fi
  done
  [ "$ok" -ge 2 ] && return 0
  return 1
}

doauto() {
  echo "测节点（tcp = 裸链建连，http = 走代理实测响应码）："
  BEST=""; ALIVE=""; ALLFAIL=1; ALLSTALL=1
  for ip in $CANDS; do
    t=$(tcptest "$ip"); [ -z "$t" ] && t=0.000000
    e2e_alive raw.githubusercontent.com "$ip"; alive=$?
    c=$E2E_CODE; rt=$E2E_T
    printf "  %-18s tcp=%-9s http=%s %ss%s\n" "$ip" "$t" "$c" "$rt" "$([ "$alive" = "0" ] || echo "  ← 3 次里不足 2 次")"
    if [ "$alive" = "0" ]; then
      ALLFAIL=0
      ALIVE="$ALIVE $ip"
      [ -z "$BEST" ] && [ "$t" != "0.000000" ] && BEST=$ip
    fi
    # 只要有一项不像「限速」特征，就排除限速判定
    # v1.4.7：只看 http 与耗时，不再看 tcp。实测见过「tcp 连得上、http 全 000 且卡 3 秒」
    # 的限速期，原来那条 tcp 条件会让限速判定失效，结果白白换节点还清掉缓存
    if [ "$c" != "000" ] || ! throttle_like "$rt"; then ALLSTALL=0; fi
  done

  if [ "$ALLFAIL" = "1" ] && [ "$ALLSTALL" = "1" ]; then
    pr_set cooldown_until $(( $(date +%s) + 180 ))
    echo "候选 IP 全部 000、且耗时都在 3 秒左右 → 判为链路限速，不是节点死。"
    echo "已进入 180s 冷却，保留现有钉定不动，冷却结束后再试。"
    return 1
  fi

  if [ -z "$BEST" ]; then echo "没有可用节点，稍后再试或手动 sh rotate.sh set"; return 1; fi
  echo "选用 $BEST，写进 hosts："
  # v1.5.4：Fastly 段只钉 raw，剩下两个域铺 185.199 段里还活着的节点；
  # 只有连 185.199 段一个都不活时才退回「三域全压 Fastly」的最后一手。
  alive185=""
  for ip in $ALIVE; do is_fastly "$ip" && continue; alive185="$alive185 $ip"; done
  if is_fastly "$BEST"; then
    if [ -n "$alive185" ]; then
      hosts_set_spread $alive185
      hosts_set_one raw.githubusercontent.com "$BEST"
      echo "Fastly 段 ${BEST} 只钉 raw，avatars/objects 走${alive185}"
    else
      hosts_set_spread "$BEST"
      echo "只有 Fastly 段可用，三域暂压 ${BEST}"
    fi
  else
    # v1.4.7：三个域不再全压同一个 IP——首选放第一个，其余可用节点按顺序补在后面
    others=""
    for ip in $alive185; do
      [ "$ip" = "$BEST" ] && continue
      others="$others $ip"
    done
    hosts_set_spread $BEST $others
  fi
  pr_set cache_ok "$(date +%s)"
  echo "$(wc -l <"$STATE") 条钉定已分散写入 hosts（首选 $BEST${others:+，其余$others}）"
}

# v1.4.7：只给一个域名重选钉定。主探测目标连续走兜底时用它，
# 否则 api 一直通的假象会让死掉的 raw 钉定永远不被换。
doreprobe() { # 域名
  d=$1
  [ -z "$d" ] && { echo "用法：sh rotate.sh reprobe <域名>"; return 1; }
  state_init
  cur=$(awk -v d="$d" '$1 == d {print $2}' "$STATE" 2>/dev/null)
  echo "重选 $d 的钉定（当前 ${cur:-无}）："
  BEST=""
  for ip in $CANDS; do
    [ "$ip" = "$cur" ] && continue
    # v1.5.4：非 raw 域不接受 Fastly 段（该段对 avatars/objects 不稳）
    if is_fastly "$ip" && [ "$d" != "raw.githubusercontent.com" ]; then continue; fi
    e2e_alive "$d" "$ip"; a=$?
    printf "  %-18s http=%s %ss%s\n" "$ip" "$E2E_CODE" "$E2E_T" "$([ "$a" = "0" ] || echo "  ← 3 次里不足 2 次")"
    if [ "$a" = "0" ] && [ -z "$BEST" ]; then BEST=$ip; fi
  done
  if [ -z "$BEST" ]; then echo "没有别的可用候选，保留现有钉定"; return 1; fi
  hosts_set_one "$d" "$BEST"
  echo "$d → $BEST，已写入 hosts"
}

doverify() {
  light=$1
  ttl=${VERIFY_CACHE_TTL:-600}
  age=$(pr_cache_age)
  # v1.4.8：cache_ok 现在只由 verify 自己写。哨兵那轮探测的结论记在 probe_ok，
  # 那里只测了 raw 一个域，不能拿来判定「钉定全部可用」——否则钉定校验会被长期跳过。
  if [ -n "$age" ] && [ "$age" -lt "$ttl" ]; then
    echo "复用 ${age} 秒前的 verify 结论：钉定节点全部可用（${ttl} 秒内不重复探测）"
    return 0
  fi

  if [ -n "$light" ]; then
    echo "校验当前钉定（light：只做端到端，不打裸链）："
  else
    echo "校验当前钉定（tcp = 裸链建连耗时，http = 走代理后的响应码）："
  fi
  state_init
  DEADF=/data/local/tmp/.ghsni-dead
  : > "$DEADF"
  ALLFAIL=1; ALLSTALL=1
  while read -r d ip; do
    [ -z "$d" ] && continue
    case "$d" in \#*) continue ;; esac
    [ -z "$ip" ] && continue
    e2e_alive "$d" "$ip"; alive=$?
    c=$E2E_CODE; rt=$E2E_T
    if [ -n "$light" ]; then
      printf "  %-32s %-18s http=%s %ss%s\n" "$d" "$ip" "$c" "$rt" "$([ "$alive" = "0" ] || echo "  ← 3 次里不足 2 次")"
      if [ "$alive" = "0" ]; then ALLFAIL=0; else echo "$ip $d" >> "$DEADF"; fi
      if [ "$c" != "000" ] || ! throttle_like "$rt"; then ALLSTALL=0; fi
      continue
    fi
    t=$(tcptest "$ip"); [ -z "$t" ] && t=0.000000
    printf "  %-32s %-18s tcp=%-9s http=%s %ss%s\n" "$d" "$ip" "$t" "$c" "$rt" "$([ "$alive" = "0" ] || echo "  ← 3 次里不足 2 次")"
    if [ "$alive" = "0" ] && [ "$t" != "0.000000" ]; then ALLFAIL=0; fi
    # v1.4.7：同 doauto，限速判定不看 tcp
    if [ "$c" != "000" ] || ! throttle_like "$rt"; then ALLSTALL=0; fi
    if [ "$alive" != "0" ] || [ "$t" = "0.000000" ]; then echo "$ip $d" >> "$DEADF"; fi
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
    doverify "$2"
    ;;
  set)
    [ -z "$2" ] || [ -z "$3" ] && { echo "用法：sh rotate.sh set <域名> <IP>"; exit 1; }
    hosts_set_one "$2" "$3"
    echo "$2 -> $3，已写入 hosts"
    ;;
  auto)
    doauto
    ;;
  reprobe)
    doreprobe "$2"
    ;;
  *)
    echo "用法：sh rotate.sh auto | test | verify | set <域名> <IP> | reprobe <域名>"
    ;;
esac
