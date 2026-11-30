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
# v1.5.11：185.199 段只有四个可用地址（.108~111.133），四个同时进限速就没得切。
# 补一批 Fastly 的 .133 当 raw 专用后备：实测 12 个返真实文件 200，.0 / .64 / .128 是 000 已排除。
FASTLY_RAW=${ST_FASTLY_RAWCANDS:-"151.101.16.133 151.101.32.133 151.101.48.133 151.101.80.133 151.101.96.133 151.101.112.133 151.101.144.133 151.101.160.133 151.101.176.133 151.101.208.133 151.101.224.133 151.101.240.133"}
FTRY_MAX=${ST_FASTLY_TRY_MAX:-4}
# v1.6.7：Fastly 候选单次 200 就钉定，实测被「刚测时是活的、几十秒后就死」的地址坑过
# （151.101.16.133：钉上后 raw 0/6 全 000，15 秒超时）。改成隔 FTRY_GAP 秒再打一次真实文件，
# 两次都 200 才钉。值 0 = 退回旧行为（单次确认）。
FTRY_GAP=${ST_FASTLY_CONFIRM_GAP:-4}
# v1.6.7：连续多少轮「全部 000 且耗时都落在 2.5~7.4s」才不再按限速忍、改判节点坏。
STALL_MAX=${ST_STALL_MAX:-2}
# v1.5.6：候选池发现会长出别的 151.101 段 IP（实测 151.101.48 / .112 可过 raw），
# 只按名单判定的话它们会被当成普通候选铺到 avatars / objects——正是 v1.5.4 要避开的组合。
# 所以整个 151.101.0.0/16 段默认按 Fastly 处理，只钉 raw；名单只用于补充其它段。
is_fastly() { # ip
  case "$1" in 151.101.*) return 0 ;; esac
  case " $FASTLY_IPS " in *" $1 "*) return 0 ;; *) return 1 ;; esac
}

# v1.5.5：候选池动态发现的结果接在这里。写死的 4+1 个 IP 一旦被撤或被限死，
# 轮换就无处可去；discover 探测到的可用 IP 会落到这个文件，下次启动就并进候选。
POOLF=/data/adb/ghsni-pool
POOLBAD=/data/adb/ghsni-pool-bad
if [ -f "$POOLF" ]; then
  while read -r ip; do
    [ -z "$ip" ] && continue
    case " $CANDS " in *" $ip "*) continue ;; esac
    CANDS="$CANDS $ip"
  done < "$POOLF"
fi
DISCOVER_GAP=${ST_DISCOVER_GAP:-3}
# v1.6.1：候选「返 200 但慢得离谱」也算不可用。实测 151.101.112.133 返 200 却耗 20.0s，
# 只认响应码会把它当好节点钉上去，然后整条 raw 通路就卡在 20 秒。
# 阈值沿用哨兵那套 ST_MIN_KBPS（默认 10KB/s），只对「真的拿到字节的 200」生效。
MIN_KBPS=${ST_MIN_KBPS:-10}
slow_resp() { # size time -> 0 = 太慢（低于 MIN_KBPS）
  awk -v s="$1" -v t="$2" -v m="$MIN_KBPS" 'BEGIN{
    if (m + 0 <= 0 || s + 0 <= 0) exit 1
    tt = (t + 0 <= 0) ? 1 : t + 0
    exit !(((s + 0) / 1024 / tt) < m + 0)
  }'
}

# 注意：tcptest 必须以 root 跑。root 命中 uid0 RETURN 不经过重定向，测到的才是
# 到目标 IP 的真实 TCP 建连；换成 uid 2000 连的是本机 1081，会得到 0.0004s 这种
# 假值，死节点也测不出来。
tcptest() { # ip 输出建连耗时，0.000000 表示 IP 不可达
  curl -s -o /dev/null -k -m 4 --connect-timeout 3 --resolve "raw.githubusercontent.com:443:$1" -w '%{time_connect}' "https://raw.githubusercontent.com/" 2>/dev/null
}

# v1.5.12：存活判定改成「真实内容」。实测根路径 301 只代表 CDN 边缘应答，
# 不代表内容取得回来：限速只打内容路径的那几分钟里，根路径 0.44s 回 301，
# 同一 IP 的真实文件却是 000 @ 3.06s——按根路径判活就会把限速节点当好节点，
# 后备分支永远等不到触发。
probe_url() { # 域名
  case "$1" in
    raw.githubusercontent.com) echo "${DISC_URL:-https://raw.githubusercontent.com/dioedh/github-sni-bypass/main/LICENSE}" ;;
    avatars.githubusercontent.com) echo "https://avatars.githubusercontent.com/u/1?v=4" ;;
    release-assets.githubusercontent.com) echo "${REL_URL:-https://github.com/dioedh/github-sni-bypass/releases/download/v1.6.6/github-sni-bypass-v1.6.6.zip}" ;;
    objects.githubusercontent.com) echo "https://objects.githubusercontent.com/" ;;
    *) echo "https://$1/" ;;
  esac
}

# 该域名「算活」的响应码：raw / avatars / release-assets 必须 200（真拿到字节）；
# objects 没有公开文件可打，仍按 301/302/404 认
alive_code() { # 域名 响应码
  case "$1" in
    raw.githubusercontent.com|avatars.githubusercontent.com|release-assets.githubusercontent.com) [ "$2" = "200" ] ;;
    *) is_ok_code "$2" ;;
  esac
}

# 端到端：走代理（uid 2000）访问指定钉定的真实内容，输出 "响应码 耗时"
e2e() { # domain ip -> 输出 "响应码 耗时 字节数"
  u=$(probe_url "$1")
  # release-assets 的真实附件要先从 github.com 302 过去，所以要跟跳转
  L=""; [ "$1" = "release-assets.githubusercontent.com" ] && L="-L"
  out=$(su 2000 -c "curl -s $L -o /dev/null -m 20 --resolve $1:443:$2 -w '%{http_code} %{time_total} %{size_download}' '$u'" 2>/dev/null)
  [ -z "$out" ] && out="000 0 0"
  echo "$out"
}

# 2.5~7.4 秒 → 限速/慢死特征（v1.6.5 把 4.2s 上界放宽，与 sentinel 的 classify 对齐：实测限速期也有 6s 慢死）
throttle_like() { # 秒
  awk -v t="$1" 'BEGIN{exit !(t+0 >= 2.5 && t+0 <= 7.4)}'
}

# v1.5.6：候选池发现的两处修正（实测出来的毛病）
# 一、原来用根路径 https://域名/ 探测，Fastly 段回 301 也被 is_ok_code 认成「可达」，
#     结果把两个 301 的边缘节点写进了候选池。根路径 301 只说明「连上了」，不代表内容取得回来。
#     改成拿 ST_URL（本仓库 LICENSE，35KB）当目标，只认 200。
# 二、种子 IP 若不在 GH_CIDRS 里就没有重定向规则，测到的是「裸连」而不是「过代理」——
#     151.101 段就踩过：裸连拿到 200、过代理全 000。所以先补 /32 再测。
DISC_URL=${ST_URL:-https://raw.githubusercontent.com/dioedh/github-sni-bypass/main/LICENSE}

# 端到端取真实文件：走代理（uid 2000），输出 "响应码 耗时"
e2e_file() { # url ip -> 输出 "响应码 耗时 字节数"
  d=${1#https://}; d=${d%%/*}
  out=$(su 2000 -c "curl -s -o /dev/null -m 8 --resolve $d:443:$2 -w '%{http_code} %{time_total} %{size_download}' $1" 2>/dev/null)
  [ -z "$out" ] && out="000 0 0"
  echo "$out"
}

# IP 是否已被 GH_CIDRS 覆盖（覆盖了才有重定向规则，测出来才代表过代理的结果）
ip_in_cidrs() { # ip
  # v1.6.7：GH_CIDRS 是多行字符串，直接丢进 awk -v 会被 mawk/busybox awk 判成
  # 「newline in string」直接报错退出（返回码 2），于是所有 IP 都被当成「表外」。
  # 先把换行压成空格，再交给 awk。
  cidrs=$(printf '%s' "$GH_CIDRS" | tr '\n' ' ')
  awk -v ip="$1" -v cidrs="$cidrs" 'BEGIN{
    if (ip !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) exit 1
    n = split(cidrs, L, /[ \n\t]+/); v = ip2int(ip)
    for (i = 1; i <= n; i++) {
      c = L[i]; if (c == "") continue
      if (index(c, "/") > 0) { split(c, p, "/"); cn = p[1]; cb = p[2] + 0 }
      else { cn = c; cb = 32 }
      dv = 2 ^ (32 - cb)
      if (int(v / dv) == int(ip2int(cn) / dv)) exit 0
    }
    exit 1
  }
    function ip2int(s, a) { split(s, a, "."); return (a[1]*256 + a[2])*65536 + a[3]*256 + a[4] }
  '
}

# 保证候选 IP 有重定向规则：返回 0=这次补的（测完失败要撤），1=本来就有，2=补失败
ensure_route() { # ip
  port=${CIPORT:-1081}
  iptables -t nat -C OUTPUT -p tcp -d "$1" --dport 443 -j REDIRECT --to-ports "$port" 2>/dev/null && return 1
  iptables -t nat -I OUTPUT 2 -p tcp -d "$1" --dport 443 -j REDIRECT --to-ports "$port" 2>/dev/null || return 2
  return 0
}

drop_route() { # ip
  port=${CIPORT:-1081}
  while iptables -t nat -D OUTPUT -p tcp -d "$1" --dport 443 -j REDIRECT --to-ports "$port" 2>/dev/null; do :; done
}

# v1.5.11：raw 专用后备。185.199 四个都不活时，从 FASTLY_RAW 里按顺序试，
# 一次最多打 FTRY_MAX 个（每个一次真实文件，失败的下次还会再试）；跳过坏名单。
# 命中只改 raw 一条，avatars / objects 保持原钉不动——Fastly 对那两域实测不稳。
# v1.5.13：release-assets 也一起钉到同一个 Fastly 地址（它的附件路径在 185.199 上会被限速）。
# 返回 0 = 已钉好 raw；1 = 都不行。
pin_fastly() { # ip  把 raw 与 release-assets 一起钉到这个 Fastly 地址
  hosts_set_one raw.githubusercontent.com "$1"
  if awk -v d="release-assets.githubusercontent.com" '$1 == d {found = 1} END {exit(found ? 0 : 1)}' "$STATE" 2>/dev/null; then
    hosts_set_one release-assets.githubusercontent.com "$1"
    echo "release-assets.githubusercontent.com → $1"
  fi
}

try_fastly_raw() {
  tries=0
  echo "185.199 段没有可用节点，试 raw 专用 Fastly 后备（最多 ${FTRY_MAX} 个）："
  for ip in $FASTLY_RAW; do
    [ "$tries" -ge "$FTRY_MAX" ] && break
    if [ -f "$POOLBAD" ] && grep -qx "$ip" "$POOLBAD" 2>/dev/null; then
      echo "  $ip 在坏名单里，跳过"
      continue
    fi
    ensure_route "$ip"; added=$?
    if [ "$added" = "2" ]; then
      echo "  $ip 补 /32 规则失败，跳过"
      continue
    fi
    tries=$((tries + 1))
    set -- $(e2e_file "$DISC_URL" "$ip"); c=$1; rt=$2; sz=$3
    [ -z "$c" ] && c=000
    printf "  %-18s raw http=%s %ss%s\n" "$ip" "$c" "$rt" "$([ "$c" = "200" ] || echo "  ← 不可用")"
    if [ "$c" = "200" ] && ! slow_resp "$sz" "$rt" && [ "$FTRY_GAP" -gt 0 ] 2>/dev/null; then
      # v1.6.7：二次确认。之前的坑是「测的这一刻 200，钉上去几十秒内就死」，一次 200 不够。
      sleep "$FTRY_GAP"
      set -- $(e2e_file "$DISC_URL" "$ip"); c2=$1; rt2=$2; sz2=$3
      [ -z "$c2" ] && c2=000
      if [ "$c2" != "200" ] || slow_resp "$sz2" "$rt2"; then
        printf "  %-18s 二次确认 raw http=%s %ss ← 未通过，跳过\n" "$ip" "$c2" "$rt2"
        c=$c2; rt=$rt2; sz=$sz2
      else
        printf "  %-18s 二次确认 raw http=%s %ss ← 通过\n" "$ip" "$c2" "$rt2"
      fi
    fi
    if [ "$c" = "200" ] && ! slow_resp "$sz" "$rt"; then
      pin_fastly "$ip"
      echo "raw.githubusercontent.com → $ip（Fastly 只钉 raw / release-assets，avatars/objects 未动）"
      return 0
    fi
    if [ "$c" = "200" ]; then
      echo "  $ip 200 但只有 $(awk -v s="$sz" -v t="$rt" 'BEGIN{printf "%.1f", (s+0)/1024/((t+0<=0)?1:t+0)}')KB/s（低于 ${MIN_KBPS}KB/s），跳过"
    fi
    # 与 discover 同口径：只有 ≤1.5s 的干净秒断才进坏名单，限速 / 超时只是这一轮不行
    if [ "$c" = "000" ] && awk -v t="$rt" 'BEGIN{exit !(t+0 <= 1.5)}'; then
      echo "$ip" >> "$POOLBAD"
      echo "  $ip 秒断（≤1.5s），已记进坏名单"
    fi
    [ "$added" = "0" ] && drop_route "$ip"
    sleep "$DISCOVER_GAP"
  done
  echo "Fastly 后备也没试出可用的，保留现有钉定"
  return 1
}

is_ok_code() {
  case "$1" in 200|301|302|404) return 0 ;; *) return 1 ;; esac
}

# v1.4.6：单次失败不足以下结论。这台机器上见过「一两条 3.05s 的 RST、过几分钟自己好」
# 的抽风，单次判死会来回换节点。改成 3 次里过 2 次才算活：第一次过就直接算活（只花 1 次
# 请求），第一次不过才补测两次，两次都过也算活，否则判死。
# v1.5.12：①判定用真实内容（见 probe_url / alive_code），不再拿根路径 301 当活；
#          ②修掉重试分支的隐患：原来 `set -- $(e2e ...)` 会把 $1/$2 覆盖成响应码/耗时，
#            后面的 e2e "$1" "$2" 实际拿响应码当域名去探测，补测必然全 000，等于没有重试。
#            现在先把域名/IP 存进 d / ip 再用。③候选若不在重定向网段（Fastly），先补 /32 再测，
#            否则测到的是裸连而不是过代理的结果。
# 结果放 E2E_CODE / E2E_T
# v1.6.1：探测用的临时 /32 必须用完即撤。以前 ensure_route 补了规则就不管，
# 每测一个候选就在 nat 表里留一条永久规则（实测残留 185.199.108~111.133、151.101.16/112.133）。
# 151.101.* 是 Fastly 共享边缘，留着等于把别的网站也劫持进 ciadpi。
# 注意：真被选中的 IP 会在写 hosts 后由 dyn_apply 重新补回来，所以这里撤掉不会丢规则。
e2e_alive() { # domain ip
  d=$1; ip=$2
  ensure_route "$ip" >/dev/null 2>&1
  added=$?
  e2e_probe "$d" "$ip"
  rc=$?
  [ "$added" = "0" ] && drop_route "$ip"
  return $rc
}

e2e_probe() { # domain ip（内部：假定 /32 已就绪）
  d=$1; ip=$2
  set -- $(e2e "$d" "$ip"); E2E_CODE=$1; E2E_T=$2; E2E_SIZE=$3
  [ -z "$E2E_CODE" ] && E2E_CODE=000
  # v1.6.7：release-assets 的校验目标是「某个版本的 Release 附件」，版本一删这个 URL 就 404。
  # 404 说明的是 URL 失效，不是 IP 死了——旧逻辑把它当死节点，于是每删一次旧 Release 就白换一次钉定。
  # 这里只标记 REL_URL_BAD，钉定保持不动，由 doverify 打一行提示。
  if [ "$d" = "release-assets.githubusercontent.com" ] && [ "$E2E_CODE" = "404" ]; then
    REL_URL_BAD=1
    return 0
  fi
  # v1.6.1：200 但不到 MIN_KBPS 直接判死，不补测——速度慢是持续状态，补测只会白等两轮
  if alive_code "$d" "$E2E_CODE"; then
    if [ "$E2E_CODE" = "200" ] && slow_resp "$E2E_SIZE" "$E2E_T"; then
      return 1
    fi
    return 0
  fi
  # v1.5.4：首个请求就是 000 + 3 秒级耗时 → 这段已在限速态，不再补测另外两次。
  # 限速期的每一次额外请求都在给自己加负载，5 个候选 × 3 次会把限速窗口拉得更长。
  if [ "$E2E_CODE" = "000" ] && throttle_like "$E2E_T"; then return 1; fi
  ok=0
  for k in 1 2; do
    sleep 1
    set -- $(e2e "$d" "$ip"); c=$1; rt=$2; sz=$3
    [ -z "$c" ] && c=000
    if alive_code "$d" "$c" && ! { [ "$c" = "200" ] && slow_resp "$sz" "$rt"; }; then
      ok=$((ok+1)); E2E_CODE=$c; E2E_T=$rt; E2E_SIZE=$sz
    else
      E2E_CODE=$c; E2E_T=$rt; E2E_SIZE=$sz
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
    # v1.6.7：同 doverify——坏节点也会 000 @3s，限速和节点死不能靠单轮区分，靠连续轮数。
    sv=$(pr_get stall_v); [ -z "$sv" ] && sv=0
    sv=$((sv + 1)); pr_set stall_v "$sv"
    if [ "$sv" -lt "$STALL_MAX" ]; then
      # v1.5.7：冷却逐级加长（180 → 360 → 720，上限 1800），别在限速里每 3 分钟再打一轮
      cd=$(cd_set 180)
      echo "候选 IP 全部 000、且耗时都在 3 秒左右 → 判为链路限速，不是节点死。"
      echo "已进入 ${cd}s 冷却，保留现有钉定不动，冷却结束后再试（连续第 ${sv}/${STALL_MAX} 轮）。"
      return 1
    fi
    pr_set stall_v 0
    echo "连续 ${sv} 轮全部 000 且 2.5~7.4s → 不再按限速忍，转判节点坏，试后备候选"
  else
    pr_set stall_v 0
  fi

  if [ -z "$BEST" ]; then
    # v1.5.11：185.199 四个全不活、又不是限速态（限速上面已 return），才去试 Fastly 后备
    try_fastly_raw && return 0
    echo "没有可用节点，稍后再试或手动 sh rotate.sh set"; return 1
  fi
  echo "选用 $BEST，写进 hosts："
  # v1.5.4：Fastly 段只钉 raw，剩下两个域铺 185.199 段里还活着的节点；
  # 只有连 185.199 段一个都不活时才退回「三域全压 Fastly」的最后一手。
  alive185=""
  for ip in $ALIVE; do is_fastly "$ip" && continue; alive185="$alive185 $ip"; done
  if is_fastly "$BEST"; then
    if [ -n "$alive185" ]; then
      # v1.5.8：这里 raw 随后会被 hosts_set_one 改到 Fastly，所以分散时别让 raw 预占 185.199 的 IP，
      # 否则那个 IP 空着、avatars/objects 又挤到一起（实测只剩一个 IP 在用）。
      SPREAD_SKIP_RAW=1
      hosts_set_spread $alive185
      SPREAD_SKIP_RAW=0
      pin_fastly "$BEST"
      echo "Fastly 段 ${BEST} 只钉 raw / release-assets，avatars/objects 走${alive185}"
    else
      # v1.5.11：以前这里把三域全压到 Fastly，实测反而更糟（Fastly 对 avatars/objects 不稳）。
      # 现在只钉 raw + release-assets，其余两域保持原钉不动——把已知能用的组合换成未知的，只会多断两条。
      pin_fastly "$BEST"
      echo "只有 Fastly 段可用：raw / release-assets 钉 ${BEST}，avatars/objects 保持原钉不动"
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
  pr_set cd_step 0
  echo "$(wc -l <"$STATE") 条钉定已分散写入 hosts（首选 $BEST${others:+，其余$others}）"
}

# v1.5.5：候选池动态发现。种子列表来自 ST_POOL_SEEDS，每个种子只打一次真实文件端到端，
# 种子之间隔 ST_DISCOVER_GAP 秒（默认 3），命中的写进 $POOLF，最多保留 ST_POOL_MAX 个。
# v1.5.6：只认 200（根路径 301 不算）；不在 GH_CIDRS 的种子先补 /32 再测，测完撤掉；
#         坏名单只收「干净秒断」——限速 / 超时只是这一轮不行，下次还得再试，不能永久拉黑。
dodiscover() {
  seeds=${ST_POOL_SEEDS:-"185.199.104.133 185.199.105.133 185.199.106.133 185.199.107.133 185.199.112.133 151.101.48.133 151.101.80.133 151.101.112.133"}
  pmax=${ST_POOL_MAX:-3}
  echo "候选池发现（每个种子一次真实文件端到端，间隔 ${DISCOVER_GAP}s）："
  echo "  目标 $DISC_URL（只认 200）"
  found=""; hit=0
  for ip in $seeds; do
    case " $CANDS " in *" $ip "*) echo "  $ip 已在候选里，跳过"; continue ;; esac
    if [ -f "$POOLBAD" ] && grep -qx "$ip" "$POOLBAD" 2>/dev/null; then
      echo "  $ip 在坏名单里，跳过"
      continue
    fi
    ensure_route "$ip"; added=$?
    if [ "$added" = "2" ]; then
      echo "  $ip 补 /32 规则失败，跳过"
      continue
    fi
    set -- $(e2e_file "$DISC_URL" "$ip"); c=$1; rt=$2; sz=$3
    [ -z "$c" ] && c=000
    printf "  %-18s http=%s %ss%s\n" "$ip" "$c" "$rt" "$([ "$c" = "200" ] || echo "  ← 不可用")"
    if [ "$c" = "200" ] && ! slow_resp "$sz" "$rt"; then
      found="$found $ip"; hit=$((hit + 1))
    else
      [ "$c" = "200" ] && echo "  $ip 200 但只有 $(awk -v s="$sz" -v t="$rt" 'BEGIN{printf "%.1f", (s+0)/1024/((t+0<=0)?1:t+0)}')KB/s，低于 ${MIN_KBPS}KB/s，不算命中"
      # 0.0~1.5 秒的 000 是按名字精确阻断（秒断），短期不会自己好；其余不算死
      if [ "$c" = "000" ] && awk -v t="$rt" 'BEGIN{exit !(t+0 <= 1.5)}'; then
        echo "$ip" >> "$POOLBAD"
        echo "  $ip 秒断（≤1.5s），已记进坏名单"
      elif [ "$c" = "000" ] && throttle_like "$rt"; then
        echo "  $ip 像限速（${rt}s），本轮跳过但不下坏名单"
      fi
    fi
    # 临时 /32 测完就撤（命中后真正钉进 hosts 时，dyn_apply 会按需补回来）
    [ "$added" = "0" ] && drop_route "$ip"
    sleep "$DISCOVER_GAP"
  done
  cnt=0
  : > "$POOLF"
  for ip in $found; do
    [ "$cnt" -ge "$pmax" ] && break
    echo "$ip" >> "$POOLF"
    cnt=$((cnt + 1))
  done
  # v1.5.6：手动跑 discover 也要落时间戳，否则哨兵读到 0 会立刻再跑一遍（多打一轮种子）
  date +%s > /data/adb/ghsni-disc-at 2>/dev/null
  echo "本次命中 ${hit} 个，池里保留 ${cnt} 个：$(tr '\n' ' ' < "$POOLF")"
  [ "$hit" -gt 0 ] && return 0
  return 1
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
  if [ -z "$BEST" ]; then
    # v1.5.11：raw 单独重选时也给 Fastly 后备留一条路，否则 185.199 全灭就等于 raw 判死
    if [ "$d" = "raw.githubusercontent.com" ]; then
      try_fastly_raw && return 0
    fi
    echo "没有别的可用候选，保留现有钉定"; return 1
  fi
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
  REL_URL_BAD=0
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
  if [ "$REL_URL_BAD" = "1" ]; then
    echo "  提示：release-assets 返回 404，多半是 REL_URL 指向的旧版本附件已被删除（不是节点死），钉定保持不动"
  fi

  if [ -s "$DEADF" ]; then
    echo "不可用的钉定：$(sort -u "$DEADF" | tr '\n' ' ')"
    rm -f "$DEADF"
    if [ "$ALLFAIL" = "1" ] && [ "$ALLSTALL" = "1" ]; then
      # v1.6.7：不再一口咬定「限速」。实测坏钉定也会 000 @3.07s，跟限速长得一模一样，
      # 旧逻辑于是永远冷却、永远不换，raw 能连续 6/6 全 000 不动。改成计连续轮数：
      # 连续 STALL_MAX 轮还是这个特征，就当节点坏，照常走换节点。
      sv=$(pr_get stall_v); [ -z "$sv" ] && sv=0
      sv=$((sv + 1)); pr_set stall_v "$sv"
      if [ "$sv" -lt "$STALL_MAX" ]; then
        cd=$(cd_set 180)
        echo "全部失败且耗时就卡在 3 秒 → 判为链路限速，不换节点，已进 ${cd}s 冷却（连续第 ${sv}/${STALL_MAX} 轮）"
        return 0
      fi
      pr_set stall_v 0
      echo "连续 ${sv} 轮「全部 000 且耗时 2.5~7.4s」→ 不再按限速忍，转判节点坏，执行换节点"
      doauto
      return $?
    fi
    pr_set stall_v 0
    echo "执行换节点"
    doauto
    return $?
  fi
  rm -f "$DEADF"
  pr_set cache_ok "$(date +%s)"
  pr_set cd_step 0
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
  discover)
    dodiscover
    ;;
  *)
    echo "用法：sh rotate.sh auto | discover | test | verify | set <域名> <IP> | reprobe <域名>"
    ;;
esac
