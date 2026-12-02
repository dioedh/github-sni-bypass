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
[ -f "$MODDIR/probe.sh" ] && . "$MODDIR/probe.sh"
[ -f "$MODDIR/hosts-conf.sh" ] && . "$MODDIR/hosts-conf.sh"

# v1.4.6：本机实测 185.199.112.133 是一触即断（0/3），从候选里去掉；
# 109 / 110 / 111 / 108 都能过（各 5 连打全通，0.6~1.0s），按稳定性排个先后
# v1.5.3：151.101.16.133（Fastly 段）实测对 raw 域名可用（两轮 1.13s / 1.51s），
# 放最后当第五候选——只有前四个都不健康时才会轮到它，避免平时多花一次探测
# v1.6.10：2026-11-30 实测 .154 尾那一批（185.199.108~111.154）四个全通、0.70~0.90s，比 .133 更快；
# .133 那段在被逐个封（109 死 → 110 死）。所以 .154 排前面当首选，.133 留作后备，别只押一条尾数。
CANDS="185.199.109.154 185.199.110.154 185.199.111.154 185.199.108.154 185.199.109.133 185.199.110.133 185.199.111.133 185.199.108.133 151.101.16.133"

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
# v1.6.9：Fastly 段判定统一收进 probe.sh 的 pb_is_fastly（以前 rotate / pick / gh520 各写一份）
is_fastly() { pb_is_fastly "$1"; }

# v1.6.10：钉定域「窗口失败率」，与 gh520.sh 的 gh_win 同一套口径。
# 旧逻辑单轮失败就 doauto 换节点：间歇死的 IP 每轮都「3 次里 2 过」永不触发，
# 而一次限速抖动又被当死节点换掉（换来换去还越换越差）。现在按域名跨轮记最近 N 轮结果，
# 失败累计到阈值才换。文件和 github.com 的窗口分开存，互不干扰。
# PINWIN 由 hosts-conf.sh 定义（v2.1.7 路径集中）
PIN_WIN_N=${ST_PIN_WIN_N:-6}
PIN_WIN_FAIL=${ST_PIN_WIN_FAIL:-3}
pinwin() { # 域名 1|0 -> 输出窗口内失败数
  pb_win_dom "$PINWIN" "$PIN_WIN_N" "$1" "$2"
}
pin_avoid() { # ip -> 0 = 命中钉定规避名单（PIN_AVOID）
  pb_in_list "${PIN_AVOID:-}" "$1"
}

# v1.5.5：候选池动态发现的结果接在这里。写死的 4+1 个 IP 一旦被撤或被限死，
# 轮换就无处可去；discover 探测到的可用 IP 会落到这个文件，下次启动就并进候选。
POOLF=$POOL
POOLBAD=$POOL_BAD
# v1.6.11：慢爬的两个状态文件——环形游标 + 评分表（ip 码 耗时 ts）。
POOLIDX=$POOL_IDX
POOLSCORE=$POOL_SCORE
if [ -f "$POOLF" ]; then
  while read -r ip; do
    [ -z "$ip" ] && continue
    case " $CANDS " in *" $ip "*) continue ;; esac
    CANDS="$CANDS $ip"
  done < "$POOLF"
fi
# v1.6.11：慢爬评分表优先并入——取 TTL 内判活（200）的，按耗时升序取前 ST_POOL_MAX 个。
# 这样「种子表随便大、真正参与选路的只有得分最高的 6 个」这条出口闸门才生效；
# 评分缺失（刚装、刚清）时本段不产出任何东西，退化成只用写死的 CANDS，不影响启动。
if [ -f "$POOLSCORE" ]; then
  _ps_now=$(date +%s); _ps_ttl=${ST_POOL_TTL:-3600}; _ps_max=${ST_POOL_MAX:-6}
  _ps_best=$(awk -v now="$_ps_now" -v ttl="$_ps_ttl" \
    '$2 == "200" && (now - $4) <= ttl { printf "%s %s\n", $3, $1 }' "$POOLSCORE" 2>/dev/null \
    | sort -n | awk -v m="$_ps_max" 'NR <= m { print $2 }')
  for ip in $_ps_best; do
    case " $CANDS " in *" $ip "*) continue ;; esac
    CANDS="$CANDS $ip"
  done
fi
DISCOVER_GAP=${ST_DISCOVER_GAP:-3}
# v1.6.1：候选「返 200 但慢得离谱」也算不可用。实测 151.101.112.133 返 200 却耗 20.0s，
# 只认响应码会把它当好节点钉上去，然后整条 raw 通路就卡在 20 秒。
# 阈值沿用哨兵那套 ST_MIN_KBPS（默认 10KB/s），只对「真的拿到字节的 200」生效。
MIN_KBPS=${ST_MIN_KBPS:-10}
# v1.6.9：以下四个判定统一走 probe.sh，删掉本文件里那份重复实现
slow_resp() { pb_slow "$1" "$2"; }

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
probe_url() { pb_url "$1"; }

# 该域名「算活」的响应码：raw / avatars / release-assets 必须 200（真拿到字节）；
# objects 没有公开文件可打，仍按 301/302/404 认
alive_code() { pb_code_ok "$1" "$2"; }

# 端到端：走代理（uid 2000）访问指定钉定的真实内容，输出 "响应码 耗时 字节数"
# v1.6.9：底层换成 pb_one（它返回「码 字节 耗时」），这里换回旧顺序，
# 免得 doauto / doverify / doreprobe 里几十处解析全要跟着改。
e2e() { # domain ip -> "响应码 耗时 字节数"
  # v3.2.0：IPv6 按地址族分流。内核没有 nat6，ciadpi 也拿不到 IPv6 的原始目的地址，
  # 所以 v6 流量天生不走代理——对 v6 用 su 2000 去测，测的是「代理」这条根本不存在 v6 的路，
  # 结果恒为 000，会把健康的 v6 钉定判死并来回换段（实测 raw 在 8002/8003 之间反复）。
  case "$2" in
    *:*)
      _u=$(pb_url "$1"); _r="[$2]"; _L=""
      [ "$1" = "release-assets.githubusercontent.com" ] && _L="-L"
      _o=$(curl -6 -s $_L -o /dev/null -m 6 --resolve "$1:443:$_r" \
             -w '%{http_code} %{time_total} %{size_download}' "$_u" 2>/dev/null)
      [ -z "$_o" ] && _o="000 0 0"
      echo "$_o"; return 0 ;;
  esac
  set -- $(pb_one "$1" "$2")
  [ -z "$1" ] && set -- 000 0 0
  echo "$1 $3 $2"
}

# 2.5~7.4 秒 → 限速/慢死特征（v1.6.5 把 4.2s 上界放宽，与 sentinel 的 classify 对齐：实测限速期也有 6s 慢死）
throttle_like() { pb_throttle_like "$1"; }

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

# 保证候选 IP 有重定向规则：返回 0=这次补的（测完失败要撤），1=本来就有，2=补失败
ensure_route() { pb_ensure_route "$1"; }

drop_route() { pb_drop_route "$1"; }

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
  echo "185.199 段没有可用节点，试 raw 专用 Fastly 后备（最多 ${FTRY_MAX} 个）："
  # v3.0.9：坏名单只降优先级，不能一票否决。实测 151.101.112.133 直连 301@0.87s 完全可用，
  # 却因为早前一次秒断留在坏名单里被硬跳过，结果 185.199 全灭时 raw 一条活路都没有。
  # 先跑干净候选，都不通再把坏名单里的重测一遍，通了就顺手从坏名单里摘掉。
  for _fmode in clean bad; do
  tries=0
  for ip in $FASTLY_RAW; do
    [ "$tries" -ge "$FTRY_MAX" ] && break
    _fbad=0
    if [ -f "$POOLBAD" ] && grep -qx "$ip" "$POOLBAD" 2>/dev/null; then _fbad=1; fi
    if [ "$_fmode" = "clean" ] && [ "$_fbad" = "1" ]; then
      echo "  $ip 在坏名单里，跳过"
      continue
    fi
    if [ "$_fmode" = "bad" ] && [ "$_fbad" = "0" ]; then continue; fi
    [ "$_fmode" = "bad" ] && echo "  $ip 在坏名单里，干净候选全不通，重测一次"
    # v3.0.9：Fastly 后备也必须直连优先。只认「经代理 200」时，实测 151.101.112.133
    # （直连 301@0.87s、完全可用）被判死，而 185.199 段同时全灭，raw 就没有任何出路。
    if [ "${ST_DIRECT_FIRST:-1}" = "1" ] && command -v dyn_direct_ok >/dev/null 2>&1; then
      DYND_CODE=""
      if dyn_direct_ok "$ip" raw.githubusercontent.com 1; then
        printf "  %-18s raw 直连 %s ← 通过\n" "$ip" "${DYND_CODE:-?}"
        pin_fastly "$ip"
        if [ "$_fbad" = "1" ] && [ -f "$POOLBAD" ]; then
          grep -vx "$ip" "$POOLBAD" > "$POOLBAD.t" 2>/dev/null; mv -f "$POOLBAD.t" "$POOLBAD" 2>/dev/null
        fi
        echo "raw.githubusercontent.com → $ip（直连优先；Fastly 只钉 raw / release-assets）"
        return 0
      fi
      printf "  %-18s raw 直连 %s ← 不可用\n" "$ip" "${DYND_CODE:-000}"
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
      if [ "$_fbad" = "1" ] && [ -f "$POOLBAD" ]; then
        grep -vx "$ip" "$POOLBAD" > "$POOLBAD.t" 2>/dev/null; mv -f "$POOLBAD.t" "$POOLBAD" 2>/dev/null
      fi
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
  done
  echo "Fastly 后备也没试出可用的，保留现有钉定"
  return 1
}

# v1.6.9：is_ok_code 已删除——判定口径统一在 probe.sh 的 pb_code_ok，
# 留着这份会有两套「什么码算活」的定义，正是重构要消灭的东西。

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
  E2E_DIRECT_ONLY=0
  # v3.2.0：直连结果不再直接判「健康」。原来直连能通就 return 0，等于把「代理不通」掩盖成可用——
  # 实测 github.com 直连 200@0.2s、代理 000@6s，就是这么被盖住的。现在直连只用来决定
  # 「这个 IP 能不能走直连旁路」（交给 dyn_apply），可用与否一律由代理路径说了算。
  if [ "${ST_DIRECT_FIRST:-1}" = "1" ] && command -v dyn_direct_ok >/dev/null 2>&1; then
    DYND_CODE=""
    # v3.0.9：这里必须 force 重探。缓存命中时旧实现回 200，等于把死 IP 报成健康，
    # 实测 raw 钉在死掉的 185.199.109.133 上，校验却显示 200@0s，一直没人换。
    if dyn_direct_ok "$ip" "$d" 1; then
      E2E_DIRECT_ONLY=1
      E2E_DCODE=${DYND_CODE:-000}
    fi
  fi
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
  # v1.7.2：api 例外。/rate_limit 只有约 680 B，按 KB/s 怎么算都是「太慢」，
  # 但它是真 200 + 真 JSON，速率对此域没有意义（不传大文件）。
  if alive_code "$d" "$E2E_CODE"; then
    if [ "$E2E_CODE" = "200" ] && [ "$d" != "api.github.com" ] && slow_resp "$E2E_SIZE" "$E2E_T"; then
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
    if alive_code "$d" "$c" && ! { [ "$c" = "200" ] && [ "$d" != "api.github.com" ] && slow_resp "$sz" "$rt"; }; then
      ok=$((ok+1)); E2E_CODE=$c; E2E_T=$rt; E2E_SIZE=$sz
    else
      E2E_CODE=$c; E2E_T=$rt; E2E_SIZE=$sz
    fi
  done
  [ "$ok" -ge 2 ] && return 0
  return 1
}

doauto() {
  # v1.6.9：候选不再串行逐个测。原来 5~8 个候选每个打两次真实请求 + 1 秒间隔，
  # 一轮十几到几十秒，而且 BEST 取的是「候选表里第一个活的」而不是最快的。
  # 现在交给 pick.sh 并发测速：一轮按最慢的那个算（默认 8s 超时），返回按耗时排好序的表，
  # 前 ST_AUTO_CONFIRM 名各再打一次做二次确认（对齐老逻辑「单次失败不足以下结论」）。
  echo "测节点（并发测速，http = 走代理实测真实内容，按耗时排序）："
  AUTO_CONFIRM=${ST_AUTO_CONFIRM:-2}
  ROWSF=/data/local/tmp/.ghsni-auto-rows
  sh "$MODDIR/pick.sh" -t -c "$AUTO_CONFIRM" raw $CANDS > "$ROWSF" 2>/dev/null
  if [ ! -s "$ROWSF" ]; then
    echo "并发测速没有返回结果（pick.sh 异常或全部无响应），保持现有钉定不动"
    return 1
  fi

  BEST=""; ALIVE=""; ALLFAIL=1; ALLSTALL=1
  while IFS='|' read -r ip alive code rt spd added; do
    [ -z "$ip" ] && continue
    # v1.6.10：规避名单里的 IP 不参与选优（别把已知不可靠的地址又钉回去）
    if pin_avoid "$ip"; then
      printf "  %-18s ← 在规避名单（PIN_AVOID），跳过\n" "$ip"
      continue
    fi
    [ -z "$code" ] && code=000
    mark=""
    [ "$alive" = "1" ] || mark="  ← 不可用"
    printf "  %-18s http=%s %ss%s\n" "$ip" "$code" "$rt" "$mark"
    if [ "$alive" = "1" ]; then
      # v2.2.7：只有 GitHub 内容段（185.199.*）与 Fastly（151.101.*）能当资源域节点。
      # api 的 20.205.x、主站 20.233.x / 140.82.x 实测对 objects/avatars 返 000，
      # 一旦被选成 BEST 铺下去，资源域整条断。pick 的候选表里会混进这些地址，必须在这里挡掉。
      case "$ip" in
        185.199.*|151.101.*) ;;
        *) printf "  %-18s ← 非内容段（%s），跳过\n" "$ip" "$code"; continue ;;
      esac
      ALLFAIL=0
      ALIVE="$ALIVE $ip"
      [ -z "$BEST" ] && BEST=$ip
    fi
    # 只要有一项不像「限速」特征，就排除限速判定
    # v1.4.7：只看 http 与耗时，不再看 tcp。实测见过「tcp 连得上、http 全 000 且卡 3 秒」
    # 的限速期，原来那条 tcp 条件会让限速判定失效，结果白白换节点还清掉缓存
    if [ "$code" != "000" ] || ! throttle_like "$rt"; then ALLSTALL=0; fi
  done < "$ROWSF"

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
  # v1.6.10：整轮重选完成，各域失败窗口清零（新钉定要重新开始累计）
  : > "$PINWIN" 2>/dev/null
  echo "$(wc -l <"$STATE") 条钉定已分散写入 hosts（首选 $BEST${others:+，其余$others}）"

  # v1.6.9：钉上后延迟复验。实测有地址「测的这一刻 200 @0.7s，钉上去 40 秒后就 000 @3.07s」，
  # 而 pick 的二次确认（-c 2，间隔 3 秒）窗口太短，看不出这种寿命。写 hosts 后延迟
  # ST_POSTPIN_DELAY（默认 90）秒再跑一次 reprobe，不看 verify 的 600 秒缓存。
  # 用标记文件防重：verify 失败会连着调几轮 auto，不防重会堆出一串 sleep。
  delay=${ST_POSTPIN_DELAY:-90}
  PPF=/data/local/tmp/.ghsni-postpin
  if [ "$delay" -gt 0 ] 2>/dev/null && [ ! -f "$PPF" ]; then
    : > "$PPF"
    echo "已排延迟复验：${delay}s 后重测 raw（防短命 IP）"
    (
      sleep "$delay"
      rm -f "$PPF"
      sh "$MODDIR/rotate.sh" reprobe raw.githubusercontent.com 2>&1 | sed "s|^|$(date '+%F %T') [postpin] |" >> "${LOGF:-/data/adb/ghsni.log}"
    ) &
  fi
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
  date +%s > "$DISC_AT" 2>/dev/null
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
  # v3.1.0：v4 走投无路时立刻用 IPv6 备用通道接管（只对 PIN_LIST6 里有 AAAA 的域）。
  # v6_guard 是「600s 巡检 + 窗口失败」触发，实测 raw 的 SNI 被封时 v4 全 000、
  # 同域 IPv6 0.9s 就 200，等巡检窗口等于让用户干等十分钟。
  v6_failover() {
    _vd=$1
    [ "${ST_V6:-1}" = "1" ] && [ -n "$PIN_LIST6" ] || return 1
    _vc_all=$(printf '%s\n' "$PIN_LIST6" | awk -F= -v x="$_vd" '$1==x{print $2}')
    [ -z "$_vc_all" ] && return 1
    # v3.2.2：v6 必须「两次连续通过」才算可用。原来单次探测、2xx/3xx/4xx 都算活，
    # 而本机这一段 v6 是「TCP 能通、TLS 一分钟内又被掐」——单次 301 立刻判活，钉上去
    # 几十秒后 000，再切下一段 v6，形成「v6 段之间无限轮换，v4 明明可用却永不回头」。
    # 实测：ping6 204ms 通、HTTPS 6s 超时；同刻 v4 代理 raw 200@1.0s / github 200@0.9s。
    for _va in $_vc_all; do
      _vok=1
      for _vk in 1 2; do
        _vcode=$(curl -6 -s -o /dev/null -m 5 -w '%{http_code}' --resolve "$_vd:443:[$_va]" "https://$_vd/" 2>/dev/null)
        case "$_vcode" in 2*|3*|4*) : ;; *) _vok=0; break ;; esac
        [ "$_vk" = "1" ] && sleep 2
      done
      [ "$_vok" = "1" ] || { echo "  $_va v6 单次可用但不稳定，跳过"; continue; }
      hosts_set_one "$_vd" "$_va"
      echo "$_vd → $_va（IPv6 备用通道 ${_vcode}，两次连续通过），已写入 hosts"
      return 0
    done
    return 1
  }
  cur=$(awk -v d="$d" '$1 == d {print $2}' "$STATE" 2>/dev/null)
  echo "重选 $d 的钉定（当前 ${cur:-无}）："
  BEST=""
  # v3.0.7：原先是 9 个候选逐个 e2e（每个 3 次），一次重选要 20s 以上；哨兵 120s 一轮里
  # 重选两个域就把这轮拖到 40s+。改成 pb_batch 并发粗筛（一次 3s 拿到全部响应码与耗时），
  # 只对最快的 3 个做 e2e 二次确认。
  _cands=""
  for ip in $CANDS; do
    [ "$ip" = "$cur" ] && continue
    # v1.5.4：非 raw 域不接受 Fastly 段（该段对 avatars/objects 不稳）
    if is_fastly "$ip" && [ "$d" != "raw.githubusercontent.com" ]; then continue; fi
    _cands="$_cands $ip"
  done
  # v3.0.9：直连优先的时段里，pb_batch（走代理）会把直连可用的 IP 系统性判死：
  # 实测 185.199 段全灭、Fastly 分片握手被丢，唯独 151.101.112.133 直连 301@0.87s，
  # 但代理粗筛一个都不过，于是重选永远选不出东西。所以先按直连实测挑最快，再谈代理。
  if [ "${ST_DIRECT_FIRST:-1}" = "1" ] && command -v dyn_direct_ok >/dev/null 2>&1; then
    _dbest=""; _dt=99
    for ip in $_cands; do
      DYND_CODE=""
      dyn_direct_ok "$ip" "$d" 1 || continue
      # 耗时由 dyn_direct_ok 一起量好（DYND_T），不再重复发一次请求。
      _t=${DYND_T:-9}
      [ -z "$_t" ] && _t=9
      printf "  %-18s http=%s 直连 %ss\n" "$ip" "${DYND_CODE:-?}" "$_t"
      # 不能把 "耗时 IP" 拼成串再用 printf 摊开：printf 是对每个参数轮流套格式，
      # 会变成一列单值，后面按两列过滤就永远是空（v3.0.9 初版就栽在这）。
      if [ -z "$_dbest" ] || awk -v a="$_t" -v b="$_dt" 'BEGIN{exit !(a+0 < b+0)}'; then
        _dbest=$ip; _dt=$_t
      fi
    done
    if [ -n "$_dbest" ]; then
      hosts_set_one "$d" "$_dbest"
      echo "$d → $_dbest（直连可用 ${_dt}s，不接管 443），已写入 hosts"
      return 0
    fi
    echo "  直连都不通，转代理粗筛"
  fi
  _res=$(pb_batch "$d" $_cands 2>/dev/null)
  # pb_batch 会给不在网段里的 IP 临时补 /32，测完要撤；真正钉上后 dyn_apply 会补回来
  for ip in $_cands; do
    _ar=$(printf '%s\n' "$_res" | awk -F'|' -v x="$ip" '$1 == x {print $6}')
    [ "$_ar" = "0" ] && pb_drop_route "$ip"
  done
  _top=$(printf '%s\n' "$_res" | awk -F'|' '$2 == 1 {print $4 " " $1}' | sort -n | head -n 3 | awk '{print $2}')
  if [ -z "$_top" ]; then
    # v3.0.9：原来这里退回「全部候选逐个三轮确认」，9 个 × 3 次探测在限速期能拖 40s+，
    # 正好把这一轮哨兵占满；而且直连优先时段本来就走不到代理这条路。raw 直接交 Fastly 后备。
    # v3.1.0：先看 IPv6（v4 被按 SNI 封时段唯一活路），再谈 Fastly。
    v6_failover "$d" && return 0
    if [ "$d" = "raw.githubusercontent.com" ]; then
      try_fastly_raw && return 0
    fi
    echo "  代理粗筛没有可用候选，保留现有钉定"; return 1
  fi
  for ip in $_top; do
    e2e_alive "$d" "$ip"; a=$?
    printf "  %-18s http=%s %ss%s\n" "$ip" "$E2E_CODE" "$E2E_T" "$([ "$a" = "0" ] || echo "  ← 3 次里不足 2 次")"
    if [ "$a" = "0" ]; then BEST=$ip; break; fi
  done
  if [ -z "$BEST" ]; then
    # v1.5.11：raw 单独重选时也给 Fastly 后备留一条路，否则 185.199 全灭就等于 raw 判死
    # v3.1.0：v4 全灭先试 IPv6 备用通道
    v6_failover "$d" && return 0
    if [ "$d" = "raw.githubusercontent.com" ]; then
      try_fastly_raw && return 0
    fi
    echo "没有别的可用候选，保留现有钉定"; return 1
  fi
  hosts_set_one "$d" "$BEST"
  echo "$d → $BEST，已写入 hosts"
}

# v1.7.2：api.github.com 单独重选。
# 它不能跟图片域共用候选：185.199 段和 151.101（Fastly）对 api 返 404（HTML 错误页），
# 140.82 段里 .3/.4 会 301 回 github.com 主站。所以走独立候选表 API_CANDS，
# 且只认 200（见 probe.sh 的 api 分支），第一个通过的钉上。
api_repin() {
  d=api.github.com
  state_init
  cur=$(awk -v d="$d" '$1 == d {print $2}' "$STATE" 2>/dev/null)
  echo "重选 $d 的钉定（当前 ${cur:-无}）："
  if [ -z "${API_CANDS:-}" ]; then
    echo "  API_CANDS 为空，保留现有钉定"
    return 1
  fi
  # v1.7.2：循环变量不能叫 ip——e2e_alive / hosts_set_one 内部会改写全局 ip，
  # 实测导致回显的 IP 被换成别的域的值（写进 hosts 的是对的，日志却骗人）。
  for _ap_ip in $API_CANDS; do
    [ "$_ap_ip" = "$cur" ] && continue
    e2e_alive "$d" "$_ap_ip"; a=$?
    printf "  %-18s http=%s %ss%s\n" "$_ap_ip" "$E2E_CODE" "$E2E_T" "$([ "$a" = "0" ] || echo "  ← 不可用")"
    if [ "$a" = "0" ]; then
      hosts_set_one "$d" "$_ap_ip"
      echo "$d → $_ap_ip，已写入 hosts"
      return 0
    fi
  done
  echo "  独立候选都不通，保留现有钉定"
  return 1
}

# v1.6.8：github.com 主站不在四个钉定域里（它由 gh520 的加速表管），但 release 附件的 302
# 是 github.com 发起的，主站一死附件就下不动，而 verify 会报「钉定全部可用」——这次的坑就是这样
# 被盖住的（20.247.166.64 连续 000@3.06s，四域全绿）。这里只读旁路探一次，只打印结论，
# 不改钉定、不参与 ALLFAIL、不写 cache_ok。
# v3.0.2：静态域（头像/图片/样式）最近一次探测结果，每行「域名 响应码 时间戳」。
# 只给 WebUI 只读显示用；不参与任何换节点 / 坏名单判定。
static_mark() { # 域名 响应码
  _f=${STATIC_STATE:-/data/adb/ghsni-static}
  { [ -f "$_f" ] && awk -v d="$1" '$1 != d' "$_f"; echo "$1 $2 $(date +%s)"; } > "$_f.t" 2>/dev/null \
    && mv "$_f.t" "$_f" 2>/dev/null
  rm -f "$_f.t"
}

gh_main_bypass() {
  [ "${GHACC:-1}" = "1" ] || return 0
  [ -f "$STATE_ACC" ] || return 0
  ghip=$(awk '$1 == "github.com" {print $2; exit}' "$STATE_ACC" 2>/dev/null)
  [ -z "$ghip" ] && return 0
  gho=$(su 2000 -c "curl -s -o /dev/null -m 8 -w '%{http_code} %{time_total}' --resolve github.com:443:$ghip https://github.com/" 2>/dev/null)
  [ -z "$gho" ] && gho="000 0"
  gcode=${gho%% *}; grt=${gho##* }
  case "$gcode" in
    200|301|302) printf "  %-32s %-18s http=%s %ss（主站旁路，不参与钉定判定）\n" "github.com" "$ghip" "$gcode" "$grt" ;;
    # v3.1.0：主站 IP 以前只每 2 小时的 520 同步才校验，中间死掉就一直 000 到下次同步。
    # 实测 20.205.243.166 死了整段时间，同刻 20.27.177.113 只有 0.95s，而 verify 只打一行提示。
    # 现在不通就自己拉一次 520 同步（后台、限流 10 分钟一次），不让主站干等两小时。
    *)
      printf "  %-32s %-18s http=%s %ss  ← 主站不通，触发加速表重选\n" "github.com" "$ghip" "${gcode:-000}" "$grt"
      _gs=${GHREPIN_STAMP:-/data/adb/ghsni-ghrepin.stamp}
      _gn=$(date +%s); _gl=$(cat "$_gs" 2>/dev/null); _gl=${_gl:-0}
      if [ $((_gn - _gl)) -ge 600 ]; then
        echo "$_gn" > "$_gs" 2>/dev/null
        ( sh "$MODDIR/gh520.sh" sync >/dev/null 2>&1 & ) 
        echo "  → 已后台触发 gh520 sync 重选主站 IP"
      fi
      ;;
  esac
  return 0
}

doverify() {
  light=$1
  ttl=${VERIFY_CACHE_TTL:-600}
  # v1.6.8：代理未就绪时不做任何判定。ciadpi 刚被 service.sh 拉起、1081 还没开始转发的那几秒，
  # 所有请求都是 000 @0.0003s（连接立即被拒），这时判死会把好钉定换掉 —— 实测把
  # 185.199.109.133 误换成 151.101.48.133（Fastly 段，钉上几十秒就会死）。
  # 放在缓存判断之前：代理都没了，也不该报「钉定全部可用」。
  if [ -z "$(pidof ciadpi)" ]; then
    echo "代理进程未就绪（ciadpi 不存在），跳过本次钉定校验：不判死、不换 IP"
    return 0
  fi
  if command -v netstat >/dev/null 2>&1; then
    if ! netstat -tln 2>/dev/null | grep -q ":$(( ${CIPORT:-1081} )) "; then
      echo "代理端口 ${CIPORT:-1081} 未监听，跳过本次钉定校验：不判死、不换 IP"
      return 0
    fi
  fi
  age=$(pr_cache_age)
  # v1.4.8：cache_ok 现在只由 verify 自己写。哨兵那轮探测的结论记在 probe_ok，
  # 那里只测了 raw 一个域，不能拿来判定「钉定全部可用」——否则钉定校验会被长期跳过。
  if [ -n "$age" ] && [ "$age" -lt "$ttl" ]; then
    echo "复用 ${age} 秒前的 verify 结论：钉定节点全部可用（${ttl} 秒内不重复探测）"
    gh_main_bypass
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
  WATCH=0
  # v3.0.6：端到端探测改成「并行取数、串行判定」。
  # 原来 6 条钉定逐条串行（每条 e2e 最长 3 次请求，非 light 还要再加一次 tcptest 最多 3s），
  # 一轮十几到二十几秒，全压在哨兵 tick 上。现在同时探测、各自写独立结果文件，
  # 判定仍按 STATE 原顺序在父进程里跑——打印、窗口失败率、坏名单、换节点的顺序与口径都不变。
  # 并发度 GHSNI_VERIFY_CONC 默认 3：探测密度不宜一次打太满，限速期更要防放大误判。
  VF="${GHSNI_TMP:-/data/local/tmp}/.ghsni-vf.$$"
  rm -f "$VF".* 2>/dev/null
  _vc=${GHSNI_VERIFY_CONC:-3}
  case "$_vc" in ''|*[!0-9]*) _vc=3 ;; esac
  [ "$_vc" -ge 1 ] 2>/dev/null || _vc=3
  _vn=0; _vi=0
  while read -r _vd _vip; do
    [ -z "$_vd" ] && continue
    case "$_vd" in \#*) continue ;; esac
    [ -z "$_vip" ] && continue
    _vi=$((_vi + 1))
    if pin_avoid "$_vip"; then
      printf 'A|%s|%s\n' "$_vd" "$_vip" > "$VF.$_vi"
      continue
    fi
    (
      e2e_alive "$_vd" "$_vip"; _rc=$?
      _t=""
      if [ -z "$light" ]; then
        # v1.7.2：api.github.com 不测裸链——tcptest 固定用 raw 的 SNI 打这个 IP，
        # 对 api 的节点没有意义，测出来还会把它误判成「内容通但裸链 0」直接进 DEADF。
        if [ "$_vd" = "api.github.com" ]; then _t="-"
        else _t=$(tcptest "$_vip"); [ -z "$_t" ] && _t=0.000000; fi
      fi
      printf 'R|%s|%s|%s|%s|%s|%s|%s\n' "$_vd" "$_vip" "$_rc" "${E2E_CODE:-000}" "${E2E_T:-0}" "$_t" "${REL_URL_BAD:-0}" > "$VF.$_vi"
    ) &
    _vn=$((_vn + 1))
    [ "$_vn" -ge "$_vc" ] && { wait; _vn=0; }
  done < "$STATE"
  wait
  _vi=0
  while read -r d ip; do
    [ -z "$d" ] && continue
    case "$d" in \#*) continue ;; esac
    [ -z "$ip" ] && continue
    _vi=$((_vi + 1))
    _kind=""; _rc=1; _c="000"; _rt="0"; _t=""; _rb=0
    [ -f "$VF.$_vi" ] && IFS='|' read -r _kind _d2 _ip2 _rc _c _rt _t _rb < "$VF.$_vi"
    # v1.6.10：规避名单里的 IP 不看本次通不通，直接算要换（它通的时候也只是一时）
    if [ "$_kind" = "A" ]; then
      printf "  %-32s %-18s ← 在规避名单（PIN_AVOID），直接换\n" "$d" "$ip"
      echo "$ip $d" >> "$DEADF"
      continue
    fi
    if [ "$_kind" != "R" ]; then
      # 极端情况：子 shell 没落结果（被外部 kill 等）。不判死，只记一次失败观望，下轮重测。
      printf "  %-32s %-18s 探测无结果，按失败观望\n" "$d" "$ip"
      pinwin "$d" 1 >/dev/null
      ALLFAIL=0; WATCH=1
      continue
    fi
    alive=$_rc; c=$_c; rt=$_rt; t=$_t
    [ "$_rb" = "1" ] && REL_URL_BAD=1
    if [ -n "$light" ]; then
      printf "  %-32s %-18s http=%s %ss%s\n" "$d" "$ip" "$c" "$rt" "$([ "$alive" = "0" ] || echo "  ← 3 次里不足 2 次")"
    else
      printf "  %-32s %-18s tcp=%-9s http=%s %ss%s\n" "$d" "$ip" "$t" "$c" "$rt" "$([ "$alive" = "0" ] || echo "  ← 3 次里不足 2 次")"
    fi
    # v3.0.2：static / track 组只记录本次结果，不进窗口失败率、不进 DEADF、不换 IP。
    # 以前 avatars 与 raw 同权：最近 6 轮里挂 3 次就全局换节点，等于为一张头像
    # 把还能用的 raw 钉定一起换掉——这正是 C 组要单独拆出来的原因。
    if ! pb_fatal "$d"; then
      static_mark "$d" "$c"
      [ "$alive" = "0" ] && ALLFAIL=0
      [ "$c" = "000" ] || ALLSTALL=0
      continue
    fi
    # v3.0.7：raw 钉在 Fastly 段时不吃窗口观望。Fastly 对 raw 是整段 RST 或整段通，
    # 实测 151.101.48.133 失效后要连续 2 轮（ST_INTERVAL=3600s）才换，raw 会 000 两小时，
    # 而同一时刻 185.199 段 0.5s 就能通。所以这里失败一次就换，交回 185.199 主段候选。
    if [ "$d" = "raw.githubusercontent.com" ] && [ "$alive" = "0" ] && is_fastly "$ip"; then
      echo "      ↑ raw 钉在 Fastly 段且本次不通，不等窗口，立即换 IP"
      pinwin "$d" 1 >/dev/null
      echo "$ip $d" >> "$DEADF"
      ALLFAIL=0
      continue
    fi
    # v1.6.10：窗口失败率判定。本轮成功记 1；失败记 0，只有最近 PIN_WIN_N 轮里
    # 失败达 PIN_WIN_FAIL 才真正换 IP，否则只记「观望」，不打断现有钉定。
    if [ "$alive" = "0" ] && { [ -n "$light" ] || [ "$d" = "api.github.com" ] || [ "$t" != "0.000000" ]; }; then
      pinwin "$d" 1 >/dev/null
      ALLFAIL=0
    elif [ "$alive" = "0" ]; then
      # 内容通但裸链建连是 0（原逻辑也判死），这类不进窗口，直接换
      pinwin "$d" 1 >/dev/null
      echo "$ip $d" >> "$DEADF"
    else
      nf=$(pinwin "$d" 0)
      if [ "$nf" -ge "$PIN_WIN_FAIL" ]; then
        echo "      ↑ 最近 ${PIN_WIN_N} 轮里失败 ${nf} 次（≥${PIN_WIN_FAIL}），判为不可靠，换 IP"
        echo "$ip $d" >> "$DEADF"
      else
        echo "      ↑ 最近 ${PIN_WIN_N} 轮里失败 ${nf}/${PIN_WIN_FAIL} 次，未达阈值，先观望不换"
        WATCH=1
      fi
    fi
    if [ "$c" != "000" ] || ! throttle_like "$rt"; then ALLSTALL=0; fi
  done < "$STATE"
  rm -f "$VF".* 2>/dev/null
  if [ "$REL_URL_BAD" = "1" ]; then
    echo "  提示：release-assets 返回 404，多半是 REL_URL 指向的旧版本附件已被删除（不是节点死），钉定保持不动"
  fi
  gh_main_bypass

  if [ -s "$DEADF" ]; then
    # v1.7.2：api 的死活不参与全局换节点。全局换节点会走 hosts_set_spread，把 185.199 段的 IP
    # 铺给所有域——而 185.199 对 api 返 404，钉上去等于静默返回错误页，比不通更糟。
    # 这里把 api 的失败单独拆出来，交给 api_repin 用自己的候选段处理。
    awk '$2 == "api.github.com"' "$DEADF" > "$DEADF.api" 2>/dev/null
    awk '$2 != "api.github.com"' "$DEADF" > "$DEADF.rest" 2>/dev/null
    if [ -s "$DEADF.api" ]; then
      echo "api.github.com 当前钉定 $(awk '{print $1}' "$DEADF.api" | tr '\n' ' ')不可用，单独重选（不触发全局换节点）"
      api_repin
    fi
    if [ ! -s "$DEADF.rest" ]; then
      rm -f "$DEADF" "$DEADF.api" "$DEADF.rest"
      echo "除 api 外其余钉定均正常，本轮不换节点"
      return 0
    fi
    mv "$DEADF.rest" "$DEADF"
    rm -f "$DEADF.api"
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
  # v1.6.10：本轮有失败但都在窗口观望期 → 不换 IP、不写「全部可用」缓存，
  # 让下一次校验（pin 收紧到 300s）尽快再测，把失败次数攒够再决定。
  if [ "${WATCH:-0}" = "1" ]; then
    echo "本轮有钉定失败但未达窗口阈值（${PIN_WIN_FAIL}/${PIN_WIN_N}），保留现有钉定，下轮继续累计"
    return 0
  fi
  pr_set cache_ok "$(date +%s)"
  pr_set cd_step 0
  echo "钉定节点全部可用，无需处理"
}

# v1.6.11：候选池慢爬。哨兵 tick 每 ST_POOL_TICK 秒调一次，每次只碰一个种子、环形轮转，
# 用不到的时候把 30 个候选慢慢过一遍。判据只有「通 / 不通」——不按速率排序存，
# 因为 IP 是分钟级变化的，慢慢爬出来的快慢必然过期；挑最快仍由 30 秒的实时竞速负责。
# 结果写 score 表（ip 码 耗时 ts），选路时由文件开头那段 awk 取 TTL 内最快的 top-N；
# 干净秒断（≤1.5s 的 000）直接进坏名单，之后整轮跳过，池子会自己收缩。
pooltick() { # [本次测几个，默认 1]
  _pt_batch=${1:-1}
  case "$_pt_batch" in ''|*[!0-9]*) _pt_batch=1 ;; esac
  [ "$_pt_batch" -ge 1 ] 2>/dev/null || _pt_batch=1
  _pt_seeds=${ST_POOL_SEEDS:-}
  [ -n "$_pt_seeds" ] || { echo "pooltick：无种子"; return 0; }
  _pt_n=0; for _pt_s in $_pt_seeds; do _pt_n=$((_pt_n + 1)); done
  [ "$_pt_n" -gt 0 ] || return 0
  _pt_done=0
  while [ "$_pt_done" -lt "$_pt_batch" ]; do
    _pt_done=$((_pt_done + 1))
    _pt_idx=$(cat "$POOLIDX" 2>/dev/null); _pt_idx=${_pt_idx:-0}
    case "$_pt_idx" in ''|*[!0-9]*) _pt_idx=0 ;; esac
    _pt_idx=$(( _pt_idx % _pt_n ))
    _pt_ip=""; _pt_i=0
    for _pt_s in $_pt_seeds; do
      [ "$_pt_i" = "$_pt_idx" ] && { _pt_ip=$_pt_s; break; }
      _pt_i=$((_pt_i + 1))
    done
    # 游标先前进——坏名单里的地址不会卡住它
    printf '%s\n' $(( (_pt_idx + 1) % _pt_n )) > "$POOLIDX" 2>/dev/null
    [ -n "$_pt_ip" ] || continue
    if [ -f "$POOLBAD" ] && grep -qx "$_pt_ip" "$POOLBAD" 2>/dev/null; then
      continue
    fi
    _pt_now=$(date +%s)
    set -- $(pb_head raw.githubusercontent.com "$_pt_ip" 6)
    _pt_code=$1; _pt_t=$2; [ -z "$_pt_code" ] && _pt_code=000
    if [ "$_pt_code" = "000" ] && awk -v x="$_pt_t" 'BEGIN{exit !(x+0 <= 1.5)}'; then
      echo "$_pt_ip" >> "$POOLBAD" 2>/dev/null
      echo "$(date '+%F %T') [pool] $_pt_ip 秒断 ${_pt_t}s → 记入坏名单（共 ${_pt_n} 个种子）"
      continue
    fi
    if [ -f "$POOLSCORE" ]; then
      awk -v ip="$_pt_ip" '$1 != ip { print }' "$POOLSCORE" > "$POOLSCORE.t" 2>/dev/null && mv "$POOLSCORE.t" "$POOLSCORE"
    fi
    printf '%s %s %s %s\n' "$_pt_ip" "$_pt_code" "$_pt_t" "$_pt_now" >> "$POOLSCORE" 2>/dev/null
    echo "$(date '+%F %T') [pool] $_pt_ip http=$_pt_code ${_pt_t}s（游标 $(( (_pt_idx + 1) % _pt_n ))/$_pt_n）"
  done
  return 0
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
  api)
    api_repin
    ;;
  discover)
    dodiscover
    ;;
  pooltick)
    pooltick "$2"
    ;;
  *)
    echo "用法：sh rotate.sh auto | api | discover | pooltick | test | verify | set <域名> <IP> | reprobe <域名>"
    ;;
esac
