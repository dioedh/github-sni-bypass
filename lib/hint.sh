#!/system/bin/sh
# lib/hint.sh —— 给降权运行的 ghrp 预热「域名 IP」表
#
# 为什么必须有这一层：
#   ghrp 建好监听后降到 uid 2000。这个身份在本机既读不到 /data/adb/ghsni
#   （目录不可列、SELinux 再拦一道），也问不到公共 DNS（UDP 53 建不了 socket，
#   实测三个域名服务器全在 1 毫秒内失败）。由本层在 root 侧选好「域名 IP」表喂给它，
#   其余受管域才不至于「解析不到上游 IP」→ 502。
#
# 上游候选口径（只作为 ghrp 回源喂入 -hint/-seed，不写进 hosts）：
#   每个域的 v4 / v6 候选进同一个候选池：本轮逐条过 TCP 预筛 + 完整 TLS 复核，
#   只有本轮实测通过（2xx/3xx/4xx 且耗时不超过 HINT_STABLE_TO）的候选才进池，
#   再按耗时升序取前 HINT_CAND_MAX 条。
#   准入只认本轮实测：不沿用上一轮的成功记录当免探通行证，也不把「证书过但
#   本轮响应/耗时不过」的次优候选补进主序列。当刻没有通过候选的域，本轮就不
#   给上游，ghrp 回落 -seed；seed 由 seed_get 从本轮存活候选 + meta 自有段动态
#   派生，配置里不写死地址。
#   v4.8.9 起再加两条口径（都不是估出来的，是链路事实）：
#     ① 候选必须与本机实际出站链路一致才进池。v4 出站被 nat REDIRECT 送进 ciadpi
#        分片，v6 出站只有在内核有 ip6tables nat 表时才能同样进分片；没有该表的机器
#        上 v6 是裸连，SNI 抽样下必「此刻探通、几秒后超时」，不能当主候选（见
#        hint_v6_managed 的判据注释）。
#     ② 单枪通过不算稳。同一候选同轮连测两枪（hint_score 内部两次完整 TLS 复核），
#        两枪都过才写 score；只过一枪的正是「池里记它通、ghrp 取用时已死」的来源。

HINT_CACHE_TTL=${HINT_CACHE_TTL:-120}
HINT_PROBE_TO=${HINT_PROBE_TO:-5}
HINT_STABLE_TO=${HINT_STABLE_TO:-2}
# 纯动态（v5.7.0）：不再内置任何段/末位经验值。候选地址只有三个来源——
# 该域实时 DoH 解析、官方 meta（12h、官方优先、镜像兜底）由 ghrp -table 生成、
# 以及官方 api.github.com/meta（12h）。旧 HINT_V4_LAST_*/HINT_V6_EDGE/HINT_V4_FASTLY_NETS 已整体退役。
HINT_PARA=${HINT_PARA:-5}
HINT_CAND_MAX=${HINT_CAND_MAX:-3}
HINT_POOL_MAX=${HINT_POOL_MAX:-10}

# 弱稳定域：SNI 抽样敏感、间歇可用，3 枪任一过即入池（判据本身不变：本轮真连 +
# 证书自证 + 2xx/3xx/4xx）。gist 是历史先例；2026-12-17 纳入 release-assets /
# objects：本机到 Fastly .133 裸连间歇（一枪 404/2.2s 过、一枪 3s 超时），
# 双枪都过口径会把这类一枪慢/超时的活口误杀出局，池内只剩不服务对象下载的
# Azure 段，资产下载回源全灭 → 502/404。弱可用由 ghrp 竞速 + 失败表兜住。
HINT_WEAK_DOMAINS=${HINT_WEAK_DOMAINS:-gist.github.com release-assets.githubusercontent.com objects.githubusercontent.com github.githubassets.com}

# 资产回源域（release-assets / objects / githubassets）：GitHub 把对象下载走 Fastly 承载的
# *.githubusercontent.com 边缘，而 github.com 自己的 Azure AFD 段（20./140.82.）
# 对这两个 host 只会回 301 → github.com/github-production-release-asset/…，
# 主站没有这个路径，前台就是 404。2026-12-17 现场：跳转链 302→301→404 全程实测。
# githubassets 同轮并入（v5.7.2）：它不写 hosts，唯一候选源就是本层 DoH，单源只给 1 条
# （185.199.109.215），该位一死整页静态资源 502/000；它也不认官方 pages 的 v6 /128（实测），
# 候选必须靠并集铺开，与上面两域同一套处置。
# 所以这三个域要三个专项处置（都只作用于本清单内的域，其余域代码路径不变）：
#   ① 解析取两源并集（hint_doh union）：单源只给 2 条，正好都落在死位上；
#   ② 3xx 跨域跳走一律判坏（hint_tls_once）：杜绝 AFD 假活口 0.3s 抢跑；
#   ③ 候选排序不抬高自有段（hint_balance noorigin）：否则 Fastly 位被挤出
#      HINT_POOL_MAX 槽位，连探针机会都没有。
HINT_ASSET_EDGE_DOMAINS=${HINT_ASSET_EDGE_DOMAINS:-release-assets.githubusercontent.com objects.githubusercontent.com github.githubassets.com}

# 候选失败负缓存：本轮探死的「域 × IP」在 NEG_TTL 秒内不再重复打，避免每轮把死节点
# 重打一遍。键粒度必须是域 + IP（同一 IP 对不同前端可用性不同）；探针一旦成功立刻
# 清掉该键，一时抖动不被长期拉黑。
NEG_DIR=${NEG_DIR:-${STATE_DIR:-/data/adb/ghsni}/negcache}
NEG_TTL=${NEG_TTL:-60}

# DoH 源可用性缓存：某源连不通（curl 非 0 退出）就记一笔，DOH_OK_TTL 内不再问它，
# 避免每域每轮都白等一次 3s 超时。对应 FastGithub 的 IsDnsAvailableAsync 5 分钟状态缓存。
DOH_OK_DIR=${DOH_OK_DIR:-${STATE_DIR:-/data/adb/ghsni}/dohstate}
DOH_OK_TTL=${DOH_OK_TTL:-300}

# 缓存周期跟随解析记录的 TTL：取本轮 DoH 应答里的最小 TTL，夹在 TTL_MIN..TTL_MAX。
# 对应 FastGithub 的 minTimeToLive 30s / maxTimeToLive 10min。
TTL_MIN=${TTL_MIN:-30}
TTL_MAX=${TTL_MAX:-600}

# TCP 预筛超时（秒）：80 端口纯 TCP 连接计时，只判「连得上」，不做 TLS。
TCP_TO=${TCP_TO:-3}

# 每域 v6 候选上限：v4 至少 1 条（有可用 v4 时），v6 最多 2 条。
# 目的与 FastGithub 一致——候选里必须有两种族别，一种链路塌了还有另一种可换。
HINT_V6_MAX=${HINT_V6_MAX:-2}

# gh_ip_ok 是「可信前缀族」的唯一实现（hosts-conf.sh 不再重复定义）。
# 判据只有一条：落在 GH_TRUST 前缀族内（固定基线 + meta/RIPE 公告段）。
# v4.4.7 起彻底删掉写死的「污染段黑名单」：实测 20.247.166.64（200/合法证书/0.79s）、
# 57.155.223.240（200/合法证书/0.74s）都是真 GitHub 前端，硬黑名单等于把快节点误杀。
# 一个 IP 能不能用，交给探针判——全链路 curl 都不带 -k，证书链不过就直接出局。
if ! command -v gh_ip_ok >/dev/null 2>&1; then
  gh_ip_ok() {
    [ -n "$1" ] || return 1
    for gh_pf in ${GH_TRUST:-20. 140.82. 185.199. 151.101. 2606:50c0:}; do
      case "$1" in "$gh_pf"*) return 0 ;; esac
    done
    return 1
  }
fi

# ---- 候选失败负缓存（键 = 域名 + IP，不跨域复用）----
neg_key() { printf '%s' "$1" | tr './: ' '____'; }

# neg_is_bad <ip> → 0 在负缓存且未过期；1 可重试
neg_is_bad() {
  [ -n "$1" ] || return 1
  _nb_f="$NEG_DIR/$(neg_key "$1")"
  [ -f "$_nb_f" ] || return 1
  _nb_t=$(cat "$_nb_f" 2>/dev/null)
  case "$_nb_t" in ''|*[!0-9]*) return 1 ;; esac
  _nb_now=$(date +%s 2>/dev/null); case "$_nb_now" in ''|*[!0-9]*) _nb_now=0 ;; esac
  [ $((_nb_now - _nb_t)) -lt "${NEG_TTL:-300}" ] && return 0
  return 1
}

# neg_mark <ip>：探针失败记账（写当前时间戳）
neg_mark() {
  [ -n "$1" ] || return 0
  mkdir -p "$NEG_DIR" 2>/dev/null
  date +%s > "$NEG_DIR/$(neg_key "$1")" 2>/dev/null
}

# neg_clear <ip>：探针成功即解除负缓存，避免一时抖动被长期拉黑
neg_clear() { rm -f "$NEG_DIR/$(neg_key "$1")" 2>/dev/null; }

# neg_gc：清掉已过期与遗留的负缓存条目（启动时调一次）
neg_gc() {
  [ -d "$NEG_DIR" ] || return 0
  # v5.7.5：设备实测 toybox 的 find 带 -delete 会把每个被删路径**打印到 stdout**，只丢 stderr 会在启动时
  # 把负缓存条目名漏到 service.sh 的 stdout（实测 svc.out 出现 /data/adb/ghsni/negcache/github_com_20_6_7_17）。
  find "$NEG_DIR" -type f -mmin +6 -delete >/dev/null 2>&1
  return 0
}

# ---- DoH 源可用性缓存 ----
# doh_src_ok <源> → 0 可用（含从未记录）；1 在冷却期内已知不可用
doh_src_ok() {
  [ -n "$1" ] || return 1
  _ds_f="$DOH_OK_DIR/$(neg_key "$1")"
  [ -f "$_ds_f" ] || return 0
  _ds_t=$(cat "$_ds_f" 2>/dev/null)
  case "$_ds_t" in ''|*[!0-9]*) return 0 ;; esac
  _ds_now=$(date +%s 2>/dev/null); case "$_ds_now" in ''|*[!0-9]*) _ds_now=0 ;; esac
  [ $((_ds_now - _ds_t)) -lt "${DOH_OK_TTL:-300}" ] && return 1
  return 0
}

doh_src_bad() {
  [ -n "$1" ] || return 0
  mkdir -p "$DOH_OK_DIR" 2>/dev/null
  date +%s > "$DOH_OK_DIR/$(neg_key "$1")" 2>/dev/null
}

doh_src_clear() { rm -f "$DOH_OK_DIR/$(neg_key "$1")" 2>/dev/null; }

doh_gc() {
  [ -d "$DOH_OK_DIR" ] || return 0
  find "$DOH_OK_DIR" -type f -mmin +15 -delete >/dev/null 2>&1
  return 0
}

# tcp_pre <ip> → 到目标端口的纯 TCP 连接耗时（秒）；连不上返回 1
# 端口口径（v4.7.2 修正）：原来固定探 80。实测 fastly 段（185.199.x / 2606:50c0）
# 的 80 在本链路整体不可达，而 443 通（assets 4/4、v6 四个 PoP ping 全通），
# 预筛因此把「能用的候选」在第一步就全灭——前台表现为「v6 明明通却选到 v4 或 000」。
# 预筛必须探真正要用的端口：TCP_PORT=443。
# 443 会不会被劫到环回？会的：REDIRECT 规则按具体 /28、/32 网段匹配，落在里面的候选
# time_connect 会塌到 0.000x。但那不是「假节点」——被劫进 1081 的流量由 ciadpi 按原始
# 目标以分片出站，真实可用，只是连接耗时量成了环回的 0.0003。
# v4.7.5 教训：曾把 0.000* 判假（怕「假快」占前排），结果把这类可用候选整批淘汰，
# hint-all 被清成 0 字节、候选池全灭，ghrp 只能回落到自解析的投毒值。
# 因此判假只认「完全量不到」：curl 失败时 time_connect 恰好是 0.000000。
# 为什么是 uid2000 而不是 root：root 不走 netd 的 uid 网络绑定，v6 一律 0.000000 假失败。
TCP_PORT=${TCP_PORT:-443}
tcp_pre() {
  [ -n "$1" ] || return 1
  case "$1" in
    *:*) _tp_ip="[$1]"; _tp_flag=-6 ;;
    *)   _tp_ip="$1";   _tp_flag= ;;
  esac
  _tp_u="https://$_tp_ip:${TCP_PORT}/"
  # 不带 -k：预筛只取 time_connect，它在 TCP 建连完成时就有值，TLS 后续失败不影响输出。
  # 关闭证书校验是套件红线（会掩盖投毒），预筛也不需要它来量连接耗时。
  # v6 必须带 -6：不带族别标志时 curl 可能经 v4 出口去连 v6 字面地址，连不上被误判出局。
  # 预筛同样走 root 直连：ghrp 的上游就是 root 直连（uid0 在 OUTPUT 链首 RETURN），
  # 拿 uid2000→ciadpi 这条另一条链路的结果去预筛，会把 ghrp 能用的边缘提前判死
  # （实测 release-assets 185.199.108.153：root 404 通，uid2000 3s RST）。
  _tp_o=$(/system/bin/curl $_tp_flag -s -o /dev/null -m ${TCP_TO:-3} --connect-timeout ${TCP_TO:-3} -w '%{time_connect}' $_tp_u 2>/dev/null)
  # 判假只认「完全量不到」：空输出或非数字。
  # 0 / 0.000000 一律放行——受管域 443 被 nat 改写到本机 1081，秒回时 time_connect
  # 精确塌到 0.000000（实测资源域 0.000000、核心域 0.000436 同属这一类）。
  # v4.7.5 曾把 0.000* 判假，结果 hint-all 被清成 0 字节、候选池全灭；本判据与
  # 上面 132-143 行的注释必须一致，不能再出现「注释说放行、代码判死」。
  # 预筛误放不会把死节点写进池：真正的生死仍由 hint_tls_once 的双枪复核决定。
  case "$_tp_o" in
    ''|*[!0-9.]*) return 1 ;;
  esac
  printf '%s' "$_tp_o"
}

# hint_doh_one <域名> <A|AAAA> <源> → 单源至多两个记录，空格分隔
# doh.pub 的 type 用字符串（A/AAAA），阿里/360 的 JSON 接口用数字（1=A, 28=AAAA）。
# 源不可用（冷却期内）直接返回空，不再白等一次超时；应答里的最小 TTL 追加到
# HINT_TTL_FILE，供缓存周期跟随记录 TTL（对应 FastGithub 的 min/maxTimeToLive）。
hint_doh_one() {
  _h1_d=$1; _h1_t=$2; _h1_src=$3
  doh_src_ok "$_h1_src" || return 0
  case "$_h1_t" in
    AAAA) _h1_tq=28 ;;
    *)    _h1_tq=1; _h1_t=A ;;
  esac
  case "$_h1_src" in
    doh.pub) _h1_url="https://doh.pub/dns-query?name=$_h1_d&type=$_h1_t" ;;
    *)       _h1_url="https://$_h1_src/resolve?name=$_h1_d&type=$_h1_tq" ;;
  esac
  _h1_raw=$(curl -s -m "${GHRP_DOH_TO:-3}" --connect-timeout 2 -H "accept: application/dns-json" "$_h1_url" 2>/dev/null)
  _h1_rc=$?
  if [ "$_h1_rc" != "0" ]; then
    doh_src_bad "$_h1_src"
    return 0
  fi
  doh_src_clear "$_h1_src"
  if [ -n "${HINT_TTL_FILE:-}" ]; then
    printf '%s\n' "$_h1_raw" \
      | tr ',' '\n' | sed -n 's/.*"TTL":\([0-9]\{1,\}\).*/\1/p' >> "$HINT_TTL_FILE" 2>/dev/null
  fi
  if [ "$_h1_t" = AAAA ]; then
    printf '%s\n' "$_h1_raw" \
      | tr ',' '\n' | sed -n 's/.*"data":"\([0-9a-fA-F][0-9a-fA-F:]*\)".*/\1/p' | head -n 2 | tr '\n' ' '
  else
    printf '%s\n' "$_h1_raw" \
      | tr ',' '\n' | sed -n 's/.*"data":"\([0-9][0-9.]*\)".*/\1/p' | head -n 2 | tr '\n' ' '
  fi
}

# hint_doh <域名> <A|AAAA> → 双源答案交集；交集为空再回退任一非空源（随后由归属门剔投毒值）
# 抗投毒思路：投毒值通常只出现在被污染的单一 DoH 源，两源一致的地址才采信；
# 只在一个源出现的地址不进交集，避免把投毒 IP 当上游候选喂给 ghrp。
hint_doh() {
  _hd_d=$1; _hd_t=${2:-A}; _hd_u=${3:-}
  set -- ${GHRP_DOH:-doh.pub dns.alidns.com}
  [ $# -ge 2 ] || { hint_doh_one "$_hd_d" "$_hd_t" "$1"; return $?; }
  _hd_a=$(hint_doh_one "$_hd_d" "$_hd_t" "$1")
  _hd_b=$(hint_doh_one "$_hd_d" "$_hd_t" "$2")
  # 并集模式（资产回源域专用）：交集口径下两源若各给两条互不相同的死位，
  # 交集为空 → 只回退第一源的两条，第四位（真正活着的那条）永远轮不到。
  # 这里改成两源全收，扩到最多 4 条，让探针有机会见到 185.199.x.133 全谱。
  if [ "$_hd_u" = "union" ]; then
    _hd_all=$( { printf '%s\n' "$_hd_a"; printf '%s\n' "$_hd_b"; } \
      | tr ' ' '\n' | awk 'NF && !s[$0]++' | tr '\n' ' ')
    _hd_all=${_hd_all% }
    [ -n "$_hd_all" ] && { printf '%s' "$_hd_all"; return 0; }
    return 1
  fi
  _hd_inter=
  for _hd_ip in $_hd_a; do
    case " $_hd_b " in *" $_hd_ip "*) _hd_inter="$_hd_inter $_hd_ip" ;; esac
  done
  if [ -n "$_hd_inter" ]; then printf '%s' "${_hd_inter# }"; return 0; fi
  [ -n "$_hd_a" ] && { printf '%s' "$_hd_a"; return 0; }
  [ -n "$_hd_b" ] && { printf '%s' "$_hd_b"; return 0; }
  return 1
}

# hint_cover_fallback <域名> → 核心域 DoH 不可信/为空时，从 meta 公告段补位。
# 优先级：① meta 公告的 /32 单地址（本身就是公告主机，不再猜段首代表位），
#   核心自有族（140.82 / 20.205.243 / 20.247.166）排前；② 其余公告 /32；
#   ③ 只剩聚合段（/24、/28）时才取前三段代表位作末位兜底。
# hint_cover_fallback <域名> → 补位清单：直接取权威候选表里该域的条目。
# v5.7.0 起不再从 GH_COVER 里挑“核心自有族排前”的代表位——那是写死前缀偏好，
# 地址面只由官方 meta 的精确地址与 DoH 实时解析决定。
hint_cover_fallback() {
  hint_auth_pool "$1" | head -n 3
}

# ---------- 纯动态候选：权威表（ghrp -table）+ 学习表 ----------
#
# 地址面的三个来源，全部运行期生成，代码里不再有 IP 字面量：
#   ① 官方 meta：/32、/128 精确地址直接用；大段只与学习到的末位组合（meta.go）
#   ② 该域实时 DoH 解析（hint_doh）
#   ③ 官方 meta 精确地址表 meta.tab（ghrp -table 每轮生成）
HINT_TAB=${HINT_TAB:-${STATE_DIR:-/data/adb/ghsni}/meta.tab}

hint_meta_build() {
  _hm_bin=${GHRP_BIN:-${MODDIR:-}/bin/ghrp}
  : > "$HINT_TAB" 2>/dev/null
  [ -x "$_hm_bin" ] || return 0
  timeout 45 "$_hm_bin" -table -domains "${GHRP_DOMAINS:-}" > "$HINT_TAB" 2>/dev/null
  return 0
}

# hint_auth_pool <域名> → 该域权威候选（官方 /32、大段×学习末位、学习表），每行一个
hint_auth_pool() {
  [ -s "$HINT_TAB" ] || return 0
  awk -F'\t' -v d="$1" '
    $1==d { n=split($3,a,","); for(i=1;i<=n;i++) if(a[i]!="") print a[i] }
  ' "$HINT_TAB" 2>/dev/null
}

# hint_balance [noorigin] → 候选按段前缀组轮转入探，避免「前几段占满入探配额、后段 PoP 整组被挤出」。
# noorigin=1 时不把自有段（20./140.82.）抬成优先组：资产回源域的 AFD 段只会跨域 301，
# 抬优先等于把它们占满槽位、把真正承载对象的 Fastly 位挡在探针之外。
# 根因（2026-12-16）：候选清单按 DoH + 模板生成顺序排列，HINT_POOL_MAX 顺序截断时，
# 185.199 四段把前 10 条占满，151.101 四个 PoP 段排在截断外、从不被探针见到；
# 151.101.192.133 这类分片活位因此进不了池。自有段（20./140.82.）是核心后端，不参与
# 均衡、保持优先；Fastly 共享段按 /24（v6 按地址第三组）分桶 round-robin 交错输出。
hint_balance() {
  awk -v noorigin="${1:-0}" '
    NF == 0 { next }
    {
      if ($1 ~ /:/) { split($1, a, ":"); grp = a[1] ":" a[2] ":" a[3] }
      else           { split($1, a, "."); grp = a[1] "." a[2] "." a[3] }
      if (noorigin != "1" && $1 ~ /^(20\.|140\.82\.)/) grp = "origin"
      n[grp]++
      bucket[grp " " n[grp]] = $1
      if (!(grp in seen)) { order[++g] = grp; seen[grp] = 1 }
    }
    END {
      if ("origin" in n) for (i = 1; i <= n["origin"]; i++) print bucket["origin " i]
      max = 0
      for (x in n) if (n[x] > max) max = n[x]
      for (r = 1; r <= max; r++)
        for (k = 1; k <= g; k++) {
          grp = order[k]
          if (grp == "origin") continue
          if (r <= n[grp]) print bucket[grp " " r]
        }
    }'
}

# hint_v6_exit → 1 本机有 v6 出口，0 没有
# Android 的默认路由不在主表，而是按网络放在 table 102x；任一表有 default，
# 且能取到一条全局 v6 源地址，才算 v6 可用。
hint_v6_exit() {
  ip -6 route show table all 2>/dev/null | grep -q '^default' \
    && ip -6 addr 2>/dev/null | grep -q 'inet6 2[0-9a-f]*:.*scope global'
}

# hint_v6_managed → 0 本机能像 v4 一样把 v6 出站送进分片链路；1 不能。
# 判据只看内核有没有 ip6tables 的 nat 表：v4 出站靠 nat OUTPUT 的 REDIRECT 进 ciadpi，
# v6 没有这张表就没有任何等价手段（TPROXY 只作用于 PREROUTING，收不到本机进程的出站）。
#
# 上游依据（§3.3 检索记录，2dust/v2rayNG RootProxyManager.kt，2026-12-16 取 SHA 2cf4093）：
#   原生注释 "Most stock kernels have no ip6tables nat table: skip cleanly instead of failing"，
#   其 v6 只有两条路——TUN（hev-socks5-tunnel）把整机流量接管，或
#   `ip6tables -t filter ... REJECT --reject-with icmp6-adm-prohibited` 黑洞 v6 让应用回落 v4。
#   本模块不引 TUN、也不黑用户别的应用的 v6，所以判据只能是「能不能纳管」。
#
# 现场证据（PKR110 / SDK 35）：`ip6tables -t nat -S` 返回
#   "can't initialize ip6tables table `nat': Table does not exist"，
# 同一台机器 `ip6tables nat OUTPUT` 为空表、`iptables nat OUTPUT` 有 188 条 REDIRECT。
#
# 后果口径：未纳管时 v6 出站是裸连。实测 raw 的 v6 候选 8001::154 两轮都 301（0.55–0.73s），
# 而 8000/8002::154、8001::153 同刻 000 3.002s，ghrp 取用 8001::154 时又报
#   "dial tcp [2606:50c0:8001::154]:443: i/o timeout" —— 裸连族在 SNI 抽样下就是时通时断，
# 这种值不能进主池，否则正是「池里记它通、用时就死」。
hint_v6_managed() {
  ip6tables -t nat -S OUTPUT >/dev/null 2>&1
}


# hint_score <域名> <IP> → 本轮实测通且稳定则打印耗时秒数；否则返回 1、无输出
# 判据：2xx/3xx/4xx 算「通」（资源域根路径 404 是正常响应），5xx 与 000 不采；
# 耗时超过 HINT_STABLE_TO 视为不稳，不进候选。v6 加方括号，v4 不加。
# 必须用 GET 而不是 HEAD：实测 gist.github.com 的全部候选对 HEAD 一律 RST（000），
# 同地址 GET 回 302——拿 HEAD 当判据会把唯一能用的地址判死。取 `-r 0-1023`
# 只收前 1KB，既走真实请求路径又不为判活下载整页。
# 两级判据 + 双枪确认，全部以本轮实测为准，不沿用上一轮的成功记录：
#   ① TCP 预筛（443 端口）连不上 → 直接出局，不再花 5s 等 TLS 超时（同目标只打一次）；
#   ② 完整 TLS 复核（uid2000 + --resolve）证书/响应都过才算通；
#   ③ 同轮再打一枪（第二枪不再重复 TCP 预筛，只做 TLS 复核）：两枪都过、两枪耗时都在
#      HINT_STABLE_TO 内才写 score，耗时取两枪较快的那次。
#      为什么要第二枪：上游边缘在 SNI 抽样下「此刻通、几秒后超时」是常态，实测 raw 的
#      185.199.108 在 0.69s 后 3 秒变 000、v6 8001::154 探通后 ghrp 立刻 i/o timeout。
#      单枪通过就等于把抖动样本当稳态写进池。第二枪是对同一目标同一路径的真连接，
#      不是等待、不是重放缓存（§9 禁止的是空等，不是复测）。
# 负缓存键按「域名 + IP」：同一 IP 对不同前端可用性不同（161 对 api 200、对 github 400），
# 按 IP 做键会跨域污染；键由调用方写入/解除负缓存，本函数只负责本轮判活。

# hint_probe_spec <域名> → "<路径> <超时秒> <可接受码族>"
# 为什么要把探针口径按域分开（v5.0.3 根因）：
#   ① ghrp 拉上游是 root 直连（uid0 不在 REDIRECT 里），所以探针必须同样以 root 直连去打；
#      旧写法 `su 2000 -c curl` 走的是 ciadpi 分片链，与 ghrp 实际出站路径根本不是同一条链路。
#      现场实证：185.199.108.153 对 release-assets，root 直连 404（通），uid2000 走 ciadpi 3s RST。
#      用 uid2000 判活等于拿另一条链路的结果去决定 ghrp 的池，必然把可用边缘判死。
#   ② Fastly 承载的资源域（*.githubusercontent.com / githubassets）在国内直连握手本身就慢，
#      实测 185.199.110.215 /favicons/favicon.svg = 200 但 1.37s、.111.215 = 5.45s，
#      旧 3s 稳定阈会把它们全判死；这类域的价值是「能出内容」，稳定性靠 ghrp 竞速 4 条 + 失败表。
#   ③ github.githubassets.com 的裸根路径对 CDN 是 500（不是活口证据），必须打真实资源路径。
hint_probe_spec() {
  case "$1" in
    github.githubassets.com) printf '%s' "/favicons/favicon.svg 10 23" ;;
    *githubusercontent.com|*githubassets.com) printf '%s' "/ 10 234" ;;
    *) printf '%s' "/ 5 23" ;;
  esac
}

# hint_tls_once <域名> <IP> → 打印该枪耗时秒数；任一判据不过返回 1、无输出
hint_tls_once() {
  _ho_d=$1
  case "$2" in
    *:*) _ho_ip="[$2]"; _ho_flag=-6 ;;
    *)   _ho_ip="$2";    _ho_flag= ;;
  esac
  set -- $(hint_probe_spec "$_ho_d")
  _ho_path=$1; _ho_to=$2; _ho_ok=$3
  # 稳定阈取「本域探针预算」与全局阈的较大者：核心域仍是 3s 的快速判定，
  # 资源域（游标 10s）按各自预算判定，避免把国内到 Fastly 的慢握手一律判死。
  _ho_max=$HINT_STABLE_TO
  [ "${_ho_to:-0}" -gt "${_ho_max:-0}" ] 2>/dev/null && _ho_max=$_ho_to
  _ho_o=$(/system/bin/curl $_ho_flag -s -o /dev/null -r 0-1023 -m "$_ho_to" --connect-timeout 3 -w '%{http_code} %{time_total} %{ssl_verify_result} %{redirect_url}' --resolve "$_ho_d:443:$_ho_ip" "https://$_ho_d$_ho_path" 2>/dev/null)
  set -- $_ho_o
  # 第一判据：证书自证（ssl_verify_result=0 表示证书链由系统 CA 验过、域名匹配）。
  # 这一条替代原来的「IP 落在哪个 CIDR 段」判定：投毒/伪造地址拿不出 GitHub 官方证书，
  # 在这一步直接出局；Fastly 承载 GitHub 的边缘（151.101/185.199）证书同样是官方签发，
  # 因而不会被「段不属于 GitHub」误杀。段表此后只做成本粗筛，不再决定生死。
  case "${3:-99}" in
    0) ;;
    *) return 1 ;;
  esac
  # 资产回源域专用判据：3xx 若跨域跳走，就是 GitHub AFD 的假活口。
  # 2026-12-17 现场：release-assets 被解析到 20.205.243.166（github.com 自己的 AFD 段），
  # 对签名路径回 301 → github.com/github-production-release-asset/…，主站无此路径，
  # 前台 404；而它 0.3s 的耗时会让竞速把它排到第一。Location 主机必须是本域才算通。
  for _ho_ad in ${HINT_ASSET_EDGE_DOMAINS:-}; do
    [ "$_ho_d" = "$_ho_ad" ] || continue
    case "${1:-000}" in
      3*)
        _ho_lh=$(printf '%s' "${4:-}" | sed -E 's#^[a-zA-Z]+://([^/?#]+).*#\1#')
        [ "$_ho_lh" = "$_ho_d" ] || return 1
        ;;
    esac
    break
  done
  # 响应码判据（v5.0.3 按域族化）：主域（github/api/codeload/uploads/gist）必须真能出 2xx/3xx——
  # 旧口径把「对主域回 400 的坏边缘」（20.205.243.168）判成可用并排到第一，前台整站 400。
  # 资源域（*.githubusercontent.com / githubassets）根路径本来就 404，接受 2xx/3xx/4xx；
  # 5xx 一律不采（CDN 回 500 说明这一跳没拿到内容，不是活口证据）。
  case "${1:-000}" in
    '') return 1 ;;
    *)  case "$_ho_ok" in *"${1%??}"*) ;; *) return 1 ;; esac ;;
  esac
  case "${2:-99}" in
    ''|*[!0-9.]*) return 1 ;;
  esac
  awk -v t="${2:-99}" -v max="$_ho_max" 'BEGIN { exit (t+0 <= max+0) ? 0 : 1 }' \
    || return 1
  printf '%s' "${2}"
}

hint_score() {
  tcp_pre "$2" >/dev/null || return 1
  # 弱稳定域（SNI 抽样敏感、又是必需功能）：只打一枪、三枪里任一枪过即入池。
  # 现场证据（2026-12-16）：gist.github.com 的直连 6 次里只有 1 次 302（其余 0.1–0.3s 内 RST），
  # 但 ghrp 真跑时该域 302/0.10s 是通的——也就是说「双枪都过」对这类域等于永久判死，
  # 而池里缺 gist 一行，ghrp 取用就报「解析不到上游 IP」整域 502。
  # 这里不改判据本身（仍是本轮真连、证书自证、2xx/3xx），只把样本从 2 枪扩到 3 枪取任一，
  # 弱可用由 ghrp 的竞速 + 失败表兜住，不会把死地址写进池当稳态。
  _hs_weak=0
  for _hs_wd in $HINT_WEAK_DOMAINS; do
    [ "$1" = "$_hs_wd" ] && { _hs_weak=1; break; }
  done
  if [ "$_hs_weak" = "1" ]; then
    _hs_w=0; _hs_best=99
    for _hs_i in 1 2 3; do
      _hs_t=$(hint_tls_once "$1" "$2") || { sleep 1; continue; }
      _hs_w=1
      _hs_best=$(awk -v a="$_hs_t" -v b="$_hs_best" 'BEGIN { printf "%s", (a+0 <= b+0) ? a : b }')
      break
    done
    [ "$_hs_w" = "1" ] || return 1
    printf '%s' "$_hs_best"; return 0
  fi
  _hs_t1=$(hint_tls_once "$1" "$2") || return 1
  # 两枪之间隔 2s：§16 的目标级令牌桶是「同目标 2 秒内不重复、每分钟 ≤4 次」，
  # 本函数对同一目标一共只打 1 次 TCP 预筛 + 2 次 TLS（3 次 ≤ 4），间隔 2s 才在预算内。
  # 这只是限流间隔，不承载判断：判据仍是两枪各自真连的结果。
  sleep 2
  _hs_t2=$(hint_tls_once "$1" "$2") || return 1
  # 两枪都过：取较快的一次作为该候选的耗时（排序用，不影响生死）
  awk -v a="$_hs_t1" -v b="$_hs_t2" 'BEGIN { printf "%s", (a+0 <= b+0) ? a : b }'
}

# 历史留案 pool / rs-map 旧直连选路层已退役：shell 层不再读写这些文件。
# pool/ 目录现存的带计数文件由 ghrp 二进制自身回写，仅供其内部复用，本层不读取。

# hint_build → "域名 IP;域名 IP;…" 串，覆盖 GHRP_DOMAINS 全部域。
hint_build() {
  _hb_dir=${STATE_DIR:-/data/adb/ghsni}/.hb.$$
  rm -rf "$_hb_dir" 2>/dev/null
  mkdir -p "$_hb_dir" 2>/dev/null
  : > "$_hb_dir/cand"
  : > "$_hb_dir/score"
  : > "$_hb_dir/ttl"
  HINT_TTL_FILE=$_hb_dir/ttl

  # v6 参与条件：只有内核具备 ip6tables nat 表（v6 出站能像 v4 一样 REDIRECT 进 ciadpi 分片）时
  # v6 才进候选。v5.0.3 曾按「受管域恒指回环、用户侧不再裸连，ghrp 自己承接 v6 出站」放开这一门，
  # 该假设已被现场推翻：ghrp 以 uid2000 拨上游，v4 443 正好命中 `iptables nat OUTPUT` 的 REDIRECT
  # 进入 ciadpi(1081) 分片，v6 443 没有任何规则命中——`ip6tables -t nat -S OUTPUT` 在本机直接报
  # `can't initialize ip6tables table 'nat': Table does not exist`，于是 ghrp 的 v6 回源是裸连。
  # 后果（2026-12-17 实测）：hint 里 avatars/media/private-user-images 全是 2606:50c0:800x::133，
  # 竞速按建连耗时挑中 v6（401ms 最快），拿回来的首响应不合格被判坏边缘，三波全灭 → 12 个域 502；
  # 同刻同族 v4 185.199.108/109/110.133 都是 200（1.9/4.8/2.3s）。管不到的族不许进池。
  _hb_v6=0
  if hint_v6_exit && hint_v6_managed; then
    _hb_v6=1
  fi

  hint_meta_build
  for _hb_x in $(echo "${GHRP_DOMAINS:-}" | tr ',' ' '); do
    # 资产回源域取两源并集、且候选排序不抬高自有段（见 HINT_ASSET_EDGE_DOMAINS 注释）。
    _hb_ae=0
    for _hb_ad in ${HINT_ASSET_EDGE_DOMAINS:-}; do
      [ "$_hb_x" = "$_hb_ad" ] && { _hb_ae=1; break; }
    done
    _hb_du=
    [ "$_hb_ae" = "1" ] && _hb_du=union
    _hb_d4=$(hint_doh "$_hb_x" A "$_hb_du")
    if [ "$_hb_v6" = "1" ]; then
      _hb_d6=$(hint_doh "$_hb_x" AAAA "$_hb_du")
      _hb_list=$( { echo "$_hb_d6"; echo "$_hb_d4"; hint_auth_pool "$_hb_x"; } | awk 'NF && !seen[$0]++' )
    else
      _hb_list=$( { echo "$_hb_d4"; hint_auth_pool "$_hb_x"; } | awk 'NF && !seen[$0]++' )
    fi
    # 段间轮转入探：Fastly 共享段按 /24 分桶交错，避免后段 PoP 被顺序截断挤出配额；
    # 自有段（20./140.82.）在 balance 内保持优先，不参与轮换。
    # 资产回源域例外（参数 1）：那两个 host 的自有段（AFD）只会回跨域 301，
    # 若仍按自有段优先，Fastly 位会被 HINT_POOL_MAX 挤到探针之外，等于白改。
    _hb_bal=0
    [ "$_hb_ae" = "1" ] && _hb_bal=1
    _hb_list=$(printf '%s\n' "$_hb_list" | hint_balance "$_hb_bal")
    # DoH 投毒/空解析导致清单为空时，核心域从 meta 自有段取代表地址补位，不靠公共 DNS 猜。
    [ -z "$_hb_list" ] && _hb_list=$(hint_cover_fallback "$_hb_x")
    _hb_pn=0
    for _hb_ip in $_hb_list; do
      gh_ip_ok "$_hb_ip" || continue
      # v4.7.1 起归属门不再做准入闸：纯净与否由 hint_score 的证书自证判定
      # （ssl_verify_result=0 + 该域实测可用）。CIDR 段只由 gh_ip_ok 做成本粗筛，
      # 不再 `continue` 剔除——旧写法把 Fastly 承载的合法边缘（185.199/151.101）
      # 判成不纯、直接踢出候选，是资源域候选枯竭的根因之一。
      # 60s 内已探死的「域×IP」不占本轮候选槽：否则死位仍排在前面占满 POOL_MAX，
      # 未探过的末位（154/215）顺移不进来，探针预算反复砸在刚证死的地址上。
      neg_is_bad "$_hb_x $_hb_ip" && continue
      _hb_pn=$((_hb_pn + 1))
      [ "$_hb_pn" -le "${HINT_POOL_MAX:-6}" ] || break
      printf '%s %s\n' "$_hb_x" "$_hb_ip" >> "$_hb_dir/cand"
    done
  done

  # 域+IP 归一去重：DoH 行与模板行可能带尾随空格，sort -u 按原始字符串没消掉，
  # 落 cand 前再按「域 IP」键去一次重，避免同一条候选在 hint 里重复下发。
  awk '!seen[$1" "$2]++' "$_hb_dir/cand" > "$_hb_dir/cand.u" 2>/dev/null \
    && mv -f "$_hb_dir/cand.u" "$_hb_dir/cand" 2>/dev/null

  # 逐「域 × 候选」探活（v4.8.3 根因修正）：
  # 可用性判定是按域成立的（同一个 20.205.243.161：对 uploads 回 302、对 github.com 回 400），
  # 所以不能按 IP 去重后把某个域的结论复用给其它域。旧写法 score 只记「IP 耗时」，
  # 再按 IP join 回所有域，等于把 uploads 的"通过"广播给了 github/api/codeload/gist 四个池，
  # 前台表现为主站与资源域全 400。缓存键与判据必须同粒度：域 + IP。
  _hb_n=0
  while read -r _hb_x _hb_ip; do
    [ -n "$_hb_x" ] && [ -n "$_hb_ip" ] || continue
    _hb_k="$_hb_x $_hb_ip"
    # 负缓存：TTL 内刚探死的「域×IP」本轮跳过，不重复打；探针成功即解除。
    neg_is_bad "$_hb_k" && continue
    if command -v rl_allow >/dev/null 2>&1 && ! rl_allow "$_hb_x" "$_hb_ip"; then
      # 限流拒绝只跳过、不判死：本轮不探也不把旧记录写进 score，下一轮候选仍在池里再打。
      continue
    fi
    ( if _hb_t=$(hint_score "$_hb_x" "$_hb_ip"); then
        printf '%s %s %s\n' "$_hb_x" "$_hb_ip" "$_hb_t" >> "$_hb_dir/score"
        neg_clear "$_hb_k"
      else
        neg_mark "$_hb_k"
      fi ) &
    _hb_n=$((_hb_n + 1))
    if [ $((_hb_n % HINT_PARA)) -eq 0 ]; then
      wait
    fi
  done < "$_hb_dir/cand"
  wait

  # 补救轮：核心域「有解析值但全探死」时，仍从 meta 公告段取 /32 单地址补位再探一次。
  # 原逻辑只在「解析清单为空」时才补位，核心域有 DoH 值却全部不过探针就永远轮不到，
  # 补位机制空转——实测正是这个原因导致 hint-all 里核心 4 域整行缺失。
  for _hb_x in $(echo "${GHRP_DOMAINS:-}" | tr ',' ' '); do
    awk -v d="$_hb_x" '$1 == d { f = 1 } END { exit f ? 0 : 1 }' "$_hb_dir/score" 2>/dev/null && continue
    _hb_fb=$(hint_cover_fallback "$_hb_x")
    [ -n "$_hb_fb" ] || continue
    for _hb_ip in $_hb_fb; do
      gh_ip_ok "$_hb_ip" || continue
      awk -v d="$_hb_x" -v i="$_hb_ip" '$1 == d && $2 == i { f = 1 } END { exit f ? 0 : 1 }' "$_hb_dir/cand" 2>/dev/null && continue
      printf '%s %s\n' "$_hb_x" "$_hb_ip" >> "$_hb_dir/cand"
      neg_is_bad "$_hb_x $_hb_ip" && continue
      ( if _hb_t=$(hint_score "$_hb_x" "$_hb_ip"); then
          printf '%s %s %s\n' "$_hb_x" "$_hb_ip" "$_hb_t" >> "$_hb_dir/score"
            neg_clear "$_hb_x $_hb_ip"
        else
          neg_mark "$_hb_x $_hb_ip"
        fi ) &
    done
  done
  wait

  _hb_out=
  for _hb_x in $(echo "${GHRP_DOMAINS:-}" | tr ',' ' '); do
    # 稳定候选已在 hint_score 里过阈值；这里按耗时升序取前 N，再做族别配额：
    # v4 至少 1 条（有可用 v4 时无条件占位），v6 最多 HINT_V6_MAX 条。
    # 目的照 FastGithub 的候选池——同一域必须同时握着两种族别，一族链路塌了还能换。
    _hb_best=$(awk -v d="$_hb_x" '
        NR == FNR { t[$1 " " $2] = $3; next }
        $1 == d { k = $1 " " $2; if (k in t) print t[k], $2 }
      ' "$_hb_dir/score" "$_hb_dir/cand" 2>/dev/null \
      | sort -g \
      | awk -v cap="${HINT_CAND_MAX:-3}" -v v6max="${HINT_V6_MAX:-2}" '
        { if (seen[$2]++) next
          fam = (index($2, ":") > 0) ? 6 : 4
          if (fam == 4) {
            if (n < cap) { out[n++] = $2; v4 = 1 } else { q4[++nq4] = $2 }
            next
          }
          if (v6 < v6max && n < cap) { out[n++] = $2; v6++ }
        }
        END {
          if (v4 == 0 && nq4 > 0) {
            if (n >= cap) {
              j = -1
              for (i = n - 1; i >= 0; i--) if (index(out[i], ":") > 0) { j = i; break }
              if (j >= 0) { for (i = j; i < n - 1; i++) out[i] = out[i + 1]; n-- }
            }
            if (n < cap) out[n++] = q4[1]
          }
          for (i = 0; i < n; i++) print out[i]
        }')
    _hb_sel=$_hb_best
    # 主池只收本轮整轮通过的候选：本轮通过几条就给几条，不把「证书过但响应/耗时不过」
    # 的次优地址补进主序列。ghrp 上游是启动时的内存快照、运行期不重读磁盘，单条一抖
    # 整域 502 的缺口由哨兵 ghrp_health_guard 周期巡检、连续陈旧后重建池喂新快照补上。
    # 每域一行、行尾带换行：整池一行时，任何 `while read` 的消费方都会把
    # 未终止的最后一行吞掉（purity 的清洗就是这么把池清成 0 字节的）。
    _hb_line=
    for _hb_ip in $_hb_sel; do
      [ -n "$_hb_ip" ] && _hb_line="$_hb_line$_hb_x $_hb_ip;"
    done
    # 域覆盖保持（v5.0.3）：本域本轮候选全灭时，从上一份快照里沿用该域已验活过的条目。
    # 为什么这是根因修而不是兜底：hint-all 是「每域一行”的覆盖表，缺一行 = ghrp 取用时
    # 直接报「解析不到上游 IP」整域 502（现场 08:16:58 githubassets.com 就是这么 502 的）。
    # 沿用值仍是上一轮 hint_score 实测通过的边缘，而且 ghrp 每次取用都逐条握手验活、
    # 失败进 60s 失败表再换下一条，所以既不会裸连，也不会把本轮的失败当成永久结论。
    [ -n "$_hb_line" ] || {
      if [ -s "$STATE_DIR/hint-all" ]; then
        _hb_line=$(awk -v d="$_hb_x" '
          NF >= 2 && $1 == d {
            # 规范格式是一行多候选「域 ip1;ip2;」，这里按分号再拆一层，
            # 否则沿用回来的只有第一条候选，等于把「每域多候选」的冗余吃掉。
            line = $0; sub(/^[^ ]* /, "", line)
            n = split(line, a, ";")
            for (i = 1; i <= n; i++) {
              ip = a[i]; gsub(/[ ,]/, "", ip)
              if (ip == "" || done[ip]++) continue
              printf "%s %s;", d, ip
            }
            exit
          }' "$STATE_DIR/hint-all" 2>/dev/null)
        [ -n "$_hb_line" ] && _hb_carry=$((_hb_carry + 1))
      fi
    }
    [ -n "$_hb_line" ] || continue
    if [ -z "$_hb_out" ]; then
      _hb_out=$_hb_line
    else
      _hb_out=$(printf '%s\n%s' "$_hb_out" "$_hb_line")
    fi
  done

  # 缓存周期跟随解析记录 TTL：取本轮见过的最小 TTL，夹在 TTL_MIN..TTL_MAX。
  # 记录里没有 TTL（自定义源不回该字段）时保留 HINT_CACHE_TTL 默认值。
  _hb_ttl=$(sort -n "$_hb_dir/ttl" 2>/dev/null | awk 'NF && $1+0>0 { print $1; exit }')
  case "$_hb_ttl" in
    ''|*[!0-9]*) _hb_ttl=${HINT_CACHE_TTL:-120} ;;
    *)
      [ "$_hb_ttl" -lt "${TTL_MIN:-30}" ] && _hb_ttl=${TTL_MIN:-30}
      [ "$_hb_ttl" -gt "${TTL_MAX:-600}" ] && _hb_ttl=${TTL_MAX:-600}
      ;;
  esac
  [ -n "$_hb_out" ] && printf '%s\n' "$_hb_ttl" > "${STATE_DIR:-/data/adb/ghsni}/hint.ttl" 2>/dev/null
  if [ "${_hb_carry:-0}" -gt 0 ]; then
    printf '%s\n' "$_hb_carry" > "${STATE_DIR:-/data/adb/ghsni}/hint.carry" 2>/dev/null
  else
    rm -f "${STATE_DIR:-/data/adb/ghsni}/hint.carry" 2>/dev/null
  fi

  rm -rf "$_hb_dir" 2>/dev/null
  printf '%s\n' "$_hb_out"
}

# cache_ttl → 当前生效的缓存周期（跟随上一轮解析记录的 TTL，缺失时回 HINT_CACHE_TTL）
cache_ttl() {
  _ct=${HINT_CACHE_TTL:-120}
  _ct_f="${STATE_DIR:-/data/adb/ghsni}/hint.ttl"
  if [ -s "$_ct_f" ]; then
    _ct_v=$(cat "$_ct_f" 2>/dev/null)
    case "$_ct_v" in
      ''|*[!0-9]*) ;;
      *) _ct=$_ct_v ;;
    esac
  fi
  printf '%s' "$_ct"
}

# hint_get → 优先读缓存，过期或缺失才重建并落盘
hint_get() {
  _hg_f=$STATE_DIR/hint-all
  if [ -s "$_hg_f" ]; then
    _hg_age=$(( $(date +%s) - $(date -r "$_hg_f" +%s 2>/dev/null || echo 0) ))
    [ "$_hg_age" -ge 0 ] && [ "$_hg_age" -lt "$(cache_ttl)" ] && { cat "$_hg_f"; return 0; }
  fi
  _hg_new=$(hint_build)
  if [ -n "$_hg_new" ]; then
    _hg_t=$_hg_f.$$
    # 落盘必须带行尾换行：池是多行文本，写方不带换行时消费方的 `while read`
    # 会丢掉最后一行（purity 清洗因此把整池清成 0 字节）。
    printf '%s\n' "$_hg_new" > "$_hg_t" 2>/dev/null && mv -f "$_hg_t" "$_hg_f" 2>/dev/null
    chmod 644 "$_hg_f" 2>/dev/null
    printf '%s\n' "$_hg_new"
  elif [ -s "$_hg_f" ]; then
    # 本轮构建为空（启动早期 meta/DoH 未就绪、或全部候选一时探死）时，
    # 旧池仍非空就沿用旧值，绝不把上游池放空；空池喂给 ghrp 比留疑值更糟。
    cat "$_hg_f"
  fi
}

# ---- 动态兜底种子（ghrp -seed）----
# 不再在配置里写死地址：
#   1) 优先取本轮 hint-all 已探活通过的 GitHub 自有段 IP（20. / 140.82.）；
#   2) 冷启动 hint-all 为空时，从 meta 自有段各取 .3 补位；
#   3) 每条过 gh_ip_ok（可信前缀族），明显不是 GitHub 的地址不进种子。
# 只收自有段：Fastly 共享段（185.199 / 151.101 / 2606:50c0）是资源域后端，
# 拿去应核心域 SNI 必 500/404，这类地址只留在按域 -hint 里，不进全局 seed。
# 补位地址进 ghrp 后仍由二进制逐个握手验活，不通自动跳过；这里不重复探活。
SEED_MAX=${SEED_MAX:-4}

seed_build() {
  _sb_list=
  if [ -s "$STATE_DIR/hint-all" ]; then
    _sb_list=$(tr ';' '\n' < "$STATE_DIR/hint-all" | awk 'NF>=2 {print $2}' | grep -v '^$' | sort -u)
  fi
  if [ -z "$_sb_list" ]; then
    _sb_list=$(printf '%s\n' "${GH_COVER:-}" | awk '
      /^140\.82\./ || /^20\./ { split($0,a,"/"); print a[1] ".3" }
    ' | sort -u)
  fi
  _sb_out=
  _sb_n=0
  for _sb_ip in $_sb_list; do
    [ -n "$_sb_ip" ] || continue
    gh_ip_ok "$_sb_ip" || continue
    if command -v ip_pure >/dev/null 2>&1; then ip_pure "$_sb_ip" || continue; fi
    case "$_sb_ip" in 20.*|140.82.*) ;; *) continue ;; esac
    _sb_n=$((_sb_n + 1))
    [ "$_sb_n" -le "$SEED_MAX" ] || break
    _sb_out="$_sb_out$_sb_ip "
  done
  printf '%s' "${_sb_out% }"
}

# seed_get → 读缓存，过期重建；结果落 $STATE_DIR/seed
seed_get() {
  _sg_f=$STATE_DIR/seed
  if [ -s "$_sg_f" ]; then
    _sg_age=$(( $(date +%s) - $(date -r "$_sg_f" +%s 2>/dev/null || echo 0) ))
    [ "$_sg_age" -ge 0 ] && [ "$_sg_age" -lt "$(cache_ttl)" ] && { cat "$_sg_f"; return 0; }
  fi
  _sg_new=$(seed_build)
  if [ -n "$_sg_new" ]; then
    printf '%s' "$_sg_new" > "$_sg_f.$$" 2>/dev/null && mv -f "$_sg_f.$$" "$_sg_f" 2>/dev/null
    chmod 644 "$_sg_f" 2>/dev/null
    printf '%s' "$_sg_new"
  elif [ -s "$_sg_f" ]; then
    # 本轮种子为空但旧种子非空：沿用旧值，不删兜底后端（同 hint_get 的防空池保护）。
    cat "$_sg_f"
  else
    rm -f "$_sg_f" 2>/dev/null
  fi
}

# hint_refresh → 强制重建上游池并落盘，绕过「池未过期就沿用旧快照」的缓存分支。
# 用途：哨兵判定运行中 ghrp 上游陈旧（快照里的 PoP 抖坏、整域 502）时调用，随后由
# ghrp_start 热重启把新快照喂进去。
#   - 重建即本轮全量实测，没有可沿用的成功记录档；负缓存（NEG_DIR）保留，60s 内
#     刚探死的「域×IP」不重复打。
#   - 构建为空时不覆盖旧池（同 hint_get/seed_get 的防空池保护），疑值交给反代握手验活。
hint_refresh() {
  _hr_new=$(hint_build)
  if [ -n "$_hr_new" ]; then
    _hr_f=$STATE_DIR/hint-all
    _hr_t=$_hr_f.$$
    printf '%s\n' "$_hr_new" > "$_hr_t" 2>/dev/null && mv -f "$_hr_t" "$_hr_f" 2>/dev/null
    chmod 644 "$_hr_f" 2>/dev/null
  fi
  _sg_new=$(seed_build)
  if [ -n "$_sg_new" ]; then
    _sg_f=$STATE_DIR/seed
    printf '%s' "$_sg_new" > "$_sg_f.$$" 2>/dev/null && mv -f "$_sg_f.$$" "$_sg_f" 2>/dev/null
    chmod 644 "$_sg_f" 2>/dev/null
  fi
}
