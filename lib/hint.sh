#!/system/bin/sh
# lib/hint.sh —— 给降权运行的 ghrp 预热「域名 IP」表
#
# 为什么必须有这一层：
#   ghrp 建好监听后降到 uid 2000。这个身份在本机既读不到 /data/adb/github-sni-bypass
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
#     ① 候选与本机实际出站链路是否一致，交给本轮实测判：v4 出站被 nat REDIRECT 送进
#        ciadpi 分片，v6 出站是裸连；裸连能不能用不靠猜——由证书自证 + 双枪稳定性淘汰，
#        不再按「内核有无 ip6tables nat 表」把 v6 整族排除（2026-12-18 实测 v6 裸连可用：
#        2606:50c0:8000::153 → 200/0.66s、8001::153 → 200/2.97s）。
#     ② 单枪通过不算稳。同一候选同轮连测两枪（hint_score 内部两次完整 TLS 复核），
#        两枪都过才写 score；只过一枪的正是「池里记它通、ghrp 取用时已死」的来源。

HINT_CACHE_TTL=${HINT_CACHE_TTL:-300}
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
HINT_WEAK_DOMAINS=${HINT_WEAK_DOMAINS:-gist.github.com release-assets.githubusercontent.com objects.githubusercontent.com}

# 资产回源域（release-assets / objects）：GitHub 把对象下载走 Fastly 承载的
# *.githubusercontent.com 边缘，而 github.com 自己的 Azure AFD 段（20./140.82.）
# 对这两个 host 只会回 301 → github.com/github-production-release-asset/…，
# 主站没有这个路径，前台就是 404。2026-12-17 现场：跳转链 302→301→404 全程实测。
# 所以这两个域要三个专项处置（都只作用于本清单内的域，其余域代码路径不变）：
#   ① 解析取系统 DNS 的完整应答（hint_sysdns）：一次问全，不再做多源交集；
#   ② 3xx 跨域跳走一律判坏（hint_tls_once）：杜绝 AFD 假活口 0.3s 抢跑；
#   ③ 候选排序不抬高自有段（hint_balance noorigin）：否则 Fastly 位被挤出
#      HINT_POOL_MAX 槽位，连探针机会都没有。
HINT_ASSET_EDGE_DOMAINS=${HINT_ASSET_EDGE_DOMAINS:-release-assets.githubusercontent.com objects.githubusercontent.com}

# 候选失败负缓存：本轮探死的「域 × IP」在 NEG_TTL 秒内不再重复打，避免每轮把死节点
# 重打一遍。键粒度必须是域 + IP（同一 IP 对不同前端可用性不同）；探针一旦成功立刻
# 清掉该键，一时抖动不被长期拉黑。
NEG_DIR=${NEG_DIR:-${STATE_DIR:-/data/adb/github-sni-bypass}/negcache}
NEG_TTL=${NEG_TTL:-60}

# 系统 DNS 服务器清单缓存：每次解析前按「当前默认出口网卡」重新取一次 DNS 服务器，
# 网卡一换（WiFi ↔ 蜂窝）立刻失效重读，做到动态跟随系统 DNS，不写死任何解析服务器。
SYSDNS_TTL=${SYSDNS_TTL:-60}
SYSDNS_SRV_FILE=${SYSDNS_SRV_FILE:-${STATE_DIR:-/data/adb/github-sni-bypass}/sysdns.srv}

# 缓存周期跟随解析记录的 TTL：取本轮 DoH 应答里的最小 TTL，夹在 TTL_MIN..TTL_MAX。
# 对应 FastGithub 的 minTimeToLive 30s / maxTimeToLive 10min。
TTL_MIN=${TTL_MIN:-300}
TTL_MAX=${TTL_MAX:-600}

# TCP 预筛超时（秒）：80 端口纯 TCP 连接计时，只判「连得上」，不做 TLS。
TCP_TO=${TCP_TO:-3}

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
  find "$NEG_DIR" -type f -mmin +6 -delete 2>/dev/null
  return 0
}

# ---- 系统 DNS 服务器（动态跟随）----
# sysdns_servers → 一行一个当前正在使用的 DNS 服务器地址。
# 来源：dumpsys connectivity 的「Active default network」网络号，取该网络的 DnsAddresses。
# 只用系统自己配的服务器，不引入任何第三方解析服务。
# 缓存按「默认网络号 + 时间」双键失效：换网（WiFi ↔ 蜂窝）网络号就变，立刻重读，不等 TTL。
sysdns_servers() {
  _ss_now=$(date +%s 2>/dev/null); case "$_ss_now" in ''|*[!0-9]*) _ss_now=0 ;; esac
  # dumpsys connectivity 的输出有上百 KB，不能当参数传给 printf/awk（会 E2BIG），先落盘
  _ss_f="${SYSDNS_SRV_FILE}.dump.$$"
  dumpsys connectivity > "$_ss_f" 2>/dev/null
  _ss_net=$(sed -n 's/.*Active default network: *\([0-9]\{1,\}\).*/\1/p' "$_ss_f" | head -n 1)
  if [ -f "$SYSDNS_SRV_FILE" ] && [ "$(sed -n '2p' "$SYSDNS_SRV_FILE" 2>/dev/null)" = "$_ss_net" ]; then
    _ss_ts=$(sed -n '1p' "$SYSDNS_SRV_FILE" 2>/dev/null)
    case "$_ss_ts" in ''|*[!0-9]*) _ss_ts=0 ;; esac
    if [ $((_ss_now - _ss_ts)) -ge 0 ] && [ $((_ss_now - _ss_ts)) -lt "${SYSDNS_TTL:-60}" ]; then
      sed -n '3,$p' "$SYSDNS_SRV_FILE" 2>/dev/null
      rm -f "$_ss_f" 2>/dev/null
      return 0
    fi
  fi
  _ss_l=$(awk -v net="$_ss_net" '
    BEGIN { RS = "NetworkAgentInfo\\{" }
    {
      if (net != "" && index($0, "network{" net "}") == 0) next
      if (!match($0, /DnsAddresses: \[ [^]]*\]/)) next
      s = substr($0, RSTART, RLENGTH)
      gsub(/DnsAddresses: \[ /, "", s); gsub(/\]/, "", s)
      n = split(s, v, ",")
      for (i = 1; i <= n; i++) {
        sub(/^\//, "", v[i]); gsub(/%[^ ]*$/, "", v[i]); gsub(/[ \t]/, "", v[i])
        if (v[i] != "") print v[i]
      }
    }' "$_ss_f" 2>/dev/null)
  rm -f "$_ss_f" 2>/dev/null
  if [ -z "$_ss_l" ]; then
    [ -f "$SYSDNS_SRV_FILE" ] && sed -n '3,$p' "$SYSDNS_SRV_FILE" 2>/dev/null
    return 0
  fi
  { printf '%s\n' "$_ss_now"; printf '%s\n' "$_ss_net"; printf '%s\n' "$_ss_l"; } \
    > "$SYSDNS_SRV_FILE" 2>/dev/null
  printf '%s\n' "$_ss_l"
}

# 网卡切换后旧缓存留着没用，超过 1 小时直接清掉
sysdns_gc() {
  [ -f "$SYSDNS_SRV_FILE" ] || return 0
  find "$SYSDNS_SRV_FILE" -mmin +60 -delete 2>/dev/null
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

# hint_sysdns <域名> <A|AAAA> [union] → 当前系统 DNS 的解析结果（空格分隔，至多 4 条）
# 为什么不走 getaddrinfo / busybox nslookup：受管域的 hosts 已被本模块劫持到 127.0.0.1，
# 任何读 hosts 的解析器都只会拿回环地址。bin/sysdns 直接按 RFC1035 发报文问系统 DNS 服务器。
# 第三个参数（union）保留调用口径，系统 DNS 只有一路答案，天然就是全集。
hint_sysdns() {
  _hy_d=$1; _hy_t=${2:-A}
  _hy_bin="${MODDIR:-/data/adb/modules/github-sni-bypass}/bin/sysdns"
  [ -x "$_hy_bin" ] || return 1
  _hy_srv=$(sysdns_servers 2>/dev/null | tr '\n' ' ')
  [ -n "$_hy_srv" ] || return 1
  _hy_q_once() {
    $_hy_bin -t "$_hy_t" "$_hy_d" $_hy_srv 2>/dev/null \
      | awk 'NF && !s[$0]++' | head -n 4 | tr '\n' ' '
  }
  _hy_out=$(_hy_q_once)
  # 只拿到 0/1 条时再问一次：DNS 缓存空、上游按轮询只回单个 A 是最常见的情形，
  # 第二次一般命中系统缓存就是全集。单条地址的代价是实打实的——实测 17:40
  # objects 整域 502，池里 mirror 行只带 1 个 IP，而该站另外 3 个地址当时都可连。
  # 这里只做「再问一次并合并」，不内置任何地址，也不跨轮累积经验。
  case "$_hy_out" in
    *' '*) : ;;
    *)
      _hy_retry=$(_hy_q_once)
      if [ -n "$_hy_retry" ]; then
        _hy_out=$(printf '%s %s\n' "$_hy_out" "$_hy_retry" | tr ' ' '\n' \
          | awk 'NF && !s[$0]++' | head -n 4 | tr '\n' ' ')
      fi
      ;;
  esac
  _hy_out=${_hy_out% }
  [ -n "$_hy_out" ] && { printf '%s' "$_hy_out"; return 0; }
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

# ---------- 纯动态候选：权威表（ghrp -table）+ 运行期解析 ----------
#
# 地址面的两个来源，全部运行期生成，代码里不再有 IP 字面量：
#   ① 官方 meta：/32、/128 精确地址直接用；官方只给大段的族不造地址（meta.go）
#   ② 该域经系统 DNS 实时解析（hint_sysdns，动态跟随当前网络）
# 没有任何跨轮累积的末位/地址经验表：这类表在本模块永久禁用（check.ps1 有机器判据）。
HINT_TAB=${HINT_TAB:-${STATE_DIR:-/data/adb/github-sni-bypass}/meta.tab}

hint_meta_build() {
  _hm_bin=${GHRP_BIN:-${MODDIR:-}/bin/ghrp}
  : > "$HINT_TAB" 2>/dev/null
  [ -x "$_hm_bin" ] || return 0
  timeout 45 "$_hm_bin" -table -domains "${GHRP_DOMAINS:-}" > "$HINT_TAB" 2>/dev/null
  return 0
}

# hint_auth_pool <域名> → 该域权威候选（官方精确地址，按族取），每行一个
# hint_family_of <域> → 该域所属的语义族（来自权威表的 D 行）；取不到时输出空。
# 族是「地址从哪来」的单位：同族域由同一批边缘承载，所以族的地址可以互相借。
hint_family_of() {
  [ -s "$HINT_TAB" ] || return 0
  awk -F'\t' -v d="$1" '$1 == "D" && $2 == d { print $3; exit }' "$HINT_TAB" 2>/dev/null
}

# hint_family_borrow <族> <本域> → 从同族其它域已入池的地址里借最多 3 条（分号收尾）。
# 为什么要有这一步：内容族（22 个 *.githubusercontent.com）在官方 meta 里没有域级精确地址，
# 地址只能来自实时解析；解析被投毒时该族某个域就会没有上游可选。同族各域共用同一批边缘，
# 任何一域本轮已验活（过证书自证 + 双枪）的地址，对同族其它域一样有效——借的是已证明的地址，
# 不是猜出来的地址，所以不违反「不造地址」这条。
hint_family_borrow() {
  [ -n "$1" ] || return 0
  [ -s "$HINT_TAB" ] || return 0
  [ -s "$STATE_DIR/hint-all" ] || return 0
  # 不用 awk 的双文件 FNR==NR：设备上的 toybox awk 没有 FNR，双文件写法在那里恒为空
  # （2026-12-18 实测：`hint_family_borrow content raw.githubusercontent.com` 返回空）。
  _fb_sib=$(awk -F'\t' -v f="$1" -v x="$2" '$1 == "D" && $3 == f && $2 != x { print $2 }' "$HINT_TAB" 2>/dev/null)
  [ -n "$_fb_sib" ] || return 0
  _fb_out=
  for _fb_d in $_fb_sib; do
    _fb_b=$(awk -v d="$_fb_d" '
      $1 == d { b = $0; sub(/^[^ ]* /, "", b); if (b != "") { print b; exit } }' \
      "$STATE_DIR/hint-all" 2>/dev/null)
    [ -n "$_fb_b" ] && _fb_out="$_fb_out$_fb_b"
  done
  [ -n "$_fb_out" ] || return 0
  printf '%s\n' "$_fb_out" | tr ';' '\n' | awk 'NF && $0 ~ /^[0-9a-fA-F:.]+$/ && !s[$0]++' | head -n 3 | tr '\n' ';'
}

hint_auth_pool() {
  [ -s "$HINT_TAB" ] || return 0
  # 权威表是两段式（v5.7.3）：F 行是「族 → 该族地址集」，D 行是「域 → 族」。
  # 先整体读进来建映射，再按本域所属族取地址——同族多个域共用同一份，不再逐域抄写。
  awk -F'\t' -v d="$1" '
    $1 == "F" { fam[$2] = $3; next }
    $1 == "D" && $2 == d { want = $3; next }
    END {
      if (want == "") exit 0
      n = split(fam[want], a, ",")
      for (i = 1; i <= n; i++) if (a[i] != "") print a[i]
    }
  ' "$HINT_TAB" 2>/dev/null
}

# hint_archive_cands <域名> → 归档域候选地址：官方 /meta 的 web 段里 GitHub 自有前缀，
# 按 /24 展开后取每段的归档前端位。
#
# 为什么不能只靠 DNS：系统 DNS 对 codeload 只给 20.x 共享前置，那批对归档路由
# （/owner/repo/tar.gz/<ref>）统一 301→github.com→404，连 git/git 都 404，一个字节下不来。
# 而 GitHub 自有段每段的归档前端在固定位置：实测 140.82.112/113/114/116 的 .9 位
# 全部 200 + 真 gzip 4,525,570B（3.1–4.2s），同段 .3 位是主站边缘，用归档 SNI
# 打它只会 301→github.com→404（这也是曾经把 github.com 的地址误当 codeload 边缘的来源）。
#
# 动态性：段从 meta.raw.json（官方 meta，12h 一更）现读，段表变了候选跟着变；
# 地址失效由既有证书自证（SAN 必须是本域）+ 双枪探针当场淘汰，不写死任何单个地址。
# 拿不到 meta 时返回空——宁可这一轮回落 DNS，也不用过期段凭空造地址。
hint_archive_cands() {
  _ha_raw=${META_RAW:-${META_DIR:-${STATE_DIR:-/data/adb/github-sni-bypass}}/meta.raw.json}
  [ -s "$_ha_raw" ] || return 0
  # /meta 是 200KB 级单行 JSON：先把 ']' 换行让每行只含一个数组，正则退化成线性。
  tr ']' '\n' < "$_ha_raw" 2>/dev/null \
    | grep '"web":\[' 2>/dev/null | sed 's/.*\[//' | tr ',' '\n' | tr -d '" ' \
    | grep -E '^(140\.82|143\.55|192\.30)\.[0-9]{1,3}\.[0-9]{1,3}/[0-9]{1,2}$' \
    | awk -F'[./]' '
        {
          bits = $5 + 0
          if (bits < 16 || bits > 24) next
          n = 1
          for (i = bits; i < 24; i++) n *= 2
          # 段起点按 /24 对齐后再展开，段里给的非对齐值也不会错位
          c0 = $3 - ($3 % n)
          for (i = 0; i < n; i++) print $1 "." $2 "." (c0 + i) "." 9
        }' 2>/dev/null | awk '!seen[$0]++' | head -n 16
}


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
  # 归档域（DOM_ARCHIVE_PROBE）：必须打真实归档路径。
  # 现场：20.x 共享前置对 "/" 回 301/200（看起来活），对归档路径却 301→github.com→404；
  # 只有自有段的归档前端对归档路径直接 200 出字节。探针打根路径等于把不可用的地址
  # 写进池子，前台点 Download ZIP 就 404。这里 2xx 才算通，301/404 当场出局。
  _hps_p=$(for _hps_c in ${DOM_ARCHIVE_PROBE:-}; do
      [ "${_hps_c%%=*}" = "$1" ] && printf '%s' "${_hps_c#*=}"
    done 2>/dev/null)
  [ -n "$_hps_p" ] && { printf '%s' "$_hps_p 6 2"; return; }
  case "$1" in
    github.githubassets.com) printf '%s' "/favicons/favicon.svg 4 23" ;;
    # 资源族超时 10s → 4s（v5.7.6）：进到 TLS 这一步的候选都已经过 TCP 443 预筛，
    # 「连得上但 10s 完不成握手」在本网段就是被中途干扰，等满 10s 只是白等。
    # 实测国内到 Fastly 边缘的可用握手都在 3s 内（camo 2.85 / media 1.81），4s 留足余量。
    # 代价：省下的是每个死候选 6 秒，全量候选一轮能省十几分钟。
    # 例外（2026-12-21 18:19 现场）：gist 的真边缘是 185.199.108-111.133，同一时刻
    # 实测 1.1–6.1s、其中 .110 直接超时——4s 预算会把「慢但真的在服务该前端」的地址
    # 全部判死，池子只剩镜像行，请求期只好回落到内置段族的 Azure 前置（对 gist 只回 200+"OK"），
    # 于是整域稳定 502。这里的 10s 不是放宽判据（判据仍是「真出业务答案」），
    # 是让预算覆盖这条链路到该前端的真实握手时间；其余资源族仍按 4s 快速判定。
    gist.githubusercontent.com) printf '%s' "/ 10 234" ;;
    *githubusercontent.com|*githubassets.com) printf '%s' "/ 4 234" ;;
    *) printf '%s' "/ 3 23" ;;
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
  # 空壳判据：池里写进的必须是「前台真能拿到内容」的边缘。
  # 扫描线旧写法只判状态码（200 就算活），把 GitHub 共享前置写进了池：它对任意路径
  # 都回 200 + 4 字节 "OK"，ghrp 请求期照 looksLikeEmptyAck（src/ghrp/scanner.go）判空壳、
  # 换边后仍空壳 → 整域 502。现场（2026-12-21 验收）：gist.githubusercontent.com 池里
  # 20.27.177.121 / 20.85.130.105 / 20.207.73.89 三条全是这种前置，raw 直连同一地址同样 200+OK。
  # 两条线必须同口径：2xx、Content-Length ≤ 64、正文去非字母后为空或只剩 "ok" 判死。
  _ho_bd=$(mktemp -u /data/local/tmp/.hba.XXXXXX 2>/dev/null)
  [ -n "$_ho_bd" ] || _ho_bd=/data/local/tmp/.hba.$$.$RANDOM
  # 空壳判定要看「这一枪实际收到多少字节」，不能只看 Content-Length：GitHub 共享前置
  # 回的是 Transfer-Encoding: chunked，头里根本没有 Content-Length（现场实测 2026-12-21），
  # 按头判就永远拿不到尺寸、退回「不判」，空壳照样进池。
  # size 放在 `|` 之后单独剥，redirect_url 为空时不会顶掉字段（空字段会被 set -- 吞掉）。
  _ho_o=$(/system/bin/curl $_ho_flag -s -o "$_ho_bd" -r 0-1023 -m "$_ho_to" --connect-timeout 3 -w '%{http_code} %{time_total} %{ssl_verify_result} %{redirect_url}|%{size_download}' --resolve "$_ho_d:443:$_ho_ip" "https://$_ho_d$_ho_path" 2>/dev/null)
  _ho_sz=$(printf '%s' "$_ho_o" | cut -d'|' -f2)
  _ho_o=$(printf '%s' "$_ho_o" | cut -d'|' -f1)
  set -- $_ho_o
  # 判据全部先落到 _ho_pass 上，出口统一清临时文件再返回：分成五段 return 1 的话，
  # 每个失败分支都要记得 rm，漏一个就在 /data/local/tmp 留一份垃圾。
  _ho_pass=0
  # 第一判据：证书自证（ssl_verify_result=0 表示证书链由系统 CA 验过、域名匹配）。
  # 这一条替代原来的「IP 落在哪个 CIDR 段」判定：投毒/伪造地址拿不出 GitHub 官方证书，
  # 在这一步直接出局；Fastly 承载 GitHub 的边缘（151.101/185.199）证书同样是官方签发，
  # 因而不会被「段不属于 GitHub」误杀。段表此后只做成本粗筛，不再决定生死。
  case "${3:-99}" in
    0) _ho_pass=1 ;;
  esac
  # 资产回源域专用判据：3xx 若跨域跳走，就是 GitHub AFD 的假活口。
  # 2026-12-17 现场：release-assets 被解析到 20.205.243.166（github.com 自己的 AFD 段），
  # 对签名路径回 301 → github.com/github-production-release-asset/…，主站无此路径，
  # 前台 404；而它 0.3s 的耗时会让竞速把它排到第一。Location 主机必须是本域才算通。
  if [ "$_ho_pass" = "1" ]; then
    for _ho_ad in ${HINT_ASSET_EDGE_DOMAINS:-}; do
      [ "$_ho_d" = "$_ho_ad" ] || continue
      case "${1:-000}" in
        3*)
          _ho_lh=$(printf '%s' "${4:-}" | sed -E 's#^[a-zA-Z]+://([^/?#]+).*#\1#')
          [ "$_ho_lh" = "$_ho_d" ] || _ho_pass=0
          ;;
      esac
      break
    done
  fi
  # 响应码判据（v5.0.3 按域族化）：主域（github/api/codeload/uploads/gist）必须真能出 2xx/3xx——
  # 旧口径把「对主域回 400 的坏边缘」（20.205.243.168）判成可用并排到第一，前台整站 400。
  # 资源域（*.githubusercontent.com / githubassets）根路径本来就 404，接受 2xx/3xx/4xx；
  # 5xx 一律不采（CDN 回 500 说明这一跳没拿到内容，不是活口证据）。
  if [ "$_ho_pass" = "1" ]; then
    case "${1:-000}" in
      '') _ho_pass=0 ;;
      *)  case "$_ho_ok" in *"${1%??}"*) ;; *) _ho_pass=0 ;; esac ;;
    esac
  fi
  # 空壳判据：2xx、实际只收到 ≤ 64 字节、正文去非字母后为空或只剩 "ok" 判死。
  # 与 ghrp 的 looksLikeEmptyAck（src/ghrp/scanner.go）同一口径：只对小响应读正文，
  # 正常对象（README 324B、favicon.svg、/u/1?s=64）都大于上限，零额外开销。
  if [ "$_ho_pass" = "1" ]; then
    case "${1:-000}" in
      2*)
        case "$_ho_sz" in ''|*[!0-9]*) _ho_sz=999999 ;; esac
        if [ "$_ho_sz" -le 64 ]; then
          _ho_tx=$(head -c 64 "$_ho_bd" 2>/dev/null | tr -c -d 'A-Za-z' | tr 'A-Z' 'a-z')
          case "$_ho_tx" in
            ''|ok)
              _ho_pass=0
              # 记进空壳黑名单（带时间戳）：池行输出前按它剔除，
              # 否则 _hb_rest（降级不剔除）与 _hb_carry（沿用旧快照）会把空壳收回来。
              case "${HINT_ACK_FILE:-}" in
                '') ;;
                *) printf '%s %s %s\n' "$_ho_d" "$_ho_ip" "$(date +%s 2>/dev/null)" >> "$HINT_ACK_FILE" 2>/dev/null ;;
              esac
              ;;
          esac
        fi
        ;;
    esac
  fi
  if [ "$_ho_pass" = "1" ]; then
    case "${2:-99}" in
      ''|*[!0-9.]*) _ho_pass=0 ;;
    esac
  fi
  if [ "$_ho_pass" = "1" ]; then
    awk -v t="${2:-99}" -v max="$_ho_max" 'BEGIN { exit (t+0 <= max+0) ? 0 : 1 }' \
      || _ho_pass=0
  fi
  rm -f "$_ho_bd" "$_ho_bd.h" 2>/dev/null
  [ "$_ho_pass" = "1" ] || return 1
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

# hint_skip_mirror：硬镜像域（RS_MIRROR_HARD）不进 IP 候选面。
# 只有 objects / release-assets 两族：系统 DNS 对它们只给 20.x 共享前置、对对象路径
# 一律 301/400/405，直连拿不到字节，镜像站是唯一可用上游；逐 IP 探活必失败，
# 只会把启动期实测预算和「全部候选失败」噪声白耗在这两个域上。
# 其余镜像域（RS_MIRROR 里除这两个之外的软镜像域）照常做 IP 候选竞速，
# 镜像只是多出来的一条渠道——判定真源是 config 的 RS_MIRROR_HARD，不另抄清单。
hint_skip_mirror() {
  [ -n "${RS_MIRROR_HARD:-}" ] || return 1
  for _hsm in $RS_MIRROR_HARD; do
    [ "$_hsm" = "$1" ] && return 0
  done
  return 1
}

# hint_in_mirror：该域在镜像名单里（RS_MIRROR 等号左边），硬档软档都算。
# hint_mirror_fill 用它决定给哪些域写 mirror 行：软镜像域既要 IP 候选行，
# 也要镜像行，两者同池同 TTL 一起下发。
hint_in_mirror() {
  [ -n "${RS_MIRROR:-}" ] || return 1
  for _him in $RS_MIRROR; do
    [ "${_him%%=*}" = "$1" ] && return 0
  done
  return 1
}

# hint_mirror_station <域> → 该域配置的镜像站名（未配返回空）。
# 站名只从 RS_MIRROR 取，脚本里不写死：换镜像站改 config 一行即可。
hint_mirror_station() {
  [ -n "${RS_MIRROR:-}" ] || return 0
  for _hms in $RS_MIRROR; do
    [ "${_hms%%=*}" = "$1" ] && { printf '%s' "${_hms#*=}"; return 0; }
  done
}

# hint_mirror_probe <域> → 本轮该域镜像通道的耗时（秒）；不可达返回非 0。
# 判据只有一条：镜像站对本域给出任何 HTTP 响应（非 000）就算活着——镜像站对缺路径
# 回 404 也证明它在正常代理，不是死站；耗时只用于池内排序，不参与生死。
# 探测预算独立于 IP 探针：单域一次 GET，不吃 HINT_HOST_PARA 的「同 host 连打」预算
# （打的是镜像站，不是 GitHub 边缘，不会触发上游异常访问判定）。
MIRROR_PROBE_TO=${MIRROR_PROBE_TO:-6}
hint_mirror_probe() {
  _hmp_s=$(hint_mirror_station "$1")
  [ -n "$_hmp_s" ] || return 1
  _hmp_o=$(/system/bin/curl -s -o /dev/null -m "$MIRROR_PROBE_TO" --connect-timeout 4 \
    -w '%{http_code} %{time_total}' "https://$_hmp_s/https://$1/" 2>/dev/null)
  case "${_hmp_o%% *}" in
    ''|000) return 1 ;;
  esac
  case "${_hmp_o##* }" in
    ''|*[!0-9.]*) return 1 ;;
  esac
  printf '%s' "${_hmp_o##* }"
}

# hint_build → "域名 IP;域名 IP;…" 串，覆盖 GHRP_DOMAINS 全部域。
hint_build() {
  # 域范围：默认全表（GHRP_DOMAINS）；由 _hb_doms_arg 限定成子集时只构建这些域。
  # 单域补位就靠这条路——某域上游全死时只重测它，不把整张表重跑一遍。
  _hb_doms=${_hb_doms_arg:-$(echo "${GHRP_DOMAINS:-}" | tr ',' ' ')}
  _hb_dir=${STATE_DIR:-/data/adb/github-sni-bypass}/.hb.$$
  # 空壳黑名单：每行「域 IP 时间戳」，TTL 与负缓存一致（NEG_TTL，默认 300s）。
  # 只记确定性证据（2xx + ≤64 字节 + 正文是 OK），不记超时/丢包这类软失败——
  # 软失败仍走 neg 缓存、候选仍按「降级不剔除」垫后，蜂窝丢包场景不受影响。
  # 为什么必须跨轮：共享前置对本域是稳定不服务，不是抖动；它一旦被 neg 缓存跳过
  # （5 分钟内不再探），单轮黑名单就落空，_hb_rest 又把它们收回池里
  # （现场 2026-12-21：单域重建 gist 池仍回 20.27.177.121 三条）。
  HINT_ACK_FILE=${HINT_ACK_FILE:-${STATE_DIR:-/data/adb/github-sni-bypass}/hint.ack}
  if [ -s "$HINT_ACK_FILE" ]; then
    _hb_now=$(date +%s 2>/dev/null); case "$_hb_now" in ''|*[!0-9]*) _hb_now=0 ;; esac
    awk -v now="$_hb_now" -v ttl="${NEG_TTL:-300}" 'NF >= 3 && $3 ~ /^[0-9]+$/ && (now - $3) <= ttl' \
      "$HINT_ACK_FILE" > "$HINT_ACK_FILE.$$" 2>/dev/null \
      && mv -f "$HINT_ACK_FILE.$$" "$HINT_ACK_FILE" 2>/dev/null
  fi
  # 被 kill -9 中断的那一轮会把 .hb.<pid> 工作目录留在原地，久了堆垃圾目录。
  # 只清一天前的（不碰本次自己的和正在跑的），成本一次 find。
  find "${STATE_DIR:-/data/adb/github-sni-bypass}" -maxdepth 1 -name '.hb.*' -type d -mmin +1440 -exec rm -rf {} + 2>/dev/null
  rm -rf "$_hb_dir" 2>/dev/null
  mkdir -p "$_hb_dir" 2>/dev/null
  : > "$_hb_dir/cand"
  : > "$_hb_dir/score"
  : > "$_hb_dir/ttl"
  # tried：本轮真正上过探针的「域 IP」（无论成败）。_hb_rest 只许从这里垫后——
  # 池里每一条都必须是「本轮真测过」的地址，未被测到的候选一律不进池。
  : > "$_hb_dir/tried"
  HINT_TTL_FILE=$_hb_dir/ttl

  # v4 / v6 同一个候选池，族别不设门槛也不分配名额：
  #   ① 准入门只看证书自证——用该域 SNI 握手，链要过、SAN 要认这个域，才算「能进 GitHub 的 IP」；
  #      落在哪个段不再是闸（段只用来生成候选，v4.7.1 起已不做准入闸）。
  #   ② 稳定性与耗时由 hint_score 实测给出，族别不参与打分。
  # 历史口径留案：v5.0.3 曾担心 ghrp 的 v6 回源是裸连（本机 `ip6tables -t nat` 表不存在）。
  # 实测 2026-12-18：2606:50c0:8000::153 → 200/0.66s、8001::153 → 200/2.97s，
  # 裸连本身可用；坏边缘由证书自证与稳定性阈值淘汰，不再整族排除。

  hint_meta_build
  # 镜像域不进 IP 候选面（ghrp 不 dial 镜像站），但在同一轮里并发测一次、写成池内
  # 「域 mirror:站」条目：与 IP 候选同文件、同 TTL、同 watchHint 热换。镜像挂了这一行
  # 就消失，ghrp 当场回落直连；镜像恢复，下一轮又写回来。并发在这里做（fill），
  # 不放在下面的逐域循环里串行等——20 个域串行探测会把建池拖长一到两分钟。
  hint_mirror_fill 2>/dev/null | awk -v d="$_hb_doms" '
    BEGIN { n = split(d, a, " "); for (i = 1; i <= n; i++) want[a[i]] = 1 }
    want[$1]' > "$_hb_dir/mirror" 2>/dev/null
  for _hb_x in $_hb_doms; do
    # 镜像域已由上面 fill 统一测过，IP 路径跳过；但必须同时写一行直连兜底候选：
    # 镜像站一抖（404 / 取回失败），ghrp 回落直连时 pool 里该域一个 IP 都没有，
    # 只能报「暂无可用边缘」并回 502，而扫描线按设计又排除了镜像域、补扫也救不回来
    # （现场 23:13:43 / 23:15:09 / 23:22:08 三次 githubassets 502）。
    # 这一行与 mirror: 行同文件、同 TTL、同热换；parseHint 收 IP，parseMirrorHint 只认 mirror:。
    if hint_skip_mirror "$_hb_x"; then
      _hb_m6=$(hint_sysdns "$_hb_x" AAAA 2>/dev/null)
      _hb_m4=$(hint_sysdns "$_hb_x" A 2>/dev/null)
      _hb_ml=
      _hb_mn=0
      for _hb_mip in $_hb_m6 $_hb_m4; do
        gh_ip_ok "$_hb_mip" || continue
        case ";$_hb_ml" in *";$_hb_mip;"*) continue ;; esac
        _hb_mn=$((_hb_mn + 1))
        [ "$_hb_mn" -le "${HINT_POOL_MAX:-10}" ] || break
        _hb_ml="$_hb_ml$_hb_mip;"
      done
      if [ -n "$_hb_ml" ]; then
        if [ -z "$_hb_out" ]; then
          _hb_out="$_hb_x $_hb_ml"
        else
          _hb_out=$(printf '%s\n%s' "$_hb_out" "$_hb_x $_hb_ml")
        fi
      fi
      continue
    fi
    # 资产回源域取两源并集、且候选排序不抬高自有段（见 HINT_ASSET_EDGE_DOMAINS 注释）。
    _hb_ae=0
    for _hb_ad in ${HINT_ASSET_EDGE_DOMAINS:-}; do
      [ "$_hb_x" = "$_hb_ad" ] && { _hb_ae=1; break; }
    done
    # 归档域不取系统 DNS、也不取权威表族地址（DOM_ARCHIVE 判据在下面派生块）。
    # 现场（2026-12-21 真重启后）：codeload 的 A 记录是 20.6.7.16 / 20.205.243.165 这类
    # 共享前置，它们对 /owner/repo/tar.gz/<ref> 统一 301→github.com→404，一个字节都不出；
    # 掺进候选面只会让「握手快但不服务归档」的边缘挤掉自有段的前端。归档域的地址
    # 只能来自官方 /meta web 段派生的自有段，且必须过归档路径探针。
    _hb_isar=0
    for _hb_az in ${DOM_ARCHIVE:-}; do
      [ "$_hb_az" = "$_hb_x" ] && { _hb_isar=1; break; }
    done
    _hb_du=
    [ "$_hb_ae" = "1" ] && _hb_du=union
    _hb_d4=; _hb_d6=
    [ "$_hb_isar" = "1" ] || {
      _hb_d4=$(hint_sysdns "$_hb_x" A "$_hb_du")
      _hb_d6=$(hint_sysdns "$_hb_x" AAAA "$_hb_du")
    }
    # 候选来源只有两处，都是“官方/现场给的原值”，模块侧不造地址、不扫段、不攒经验：
    # ① 权威表里该族地址（官方 meta 点名的精确地址 / 段内已声明地址）；
    # ② 本域当轮系统 DNS 解析值（被投毒则由证书自证淘汰）。
    # 官方对某族没给域级地址时，这一族就没有表内地址，只靠解析值——这是官方口径，不补。
    _hb_ap=
    [ "$_hb_isar" = "1" ] || _hb_ap=$(hint_auth_pool "$_hb_x")
    # 归档域候选（DOM_ARCHIVE）：不走系统 DNS，从官方 /meta 的 web 段动态派生。
    # 现场（2026-12-21 真重启后复核）：codeload 的 DNS 值是 20.x 共享前置，那批对
    # /owner/repo/tar.gz/<ref> 统一 301→github.com→404（连 git/git 都 404，一个字节都下不来）；
    # 而 GitHub 自有段每段的归档前端在固定位置（112/113/114/116 的 .9 位全部
    # 200 + 真 gzip 4,525,570B；同段 .3 位是主站边缘，用归档 SNI 打它只会 301→404）。
    # 段来自 meta.raw.json（12h 一更），位是 GitHub 的部署形态；地址死了由证书自证与
    # 双枪探针当场淘汰，段表更新后自动换新——不写死任何单个地址。
    _hb_ar=
    if ! hint_skip_mirror "$_hb_x"; then
      for _hb_ay in ${DOM_ARCHIVE:-}; do
        [ "$_hb_ay" = "$_hb_x" ] && { _hb_ar=$(hint_archive_cands "$_hb_x"); break; }
      done
    fi
    # 固定候选（GHRP_FIXED_CAND）：config 里显式给的原值，与 DNS、权威表同一口径——
    # 都是「别人给的原值」，照样过证书自证与双枪探针，配置项不免检。
    _hb_fx=$(for _hb_fc in ${GHRP_FIXED_CAND:-}; do
        [ "${_hb_fc%%=*}" = "$_hb_x" ] && printf '%s\n' "${_hb_fc#*=}" | tr ',' '\n'
      done 2>/dev/null)
    # 扫描活位（ghrp 上一轮实测通过的「域 IP」）并入候选面、排最前。根因修复
    # 2026-12-23：之前候选面只有 DNS+权威表+归档+固定，不读 ghrp 的 scan 落盘，
    # 两条实测数据流不互通——ghrp 已验活的 IP 进不了池，开机初期 shell 侧探针大面积
    # 失败时池只剩 2 条，请求期 16 条候选全灭 → 502。FastGithub IPAddressService 同口径：
    # 旧地址保留 + 新解析合并去重。scan 活位不是「压过池」：照样过下面 hint_score
    # 证书自证与双枪，通过才入池，不通过当场淘汰（与 DNS/权威表候选同一待遇）。
    _hb_scan=
    if [ -f "${GHSNI_ROOT:-/data/local/tmp/ghsni}/scan" ]; then
      _hb_scan=$(awk -v d="$_hb_x" '$1 == d && NF >= 2 { print $2 }' "${GHSNI_ROOT:-/data/local/tmp/ghsni}/scan" 2>/dev/null)
    fi
    _hb_list=$( { printf '%s\n' "$_hb_scan"; echo "$_hb_d6"; echo "$_hb_d4"; printf '%s\n' "$_hb_ap"; printf '%s\n' "$_hb_ar"; printf '%s\n' "$_hb_fx"; } | awk 'NF && !seen[$0]++' )
    # 段间轮转入探：Fastly 共享段按 /24 分桶交错，避免后段 PoP 被顺序截断挤出配额；
    # 自有段（20./140.82.）在 balance 内保持优先，不参与轮换。
    # 资产回源域例外（参数 1）：那两个 host 的自有段（AFD）只会回跨域 301，
    # 若仍按自有段优先，Fastly 位会被 HINT_POOL_MAX 挤到探针之外，等于白改。
    _hb_bal=0
    [ "$_hb_ae" = "1" ] && _hb_bal=1
    _hb_list=$(printf '%s\n' "$_hb_list" | hint_balance "$_hb_bal")
    # DoH 投毒/空解析导致清单为空时，核心域从 meta 自有段取代表地址补位，不靠公共 DNS 猜。
    # 归档域不补位：自有段里的普通地址（非归档前端）会被归档探针判死，补进来只是白测。
    [ -z "$_hb_list" ] && [ "$_hb_isar" != "1" ] && _hb_list=$(hint_cover_fallback "$_hb_x")
    # 入口不再按 HINT_CAND_MAX / HINT_POOL_MAX 截断：这两个值管的是「入池几条」，
    # 不是「测几条」。旧写法（v5.7.1 候选面收敛）在探针之前就把队列截到 4~10 条，
    # 等于用官方 JSON 的排列顺序决定谁能被测到——content 族 53 条官方 /32 里只有前 8 条
    # 进过探针，其余从未上过秤，于是「最快 8 条」退化成「前 8 条」。
    # 现在全量上探（HINT_SCAN_MAX 兜成本上限），入池仍按当轮实测耗时取最快的 HINT_CAND_MAX 条。
    # 成本：全量候选 ÷ HINT_PARA 并发 × 单条超时，实测一轮数分钟，由哨兵后台周期触发，不堵启动路径。
    _hb_cap=${HINT_SCAN_MAX:-256}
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
      [ "$_hb_pn" -le "$_hb_cap" ] || break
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
  # 逐域分批上探（v5.7.5）：同一 host 的并发上限由 HINT_HOST_PARA 管（默认 4）。
  # 为什么必须按域收口：候选面放开到全量后，单域一次要打几十条。旧的单层循环把全部域
  # 全部候选混在一起，按 HINT_PARA 一次并发十几个——对同一个 host 短窗口连打十几次，
  # 边缘直接按异常访问处理，实测表现为整域 000、core/api 从 8 条掉到 1 条、gist 整域全灭。
  # 判据：请求总数不是问题，同一 host 的并发密度才是。所以并发闸按域算。
  # 域间并行（v5.7.6）：不同域是不同的 host，彼此不算连打，所以「每域 4 条」之外再开
  # HINT_DOM_PARA 个域同时跑。串行时 1121 个「域×地址」对要跑二十多分钟，并行后约 1/4。
  # 总并发 = HINT_DOM_PARA × HINT_HOST_PARA，单 host 仍严格 4 条。
  _hb_hp=${HINT_HOST_PARA:-4}
  case "$_hb_hp" in ''|*[!0-9]*) _hb_hp=4 ;; esac
  [ "$_hb_hp" -ge 1 ] 2>/dev/null || _hb_hp=4
  [ "$_hb_hp" -gt "${HINT_PARA:-12}" ] 2>/dev/null && _hb_hp=${HINT_PARA:-12}
  # 总并发令牌桶（HINT_POOL_TOKENS，默认 33）：域数 × 单域并发 不得超过它。
  # 33 是「跑得完、又不会把边缘打到异常判定」的水位；单 host 仍严格 HINT_HOST_PARA 条。
  _hb_tok=${HINT_POOL_TOKENS:-33}
  case "$_hb_tok" in ''|*[!0-9]*) _hb_tok=33 ;; esac
  [ "$_hb_tok" -ge 1 ] 2>/dev/null || _hb_tok=33
  _hb_dp=${HINT_DOM_PARA:-8}
  case "$_hb_dp" in ''|*[!0-9]*) _hb_dp=8 ;; esac
  [ "$_hb_dp" -ge 1 ] 2>/dev/null || _hb_dp=8
  _hb_dmax=$((_hb_tok / _hb_hp))
  [ "$_hb_dmax" -lt 1 ] && _hb_dmax=1
  [ "$_hb_dp" -gt "$_hb_dmax" ] && _hb_dp=$_hb_dmax
  # 候选起点按时间轮转（每 2 分钟挪一格）：凑够就停意味着每轮只测队首那一小段，
  # 起点固定的话队尾地址永远轮不到。轮转只影响「先测谁」，不记录任何历史结论。
  _hb_off=$(( $(date +%s) / 120 ))
  _hb_dn=0
  for _hb_x in $_hb_doms; do
    # 每域独立清单文件：域间并行时共用同一个 ipl 会互相覆盖，读到的就是别人的地址。
    awk -v d="$_hb_x" -v off="$_hb_off" '
        $1 == d { a[++n] = $2 }
        END {
          if (n == 0) exit
          s = off % n
          for (i = 1; i <= n; i++) print a[(s + i - 1) % n + 1]
        }' "$_hb_dir/cand" 2>/dev/null > "$_hb_dir/ipl.$_hb_x"
    [ -s "$_hb_dir/ipl.$_hb_x" ] || continue
    (
      _hb_hpn=0
      while read -r _hb_ip; do
        [ -n "$_hb_ip" ] || continue
        _hb_k="$_hb_x $_hb_ip"
        # 负缓存：TTL 内刚探死的「域×IP」本轮跳过，不重复打；探针成功即解除。
        neg_is_bad "$_hb_k" && continue
        if command -v rl_allow >/dev/null 2>&1 && ! rl_allow "$_hb_x" "$_hb_ip"; then
          # 限流拒绝只跳过、不判死：本轮不探也不把旧记录写进 score，下一轮候选仍在池里再打。
          continue
        fi
        # 上探针前先落 tried：这一条无论成败都算「测过」，供 _hb_rest 垫后判断。
        # 必须写在 hint_score 调用之前——写在后面对失败分支就漏了，空壳又从 rest 钻回池。
        printf '%s %s\n' "$_hb_x" "$_hb_ip" >> "$_hb_dir/tried"
        ( if _hb_t=$(hint_score "$_hb_x" "$_hb_ip"); then
            printf '%s %s %s\n' "$_hb_x" "$_hb_ip" "$_hb_t" >> "$_hb_dir/score"
            neg_clear "$_hb_k"
          else
            neg_mark "$_hb_k"
          fi ) &
        _hb_hpn=$((_hb_hpn + 1))
        if [ $((_hb_hpn % _hb_hp)) -eq 0 ]; then
          wait
          # 够数就停：本域本轮已凑够入池条数（HINT_CAND_MAX），剩下的候选不再打。
          # 不够就一定测到底——候选全死时这一轮自然跑满整个清单，不需要另开「全量补测」路径。
          _hb_ok=$(awk -v d="$_hb_x" '$1 == d { c++ } END { print c + 0 }' "$_hb_dir/score" 2>/dev/null)
          [ "${_hb_ok:-0}" -ge "${HINT_CAND_MAX:-4}" ] && break
        fi
      done < "$_hb_dir/ipl.$_hb_x"
      wait
    ) &
    _hb_dn=$((_hb_dn + 1))
    if [ $((_hb_dn % _hb_dp)) -eq 0 ]; then
      wait
    fi
  done
  wait

  # 补救轮：核心域「有解析值但全探死」时，仍从 meta 公告段取 /32 单地址补位再探一次。
  # 原逻辑只在「解析清单为空」时才补位，核心域有 DoH 值却全部不过探针就永远轮不到，
  # 补位机制空转——实测正是这个原因导致 hint-all 里核心 4 域整行缺失。
  for _hb_x in $_hb_doms; do
    awk -v d="$_hb_x" '$1 == d { f = 1 } END { exit f ? 0 : 1 }' "$_hb_dir/score" 2>/dev/null && continue
    _hb_fb=$(hint_cover_fallback "$_hb_x")
    [ -n "$_hb_fb" ] || continue
    for _hb_ip in $_hb_fb; do
      gh_ip_ok "$_hb_ip" || continue
      awk -v d="$_hb_x" -v i="$_hb_ip" '$1 == d && $2 == i { f = 1 } END { exit f ? 0 : 1 }' "$_hb_dir/cand" 2>/dev/null && continue
      printf '%s %s\n' "$_hb_x" "$_hb_ip" >> "$_hb_dir/cand"
      neg_is_bad "$_hb_x $_hb_ip" && continue
      printf '%s %s\n' "$_hb_x" "$_hb_ip" >> "$_hb_dir/tried"
      ( if _hb_t=$(hint_score "$_hb_x" "$_hb_ip"); then
          printf '%s %s %s\n' "$_hb_x" "$_hb_ip" "$_hb_t" >> "$_hb_dir/score"
            neg_clear "$_hb_x $_hb_ip"
        else
          neg_mark "$_hb_x $_hb_ip"
        fi ) &
    done
    # 补救轮同样按域收口：全部域的补位地址一起并发，等于又对每个 host 连打一轮。
    wait
  done

  _hb_out=
  for _hb_x in $_hb_doms; do
    # 族别不参与选路：证书自证（链要过、SAN 要认这个域）与稳定性阈值已在 hint_score 判完，
    # 这里只按实测耗时升序取前 HINT_CAND_MAX 条。v4 / v6 同池同一把尺——谁更快更稳谁进，
    # 不再为「两族各留一条」而挤掉更优地址（旧的 v6 配额键与 v4 保底位已退役）。
    _hb_best=$(awk -v d="$_hb_x" '
        NR == FNR { t[$1 " " $2] = $3; next }
        $1 == d { k = $1 " " $2; if (k in t) print t[k], $2 }
      ' "$_hb_dir/score" "$_hb_dir/cand" 2>/dev/null \
      | sort -g \
      | awk -v cap="${HINT_CAND_MAX:-3}" '
        { if (seen[$2]++) next
          if (n < cap) out[n++] = $2
        }
        END { for (i = 0; i < n; i++) print out[i] }')
    _hb_sel=$_hb_best
    # 候选不因「本轮探针没过」被剔除，只按实测排序垫后（v5.8.6 返工第三段）。
    # 根因（2026-12-20 纯蜂窝现场）：本层原口径是「只收本轮双枪都过的候选」，
    # 而蜂窝到 Fastly 的丢包 30%–80%，双枪口径下 githubassets 整域只留下 1 条
    # （日志 `上游 github.githubassets.com 全部候选失败（1 个）` 连刷十几行），
    # 于是所有静态资源挤在那一条劣化 v6 上，128KB 正文传 20s、页面一直转圈。
    # ghrp 侧的原则本来就是「降级不剔除、越早判死越沉底」，本层却把没过探针的
    # 直接扔掉——两层口径不一致正是池被削到 1 条的根因。
    # 现在：探针通过的按耗时升序在前（这些是「稳定的好的」），没通过的原序垫后，
    # 总数封顶 HINT_POOL_MAX。取用时 ghrp 逐条真握手 + 实测吞吐排序，失败的边缘
    # 会自然沉底、并在失败表里待 10 分钟，不会再出现「整域只有 1 条可试」。
    # 垫后来源是 tried（本轮真上过探针的地址），不是 cand（候选面全量）。
    # 根因（2026-12-21 gist 502）：cand 里含「从没被测到」的地址——本域凑够
    # HINT_CAND_MAX 条成功就 break，后面的候选根本没上秤，既不在 score 也不在
    # 负缓存，拿 cand 垫后等于把未经任何验证的地址直接写进池。gist 的 content 族
    # 头部正是 140.82.113.22 / 140.82.114.21 / 140.82.114.22 这三条共享前置
    # （对 gist 只回 200 + "OK"），它们握手比真边缘快，一进池就抢跑 → 整域 502。
    # 换成 tried 之后：池里每一条都必须是本轮真测过的；测过且失败仍按原口径垫后，
    # 蜂窝丢包场景「整域只剩 1 条可试」的意图不变。
    _hb_rest=$(awk -v d="$_hb_x" -v best="$(printf '%s' "$_hb_best" | tr '\n' ' ')" '
        BEGIN { n = split(best, b, " "); for (i = 1; i <= n; i++) if (b[i] != "") inbest[b[i]] = 1 }
        $1 == d && !($2 in inbest) && !seen[$2]++ { print $2 }
      ' "$_hb_dir/tried" 2>/dev/null | head -n "$((${HINT_POOL_MAX:-10} - $(printf '%s' "$_hb_best" | grep -c .)))")
    # 本轮实测判死的候选不再垫后：负缓存里的地址（超时、双枪失败、空壳）已经被证死，
    # 写进池只会让 ghrp 再失败一次，用户侧看到的是等待与 502。候选不够时宁可留空、
    # 走下面的「沿用快照 / 族内互借」，借的是同族本轮已证明可用的地址。
    # 现场（2026-12-21）：gist.content 族 auth_pool 头部三条 20.x 空壳按原序占满 HINT_POOL_MAX，
    # 后面的 185.199.108–111 真边缘根本没进池，整域 502。
    if [ -n "$_hb_rest" ]; then
      _hb_rest=$(printf '%s\n' "$_hb_rest" | while read -r _hb_r1; do
        [ -n "$_hb_r1" ] || continue
        neg_is_bad "$_hb_x $_hb_r1" || printf '%s\n' "$_hb_r1"
      done)
    fi
    _hb_sel=$(printf '%s\n%s\n' "$_hb_best" "$_hb_rest" | awk 'NF && !seen[$0]++')
    # 说明：探针结果只决定顺序（通过的在前），不再决定生死——见上方 _hb_rest 的根因注释。
    # 每域一行、行尾带换行：整池一行时，任何 `while read` 的消费方都会把
    # 未终止的最后一行吞掉（purity 的清洗就是这么把池清成 0 字节的）。
    _hb_line=
    for _hb_ip in $_hb_sel; do
      [ -n "$_hb_ip" ] && _hb_line="$_hb_line$_hb_ip;"
    done
    [ -n "$_hb_line" ] && _hb_line="$_hb_x $_hb_line"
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
              # 旧版本写坏的行是「域 ip1;域 ip2;」，token 里会混进域名——
              # 带字母或点号之外字符的一律不认，避免把脏 token 当候选沿用下去。
              if (ip == "" || ip ~ /[^0-9a-fA-F:.]/ || done[ip]++) continue
              out = (out == "") ? ip ";" : out ip ";"
            }
            if (out != "") printf "%s %s", d, out
            exit
          }' "$STATE_DIR/hint-all" 2>/dev/null)
        [ -n "$_hb_line" ] && _hb_carry=$((_hb_carry + 1))
      fi
    }
    # 族内互借：本域本轮全灭、上一份快照里也没有它的行时，从同族其它域已入池的地址借。
    # 典型场景是内容族：官方 meta 没有域级精确地址，实时解析一被投毒这个域就成了空池。
    #
    # 借来的地址必须对本域实测通过才采用（2026-12-21 gist 502 的根因就在这一步）：
    # 旧写法直接把同族域的池值写进本域池，一条探针都不打。而「证书同族」不等于
    # 「前端同族」——gist.content 族的兄弟域池里是 140.82.112.21 / 140.82.114.21 /
    # 140.82.113.22 这类共享前置，它们对 gist 只回 `200 + 4 字节 "OK"`（实测原始
    # 返回 `200 0.826 0 |4`），对本域等于空壳；可它们握手比 185.199 真边缘快，
    # 一进池就抢跑，ghrp 请求期判空壳换边后仍空壳，整域稳定 502。
    # 这与已撤销的 Go 侧 familyCandidates 是同一类错误，只是发生在 shell 层：
    # 修法统一成「池里每条都必须对本域真测过」，借来的照样过 hint_score。
    # 触发口径（2026-12-24 根因修）：原来只在「本轮一条都没有」时才借，于是本域只剩
    # 1 条时借路被跳过——那 1 条就成了永久状态，本域永远不会回到多候选冗余
    # （现场：github.dev 长期 1 条、central/uploads 一度 1 条）。候选面天生窄的域
    # （内容族、solo 族）一次 DNS 抖动就会掉进这个状态。改成「不足 HINT_CAND_MAX 条就借」，
    # 借来的同样过 hint_score 双枪，不放松任何判据，只把冗余补回来。
    _hb_have=0
    [ -n "$_hb_line" ] && _hb_have=$(printf '%s' "$_hb_line" | sed 's/^[^ ]* //' | tr ';' '\n' | grep -c .)
    if [ "${_hb_have:-0}" -lt "${HINT_CAND_MAX:-4}" ]; then
      _hb_fam=$(hint_family_of "$_hb_x")
      if [ -n "$_hb_fam" ]; then
        _hb_borrow=$(hint_family_borrow "$_hb_fam" "$_hb_x")
        if [ -n "$_hb_borrow" ]; then
          _hb_bl=
          for _hb_bi in $(printf '%s' "$_hb_borrow" | tr ';' ' '); do
            [ -n "$_hb_bi" ] || continue
            printf '%s %s\n' "$_hb_x" "$_hb_bi" >> "$_hb_dir/tried"
            if _hb_bt=$(hint_score "$_hb_x" "$_hb_bi"); then
              printf '%s %s %s\n' "$_hb_x" "$_hb_bi" "$_hb_bt" >> "$_hb_dir/score"
              _hb_bl="$_hb_bl$_hb_bi;"
            else
              neg_mark "$_hb_x $_hb_bi"
            fi
          done
          if [ -n "$_hb_bl" ]; then
            if [ -z "$_hb_line" ]; then
              _hb_line="$_hb_x $_hb_bl"
            else
              # 已有行是「域 ip1;ip2;」，借来的是「ip3;ip4;」：直接拼接再按分号去重，
              # 不覆盖已有候选（旧写法整行覆盖，会把本域当轮已验活的地址丢掉）。
              _hb_line=$(printf '%s%s' "$_hb_line" "$_hb_bl" | awk '{
                  d = $1; sub(/^[^ ]*[ ]?/, "");
                  n = split($0, a, ";"); out = "";
                  for (i = 1; i <= n; i++) if (a[i] != "" && a[i] != " " && !seen[a[i]]++) out = out a[i] ";"
                  if (out != "") printf "%s %s", d, out
                }')
            fi
            _hb_borrowed=$((_hb_borrowed + 1))
          fi
        fi
      fi
    fi
    # 空壳黑名单统一过滤：best / rest / 沿用快照 / 族内互借四条来源都在这里过一遍。
    # 只剔 TTL 内实测「200 + OK」的地址；超时、丢包这类软失败仍按原口径垫后（降级不剔除不变）。
    if [ -n "$_hb_line" ] && [ -s "${HINT_ACK_FILE:-/nonexistent}" ]; then
      _hb_now2=$(date +%s 2>/dev/null); case "$_hb_now2" in ''|*[!0-9]*) _hb_now2=0 ;; esac
      _hb_line=$(printf '%s\n' "$_hb_line" | awk -v lf="$HINT_ACK_FILE" -v now="$_hb_now2" -v ttl="${NEG_TTL:-300}" '
        BEGIN { while ((getline ln < lf) > 0) {
                  split(ln, x, " ")
                  if (x[1] != "" && x[2] != "" && x[3] ~ /^[0-9]+$/ && (now - x[3]) <= ttl) bad[x[1] " " x[2]] = 1
                } }
        {
          d = $1; rest = $0; sub(/^[^ ]* /, "", rest)
          n = split(rest, a, ";"); out = ""
          for (i = 1; i <= n; i++) {
            ip = a[i]; gsub(/[ ,]/, "", ip)
            if (ip == "" || ((d " " ip) in bad)) continue
            out = out ip ";"
          }
          if (out != "") print d " " out
        }' 2>/dev/null)
    fi
    [ -n "$_hb_line" ] || continue
    if [ -z "$_hb_out" ]; then
      _hb_out=$_hb_line
    else
      _hb_out=$(printf '%s\n%s' "$_hb_out" "$_hb_line")
    fi
  done

  # 镜像候选与 IP 候选同池同轮：每域一行「域 mirror:站;」，由 parseMirrorHint 单独收走，
  # parseHint 不把它当 IP。写在这里是为了让镜像条目跟着同一份 hint-all 的 TTL 与热换走，
  # 不另开文件、不另开周期（否则就成了模块里第二套判定，运维要盯两个地方）。
  if [ -s "$_hb_dir/mirror" ]; then
    _hb_mout=$(awk '{ printf "%s %s;\n", $1, $2 }' "$_hb_dir/mirror")
    if [ -z "$_hb_out" ]; then
      _hb_out=$_hb_mout
    else
      _hb_out=$(printf '%s\n%s' "$_hb_out" "$_hb_mout")
    fi
  fi

  # 缓存周期跟随解析记录 TTL：取本轮见过的最小 TTL，夹在 TTL_MIN..TTL_MAX。
  # 记录里没有 TTL（自定义源不回该字段）时保留 HINT_CACHE_TTL 默认值。
  _hb_ttl=$(sort -n "$_hb_dir/ttl" 2>/dev/null | awk 'NF && $1+0>0 { print $1; exit }')
  case "$_hb_ttl" in
    ''|*[!0-9]*) _hb_ttl=${HINT_CACHE_TTL:-300} ;;
    *)
      [ "$_hb_ttl" -lt "${TTL_MIN:-300}" ] && _hb_ttl=${TTL_MIN:-300}
      [ "$_hb_ttl" -gt "${TTL_MAX:-600}" ] && _hb_ttl=${TTL_MAX:-600}
      ;;
  esac
  [ -n "$_hb_out" ] && store_put "${STATE_DIR:-/data/adb/github-sni-bypass}/hint.ttl" "$_hb_ttl" 2>/dev/null
  if [ "${_hb_carry:-0}" -gt 0 ]; then
    store_put "${STATE_DIR:-/data/adb/github-sni-bypass}/hint.carry" "$_hb_carry" 2>/dev/null
  else
    rm -f "${STATE_DIR:-/data/adb/github-sni-bypass}/hint.carry" 2>/dev/null
  fi
  # 借用条数落盘只为可观测：借用不改变准入判据，借来的地址同样是本轮已过证书自证的地址。
  if [ "${_hb_borrowed:-0}" -gt 0 ]; then
    store_put "${STATE_DIR:-/data/adb/github-sni-bypass}/hint.borrow" "$_hb_borrowed" 2>/dev/null
  else
    rm -f "${STATE_DIR:-/data/adb/github-sni-bypass}/hint.borrow" 2>/dev/null
  fi

  rm -rf "$_hb_dir" 2>/dev/null
  printf '%s\n' "$_hb_out"
}

# cache_ttl → 当前生效的缓存周期（跟随上一轮解析记录的 TTL，缺失时回 HINT_CACHE_TTL）
cache_ttl() {
  _ct=${HINT_CACHE_TTL:-300}
  _ct_f="${STATE_DIR:-/data/adb/github-sni-bypass}/hint.ttl"
  if [ -s "$_ct_f" ]; then
    _ct_v=$(cat "$_ct_f" 2>/dev/null)
    case "$_ct_v" in
      ''|*[!0-9]*) ;;
      *) _ct=$_ct_v ;;
    esac
  fi
  printf '%s' "$_ct"
}

# hint_fast → 只按「系统 DNS 当前解析」直出候选表，每域一行「域 ip;ip;」。
# 与 hint_build 的分工（v5.7.1 起）：
#   ① hint_fast 是主路径的第一段——跟随系统 DNS 拿到权威地址后立刻落盘，ghrp 启动即有池；
#   ② hint_build 的逐候选双枪实测只负责把可疑边缘筛掉、收敛条数，在后台跑完再覆盖同一份文件。
# 不在这里探测不是放弃判据：ghrp 取用时逐条真握手验活，失败进 60s 失败表再换下一条。
hint_fast() {
  _hf_out=
  for _hf_x in $(echo "${GHRP_DOMAINS:-}" | tr ',' ' '); do
    # 镜像域不走系统 DNS 直出（ghrp 不 dial 镜像站）：fast 阶段零联网，
    # 直接沿用上一份池里的镜像条目——活着与否是上一轮实测的结论，这一份只保证
    # 启动瞬间池里不缺这一行（否则启动后会有一小段落回直连空壳）。
    if hint_skip_mirror "$_hf_x"; then
      _hf_m=$(awk -v d="$_hf_x" '$1 == d { print $2; exit }' "${STATE_DIR:-/data/adb/github-sni-bypass}/hint-all" 2>/dev/null)
      case "${_hf_m%;}" in
        mirror:?*)
          _hf_m="${_hf_m%;}"
          _hf_line="$_hf_x $_hf_m;"
          if [ -z "$_hf_out" ]; then
            _hf_out=$_hf_line
          else
            _hf_out=$(printf '%s\n%s' "$_hf_out" "$_hf_line")
          fi
          ;;
      esac
      # 兜底行：镜像域必须同时保留一条直连候选。旧写法这类域整行只有 mirror:，
      # 镜像站一抖（404 / 取回失败）回落直连时 pool 里一个 IP 都没有，dialUpstream
      # 直接报「暂无可用边缘」并回 502，只能等后台补扫——而扫描线按设计又排除了
      # 镜像域，等于永远等不到（现场 23:13:43 / 23:15:09 / 23:22:08 三次
      # githubassets 502，每次都要用户刷新）。这里补一行同一份系统 DNS 的解析结果：
      # parseHint 按 IP 收走，parseMirrorHint 只认 mirror: 行，两条互不覆盖。
      _hf_a=$(hint_sysdns "$_hf_x" A 2>/dev/null)
      _hf_v6=$(hint_sysdns "$_hf_x" AAAA 2>/dev/null)
      _hf_ipline=
      _hf_fn=0
      _hf_fcap=${HINT_POOL_MAX:-10}
      for _hf_ip in $_hf_v6 $_hf_a; do
        gh_ip_ok "$_hf_ip" || continue
        _hf_fn=$((_hf_fn + 1))
        [ "$_hf_fn" -le "$_hf_fcap" ] || break
        _hf_ipline="$_hf_ipline$_hf_ip;"
      done
      # 解析不到就沿用旧池里该域的 IP 行（镜像行除外），与下面主路径同一口径：
      # 保住已有覆盖，不拿这一刻的解析结果裁定谁配待在池里。
      if [ -z "$_hf_ipline" ]; then
        _hf_ipline=$(awk -v d="$_hf_x" '$1 == d { sub(/^[^ ]* /, ""); print; exit }' "${STATE_DIR:-/data/adb/github-sni-bypass}/hint-all" 2>/dev/null | tr ';' '\n' | grep -v '^mirror:' | grep -v '^$' | head -n "$_hf_fcap" | tr '\n' ';')
      fi
      if [ -n "$_hf_ipline" ]; then
        _hf_line="$_hf_x $_hf_ipline"
        if [ -z "$_hf_out" ]; then
          _hf_out=$_hf_line
        else
          _hf_out=$(printf '%s\n%s' "$_hf_out" "$_hf_line")
        fi
      fi
      continue
    fi
    # 归档域（DOM_ARCHIVE）走独立分支：fast 阶段零联网，不能做归档探针，
    # 但绝不能拿系统 DNS 的 20.x 共享前置顶上来——那批地址对归档路径一律
    # 301→github.com→404（2026-12-21 真重启后实测池被写成 20.6.7.16 / 20.205.243.165，
    # 前台点 Download ZIP 直接 502）。这里只认上一轮实测过的行；没有就用官方 /meta
    # web 段派生（离线可算），派生值留给 hint_build 的归档探针与请求期收口去裁定。
    _hf_isar=0
    for _hf_az in ${DOM_ARCHIVE:-}; do
      [ "$_hf_az" = "$_hf_x" ] && { _hf_isar=1; break; }
    done
    if [ "$_hf_isar" = "1" ]; then
      _hf_arold=$(awk -v d="$_hf_x" '$1 == d { sub(/^[^ ]* /, ""); print; exit }' "${STATE_DIR:-/data/adb/github-sni-bypass}/hint-all" 2>/dev/null | tr ';' '\n' | grep -v '^mirror:' | grep -v '^$' | grep -v '^20\.' | grep -v '^4\.' | head -n "${HINT_POOL_MAX:-10}" | tr '\n' ';')
      [ -n "$_hf_arold" ] || _hf_arold=$(hint_archive_cands "$_hf_x" 2>/dev/null | head -n 4 | tr '\n' ';')
      [ -n "$_hf_arold" ] || continue
      _hf_line="$_hf_x $_hf_arold"
      if [ -z "$_hf_out" ]; then
        _hf_out=$_hf_line
      else
        _hf_out=$(printf '%s\n%s' "$_hf_out" "$_hf_line")
      fi
      continue
    fi
    _hf_a=$(hint_sysdns "$_hf_x" A 2>/dev/null)
    # AAAA 与 A 同轮取：v4/v6 同池竞速，不再按族别总开关把 v6 整族挡在门外。
    # 必须用 printf 显式加换行分隔两段：hint_sysdns 的输出末尾没有换行，
    # 拼在命令替换里会把 v6 末条与 v4 首条粘成一个无效地址（实测 `…::154185.199.109.133`）。
    _hf_v6=$(hint_sysdns "$_hf_x" AAAA 2>/dev/null)
    # 交错排列（v6[1],v4[1],v6[2],v4[2]…）：fast 路径不做实测，若整族排在前面，
    # 取前 HINT_CAND_MAX 就等于把名额全给一族。交错只保证两族都有机会被取到，
    # 不代表族别优先级——真正的取舍由 hint_build 的实测耗时决定。
    _hf_l=$(printf '%s\n---\n%s\n' "$_hf_v6" "$_hf_a" | awk '
      /^---$/ { f = 1; next }
      NF == 0  { next }
      { if (f) b[++nb] = $0; else a[++na] = $0 }
      END { for (i = 1; i <= na || i <= nb; i++) { if (i <= na) print a[i]; if (i <= nb) print b[i] } }')
    _hf_line=
    _hf_n=0
    # fast 路径同样不截到 3 条：它是「秒级可用」的首份池，截太狠会让 ghrp 一开始
    # 只有一两条可试（蜂窝下就是只剩一条 v6 劣化边缘）。上限与 hint_build 一致。
    _hf_cap=${HINT_POOL_MAX:-10}
    for _hf_ip in $_hf_l; do
      gh_ip_ok "$_hf_ip" || continue
      _hf_n=$((_hf_n + 1))
      [ "$_hf_n" -le "$_hf_cap" ] || break
      _hf_line="$_hf_line$_hf_ip;"
    done
    # DNS 未就绪/被投毒成空解析时，沿用上一份池里该域的行，而不是整行丢掉。
    # 旧口径「解析空就 continue」的后果是根因级的：每次切网、冷启、DoH 未就绪的那几十秒，
    # 池都会被削成「只剩能解析的十几个域」，ghrp 对缺席域只能走自解析/seed，同一条边缘
    # 被多个域复用，于是主页资源时好时坏、加载错序（现场 22:06 池从 35 域被削到 14 域，
    # github.com 与全部 user-content 域整行消失）。fast 的职责是「保住已有覆盖」，
    # 不是「用这一刻的解析结果重新裁定谁配待在池里」。
    if [ -z "$_hf_line" ]; then
      _hf_old=$(awk -v d="$_hf_x" '$1 == d { sub(/^[^ ]* /, ""); print; exit }' "${STATE_DIR:-/data/adb/github-sni-bypass}/hint-all" 2>/dev/null)
      # 旧行里可能混着镜像条目（mirror:站），这里只留 IP 候选
      _hf_old=$(printf '%s\n' "$_hf_old" | tr ';' '\n' | grep -v '^mirror:' | grep -v '^$' | head -n "$_hf_cap" | tr '\n' ';')
      _hf_line="$_hf_old"
    fi
    [ -n "$_hf_line" ] || continue
    # 域名只能写一次、放在行首：旧写法把「域」拼在每条候选前面，一个域 4 条候选就写成
    # 「域 ip1;域 域ip2;…」，解析方按 `$1` 取域、其余当候选，第 2 条起全是废地址
    # （实测 avatars0/4、private-user-images 三行都是这个样子）。
    _hf_line="$_hf_x $_hf_line"
    if [ -z "$_hf_out" ]; then
      _hf_out=$_hf_line
    else
      _hf_out=$(printf '%s\n%s' "$_hf_out" "$_hf_line")
    fi
  done
  printf '%s\n' "$_hf_out"
}

# hint_mirror_direct_patch ← 给池里缺直连候选的镜像域补一行系统 DNS 解析结果。
#
# 为什么必须在启动路径做（而不是等 hint_get 重建）：hint_get 有 TTL，未过期时直接
# cat 旧快照返回；而旧快照里的镜像域只有「域 mirror:站;」这一行。镜像站一抖
# （404 / 取回失败）回落直连时，pool 里该域一个 IP 都没有，dialUpstream 报
# 「暂无可用边缘」并回 502，只能等用户刷新——而扫描线按设计排除了镜像域，
# 补扫也不会扫它（现场 23:13:43 / 23:15:09 / 23:22:08 三次 githubassets 502）。
#
# 只对镜像域查系统 DNS（20 个域，不做 TLS 实测），毫秒到百毫秒级，不占启动窗口。
# 已有直连行的域一律不动：不覆盖、不去重、不重排，旧快照原样保留。
hint_mirror_direct_patch() {
  _mp_in=$1
  [ -n "$_mp_in" ] || return 0
  _mp_f=${STATE_DIR:-/data/adb/github-sni-bypass}/.mp.$$
  printf '%s\n' "$_mp_in" > "$_mp_f" 2>/dev/null || return 0
  _mp_add=
  for _mp_d in $(echo "${GHRP_DOMAINS:-}" | tr ',' ' '); do
    hint_skip_mirror "$_mp_d" || continue
    # 已有非 mirror 的 IP 行就跳过
    _mp_has=$(awk -v d="$_mp_d" 'NF >= 2 && $1 == d && $2 !~ /^mirror:/ { print "y"; exit }' "$_mp_f" 2>/dev/null)
    [ -n "$_mp_has" ] && continue
    _mp_l=
    _mp_n=0
    for _mp_ip in $(hint_sysdns "$_mp_d" AAAA 2>/dev/null) $(hint_sysdns "$_mp_d" A 2>/dev/null); do
      gh_ip_ok "$_mp_ip" || continue
      case ";$_mp_l" in *";$_mp_ip;"*) continue ;; esac
      _mp_n=$((_mp_n + 1))
      [ "$_mp_n" -le "${HINT_POOL_MAX:-10}" ] || break
      _mp_l="$_mp_l$_mp_ip;"
    done
    [ -n "$_mp_l" ] && _mp_add="$_mp_add$_mp_d $_mp_l
"
  done
  rm -f "$_mp_f" 2>/dev/null
  if [ -n "$_mp_add" ]; then
    printf '%s\n%s' "$_mp_in" "$_mp_add"
  else
    printf '%s\n' "$_mp_in"
  fi
}

# hint_mirror_fill → 对 RS_MIRROR 里的镜像域各探测一次，输出「域 mirror:站;」行。
# 只用来给 fast 首份池补齐镜像行：首次安装、换镜像站后，旧池里没有 mirror 行可沿用，
# 这 20 个域会整块缺席，头像/图片只能回落直连空壳。按 6 路并发把等待压在 2s 量级，
# 不让「秒级首份池」退化成串行等 20 次探测。
hint_mirror_fill() {
  _hmf_n=0
  _hmf_lastst=""
  _hmf_lastip=""
  for _hmf_x in $(echo "${GHRP_DOMAINS:-}" | tr ',' ' '); do
    hint_in_mirror "$_hmf_x" || continue
    _hmf_st=$(hint_mirror_station "$_hmf_x" 2>/dev/null)
    [ -n "$_hmf_st" ] || continue
    # 站 IP 随池下发：ghrp 代取要按 IP dial（降权后做不了 DNS），同一站只解析一次。
    # 解析不到就不写这一行——没有 IP 的镜像条目在 ghrp 侧等于不可用，写进去只是假活。
    if [ "$_hmf_st" != "$_hmf_lastst" ]; then
      _hmf_lastst=$_hmf_st
      # hint_sysdns 的输出是「空格分隔的一行」，必须先去空格切行再取。
      # 旧写法直接 `awk 'NF'` 按行处理，整行只有一个 $1 → 永远只取到第一个地址，
      # 镜像行于是恒定单 IP（现场：objects 池内 mirror:gh-proxy.com@104.18.40.152 一条，
      # 该站另有 3 个边缘同时可连，却一个都没进池；那一个抖掉就整域 502）。
      _hmf_lastip=$(hint_sysdns "$_hmf_st" A 2>/dev/null | tr ' ' '\n' | awk 'NF' | head -4 | awk '{printf "%s%s", (NR>1 ? "," : ""), $1}')
    fi
    [ -n "$_hmf_lastip" ] || continue
    ( hint_mirror_probe "$_hmf_x" >/dev/null 2>&1 \
        && printf '%s mirror:%s@%s\n' "$_hmf_x" "$_hmf_st" "$_hmf_lastip" ) &
    _hmf_n=$((_hmf_n + 1))
    [ $((_hmf_n % 6)) -eq 0 ] && wait
  done
  wait
}


# hint_get → 优先读缓存；缺失/过期时先用 hint_fast 落一份系统 DNS 直出表，
# 再把 hint_build（逐候选实测收敛）丢到后台覆盖同一份文件，启动不等它。
hint_get() {
  _hg_f=$STATE_DIR/hint-all
  if [ -s "$_hg_f" ]; then
    _hg_age=$(( $(date +%s) - $(date -r "$_hg_f" +%s 2>/dev/null || echo 0) ))
    [ "$_hg_age" -ge 0 ] && [ "$_hg_age" -lt "$(cache_ttl)" ] && { cat "$_hg_f"; return 0; }
  fi
  # 第一段：系统 DNS 直出，秒级可用。
  _hg_fast=$(hint_fast)
  # 开机首轮常跑在网络刚起来那一刻（bootprobe：up≤11s 全 000，up=24s 才 200），
  # 系统 DNS 还没可用，此时镜像探测整轮全灭，写下的池会整块缺 mirror 行；而缓存分支
  # 在 TTL 内直接返回、不做重建，那段窗口里下载只能走直连。首份池为空就等网络，
  # 最多 30s；等到就直接构建出带镜像行的完整池。ghrp 早已用启动快照起来，这里等待不阻塞它。
  if [ -z "$_hg_fast" ]; then
    _hg_w=0
    while [ -z "$_hg_fast" ] && [ "$_hg_w" -lt 30 ]; do
      sleep 2
      _hg_w=$((_hg_w + 2))
      _hg_fast=$(hint_fast)
    done
  fi
  # 镜像域没有旧 mirror 行可沿用（首次安装 / 换了镜像站）时，这一份会整块缺 20 行静态域。
  # 用并发探测补齐并按域合并（镜像行优先），代价是一次秒级等待，换回「首份池就完整」。
  _hg_fill=$(hint_mirror_fill)
  if [ -n "$_hg_fill" ] && [ -n "$_hg_fast" ]; then
    _hg_fast=$(printf '%s\n%s\n' "$_hg_fast" "$_hg_fill" | awk -v doms="${GHRP_DOMAINS:-}" '
      BEGIN { n = split(doms, a, ",") }
      NF == 0 { next }
      { k = $1; if ($2 ~ /^mirror:/) m[k] = $0 ";"; else o[k] = $0 }
      END { for (i = 1; i <= n; i++) { k = a[i]; if (k in m) print m[k]; else if (k in o) print o[k] } }')
  fi
  if [ -n "$_hg_fast" ]; then
    _hg_ft=$_hg_f.$$
    printf '%s\n' "$_hg_fast" > "$_hg_ft" 2>/dev/null && mv -f "$_hg_ft" "$_hg_f" 2>/dev/null
    chmod 755 "$_hg_f" 2>/dev/null
    # 第二段：后台按同一份系统 DNS 清单做实测收敛，跑完覆盖（失败保留 fast 表）。
    ( _hg_bg=$(hint_build); [ -n "$_hg_bg" ] || exit 0
      _hg_bt=$_hg_f.$$
      printf '%s\n' "$_hg_bg" > "$_hg_bt" 2>/dev/null && mv -f "$_hg_bt" "$_hg_f" 2>/dev/null
      chmod 755 "$_hg_f" 2>/dev/null ) >/dev/null 2>&1 &
    cat "$_hg_f"
    return 0
  fi
  _hg_new=$(hint_build)
  if [ -n "$_hg_new" ]; then
    _hg_t=$_hg_f.$$
    # 落盘必须带行尾换行：池是多行文本，写方不带换行时消费方的 `while read`
    # 会丢掉最后一行（purity 清洗因此把整池清成 0 字节）。
    printf '%s\n' "$_hg_new" > "$_hg_t" 2>/dev/null && mv -f "$_hg_t" "$_hg_f" 2>/dev/null
    chmod 755 "$_hg_f" 2>/dev/null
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
    chmod 755 "$_sg_f" 2>/dev/null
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
  # 参数语义（v5.7.8）：不带参数 = 全表重建；带域名 = 只重测这些域，结果按域合并回 hint-all。
  # 后者是「某域上游全死」的即时补位路径：只补这一个域，不把整张表重跑一遍。
  _hrf_doms="$*"
  # 单实例闸（v5.7.5）：同时只允许一份全量实测在跑。
  # 三个调用方都会打到这里——哨兵的周期刷新、健康巡检的陈旧重建、人工触发的验收。
  # 并发跑不是「更快」，是「对同一批 host 同时连打」：实测四份并发时 core 只剩 1 条、
  # gist 整域归零，全是假 000。拿到锁的那份才写 hint-all / seed，其余直接返回。
  _hrf_lk=
  if [ -z "${HINT_REFRESH_LOCKED:-}" ]; then
    _hrf_lk=${STATE_DIR:-/data/adb/github-sni-bypass}/hint.refresh.lk
    # 残留锁回收：进程被 kill -9 时来不及清锁，按 30 分钟判过期，不让人为中断变成永久死锁
    if [ -d "$_hrf_lk" ]; then
      _hrf_age=$(( $(date +%s) - $(stat -c %Y "$_hrf_lk" 2>/dev/null || echo 0) ))
      [ "$_hrf_age" -gt 1800 ] 2>/dev/null && rmdir "$_hrf_lk" 2>/dev/null
    fi
    mkdir "$_hrf_lk" 2>/dev/null || return 0
    HINT_REFRESH_LOCKED=1
  fi
  _hr_new=$( _hb_doms_arg="$_hrf_doms"; hint_build )
  if [ -n "$_hr_new" ]; then
    _hr_f=$STATE_DIR/hint-all
    _hr_t=$_hr_f.$$
    if [ -n "$_hrf_doms" ]; then
      # 子集模式：只替换这些域的行，其它域原样留着（补一个域不能把别的域打回空）
      awk -v k="$_hrf_doms" 'BEGIN { n = split(k, a, " "); for (i = 1; i <= n; i++) s[a[i]] = 1 }
           !($1 in s)' "$_hr_f" > "$_hr_t" 2>/dev/null
      printf '%s\n' "$_hr_new" >> "$_hr_t" 2>/dev/null
      mv -f "$_hr_t" "$_hr_f" 2>/dev/null
    else
      printf '%s\n' "$_hr_new" > "$_hr_t" 2>/dev/null && mv -f "$_hr_t" "$_hr_f" 2>/dev/null
    fi
    chmod 755 "$_hr_f" 2>/dev/null
  fi
  # seed 是整表的派生物，单域补位不动它
  if [ -z "$_hrf_doms" ]; then
    _sg_new=$(seed_build)
    if [ -n "$_sg_new" ]; then
      _sg_f=$STATE_DIR/seed
      printf '%s' "$_sg_new" > "$_sg_f.$$" 2>/dev/null && mv -f "$_sg_f.$$" "$_sg_f" 2>/dev/null
      chmod 755 "$_sg_f" 2>/dev/null
    fi
  fi
  # 只释放本次持锁的那一份；嵌套调用（HINT_REFRESH_LOCKED 已置）不动别人的锁
  if [ -n "$_hrf_lk" ]; then
    rmdir "$_hrf_lk" 2>/dev/null
    HINT_REFRESH_LOCKED=
  fi
}

# 池文件同步（v6.0.10 根因修）：把权威池 hint-all 热喂给 ghrp 读的热副本 /data/local/tmp/ghsni/hint。
# 旧口径这个 cp 散落在 ghrp_start / ghrp-snap.sh / 健康巡检 / 周期刷新共 5 处，且 purity 对账用 mv
# 重写 hint-all 后没有任何 cp 跟随——启动时镜像探测失败、mirror 行缺失，之后 hint-all 恢复了
# mirror 行也无人再喂给 ghrp，ghrp 停在启动旧池回落直连，发布资产下载 502 / 首字节 13.6s
# （2026-12-22 实测：镜像直连 5.6s 下完 4.3MB，改前走模块 502）。收敛成唯一入口：所有写 hint-all
# 的路径统一走这里；内容变了才 cp（cmp 判差异，避免 mtime 抖动触发 ghrp 无谓重读）；cp 失败显式报。
hint_pool_sync() {
  [ "${GHRP_ENABLE:-0}" = "1" ] || return 0
  _hps_src=${STATE_DIR:-/data/adb/github-sni-bypass}/hint-all
  _hps_dst=/data/local/tmp/ghsni/hint
  [ -f "$_hps_src" ] || return 0
  if cmp -s "$_hps_src" "$_hps_dst" 2>/dev/null; then
    return 0
  fi
  if cp -f "$_hps_src" "$_hps_dst" 2>>"${LOG:-/data/adb/github-sni-bypass/log}"; then
    chmod 0755 "$_hps_dst" 2>/dev/null
  else
    pb_logf hint "池文件同步失败：hint-all 未热喂 ghsni/hint（ghrp 继续用旧池）"
  fi
}
