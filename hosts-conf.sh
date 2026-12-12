#!/system/bin/sh
# 规则对齐与动态网段
#
# 本文件只负责「IP 层」：按加速表把不在静态网段里的 GitHub IP 补成 /32 规则（dyn_apply）、
# 直连放行、QUIC 成对拦截、探测节流与日志容量。
#
# 域名解析不在这里。解析纠正单独一层，见 resolve.sh：
# 本机系统 DNS 对 github.com 返回被污染地址，靠 IP 规则救不了，必须先把域名指到真 IP。
#
# 状态文件路径集中定义，其余脚本引用；独立入口（action / clean / uninstall）
# 不加载本文件，仍自带字面量——卸载时模块文件可能已被删，不能依赖这里。
GHSD=${GHSD:-${STATE_DIR:-/data/adb/ghsni}}
STATE_ACC=${STATE_ACC:-$GHSD/acc}
ACC_SRC=${ACC_SRC:-$GHSD/acc-src}
ACC_STAMP=${ACC_STAMP:-$GHSD/acc-stamp}
ACC_BAD=${ACC_BAD:-$GHSD/acc-bad}
GH_WIN=${GH_WIN:-$GHSD/gh-win}
PROBE_STATE=${PROBE_STATE:-$GHSD/probe}
DYN_STATE=${DYN_STATE:-$GHSD/dyn}
LOG=${LOG:-$GHSD/log}

log_h() { pb_log_cap; echo "$(date '+%F %T') [dns] $*"; }

# ---- 动态网段（v1.4.3）----
# 加速表里 release 附件（S3）、github.blog、pipelines.actions、fastly CDN 这些域名
# 的 IP 不在 GH_COVER 里，静态规则管不到，等于裸连，被阻断时表现为大附件下载失败/极慢。
# 这里把 hosts 里实际出现的 GitHub 域名 IP 补成 /32 规则，只增删自己加的那部分。
DYNSTATE=$DYN_STATE
DYN_WARN=/data/adb/ghsni/dynwarn

dyn_wanted() {
  [ -f "$STATE_ACC" ] || return 0
  # v3.8.1：hosts 副本已取消，动态 /32 的输入改为加速表本身（「域名 IP」→ 换序成「IP 域名」）
  DYNIN=$GHSD/dynin
  awk 'NF>=2 {print $2, $1}' "$STATE_ACC" > "$DYNIN" 2>/dev/null || return 0
  printf '%s\n' ${GH_COVER:-} > /data/adb/ghsni/cidr || return 0
  rm -f "$DYN_WARN"
  awk -v max="${DYN_MAX:-24}" -v sfx="${DYN_SUFFIX:-github githubusercontent githubassets ghcr.io}" -v warnf="$DYN_WARN" '
    function ip2int(s,  a) { split(s, a, "."); return (a[1]*256+a[2])*65536+a[3]*256+a[4] }
    BEGIN { n = split(sfx, S, " "); k = 0; out = 0; total = 0 }
    NR == FNR {
      if ($0 == "") next
      if (index($0, "/") > 0) { split($0, p, "/"); cn = p[1]; cb = p[2] + 0 }
      else { cn = $0; cb = 32 }
      k++; net[k] = ip2int(cn); bits[k] = cb
      next
    }
    NF >= 2 {
      ip = $1; d = $2
      if (ip !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) next
      matched = 0
      for (j = 1; j <= n; j++) if (index(d, S[j]) > 0) matched = 1
      if (!matched) next
      v = ip2int(ip); cov = 0
      for (j = 1; j <= k; j++) {
        dv = 2 ^ (32 - bits[j])
        if (int(v / dv) == int(net[j] / dv)) { cov = 1; break }
      }
      if (cov || saw[ip]) next
      saw[ip] = 1
      total++
      if (out >= max) next
      out++; print ip
    }
    END { if (total > max) print total > warnf }
  ' /data/adb/ghsni/cidr "$DYNIN"
  rm -f /data/adb/ghsni/cidr "$DYNIN"
}

# 把已加的动态规则全部撤掉（开关关掉、hosts 关掉、模块卸载时都要用）
dyn_purge() {
  port=${CIPORT:-1081}
  n=0
  if [ -f "$DYNSTATE" ]; then
    for ip in $(cat "$DYNSTATE" 2>/dev/null); do
      while iptables -t nat -D OUTPUT -p tcp -m owner ! --uid-owner 0 -d "$ip" --dport 443 -j REDIRECT --to-ports "$port" 2>/dev/null; do
        n=$((n + 1))
      done
      while iptables -t nat -D OUTPUT -p tcp -m owner ! --uid-owner 0 -d "$ip" --dport 443 -m comment --comment ghsni-dyn -j REDIRECT --to-ports "$port" 2>/dev/null; do
        n=$((n + 1))
      done
      # v3.4.4：QUIC 拦截与 443 规则成对增删，关开关/卸载时不能留半套（动态那批带 -dyn 标记）
      while iptables -D OUTPUT -p udp -d "$ip/32" --dport 443 -m comment --comment ghsni-quic-dyn -j REJECT --reject-with icmp-port-unreachable 2>/dev/null; do :; done
    done
  fi
  rm -f "$DYNSTATE" "$DYNSTATE.new" "$DYN_WARN"
  [ "$n" -gt 0 ] && log_h "动态网段：已清掉 $n 条动态 /32 规则（开关关闭）"
  return 0
}

# v3.4.4：动态 /32 的 QUIC(UDP/443) 同步。
# service.sh 只在开机给当时的动态 IP 补 REJECT；运行期 dyn_apply 新冒出来的 IP
# （Fastly 185.199/151.101、S3 52.217/16.15、13.107 等）从来没有补过 —— 浏览器对这些域
# 直接打 QUIC 就绕开了模块，TCP 侧在被分片、UDP 侧裸奔，表现为「资源/发布页偶发打不开」。
# 实测：443 规则 30 条、ghsni-quic 只有 23 条，差的 7 条正是新动态 IP。
# v3.4.6：落在 GH_COVER 网段之外的 /32（如 151.101.16.133 这类 Fastly 共享边缘），
# 只做了 TCP 443 重定向、没堵 UDP/443，QUIC 会从这个 IP 裸奔出去，等于绕过模块。
# 这里把它们挑出来并入 QUIC 拦截名单。
# v3.5.1：GH_COVER 在 config.conf 里是**多行**字符串。直接 `awk -v list="$GH_COVER"` 会把
# 裸换行塞进 awk 的 -v 赋值，one-true-awk 直接报 “newline in string”，整段 awk 不执行、
# 输出空 → CIDR 归属判定恒为假。后果实测两处：① service.sh 清孤儿时把落在静态网段里的
# 静态 /32 全当孤儿删掉（静态条数从 15 掉到 14 甚至更低）；② quic_pin_ips 把每个 /32 都
# 当「网段外」，重复补 UDP/443 REJECT。统一单行化后再交给 awk。
cidr_flat() { printf '%s\n' "${GH_COVER:-}" | tr '\n' ' ' | tr -s ' '; }

quic_pin_ips() {
  _cfl=$(cidr_flat)
  iptables -t nat -S OUTPUT 2>/dev/null | grep -- '--dport 443' \
    | grep -v -- '--comment ghsni-dyn' | grep -v -- '--comment ghsni-race' \
    | grep -v -- '--comment ghsni-direct' \
    | sed -n 's/.*-d \([0-9][0-9.]*\)\/32 .*/\1/p' | sort -u | while read -r _qi; do
      [ -n "$_qi" ] || continue
      _qc=$(awk -v ip="$_qi" -v list="$_cfl" '
        function i2n(s, a) { split(s, a, "."); return ((a[1]*256+a[2])*256+a[3])*256+a[4] }
        BEGIN {
          ipn = i2n(ip); n = split(list, c, " "); r = 0
          for (i = 1; i <= n; i++) {
            if (c[i] == "") continue
            split(c[i], p, "/"); b = (p[2] == "" ? 32 : p[2]); dv = 2 ^ (32 - b)
            if (int(ipn / dv) == int(i2n(p[1]) / dv)) { r = 1; break }
          }
          print r
        }')
      [ "$_qc" = "1" ] && continue
      printf '%s ' "$_qi"
    done
}

dyn_quic_sync() { # $1 = 期望被 QUIC 拦截的 IP 列表（空格分隔，不带 /32）
  [ "${ST_QUIC_REJECT:-1}" = "1" ] || return 0
  _qw=" $* "
  # 只认带 -dyn 标记的那批。/32 不能当判据：GH_COVER 里本来就有 20.201.28.151/32 这类
  # 静态单 IP 规则，按「/32 即动态」删会把静态拦截一起删掉（实测 15 条静态只剩 5 条）。
  iptables -S OUTPUT 2>/dev/null | grep -- 'ghsni-quic-dyn' | while read -r line; do
    _qip=$(printf '%s\n' "$line" | sed -n 's/.*-d \([0-9][0-9.]*\)\/32 .*/\1/p')
    [ -n "$_qip" ] || continue
    case "$_qw" in *" $_qip "*) ;; *)
      set -- $line; shift; iptables -D "$@" 2>/dev/null ;;
    esac
  done
  _qn=0
  for _qip in $*; do
    iptables -C OUTPUT -p udp -d "$_qip/32" --dport 443 -m comment --comment ghsni-quic-dyn \
      -j REJECT --reject-with icmp-port-unreachable 2>/dev/null && continue
    iptables -I OUTPUT 1 -p udp -d "$_qip/32" --dport 443 -m comment --comment ghsni-quic-dyn \
      -j REJECT --reject-with icmp-port-unreachable 2>/dev/null && _qn=$((_qn + 1))
  done
  [ "$_qn" -gt 0 ] && log_h "动态网段：补 $_qn 条 QUIC(UDP/443) 拦截"
  return 0
}

# 与 hosts 同步增量补规则；-C 判重所以可重复调用
# v3.0.8：/32 必须插在 uid0 RETURN **之后**。此前固定插到第 2 条，排在 RETURN 前面，
# ciadpi 自己（root）出站到这些 IP 时又被 REDIRECT 回 1081，形成自环，实测表现为
# 内容段一律 000@0.05s（快速 RST），而走网段规则的 20.x 正常——就是这个原因。
dyn_ret_pos() {
  # v3.4.8：统一委托 probe.sh 的 redir_anchor()（uid0 与所有 ghsni-direct 之后）。
  # 单独 source 本文件时没有该函数，退回旧实现。
  if command -v redir_anchor >/dev/null 2>&1; then
    _rp=$(redir_anchor)
    case "$_rp" in ''|*[!0-9]*) _rp=0 ;; esac
    [ "$_rp" -le 1 ] && _rp=0
    echo "$_rp"
    return 0
  fi
  # v3.4.9：兜底也必须取 max(uid0 RETURN 行, 最后一条 ghsni-direct 行) + 1。
  # 原来兜底是「uid0 行 + 1」，一旦表里已有直连放行条（dyn_direct_sync 插的），
  # 动态 /32 就会插到直连条**上面**，把直连兜底顶掉（v3.4.8 装机后实测 C14 越位=1）。
  # 本条分支是本文件被单独 source（gh520/sentinel 都只 source 本文件）
  # 时的唯一实现，必须与 probe.sh 的 redir_anchor() 逐字同语义。
  # v3.4.9 修正：必须带 /RETURN/ 约束。443 的 REDIRECT 也含「! owner UID match 0」，
  # 只按 owner 匹配会把最后一条 443 当成锚点（实测直连条被插到链尾 39/40/41）。
  _ln=$(iptables -t nat -L OUTPUT -n --line-numbers 2>/dev/null | awk '
    /owner UID match 0/ && /RETURN/ { if ($1 + 0 > u) u = $1 + 0 }
    /ghsni-direct/                  { if ($1 + 0 > d) d = $1 + 0 }
    END { m = (d > u ? d : u); if (m) print m + 1; else print 0 }')
  # v3.2.5：找不到 uid0 放行规则时返回 0（=无锚点），由调用方跳过本轮插入。
  # 原来默认 1，于是在 service.sh 重建规则表的空窗里，动态 /32 会插到放行规则之前，
  # root 探测被自己的 REDIRECT 抓走形成自环，实测 C04 报「13 条规则跑到 uid0 之前」，
  # 同刻 L02/L05 代理侧 000 而直连正常——就是自环把直连探测也拽进了代理。
  case "$_ln" in ''|*[!0-9]*) echo 0; return 0 ;; esac
  echo "$_ln"
}

# v3.0.8：内容段直连优先。运营商的策略会变：有些时段对内容段（Fastly / 185.199）
# 的标准握手完全放行、却把分片握手丢掉，这时经代理反而 000@3s，直连 0.6s 就 301。
# 所以加规则前先做一次 root 直连探测（root 被 uid0 RETURN 放行，探测的是真实直连），
# 能直连就不接管。结果缓存 ST_DIRECT_CACHE 秒，避免每次写 hosts 都探一遍。
DYN_DIRECT_CACHE=${DYN_DIRECT_CACHE:-/data/adb/ghsni/direct}
# v3.2.8：直连放行名单。内容域的 IP 若「直连通、代理不通」，这里记一份，
# 由 dyn_direct_sync 在 uid0 放行之后插带 ghsni-direct 标记的 RETURN，真正绕开 REDIRECT。
DYN_DIRECT_SET=${DYN_DIRECT_SET:-/data/adb/ghsni/directset}
dyn_direct_sync() {
  # 先清本模块所有直连放行规则（按标记删，幂等），再按名单重建
  while :; do
    line=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -- 'ghsni-direct' | head -n 1)
    [ -z "$line" ] && break
    set -- $line
    shift
    iptables -t nat -D "$@" 2>/dev/null || break
  done
  _dsn=0
  [ -f "$DYN_DIRECT_SET" ] || return 0
  for _dip in $(cat "$DYN_DIRECT_SET" 2>/dev/null); do
    _pos=$(dyn_ret_pos)
    [ "$_pos" = "0" ] && continue
    iptables -t nat -I OUTPUT "$_pos" -p tcp -m owner ! --uid-owner 0 -d "$_dip" --dport 443 \
      -m comment --comment ghsni-direct -j RETURN 2>/dev/null && _dsn=$((_dsn + 1))
  done
  [ "$_dsn" -gt 0 ] && log_h "动态网段：$_dsn 条直连放行（绕开 443 代理）"
  return 0
}
dyn_direct_ok() { # ip 域名 [force] -> 0 = 直连可用
  # v3.2.2：内部变量一律 dd_ 前缀。sh 的函数变量是全局作用域，原来这里用 _ip/_d/_c/_tt/_dt，
  # 而 _dt 是计时/临时文件路径变量名——本函数把临时文件路径写进 _dt 后，
  # 调用方的耗时比较就变成「比路径名」，实测日志打出「直连可用 /data/adb/ghsni/direct.18007s」，
  # 选优退化成永远取第一个候选。变量名隔离后这种跨函数污染不会再发生。
  dd_ip=$1; dd_d=$2; dd_fd=$3
  [ -z "$dd_ip" ] || [ -z "$dd_d" ] && return 1
  dd_now=$(date +%s)
  # v3.0.9：缓存只能省探测，不能替探测下结论。旧实现命中缓存就 DYND_CODE=${DYND_CODE:-200}，
  # 于是校验把已经死掉的 IP 报成 200@0s（实测 185.199.109.133 全灭，日志仍全绿）。
  # 现在缓存连响应码一起存，命中就用真实码；校验类调用传 force=1 强制重探。
  if [ "$dd_fd" != "1" ] && [ -f "$DYN_DIRECT_CACHE" ]; then
    dd_hit=$(awk -v ip="$dd_ip" -v now="$dd_now" -v ttl="${ST_DIRECT_CACHE:-120}" \
         'NF==4 && $1 == ip && (now - $2) < ttl {print $3 " " $4; exit}' "$DYN_DIRECT_CACHE" 2>/dev/null)
    case "$dd_hit" in
      "1 "*)
        DYND_CODE=${dd_hit#1 }; DYND_CODE=${DYND_CODE# }
        # 缓存命中也要过域名语义闸：旧版本把 api 的 404 缓存成「可用」，
        # 直接采信就会让坏结论永久自洽。判据不对就当作未命中，重新探。
        if command -v pb_code_ok >/dev/null 2>&1 && ! pb_code_ok "$dd_d" "${DYND_CODE:-200}"; then DYND_T=0; return 1; fi
        [ -z "$DYND_CODE" ] && DYND_CODE=200; DYND_T=0; return 0 ;;
      "1")
        if command -v pb_code_ok >/dev/null 2>&1 && ! pb_code_ok "$dd_d" 200; then DYND_T=0; return 1; fi
        DYND_CODE=200; DYND_T=0; return 0 ;;
      "0"*) DYND_T=0; return 1 ;;
    esac
  fi
  # 探测前先撤掉这个 IP 的 /32，否则 root 也会被它 REDIRECT 进代理，
  # 测出来的是「代理是否可用」而不是「直连是否可用」——旧布局下会死锁成永远判直连不可用。
  dd_port=${CIPORT:-1081}
  DYND_CODE=""; DYND_T=0
  while iptables -t nat -D OUTPUT -p tcp -m owner ! --uid-owner 0 -d "$dd_ip" --dport 443 -j REDIRECT --to-ports "$dd_port" 2>/dev/null; do :; done
  # v3.6.6：直连探测必须用「该域真实的判定 URL + 该域自己的判活口径」。
  # 实测缺陷：原来一律打 https://域名/ 且把任何 2xx/3xx/4xx 都算直连可用，于是
  # 185.199.111.133（GitHub Pages）对 api.github.com 返回 404 的 HTML 错误页也被判成
  # 「直连可用 0.47s」并被写进 hosts —— *.github.com 通配证书能过握手，Pages 又不认这个
  # Host，用户侧 api 全 404，而校验一直以为它是好的。
  dd_u=$(command -v pb_url >/dev/null 2>&1 && pb_url "$dd_d" || echo "https://$dd_d/")
  dd_r=$(curl -s -o /dev/null -m 4 -w '%{http_code} %{time_total}' --resolve "$dd_d:443:$dd_ip" "$dd_u" 2>/dev/null)
  dd_c=${dd_r%% *}; dd_tt=${dd_r##* }
  [ -z "$dd_c" ] && dd_c=000
  DYND_T=$dd_tt
  case "$dd_c" in 2*|3*|4*) dd_ok=1; DYND_CODE=$dd_c ;; *) dd_ok=0; DYND_CODE=000 ;; esac
  # 拿到码之后再过一道域名语义闸：api 只认 /rate_limit 的 200，raw/avatars 只认 200，
  # github.com 只认 200/301/302。口径统一来自 probe.sh 的 pb_code_ok，不再各写一份。
  if [ "$dd_ok" = "1" ] && command -v pb_code_ok >/dev/null 2>&1; then
    pb_code_ok "$dd_d" "$dd_c" || { dd_ok=0; DYND_CODE=000; }
  fi
  # v3.0.9：拿到状态码不等于能用。实测内容段被封时段，状态码正好卡在 -m 4 的超时边界上
  # （4.002s），响应体根本走不完——这种「半截成功」如果算直连可用，就会把 /32 撤掉、
  # 让用户直接吃超时。所以加一道耗时门槛，超过 ST_DIRECT_MAX 一律按不可用处理。
  if [ "$dd_ok" = "1" ] && ! awk -v t="${dd_tt:-9}" -v m="${ST_DIRECT_MAX:-2.5}" 'BEGIN{exit !(t+0 <= m+0)}'; then
    dd_ok=0; DYND_CODE=000
  fi
  # v3.1.0：临时文件按进程号隔离。并发探测 / 哨兵会并发调本函数（默认 6 路），
  # 旧实现共用 "$DYN_DIRECT_CACHE.t"，两个写者互相截断，实测把两条记录拼成一行
  # （`… 1 200185.199.109.133 … 1 404`），坏行还会被后续写入一直带着走。
  # 顺带在重写时丢掉非 4 字段的坏行，缓存自动收敛，不用手工删文件。
  dd_tf="$DYN_DIRECT_CACHE.$$"
  {
    awk -v ip="$dd_ip" 'NF==4 && $1 != ip' "$DYN_DIRECT_CACHE" 2>/dev/null
    echo "$dd_ip $dd_now $dd_ok $DYND_CODE"
  } > "$dd_tf" 2>/dev/null && mv -f "$dd_tf" "$DYN_DIRECT_CACHE" 2>/dev/null
  rm -f "$dd_tf" 2>/dev/null
  [ "$dd_ok" = "1" ] && return 0
  return 1
}

# v3.3.6：直连 / 代理双路测速，谁快走谁。
# 为什么不做「逐连接同时试两条」：那样流量翻倍，且连接会在两条路之间来回抖。
# 所以按 IP 抽样各测一次（同一 IP、同一 URL、同一个 curl），选完粘住 ST_RACE_TTL 秒，
# 只有对方快出 ST_RACE_RATIO 以上才换边（迟滞），避免两边耗时相近时反复切。
RACE_CACHE=${RACE_CACHE:-/data/adb/ghsni/race}

# 清掉所有测速临时规则。测速时会在 uid0 放行之前临时插一条 REDIRECT 把 root 也送进代理，
# 进程被 kill -9 时来不及删，残留会让 root 出站被拽进代理、直连探测全废，
# 所以启动与每轮 dyn_apply 开头都要清一遍（按 comment 精确匹配，不碰别的规则）。
race_cleanup() {
  iptables -t nat -S OUTPUT 2>/dev/null | grep -- 'ghsni-race' | while read -r _rl; do
    set -- $_rl
    shift
    iptables -t nat -D "$@" 2>/dev/null
  done >/dev/null 2>&1
}

# 取 uid0 放行规则所在行号：在它「之前」插入，root 才会被重定向进代理
race_pos() {
  iptables -t nat -L OUTPUT -n --line-numbers 2>/dev/null | awk '/owner UID match 0/ {print $1; exit}'
}

# 测同一 IP 经代理的耗时（秒）。失败输出空串。
proxy_time() { # ip domain
  _pt_pos=$(race_pos)
  [ -z "$_pt_pos" ] && return 1
  iptables -t nat -I OUTPUT "$_pt_pos" -p tcp -m owner ! --uid-owner 0 -d "$1" --dport 443 -m comment --comment ghsni-race -j REDIRECT --to-ports "${CIPORT:-1081}" 2>/dev/null || return 1
  _pt_t=$(curl -sS -o /dev/null -m 8 -w '%{time_total}' --resolve "$2:443:$1" "https://$2/" 2>/dev/null)
  iptables -t nat -D OUTPUT -p tcp -m owner ! --uid-owner 0 -d "$1" --dport 443 -m comment --comment ghsni-race -j REDIRECT --to-ports "${CIPORT:-1081}" 2>/dev/null
  case "$_pt_t" in ''|*[!0-9.]*) return 1 ;; esac
  echo "$_pt_t"
}

# 选路：直连已实测可用（dt 为直连耗时）。输出 direct / proxy
race_choose() { # ip domain dt
  _rc_ip=$1; _rc_dn=$2; _rc_dt=$3
  _rc_ttl=${ST_RACE_TTL:-600}
  _rc_ratio=${ST_RACE_RATIO:-0.8}
  _rc_now=$(date +%s)
  # 缓存命中且未过期：直接返回上次结论（5 字段：ip ts choice dt pt）
  _rc_c=$(awk -v ip="$_rc_ip" 'NF==5 && $1==ip {print $2, $3; exit}' "$RACE_CACHE" 2>/dev/null)
  if [ -n "$_rc_c" ]; then
    _rc_ts=${_rc_c%% *}; _rc_ch=${_rc_c##* }
    if [ $((_rc_now - _rc_ts)) -lt "$_rc_ttl" ] && [ -n "$_rc_ch" ]; then
      echo "$_rc_ch"
      return 0
    fi
  fi
  _rc_pt=$(proxy_time "$_rc_ip" "$_rc_dn" 2>/dev/null)
  if [ -z "$_rc_pt" ]; then
    _rc_ch=direct          # 代理不通，直连能用就是最好的结果
  elif awk -v p="$_rc_pt" -v d="$_rc_dt" -v r="$_rc_ratio" 'BEGIN{exit !(p+0 < d*r)}'; then
    _rc_ch=proxy           # 代理快出迟滞阈值，才值得放弃直连的带宽
  else
    _rc_ch=direct
  fi
  _rc_tf="$RACE_CACHE.$$"
  {
    awk -v ip="$_rc_ip" 'NF==5 && $1!=ip' "$RACE_CACHE" 2>/dev/null
    echo "$_rc_ip $_rc_now $_rc_ch $_rc_dt ${_rc_pt:-0}"
  } > "$_rc_tf" 2>/dev/null && mv -f "$_rc_tf" "$RACE_CACHE" 2>/dev/null
  rm -f "$_rc_tf" 2>/dev/null
  echo "$_rc_ch"
}

dyn_apply() {
  _dyn_apply_core
}

_dyn_apply_core() {
  # v3.3.6：先清测速残留。异常中断留下的 ghsni-race 规则会排在 uid0 之前，
  # 把 root 出站拽进代理，直连探测全部失真。
  race_cleanup
  # v1.4.5：关掉开关要顺手把已经加进去的规则撤掉，不能只是「以后不再加」
  if [ "${DYN_RULES:-1}" != "1" ]; then dyn_purge; : > "$DYN_DIRECT_SET" 2>/dev/null; dyn_direct_sync; return 0; fi
  port=${CIPORT:-1081}
  # v1.4.4：want 必须是空格分隔，否则下面 case 里的 " ip " 匹配不到换行边界，
  # 每条都被判成「不在新集合里」，结果是每轮 tick 把 9 条规则全删再全补。
  want=" $(dyn_wanted | tr '\n' ' ') "
  # v1.4.5：超出 DYN_MAX 被截断时要出声，不能静默丢
  if [ -s "$DYN_WARN" ]; then
    log_h "动态网段：表里共有 $(head -n 1 "$DYN_WARN") 个不在 GH_COVER 的 GitHub IP，超过上限 ${DYN_MAX:-24}，多出的未加规则"
    rm -f "$DYN_WARN"
  fi
  # v3.0.8：内容段直连优先——先把「直连能通」的 IP 从 want 里剔除（它们会被顺带删掉旧规则）
  if [ "${ST_DIRECT_FIRST:-1}" = "1" ] && [ -f "$STATE_ACC" ]; then
    _eff=""
    : > "$DYN_DIRECT_SET.new"
    for _ip in $want; do
      _dn=""
      for _dd in raw.githubusercontent.com avatars.githubusercontent.com objects.githubusercontent.com media.githubusercontent.com release-assets.githubusercontent.com github.com api.github.com codeload.github.com uploads.github.com api.githubcopilot.com; do
        awk -v ip="$_ip" -v d="$_dd" '$1 == d && $2 == ip {f=1} END{exit !f}' "$STATE_ACC" 2>/dev/null && { _dn="$_dd"; break; }
      done
      if [ -n "$_dn" ] && dyn_direct_ok "$_ip" "$_dn"; then
        # v3.3.6：直连能用不等于该用。代理若明显更快（快出 ST_RACE_RATIO），走代理；
        # 否则保持直连（直连的带宽优势实测约 2 倍，见吞吐对比）。
        if [ "${ST_RACE:-0}" = "1" ] && [ "$(race_choose "$_ip" "$_dn" "$DYND_T")" = "proxy" ]; then
          log_h "动态网段：$_ip（$_dn）代理更快（直连 ${DYND_T}s），仍走代理"
          _eff="$_eff $_ip"
          continue
        fi
        log_h "动态网段：$_ip（$_dn）直连可用，不接管 443"
        # v3.2.8：直连可用的 IP 还要显式放行。这些 IP 落在 GH_COVER 静态网段里，
        # 静态规则照样把 443 拽进代理，于是「直连探测 200、用户实际 000」——
        # 实测 L03 raw：直连可用 IP 直连 200，代理侧 5s 超时。这里给它们插一条带标记的
        # RETURN（位置在 uid0 放行之后、所有 REDIRECT 之前），真正让这一段走直连。
        _ds="$DYN_DIRECT_SET"
        grep -qxF "$_ip" "$_ds.new" 2>/dev/null || echo "$_ip" >> "$_ds.new"
        continue
      fi
      _eff="$_eff $_ip"
    done
    want=" $_eff "
    mv -f "$DYN_DIRECT_SET.new" "$DYN_DIRECT_SET" 2>/dev/null
  fi
  if [ -f "$DYNSTATE" ]; then
    for ip in $(cat "$DYNSTATE" 2>/dev/null); do
      case " $want " in
        *" $ip "*) ;;
        *) while iptables -t nat -D OUTPUT -p tcp -m owner ! --uid-owner 0 -d "$ip" --dport 443 -j REDIRECT --to-ports "$port" 2>/dev/null; do :; done ;;
      esac
    done
  fi
  # v4.1.7：状态没变就整段跳过。旧实现每轮都「先清后加」，哨兵每 60 秒调一次 dyn_apply，
  # 等于每分钟把全部动态 /32 删掉再插回来；删与插之间的空档里 GitHub 443 会漏成直连，
  # 用户侧就是「一下通一下不通」，日志里每分钟一条「新增 N 条 /32」也是这么来的。
  _dcur=$(sort "$DYNSTATE" 2>/dev/null | tr '\n' ' ')
  _dwant=$(printf '%s\n' $want | sort | tr '\n' ' ')
  _dkern=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -c -- '--comment ghsni-dyn')
  _dwnt=$(printf '%s\n' $want | grep -c .)
  if [ -n "$_dcur" ] && [ "$_dcur" = "$_dwant" ] && [ "$_dkern" = "$_dwnt" ]; then
    dyn_direct_sync
    dyn_quic_sync $want $(quic_pin_ips)
    ipt_uid0_ensure >/dev/null 2>&1
    return 0
  fi
  : > "$DYNSTATE.new"
  added=0
  # v3.2.0：先清后加，保证结果恒为「一 IP 一条」。
  # 旧实现是 -C 判重 + -I：两个并发的 dyn_apply（write_hosts 与哨兵/reprobe 各自触发）会同时
  # 判「不存在」然后各插一条，实测 13.107.42.16 / 138.91.182.224 / 140.248.129.194 都出现双份，
  # 重复规则本身不影响转发，但会掩盖真实规则数、也让「规则总量」这项判定失真。
  _du=" $want $(cat "$DYNSTATE" 2>/dev/null | tr '\n' ' ') "
  for _ip in $_du; do
    while iptables -t nat -D OUTPUT -p tcp -m owner ! --uid-owner 0 -d "$_ip" --dport 443 -j REDIRECT --to-ports "$port" 2>/dev/null; do :; done
    while iptables -t nat -D OUTPUT -p tcp -m owner ! --uid-owner 0 -d "$_ip" --dport 443 -m comment --comment ghsni-dyn -j REDIRECT --to-ports "$port" 2>/dev/null; do :; done
  done
  # v3.4.4：按标记兜底清孤儿。多次重启/异常中断会让 kernel 里留下状态文件不认识的动态规则，
  # 旧写法只认 DYNSTATE 里的 IP，孤儿永远删不掉（实测 33 条 vs 应有 24 条）。
  for _ip in $(iptables -t nat -S OUTPUT 2>/dev/null | grep -- '--comment ghsni-dyn' | sed -n 's/.*-d \([0-9][0-9.]*\)\/32 .*/\1/p'); do
    case " $want " in *" $_ip "*) ;; *)
      while iptables -t nat -D OUTPUT -p tcp -m owner ! --uid-owner 0 -d "$_ip" --dport 443 -m comment --comment ghsni-dyn -j REDIRECT --to-ports "$port" 2>/dev/null; do :; done ;;
    esac
  done
  for ip in $want; do
    echo "$ip" >> "$DYNSTATE.new"
    # v3.2.5：每条插入前重新取锚点，不再用「起始位置 + 序号」推算。
    # 推算版本在规则表被重建（service.sh 删放行、补规则）或别的模块在头部插链时会整体偏移，
    # 一旦偏移就会把规则插到 uid0 放行之前。
    # v3.5.2：位置一律走 dyn_ret_pos()（= max(uid0 RETURN, 最后一条 ghsni-direct) + 1）。
    # v3.4.6 曾改成「最后一条 443 + 1」，但那是**相对**位置：只要某一刻直连条被
    # dyn_direct_sync 撤掉重建，并发的这条插入就会落到直连条现在的位置上方，
    # 等直连条再补回来就排在 REDIRECT 之后（实测 C14 越位=1，三条直连条被压到 39/40/41）。
    # 用绝对锚点后 443 规则永远落在所有直连条下方，C14 由构造保证。
    _pos=$(dyn_ret_pos)
    case "$_pos" in ''|*[!0-9]*) _pos=0 ;; esac
    if [ "$_pos" = "0" ]; then
      log_h "动态网段：未找到 uid0 放行规则，本轮跳过 ${ip}（等规则表重建完成）"
      continue
    fi
    iptables -t nat -I OUTPUT "$_pos" -p tcp -m owner ! --uid-owner 0 -d "$ip" --dport 443 -m comment --comment ghsni-dyn -j REDIRECT --to-ports "$port" 2>/dev/null \
      && added=$((added + 1))
  done
  mv -f "$DYNSTATE.new" "$DYNSTATE" 2>/dev/null
  [ "$added" -gt 0 ] && log_h "动态网段：新增 $added 条 /32 规则（不在 GH_COVER 里的 GitHub IP）"
  # v3.4.6：直连放行必须最后对齐。原来在 443 规则插入之前调，后面每条 -I 都会把直连条往下顶一格，
  # 顶到 REDIRECT 之后就成了死规则（实测 C14 越位 1 条），直连兜底等于没生效。
  dyn_direct_sync
  # v3.4.4：443 规则变了，UDP/443 拦截必须同步跟着变，否则新 IP 会从 QUIC 漏出去
  dyn_quic_sync $want $(quic_pin_ips)
  # v3.3.0：收口链序。并发补路由时每条 -I 都会把 uid 0 例外往下顶一格，实测顶到第 46 行
  # （排在所有 REDIRECT 之后）→ root 探测被自己抓走成自环。每轮重建后校验一次。
  ipt_uid0_ensure >/dev/null 2>&1
  case $? in 1) log_h "规则链序：uid 0 例外被顶到重定向之后，已拉回链首" ;; esac
  return 0
}

# ---- 探测节流 / 结果缓存 / 限速冷却（v1.3.7）----
# 状态文件是 key=value 的纯文本，gh520.sh 与 sentinel.sh 共用：
#   cache_ok=<epoch>        最近一次「链路全部可用」的探测时间，10 分钟内不再重复探测
#   cooldown_until=<epoch>  疑似被链路限速的冷却截止时间，期间不探测、不换节点
PSTATE=$PROBE_STATE

pr_get() {
  [ -f "$PSTATE" ] || return 0
  sed -n "s/^$1=//p" "$PSTATE" 2>/dev/null | head -n 1
}

pr_set() { # key value
  tmp="$PSTATE.tmp"
  if [ -f "$PSTATE" ]; then sed "/^$1=/d" "$PSTATE" > "$tmp" 2>/dev/null; else : > "$tmp"; fi
  printf '%s=%s\n' "$1" "$2" >> "$tmp"
  mv "$tmp" "$PSTATE" 2>/dev/null
}

# 冷却剩余秒数，0 表示不在冷却期
pr_cooldown_left() {
  u=$(pr_get cooldown_until); now=$(date +%s)
  [ -z "$u" ] && { echo 0; return 0; }
  if [ "$now" -lt "$u" ] 2>/dev/null; then echo $((u - now)); else echo 0; fi
}

# v1.5.7：限速冷却逐级加长。同一段限速里每 2 分钟再打一轮，本身就在给自己加负载，
# 所以第 1 次 = base，第 2 次 = 2×base，第 3 次及以后 = 4×base（上限 1800s）。
# 成功一次就清零（cd_reset），下次被限速又从 base 开始。
cd_set() { # base → 输出实际冷却秒数
  step=$(pr_get cd_step); [ -z "$step" ] && step=0
  step=$((step + 1))
  case "$step" in
    1) f=1 ;;
    2) f=2 ;;
    *) f=4 ;;
  esac
  dur=$(($1 * f))
  [ "$dur" -gt 1800 ] && dur=1800
  pr_set cd_step "$step"
  pr_set cooldown_until $(( $(date +%s) + dur ))
  echo "$dur"
}

cd_reset() {
  pr_set cd_step 0
  pr_set cooldown_until 0
}

# 距上次「全部可用」结论的秒数；没有记录时输出空
pr_cache_age() {
  e=$(pr_get cache_ok); now=$(date +%s)
  [ -z "$e" ] && return 0
  echo $((now - e))
}

# ---- 日志轮转（v1.4.5，v1.6.1 改为轮转保留一份）----
# v3.3.1：日志容量守卫的唯一实现。
# 缺陷：容量上限以前只挂在 log_rotate 上，而 log_rotate 只在哨兵 tick 首尾和 service 启动时被调用；
# 中间几十处直接 >> "$LOG" 的重定向、以及 log_h / pb_logf / desync 的 log 各自实现，全都不看上限。
# 实测灌到 484109B（上限 204800B）后日志继续原样增长，收尾写入也不触发轮转——上限形同虚设。
# 现在只有这一个函数负责容量：所有写日志路径写入前调用它，超限就地轮转（只留 .1 一份）。
pb_log_cap() {
  _lf="${LOG:-/data/adb/ghsni/log}"
  [ -f "$_lf" ] || return 0
  _max=${LOG_MAX:-204800}
  _sz=$(wc -c < "$_lf" 2>/dev/null || echo 0)
  [ "${_sz:-0}" -le "$_max" ] 2>/dev/null && return 0
  if [ -f "$_lf.1" ] && [ "$(wc -c < "$_lf.1" 2>/dev/null || echo 0)" -gt "$_max" ] 2>/dev/null; then
    tail -c "$_max" "$_lf.1" > "$_lf.1.t" 2>/dev/null && mv -f "$_lf.1.t" "$_lf.1"
  fi
  if mv -f "$_lf" "$_lf.1" 2>/dev/null; then
    if [ "$(wc -c < "$_lf.1" 2>/dev/null || echo 0)" -gt "$_max" ] 2>/dev/null; then
      tail -c "$_max" "$_lf.1" > "$_lf.1.t" 2>/dev/null && mv -f "$_lf.1.t" "$_lf.1"
    fi
    echo "$(date '+%F %T') [log] 日志超过 $_max 字节，已轮转为 ghsni.log.1（只留最近两份）" >> "$_lf"
  else
    tail -n 400 "$_lf" > "$_lf.t" 2>/dev/null && mv "$_lf.t" "$_lf"
    echo "$(date '+%F %T') [log] 日志超过 $_max 字节 且轮转失败，已截断到最近 400 行" >> "$_lf"
  fi
  return 0
}

# v4.3.6：长驻进程持有的日志单独处理。ghrp 把 -log 指向 ghrp.log 并长期持有该 fd，
# 走上面的 mv 轮转会让它继续写旧 inode（新文件不涨、旧文件白占空间），所以只能原地截断。
# 由 log_rotate 统一驱动，哨兵与 service 既有的调用点不需要新增。
pb_log_cap_open() {
  _gf=${GHLOG_PATH:-/data/adb/ghsni/ghrp.log}
  [ -f "$_gf" ] || return 0
  _gmax=${GHLOG_MAX:-8388608}
  _gsz=$(wc -c < "$_gf" 2>/dev/null || echo 0)
  [ "${_gsz:-0}" -le "$_gmax" ] 2>/dev/null && return 0
  : > "$_gf" 2>/dev/null || return 0
  chmod 666 "$_gf" 2>/dev/null
  echo "$(date '+%F %T') [log] ghrp.log 达 ${_gsz} 字节（上限 ${_gmax}），已原地截断" >> "${LOG:-/data/adb/ghsni/log}"
  return 0
}

# 兼容既有调用点（哨兵/服务里的 log_rotate 都并到同一实现）
log_rotate() { pb_log_cap; pb_log_cap_open; }

