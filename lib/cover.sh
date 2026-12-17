#!/system/bin/sh
# lib/cover.sh —— 云端网段 → iptables 三族规则的唯一实现
#
# 存在理由（v3.6.7 重构）：三族规则（nat 443 REDIRECT / filter UDP·443 REJECT /
# mangle TCPMSS）原先只写在 service.sh 里，启动时按「当时的 GH_COVER」建一次。
# 但 GH_COVER 是自更新的：任何短命令脚本（action）启动时
# 若发现缓存过期就会 meta_refresh，把新网段写进 /data/adb/ghsni/meta.cidrs。
# 实测后果：缓存涨到 43 段，nat 仍只有启动时的 37 段，MSS 38 条 —— 新段既不接管
# 443 也不做 MSS，GitHub 打到新段等于裸连；C01/C07 因此失败。
#
# 现在这里是唯一实现，service.sh 启动时调一次，meta_load 每次算出覆盖后也调一次。
# 核心是「对账」而不是「清空重建」：
#   只补缺（新网段立刻生效）、只删失效（网段被移除后不留死规则），
#   中途不清空，避免对账窗口内 443 裸奔。

COVER_APPLIED=${COVER_APPLIED:-/data/adb/ghsni/cover.applied}

# 规范化的期望网段集合（每行一条 CIDR）
cover_expected() {
  printf '%s\n' ${GH_COVER:-} | tr -s ' \t' '\n\n' \
    | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$' | sort -u
}

# 某个目标是否已被当前覆盖包含（相等或落在某个网段内）
# 用包含关系而不是字符串相等：githubassets 优选会插 185.199.x.215/32，
# 它落在静态 /22 里，字符串比对会把它误判成孤儿删掉。
cover_within() { # cidr-or-ip -> 0 = 在覆盖内
  awk -v t="$1" -v list="$(cover_expected | tr '\n' ' ')" '
    function i2n(s, a) { split(s, a, "."); return ((a[1]*256+a[2])*256+a[3])*256+a[4] }
    BEGIN {
      if (t == "") exit 1
      split(t, q, "/"); tn = i2n(q[1])
      n = split(list, c, " ")
      for (i = 1; i <= n; i++) {
        if (c[i] == "") continue
        split(c[i], p, "/"); b = (p[2] == "" ? 32 : p[2]) + 0; dv = 2 ^ (32 - b)
        if (int(tn / dv) == int(i2n(p[1]) / dv)) exit 0
      }
      exit 1
    }'
}

# 卸掉一族规则里「目标已不在覆盖内」的条目
# cover_rule_purge <nat|filter|mangle> <要匹配的注释名> [是否也删动态项]
cover_rule_purge() {
  _crp_tbl=$1; _crp_tag=$2
  iptables -t "$_crp_tbl" -S OUTPUT 2>/dev/null | grep -F -- "$_crp_tag" | while read -r _crp_l; do
    _crp_d=$(printf '%s\n' "$_crp_l" | sed -n 's/.*-d \([0-9][0-9.]*\(\/[0-9]*\)\?\) .*/\1/p')
    [ -n "$_crp_d" ] || continue
    cover_within "$_crp_d" && continue
    set -- $_crp_l; shift
    iptables -t "$_crp_tbl" -D "$@" 2>/dev/null
  done >/dev/null 2>&1
}

cover_rules_sync() { # [force] -> 0 = 覆盖已与规则一致
  [ -n "${MODDIR:-}" ] || return 1
  # 用户净空（off）时绝不能把 443 重新指回代理：等手动 on 或重建主路径后再对账。
  if [ "$(cat /data/adb/ghsni/fb 2>/dev/null)" = "off" ]; then
    return 0
  fi
  # 依赖 probe.sh 的锚点与 uid0 维护；没载入就按需载入（只定义函数，无副作用）
  if ! type redir_anchor >/dev/null 2>&1; then
    [ -f "$MODDIR/probe.sh" ] && . "$MODDIR/probe.sh"
  fi
  type redir_anchor >/dev/null 2>&1 || return 1

  _crs_exp=$(cover_expected)
  _crs_port=${CIPORT:-1081}
  _crs_want=$(printf '%s\n' "$_crs_exp" | grep -c .)

  # 快路径：覆盖文件没变、且 nat 规则数已不少于期望值，则无事可做。
  # force 用于「动态 /32 刚写进去，MSS 要跟着补」这类规则集扩大的场景。
  _crs_ck=$(cksum "${META_FILE:-/data/adb/ghsni/meta.cidrs}" 2>/dev/null | awk '{print $1"-"$2}')
  _crs_applied=$(cat "$COVER_APPLIED" 2>/dev/null)
  _crs_have=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -c -- "--dport 443")
  if [ "$1" != "force" ] && [ -n "$_crs_ck" ] && [ "$_crs_ck" = "$_crs_applied" ] \
     && [ "${_crs_have:-0}" -ge "$_crs_want" ]; then
    return 0
  fi

  # 一、nat 443：补缺。每条都插在 redir_anchor 指的位置（uid0 RETURN 之后），
  # 位置每插一条都要重算，否则新规则会把自己顶到放行规则前面。
  _crs_n=0
  for _c in $_crs_exp; do
    iptables -t nat -C OUTPUT -p tcp -m owner ! --uid-owner 0 -d "$_c" --dport 443 \
      -j REDIRECT --to-ports "$_crs_port" 2>/dev/null && continue
    _p=$(redir_anchor 2>/dev/null); case "$_p" in ''|*[!0-9]*) _p=0 ;; esac
    [ "$_p" = "0" ] && break
    iptables -t nat -I OUTPUT "$_p" -p tcp -m owner ! --uid-owner 0 -d "$_c" --dport 443 \
      -j REDIRECT --to-ports "$_crs_port" 2>/dev/null && _crs_n=$((_crs_n + 1))
  done
  # 清失效：不在覆盖内、也不落在任何覆盖网段内的 443 规则（历史残留 /32、
  # 已被移出覆盖的段）。dyn 一类由其自身机制管，这里不碰。
  iptables -t nat -S OUTPUT 2>/dev/null | grep -- '--dport 443' \
    | grep -v -- '--comment ghsni-dyn' \
    | while read -r _ol; do
        _od=$(printf '%s\n' "$_ol" | sed -n 's/.*-d \([0-9][0-9.]*\(\/[0-9]*\)\?\) .*/\1/p')
        [ -n "$_od" ] || continue
        cover_within "$_od" && continue
        set -- $_ol; shift
        iptables -t nat -D "$@" 2>/dev/null
      done >/dev/null 2>&1

  # 二、QUIC（UDP/443）：只作用于本模块接管的地址，让浏览器立刻回落 TCP。
  if [ "${ST_QUIC_REJECT:-1}" = "1" ]; then
    _crs_q=0
    for _c in $_crs_exp; do
      iptables -C OUTPUT -p udp -d "$_c" --dport 443 -m comment --comment ghsni-quic \
        -j REJECT --reject-with icmp-port-unreachable 2>/dev/null && continue
      iptables -I OUTPUT 1 -p udp -d "$_c" --dport 443 -m comment --comment ghsni-quic \
        -j REJECT --reject-with icmp-port-unreachable 2>/dev/null && _crs_q=$((_crs_q + 1))
    done
    cover_rule_purge filter ghsni-quic
  else
    iptables -S OUTPUT 2>/dev/null | grep -- 'ghsni-quic' | while read -r _ql; do
      set -- $_ql; shift; iptables -D "$@" 2>/dev/null
    done >/dev/null 2>&1
  fi

  # 三、MSS clamp：目标是「实际被重定向的地址」——覆盖网段 + nat 里真实存在的目标。
  # 只吊在网段上会在网段为空时一条都挂不上（ClientHello 不拆段）。
  _crs_mssv=${ST_MSS_VAL:-1024}
  if [ "${ST_MSS:-1}" = "1" ]; then
    _crs_tg=$( { printf '%s\n' "$_crs_exp"; \
        iptables -t nat -S OUTPUT 2>/dev/null | grep -- '--dport 443' \
          | grep -v -- '--comment ghsni-dyn' \
          | awk '{ for (i = 1; i <= NF; i++) if ($i == "-d") print $(i + 1) }'; } \
      | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$' | sort -u )
    _crs_m=0
    for _c in $_crs_tg; do
      iptables -t mangle -C OUTPUT -p tcp -d "$_c" --dport 443 --tcp-flags SYN,RST SYN \
        -m comment --comment ghsni-mss -j TCPMSS --set-mss "$_crs_mssv" 2>/dev/null && continue
      iptables -t mangle -I OUTPUT 1 -p tcp -d "$_c" --dport 443 --tcp-flags SYN,RST SYN \
        -m comment --comment ghsni-mss -j TCPMSS --set-mss "$_crs_mssv" 2>/dev/null && _crs_m=$((_crs_m + 1))
    done
    # 目标消失的 MSS 规则要删：mangle 的期望集是上面这份 targets，不是覆盖网段本身
    iptables -t mangle -S OUTPUT 2>/dev/null | grep -- 'ghsni-mss' | while read -r _ml; do
      _md=$(printf '%s\n' "$_ml" | sed -n 's/.*-d \([0-9][0-9.]*\(\/[0-9]*\)\?\) .*/\1/p')
      [ -n "$_md" ] || continue
      printf '%s\n' "$_crs_tg" | grep -qxF "$_md" && continue
      set -- $_ml; shift
      iptables -t mangle -D "$@" 2>/dev/null
    done >/dev/null 2>&1
    echo "$_crs_mssv" > /data/adb/ghsni/mss-val 2>/dev/null
  else
    iptables -t mangle -S OUTPUT 2>/dev/null | grep -- 'ghsni-mss' | while read -r _ml; do
      set -- $_ml; shift; iptables -t mangle -D "$@" 2>/dev/null
    done >/dev/null 2>&1
    echo 0 > /data/adb/ghsni/mss-val 2>/dev/null
  fi

  # 只有 nat 侧真的补齐了才记「已应用」，否则下一轮还会重试（锚点缺失时就是这种情形）
  _crs_ok=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -c -- "--dport 443")
  if [ "${_crs_ok:-0}" -ge "$_crs_want" ] && [ -n "$_crs_ck" ]; then
    echo "$_crs_ck" > "$COVER_APPLIED" 2>/dev/null
  fi
  return 0
}

# 反代出站统一走本模块的分片链路。
#
# 为什么要单独一条：nat 里的 443 重定向是「按 IP 枚举」的，只覆盖探测表里那些地址。
# 反代拿到的却可能是任何 GitHub 边缘 IP（api 的 20.205.243.168、上传段的其它地址…）。
# 这些地址没被枚举到，出站就落到另一套代理的兜底规则上，对端证书链当场对不上，
# 日志是「x509: certificate signed by unknown authority」——用户看到的就是 api / 上传一直 502。
#
# 落点不能盲目插 OUTPUT 第 1 条：装了外部代理模块时，它会把 OUTPUT 第 1 条占成
# `-j <它的链>`（实测是 AE_OUT），链内兜底 `-p tcp -j REDIRECT --to-ports 7892`。
# 包在 OUTPUT 里根本轮不到我们的规则，就已经被它重定向走了，所以插 OUTPUT 等于没插。
#
# v5.7.3（根因）：落点只认 OUTPUT。
# 旧实现同时往外部模块链（实测 AE_OUT）和 OUTPUT 各插一条同样的 uid2000 规则，理由是
# 「启动时序不由我们决定」。实测代价是：对方 flush 自己的链就把我们的副本一起抹掉，
# 我们下一轮再补 —— 两个模块互相改对方的链，日志里那句「抢回链首 / 降到链尾」就是这么刷的。
# 而「对方占 OUTPUT 第 1 条」这件事，靠我们自己的 -I OUTPUT 锚点插入就已经排在它前面了，
# 写副本一分收益没有。所以只留 OUTPUT，外部链一个字不碰。
ghrp_out_chains() {
  echo OUTPUT
}

# nat OUTPUT 头部块（uid0 例外 → nofrag 直连例外 → uid2000 catch-all）的唯一收口点。
#
# v5.7.3（根因）：旧实现是「catch-all 用 -I 1 强插链首」+「nofrag 用固定下标 _nf_pos=2 插一次」，
# 两个动作谁先跑决定最终顺序，而没有任何一处校验 nofrag 是否真的在 catch-all 之上。
# 实测稳态是 uid0 → catch-all → nofrag：185.199/151.101 两族的直连例外对 uid2000 恒不命中
# （iptables 计数 +0 包可证），该族全部被拖进 ciadpi 分片，release-assets 从 3.9s 变 8.4s，
# 超 ghrp 上游 deadline → 000 / 502。
# 现在改成：先删掉本模块在这个头部块里的两类规则，再按目标顺序整体插回，最后就地校验。
# 顺序不再依赖"谁先跑"，插入点只有一个锚点（redir_anchor = uid0 RETURN 之后）。
ghsni_head_sync() {
  _hs_ch=OUTPUT
  _hs_uid=${GHRP_UID:-2000}
  _hs_port=${CIPORT:-1081}

  # 1) 清掉本模块在这块里的 nofrag 与 uid2000 catch-all（catch-all 只认本模块端口，不碰别的模块）
  while iptables -w 2 -t nat -S "$_hs_ch" 2>/dev/null | grep -q -- '--comment ghsni-nofrag'; do
    _hs_x=$(iptables -w 2 -t nat -S "$_hs_ch" 2>/dev/null | grep -- '--comment ghsni-nofrag' | head -n 1)
    [ -n "$_hs_x" ] || break
    set -- $_hs_x; shift
    iptables -w 2 -t nat -D "$@" 2>/dev/null || break
  done
  while iptables -w 2 -t nat -S "$_hs_ch" 2>/dev/null | grep -- "--uid-owner $_hs_uid " | grep -q -- "--to-ports $_hs_port"; do
    _hs_x=$(iptables -w 2 -t nat -S "$_hs_ch" 2>/dev/null | grep -- "--uid-owner $_hs_uid " | grep -- "--to-ports $_hs_port" | head -n 1)
    [ -n "$_hs_x" ] || break
    set -- $_hs_x; shift
    iptables -w 2 -t nat -D "$@" 2>/dev/null || break
  done

  # 2) 锚点之后先插 catch-all，再把 nofrag 各段逆序插到同一锚点
  #    （同一位置连续插入 = 后插的在上面，逆序插完正好是 nofrag 在前、catch-all 在后）
  _hs_a=$(redir_anchor 2>/dev/null)
  case "$_hs_a" in ''|*[!0-9]*) _hs_a=2 ;; esac
  iptables -w 2 -t nat -I "$_hs_ch" "$_hs_a" \
    -m owner --uid-owner "$_hs_uid" -p tcp -m tcp ! -d 127.0.0.0/8 --dport 443 \
    -j REDIRECT --to-ports "$_hs_port" 2>/dev/null
  _hs_rev=""
  for _hs_s in ${RS_NOFRAG_SEG:-}; do
    case "$_hs_s" in
      *.)     _hs_cidr="${_hs_s}0.0/16" ;;
      *.*.*)  _hs_cidr="$_hs_s" ;;
      *)      continue ;;
    esac
    _hs_rev="$_hs_cidr $_hs_rev"
  done
  for _hs_cidr in $_hs_rev; do
    iptables -w 2 -t nat -I "$_hs_ch" "$_hs_a" \
      -p tcp -m tcp -d "$_hs_cidr" --dport 443 -m comment --comment ghsni-nofrag -j RETURN 2>/dev/null
  done

  # 3) 就地校验：uid0 RETURN 在最上，其次 nofrag，最后 catch-all
  iptables -t nat -L "$_hs_ch" -n --line-numbers 2>/dev/null | awk -v port="$_hs_port" '
    $2 == "RETURN" && /owner UID match 0/ && !u { u = $1 }
    /ghsni-nofrag/ && !n { n = $1 }
    $2 == "REDIRECT" && /owner UID match 2000/ && !c { c = $1 }
    END {
      if (u && n) { if (!(u < n && n < c)) exit 1; exit 0 }
      if (u && c && !n) { if (!(u < c)) exit 1; exit 0 }
      exit 0
    }'
}

# 兼容旧调用点（hosts-conf.sh 在补完动态 /32 后要求重排头部块）
nofrag_ensure() { ghsni_head_sync; }

ghrp_out_sync() {
  _go_uid=${GHRP_UID:-2000}
  _go_port=${CIPORT:-1081}
  # 必须排除回环：受管域在 hosts 里指向 127.0.0.1 与 ::1，反代听众就在本机 443。
  # 旧口径没有这条排除，uid 2000 的请求（验收里的 su 2000 curl 就是）会先进 ciadpi，
  # 再由 ciadpi 以 root 身份回拨 127.0.0.1:443 —— 白绕一圈，实测那一段会随机丢 10s
  # （tls=10.013s，而 ghrp 侧握手只有 2–7ms，慢点日志一条都没有，正是被中间这一跳吞掉的）。
  for _go_ch in $(ghrp_out_chains); do
    # v5.7.3：删与插都交给 ghsni_head_sync 统一按「uid0 → nofrag → catch-all」重建，
    # 这里只负责把该链上的旧副本清干净（旧版固定插第 1 位的写法会把 nofrag 压在下面）。
    while iptables -w 2 -t nat -S "$_go_ch" 2>/dev/null | grep -- "--uid-owner $_go_uid " | grep -q -- "--to-ports $_go_port"; do
      _go_old=$(iptables -w 2 -t nat -S "$_go_ch" 2>/dev/null | grep -- "--uid-owner $_go_uid " | grep -- "--to-ports $_go_port" | head -n 1)
      [ -n "$_go_old" ] || break
      set -- $_go_old; shift
      iptables -w 2 -t nat -D "$@" 2>/dev/null || break
    done
  done
  # catch-all 之上必须有不分片段条，且顺序每次重建后都校验（见 ghsni_head_sync 注释）。
  ghsni_head_sync
  return $?
}

# 清理：过一遍 OUTPUT 与旧版写过的外部链（AE_OUT），把本模块的副本与不分片段规则清干净。
# v5.7.3：删 uid 规则必须带 --to-ports 本模块端口，否则会把对方模块自己的 uid2000 兜底条一起删掉。
ghrp_out_purge() {
  _gp_uid=${GHRP_UID:-2000}
  _gp_port=${CIPORT:-1081}
  for _gp_ch in AE_OUT OUTPUT; do
    iptables -t nat -S "$_gp_ch" >/dev/null 2>&1 || continue
    while iptables -w 2 -t nat -S "$_gp_ch" 2>/dev/null | grep -q -- "--comment ghsni-nofrag"; do
      _gp_x=$(iptables -w 2 -t nat -S "$_gp_ch" 2>/dev/null | grep -- "--comment ghsni-nofrag" | head -n 1)
      set -- $_gp_x; shift
      iptables -w 2 -t nat -D "$@" 2>/dev/null || break
    done
    while iptables -w 2 -t nat -S "$_gp_ch" 2>/dev/null | grep -- "--uid-owner $_gp_uid " | grep -q -- "--to-ports $_gp_port"; do
      _gp_x=$(iptables -w 2 -t nat -S "$_gp_ch" 2>/dev/null | grep -- "--uid-owner $_gp_uid " | grep -- "--to-ports $_gp_port" | head -n 1)
      set -- $_gp_x; shift
      iptables -w 2 -t nat -D "$@" 2>/dev/null || break
    done
  done
  return 0
}

# 一眼可见的对账摘要（给 service.sh / action.sh 记日志用）
cover_rules_status() {
  _cs_n=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -c -- "--dport 443")
  _cs_q=$(iptables -S OUTPUT 2>/dev/null | grep -c -- 'ghsni-quic ')
  _cs_m=$(iptables -t mangle -S OUTPUT 2>/dev/null | grep -c -- 'ghsni-mss')
  _cs_w=$(cover_expected | grep -c .)
  echo "网段=${_cs_w:-0} nat443=${_cs_n:-0} quic=${_cs_q:-0} mss=${_cs_m:-0}"
}