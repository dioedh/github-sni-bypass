#!/system/bin/sh
# lib/cover.sh —— 云端网段 → iptables 三族规则的唯一实现
#
# 存在理由（v3.6.7 重构）：三族规则（nat 443 REDIRECT / filter UDP·443 REJECT /
# mangle TCPMSS）原先只写在 service.sh 里，启动时按「当时的 GH_COVER」建一次。
# 但 GH_COVER 是自更新的：任何短命令脚本（action / rotate / dns-sync）启动时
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
  # 代理不可用时（fallback 已摘规则、标 direct）绝不能把 443 重新指回死端口：
  # 那比不通更糟。等 fallback 重新拉起 ciadpi 后再对账。
  if [ "$(cat /data/adb/ghsni/fb 2>/dev/null)" = "direct" ]; then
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

  # 一、nat 443：补缺。每条都插在 redir_anchor 指的位置（uid0 放行与所有直连放行之后），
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
  # 已被移出覆盖的段）。dyn / race 两类由各自的机制管，这里不碰。
  iptables -t nat -S OUTPUT 2>/dev/null | grep -- '--dport 443' \
    | grep -v -- '--comment ghsni-dyn' | grep -v -- '--comment ghsni-race' \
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
          | grep -v -- '--comment ghsni-race' \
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

# 一眼可见的对账摘要（给 service.sh / action.sh 记日志用）
cover_rules_status() {
  _cs_n=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -c -- "--dport 443")
  _cs_q=$(iptables -S OUTPUT 2>/dev/null | grep -c -- 'ghsni-quic ')
  _cs_m=$(iptables -t mangle -S OUTPUT 2>/dev/null | grep -c -- 'ghsni-mss')
  _cs_w=$(cover_expected | grep -c .)
  echo "网段=${_cs_w:-0} nat443=${_cs_n:-0} quic=${_cs_q:-0} mss=${_cs_m:-0}"
}