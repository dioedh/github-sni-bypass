#!/system/bin/sh
# lib/cover.sh —— 云端网段 → iptables 三族规则的唯一实现
#
# 存在理由（v3.6.7 重构）：三族规则（nat 443 REDIRECT / filter UDP·443 REJECT /
# mangle TCPMSS）原先只写在 service.sh 里，启动时按「当时的 GH_COVER」建一次。
# 但 GH_COVER 是自更新的：任何短命令脚本（action）启动时
# 若发现缓存过期就会 meta_refresh，把新网段写进 /data/adb/github-sni-bypass/meta.cidrs。
# 实测后果：缓存涨到 43 段，nat 仍只有启动时的 37 段，MSS 38 条 —— 新段既不接管
# 443 也不做 MSS，GitHub 打到新段等于裸连；C01/C07 因此失败。
#
# 现在这里是唯一实现，service.sh 启动时调一次，meta_load 每次算出覆盖后也调一次。
# 核心是「对账」而不是「清空重建」：
#   只补缺（新网段立刻生效）、只删失效（网段被移除后不留死规则），
#   中途不清空，避免对账窗口内 443 裸奔。

COVER_APPLIED=${COVER_APPLIED:-/data/adb/github-sni-bypass/cover.applied}

# 规范化的期望网段集合（每行一条 CIDR）
cover_expected() {
  printf '%s\n' ${GH_COVER:-} | tr -s ' \t' '\n\n' \
    | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$' | sort -u
}

# 某个目标是否已被当前覆盖包含（相等或落在某个网段内）
# 用包含关系而不是字符串相等：githubassets 优选会插 185.199.x.215/32，
# 它落在静态 /22 里，字符串比对会把它误判成孤儿删掉。
cover_within() { # cidr-or-ip -> 0 = 在覆盖内
  # _CW_LIST：调用方算好的段集（空格分隔）。必须走环境变量，不能现场 $(cover_expected)：
  # `iptables -S | while read` 的管道体在子 shell 里跑，未导出的 GH_COVER 在那层是空的，
  # 会把链上所有规则判成「不在覆盖内」全部删掉（实测 169→36，启动时 163→1 也是这条）。
  awk -v t="$1" -v list="${_CW_LIST:-$(cover_expected | tr '\n' ' ')}" '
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

# xtables 全局锁等待：service / sentinel / dns 钩子 / resolve 会并发改 nat、mangle 表。
# 不带 -w 时撞锁即失败，再被 2>/dev/null 吞掉，就是「日志写 163、实际 0 条落地」的静默事故。
# probe.sh v3.3.6 与 nofrag / ghrp_out 早已用 -w，唯独规则对账这一层漏了，这里统一收口。
_ipt() { iptables -w 5 "$@"; }

# 规则对账全局锁（根因修复，2026-12-23 真重启后实测 334 条/去重 164）：
# 之前只靠 iptables -w 5 串行化单条命令，串行不了「先 -C 查重、再 -I 插入」这个两步。
# 多入口并发（service.sh 三次对账 + meta_load + sentinel prio_guard 删光重插）各自查到
# 不存在、各自插入，静态段规则 163→333。flock 是进程级互斥、进程被杀内核自动释放，
# 锁文件落 /data/local/tmp（shell_data_file 标签，uid2000 与 root 都能建）。
# 实测要点：toybox 0.8.11 flock 只支持 [-sxun] fd（无 -w）；mksh 执行外部命令时 exec 打开
# 的 fd>=3 默认 CLOEXEC 不传给子进程，必须显式 `8<&8` 复制过去，否则 flock 报 Bad fd。
RULE_LOCK=${RULE_LOCK:-/data/local/tmp/ghsni/rule.lock}
rule_lock() { # 拿排他锁（阻塞等待）：成功 0，失败 1。锁由 fd 8 持有，rule_unlock 或进程退出释放。
  exec 8>"$RULE_LOCK" 2>/dev/null || return 1
  flock 8 8<&8 2>/dev/null || { exec 8>&- 2>/dev/null; return 1; }
  return 0
}
rule_unlock() {
  flock -u 8 8<&8 2>/dev/null
  exec 8>&- 2>/dev/null
  return 0
}

# 卸掉一族规则里「目标已不在覆盖内」的条目
# cover_rule_purge <nat|filter|mangle> <要匹配的注释名> [是否也删动态项]
cover_rule_purge() {
  _crp_tbl=$1; _crp_tag=$2
  _ipt -t "$_crp_tbl" -S OUTPUT 2>/dev/null | grep -F -- "$_crp_tag" | while read -r _crp_l; do
    _crp_d=$(printf '%s\n' "$_crp_l" | sed -n 's/.*-d \([0-9][0-9.]*\(\/[0-9]*\)\?\) .*/\1/p')
    [ -n "$_crp_d" ] || continue
    cover_within "$_crp_d" && continue
    set -- $_crp_l; shift
    _ipt -t "$_crp_tbl" -D "$@" 2>/dev/null
  done >/dev/null 2>&1
}

cover_rules_sync() { # [force] -> 0 = 覆盖已与规则一致
  [ -n "${MODDIR:-}" ] || return 1
  # 用户净空（off）时绝不能把 443 重新指回代理：等手动 on 或重建主路径后再对账。
  if [ "$(cat /data/adb/github-sni-bypass/fb 2>/dev/null)" = "off" ]; then
    return 0
  fi
  # 依赖 probe.sh 的锚点与 uid0 维护；没载入就按需载入（只定义函数，无副作用）
  if ! type redir_anchor >/dev/null 2>&1; then
    [ -f "$MODDIR/lib/probe.sh" ] && . "$MODDIR/lib/probe.sh"
  fi
  type redir_anchor >/dev/null 2>&1 || return 1

  _crs_exp=$(cover_expected)
  # 接管落点 = ghrp（竞速 + 坏边剔除 + 资源镜像 + 好 IP 直取），不是 ciadpi 单路分片。
  # 旧口径指向 CIPORT，导致「自己解析真实 IP」的应用（火狐）被塞进单路，页面内部资源全慢。
  _crs_port=${COVERPORT:-${GHRP_PORT:-443}}
  _crs_want=$(printf '%s\n' "$_crs_exp" | grep -c .)
  # 段集为空绝不能拿去清理：清理会把链上所有段规则判成「不在覆盖内」全部删掉（实测 164→6）。
  # 名单刷新失败的瞬间就是这种状态，此时保持现有规则原样，等下一轮拿到段集再对账。
  if [ "${_crs_want:-0}" -eq 0 ]; then
    return 1
  fi
  # 段集固化成环境变量：下面清理段的 `iptables -S | while read` 在子 shell 里跑，
  # cover_within 必须看到同一份段集，否则恒判「不在覆盖内」把规则删光。
  _CW_LIST=$(printf '%s\n' "$_crs_exp" | tr '\n' ' ')
  export _CW_LIST

  # 快路径：覆盖文件没变、且 nat 规则数已不少于期望值，则无事可做。
  # force 用于「动态 /32 刚写进去，MSS 要跟着补」这类规则集扩大的场景。
  _crs_ck=$(cksum "${META_FILE:-/data/adb/github-sni-bypass/meta.cidrs}" 2>/dev/null | awk '{print $1"-"$2}')
  _crs_applied=$(cat "$COVER_APPLIED" 2>/dev/null)
  # 只数「指向当前接管端口」的条（去重后、排除动态 /32）：旧口径数所有 --dport 443
  # 且含重复，端口换过后旧端口规则会把计数顶上去、并发插入的重复（163→333）也会把
  # 计数顶上去，快路径恒 return，迁移与去重永远不执行。
  _crs_have=$(_ipt -t nat -S OUTPUT 2>/dev/null | grep -- '--dport 443' | grep -v -- '--comment ghsni-dyn' \
    | grep -- "--to-ports $_crs_port" | sort -u | grep -c .)
  # 含重复的总数，与去重数之差 = 重复条数；>0 说明并发窗口插重过，必须走清理收口。
  _crs_total=$(_ipt -t nat -S OUTPUT 2>/dev/null | grep -- '--dport 443' | grep -v -- '--comment ghsni-dyn' \
    | grep -c -- "--to-ports $_crs_port")
  _crs_dup=$((_crs_total - _crs_have))
  # 指向「别的端口」的接管残留（端口迁移、旧构建遗留）必须挡住快路径：
  # 否则条数已达标就 return，迁移与清理永远不执行，两套规则长期并存。
  _crs_stale=$(_ipt -t nat -S OUTPUT 2>/dev/null | grep -- '--dport 443' \
    | grep -v -- '--comment ghsni-dyn' | grep -v -- "--uid-owner ${GHRP_UID:-2000}" \
    | grep -vc -- "--to-ports $_crs_port")
  if [ "$1" != "force" ] && [ -n "$_crs_ck" ] && [ "$_crs_ck" = "$_crs_applied" ] \
     && [ "${_crs_have:-0}" -ge "$_crs_want" ] && [ "${_crs_stale:-0}" -eq 0 ] \
     && [ "${_crs_dup:-0}" -eq 0 ]; then
    return 0
  fi

  # 一、nat 443：补缺 + 去重。每条都插在 redir_anchor 指的位置（uid0 RETURN 之后），
  # 位置每插一条都要重算，否则新规则会把自己顶到放行规则前面。
  # 根因修复（2026-12-23）：这里加全局锁串行化整个「查重-插入」复合操作——之前 -w 5
  # 只锁单条命令，多入口并发（service 三次 + meta_load + sentinel prio_guard）各自
  # 查到不存在、各自插入，静态段 163→333。补缺同时按段去重：同段同端口规则 >1 删到
  # 剩 1（并发窗口已产生的重复在这里收口），=0 才插一条。
  _crs_n=0
  if ! rule_lock; then
    return 1
  fi
  for _c in $_crs_exp; do
    _c_cnt=$(_ipt -t nat -S OUTPUT 2>/dev/null | grep -- '--dport 443' | grep -v -- '--comment ghsni-dyn' \
      | grep -Fc -- "-d $_c ")
    case "$_c_cnt" in ''|*[!0-9]*) _c_cnt=0 ;; esac
    if [ "$_c_cnt" -gt 1 ]; then
      # 去重：只留第一条，删多余（tail -n +2 从第 2 条起删，规避并发插入的重复固化）。
      _ipt -t nat -S OUTPUT 2>/dev/null | grep -- '--dport 443' | grep -v -- '--comment ghsni-dyn' \
        | grep -F -- "-d $_c " | tail -n +2 | while read -r _dl; do
            set -- $_dl; shift
            _ipt -t nat -D "$@" 2>/dev/null
          done >/dev/null 2>&1
      _crs_n=$((_crs_n + 1))
    elif [ "$_c_cnt" -eq 0 ]; then
      # 补缺：该段无规则，插一条。
      _p=$(redir_anchor 2>/dev/null); case "$_p" in ''|*[!0-9]*) _p=0 ;; esac
      [ "$_p" = "0" ] && break
      _ipt -t nat -I OUTPUT "$_p" -p tcp -m owner ! --uid-owner 0 -m owner ! --uid-owner "${GHRP_UID:-2000}" -d "$_c" --dport 443 \
        -j REDIRECT --to-ports "$_crs_port" 2>/dev/null && _crs_n=$((_crs_n + 1))
    fi
  done
  rule_unlock
  # 未补齐绝不进入清理：清理删的是旧规则，若新规则因抢锁失败没插上，先删后插会变成
  # 「163 段全空」的空窗（实测启动并发时 161→0）。删除必须以插入到位为前提。
  _crs_ok0=$(_ipt -t nat -S OUTPUT 2>/dev/null | grep -- '--dport 443' | grep -c -- "! --uid-owner ${GHRP_UID:-2000}")
  if [ "${_crs_ok0:-0}" -lt "$_crs_want" ]; then
    return 1
  fi
  # 清失效，两条判据分开做，都不依赖 sed 的可选分组（toybox sed 对 `\(...\)\?`
  # 支持不稳，实测解析出空串 → 整段 purge 被 continue 跳过，旧规则一条都删不掉）：
  #   A. 端口迁移：指向旧接管端口的接管条，直接删（dyn 自管、uid 规则是 ghrp 出站，都不碰）
  _ipt -t nat -S OUTPUT 2>/dev/null | grep -- '--dport 443' \
    | grep -v -- '--comment ghsni-dyn' \
    | grep -v -- "-m owner --uid-owner ${GHRP_UID:-2000}" \
    | grep -v -- "--to-ports $_crs_port" \
    | while read -r _pl; do
        set -- $_pl; shift
        _ipt -t nat -D "$@" 2>/dev/null
      done >/dev/null 2>&1
  #   C. 规格迁移：覆盖内、指向当前接管端口、但缺 ghrp(2000) 排除的旧规则。
  #      A 段只删「指向别的端口」的，端口没变时这批单排除规则永远留着，自环风险常在。
  #      排掉 dyn（自带 comment + 双排除）、排掉 ghrp 出站分流条（1081），剩下的才删。
  _ipt -t nat -S OUTPUT 2>/dev/null | grep -- '--dport 443' \
    | grep -v -- '--comment ghsni-dyn' \
    | grep -v -- "! --uid-owner ${GHRP_UID:-2000}" \
    | grep -v -- "--to-ports 1081" \
    | while read -r _cl; do
        _cd=$(printf '%s\n' "$_cl" | awk '{ for (i = 1; i <= NF; i++) if ($i == "-d") print $(i + 1) }')
        [ -n "$_cd" ] || continue
        cover_within "$_cd" || continue
        set -- $_cl; shift
        _ipt -t nat -D "$@" 2>/dev/null
      done >/dev/null 2>&1
  #   B. 目标已不在覆盖内（历史残留 /32、被移出覆盖的段）。dst 用 awk 取，取不到就跳过。
  _ipt -t nat -S OUTPUT 2>/dev/null | grep -- '--dport 443' \
    | grep -v -- '--comment ghsni-dyn' \
    | grep -v -- "-m owner --uid-owner ${GHRP_UID:-2000}" \
    | while read -r _ol; do
        _od=$(printf '%s\n' "$_ol" | awk '{ for (i = 1; i <= NF; i++) if ($i == "-d") print $(i + 1) }')
        [ -n "$_od" ] || continue
        cover_within "$_od" && continue
        set -- $_ol; shift
        _ipt -t nat -D "$@" 2>/dev/null
      done >/dev/null 2>&1
  # 清理后复核：判据写错会把刚插的新规则当成旧规则删掉（实测少一个 ! 就把 163 条清成 0）。
  _crs_ok1=$(_ipt -t nat -S OUTPUT 2>/dev/null | grep -- '--dport 443' | grep -c -- "! --uid-owner ${GHRP_UID:-2000}")
  if [ "${_crs_ok1:-0}" -lt "$_crs_want" ]; then
    return 2
  fi

  # 二、QUIC（UDP/443）：只作用于本模块接管的地址，让浏览器立刻回落 TCP。
  if [ "${ST_QUIC_REJECT:-1}" = "1" ]; then
    _crs_q=0
    for _c in $_crs_exp; do
      _ipt -C OUTPUT -p udp -d "$_c" --dport 443 -m comment --comment ghsni-quic \
        -j REJECT --reject-with icmp-port-unreachable 2>/dev/null && continue
      _ipt -I OUTPUT 1 -p udp -d "$_c" --dport 443 -m comment --comment ghsni-quic \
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
        _ipt -t nat -S OUTPUT 2>/dev/null | grep -- '--dport 443' \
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
    echo "$_crs_mssv" > /data/adb/github-sni-bypass/mss-val 2>/dev/null
  else
    iptables -t mangle -S OUTPUT 2>/dev/null | grep -- 'ghsni-mss' | while read -r _ml; do
      set -- $_ml; shift; iptables -t mangle -D "$@" 2>/dev/null
    done >/dev/null 2>&1
    echo 0 > /data/adb/github-sni-bypass/mss-val 2>/dev/null
  fi

  # 只有 nat 侧真的补齐了才记「已应用」，否则下一轮还会重试（锚点缺失时就是这种情形）
  _crs_ok=$(_ipt -t nat -S OUTPUT 2>/dev/null | grep -c -- "--dport 443")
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
# 候选落点：外部代理模块的链（存在才用）+ OUTPUT 本身。
# 两条都插，是因为启动时序不由我们决定：外部模块可能在我们之后才建链、
# 才把 OUTPUT 第 1 条占成 -j AE_OUT，也可能反过来把我们插的规则一起 flush。
# 双份 = 谁先谁后都有覆盖，多的那份用 -C 判重，不产生重复。
ghrp_out_chains() {
  iptables -t nat -S AE_OUT >/dev/null 2>&1 && echo AE_OUT
  echo OUTPUT
}

# 不分片段放行的「重排」：删干净后按 uid0 之后的位置逐条插回。
# 为什么必须重排而不是只插一次：模块自己后面还会往链里插段规则（185.199.111.153/32 之类），
# 那些是 -I 到动态锚点的，会排在 nofrag 之上——实测 raw 依旧被分片打死，
# 而 iptables -S 里明明看得到 nofrag 两条，极难看出是「位置错了」。
nofrag_ensure() {
  [ -n "${RS_NOFRAG_SEG:-}" ] || return 0
  for _nf_ch in $(ghrp_out_chains); do
    iptables -t nat -S "$_nf_ch" >/dev/null 2>&1 || continue
    while iptables -t nat -S "$_nf_ch" 2>/dev/null | grep -q -- '--comment ghsni-nofrag'; do
      _nf_x=$(iptables -t nat -S "$_nf_ch" 2>/dev/null | grep -- '--comment ghsni-nofrag' | head -n 1)
      set -- $_nf_x; shift
      _ipt -t nat -D "$@" 2>/dev/null || break
    done
    _nf_pos=2
    for _nf_seg in $RS_NOFRAG_SEG; do
      case "$_nf_seg" in
        *.)     _nf_cidr="${_nf_seg}0.0/16" ;;
        *.*.*)  _nf_cidr="$_nf_seg" ;;
        *)      continue ;;
      esac
      _nf_rule="-p tcp -m tcp -d $_nf_cidr --dport 443 -m comment --comment ghsni-nofrag -j RETURN"
      if iptables -w 2 -t nat -I "$_nf_ch" "$_nf_pos" $_nf_rule 2>/dev/null; then
        _nf_pos=$((_nf_pos + 1))
      fi
    done
  done
  return 0
}

ghrp_out_sync() {
  _go_uid=${GHRP_UID:-2000}
  _go_port=${CIPORT:-1081}
  # 必须排除回环：受管域在 hosts 里指向 127.0.0.1 与 ::1，反代听众就在本机 443。
  # 旧口径没有这条排除，uid 2000 的请求（验收里的 su 2000 curl 就是）会先进 ciadpi，
  # 再由 ciadpi 以 root 身份回拨 127.0.0.1:443 —— 白绕一圈，实测那一段会随机丢 10s
  # （tls=10.013s，而 ghrp 侧握手只有 2–7ms，慢点日志一条都没有，正是被中间这一跳吞掉的）。
  _go_rule="-m owner --uid-owner $_go_uid -p tcp -m tcp ! -d 127.0.0.0/8 --dport 443 -j REDIRECT --to-ports $_go_port"
  for _go_ch in $(ghrp_out_chains); do
    # 不能靠 -C 判「已存在就跳过」：-C 只看这条规则在不在，不看在第几位、也不看是否有重复。
    # 实测 OUTPUT 里旧条（无回环排除）留在第 1 位、新条插到第 5 位，uid2000 的回环请求仍先命中旧条，
    # 等于改了没改。口径改成：先删光本链上所有同 uid 的条，再只插一条到链首。
    # 判据必须带 "-m owner" 前缀：新规格静态条写的是 `-m owner ! --uid-owner 2000`，
    # 裸 `--uid-owner 2000` 会把它一并命中，把 163 条段规则当旧分流条逐条删光（实测 164→6）。
    while iptables -w 2 -t nat -S "$_go_ch" 2>/dev/null | grep -q -- "-m owner --uid-owner $_go_uid "; do
      _go_old=$(iptables -w 2 -t nat -S "$_go_ch" 2>/dev/null | grep -- "-m owner --uid-owner $_go_uid " | head -n 1)
      [ -n "$_go_old" ] || break
      set -- $_go_old; shift
      iptables -w 2 -t nat -D "$@" 2>/dev/null || break
    done
    iptables -w 2 -t nat -I "$_go_ch" 1 $_go_rule 2>/dev/null
  done
  # catch-all 之上必须有「不分片段」条，且每次对齐都要重排（见 nofrag_ensure 注释）。
  nofrag_ensure
  return 0
}

# 清理：两条链都过一遍，反代 uid 的规则与不分片段规则一条不留。
ghrp_out_purge() {
  _gp_uid=${GHRP_UID:-2000}
  for _gp_ch in AE_OUT OUTPUT; do
    iptables -t nat -S "$_gp_ch" >/dev/null 2>&1 || continue
    while iptables -w 2 -t nat -S "$_gp_ch" 2>/dev/null | grep -q -- "--comment ghsni-nofrag"; do
      _gp_x=$(iptables -w 2 -t nat -S "$_gp_ch" 2>/dev/null | grep -- "--comment ghsni-nofrag" | head -n 1)
      set -- $_gp_x; shift
      iptables -w 2 -t nat -D "$@" 2>/dev/null || break
    done
    while iptables -w 2 -t nat -S "$_gp_ch" 2>/dev/null | grep -q -- "-m owner --uid-owner $_gp_uid "; do
      _gp_x=$(iptables -w 2 -t nat -S "$_gp_ch" 2>/dev/null | grep -- "-m owner --uid-owner $_gp_uid " | head -n 1)
      set -- $_gp_x; shift
      iptables -w 2 -t nat -D "$@" 2>/dev/null || break
    done
  done
  return 0
}

# 一眼可见的对账摘要（给 service.sh / action.sh 记日志用）
cover_rules_status() {
  _cs_n=$(_ipt -t nat -S OUTPUT 2>/dev/null | grep -c -- "--dport 443")
  _cs_q=$(iptables -S OUTPUT 2>/dev/null | grep -c -- 'ghsni-quic ')
  _cs_m=$(iptables -t mangle -S OUTPUT 2>/dev/null | grep -c -- 'ghsni-mss')
  _cs_w=$(cover_expected | grep -c .)
  echo "网段=${_cs_w:-0} nat443=${_cs_n:-0} quic=${_cs_q:-0} mss=${_cs_m:-0}"
}