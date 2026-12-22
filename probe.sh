#!/system/bin/sh
# probe.sh —— 统一探测层（v1.6.9 重构）
#
# 为什么要有这一层：探测「一个 IP / 域名能不能拿到 GitHub 内容」这件事在多个脚本里各写了一份，
# 口径容易漂移。本文件只定义函数，不执行任何动作、不写日志。用法：
#   [ -f "$MODDIR/probe.sh" ] && . "$MODDIR/probe.sh"
#
# 所有函数名带 pb_ 前缀，避免和调用方已有的 probe / probe_url / throttle_like 撞名。

PB_TO=${PB_TO:-20}                    # 默认单次超时（秒）
PB_MIN_KBPS=${ST_MIN_KBPS:-10}        # 低于这个速率判定「200 但慢死」

# ---- 分层耗时观测（只写日志，不参与任何判断）----
# 为什么单独加这一层：日志里只有「通 / 不通」，看不出时间到底花在解析、分片还是复用上，
# 于是任何「调换顺序」都只能凭感觉，也没法在改完之后证明有没有变好。
# 这里把每段耗时落成一行，重排前后各跑一天，就有可比的数据。
# 关掉：config.conf 里 STAGE_LOG=0。日志 256KB 轮转，不和主日志抢容量守卫。
STAGE_LOG=${STAGE_LOG:-1}
STG_FILE=${GHSNI_STG_FILE:-${STATE_DIR:-/data/adb/github-sni-bypass}/stage.log}

# 毫秒时间戳。toybox 的 date 不认 %N，只能拿 /proc/uptime（单位秒、带两位小数）换算。
pb_now_ms() { awk '{printf "%d", $1 * 1000}' /proc/uptime 2>/dev/null || echo 0; }

stg() { # 阶段名 毫秒 说明
  [ "$STAGE_LOG" = "1" ] || return 0
  mkdir -p "${STG_FILE%/*}" 2>/dev/null
  if [ -f "$STG_FILE" ] && [ "$(wc -c < "$STG_FILE" 2>/dev/null || echo 0)" -gt 262144 ]; then
    mv -f "$STG_FILE" "$STG_FILE.1" 2>/dev/null
  fi
  echo "$(date '+%F %T') $1 ${2}ms $3" >> "$STG_FILE" 2>/dev/null
  return 0
}

# 限速特征（实测封禁期耗时稳定卡在 2.5~7.4 秒）
pb_throttle_like() { # 耗时
  awk -v t="$1" 'BEGIN{exit !(t+0 >= 2.5 && t+0 <= 7.4)}'
}

# 失败类型：RST / THROTTLE / TIMEOUT / SLOW / OK
pb_classify() { # 响应码 耗时 速率KB/s
  case "$1" in
    000)
      if pb_throttle_like "$2"; then echo THROTTLE
      elif awk -v t="$2" 'BEGIN{exit !(t+0 >= 7.5)}'; then echo TIMEOUT
      elif awk -v t="$2" 'BEGIN{exit !(t+0 <= 1.2)}'; then echo RST
      else echo BLACK; fi
      ;;
    *)
      if awk -v r="$3" -v m="$PB_MIN_KBPS" 'BEGIN{exit !(m+0 > 0 && r+0 < m+0)}'; then echo SLOW; else echo OK; fi
      ;;
  esac
}

# 底层一次 curl。不指定 resolve 时按系统解析（会走 hosts）。
pb_curl() { # url [超时] -> "响应码 字节数 耗时"
  to=${2:-$PB_TO}
  o=$(su 2000 -c "curl -s -o /dev/null -m $to --max-filesize 400000 -w '%{http_code} %{size_download} %{time_total}' '$1'" 2>/dev/null)
  [ -z "$o" ] && o="000 0 0"
  echo "$o"
}

# 443 重定向的唯一插入锚点：取 uid0 RETURN 行之后，行号用 -L --line-numbers。
redir_anchor() {
  _ra=$(iptables -t nat -L OUTPUT -n --line-numbers 2>/dev/null | awk '
    $0 ~ /owner UID match 0/ && $0 !~ /!owner UID match/ && /RETURN/ { if ($1+0 > u) u = $1+0 }
    END { if (u == 0) u = 2; print u + 1 }')
  case "$_ra" in ''|*[!0-9]*) _ra=2 ;; esac
  echo "$_ra"
}

# v3.5.4：443 /32 与 QUIC(UDP/443) 拦截必须成对维护。
# 实测缺陷（C05 未覆盖 1 条）：为运行期新 IP 补 443 REDIRECT 后，
# filter 里却没有对应的 UDP 拒绝——因为 QUIC 那套只认 GH_COVER 云端网段 + /data/adb/github-sni-bypass/dyn
# 动态名单，而运行期新补的 /32 走的是 pb_ensure_route 这条无注释路径，两处都不认。
# 现在插入/撤销 443 时同步维护同 IP 的 QUIC 拒绝；落在 GH_COVER 网段内的不重复补（静态已按网段拒过）。
pb_quic_covered() { # ip → 1 表示落在 GH_COVER 网段内
  printf '%s\n' "${GH_COVER:-}" | tr '\n' ' ' | tr -s ' ' | awk -v ip="$1" '
    function i2n(s, a) { split(s, a, "."); return ((a[1]*256+a[2])*256+a[3])*256+a[4] }
    BEGIN {
      ipn = i2n(ip); r = 0
      while ((getline line) > 0) {
        n = split(line, c, " ")
        for (i = 1; i <= n; i++) {
          if (c[i] == "") continue
          split(c[i], p, "/"); b = (p[2] == "" ? 32 : p[2]); dv = 2 ^ (32 - b)
          if (int(ipn / dv) == int(i2n(p[1]) / dv)) { r = 1 }
        }
      }
      print r
    }'
}

# 开机/自检对账：给所有「网段外但已有 443 重定向」的 /32 补齐 QUIC 拒绝，
# 并清掉目标已经从 nat 里消失的 QUIC 孤儿（避免 pb_drop_route 之外的路径留下半套）。输出新补条数。
# v3.5.8：云端网段的 QUIC 拦截必须能自愈。
# 实测缺陷：filter 表会被外部周期性清空——同一时刻带 -dyn 标记的那批 30 秒内自动补回，
# 而 GH_COVER 的 15 条静态一条不剩、且全模块没有任何地方再补（只有开机 service.sh 建一次）。
# 后果是 C05/C06/E03 三项同时失败：浏览器对 GitHub 打 QUIC 一路裸奔，
# 碰到按 SNI 的拦截就变成「等几百毫秒到几秒才回落 TCP」。
# 这里以 config 的 GH_COVER 为唯一来源，按 -C 判重后补缺；ST_QUIC_REJECT=0 时不介入。
pb_quic_cover_ensure() {
  [ "${ST_QUIC_REJECT:-1}" = "1" ] || { echo 0; return 0; }
  _qn_s=0
  for _c in ${GH_COVER:-}; do
    [ -n "$_c" ] || continue
    iptables -w 2 -C OUTPUT -p udp -d "$_c" --dport 443 -m comment --comment ghsni-quic \
      -j REJECT --reject-with icmp-port-unreachable 2>/dev/null && continue
    iptables -w 2 -I OUTPUT 1 -p udp -d "$_c" --dport 443 -m comment --comment ghsni-quic \
      -j REJECT --reject-with icmp-port-unreachable 2>/dev/null && _qn_s=$((_qn_s + 1))
  done
  echo "$_qn_s"
}

# v3.5.9：兜底也要对账。
# 实测缺陷：filter 与 nat 会被外部同一时刻整批清掉。nat 的 443 还没重建时，
# pb_quic_reconcile 从 nat 里取不到任何 /32，动态那批 QUIC 只能等下一轮（≈60s 空窗）。
# 动态名单的权威来源本来就是 /data/adb/github-sni-bypass/dyn，不该反过来依赖 nat。
pb_quic_dyn_ensure() {
  [ "${ST_QUIC_REJECT:-1}" = "1" ] || { echo 0; return 0; }
  _qn_dy=0
  for _di in $(cat "${DYN_STATE:-/data/adb/github-sni-bypass/dyn}" 2>/dev/null); do
    case "$_di" in ''|*[!0-9.]*) continue ;; esac
    iptables -w 2 -C OUTPUT -p udp -d "$_di/32" --dport 443 -m comment --comment ghsni-quic-dyn \
      -j REJECT --reject-with icmp-port-unreachable 2>/dev/null && continue
    [ "$(pb_quic_covered "$_di" 2>/dev/null)" = "1" ] && continue
    iptables -w 2 -I OUTPUT 1 -p udp -d "$_di/32" --dport 443 -m comment --comment ghsni-quic-dyn \
      -j REJECT --reject-with icmp-port-unreachable 2>/dev/null && _qn_dy=$((_qn_dy + 1))
  done
  echo "$_qn_dy"
}

pb_quic_reconcile() {
  [ "${ST_QUIC_REJECT:-1}" = "1" ] || { echo 0; return 0; }
  _qn_static=$(pb_quic_cover_ensure 2>/dev/null)
  _qn_dyn=$(pb_quic_dyn_ensure 2>/dev/null)
  case "$_qn_dyn" in ''|*[!0-9]*) _qn_dyn=0 ;; esac
  case "$_qn_static" in ''|*[!0-9]*) _qn_static=0 ;; esac
  _rq=0
  _rw=$(iptables -w 2 -t nat -S OUTPUT 2>/dev/null | grep -F -- '--dport 443' | grep -F -- 'REDIRECT' | sed -n 's/.*-d \([0-9][0-9.]*\)\/32 .*/\1/p' | sort -u)
  for _ri in $_rw; do
    iptables -w 2 -C OUTPUT -p udp -d "$_ri/32" --dport 443 -m comment --comment ghsni-quic-dyn \
      -j REJECT --reject-with icmp-port-unreachable 2>/dev/null && continue
    [ "$(pb_quic_covered "$_ri" 2>/dev/null)" = "1" ] && continue
    iptables -w 2 -I OUTPUT 1 -p udp -d "$_ri/32" --dport 443 -m comment --comment ghsni-quic-dyn \
      -j REJECT --reject-with icmp-port-unreachable 2>/dev/null && _rq=$((_rq + 1))
  done
  # 清理孤儿的前提是 nat 还活着：nat 被整批清空时按「孤儿」删会误杀刚补回的规则。
  _nat_n=$(iptables -w 2 -t nat -S OUTPUT 2>/dev/null | grep -c -- '--dport 443')
  if [ "${_nat_n:-0}" -gt 0 ]; then
    iptables -S OUTPUT 2>/dev/null | grep -- 'ghsni-quic-dyn' | while read -r _rl; do
      _rp=$(printf '%s\n' "$_rl" | sed -n 's/.*-d \([0-9][0-9.]*\)\/32 .*/\1/p')
      [ -n "$_rp" ] || continue
      iptables -w 2 -t nat -S OUTPUT 2>/dev/null | grep -q -- "-d $_rp/32 " && continue
      set -- $_rl; shift; iptables -w 2 -D "$@" 2>/dev/null
    done
  fi
  echo $((_rq + _qn_static + _qn_dyn))
}

# ---- 公共小件（v2.1.7）----
# 以下几件事以前在多个脚本里各写一份，口径已经漂移过。
# 现在只在这里留一份：日志前缀。名单匹配 / 窗口失败率 / 坏名单 / 原子改写
# 已随「窗口判死」整条链路退役，不再有实现。

# 日志。TAG 取代各脚本自带的 [st] / [dns] / [route]
pb_logf() { # tag msg...   只写日志文件
  _t=$1; shift
  type pb_log_cap >/dev/null 2>&1 && pb_log_cap
  echo "$(date '+%F %T') [$_t] $*" >> "${LOG:-/data/adb/github-sni-bypass/log}"
}

# ---- 规则维护 ----
# 这条规则让 root 自己的上游连接绕过 443 重定向（否则自环），但 53 要放行留 DNS 过滤。
# v6.0.6：旧实现是「mkdir 目录锁 → 清光所有 uid 0 RETURN → 插回链首」。
# 根因错在用破坏性序列维护一条本来幂等的规则：一旦要「先删光再插」，就必须靠互斥保证原子，
# 而 mkdir 锁没有属主、kill -9 或断电时 rmdir 不执行，必然留下僵尸目录；拿不到锁的分支又被
# 写成 return 0（当成成功），于是僵尸锁一出现就永久卡死——规则永远插不进去，调用方永远读到成功。
# 实测 2026-12-20 20:00 的锁目录残留到 12-22，RETURN 0 条，日志每 60 秒假报「已重建」。
# 现在不再需要锁：直接借用 iptables 自己的幂等语义（-C 命中即存在，缺了才 -I），
# 没有删除窗口、没有互斥、没有可残留的东西；失败如实返回 1，由调用方报错。
ipt_uid0_sync() { # 0=已收敛 1=iptables 操作失败（调用方必须如实报错）
  _spec='-p tcp ! --dport 53 -m owner --uid-owner 0 -j RETURN'
  # 旧式规格（不带 ! --dport 53）残留必须先清：它与目标规格并存时 -D 只删新规格，
  # 永远收敛不到一条。这一步按无 dport 的规格精确匹配，不会碰到带 ! --dport 53 的新条。
  while iptables -w 2 -t nat -C OUTPUT -p tcp -m owner --uid-owner 0 -j RETURN 2>/dev/null; do
    iptables -w 2 -t nat -D OUTPUT -p tcp -m owner --uid-owner 0 -j RETURN || break
  done
  if ! iptables -w 2 -t nat -C OUTPUT $_spec 2>/dev/null; then
    iptables -w 2 -t nat -I OUTPUT 1 $_spec || return 1
  fi
  # 并发同时补插会留下同规格重复条（等价规则，不影响匹配结果）：修剪到恰好一条
  while [ "$(ipt_uid0_cnt)" -gt 1 ]; do
    iptables -w 2 -t nat -D OUTPUT $_spec || break
  done
  return 0
}

# 正向 uid 0 RETURN 的条数。必须排除 `! --uid-owner 0` 的负向分流条：
# 166 条 443 REDIRECT 全部带 `! --uid-owner 0`，只用 grep '--uid-owner 0' 会全部命中。
ipt_uid0_cnt() {
  iptables -w 2 -t nat -S OUTPUT 2>/dev/null \
    | grep -- '-j RETURN' | grep -- '--uid-owner 0' | grep -vc -- '! --uid-owner'
}

# v3.2.9：uid 0 例外「位置」的唯一守卫。
# 缺陷：所有规则插入都是往链首方向插（-I OUTPUT 1 / -I OUTPUT 2），每插一条就把 uid0 RETURN
# 往下顶一格。并发重建时几十条 /32 轮番插入，实测把 RETURN 顶到第 46 行（在所有 REDIRECT 之后），
# root 自己的探测连接于是被本模块抓走 → 自环 → 代理全 000，而直连对照正常。
# 根因不是某一次插入的序号写错，而是「链序」这件事从来没人负责收口。这里补上：
# 规则重建完必须校验一次，RETURN 不在任何 REDIRECT 之前就地把链序拉正。
ipt_uid0_pos() { # 返回正向 uid0 RETURN 的行号，没有则空
  # v6.0.6：必须排除 `!owner UID match 0`。166 条 443 规则都是「! --uid-owner 0」，
  # -L 显示成 `!owner UID match 0`，裸 /owner UID match 0/ 会先命中它们，取到的是分流条行号。
  # 不能写成 /!/{next}：例外规则自身带 `! --dport 53`（显示为 dpt:!53），含 ! 但不是负向 uid 匹配。
  iptables -t nat -L OUTPUT -n --line-numbers 2>/dev/null \
    | awk '$0 ~ /owner UID match 0/ && $0 !~ /!owner UID match/ && $0 ~ /RETURN/ {print $1; exit}'
}

ipt_uid0_ensure() { # 0=链序正确 1=已纠正 2=无需处理（没有本模块规则）
  # v6.0.5：判据必须排除「本模块自己的 uid 专用分流条」。
  # `-A OUTPUT ! -d 127.0.0.0/8 -p tcp -m owner --uid-owner 2000 --dport 443 -j REDIRECT --to-ports 1081`
  # 也是 REDIRECT，但只命中 uid 2000，不会拦 uid 0，顺序与 uid0 RETURN 无冲突。
  # 旧写法用 `$2=="REDIRECT"` 取第一条，命中的永远是这条分流条（它必须占链首），
  # 于是 `_u < _r` 恒不成立 → 每轮判越位 → 每分钟删光重插一次。现场：日志 627 条
  # 「uid 0 例外被顶到重定向之后」，全程空转 xtables 锁，而规则本来是对的。
  # 现在统一用 `-S` 行号口径（两处同源，避免 -L 行号与 -S 序号错位），
  # 并且「会拦 uid 0 的重定向」= 不带 uid 限定的 REDIRECT。
  _sr=$(iptables -t nat -S OUTPUT 2>/dev/null)
  _r=$(printf '%s\n' "$_sr" | grep -n -- '-j REDIRECT' | grep -v -- "--uid-owner ${GHRP_UID:-2000}" | head -n 1 | cut -d: -f1)
  [ -z "$_r" ] && return 2
  _u=$(printf '%s\n' "$_sr" | grep -n -- '--uid-owner 0' | grep -- '-j RETURN' | grep -v -- '! --uid-owner' | head -n 1 | cut -d: -f1)
  if [ -n "$_u" ] && [ "$_u" -lt "$_r" ]; then return 0; fi
  ipt_uid0_sync
  return 1
}

# 链序总校验：uid0 例外在任何 REDIRECT 之前 + 报出是否有外模块跳转压在本模块规则之上。
#
# 旧实现里这里还调 ipt_foreign_demote：把别人的「-A OUTPUT -j <别人的链>」整条 -D 再 -A
# 挪到链尾，用来抢回执行顺序。那是移动别的模块建的 iptables 条目，§31 明令禁止；
# 而且实测对方每轮都会再插回来（3 小时 144 次删插，纯 xtables 空转、日志刷满），
# 功能上不抢也能通。现在只读不写：别人的规则一个字节不动，压在上面就如实报出来。
ipt_order_guard() {
  ipt_uid0_ensure >/dev/null 2>&1
  # v6.0.5：与 ipt_uid0_ensure 同口径，排除本模块 uid 专用分流条（它永远占链首，
  # 拿它当 `lim` 会让 `$1 < lim` 恒空，外部跳转压在本模块规则上时永远报不出来）。
  _first=$(iptables -t nat -L OUTPUT -n --line-numbers 2>/dev/null \
    | awk -v u="${GHRP_UID:-2000}" '$2=="REDIRECT" && $0 !~ ("owner UID match " u){print $1; exit}')
  [ -z "$_first" ] && return 2
  # 字段索引：`-L -n --line-numbers` 的列是「行号 target prot opt 源 目的」，
  # target 在 $2，$3 是协议（一直是 "6"）。旧写法拿 $3 比 target，恒不等于
  # REDIRECT/RETURN/ACCEPT，于是链首那条本模块自己的 uid0 RETURN 每轮都被当成
  # 「外模块跳转压在上面」，rc 恒为 1、日志每轮刷一条假警报，真插队反而被淹没。
  # 另外表头行 `num target prot ...` 的 $1="num" 在 awk 里按数值算作 0，也要挡掉。
  _jump=$(iptables -t nat -L OUTPUT -n --line-numbers 2>/dev/null \
    | awk -v lim="$_first" '$1 ~ /^[0-9]+$/ && $1 < lim && $2 != "REDIRECT" && $2 != "RETURN" && $2 != "ACCEPT" {print $1; exit}')
  [ -z "$_jump" ] && return 0
  return 1
}
