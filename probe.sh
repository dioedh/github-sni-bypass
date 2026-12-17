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
# v5.7.5（根因）：默认路径原本是 `${STATE_DIR}/log/stage.log`，而本模块把主日志改成了**文件**
# `${STATE_DIR}/log`，「log/」不再是目录 → `mkdir -p` 静默失败、`>>` 报
# `can't create /data/adb/ghsni/log/stage.log: Not a directory`，stage 记录一条也落不下来
# （装机实测 service.sh[235]/[241]/[268]/[364] 四处全失败）。落点改到状态根下独立文件。
STG_FILE=${GHSNI_STG_FILE:-${STATE_DIR:-/data/adb/ghsni}/stage.log}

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
    /owner UID match 0/ && /RETURN/ { if ($1+0 > u) u = $1+0 }
    END { if (u == 0) u = 2; print u + 1 }')
  case "$_ra" in ''|*[!0-9]*) _ra=2 ;; esac
  echo "$_ra"
}

# v3.5.4：443 /32 与 QUIC(UDP/443) 拦截必须成对维护。
# 实测缺陷（C05 未覆盖 1 条）：为运行期新 IP 补 443 REDIRECT 后，
# filter 里却没有对应的 UDP 拒绝——因为 QUIC 那套只认 GH_COVER 云端网段 + /data/adb/ghsni/dyn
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
# 动态名单的权威来源本来就是 /data/adb/ghsni/dyn，不该反过来依赖 nat。
pb_quic_dyn_ensure() {
  [ "${ST_QUIC_REJECT:-1}" = "1" ] || { echo 0; return 0; }
  _qn_dy=0
  for _di in $(cat "${DYN_STATE:-/data/adb/ghsni/dyn}" 2>/dev/null); do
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
  echo "$(date '+%F %T') [$_t] $*" >> "${LOG:-/data/adb/ghsni/log}"
}

# ---- 规则维护 ----
# 保证 nat OUTPUT 里 uid 0 例外「恰好一条、且在链首」。
# 这条规则让 root 自己的上游连接绕过 443 重定向（否则自环），但 53 要放行留 DNS 过滤。
# 以前 service.sh / sentinel.sh 各写一份：-D 的规格漏了「! --dport 53」永远删不掉，
# 判据又只看链首，被别的模块挤下去就再插一条，实测会堆成多条。
# 现在只留这一份实现：按 -S 全规格清光 → 插回链首；mkdir 锁防两个进程同时清插。
ipt_uid0_sync() {
  _lk="${GHSNI_TMP:-/data/local/tmp}/ghsni-ipt.lock.d"
  if ! mkdir "$_lk" 2>/dev/null; then
    sleep 0.2 2>/dev/null || sleep 1
    mkdir "$_lk" 2>/dev/null || return 0   # 对方正在改，交给它
  fi
  while :; do
    _l=$(iptables -w 2 -t nat -S OUTPUT 2>/dev/null | grep -- '--uid-owner 0' | grep 'RETURN' | head -n 1)
    [ -z "$_l" ] && break
    set -- $_l
    shift
    iptables -w 2 -t nat -D "$@" 2>/dev/null || break
  done
  # v3.3.6：必须 -w 且带重试。本机 gsnishaper / agh-coexist 也在改 nat 表，
  # 不带 -w 时一旦撞上 xtables 锁，iptables 直接退出、插入静默失败，
  # 而链上又确实存在一条旧的 uid0 RETURN（被压在 REDIRECT 之后），
  # 判据以为「有就不用管」，结果 root 出站被拽进代理成自环（实测 uid0 在 37 行、34 条 REDIRECT 全在它上面）。
  _ui=0
  while [ $_ui -lt 3 ]; do
    if iptables -w 2 -t nat -I OUTPUT 1 -p tcp ! --dport 53 -m owner --uid-owner 0 -j RETURN 2>/dev/null; then
      break
    fi
    sleep 0.3 2>/dev/null || sleep 1
    _ui=$((_ui + 1))
  done
  rmdir "$_lk" 2>/dev/null
  ipt_uid0_pos >/dev/null 2>&1
  return 0
}

# v3.2.9：uid 0 例外「位置」的唯一守卫。
# 缺陷：所有规则插入都是往链首方向插（-I OUTPUT 1 / -I OUTPUT 2），每插一条就把 uid0 RETURN
# 往下顶一格。并发重建时几十条 /32 轮番插入，实测把 RETURN 顶到第 46 行（在所有 REDIRECT 之后），
# root 自己的探测连接于是被本模块抓走 → 自环 → 代理全 000，而直连对照正常。
# 根因不是某一次插入的序号写错，而是「链序」这件事从来没人负责收口。这里补上：
# 规则重建完必须校验一次，RETURN 不在任何 REDIRECT 之前就地把链序拉正。
ipt_uid0_pos() { # 返回 uid0 RETURN 的行号，没有则空
  iptables -t nat -L OUTPUT -n --line-numbers 2>/dev/null | awk '/owner UID match 0/{print $1; exit}'
}

ipt_uid0_ensure() { # 0=链序正确 1=已纠正 2=无需处理（没有本模块规则）
  _r=$(iptables -t nat -L OUTPUT -n --line-numbers 2>/dev/null | awk '$2=="REDIRECT"{print $1; exit}')
  [ -z "$_r" ] && return 2
  _u=$(ipt_uid0_pos)
  if [ -n "$_u" ] && [ "$_u" -lt "$_r" ]; then return 0; fi
  ipt_uid0_sync
  return 1
}

# 外模块跳转「让位」：别的模块会往 nat OUTPUT 头部插一条「-j 自己的链」，把所有出站 TCP 先交给它。
# 实测 autoegress 的 AE_OUT 就插在 OUTPUT 头部，链内兜底 -p tcp -j REDIRECT --to-ports 7892，
# 于是本模块几十条 443 REDIRECT 永远轮不到执行，用户侧表现是「模块在跑、规则条数也对，但每个域 1ms 内 000」。
#
# v5.7.3（根因）：旧实现把对方整条跳转 -D 删掉再 -A 追加到链尾 —— 等于把对方模块整个出口废掉，
# 对方下一轮必然重建，我们 300s 后再搬一次，实测 3 小时 144 次删插、日志反复刷「抢回链首 / 降到链尾」。
# 功能上也不需要搬到末尾：只要它在**本模块 catch-all 之后**，443 归我们、其余流量仍归它。
# 现在只做「挪到 catch-all 紧后一位」；位置本来就对就一个字节不动（幂等，不再有周期性删插）。
ipt_foreign_demote() {
  _own=$(iptables -t nat -L OUTPUT -n --line-numbers 2>/dev/null | awk '$2=="REDIRECT" && /owner UID match 2000/ {p=$1+0} END{print p+0}')
  [ "${_own:-0}" -gt 0 ] || return 0
  _moved=0
  _fl=$(iptables -t nat -L OUTPUT -n --line-numbers 2>/dev/null | awk -v own="$_own" '
    $1+0 > 0 && $1+0 < own && $2 ~ /^[A-Za-z_][A-Za-z0-9_.-]*$/ \
      && $2 !~ /^(RETURN|REDIRECT|ACCEPT|DNAT|SNAT|MASQUERADE|LOG|MARK|REJECT|DROP)$/ {print $1" "$2}')
  for _f in $_fl; do
    _fc=${_f#* }
    case "$_fc" in ghsni*|GHSNI*) continue ;; esac
    _fline=$(iptables -w 2 -t nat -S OUTPUT 2>/dev/null | grep -E "^-A OUTPUT -j $_fc\$" | head -n 1)
    [ -n "$_fline" ] || continue
    set -- $_fline; shift
    iptables -w 2 -t nat -D "$@" 2>/dev/null || continue
    _own=$(iptables -t nat -L OUTPUT -n --line-numbers 2>/dev/null | awk '$2=="REDIRECT" && /owner UID match 2000/ {p=$1+0} END{print p+0}')
    [ "${_own:-0}" -gt 0 ] || break
    iptables -w 2 -t nat -I OUTPUT $((_own + 1)) -j "$_fc" 2>/dev/null && _moved=$((_moved + 1))
  done
  [ "$_moved" -gt 0 ] && echo "$(date +%s)" > "${STATE_DIR:-/data/adb/ghsni}/.demote.ts" 2>/dev/null
  return 0
}

# 链序总校验：uid0 例外在任何 REDIRECT 之前 + 没有任何外模块跳转压在本模块规则之上。
ipt_order_guard() {
  ipt_uid0_ensure >/dev/null 2>&1
  _first=$(iptables -t nat -L OUTPUT -n --line-numbers 2>/dev/null | awk '$2=="REDIRECT"{print $1; exit}')
  [ -z "$_first" ] && return 2
  _jump=$(iptables -t nat -L OUTPUT -n --line-numbers 2>/dev/null \
    | awk -v lim="$_first" '$1 < lim && $3 != "REDIRECT" && $3 != "RETURN" && $3 != "ACCEPT" && $3 != "" {print $1; exit}')
  [ -z "$_jump" ] && return 0
  ipt_foreign_demote
  _jump2=$(iptables -t nat -L OUTPUT -n --line-numbers 2>/dev/null \
    | awk -v lim="$_first" '$1 < lim && $2 !~ /^(REDIRECT|RETURN|ACCEPT|DNAT|SNAT|MASQUERADE|LOG|MARK|REJECT|DROP)$/ && $2 != "" {print $1; exit}')
  [ -z "$_jump2" ] && return 0
  return 1
}
