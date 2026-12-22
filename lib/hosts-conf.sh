#!/system/bin/sh
# 规则对齐与动态网段
#
# 本文件只负责「IP 层」：按上游候选把不在静态网段里的 GitHub IP 补成动态 /32 出站规则
# （dyn_apply）、QUIC 拦截、探测冷却状态与日志容量守卫；不含直连放行。
#
# 域名解析不在这里。落地在 resolve.sh：纯反代下受管域 hosts 恒指本机回环（v4 127.0.0.1 / v6 ::1），
# 本地 CA 终结 TLS；真实 v4/v6 只作为 ghrp 回源上游候选，不写进 hosts。
#
# 状态文件路径集中定义，其余脚本引用；独立入口（action / clean / uninstall）
# 不加载本文件，仍自带字面量——卸载时模块文件可能已被删，不能依赖这里。
GHSD=${GHSD:-${STATE_DIR:-/data/adb/github-sni-bypass}}
PROBE_STATE=${PROBE_STATE:-$GHSD/probe}
DYN_STATE=${DYN_STATE:-$GHSD/dyn}
LOG=${LOG:-$GHSD/log}

log_h() { pb_log_cap; echo "$(date '+%F %T') [dns] $*"; }

# ---- 动态网段（v1.4.3）----
# 解析映射里不在 GH_COVER 静态网段的 GitHub IP，静态规则管不到，等于裸连，
# 被阻断时表现为大附件下载失败/极慢。这里把实际出现的 GitHub 域名 IP 补成 /32 规则，只增删自己加的那部分。
DYNSTATE=$DYN_STATE
DYN_WARN=/data/adb/github-sni-bypass/dynwarn

# gh_ip_ok 唯一实现在 lib/hint.sh（可信前缀族，v4.4.7 起不再有写死黑名单），
# 这里不重复定义，避免后载入的宽松副本覆盖严格副本。

dyn_wanted() {
  # 动态 /32 的输入来自 ghrp 反代上游候选：hint-all（「域 IP;」分号串）与 seed（自有段 IP 列表）。
  _dw_ha=$GHSD/hint-all; _dw_sd=$GHSD/seed
  [ -f "$_dw_ha" ] || [ -f "$_dw_sd" ] || return 0
  DYNIN=$GHSD/dynin
  : > "$DYNIN"
  [ -f "$_dw_ha" ] && tr ';' '\n' < "$_dw_ha" | awk 'NF>=2 {print $2, $1}' >> "$DYNIN" 2>/dev/null
  [ -f "$_dw_sd" ] && awk '{for(i=1;i<=NF;i++) print $i, "github.com"}' "$_dw_sd" >> "$DYNIN" 2>/dev/null
  [ -s "$DYNIN" ] || return 0
  printf '%s\n' ${GH_COVER:-} > /data/adb/github-sni-bypass/cidr || return 0
  rm -f "$DYN_WARN"
  awk -v max="${DYN_MAX:-24}" -v sfx="${DYN_SUFFIX:-github githubusercontent githubassets}" -v warnf="$DYN_WARN" \
    -v trust="${GH_TRUST:-20. 140.82. 185.199. 151.101. 2606:50c0:}" '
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
      # v4.4.7：只判可信前缀族，不再有写死黑名单。
      # 20.247.166.64 / 57.155.223.240 实测都给出合法 github.com 证书并 200，
      # 硬黑名单会把真前端误杀；能不能用由探针（带 CA 校验）决定。
      if (!tinit) { tn = split(trust, T, " "); tinit = 1 }
      tok = 0
      for (t = 1; t <= tn; t++) if (index(ip, T[t]) == 1) { tok = 1; break }
      if (!tok) next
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
  ' /data/adb/github-sni-bypass/cidr "$DYNIN"
  rm -f /data/adb/github-sni-bypass/cidr "$DYNIN"
}

# 按 ghsni-dyn 标记把动态 443 规则整体回收，回显删掉的条数。
#
# 参数必须从 `-S OUTPUT` 摘出来再原样 `-D`，不能用字面量拼：REDIRECT 的 owner 匹配写法
# 改过一次（早期只有 `! --uid-owner 0`，5 系 build 358 起追加 `! --uid-owner ${GHRP_UID:-2000}`），
# 字面量 `-D` 对不上旧写法，旧规则留成孤儿——孤儿就是自环源：ghrp uid 2000 拨 GitHub IP
# 命中自己这条，被 REDIRECT 回 127.0.0.1:443 打它自己，环里每次复制，几秒灌满 ciadpi 池。
dyn_flush() {
  _n=0
  _fl="$GHSD/.dyn_flush.$$"
  iptables -w 5 -t nat -S OUTPUT 2>/dev/null | grep -- '--comment ghsni-dyn' | sed 's/^-A /-D /' > "$_fl" 2>/dev/null
  # 必须 while read 读行、再用 set -- 按空格拆参数。
  # 旧写法把 IFS 设成「只有换行」再 `for _r in $_rules`：行是分开了，但同一份 IFS 也让
  # `$ _r` 不再按空格分词 → iptables 收到一个首尾连在一起的巨型单参数，每条 -D 都失败，
  # 又被 2>/dev/null 吞掉，回收恒报 0 条；下一轮 tick 照样插回 174 条，重复就一层层堆起来
  # （2026-12-21 现场：1874 行、去重只剩 174 条、单条最多 459 份）。
  while read -r _r; do
    [ -n "$_r" ] || continue
    set -- $_r
    iptables -w 5 -t nat "$@" 2>/dev/null && _n=$((_n + 1))
  done < "$_fl"
  rm -f "$_fl" 2>/dev/null
  echo "$_n"
}

# 把已加的动态规则全部撤掉（开关关掉、hosts 关掉、模块卸载时都要用）
dyn_purge() {
  port=${COVERPORT:-${GHRP_PORT:-443}}
  n=0
  if [ -f "$DYNSTATE" ]; then
    for ip in $(cat "$DYNSTATE" 2>/dev/null); do
      # v3.4.4：QUIC 拦截与 443 规则成对增删，关开关/卸载时不能留半套（动态那批带 -dyn 标记）
      while iptables -D OUTPUT -p udp -d "$ip/32" --dport 443 -m comment --comment ghsni-quic-dyn -j REJECT --reject-with icmp-port-unreachable 2>/dev/null; do :; done
    done
  fi
  n=$(dyn_flush)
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
    | grep -v -- '--comment ghsni-dyn' \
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
  # 统一委托 probe.sh 的 redir_anchor()（uid0 RETURN 之后）；单独 source 本文件时退回旧实现。
  if command -v redir_anchor >/dev/null 2>&1; then
    _rp=$(redir_anchor)
    case "$_rp" in ''|*[!0-9]*) _rp=0 ;; esac
    [ "$_rp" -le 1 ] && _rp=0
    echo "$_rp"
    return 0
  fi
  # 兜底分支（本文件被单独 source 时的唯一实现）：必须带 /RETURN/ 约束。
  # 443 的 REDIRECT 也含「! owner UID match 0」，只按 owner 匹配会把最后一条 443 当成锚点。
  _ln=$(iptables -t nat -L OUTPUT -n --line-numbers 2>/dev/null | awk '
    /owner UID match 0/ && /RETURN/ { if ($1 + 0 > u) u = $1 + 0 }
    END { if (u) print u + 1; else print 0 }')
  # 找不到 uid0 放行规则时返回 0（=无锚点），由调用方跳过本轮插入。
  case "$_ln" in ''|*[!0-9]*) echo 0; return 0 ;; esac
  echo "$_ln"
}


dyn_apply() {
  _dyn_apply_core
}

_dyn_apply_core() {
  # v1.4.5：关掉开关要顺手把已经加进去的规则撤掉，不能只是「以后不再加」
  if [ "${DYN_RULES:-1}" != "1" ]; then dyn_purge; return 0; fi
  port=${COVERPORT:-${GHRP_PORT:-443}}
  # v4.5.2：先把「不分片段」条重排回 uid0 之后、所有 443 段规则之上。
  # 放在这里是因为本函数是规则表的唯一对齐点（分钟级 tick 都会走到），
  # 只在启动时插一次会被后面新插的段规则压到链尾（实测 raw 因此仍走分片）。
  command -v nofrag_ensure >/dev/null 2>&1 && nofrag_ensure
  # v1.4.4：want 必须是空格分隔，否则下面 case 里的 " ip " 匹配不到换行边界，
  # 每条都被判成「不在新集合里」，结果是每轮 tick 把 9 条规则全删再全补。
  want=" $(dyn_wanted | tr '\n' ' ') "
  # v1.4.5：超出 DYN_MAX 被截断时要出声，不能静默丢
  if [ -s "$DYN_WARN" ]; then
    log_h "动态网段：表里共有 $(head -n 1 "$DYN_WARN") 个不在 GH_COVER 的 GitHub IP，超过上限 ${DYN_MAX:-24}，多出的未加规则"
    rm -f "$DYN_WARN"
  fi
  if [ -f "$DYNSTATE" ]; then
    for ip in $(cat "$DYNSTATE" 2>/dev/null); do
      case " $want " in
        *" $ip "*) ;;
        *) # 新格式（双排除）先删；再补删旧格式（只有 `! --uid-owner 0`）的历史残留，
           # 否则 5.7.1 之前插进去的旧 dyn 规则会一直留在表里继续自环。
           while iptables -t nat -D OUTPUT -p tcp -m owner ! --uid-owner 0 -m owner ! --uid-owner "${GHRP_UID:-2000}" -d "$ip" --dport 443 -j REDIRECT --to-ports "$port" 2>/dev/null; do :; done
           while iptables -t nat -D OUTPUT -p tcp -m owner ! --uid-owner 0 -d "$ip" --dport 443 -j REDIRECT --to-ports "$port" 2>/dev/null; do :; done ;;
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
  # 全量回收再重建：按 ghsni-dyn 标记把现有动态 443 规则整表清掉（含异常中断留下的孤儿），
  # 再按 want 重插。旧写法按 DYNSTATE 逐条字面量 -D，owner 写法一变就匹配不上，
  # 孤儿留在表里就是自环源。
  _fdel=$(dyn_flush)
  _fleft=$(iptables -w 5 -t nat -S OUTPUT 2>/dev/null | grep -c -- '--comment ghsni-dyn')
  # 回收必须自证：删了多少、还剩多少。旧实现在这里 `>/dev/null` 把「一条也没删掉」
  # 一起吞了，于是重复规则能一路堆到四位数量级而没人知道。
  if [ "${_fleft:-0}" -gt 0 ] 2>/dev/null; then
    log_h "动态网段：回收失败，删除 ${_fdel:-0} 条后仍剩 ${_fleft} 条 ghsni-dyn（本轮不重建，等下一轮重试）"
    return 0
  fi
  for ip in $want; do
    echo "$ip" >> "$DYNSTATE.new"
    # 每条插入前重新取锚点（uid0 RETURN 之后），不用「起始位置 + 序号」推算，
    # 避免规则表被重建或别的模块在头部插链时整体偏移、插到 uid0 放行之前形成自环。
    _pos=$(dyn_ret_pos)
    case "$_pos" in ''|*[!0-9]*) _pos=0 ;; esac
    if [ "$_pos" = "0" ]; then
      log_h "动态网段：未找到 uid0 放行规则，本轮跳过 ${ip}（等规则表重建完成）"
      continue
    fi
    # 必须同时排除 ghrp 自己的 uid：ghrp 以 GHRP_UID（默认 2000）运行，只排除 root 的话，
    # 它拨 GitHub IP:443 的包会命中这条，被改写成 127.0.0.1:443 打回它自己，成环；
    # 环里每绕一圈多一条连接，几秒灌满 ciadpi 池，表现就是「一瞬间几百条连接 + 全部候选失败」。
    # 写法必须是两个 `-m owner` 实例：iptables 的 owner 匹配器只允许出现一次 `--uid-owner`，
    # 写成 `! --uid-owner 0 ! --uid-owner 2000` 会直接报错，被 2>/dev/null 吞掉后规则根本不插入。
    iptables -t nat -I OUTPUT "$_pos" -p tcp -m owner ! --uid-owner 0 -m owner ! --uid-owner "${GHRP_UID:-2000}" -d "$ip" --dport 443 -m comment --comment ghsni-dyn -j REDIRECT --to-ports "$port" 2>/dev/null \
      && added=$((added + 1))
  done
  mv -f "$DYNSTATE.new" "$DYNSTATE" 2>/dev/null
  [ "$added" -gt 0 ] && log_h "动态网段：新增 $added 条 /32 规则（不在 GH_COVER 里的 GitHub IP）"
  # v3.4.4：443 规则变了，UDP/443 拦截必须同步跟着变，否则新 IP 会从 QUIC 漏出去
  dyn_quic_sync $want $(quic_pin_ips)
  # v3.3.0：收口链序。并发补路由时每条 -I 都会把 uid 0 例外往下顶一格，实测顶到第 46 行
  # （排在所有 REDIRECT 之后）→ root 探测被自己抓走成自环。每轮重建后校验一次。
  ipt_uid0_ensure >/dev/null 2>&1
  case $? in 1) log_h "规则链序：uid 0 例外被顶到重定向之后，已拉回链首" ;; esac
  return 0
}

# ---- 探测节流 / 结果缓存 / 限速冷却（v1.3.7）----
# 状态文件是 key=value 的纯文本，sentinel.sh 与本模块各脚本共用：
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

# ---- 日志轮转（v1.4.5，v1.6.1 改为轮转保留一份）----
# v3.3.1：日志容量守卫的唯一实现。
# 缺陷：容量上限以前只挂在 log_rotate 上，而 log_rotate 只在哨兵 tick 首尾和 service 启动时被调用；
# 中间几十处直接 >> "$LOG" 的重定向、以及 log_h / pb_logf 各自实现，全都不看上限。
# 实测灌到 484109B（上限 204800B）后日志继续原样增长，收尾写入也不触发轮转——上限形同虚设。
# 现在只有这一个函数负责容量：所有写日志路径写入前调用它，超限就地轮转（只留 .1 一份）。
pb_log_cap() {
  _lf="${LOG:-/data/adb/github-sni-bypass/log}"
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

# ghrp.log 的容量只由写它的那个进程自己管（src/ghrp 的 rotLog：满 8MB 改名轮转，
# 保留 <path>.1 一份）。这里不再插第二个轮转者：
# 旧实现在这里 `: >` 原地截断同一个文件，抹掉全部历史行，且不留任何换代标记，
# 外部增量读数跨这一下必然跳变；而改名轮转又必须由持有 fd 的进程自己做（否则它继续
# 写旧 inode）。单一轮转者、单一真源，避免两处抢同一个文件。
# 兼容既有调用点（哨兵/服务里的 log_rotate 都并到同一实现）
log_rotate() { pb_log_cap; }

