#!/system/bin/sh
# pinwatch.sh —— 钉定看门狗（v3.4.5）
#
# 为什么要有它：实测 github.com 钉定 20.26.156.215 期间，该 IP 整段不可达
# （同刻别的 GitHub IP 直连与经模块都是 200），但哨兵的钉定校验把主站按
# 「旁路，不参与钉定判定」跳过、520 表的定向校验要等一次同步（最长 2 小时），
# 结果是主机名在整个窗口里全 000——用户看到的就是「页面打不开，等半天也不行」。
# 换 IP 的逻辑本身是好的，缺的是「多久发现它死了」。
#
# v3.4.1：探测从「TCP 建连」升级为「走真实路径的 TLS 请求」。
# 原因：实测出现「TCP 443 建得上、但 TLS 直接被掐」的 IP，TCP 探测恒绿、看门狗永不动作，
# 用户侧照样 000。现在用 su 2000 + curl（和浏览器同一条代理链路），只取响应码，
# 2xx/3xx/4xx 都算链路通（4xx 说明 TLS 与边缘正常），000 才算失败。
# 7 个域并行探测，单轮约 4~5 秒，周期 30 秒。
#
# v3.4.5：换 IP 之前先判「分片不通、直连可用」。实测 release-assets 钉定 185.199.110.154
# 走模块 000/15s、同 IP 直连 404/0.6s，而四个 Fastly IP 轮换一遍仍全 000——卡在该域的
# 分片握手，不在 IP。这种情况下转直连放行（ghsni-directset）而不是继续换 IP；
# 每 ST_DIRECT_RECHECK 秒复查，分片恢复就撤掉放行，避免长期降速。
#
# 只读探测 + 触发既有重选入口，不改任何别的模块规则。

MODDIR=${0%/*}
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
[ -f "$MODDIR/lib/env.sh" ] && . "$MODDIR/lib/env.sh"
# v3.5.8：规则对账（网段 QUIC 自愈）复用 probe.sh 里唯一那份实现，不在这里重写一套。
[ -f "$MODDIR/probe.sh" ] && . "$MODDIR/probe.sh"
[ "${ST_PINWATCH:-1}" = "1" ] || exit 0
LOG=${GHSNI_LOG:-/data/adb/ghsni/log}
PIDF=/data/local/tmp/pinwatch.pid
INT=${ST_PINWATCH_INT:-30}
COOL=${ST_PINWATCH_COOL:-180}
NEED=${ST_PINWATCH_FAIL:-2}
PTO=${ST_PINWATCH_TO:-4}
HOSTS=/system/etc/hosts
WORK=/data/adb/ghsni/pw.$$

log() { echo "$(date '+%F %T') [pw] $*" >> "$LOG"; }

# 单实例
# v3.7.0：判据从「/proc/<pid> 存在」改成「进程命令行里确实有 pinwatch.sh」。
# 原判据把僵尸进程也算活着（/proc 在、cmdline 空），实测热装时旧看门狗刚被 -9、
# 还没被 init 回收，新实例看到 /proc 存在就自己 exit 0，且没有任何日志——
# 结果是整机没有看门狗，直到下一次 service.sh 重拉（检测 B07 实例=0 就是这么来的）。
# pid 被别的进程复用同理被挡住：命令行对不上就不认。
if [ -f "$PIDF" ]; then
  _old=$(cat "$PIDF" 2>/dev/null)
  case "$_old" in ''|*[!0-9]*) _old=0 ;; esac
  if [ "$_old" -gt 0 ] && [ "$_old" != "$$" ] && [ -r "/proc/$_old/cmdline" ] && \
     tr '\0' ' ' < "/proc/$_old/cmdline" 2>/dev/null | grep -q 'pinwatch\.sh'; then
    exit 0
  fi
fi
echo $$ > "$PIDF"
mkdir -p "$WORK" 2>/dev/null

cleanup() { rm -rf "$WORK"; }
# v3.4.3：TERM/INT 必须真的退出。原来只挂 cleanup，收到 TERM 清完目录又回到主循环，kill 不掉。
trap cleanup EXIT
trap 'cleanup; exit 0' INT TERM

# v3.4.2：Android 的默认路由在 per-network 表里，主表看不到 default，原来的判断恒假、整轮被跳过。
net_up() { ip route get 1.1.1.1 2>/dev/null | grep -q ' via '; }

cool_left() {
  f="/data/adb/ghsni/pwcool-$(echo "$1" | tr '.' '_')"
  [ -f "$f" ] || { echo 0; return; }
  last=$(cat "$f" 2>/dev/null)
  case "$last" in ''|*[!0-9]*) echo 0; return ;; esac
  left=$(( last + COOL - $(date +%s) ))
  [ "$left" -lt 0 ] && left=0
  echo "$left"
}

fail_add() {
  f="/data/adb/ghsni/pwfail-$(echo "$1" | tr '.' '_')"
  n=$(cat "$f" 2>/dev/null)
  case "$n" in ''|*[!0-9]*) n=0 ;; esac
  n=$((n + 1)); echo "$n" > "$f"; echo "$n"
}
fail_clr() { rm -f "/data/adb/ghsni/pwfail-$(echo "$1" | tr '.' '_')" 2>/dev/null; }

# v3.4.4：一个 IP 死了，钉在它上面的所有域一起坏。
# 实测 5 个资源域（user-images / media / camo / private-user-images / …）同时钉在
# 185.199.111.154，该 IP 网络侧整段失效（root 直连也 000），每个域各自等 2 轮（60 秒）
# 才换，且换的时候还可能被重新选回同一个 IP。这里把确认失败的 IP 记进全局坏名单
# （rotate.sh 的 POOL_BAD，干净候选全不通时才会重测它），一次失败全域名受益。
mark_bad() { # $1 = ip
  case "$1" in ''|*[!0-9.]*) return 0 ;; esac
  _bf=${POOL_BAD:-/data/adb/ghsni/pool-bad}
  grep -qxF "$1" "$_bf" 2>/dev/null && return 0
  echo "$1" >> "$_bf" 2>/dev/null
  _bn=$(wc -l < "$_bf" 2>/dev/null)
  case "$_bn" in ''|*[!0-9]*) return 0 ;; esac
  if [ "$_bn" -gt 200 ]; then tail -n 200 "$_bf" > "$_bf.t" 2>/dev/null && mv -f "$_bf.t" "$_bf" 2>/dev/null; fi
}

DIRECTSET=${DYN_DIRECT_SET:-/data/adb/ghsni/directset}

# 直连放行规则插在「uid0 放行之后、首条 443 重定向之前」，与 hosts-conf 的 dyn_ret_pos 同口径
# v3.5.5：`iptables -S` 的第 1 行是 `-P OUTPUT ACCEPT`，行号比链内序号大 1。
# 老实现直接 echo "$_p"（443 的 -S 行号），插入点比「首条 443」低一格 → 直连放行落到 443 之后，
# 首条命中原则下永远命中不到（C14 实测越位=1，raw 这类只能走直连的域随即 000）。
# 443 的链内序号 = _p - 1；uid0 的链内序号 = _u - 1，插在其后即 _u。
direct_pos() {
  _u=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -n 'uid-owner 0 -j RETURN' | head -1 | cut -d: -f1)
  _p=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -n -- '--dport 443' | head -1 | cut -d: -f1)
  case "$_u" in ''|*[!0-9]*) _u=0 ;; esac
  case "$_p" in ''|*[!0-9]*) _p=0 ;; esac
  if [ "$_p" -gt 0 ] && [ "$_p" -gt "$_u" ]; then echo $((_p - 1)); else echo $((_u + 1)); fi
}

# root 身份 + --resolve 直连同一 IP（root 出站不匹配本模块规则，是真直连）
direct_ok() { # domain ip -> 0 = 直连可用
  case "$1" in ''|*[!0-9A-Za-z.-]*) return 1 ;; esac
  case "$2" in ''|*[!0-9.]*) return 1 ;; esac
  _dc=$(su -c "curl -s -o /dev/null -m ${ST_DIRECT_TO:-6} --resolve $1:443:$2 -w '%{http_code}' 'https://$1/'" 2>/dev/null </dev/null)
  case "$_dc" in 2*|3*|4*) return 0 ;; esac
  return 1
}

direct_apply() { # ip -> 0 = 规则就绪
  case "$1" in ''|*[!0-9.]*) return 1 ;; esac
  grep -qxF "$1" "$DIRECTSET" 2>/dev/null || echo "$1" >> "$DIRECTSET" 2>/dev/null
  _have=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -n 'ghsni-direct' | grep -F -- "-d $1/32" | cut -d: -f1 | head -1)
  _first=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -n -- '--dport 443' | cut -d: -f1 | head -1)
  case "$_have" in ''|*[!0-9]*) _have=0 ;; esac
  case "$_first" in ''|*[!0-9]*) _first=0 ;; esac
  if [ "$_have" -gt 0 ]; then
    # 已存在且仍在首条 443 之前 → 就绪
    if [ "$_first" -eq 0 ] || [ "$_have" -lt "$_first" ]; then return 0; fi
    # 被规则重建挤到 443 规则之后（变死规则）→ 删掉重插回前面
    iptables -t nat -D OUTPUT -p tcp -m owner ! --uid-owner 0 -d "$1" --dport 443 \
      -m comment --comment ghsni-direct -j RETURN 2>/dev/null
  fi
  _dp=$(direct_pos)
  iptables -t nat -I OUTPUT "$_dp" -p tcp -m owner ! --uid-owner 0 -d "$1" --dport 443 \
    -m comment --comment ghsni-direct -j RETURN 2>/dev/null && return 0
  return 1
}

# 回收孤儿直连规则：规则还在但名单里已无该 IP（撤规则时被规则重建打断会留下）
direct_prune() {
  for _op in $(iptables -t nat -S OUTPUT 2>/dev/null | grep 'ghsni-direct' \
                 | sed -n 's/.*-d \([0-9.]*\)\/32.*/\1/p'); do
    grep -qxF "$_op" "$DIRECTSET" 2>/dev/null && continue
    iptables -t nat -D OUTPUT -p tcp -m owner ! --uid-owner 0 -d "$_op" --dport 443 \
      -m comment --comment ghsni-direct -j RETURN 2>/dev/null
    log "看门狗：回收孤儿直连规则 $_op"
  done
}

direct_drop() { # ip -> 撤掉直连放行并移出名单
  iptables -t nat -D OUTPUT -p tcp -m owner ! --uid-owner 0 -d "$1" --dport 443 \
    -m comment --comment ghsni-direct -j RETURN 2>/dev/null
  if [ -f "$DIRECTSET" ]; then
    awk -v x="$1" '$0 != x' "$DIRECTSET" > "$DIRECTSET.pw.$$" 2>/dev/null && mv -f "$DIRECTSET.pw.$$" "$DIRECTSET" 2>/dev/null
  fi
  rm -f "/data/adb/ghsni/dretest-$(echo "$1" | tr '.' '_')" 2>/dev/null
}

direct_align() { # 每轮把名单里的直连条拉回 443 之前（别的脚本重建规则会把它顶下去）
  [ -f "$DIRECTSET" ] || return 0
  for _aip in $(cat "$DIRECTSET" 2>/dev/null); do
    case "$_aip" in ''|*[!0-9.]*) continue ;; esac
    direct_apply "$_aip" >/dev/null 2>&1
  done
}

# 定时复查直连放行：撤掉规则让该 IP 回到分片路径试一次，通就保持撤掉，不通立刻加回。
direct_recheck() {
  [ -f "$DIRECTSET" ] || return 0
  _now=$(date +%s)
  for _rip in $(cat "$DIRECTSET" 2>/dev/null); do
    case "$_rip" in ''|*[!0-9.]*) continue ;; esac
    _tsf="/data/adb/ghsni/dretest-$(echo "$_rip" | tr '.' '_')"
    _ts=$(cat "$_tsf" 2>/dev/null)
    case "$_ts" in ''|*[!0-9]*) _ts=0 ;; esac
    [ $((_now - _ts)) -lt "${ST_DIRECT_RECHECK:-1800}" ] && continue
    # 找一条钉在这个 IP 上、且是 IPv4 钉定的域来试分片
    _rd=$(awk -v x="$_rip" '$1 == x && $2 !~ /:/ {print $2; exit}' "$HOSTS" 2>/dev/null)
    [ -z "$_rd" ] && { date +%s > "$_tsf"; continue; }
    iptables -t nat -D OUTPUT -p tcp -m owner ! --uid-owner 0 -d "$_rip" --dport 443 \
      -m comment --comment ghsni-direct -j RETURN 2>/dev/null
    _rc=$(su 2000 -c "curl -s -o /dev/null -m $PTO -w '%{http_code}' 'https://$_rd/'" 2>/dev/null </dev/null)
    case "$_rc" in
      2*|3*|4*)
        log "看门狗：$_rip 分片已恢复（$_rd $_rc），撤销直连放行"
        direct_drop "$_rip" ;;
      *)
        direct_apply "$_rip" >/dev/null 2>&1
        date +%s > "$_tsf"
        log "看门狗：$_rip 分片仍不通（${_rc:-000}），保留直连放行" ;;
    esac
  done
}

repin() {
  # v3.6.8：线路级不可达期内不再重选。看门狗每轮都会看到 000，若不在这里拦住，
  # 它会一直触发重选、一直打候选——raw 段被封时 20 分钟切 6 次就是这么来的。
  if type line_left >/dev/null 2>&1; then
    _ll=$(line_left "$1")
    if [ "$_ll" -gt 0 ]; then
      log "看门狗：$1 判为线路级不可达（剩 ${_ll}s），本轮不重选、不换 IP"
      return 0
    fi
  fi
  # v3.4.5：先判「分片不通但直连可用」。实测 release-assets 在 185.199.110.154 上
  # 走模块 000/15s、同 IP 直连 404/0.6s，且四个 Fastly IP 轮换一遍全 000——
  # 换 IP 治不了这种「该域的分片握手被拒」，只会把好 IP 也记进坏名单。
  # 直连可用就加进直连放行名单（ghsni-directset），保持钉定不变。
  _rz=$1
  _zip=$(awk -v x="$_rz" '$2 == x {print $1; exit}' "$HOSTS" 2>/dev/null)
  if [ "${ST_DIRECT_RESCUE:-1}" = "1" ] && [ -n "$_zip" ]; then
    if direct_ok "$_rz" "$_zip" && direct_apply "$_zip"; then
      log "看门狗：$_rz $_zip 分片不通但直连可用，转直连放行（不换 IP）"
      fail_clr "$_rz"
      date +%s > "/data/adb/ghsni/pwcool-$(echo "$_rz" | tr '.' '_')"
      date +%s > "/data/adb/ghsni/dretest-$(echo "$_zip" | tr '.' '_')"
      return 0
    fi
  fi
  case "$1" in
    github.com)
      log "看门狗：github.com 连续不通，触发主站重选"
      sh "$MODDIR/gh520.sh" check >> "$LOG" 2>&1 ;;
    *)
      _bip=$(awk -v x="$1" '$2 == x {print $1; exit}' "$HOSTS" 2>/dev/null)
      [ -n "$_bip" ] && mark_bad "$_bip"
      log "看门狗：$1 连续不通，触发单域重选（$_bip 已记入全局坏名单）"
      sh "$MODDIR/rotate.sh" reprobe "$1" >> "$LOG" 2>&1 ;;
  esac
  date +%s > "/data/adb/ghsni/pwcool-$(echo "$1" | tr '.' '_')"
}

# 一次探测：真实路径，输出响应码
probe() { # domain -> 写入 $WORK/<域>
  c=$(su 2000 -c "curl -s -o /dev/null -m $PTO -w '%{http_code}' 'https://$1/'" 2>/dev/null </dev/null)
  echo "${c:-000}" > "$WORK/$1"
}

log "看门狗启动 pid=$$ interval=${INT}s 阈值=${NEED} 冷却=${COOL}s 探测=${PTO}s(TLS)"
direct_prune
# v3.7.0：看门狗是本模块跑得最久的常驻进程，顺手当状态目录的清洁工
type state_gc >/dev/null 2>&1 && state_gc
_gc_n=0

while :; do
  sleep "$INT"
  net_up || continue
  _gc_n=$((_gc_n + 1))
  if [ $((_gc_n % 40)) -eq 0 ]; then
    type state_gc >/dev/null 2>&1 && state_gc
  fi
  direct_align
  direct_recheck
  # v3.5.8：每轮补一次被外部清空的规则。filter 表被清时只有带 -dyn 的那批会自愈，
  # GH_COVER 的网段 QUIC 拦截原来只在开机建一次、丢了就永久丢——这里挂上对账。
  if type pb_quic_reconcile >/dev/null 2>&1; then
    _qfix=$(pb_quic_reconcile 2>/dev/null)
    case "$_qfix" in ''|0|*[!0-9]*) ;; *) log "规则对账：补 $_qfix 条 QUIC(443) 拦截" ;; esac
  fi
  rm -f "$WORK"/* 2>/dev/null
  _list=""
  for d in github.com api.github.com raw.githubusercontent.com avatars.githubusercontent.com \
           objects.githubusercontent.com release-assets.githubusercontent.com codeload.github.com; do
    ip=$(awk -v x="$d" '$2 == x {print $1; exit}' "$HOSTS" 2>/dev/null)
    [ -z "$ip" ] && continue
    case "$ip" in *:*) continue ;; esac
    _list="$_list $d"
    probe "$d" &
  done
  wait
  # v3.4.2：整链不通（全部 000）时不动手。此时换谁都一样，盲目换只会把可用 IP 换掉，
  # 还会把好节点记进坏名单——「网络断了」和「这个 IP 死了」必须分开处置。
  _tot=0; _ok=0
  for d in $_list; do
    _tot=$((_tot + 1))
    case "$(cat "$WORK/$d" 2>/dev/null)" in 2*|3*|4*) _ok=$((_ok + 1)) ;; esac
  done
  if [ "$_tot" -ge 5 ] && [ "$_ok" -eq 0 ]; then
    log "看门狗：$_tot 个钉定全域不通（疑似整链抖动），本轮不换 IP"
    continue
  fi
  for d in $_list; do
    ip=$(awk -v x="$d" '$2 == x {print $1; exit}' "$HOSTS" 2>/dev/null)
    c=$(cat "$WORK/$d" 2>/dev/null)
    case "$c" in
      2*|3*|4*) fail_clr "$d"; continue ;;
    esac
    left=$(cool_left "$d")
    n=$(fail_add "$d")
    # v3.4.4：单点故障立即换。同一轮里 7 个域至少 4 个正常，只有它 000，说明链路没问题、
    # 是这个 IP 死了；再等第二次确认（30 秒）只会白拖一段 000。实测主站 IP 整段漂移时，
    # 每轮 30 秒的空窗就是这样堆出来的。
    if [ "$_tot" -ge 5 ] && [ "$_ok" -ge 4 ]; then
      log "看门狗：$d $ip 不通（${c:-000}）而其余 ${_ok}/${_tot} 正常，判单点故障，立即换"
      fail_clr "$d"
      repin "$d"
      continue
    fi
    if [ "$left" -gt 0 ]; then
      # v3.4.4：冷却期内连续 4 次（≈2 分钟）仍不通，说明上次换的那个 IP 也是死的，
      # 继续等冷却只是把 000 拖长；此时强制再换一次。
      if [ "$n" -ge 4 ]; then
        log "看门狗：$d $ip 冷却期内已连续 $n 次不通，强制再换一次"
        fail_clr "$d"
        repin "$d"
        continue
      fi
      log "看门狗：$d $ip 不通（${c:-000}，第 $n 次），冷却剩 ${left}s，不动"
      continue
    fi
    if [ "$n" -ge "$NEED" ]; then
      fail_clr "$d"
      repin "$d"
    else
      log "看门狗：$d $ip 不通（${c:-000}，第 $n 次），再确认一次"
    fi
  done
done
