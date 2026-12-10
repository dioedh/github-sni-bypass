#!/system/bin/sh
# DNS 钉定：只走 /system/etc/hosts（v1.3.4）
#
# 不依赖 AdGuardHome，也不依赖任何其他模块：把钉定写进 /data/adb/ghsni/hosts，
# 再用 mount -o bind 覆盖 /system/etc/hosts。Android 的 resolver 先读 hosts，
# DNS 那一层就没机会把域名解析到死节点。
#
# 运行时改节点（rotate.sh auto / set）不会改 config.conf，而是改这个状态文件：
#   /data/adb/ghsni/pins        每行 "域名 IP"，是实际生效的钉定表
# init 时若没有这个文件，就从 config.conf 的 PIN_LIST 生成。

# 状态文件路径（v2.1.7 集中定义）：以前 6 个脚本各写一份 /data/adb/ghsni/*，
# 改一次名要全局搜；现在只在这里定义，其余脚本引用。
# 独立入口（action.sh / clean.sh / uninstall.sh）不加载本文件，仍自带字面量——
# 卸载时模块文件可能已被删，不能依赖这里。
GHSD=${GHSD:-${STATE_DIR:-/data/adb/ghsni}}
BASE=${BASE:-$GHSD/hosts-base}
WORK=${WORK:-$GHSD/hosts}
STATE=${STATE:-$GHSD/pins}
STATE_ACC=${STATE_ACC:-$GHSD/acc}
ACC_SRC=${ACC_SRC:-$GHSD/acc-src}
ACC_STAMP=${ACC_STAMP:-$GHSD/acc-stamp}
ACC_BAD=${ACC_BAD:-$GHSD/acc-bad}
PINWIN=${PINWIN:-$GHSD/pinwin}
GH_WIN=${GH_WIN:-$GHSD/gh-win}
POOL=${POOL:-$GHSD/pool}
POOL_BAD=${POOL_BAD:-$GHSD/pool-bad}
POOL_IDX=${POOL_IDX:-$GHSD/pool-idx}
POOL_SCORE=${POOL_SCORE:-$GHSD/pool-score}
PROBE_STATE=${PROBE_STATE:-$GHSD/probe}
DYN_STATE=${DYN_STATE:-$GHSD/dyn}
DISC_AT=${DISC_AT:-$GHSD/disc-at}
LOG=${LOG:-$GHSD/log}

# ---- v3.2.0 状态单入口 ----
# 为什么要这一层：全模块有 20 处调用点会改写钉定表，来自 rotate / gh520 / dns-sync / sentinel
# 四个脚本，而原来的 hosts_set_one 是裸的「整表读 → awk 过滤 → 追加 → mv」，没有锁。
# 两个写者各自拿着旧快照落地，谁后写谁赢 —— 实测就是「日志说换了 IP、pins 里却是旧值」。这里把「取锁 + 读 + 改 + 落盘 + 写 hosts」收成一次事务，
# 所有写路径都绕不过去，不再依赖调用方记得加锁。
PINS_LOCK=${PINS_LOCK:-$GHSD/.pinlock}
PINLOG=${PINLOG:-$GHSD/pinlog}
PINLOG_MAX=${ST_PINLOG_MAX:-200}

pin_lock() {
  [ "${PINLOCK_HELD:-0}" = "1" ] && return 0
  _pi=0
  while ! mkdir "$PINS_LOCK" 2>/dev/null; do
    _pp=$(cat "$PINS_LOCK/pid" 2>/dev/null)
    # 持有者已经死了（进程被杀/断电），锁是残留，直接收掉重建
    if [ -n "$_pp" ] && ! kill -0 "$_pp" 2>/dev/null; then
      rm -rf "$PINS_LOCK" 2>/dev/null
      continue
    fi
    # v3.2.0：持锁者在「mkdir 成功 → 写 pid」之间被杀时，锁里没有 pid 文件。旧写法只认 pid，
    # 这种情况下锁永远收不掉，之后所有钉定写入都会失败（实测装机时被 kill -9 就碰上了）。
    # 按目录龄兜底：没有 pid 且已存在 5 秒以上，判为残锁。
    if [ -z "$_pp" ]; then
      _pm=$(stat -c %Y "$PINS_LOCK" 2>/dev/null)
      _pn=$(date +%s)
      if [ -n "$_pm" ] && [ $((_pn - _pm)) -ge 5 ]; then
        rm -rf "$PINS_LOCK" 2>/dev/null
        continue
      fi
    fi
    _pi=$((_pi + 1))
    [ "$_pi" -gt 50 ] && return 1
    sleep 0.1 2>/dev/null || sleep 1
  done
  echo $$ > "$PINS_LOCK/pid" 2>/dev/null
  PINLOCK_HELD=1
  return 0
}

pin_unlock() {
  [ "${PINLOCK_HELD:-0}" = "1" ] || return 0
  PINLOCK_HELD=0
  rm -rf "$PINS_LOCK" 2>/dev/null
  return 0
}

pin_get() { awk -v d="$1" '$1 == d {print $2; exit}' "$STATE" 2>/dev/null; }

pin_del() { # 域名  —— 删一条钉定，同样走唯一事务入口
  [ -n "$1" ] || return 1
  pin_lock || { log_h "取钉定锁失败，放弃删除 $1"; return 1; }
  state_init
  _pd_old=$(pin_get "$1")
  awk -v d="$1" '$1 != d' "$STATE" > "$STATE.new" && mv "$STATE.new" "$STATE"
  write_hosts
  pin_unlock
  [ -n "$_pd_old" ] && pin_log "$1" "$_pd_old" "删除"
  return 0
}

# 变更留痕：谁、旧值、新值。排查「自己跳回旧 IP」时不用再翻整份日志。
# 有上限，超了截断，遵守「所有文件都要有容量上限」。
pin_log() { # 域名 旧值 新值（v3.2.4：临时文件按进程号隔离）
  # 原来固定用 "$PINLOG.new"：两个写者同刻进来会互相截断，一个 mv 走另一个的临时文件，
  # 结果要么丢一条记录，要么读侧在交接瞬间读不到文件。改为 pid 唯一名。
  _plf="$PINLOG.new.$$"
  { [ -f "$PINLOG" ] && tail -n $(( ${PINLOG_MAX} - 1 )) "$PINLOG"; } 2>/dev/null > "$_plf"
  echo "$(date '+%F %T') $1 ${2:-无} -> $3 pid=$$" >> "$_plf"
  mv -f "$_plf" "$PINLOG" 2>/dev/null
  rm -f "$_plf"
}

# v2.1.6：加速表状态文件统一改名（旧 ghsni-pins-520 / ghsni-520-* → ghsni-acc*）。
# 只在新名不存在时迁一次，避免升级后表丢空、要多跑一轮 2 分钟的全量校验。
if [ -f /data/adb/ghsni/pins-520 ] && [ ! -f "$STATE_ACC" ]; then
  mv -f /data/adb/ghsni/pins-520 "$STATE_ACC" 2>/dev/null
fi
for _mig in bad src stamp; do
  if [ -f "/data/adb/ghsni/520-$_mig" ] && [ ! -f "/data/adb/ghsni/acc-$_mig" ]; then
    mv -f "/data/adb/ghsni/520-$_mig" "/data/adb/ghsni/acc-$_mig" 2>/dev/null
  fi
done
unset _mig
MB="# >>> ghsni pin >>>"
ME="# <<< ghsni pin <<<"

log_h() { pb_log_cap; echo "$(date '+%F %T') [dns] $*"; }

# config.conf 的 PIN_LIST → "域名 IP" 行
hosts_pin_list() {
  [ -n "$PIN_LIST" ] || return 0
  echo "$PIN_LIST" | while IFS= read -r line; do
    [ -z "$line" ] && continue
    case "$line" in *=*) ;; *) continue ;; esac
    d=$(echo "${line%%=*}" | tr -d ' ')
    ip=$(echo "${line#*=}" | tr -d ' ')
    if [ -n "$d" ] && [ -n "$ip" ]; then echo "$d $ip"; fi
  done
}

state_init() { # v3.2.0：加锁包装，内部逻辑不变
  if [ "${PINLOCK_HELD:-0}" = "1" ]; then _state_init_core; return $?; fi
  pin_lock || return 1
  _state_init_core
  _si_rc=$?
  pin_unlock
  return $_si_rc
}

_state_init_core() {
  if [ ! -f "$STATE" ]; then
    hosts_pin_list > "$STATE"
    log_h "钉定状态文件已生成（$(wc -l <"$STATE") 条，来自 PIN_LIST）"
    return 0
  fi
  # 老版本遗留的域名（从 PIN_LIST 里删掉的，比如 github.com 改由加速表管）
  # 从状态文件里清掉，否则会一直压着加速表给的值
  # v1.4.8：PIN_LIST 为空时直接跳过修剪。config.conf 没读到（MODDIR 指错、文件损坏）
  # 的场合，白名单是空的，修剪会把整张钉定表清成 0 条——一次意外就把 hosts 钉定全废。
  [ -n "$PIN_LIST" ] || return 0
  hosts_pin_list > "$STATE.allowed"
  awk 'NR == FNR {allow[$1] = 1; next}
       ($1 != "" && ($1 in allow))' "$STATE.allowed" "$STATE" > "$STATE.prune"
  rm -f "$STATE.allowed"
  if [ -f "$STATE.prune" ] && ! cmp -s "$STATE" "$STATE.prune"; then
    mv "$STATE.prune" "$STATE"
    log_h "钉定状态文件已按最新 PIN_LIST 修剪"
  fi
  rm -f "$STATE.prune"
  # v1.5.13：PIN_LIST 里新增的域名（老状态文件里还没有）补进状态文件。
  # 以前只修剪不补，加一条新钉定等于永远不生效（状态文件里没这行，hosts 也就不会写）。
  hosts_pin_list | while read -r d ip; do
    [ -z "$d" ] && continue
    if ! awk -v d="$d" '$1 == d {found=1; exit} END {exit(found ? 0 : 1)}' "$STATE"; then
      echo "$d $ip" >> "$STATE"
      log_h "补进新钉定：$d $ip"
    fi
  done
}

# 原始 hosts 只备份一次；带我们标记的版本不能当原始版
hosts_base() {
  if [ -f "$BASE" ] && ! grep -q "$MB" "$BASE" 2>/dev/null; then return 0; fi
  if [ -f /system/etc/hosts ] && ! grep -q "$MB" /system/etc/hosts 2>/dev/null; then
    cat /system/etc/hosts > "$BASE"
    log_h "已备份原始 hosts（$(wc -l <"$BASE") 行）"
  elif [ ! -f "$BASE" ]; then
    printf '127.0.0.1 localhost\n::1 ip6-localhost\n' > "$BASE"
    log_h "系统 hosts 不可读，用默认两行做底"
  fi
}

# v1.5.1：不能用「/proc/mounts 里有没有 /system/etc/hosts」判断——本机 /system/etc/hosts
# 自己就是一个 f2fs 挂载点（/dev/block/dm-NN），这条永远在，判定永远为真。
# 改成比 inode：bind 挂载点上看到的文件 inode 和我们的 $WORK 相同，才算「我们挂上了」。
hosts_mounted() {
  [ -f "$WORK" ] || return 1
  a=$(stat -c '%d:%i' /system/etc/hosts 2>/dev/null)
  b=$(stat -c '%d:%i' "$WORK" 2>/dev/null)
  [ -n "$a" ] && [ -n "$b" ] && [ "$a" = "$b" ]
}

hosts_off() {
  if hosts_mounted; then
    umount /system/etc/hosts 2>/dev/null && log_h "hosts bind 已解除"
  fi
  rm -f "$WORK"
}

# v1.6.11：图片/资产类子域统一对齐到 avatars 的当前钉定。
# 起因：加速表把这 9 个域一起钉在 185.199.111.133，而 avatars 早换到 109.154；
# 111.133 恰好是大文件吞吐最差的一个（实测 282KB 要 12.5 秒），首页所有头像、camo 代理图
# 一起被拖慢。统一跟随 avatars 之后，avatars 的窗口失败率机制会顺带把这组一起搬家。
hosts_align_groups() {
  case "${ST_GROUP_ALIGN:-1}" in 0|off|no) return 0 ;; esac
  [ -f "$STATE_ACC" ] || return 1
  ip=$(awk '$1 == "avatars.githubusercontent.com" {print $2; exit}' "$STATE" 2>/dev/null)
  [ -z "$ip" ] && ip=$(awk '$1 == "avatars.githubusercontent.com" {print $2; exit}' "$STATE_ACC" 2>/dev/null)
  [ -z "$ip" ] && return 1
  # v1.6.11：对齐前先确认 avatars 这个 IP 还站得住。原来是无条件跟随，avatars 一死，
  # 11 个图片域被一起拖到同一个死 IP 上——比各钉各的还脆弱。这里只读状态、不联网：
  #   ① 在 加速表坏名单 / 池坏名单里 → 已知死，别跟
  #   ② avatars 在钉定窗口里最近几轮失败已达阈值 → 正在抖，等它换好再跟
  if align_blocked "$ip"; then
    log_h "图片组不对齐：avatars 当前 $ip 判为不可靠，11 个图片域保持各自原样"
    return 0
  fi
  awk -v ip="$ip" '
    $1 ~ /^(avatars[0-5]|camo|cloud|media|user-images|private-user-images)\.githubusercontent\.com$/ && $2 != ip { $2 = ip }
    NF >= 2 { print }' "$STATE_ACC" > "$STATE_ACC.t" 2>/dev/null || return 1
  if cmp -s "$STATE_ACC.t" "$STATE_ACC" 2>/dev/null; then
    rm -f "$STATE_ACC.t"
    return 0
  fi
  mv "$STATE_ACC.t" "$STATE_ACC" || return 1
  log_h "图片组已统一到 $ip（跟随 avatars）"
  return 0
}

# v1.6.11：对齐门禁。返回 0 = 这个 avatars IP 不可靠，不要跟。
align_blocked() { # ip
  _ab_ip=$1
  for _ab_f in "${GHACC_BAD:-/data/adb/ghsni/acc-bad}" "${POOL_BAD:-/data/adb/ghsni/pool-bad}"; do
    [ -f "$_ab_f" ] || continue
    if awk -v ip="$_ab_ip" 'NF >= 1 && $1 == ip { found = 1 } END { exit !found }' "$_ab_f" 2>/dev/null; then
      return 0
    fi
  done
  # v3.0.2：不再读 PINWIN 里 avatars 的窗口。avatars 已划入 C 组（static），
  # 失败只记录、不写窗口，旧窗口记录会永久滞留——曾经抖过一次，图片组就再也不对齐了。
  # 改为读 ghsni-static 里 avatars 最近一次的真实探测码（doverify 每轮写）：
  # 探得通才跟，最近一次不通就不跟。这是新鲜证据，不会像窗口那样永久卡住。
  _ab_s=${STATIC_STATE:-/data/adb/ghsni/static}
  if [ -f "$_ab_s" ]; then
    _ab_c=$(awk '$1 == "avatars.githubusercontent.com" { print $2; exit }' "$_ab_s" 2>/dev/null)
    case "$_ab_c" in
      ''|200|301|302|304) ;;   # 没记录或最近一次通 → 允许跟
      *) return 0 ;;           # 最近一次不通 → 别跟
    esac
  fi
  return 1
}

write_hosts() { # v3.2.0：加锁包装（已持锁则直接写，避免自锁）
  if [ "${PINLOCK_HELD:-0}" = "1" ]; then write_hosts_core; return $?; fi
  pin_lock || { log_h "取钉定锁失败，跳过写 hosts"; return 1; }
  write_hosts_core
  _wh_rc=$?
  pin_unlock
  return $_wh_rc
}

write_hosts_core() {
  # v1.4.5：不接管 hosts 时，动态规则也没有依据了，一并撤掉（原来是直接 return，规则会留在表里）
  if [ "$HOSTS_PIN" = "0" ]; then hosts_off; dyn_apply; return 0; fi
  state_init
  hosts_base
  # v3.4.7：模块只做 IPv4，状态文件里的 IPv6 钉定一律剔除（含历史遗留与外部写入）。
  # 应用拿到死 v6 会先等 Happy Eyeballs 超时才回落，表现为「GitHub 转圈」。
  for _sf in "$STATE" "$STATE_ACC"; do
    [ -f "$_sf" ] || continue
    awk '!/:/' "$_sf" > "$_sf.v4only.$$" 2>/dev/null && mv -f "$_sf.v4only.$$" "$_sf" 2>/dev/null
  done
  {
    cat "$BASE"
    echo "$MB"
    # 状态文件是「域名 IP」，hosts 语法要求「IP 域名」，这里换序
    # 先写本模块自己的钉定（优先命中），再写 GitHub 加速表补充段
    awk 'NF>=2 {print $2, $1}' "$STATE"
    # 加速表段里已经出现在自己钉定里的域名跳过，避免 hosts 里出现同一域名两条
    if [ -f "$STATE_ACC" ]; then
      awk 'NR==FNR && NF>=2 {own[$1]=1; next}
           NF>=2 && !($1 in own) {print $2, $1}' "$STATE" "$STATE_ACC"
    fi
    echo "$ME"
  } > "$WORK" 2>/dev/null || { log_h "写 $WORK 失败"; return 1; }
  chmod 644 "$WORK" 2>/dev/null
  # 关键修复（v1.4.0）：文件在 /data/adb 下，默认标签是 adb_data_file，普通进程
  # 无权限读取 → hosts 写得再对也不参与解析（实测：写 9.9.9.9 仍解析成 DNS 结果）。
  # 改成 system_file 后立即生效。
  command -v chcon >/dev/null 2>&1 && chcon u:object_r:system_file:s0 "$WORK" 2>/dev/null
  # v1.5.1：已经绑着这个文件时，内容在上面几行就「就地改好了」（同一个 inode），
  # bind 挂载点读到的是文件实时内容 → 不需要卸了再挂（旧写法那几毫秒会看到系统原始 hosts）。
  # v1.5.1：历史版本每次「卸一层再挂一层」，实际可能叠出多层 bind（都指向同一个 inode，
  # 卸掉任意一层都不改变内容）。这里先压成一层，再判断要不要重挂。
  while [ "$(grep -c ' /system/etc/hosts ' /proc/self/mountinfo 2>/dev/null)" -gt 1 ]; do
    a_i=$(stat -c '%d:%i' /system/etc/hosts 2>/dev/null)
    b_i=$(stat -c '%d:%i' "$WORK" 2>/dev/null)
    [ "$a_i" = "$b_i" ] || break
    umount /system/etc/hosts 2>/dev/null || break
  done
  if hosts_mounted; then
    # 挂载点上看到的就是 $WORK 这个文件（inode 相同）→ 上面的内容已经就地生效，不用重挂
    log_h "hosts 就地更新：$(wc -l <"$STATE") 条钉定$([ -f "$STATE_ACC" ] && echo " + $(wc -l <"$STATE_ACC") 条加速表")"
    dyn_apply
    return 0
  fi
  if mount 2>/dev/null | grep -q " /system/etc/hosts "; then umount /system/etc/hosts 2>/dev/null; fi
  if mount -o bind "$WORK" /system/etc/hosts 2>/dev/null; then
    log_h "hosts 已挂载：$(wc -l <"$STATE") 条钉定$([ -f "$STATE_ACC" ] && echo " + $(wc -l <"$STATE_ACC") 条加速表")"
  else
    log_h "hosts bind 挂载失败"
    return 1
  fi
  # v1.4.3：hosts 一变就有可能多出/少掉 GH_COVER 之外的 GitHub IP，规则跟着同步
  dyn_apply
}

# ---- 动态网段（v1.4.3）----
# 加速表里 release 附件（S3）、github.blog、pipelines.actions、fastly CDN 这些域名
# 的 IP 不在 GH_COVER 里，静态规则管不到，等于裸连，被阻断时表现为大附件下载失败/极慢。
# 这里把 hosts 里实际出现的 GitHub 域名 IP 补成 /32 规则，只增删自己加的那部分。
DYNSTATE=$DYN_STATE
DYN_WARN=/data/adb/ghsni/dynwarn

dyn_wanted() {
  [ -f "$WORK" ] || return 0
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
  ' /data/adb/ghsni/cidr "$WORK"
  rm -f /data/adb/ghsni/cidr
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
# v3.4.6：钉定在 GH_COVER 网段之外的 /32（如 151.101.16.133 这类 Fastly 共享边缘），
# 只做了 TCP 443 重定向、没堵 UDP/443，QUIC 会从这个 IP 裸奔出去，等于绕过模块。
# 这里把它们挑出来并入 QUIC 拦截名单。
# v3.5.1：GH_COVER 在 config.conf 里是**多行**字符串。直接 `awk -v list="$GH_COVER"` 会把
# 裸换行塞进 awk 的 -v 赋值，one-true-awk 直接报 “newline in string”，整段 awk 不执行、
# 输出空 → CIDR 归属判定恒为假。后果实测两处：① service.sh 清孤儿时把落在静态网段里的
# 钉定 /32 全当孤儿删掉（静态条数从 15 掉到 14 甚至更低）；② quic_pin_ips 把每个 /32 都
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
  # 单独 source 本文件（dns-sync.sh）时没有该函数，退回旧实现。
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
  # 本条分支是本文件被单独 source（gh520/rotate/sentinel/dns-sync 都只 source 本文件）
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
# v3.2.8：直连放行名单。内容域钉定的 IP 若「直连通、代理不通」，这里记一份，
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
  # 而 _dt 正是 rotate.sh 里「最快直连耗时」的变量名——本函数把临时文件路径写进 _dt 后，
  # 调用方的耗时比较就变成「比路径名」，实测日志打出「直连可用 /data/adb/ghsni/direct.18007s」，
  # 选优退化成永远取第一个候选。变量名隔离后这种跨函数污染不会再发生。
  dd_ip=$1; dd_d=$2; dd_fd=$3
  [ -z "$dd_ip" ] || [ -z "$dd_d" ] && return 1
  dd_now=$(date +%s)
  # v3.0.9：缓存只能省探测，不能替探测下结论。旧实现命中缓存就 DYND_CODE=${DYND_CODE:-200}，
  # 于是钉定校验把已经死掉的 IP 报成 200@0s（实测 185.199.109.133 全灭，日志仍全绿）。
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
  # 「直连可用 0.47s」并被钉进 hosts —— *.github.com 通配证书能过握手，Pages 又不认这个
  # Host，用户侧 api 全 404，而看门狗一直以为它是好的。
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
  # v3.1.0：临时文件按进程号隔离。doreprobe / 哨兵会并发调本函数（默认 6 路），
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

dyn_apply() { # v3.2.0：加锁包装，与钉定表用同一把锁串行化
  if [ "${PINLOCK_HELD:-0}" = "1" ]; then _dyn_apply_core; return $?; fi
  pin_lock || { log_h "取钉定锁失败，跳过动态网段同步"; return 1; }
  _dyn_apply_core
  _da_rc=$?
  pin_unlock
  return $_da_rc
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
  if [ "${ST_DIRECT_FIRST:-1}" = "1" ] && [ -f "$STATE" ]; then
    _eff=""
    : > "$DYN_DIRECT_SET.new"
    for _ip in $want; do
      _dn=""
      for _dd in raw.githubusercontent.com avatars.githubusercontent.com objects.githubusercontent.com media.githubusercontent.com release-assets.githubusercontent.com github.com api.github.com codeload.github.com uploads.github.com api.githubcopilot.com; do
        awk -v ip="$_ip" -v d="$_dd" '$1 == d && $2 == ip {f=1} END{exit !f}' "$STATE" 2>/dev/null && { _dn="$_dd"; break; }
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
        # 实测 L03 raw：钉定 IP 直连 200，代理侧 5s 超时。这里给它们插一条带标记的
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
# 状态文件是 key=value 的纯文本，rotate.sh 与 sentinel.sh 共用：
#   cache_ok=<epoch>        最近一次「钉定全部可用」的探测时间，10 分钟内不再重复探测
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

# v1.4.7：把几个域分散到不同 IP（第一个参数是首选，其余按顺序补）。
# 原来三个域全指向同一个 IP，那个 IP 一抽风，raw/头像/对象三条一起断。
# v1.5.7：从「按顺序轮」改成「尽量不撞」——先挑没人占的 IP；IP 不够用时（本机实测常年只有
# 2 个可用 185.199），把重复压在 avatars / objects 上，raw 保持独占。raw 是哨兵探测和模块
# 下载的落点，跟别的域压在一起等于让它替别人先被打死。固定域（PIN_FIXED_DOMAINS）占掉的
# IP 也算「已占」，不再重复分给别的域。
hosts_set_spread() { # ip1 [ip2 ...]    v3.2.0：整表重排也进同一把锁
  pin_lock || { log_h "取钉定锁失败，放弃分散"; return 1; }
  _hss_core "$@"
  _hss_rc=$?
  pin_unlock
  return $_hss_rc
}

_hss_core() {
  [ -z "$1" ] && return 1
  # v2.2.7：分散候选只许 GitHub 内容段（185.199.*）。实测把 api 的 20.205.243.168 当"可用节点"
  # 铺给 objects，objects 直接 000 全断（该 IP 只服 api）；主站 20.233.x / 140.82.x 同理。
  # Fastly 段由 pin_fastly 单独管，不从这里走。
  _sp=""
  for _c in "$@"; do
    case "$_c" in 185.199.*) _sp="$_sp $_c" ;; esac
  done
  [ -z "$_sp" ] && return 1
  set -- $_sp
  state_init
  n=$#
  : > "$STATE.new"
  raw_ip=""; rawdone=0
  # 调用方自己写 raw 时（rotate 的 Fastly 分支：先分散、再 hosts_set_one raw），
  # 这里不给 raw 预占 IP，否则那个 IP 会空置、avatars/objects 又挤到同一个 IP 上。
  # raw 那一行保留原值，由调用方随后改写。
  if [ "${SPREAD_SKIP_RAW:-0}" = "1" ]; then
    if awk '$1 == "raw.githubusercontent.com" {found=1} END {exit(found ? 0 : 1)}' "$STATE"; then
      echo "raw.githubusercontent.com $(pr_get_fixed raw.githubusercontent.com)" >> "$STATE.new"
    fi
    rawdone=1
  fi
  # raw 若不在固定名单里，先给它占首选 IP（不管它在 STATE 里排第几；
  # 实测状态文件里 raw 排在最后，按顺序分会让 avatars/objects 先把好 IP 占掉）
  raw_fixed=0
  for f in $PIN_FIXED_DOMAINS; do
    [ "$f" = "raw.githubusercontent.com" ] && raw_fixed=1
  done
  # 固定域场景：raw 的原钉要提前记下来，否则它排在最后，前面的域会把同一个 IP 又占一次
  [ "$raw_fixed" = "1" ] && raw_ip=$(pr_get_fixed raw.githubusercontent.com)
  if [ "$rawdone" = "0" ] && [ "$raw_fixed" = "0" ]; then
    if awk '$1 == "raw.githubusercontent.com" {found=1} END {exit(found ? 0 : 1)}' "$STATE"; then
      echo "raw.githubusercontent.com $1" >> "$STATE.new"
      raw_ip="$1"; rawdone=1
    fi
  fi
  while read -r d _; do
    [ -z "$d" ] && continue
    [ "$d" = "raw.githubusercontent.com" ] && [ "$rawdone" = "1" ] && continue
    # v1.5.13：release-assets 只该钉 Fastly（185.199 对它的附件路径会被限速，实测下载直接 reset），
    # 所以它不参与 185.199 的三域分散，保留原钉；原钉不存在时用 Fastly 首选地址兜底。
    if [ "$d" = "release-assets.githubusercontent.com" ]; then
      cur=$(awk -v d="$d" '$1 == d {print $2; exit}' "$STATE" 2>/dev/null)
      echo "$d ${cur:-151.101.48.133}" >> "$STATE.new"
      continue
    fi
    # v1.7.2：api 保留自己的钉定，不参与 185.199 的分散（那段对 api 返 404）
    if [ "$d" = "api.github.com" ]; then
      cur=$(awk -v d="$d" '$1 == d {print $2; exit}' "$STATE" 2>/dev/null)
      [ -z "$cur" ] && cur=${API_CANDS%% *}
      echo "$d $cur" >> "$STATE.new"
      continue
    fi
    fixed=0
    for f in $PIN_FIXED_DOMAINS; do
      [ "$d" = "$f" ] && fixed=1
    done
    if [ "$fixed" = "1" ]; then
      ip=$(pr_get_fixed "$d")
      echo "$d $ip" >> "$STATE.new"
      [ "$d" = "raw.githubusercontent.com" ] && raw_ip="$ip"
      continue
    fi
    # 在候选里挑「当前占用最少」的一个；并列时优先挑不是 raw 那个 IP
    minc=999; pick=""; picknr=""
    j=0
    while [ "$j" -lt "$n" ]; do
      j=$((j + 1))
      eval "cand=\${$j}"
      c=$(awk -v ip="$cand" '$2 == ip {n++} END {print n+0}' "$STATE.new" 2>/dev/null)
      [ -z "$c" ] && c=0
      # raw 的 IP 当「已被预留」，就算它还没写进新表也不给别的域用
      if [ -n "$raw_ip" ] && [ "$cand" = "$raw_ip" ] && [ "$d" != "raw.githubusercontent.com" ]; then
        c=$((c + 1))
      fi
      if [ "$c" -lt "$minc" ]; then
        minc=$c; pick="$cand"
        if [ "$cand" = "$raw_ip" ]; then picknr=""; else picknr="$cand"; fi
      elif [ "$c" -eq "$minc" ] && [ -n "$raw_ip" ] && [ "$cand" != "$raw_ip" ] && [ -z "$picknr" ]; then
        picknr="$cand"
      fi
    done
    [ -n "$picknr" ] && pick="$picknr"
    echo "$d $pick" >> "$STATE.new"
    [ "$d" = "raw.githubusercontent.com" ] && raw_ip="$pick"
  done < "$STATE"
  mv "$STATE.new" "$STATE"
  write_hosts
}

# 读某个固定域名当前钉的 IP（不存在就返回空）
pr_get_fixed() {
  awk -v d="$1" '$1 == d {print $2; exit}' "$STATE" 2>/dev/null
}

# 单条改写（不动其他域名）
# 窗口失败率按域记在 PINWIN 文件里（rotate.sh 写）。清窗口必须跟「换 IP」绑死，
# 而换 IP 只走 hosts_set_one，所以清动作放这里——任何换 IP 路径都绕不过去，不靠调用方记得。
pinwin_clear() { # 域名
  _pw=${PINWIN:-/data/adb/ghsni/pinwin}
  [ -f "$_pw" ] || return 0
  awk -v d="$1" '$1 != d {print}' "$_pw" > "$_pw.t" 2>/dev/null && mv "$_pw.t" "$_pw"
}

hosts_set_one() { # 域名 ip
  [ -n "$1" ] && [ -n "$2" ] || return 1
  # v3.2.0：唯一写入口 + 事务。取锁后读旧值、整表改写、写 hosts 全在一次锁内完成，
  # 并发写者只能排队，不会互相用旧快照覆盖。
  pin_lock || { log_h "取钉定锁失败，放弃改写 $1"; return 1; }
  state_init
  _pso_old=$(pin_get "$1")
  awk -v d="$1" '$1 != d' "$STATE" > "$STATE.new.$$"
  echo "$1 $2" >> "$STATE.new.$$"
  mv "$STATE.new.$$" "$STATE"
  write_hosts
  pinwin_clear "$1"
  # v3.2.4：留痕必须在锁内。原来放在释放锁之后，两个写者并发 tail+append 会丢记录；
  # 这也是「pinlog 里看不到某次切换」的原因。
  [ "$_pso_old" = "$2" ] || pin_log "$1" "$_pso_old" "$2"
  rm -rf "$PINS_LOCK" 2>/dev/null
  PINLOCK_HELD=0
  return 0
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

# 兼容既有调用点（哨兵/服务里的 log_rotate 都并到同一实现）
log_rotate() { pb_log_cap; }

