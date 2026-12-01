#!/system/bin/sh
# DNS 钉定：只走 /system/etc/hosts（v1.3.4）
#
# 不依赖 AdGuardHome，也不依赖任何其他模块：把钉定写进 /data/adb/ghsni-hosts，
# 再用 mount -o bind 覆盖 /system/etc/hosts。Android 的 resolver 先读 hosts，
# DNS 那一层就没机会把域名解析到死节点。
#
# 运行时改节点（rotate.sh auto / set）不会改 config.conf，而是改这个状态文件：
#   /data/adb/ghsni-pins        每行 "域名 IP"，是实际生效的钉定表
# init 时若没有这个文件，就从 config.conf 的 PIN_LIST 生成。

# 状态文件路径（v2.1.7 集中定义）：以前 6 个脚本各写一份 /data/adb/ghsni-*，
# 改一次名要全局搜；现在只在这里定义，其余脚本引用。
# 独立入口（action.sh / clean.sh / uninstall.sh）不加载本文件，仍自带字面量——
# 卸载时模块文件可能已被删，不能依赖这里。
GHSD=${GHSD:-/data/adb}
BASE=${BASE:-$GHSD/ghsni-hosts-base}
WORK=${WORK:-$GHSD/ghsni-hosts}
STATE=${STATE:-$GHSD/ghsni-pins}
STATE_ACC=${STATE_ACC:-$GHSD/ghsni-acc}
ACC_SRC=${ACC_SRC:-$GHSD/ghsni-acc-src}
ACC_STAMP=${ACC_STAMP:-$GHSD/ghsni-acc-stamp}
ACC_BAD=${ACC_BAD:-$GHSD/ghsni-acc-bad}
PINWIN=${PINWIN:-$GHSD/ghsni-pinwin}
GH_WIN=${GH_WIN:-$GHSD/ghsni-gh-win}
POOL=${POOL:-$GHSD/ghsni-pool}
POOL_BAD=${POOL_BAD:-$GHSD/ghsni-pool-bad}
POOL_IDX=${POOL_IDX:-$GHSD/ghsni-pool-idx}
POOL_SCORE=${POOL_SCORE:-$GHSD/ghsni-pool-score}
PROBE_STATE=${PROBE_STATE:-$GHSD/ghsni-probe}
DYN_STATE=${DYN_STATE:-$GHSD/ghsni-dyn}
DISC_AT=${DISC_AT:-$GHSD/ghsni-disc-at}
LOG=${LOG:-$GHSD/ghsni.log}
# v2.1.6：加速表状态文件统一改名（旧 ghsni-pins-520 / ghsni-520-* → ghsni-acc*）。
# 只在新名不存在时迁一次，避免升级后表丢空、要多跑一轮 2 分钟的全量校验。
if [ -f /data/adb/ghsni-pins-520 ] && [ ! -f "$STATE_ACC" ]; then
  mv -f /data/adb/ghsni-pins-520 "$STATE_ACC" 2>/dev/null
fi
for _mig in bad src stamp; do
  if [ -f "/data/adb/ghsni-520-$_mig" ] && [ ! -f "/data/adb/ghsni-acc-$_mig" ]; then
    mv -f "/data/adb/ghsni-520-$_mig" "/data/adb/ghsni-acc-$_mig" 2>/dev/null
  fi
done
unset _mig
MB="# >>> ghsni pin >>>"
ME="# <<< ghsni pin <<<"

log_h() { echo "$(date '+%F %T') [dns] $*"; }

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

state_init() {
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
  # v2.2.4（缺陷修复）：修剪白名单以前只取 PIN_LIST（5 个 IPv4 域），PIN_LIST6 里的域
  # 不在白名单，v6_guard 切到 IPv6 后写进 STATE 的那一行，下一次 state_init 就被当遗留项删掉，
  # 表现为「日志显示切换成功、pins 查不到、hosts 仍是旧 IPv4」。这里把 PIN_LIST6 的域名并入白名单。
  if [ -n "$PIN_LIST6" ]; then
    printf '%s\n' "$PIN_LIST6" | while IFS= read -r _l6; do
      _d6=${_l6%%=*}
      [ -z "$_d6" ] && continue
      [ "$_d6" = "$_l6" ] && continue
      echo "$_d6"
    done >> "$STATE.allowed"
  fi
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
  # v2.2.3：avatars 处于 IPv6 备用通道时不做对齐。那 11 个图片域没有 AAAA，
  # 把 IPv6 地址铺给它们等于全部解析到走不通的路径；等 avatars 切回 IPv4 再对齐。
  case "$ip" in *:*) log_h "图片组不对齐：avatars 当前 $ip 是 IPv6，IPv4 图片域保持原样"; return 0 ;; esac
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
  for _ab_f in "${GHACC_BAD:-/data/adb/ghsni-acc-bad}" "${POOL_BAD:-/data/adb/ghsni-pool-bad}"; do
    [ -f "$_ab_f" ] || continue
    if awk -v ip="$_ab_ip" 'NF >= 1 && $1 == ip { found = 1 } END { exit !found }' "$_ab_f" 2>/dev/null; then
      return 0
    fi
  done
  _ab_pw=${PINWIN:-/data/adb/ghsni-pinwin}
  if [ -f "$_ab_pw" ]; then
    _ab_w=$(awk '$1 == "avatars.githubusercontent.com" { print $2; exit }' "$_ab_pw" 2>/dev/null)
    if [ -n "$_ab_w" ]; then
      _ab_n=$(printf '%s' "$_ab_w" | tail -c "${ST_PIN_WIN_FAIL:-3}" | tr -cd '0' | wc -c | tr -d ' ')
      [ "${_ab_n:-0}" -ge "${ST_PIN_WIN_FAIL:-3}" ] 2>/dev/null && return 0
    fi
  fi
  return 1
}

write_hosts() {
  # v1.4.5：不接管 hosts 时，动态规则也没有依据了，一并撤掉（原来是直接 return，规则会留在表里）
  if [ "$HOSTS_PIN" = "0" ]; then hosts_off; dyn_apply; return 0; fi
  state_init
  hosts_base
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
  # v1.4.3：hosts 一变就有可能多出/少掉 GH_CIDRS 之外的 GitHub IP，规则跟着同步
  dyn_apply
}

# ---- 动态网段（v1.4.3）----
# 加速表里 release 附件（S3）、github.blog、pipelines.actions、fastly CDN 这些域名
# 的 IP 不在 GH_CIDRS 里，静态规则管不到，等于裸连，被阻断时表现为大附件下载失败/极慢。
# 这里把 hosts 里实际出现的 GitHub 域名 IP 补成 /32 规则，只增删自己加的那部分。
DYNSTATE=$DYN_STATE
DYN_WARN=/data/local/tmp/.ghsni-dynwarn

dyn_wanted() {
  [ -f "$WORK" ] || return 0
  printf '%s\n' ${GH_CIDRS:-} > /data/local/tmp/.ghsni-cidr || return 0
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
  ' /data/local/tmp/.ghsni-cidr "$WORK"
  rm -f /data/local/tmp/.ghsni-cidr
}

# 把已加的动态规则全部撤掉（开关关掉、hosts 关掉、模块卸载时都要用）
dyn_purge() {
  port=${CIPORT:-1081}
  n=0
  if [ -f "$DYNSTATE" ]; then
    for ip in $(cat "$DYNSTATE" 2>/dev/null); do
      while iptables -t nat -D OUTPUT -p tcp -d "$ip" --dport 443 -j REDIRECT --to-ports "$port" 2>/dev/null; do
        n=$((n + 1))
      done
    done
  fi
  rm -f "$DYNSTATE" "$DYNSTATE.new" "$DYN_WARN"
  [ "$n" -gt 0 ] && log_h "动态网段：已清掉 $n 条动态 /32 规则（开关关闭）"
  return 0
}

# 与 hosts 同步增量补规则；-C 判重所以可重复调用
dyn_apply() {
  # v1.4.5：关掉开关要顺手把已经加进去的规则撤掉，不能只是「以后不再加」
  if [ "${DYN_RULES:-1}" != "1" ]; then dyn_purge; return 0; fi
  port=${CIPORT:-1081}
  # v1.4.4：want 必须是空格分隔，否则下面 case 里的 " ip " 匹配不到换行边界，
  # 每条都被判成「不在新集合里」，结果是每轮 tick 把 9 条规则全删再全补。
  want=" $(dyn_wanted | tr '\n' ' ') "
  # v1.4.5：超出 DYN_MAX 被截断时要出声，不能静默丢
  if [ -s "$DYN_WARN" ]; then
    log_h "动态网段：表里共有 $(head -n 1 "$DYN_WARN") 个不在 GH_CIDRS 的 GitHub IP，超过上限 ${DYN_MAX:-24}，多出的未加规则"
    rm -f "$DYN_WARN"
  fi
  if [ -f "$DYNSTATE" ]; then
    for ip in $(cat "$DYNSTATE" 2>/dev/null); do
      case " $want " in
        *" $ip "*) ;;
        *) while iptables -t nat -D OUTPUT -p tcp -d "$ip" --dport 443 -j REDIRECT --to-ports "$port" 2>/dev/null; do :; done ;;
      esac
    done
  fi
  : > "$DYNSTATE.new"
  added=0
  for ip in $want; do
    echo "$ip" >> "$DYNSTATE.new"
    if ! iptables -t nat -C OUTPUT -p tcp -d "$ip" --dport 443 -j REDIRECT --to-ports "$port" 2>/dev/null; then
      iptables -t nat -I OUTPUT 2 -p tcp -d "$ip" --dport 443 -j REDIRECT --to-ports "$port" 2>/dev/null && added=$((added + 1))
    fi
  done
  mv -f "$DYNSTATE.new" "$DYNSTATE" 2>/dev/null
  [ "$added" -gt 0 ] && log_h "动态网段：新增 $added 条 /32 规则（不在 GH_CIDRS 里的 GitHub IP）"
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
hosts_set_spread() { # ip1 [ip2 ...]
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
  # v2.2.7：raw 已钉 IPv6 时整行原样保留——分散是 IPv4 的活，不得把 IPv6 钉定冲成 IPv4
  if [ "$rawdone" = "0" ]; then
    _r6=$(awk '$1 == "raw.githubusercontent.com" {print $2; exit}' "$STATE" 2>/dev/null)
    case "$_r6" in
      *:*) echo "raw.githubusercontent.com $_r6" >> "$STATE.new"; rawdone=1 ;;
    esac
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
    # v2.2.7：已钉 IPv6 的域保持原钉，不参与 IPv4 分散（否则热加载/换节点会把 IPv6 通道冲掉）
    _c6=$(awk -v d="$d" '$1 == d {print $2; exit}' "$STATE" 2>/dev/null)
    case "$_c6" in
      *:*) echo "$d $_c6" >> "$STATE.new"; continue ;;
    esac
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
  _pw=${PINWIN:-/data/adb/ghsni-pinwin}
  [ -f "$_pw" ] || return 0
  awk -v d="$1" '$1 != d {print}' "$_pw" > "$_pw.t" 2>/dev/null && mv "$_pw.t" "$_pw"
}

hosts_set_one() { # 域名 ip
  [ -z "$1" ] || [ -z "$2" ] && return 1
  state_init
  awk -v d="$1" '$1 != d' "$STATE" > "$STATE.new"
  echo "$1 $2" >> "$STATE.new"
  mv "$STATE.new" "$STATE"
  write_hosts
  pinwin_clear "$1"
}

# ---- 日志轮转（v1.4.5，v1.6.1 改为轮转保留一份）----
# 哨兵每小时一轮、每 15 分钟一个 tick，日志只增不减。以前超过上限直接截到最近 400 行，
# 限速窗口出问题时上一轮证据已经没了；现在改成把整份日志转成 ghsni.log.1（只保留一份），
# 再开新文件继续写，排查时能回看上一整份。
LOGF=$LOG
log_rotate() {
  [ -f "$LOGF" ] || return 0
  sz=$(wc -c < "$LOGF" 2>/dev/null) || return 0
  max=${LOG_MAX:-204800}
  [ "$sz" -le "$max" ] 2>/dev/null && return 0
  if mv -f "$LOGF" "$LOGF.1" 2>/dev/null; then
    echo "$(date '+%F %T') [log] 上一份日志超过 $max 字节，已轮转为 ghsni.log.1（只留最近两份，旧的不再备份）" >> "$LOGF"
  else
    # 轮转失败（比如只读或占用）就退回原来的截断，保证日志不会无限长
    tail -n 400 "$LOGF" > "$LOGF.t" 2>/dev/null && mv "$LOGF.t" "$LOGF"
    echo "$(date '+%F %T') [log] 日志超过 $max 字节 且轮转失败，已截断到最近 400 行" >> "$LOGF"
  fi
  return 0
}
