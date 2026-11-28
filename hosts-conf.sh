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

BASE=/data/adb/ghsni-hosts-base
WORK=/data/adb/ghsni-hosts
STATE=/data/adb/ghsni-pins
STATE520=/data/adb/ghsni-pins-520
MB="# >>> ghsni pin >>>"
ME="# <<< ghsni pin <<<"

log_h() { echo "$(date '+%F %T') [dns] $*" ; }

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
  # 老版本遗留的域名（从 PIN_LIST 里删掉的，比如 github.com 改由自动表管）
  # 从状态文件里清掉，否则会一直压着自动表给的值
  hosts_pin_list > "$STATE.allowed"
  awk 'NR == FNR {allow[$1] = 1; next}
       ($1 != "" && ($1 in allow))' "$STATE.allowed" "$STATE" > "$STATE.prune"
  rm -f "$STATE.allowed"
  if [ -f "$STATE.prune" ] && ! cmp -s "$STATE" "$STATE.prune"; then
    mv "$STATE.prune" "$STATE"
    log_h "钉定状态文件已按最新 PIN_LIST 修剪"
  fi
  rm -f "$STATE.prune"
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

hosts_mounted() { mount 2>/dev/null | grep -q " /system/etc/hosts "; }

hosts_off() {
  if hosts_mounted; then
    umount /system/etc/hosts 2>/dev/null && log_h "hosts bind 已解除"
  fi
  rm -f "$WORK"
}

write_hosts() {
  if [ "$HOSTS_PIN" = "0" ]; then hosts_off; return 0; fi
  state_init
  hosts_base
  {
    cat "$BASE"
    echo "$MB"
    # 状态文件是「域名 IP」，hosts 语法要求「IP 域名」，这里换序
    # 先写本模块自己的钉定（优先命中），再写 GitHub520 补充段
    awk 'NF>=2 {print $2, $1}' "$STATE"
    # 520 段里已经出现在自己钉定里的域名跳过，避免 hosts 里出现同一域名两条
    if [ -f "$STATE520" ]; then
      awk 'NR==FNR && NF>=2 {own[$1]=1; next}
           NF>=2 && !($1 in own) {print $2, $1}' "$STATE" "$STATE520"
    fi
    echo "$ME"
  } > "$WORK" 2>/dev/null || { log_h "写 $WORK 失败"; return 1; }
  chmod 644 "$WORK" 2>/dev/null
  # 关键修复（v1.4.0）：文件在 /data/adb 下，默认标签是 adb_data_file，普通进程
  # 无权限读取 → hosts 写得再对也不参与解析（实测：写 9.9.9.9 仍解析成 DNS 结果）。
  # 改成 system_file 后立即生效。
  command -v chcon >/dev/null 2>&1 && chcon u:object_r:system_file:s0 "$WORK" 2>/dev/null
  # 先卸再挂，避免 bind 叠 bind
  if hosts_mounted; then umount /system/etc/hosts 2>/dev/null; fi
  if mount -o bind "$WORK" /system/etc/hosts 2>/dev/null; then
    log_h "hosts 已挂载：$(wc -l <"$STATE") 条钉定$([ -f "$STATE520" ] && echo " + $(wc -l <"$STATE520") 条 520")"
  else
    log_h "hosts bind 挂载失败"
    return 1
  fi
}

# ---- 探测节流 / 结果缓存 / 限速冷却（v1.3.7）----
# 状态文件是 key=value 的纯文本，rotate.sh 与 sentinel.sh 共用：
#   cache_ok=<epoch>        最近一次「钉定全部可用」的探测时间，10 分钟内不再重复探测
#   cooldown_until=<epoch>  疑似被链路限速的冷却截止时间，期间不探测、不换节点
PSTATE=/data/adb/ghsni-probe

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

# 距上次「全部可用」结论的秒数；没有记录时输出空
pr_cache_age() {
  e=$(pr_get cache_ok); now=$(date +%s)
  [ -z "$e" ] && return 0
  echo $((now - e))
}

# 全部域名指向同一个 IP（换节点用）；PIN_FIXED_DOMAINS 里的主域保持自己的 IP 不动
hosts_set_all() { # ip
  [ -z "$1" ] && return 1
  state_init
  : > "$STATE.new"
  while read -r d _; do
    [ -z "$d" ] && continue
    fixed=0
    for f in $PIN_FIXED_DOMAINS; do
      [ "$d" = "$f" ] && fixed=1
    done
    if [ "$fixed" = "1" ]; then
      echo "$d $(pr_get_fixed "$d")" >> "$STATE.new"
    else
      echo "$d $1" >> "$STATE.new"
    fi
  done < "$STATE"
  mv "$STATE.new" "$STATE"
  write_hosts
}

# 读某个固定域名当前钉的 IP（不存在就返回空）
pr_get_fixed() {
  awk -v d="$1" '$1 == d {print $2; exit}' "$STATE" 2>/dev/null
}

# 单条改写（不动其他域名）
hosts_set_one() { # 域名 ip
  [ -z "$1" ] || [ -z "$2" ] && return 1
  state_init
  awk -v d="$1" '$1 != d' "$STATE" > "$STATE.new"
  echo "$1 $2" >> "$STATE.new"
  mv "$STATE.new" "$STATE"
  write_hosts
}
