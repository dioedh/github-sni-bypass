# 权限根因：本文件会 mkdir 建目录，显式定 umask，不靠调用方默认值（adb/su 侧常见 000）
umask 022
#!/system/bin/sh
# lib/ratelimit.sh —— 目标级令牌桶（模块内唯一实现）
#
# 判据：执行者约束.md §16 —— 「连打」只指同一 host / 同一 IP 的短窗口重复请求；
# 对多个不同目标各发一次不算连打，只受带宽保护值约束。
#
# 用法：
#   . "$MODDIR/lib/ratelimit.sh"
#   rl_allow <host> <ip>   # 0 放行并记账；1 拒绝（调用方必须跳过，不得据此判死）
#   rl_gc                  # 删 7 天未更新的记账文件（由 service.sh 每次启动调一次）
#
# 窗口：同目标 2 秒内不重复（RL_GAP）；同一目标每分钟最多 4 次（RL_CAP）。
# 存储：$RL_DIR（默认 $STATE_DIR/ratelimit），每目标一个文件，
#       三字段 "last_epoch minute_bucket count"。
RL_GAP=${RL_GAP:-2}
RL_CAP=${RL_CAP:-4}
RL_DIR=${RL_DIR:-${STATE_DIR:-/data/adb/module}/ratelimit}

rl_key() { printf '%s_%s' "$1" "$2" | tr './: ' '____'; }

rl_allow() { # host ip -> 0 放行 / 1 拒绝
  _rl_h=$1; _rl_i=$2
  [ -n "$_rl_h" ] && [ -n "$_rl_i" ] || return 1
  mkdir -p "$RL_DIR" 2>/dev/null
  _rl_f="$RL_DIR/$(rl_key "$_rl_h" "$_rl_i")"
  _rl_now=$(date +%s 2>/dev/null || echo 0)
  case "$_rl_now" in ''|*[!0-9]*) return 0 ;; esac
  _rl_min=$((_rl_now / 60))
  _rl_last=0; _rl_mb=0; _rl_n=0
  if [ -f "$_rl_f" ]; then
    set -- $(cat "$_rl_f" 2>/dev/null)
    _rl_last=${1:-0}; _rl_mb=${2:-0}; _rl_n=${3:-0}
  fi
  case "$_rl_last" in ''|*[!0-9]*) _rl_last=0 ;; esac
  case "$_rl_mb"   in ''|*[!0-9]*) _rl_mb=0   ;; esac
  case "$_rl_n"    in ''|*[!0-9]*) _rl_n=0    ;; esac
  [ $((_rl_now - _rl_last)) -lt "$RL_GAP" ] && return 1
  [ "$_rl_mb" = "$_rl_min" ] && [ "$_rl_n" -ge "$RL_CAP" ] && return 1
  if [ "$_rl_mb" = "$_rl_min" ]; then _rl_n=$((_rl_n + 1)); else _rl_n=1; fi
  printf '%s %s %s\n' "$_rl_now" "$_rl_min" "$_rl_n" > "$_rl_f.tmp" 2>/dev/null \
    && mv -f "$_rl_f.tmp" "$_rl_f" 2>/dev/null
  return 0
}

rl_gc() { find "$RL_DIR" -type f -mmin +10080 -delete 2>/dev/null; return 0; }