#!/system/bin/sh
# lib/line.sh —— 线路级不可达台账
#
# 设计语义：一个域连续 LINE_FAIL_MAX 轮重选都挑不出可用候选，问题就不在「IP 选错」，
# 而是这一整段地址被线路封死（TCP 都到不了对端）。此时继续重选只会在死 IP 之间空转：
# 实测 raw 20 分钟切 6 次，每次都要打一轮候选，收益为零。
# 所以台账生效后停手：撤掉该域钉定交回 DNS，并在 LINE_TTL 秒内不再触发重选。
#
# 与坏名单的区别：坏名单是「这个 IP 不行，换下一个」；台账是「这段路不行，别再换了」。

LINE_DB=${LINE_DB:-/data/adb/ghsni/linedead}
LINE_FAIL_MAX=${LINE_FAIL_MAX:-3}
LINE_TTL=${LINE_TTL:-3600}

line_left() { # 域名 -> 剩余秒数（无记录输出 0）
  _lu=$(awk -v d="$1" '$1 == d {print $2; exit}' "$LINE_DB" 2>/dev/null)
  [ -z "$_lu" ] && { echo 0; return 0; }
  _ll=$(( _lu - $(date +%s) ))
  [ "$_ll" -lt 0 ] && _ll=0
  echo "$_ll"
}

line_fail_file() { echo "/data/adb/ghsni/lfail.$1"; }

line_ok() { # 域名：挑到可用候选，失败计数与台账一起清零
  rm -f "$(line_fail_file "$1")"
  [ -f "$LINE_DB" ] || return 0
  grep -v -- "^$1 " "$LINE_DB" > "$LINE_DB.new" 2>/dev/null
  mv -f "$LINE_DB.new" "$LINE_DB"
}

line_hit() { # 域名：记一次「候选全不可达」，达到阈值则台账生效并返回 0
  _lf=$(line_fail_file "$1")
  _ln_c=$(cat "$_lf" 2>/dev/null)
  case "$_ln_c" in ''|*[!0-9]*) _ln_c=0 ;; esac
  _ln_c=$(( _ln_c + 1 ))
  echo "$_ln_c" > "$_lf"
  [ "$_ln_c" -lt "$LINE_FAIL_MAX" ] && return 1
  rm -f "$_lf"
  _lu_end=$(( $(date +%s) + LINE_TTL ))
  { grep -v -- "^$1 " "$LINE_DB" 2>/dev/null; echo "$1 $_lu_end"; } > "$LINE_DB.new"
  mv -f "$LINE_DB.new" "$LINE_DB"
  return 0
}

line_prune() { # 清掉到期条目
  [ -f "$LINE_DB" ] || return 0
  awk -v n="$(date +%s)" '$2 > n' "$LINE_DB" > "$LINE_DB.new" 2>/dev/null
  mv -f "$LINE_DB.new" "$LINE_DB"
}