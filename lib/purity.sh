#!/system/bin/sh
# 上游纯净度门（两层机制的共享判定/清洗层）
#
# 第一层「根源避免」：候选 IP 在进 hint-all / seed 之前必须归属命中权威纯净段集；
#   不在精确公告段内的 DoH 投毒值直接丢弃，不喂给 ghrp。粗前缀只作第一层粗筛，
#   精确归属由本层 ip_pure 做 CIDR 判定。
# 第二层「定时检测」：purity_reconcile 由哨兵周期调用，巡检 hint-all / seed /
#   meta.cidrs，把脱离纯净集的残留 IP 与回环段剔除，并重算可信前缀白名单。
#
# 纯净集 = meta 权威段（GH_COVER / GH_V6_COVER）∪ 固定基线。meta 段刷新失败
# 为空时退回基线粗前缀（旧行为），避免误杀真后端。
#
# 本文件只被 env.sh 作为库 source，不作为独立入口。

GHSD=${GHSD:-${STATE_DIR:-/data/adb/github-sni-bypass}}
PU_HINT_ALL=${HINT_ALL:-$GHSD/hint-all}
PU_SEED=${SEED_FILE:-$GHSD/seed}
PU_META=${META_CIDRS:-$GHSD/meta.cidrs}
PU_LOG=${LOG:-$GHSD/log}

_pu_log() { [ -w "$(dirname "$PU_LOG")" 2>/dev/null ] || return 0; echo "$(date '+%F %T') [purity] $*" >> "$PU_LOG"; }

# ---- 纯净段集 ----

# v4 纯净 CIDR 列表：固定基线（与 GH_TRUST 粗族同口径）∪ 运行时 meta 公告段。
# 基线必须覆盖粗族整族，否则第二层精确门会比第一层粗门更严，把过了粗门的
# 合法 Azure 后端 / Fastly 边缘误判不纯、剔出上游池。
purity_v4_segs() {
  echo "20.0.0.0/8"
  echo "140.82.0.0/16"
  echo "143.55.0.0/16"
  echo "192.30.0.0/16"
  echo "185.199.0.0/16"
  echo "151.101.0.0/16"
  [ -n "${GH_COVER:-}" ] && printf '%s' "$GH_COVER" | tr ', ' '\n' | grep .
}

# v6 纯净前缀列表：基线 ∪ meta 公告段
purity_v6_segs() {
  echo "2606:50c0::/32"
  [ -n "${GH_V6_COVER:-}" ] && printf '%s' "$GH_V6_COVER" | tr ', ' '\n' | grep .
}

# 保留/非法地址：无论落在哪个族内都直接判不纯（回环、私网、链路本地、未指定、广播、组播）
_pu_reserved() {
  case "$1" in
    127.*|0.0.0.0|0.*|255.255.255.255|10.*|192.168.*|169.254.*) return 0 ;;
    172.1[6-9].*|172.2[0-9].*|172.3[0-1].*) return 0 ;;
    224.*|225.*|226.*|227.*|228.*|229.*|23[0-9].*|24[0-9].*|25[0-4].*) return 0 ;;
    ::1|::) return 0 ;;
  esac
  return 1
}

_pu_v4_int() {
  local _s=$1 _a _b _c _d _r
  case "$_s" in *.*.*.*) ;; *) return 1 ;; esac
  _a=${_s%%.*}; _r=${_s#*.}
  _b=${_r%%.*}; _r=${_r#*.}
  _c=${_r%%.*}; _d=${_r#*.}
  case "$_a$_b$_c$_d" in *[!0-9]*) return 1 ;; esac
  echo $(( (_a*256+_b)*65536 + _c*256 + _d ))
}

# v4 归属匹配：$1=ip $2=cidr；0=命中 1=未命中（除法掩码，避免 32 位有符号溢出）
_pu_v4_match() {
  local _ip _net _bits _nn _dv _k
  _ip=$(_pu_v4_int "$1") || return 1
  _net=${2%/*}; _bits=${2#*/}
  [ "$_net" = "$_bits" ] && _bits=32
  _nn=$(_pu_v4_int "$_net") || return 1
  [ "$_bits" -lt 0 ] || [ "$_bits" -gt 32 ] && return 1
  # 2^(32-bits) 用循环累乘：mksh/dash 不支持算术指数 **，旧写法整段 CIDR 匹配
  # 直接报 "unexpected '*'" 返回失败，归属门把所有 v4 误判不纯剔出候选。
  _dv=1; _k=0
  while [ "$_k" -lt "$((32 - _bits))" ]; do _dv=$((_dv * 2)); _k=$((_k + 1)); done
  [ $(( _ip / _dv )) -eq $(( _nn / _dv )) ]
}

# v6 归属匹配：128 位整数不可靠，按 /32 前两组冒号段 startswith 判定。
_pu_v6_match() {
  local _pf _g1 _rest _g2
  _pf=${2%/*}
  _g1=${_pf%%:*}; _rest=${_pf#*:}; _g2=${_rest%%:*}
  case "$1" in "$_g1:$_g2:"*) return 0 ;; *) return 1 ;; esac
}

# ip_pure <ip>：0=落在纯净集内，1=不纯净（拒绝进候选/白名单）
ip_pure() {
  local _ip=$1 _hit _s
  [ -z "$_ip" ] && return 1
  _pu_reserved "$_ip" && return 1
  case "$_ip" in
    *:*)
      _hit=1
      for _s in $(purity_v6_segs); do
        [ -z "$_s" ] && continue
        if _pu_v6_match "$_ip" "$_s"; then _hit=0; break; fi
      done
      return $_hit ;;
    *)
      _hit=1
      for _s in $(purity_v4_segs); do
        [ -z "$_s" ] && continue
        if _pu_v4_match "$_ip" "$_s"; then _hit=0; break; fi
      done
      return $_hit ;;
  esac
}

# ---- 定时对账清洗（第二层）----

# 过滤一组分号/空格分隔的候选 IP：只保留纯净者，输出净化后的串。
# $1=候选串（分隔符 ; 或 空格），纯净者按原分隔符回连。
_pu_filter_ips() {
  local _raw=$1 _out="" _sep _tok
  case "$_raw" in *\;*) _sep=';' ;; *) _sep=' ' ;; esac
  # 统一按 ; 与空格拆开逐个判定
  for _tok in $(printf '%s' "$_raw" | tr ';' ' '); do
    [ -z "$_tok" ] && continue
    if ip_pure "$_tok"; then
      if [ -z "$_out" ]; then _out=$_tok; else _out="$_out$_sep$_tok"; fi
    fi
  done
  printf '%s' "$_out"
}

# 清洗 hint-all：行格式「域 ip;ip;」；逐域过滤候选。
# 过滤后为空时不删行：清空上游池反代就没后端了，比留疑更糟。保留原候选，
# 交给 ghrp 握手 / 证书验活出局；对账只剔确证的保留段与外来单点，不把池剔空。
_pu_clean_hint() {
  [ -f "$PU_HINT_ALL" ] || return 0
  _tmp=$PU_HINT_ALL.pur
  : > "$_tmp"
  _keepall=0
  _in=0
  while read -r _h _cand; do
    [ -z "$_h" ] && continue
    _in=$((_in + 1))
    _keep=$(_pu_filter_ips "$_cand")
    if [ -z "$_keep" ]; then
      _keepall=$((_keepall + 1))
      echo "$_h $_cand" >> "$_tmp"
      continue
    fi
    # 候选串还原为分号收尾格式（与 hint_build 写入口径一致）
    case "$_keep" in *\;) ;; *) _keep="$_keep;" ;; esac
    echo "$_h $_keep" >> "$_tmp"
  done < "$PU_HINT_ALL"
  # 读到 0 行不是"清洗成功"，是读失败（文件为空/格式异常）。
  # 此时覆盖原文件等于把上游池整池删掉，反代就没有后端了——保留原池并报 ERROR。
  if [ "$_in" -eq 0 ]; then
    rm -f "$_tmp" 2>/dev/null
    _pu_log "hint-all 清洗：读到 0 行（空文件或格式异常），保留原池不动"
    return 1
  fi
  mv -f "$_tmp" "$PU_HINT_ALL" 2>/dev/null && _pu_log "hint-all 清洗：共 $_in 个域，其中 $_keepall 个域候选全疑、原样保留（未剔空）"
  return 0
}

# 清洗 seed：每行空格分隔 IP，逐 IP 过滤；过滤后为空则不动原种子文件。
_pu_clean_seed() {
  [ -f "$PU_SEED" ] || return 0
  _tmp=$PU_SEED.pur
  : > "$_tmp"
  _keep=$(_pu_filter_ips "$(tr '\n' ' ' < "$PU_SEED")")
  if [ -n "$_keep" ]; then
    echo "$_keep" > "$_tmp"
    mv -f "$_tmp" "$PU_SEED" 2>/dev/null
  else
    rm -f "$_tmp" 2>/dev/null
  fi
  return 0
}

# 清洗 meta.cidrs：剔回环/私网/未定义段与空行；合法细分段保留。
_pu_clean_meta() {
  [ -f "$PU_META" ] || return 0
  _tmp=$PU_META.pur
  : > "$_tmp"
  while read -r _c; do
    case "$_c" in
      ''|'#'*) continue ;;
      127.*|0.0.0.0/8|0.*|255.255.255.255/32|10.*|192.168.*|169.254.*) continue ;;
      172.1[6-9].*|172.2[0-9].*|172.3[0-1].*) continue ;;
      *) echo "$_c" >> "$_tmp" ;;
    esac
  done < "$PU_META"
  mv -f "$_tmp" "$PU_META" 2>/dev/null
  return 0
}

# 对账入口：由哨兵周期调用。清洗三类残留后，若 meta 层已载入则重算可信前缀。
purity_reconcile() {
  _pu_clean_hint
  _pu_clean_seed
  _pu_clean_meta
  if type trust_build >/dev/null 2>&1; then
    trust_build
  fi
  return 0
}
