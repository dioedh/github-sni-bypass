#!/system/bin/sh
# lib/meta.sh —— 权威网段的自动更新层
#
# 设计前提（v3.6.0 重构 / v3.6.1 多源）：
#   1. 模块不再内置任何 GitHub 网段常量，网段全部来自运行时。
#   2. 单一来源不可靠：实测本机出口是运营商大内网共享地址（CGNAT），
#      api.github.com/meta 的未认证配额（60 次/小时/出口 IP）被整片用户共享，
#      常态返回 403 rate limit exceeded；而 RIPE 的 AS36459 前缀只覆盖
#      140.82/143.55/192.30，缺 20.x 与 185.199.x（Fastly/Microsoft 承载）。
#      所以按「最准 → 够用 → 本地」三级取，任一可用即落盘。
#   3. 取不到远端也必须有覆盖：本地派生把已有钉定 IP / hosts / 动态表
#      折算成 /24，不联网、不需要任何外部服务，保证 GH_COVER 非空。
#   4. 落盘是「合并」而不是「覆盖」：GitHub 极少回收网段，
#      并集能避免某次拿到不完整列表就把覆盖缩水。
#   5. 三级全失败才退化为上次缓存（标 stale）；连缓存都没有才为 none。
#      none 是合法状态：退化为只按钉定 IP 逐条 /32 覆盖。

META_DIR=${META_DIR:-${GHSD:-${STATE_DIR:-/data/adb/ghsni}}}
META_FILE=${META_FILE:-$META_DIR/meta.cidrs}   # 归一化：每行一个 CIDR
META_STAMP=${META_STAMP:-$META_DIR/meta.stamp}
META_SRC_FILE=${META_SRC_FILE:-$META_DIR/meta.src}
META_FAIL=${META_FAIL:-$META_DIR/meta.fail}    # /meta 失败冷却用
META_AGE=${ST_META_AGE:-21600}                       # 6 小时
META_TO=${ST_META_TO:-20}
META_URL=${ST_META_URL:-https://api.github.com/meta}
META_SEG_KEYS=${ST_META_SEG_KEYS:-web api git pages}
META_ASN_URL=${ST_META_ASN_URL:-https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS36459}
META_COOL=${ST_META_COOL:-1800}                      # /meta 失败后的冷却，避免每轮白等 10 秒
META_MAX=${ST_META_MAX:-300}                         # 上限，防御性

# 缓存年龄（秒）；无缓存返回一个很大的数
meta_age() {
  [ -f "$META_STAMP" ] || { echo 999999999; return 0; }
  _mt=$(cat "$META_STAMP" 2>/dev/null)
  case "$_mt" in ''|*[!0-9]*) echo 999999999; return 0 ;; esac
  _mn=$(date +%s 2>/dev/null); case "$_mn" in ''|*[!0-9]*) echo 999999999; return 0 ;; esac
  _ma=$((_mn - _mt))
  [ "$_ma" -lt 0 ] && _ma=0
  echo "$_ma"
}

# 读已落盘的网段（去重、过滤非法项）
meta_segments() {
  [ -s "$META_FILE" ] || return 0
  grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$' "$META_FILE" 2>/dev/null | sort -u
}

# 来源一：api.github.com/meta。要含 web 段且至少 3 条 CIDR，否则视为被改写
# 注意：/meta 是 200KB 级的单行 JSON，用 `sed 's/.*"web":\[\([^]]*\)\].*/\1/'` 直接匹配
# 会回溯爆炸（实测 sed 100% CPU 十几分钟不返回、拖到设备负载 7.0）。
# 这里先把 ']' 换成换行，让每行只含一个数组，正则退化成线性；实测 200KB 解析 0 秒。
meta_try_meta() {
  _f="$META_DIR/.meta.raw.$$"
  curl -fsS -m "$META_TO" -A "github-sni-bypass/meta" "$META_URL" -o "$_f" 2>/dev/null || {
    rm -f "$_f" 2>/dev/null; return 1; }
  _t=$(tr ']' '\n' < "$_f" 2>/dev/null)
  rm -f "$_f" 2>/dev/null
  [ -n "$_t" ] || return 1
  _n=$(printf '%s\n' "$_t" | grep '"web":\[' | sed 's/.*\[//' | tr ',' '\n' \
        | grep -cE '^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$')
  [ "${_n:-0}" -ge 3 ] || return 1
  for _k in $META_SEG_KEYS; do
    printf '%s\n' "$_t" | grep "\"$_k\":\[" | sed 's/.*\[//' | tr ',' '\n' | tr -d '" ' \
      | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$'
  done
  return 0
}

# 来源二：RIPE Stat 的 AS36459（GitHub 自有 ASN）广播前缀。
# 只取掩码 <= 24 的聚合段，把随附的 /24 子段丢掉，避免规则条数翻几倍。
meta_try_ripe() {
  _f="$META_DIR/.ripe.$$"
  curl -fsS -m "$META_TO" "$META_ASN_URL" -o "$_f" 2>/dev/null || {
    rm -f "$_f" 2>/dev/null; return 1; }
  _l=$(grep -oE '[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}' "$_f" 2>/dev/null \
        | awk -F/ '$2 <= 24' | sort -u)
  rm -f "$_f" 2>/dev/null
  _n=$(printf '%s\n' "$_l" | grep -c .)
  [ "${_n:-0}" -ge 8 ] || return 1
  printf '%s\n' "$_l"
  return 0
}

# 来源三：本地派生，不联网。
# 把「已经在用的 GitHub IP」折算成 /24：这些 IP 本身就是模块正在接管的地址，
# 覆盖它们的整段邻居比逐条 /32 更有效，且不需要任何外部服务。
meta_derive() {
  {
    iptables -t nat -S OUTPUT 2>/dev/null | awk '/ghsni/ && !/ghsni-direct/ {
      for (i = 1; i <= NF; i++) if ($i == "-d") print $(i + 1) }'
    grep -iE 'github' /system/etc/hosts 2>/dev/null | awk '{print $1}'
    grep -oE '[0-9]{1,3}(\.[0-9]{1,3}){3}' /data/adb/ghsni/dyn 2>/dev/null
  } | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' \
    | awk -F. 'NF == 4 && $1 != 0 {
        # 共享 CDN 段不放大成 /24：这些 IP 是 Fastly / Azure / Edgecast 的共享边缘，
        # 同一 /24 里还有大量非 GitHub 站点，放大后会把别人的 443 也劫进代理。
        p = $1 "." $2 "."
        if (p == "151.101." || p == "199.232." || p == "13.107." || p == "4.237." || p == "23.215." || p == "152.199.") next
        print $1 "." $2 "." $3 ".0/24"
      }' | sort -u
}

# 合并落盘：与新结果取并集，保持旧覆盖不缩水
meta_store() {
  _tmp="$META_DIR/.cover.$$"
  { cat "$META_FILE" 2>/dev/null; cat; } \
    | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$' | sort -u | head -n "$META_MAX" > "$_tmp"
  if [ -s "$_tmp" ]; then mv -f "$_tmp" "$META_FILE" 2>/dev/null || rm -f "$_tmp" 2>/dev/null
  else rm -f "$_tmp" 2>/dev/null; fi
}

# 拉一次：成功返回 0 并写入 META_SRC；失败返回 1，绝不动旧缓存
meta_refresh() {
  [ "${ST_META:-1}" = "1" ] || return 1
  # 规则还没建起来时联网必然被 SNI 阻断，直接跳过，等规则就绪后的下一轮再拉
  _rr=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -c -- "--dport 443")
  [ "${_rr:-0}" -gt 0 ] || return 1
  mkdir -p "$META_DIR" 2>/dev/null
  _now=$(date +%s 2>/dev/null); case "$_now" in ''|*[!0-9]*) _now=0 ;; esac

  # 一、/meta（带失败冷却：本机出口是 CGNAT，403 会偶发，别每轮都白等）
  _ft=$(cat "$META_FAIL" 2>/dev/null); case "$_ft" in ''|*[!0-9]*) _ft=0 ;; esac
  # 本地派生结果先算好：远端成功也要并进去，补 ASN 前缀覆盖不到的段
  # （AS36459 只有 140.82/143.55/192.30，缺 20.x 与 185.199.x）。
  _dm=$(meta_derive)
  if [ "$_now" -eq 0 ] || [ $((_now - _ft)) -ge "$META_COOL" ]; then
    if _out=$(meta_try_meta) && [ -n "$_out" ]; then
      { printf '%s\n' "$_out"; printf '%s\n' "$_dm"; } | meta_store
      date +%s > "$META_STAMP" 2>/dev/null
      echo meta > "$META_SRC_FILE" 2>/dev/null
      rm -f "$META_FAIL" 2>/dev/null
      META_SRC=meta
      return 0
    fi
    [ "$_now" -gt 0 ] && echo "$_now" > "$META_FAIL" 2>/dev/null
  fi

  # 二、RIPE ASN 前缀
  if _out=$(meta_try_ripe) && [ -n "$_out" ]; then
    { printf '%s\n' "$_out"; printf '%s\n' "$_dm"; } | meta_store
    date +%s > "$META_STAMP" 2>/dev/null
    echo ripe > "$META_SRC_FILE" 2>/dev/null
    META_SRC=ripe
    return 0
  fi

  # 三、本地派生
  if [ -n "$_dm" ]; then
    printf '%s\n' "$_dm" | meta_store
    date +%s > "$META_STAMP" 2>/dev/null
    echo derive > "$META_SRC_FILE" 2>/dev/null
    META_SRC=derive
    return 0
  fi
  return 1
}

# 按需刷新 + 计算 GH_COVER / GH_META_SRC / GH_META_AGE
# GH_COVER 为空是合法状态（退化为逐 IP /32 覆盖），调用方不得当作错误。
meta_load() {
  _ma=$(meta_age)
  if [ "$_ma" -ge "$META_AGE" ]; then
    meta_refresh >/dev/null 2>&1
    _ma=$(meta_age)
  fi
  GH_COVER=$(meta_segments 2>/dev/null)
  _src=$(cat "$META_SRC_FILE" 2>/dev/null)
  if [ -n "$GH_COVER" ]; then
    if [ "$_ma" -ge "$META_AGE" ]; then GH_META_SRC=stale; else GH_META_SRC=${_src:-meta}; fi
  else
    GH_META_SRC=none
  fi
  GH_META_AGE=$_ma
  export GH_COVER GH_META_SRC GH_META_AGE
  # v3.6.7：覆盖变了就必须当场对账规则。原先只算 GH_COVER 不管规则，
  # 短命令脚本（action / rotate / dns-sync）刷新完缓存就退出，service.sh 里的
  # 三族规则还是启动时那套 —— 实测缓存涨到 43 段、nat 仍 37 段、MSS 38 条，
  # 新网段等于裸连。cover_rules_sync 自带快路径（覆盖未变且规则数够就返回）。
  if type cover_rules_sync >/dev/null 2>&1; then
    cover_rules_sync >/dev/null 2>&1
  fi
  return 0
}

# 状态行（页面 / 命令行共用）
meta_status() {
  _mv=$(printf '%s\n' "${GH_COVER:-}" | grep -c .)
  _mh_age=$((${GH_META_AGE:-0} / 3600))
  case "${GH_META_SRC:-none}" in
    meta)   _mh="云端网段 ${_mv} 条（/meta，${_mh_age} 小时前）" ;;
    ripe)   _mh="云端网段 ${_mv} 条（RIPE ASN 前缀，${_mh_age} 小时前）" ;;
    derive) _mh="本地派生网段 ${_mv} 条（远端不可达，按在用 IP 折算 /24）" ;;
    stale)  _mh="网段 ${_mv} 条，已过期 ${_mh_age} 小时（刷新失败，继续用旧值）" ;;
    *)      _mh="无云端网段（仅按钉定 IP 逐条覆盖）" ;;
  esac
  echo "$_mh"
}