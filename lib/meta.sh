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
#   3. 取不到远端也必须有覆盖：本地派生把已有上游候选 / 动态规则
#      折算成 /24，不联网、不需要任何外部服务，保证 GH_COVER 非空。
#   4. 落盘是「合并」而不是「覆盖」：GitHub 极少回收网段，
#      并集能避免某次拿到不完整列表就把覆盖缩水。
#   5. 三级全失败才退化为上次缓存（标 stale）；连缓存都没有才为 none。
#      none 是合法状态：退化为只按在用上游 IP 逐条 /32 覆盖。

META_DIR=${META_DIR:-${GHSD:-${STATE_DIR:-/data/adb/ghsni}}}
META_FILE=${META_FILE:-$META_DIR/meta.cidrs}   # 归一化：每行一个 CIDR
META6_FILE=${META6_FILE:-$META_DIR/meta6.cidrs} # IPv6 权威段，每行一个前缀
META_RAW=${META_RAW:-$META_DIR/meta.raw.json}   # /meta 原始体，一次抓取多次解析
META_STAMP=${META_STAMP:-$META_DIR/meta.stamp}
META_SRC_FILE=${META_SRC_FILE:-$META_DIR/meta.src}
META_FAIL=${META_FAIL:-$META_DIR/meta.fail}    # /meta 失败冷却用
META_AGE=${ST_META_AGE:-21600}                       # 6 小时
META_TO=${ST_META_TO:-20}
META_URL=${ST_META_URL:-https://api.github.com/meta}
META_SEG_KEYS=${ST_META_SEG_KEYS:-web api git pages}
META6_KEYS=${ST_META6_KEYS:-web api git pages copilot}
META_DOH=${ST_META_DOH:-doh.pub dns.alidns.com}      # 上游 DoH：腾讯优先，阿里兜底
META_DOH_TO=${ST_META_DOH_TO:-5}
META_ASN_URL=${ST_META_ASN_URL:-https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS36459}
META_COOL=${ST_META_COOL:-1800}                      # /meta 失败后的冷却，避免每轮白等 10 秒
META_MAX=${ST_META_MAX:-300}                         # 上限，防御性
META6_MAX=${ST_META6_MAX:-40}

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

# 读已落盘的 IPv6 权威段
meta_segments6() {
  [ -s "$META6_FILE" ] || return 0
  grep -E '^[0-9a-f]+(:[0-9a-f]*)+/[0-9]{1,3}$' "$META6_FILE" 2>/dev/null | sort -u
}

# ---- DoH 解析：给 /meta 打通官方通道用 -------------------------------------
# meta_doh <域名> <A|AAAA> → 一行一个 IP。
# doh.pub（腾讯）的 type 用字符串，阿里/360 的 JSON 接口用数字（1=A, 28=AAAA）。
meta_doh() {
  _md_t=${2:-A}
  case "$_md_t" in AAAA) _md_q=28 ;; *) _md_t=A; _md_q=1 ;; esac
  for _md_s in $META_DOH; do
    case "$_md_s" in
      doh.pub) _md_url="https://doh.pub/dns-query?name=$1&type=$_md_t" ;;
      *)       _md_url="https://$_md_s/resolve?name=$1&type=$_md_q" ;;
    esac
    _md_o=$(curl -s -m "$META_DOH_TO" -H "accept: application/dns-json" "$_md_url" 2>/dev/null)
    [ -n "$_md_o" ] || continue
    if [ "$_md_t" = AAAA ]; then
      _md_l=$(printf '%s\n' "$_md_o" | tr ',' '\n' \
        | sed -n 's/.*"data":"\([0-9a-fA-F][0-9a-fA-F:]*\)".*/\1/p')
      # 过滤 Teredo / 回环这类无效值（gist 实测会返回 2001::1）
      _md_l=$(printf '%s\n' "$_md_l" | grep -vE '^(2001::|::1|0000:)' )
    else
      _md_l=$(printf '%s\n' "$_md_o" | tr ',' '\n' \
        | sed -n 's/.*"data":"\([0-9][0-9.]*\)".*/\1/p')
    fi
    [ -n "$_md_l" ] && { printf '%s\n' "$_md_l"; return 0; }
  done
  return 1
}

# ---- 抓取层：两个通道写同一个 META_RAW，解析层与通道无关 -----------------
# 通道一：直连。模块会把受管域写进 /system/etc/hosts 指向本机回环（v4 127.0.0.1 / v6 ::1），
# 于是 curl 打 api.github.com 时先被 hosts 劫回本机 ghrp；这条路本身也可能 502。
meta_fetch_raw() {
  _mf_t="$META_RAW.$$"
  curl -fsS -m "$META_TO" -A "github-sni-bypass/meta" "$META_URL" -o "$_mf_t" 2>/dev/null || {
    rm -f "$_mf_t" 2>/dev/null; return 1; }
  # 校验：必须是真 meta（含 "web":[ 数组），否则视为被改写/被劫持
  grep -q '"web":\[' "$_mf_t" 2>/dev/null || { rm -f "$_mf_t" 2>/dev/null; return 1; }
  mv -f "$_mf_t" "$META_RAW" 2>/dev/null || return 1
  return 0
}

# 通道二：官方路堵死时，用上游 DoH 直接问出 api.github.com 的真 IP，
# 再 --resolve 强制连这个 IP 抓同一份 /meta。
# 这一步同时绕开两件事：① 公共 DNS 被污染/不可用；② 模块自己写的 hosts 劫持。
meta_fetch_doh() {
  _mv_t="$META_RAW.$$"
  # v4 先来：绝大多数网络 v4 更通
  for _mv_ip in $(meta_doh api.github.com A | head -n 2); do
    curl -fsS -m "$META_TO" -A "github-sni-bypass/meta" \
      --resolve "api.github.com:443:$_mv_ip" "$META_URL" -o "$_mv_t" 2>/dev/null || continue
    grep -q '"web":\[' "$_mv_t" 2>/dev/null && { mv -f "$_mv_t" "$META_RAW"; return 0; }
  done
  # v4 全堵：再试 v6 通道（本机 v6 是原生直出，不经规则）
  for _mv_ip in $(meta_doh api.github.com AAAA | head -n 2); do
    curl -fsS -m "$META_TO" -A "github-sni-bypass/meta" \
      --resolve "api.github.com:443:[$_mv_ip]" "$META_URL" -o "$_mv_t" 2>/dev/null || continue
    grep -q '"web":\[' "$_mv_t" 2>/dev/null && { mv -f "$_mv_t" "$META_RAW"; return 0; }
  done
  rm -f "$_mv_t" 2>/dev/null
  return 1
}

# ---- 解析层：从 META_RAW 一次解析出 v4 与 v6 -----------------------------
# 注意：/meta 是 200KB 级的单行 JSON，用 `sed 's/.*"web":\[\([^]]*\)\].*/\1/'` 直接匹配
# 会回溯爆炸（实测 sed 100% CPU 十几分钟不返回、拖到设备负载 7.0）。
# 这里先把 ']' 换成换行，让每行只含一个数组，正则退化成线性；实测 200KB 解析 0 秒。
meta_parse4() {
  [ -s "$META_RAW" ] || return 1
  _p4f="$META_DIR/.p4.$$"
  tr ']' '\n' < "$META_RAW" > "$_p4f" 2>/dev/null || { rm -f "$_p4f" 2>/dev/null; return 1; }
  # 校验项必须先去引号：/meta 的数组元素是带引号的字符串，原写法漏了 tr -d '"'，
  # 导致计数恒为 0、/meta 通道长期静默失败（一直退到 RIPE / 本地派生）。
  _p4n=$(grep '"web":\[' "$_p4f" 2>/dev/null | sed 's/.*\[//' | tr ',' '\n' | tr -d '" ' \
          | grep -cE '^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$')
  if [ "${_p4n:-0}" -lt 3 ]; then rm -f "$_p4f" 2>/dev/null; return 1; fi
  _p4o=$(for _p4k in $META_SEG_KEYS; do
    grep "\"$_p4k\":\[" "$_p4f" 2>/dev/null | sed 's/.*\[//' | tr ',' '\n' | tr -d '" ' \
      | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$'
  done | sort -u)
  rm -f "$_p4f" 2>/dev/null
  [ -n "$_p4o" ] || return 1
  printf '%s\n' "$_p4o"
}

meta_parse6() {
  [ -s "$META_RAW" ] || return 1
  _p6f="$META_DIR/.p6.$$"
  tr ']' '\n' < "$META_RAW" > "$_p6f" 2>/dev/null || { rm -f "$_p6f" 2>/dev/null; return 1; }
  _p6o=$(for _p6k in $META6_KEYS; do
    grep "\"$_p6k\":\[" "$_p6f" 2>/dev/null | sed 's/.*\[//' | tr ',' '\n' | tr -d '" ' \
      | grep -E '^[0-9a-fA-F]+(:[0-9a-fA-F]*)+/[0-9]{1,3}$'
  done | tr 'A-F' 'a-f' | sort -u | head -n "$META6_MAX")
  rm -f "$_p6f" 2>/dev/null
  [ -n "$_p6o" ] || return 1
  printf '%s\n' "$_p6o"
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
# 把「已经在用的 GitHub IP」折算成 /24：这些 IP 本身就是模块正在接管 / 回源的地址，
# 覆盖它们的整段邻居比逐条 /32 更有效，且不需要任何外部服务。
# 纯反代后 hosts 只指回环（v4 127.0.0.1 / v6 ::1），真实 IP 只能从上游候选 hint-all / seed 与动态规则里取。
meta_derive() {
  {
    iptables -t nat -S OUTPUT 2>/dev/null | awk '/ghsni/ {
      for (i = 1; i <= NF; i++) if ($i == "-d") print $(i + 1) }'
    tr ';' '\n' < "$META_DIR/hint-all" 2>/dev/null | awk 'NF>=2 {print $2}'
    cat "$META_DIR/seed" 2>/dev/null
    grep -oE '[0-9]{1,3}(\.[0-9]{1,3}){3}' "$META_DIR/dyn" 2>/dev/null
  } | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' \
    | awk -F. 'NF == 4 && $1 != 0 {
        # 回环段不放大：纯反代落地后 hosts 是 127.0.0.1 / ::1，绝不进覆盖网段。
        if ($1 == 127) next
        p = $1 "." $2 "."
        # 只反推 GitHub ASN36459 自有前缀（140.82 / 143.55 / 192.30）成 /24。
        # Azure 后端（20.x）与 Fastly/Edgecast 共享边缘段由官方 /meta 公告段背书，
        # 本地派生不再把它们反推成 /24 邻居——否则 /28 内的单个投毒/边缘 IP 会把
        # 整段未授权地址一起放大进白名单（实测 20.6.7.16/28 被放大成 20.6.7.0/24）。
        if (p != "140.82." && p != "143.55." && p != "192.30.") next
        print $1 "." $2 "." $3 ".0/24"
      }' | sort -u
}

# 合并落盘：与新结果取并集，保持旧覆盖不缩水
meta_store() {
  _tmp="$META_DIR/.cover.$$"
  { cat "$META_FILE" 2>/dev/null; cat; } \
    | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$' \
    | grep -vE '^(127\.|0\.0\.0\.0|255\.)' \
    | sort -u | head -n "$META_MAX" > "$_tmp"
  if [ -s "$_tmp" ]; then mv -f "$_tmp" "$META_FILE" 2>/dev/null || rm -f "$_tmp" 2>/dev/null
  else rm -f "$_tmp" 2>/dev/null; fi
}

# IPv6 权威段同样并集落盘
# 官方原体同步一份到世界可读路径：ghrp 降权到 uid 2000 后读不到 /data/adb（700），
# 它只能读 /data/local/tmp。这份是 ghrp 权威段的唯一可读来源。
meta_sync_public() {
  [ -s "$META_RAW" ] || return 0
  cp -f "$META_RAW" /data/local/tmp/ghsni-meta.json 2>/dev/null &&
    chmod 644 /data/local/tmp/ghsni-meta.json 2>/dev/null
  echo "${1:-meta}" > /data/local/tmp/ghsni-meta.src 2>/dev/null
  return 0
}

meta_store6() {
  _tmp6="$META_DIR/.cover6.$$"
  { cat "$META6_FILE" 2>/dev/null; cat; } \
    | grep -E '^[0-9a-fA-F]+(:[0-9a-fA-F]*)+/[0-9]{1,3}$' | tr 'A-F' 'a-f' \
    | sort -u | head -n "$META6_MAX" > "$_tmp6"
  if [ -s "$_tmp6" ]; then mv -f "$_tmp6" "$META6_FILE" 2>/dev/null || rm -f "$_tmp6" 2>/dev/null
  else rm -f "$_tmp6" 2>/dev/null; fi
}

# v6 兜底派生：连 v6 权威段都拿不到时，用「正在用的 v6 边缘」反推前缀。
# 只认 2606:50c0（Fastly 生产段，meta 里就是 /32），别的段不放大免得误伤。
meta_derive6() {
  { printf '%s\n' "${GH_V6_COVER:-}"
    grep -ohE '2606:50c0:[0-9a-f:]+' "$META_DIR/hint-all" 2>/dev/null
  } | grep -q '2606:50c0:' && echo '2606:50c0::/32'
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
  _src=
  if [ "$_now" -eq 0 ] || [ $((_now - _ft)) -ge "$META_COOL" ]; then
    # ① 直连；② 直连堵死就用腾讯 DoH 打通（--resolve 打真 IP，绕开 hosts 劫持）
    _o4=
    if meta_fetch_raw; then
      _src=meta
      _o4=$(meta_parse4) && [ -n "$_o4" ] || _src=
    fi
    if [ -z "$_src" ] && meta_fetch_doh; then
      _src=doh
      _o4=$(meta_parse4) && [ -n "$_o4" ] || _src=
    fi
    if [ -n "$_src" ]; then
      { printf '%s\n' "$_o4"; printf '%s\n' "$_dm"; } | meta_store
      _o6=$(meta_parse6)
      [ -n "$_o6" ] && printf '%s\n' "$_o6" | meta_store6
      [ -z "$_o6" ] && { _d6=$(meta_derive6); [ -n "$_d6" ] && printf '%s\n' "$_d6" | meta_store6; }
      date +%s > "$META_STAMP" 2>/dev/null
      echo "$_src" > "$META_SRC_FILE" 2>/dev/null
      meta_sync_public "$_src"
      rm -f "$META_FAIL" 2>/dev/null
      META_SRC=$_src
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

# 可信前缀动态并入：固定基线 + meta 权威段派生的前缀。
# 基线守住污染防护下限；meta 段是 /meta / RIPE 背书的 GitHub 自有段，
# 其前缀并入白名单后，新授权网段不改配置也能进候选与 seed。
# 掩码按 8/16/24 边界折成点分前缀，口径与基线的粗前缀一致。
trust_build() {
  _tb_acc=$(printf '%s\n' ${GH_TRUST:-20. 140.82. 185.199. 151.101. 2606:50c0:} | grep -v '^$')
  for _tb_c in ${GH_COVER:-}; do
    case "$_tb_c" in
      */*) _tb_n=${_tb_c%/*}; _tb_m=${_tb_c#*/} ;;
      *)   _tb_n=$_tb_c;    _tb_m=32 ;;
    esac
    case "${_tb_m:-32}" in ''|*[!0-9]*) _tb_m=32 ;; esac
    _tb_o1=${_tb_n%%.*}; _tb_r=${_tb_n#*.}
    _tb_o2=${_tb_r%%.*}; _tb_r=${_tb_r#*.}; _tb_o3=${_tb_r%%.*}
    if [ "$_tb_m" -le 8 ]; then _tb_p="$_tb_o1."
    elif [ "$_tb_m" -le 16 ]; then _tb_p="$_tb_o1.$_tb_o2."
    elif [ "$_tb_m" -le 24 ]; then _tb_p="$_tb_o1.$_tb_o2.$_tb_o3."
    else _tb_p="$_tb_n"  # /25~/32 不放大成 /24 邻居，只作精确单点前缀
    fi
    _tb_acc=$(printf '%s\n' "$_tb_acc"; echo "$_tb_p")
  done
  for _tb_c6 in ${GH_V6_COVER:-}; do
    _tb_n6=${_tb_c6%/*}
    _tb_g1=${_tb_n6%%:*}; _tb_r6=${_tb_n6#*:}; _tb_g2=${_tb_r6%%:*}
    _tb_acc=$(printf '%s\n' "$_tb_acc"; echo "$_tb_g1:$_tb_g2:")
  done
  GH_TRUST=$(printf '%s\n' "$_tb_acc" | grep -v '^$' | sort -u | tr '\n' ' ' | sed 's/ $//')
  export GH_TRUST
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
  GH_V6_COVER=$(meta_segments6 2>/dev/null)
  if [ -z "$GH_V6_COVER" ]; then
    # v6 段一个都没有时用在用边缘反推，保证不空
    _l6=$(meta_derive6)
    [ -n "$_l6" ] && { printf '%s\n' "$_l6" | meta_store6; GH_V6_COVER=$(meta_segments6); }
  fi
  trust_build
  _src=$(cat "$META_SRC_FILE" 2>/dev/null)
  meta_sync_public "$_src"
  if [ -n "$GH_COVER" ]; then
    if [ "$_ma" -ge "$META_AGE" ]; then GH_META_SRC=stale; else GH_META_SRC=${_src:-meta}; fi
  else
    GH_META_SRC=none
  fi
  GH_META_AGE=$_ma
  export GH_COVER GH_V6_COVER GH_META_SRC GH_META_AGE GH_TRUST
  # v3.6.7：覆盖变了就必须当场对账规则。原先只算 GH_COVER 不管规则，
  # 短命令脚本（action）刷新完缓存就退出，service.sh 里的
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
  _m6=$(printf '%s\n' "${GH_V6_COVER:-}" | grep -c .)
  _mh_age=$((${GH_META_AGE:-0} / 3600))
  case "${GH_META_SRC:-none}" in
    meta)   _mh="云端网段 ${_mv} 条 + IPv6 ${_m6} 段（/meta 直连，${_mh_age} 小时前）" ;;
    doh)    _mh="云端网段 ${_mv} 条 + IPv6 ${_m6} 段（/meta 经 DoH 打通，${_mh_age} 小时前）" ;;
    ripe)   _mh="云端网段 ${_mv} 条 + IPv6 ${_m6} 段（RIPE ASN 前缀，${_mh_age} 小时前）" ;;
    derive) _mh="本地派生网段 ${_mv} 条 + IPv6 ${_m6} 段（远端不可达，按在用 IP 折算）" ;;
    stale)  _mh="网段 ${_mv} 条 + IPv6 ${_m6} 段，已过期 ${_mh_age} 小时（刷新失败，继续用旧值）" ;;
    *)      _mh="无云端网段（仅按在用上游 IP 逐条覆盖）" ;;
  esac
  echo "$_mh"
}