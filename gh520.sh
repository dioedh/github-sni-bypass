#!/system/bin/sh
# 自动更新 hosts 表同步（v1.4.1）
#
# 数据源 https://raw.hellogithub.com/hosts —— GitHub520 项目对外发布的自动更新表，
# 每十几分钟刷新一次（头部有 "Update time"），所以模块里不再内置任何固定快照。
# 拉到后转成「域名 IP」格式写进 /data/adb/ghsni-pins-520，再重写 hosts。
#
# 为什么以前不行：hosts 文件在 /data/adb 下，SELinux 标签是 adb_data_file，
# 普通进程读不到，写了等于没写。v1.4.0 起 write_hosts 会把标签改成 system_file，
# 这条通路才真正生效。
#
# github.com 因为有校验：自动表给的 IP 先做一次 TLS 建连，不通就按
# GH520_GH_FALLBACK 里的候选顺序换一个能通的写进去，避免表更新倒退成不可达 IP。
#
# 用法：
#   sh gh520.sh sync     立即拉取并应用
#   sh gh520.sh maybe    距上次超过 GH520_MAX_AGE 才拉（哨兵每轮调用）
#   sh gh520.sh check    只校验 hosts 里 github.com 的 IP 还通不通，不通就换候选（哨兵每轮调用）
#   sh gh520.sh show     显示当前自动表段内容
#
MODDIR=${0%/*}
[ "$MODDIR" = "$0" ] && MODDIR=/data/adb/modules/github-sni-bypass
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
[ -f "$MODDIR/hosts-conf.sh" ] && . "$MODDIR/hosts-conf.sh"

URL=${GH520_URL:-https://raw.hellogithub.com/hosts}
STAMP=/data/adb/ghsni-520-stamp
BAD=/data/adb/ghsni-520-bad
MAXAGE=${GH520_MAX_AGE:-21600}
FB=${GH520_GH_FALLBACK:-"20.205.243.166 20.27.177.113 4.237.22.38"}
RAW=/data/local/tmp/.gh520.raw
LOG=/data/adb/ghsni.log

log() { m="$(date '+%F %T') [520] $*"; echo "$m" >> "$LOG"; echo "$m"; }

# 拉取：必须用 uid 2000（root 命中 uid0 RETURN 绕开重定向，直连会被 SNI 阻断）
fetch() {
  su 2000 -c "curl -s -m 25 -L '$URL'" 2>/dev/null > "$RAW"
  [ -s "$RAW" ] || return 1
  # 至少要有几条 GitHub 域名，否则当作失败（防止把错误页写进 hosts）
  grep -c 'github' "$RAW" >/dev/null 2>&1 || return 1
  return 0
}

# 「IP 域名」→「域名 IP」，只保留 GitHub 相关域名，跳过 0.0.0.0 / 127.0.0.1
parse() {
  awk '
    /^[[:space:]]*#/ { next }
    NF >= 2 {
      ip = $1
      if (ip ~ /^0\.0\.0\.0$/ || ip ~ /^127\./) next
      if (ip !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) next
      for (i = 2; i <= NF; i++) {
        d = $i
        if (d ~ /github|githubusercontent|githubassets|ghcr\.io/) print d, ip
      }
    }
  ' "$RAW"
}

# github.com 定向校验：表里给的 IP 能不能建立 TLS，不能就换兜底候选
# v1.6.1：改成返回「响应码 耗时」，给调用方区分「节点死」和「链路限速」
probe_gh_info() { # ip -> 输出 "code time"
  o=$(su 2000 -c "curl -s -o /dev/null -m 10 -w '%{http_code} %{time_total}' --resolve github.com:443:$1 https://github.com/" 2>/dev/null)
  [ -z "$o" ] && o="000 0"
  echo "$o"
}

probe_gh() { # ip -> 0 可用（只认 2xx/3xx，超时或 000 都算不可用）
  o=$(probe_gh_info "$1")
  case "${o%% *}" in 200|301|302) return 0 ;; *) return 1 ;; esac
}

# v1.6.1：github.com 只该落在 GitHub 主站段。实测出现过表里给出 13.107.42.16
# （那是 api 的 IP），探针当时还放行了，结果 github.com 直接 000。
gh_main_ip() { # ip -> 0 = 主站段
  case "$1" in
    20.*|140.82.*|4.237.*|192.30.*|143.55.*) return 0 ;;
  esac
  return 1
}

# 两次探测、间隔 3 秒都通过才算稳定。自动表里确实出现过「能建连但几秒后就超时」的 IP
probe_gh_stable() {
  probe_gh "$1" || return 1
  sleep 3
  probe_gh "$1"
}

# 把某个表文件里的 github.com 换成指定 IP
set_gh_ip() { # file ip
  awk -v ip="$2" '$1 == "github.com" {print $1, ip; next} {print}' "$1" > "$1.t" && mv "$1.t" "$1"
}

# 记录/查询「这条 IP 最近失败过」：24 小时内的记录直接跳过，避免每次刷新又把死 IP 写回来
bad_put() { # ip
  now=$(date +%s)
  # 同一 IP 只留最近一条：24 小时内反复失败会堆出一串重复行，坏名单会越滚越长
  { [ -f "$BAD" ] && awk -v t="$((now - 86400))" '$2 > t' "$BAD"; echo "$1 $now"; } > "$BAD.t" 2>/dev/null
  awk '{last[$1] = $0} END {for (k in last) print last[k]}' "$BAD.t" > "$BAD.t2" 2>/dev/null && mv "$BAD.t2" "$BAD" 2>/dev/null
  rm -f "$BAD.t"
}
bad_has() { # ip -> 0 命中
  [ -f "$BAD" ] || return 1
  now=$(date +%s)
  awk -v ip="$1" -v t="$((now - 86400))" '$1 == ip && $2 > t {found=1} END {exit !found}' "$BAD"
}

fix_gh() {
  cur=$(awk '$1 == "github.com" {print $2; exit}' "$RAW.pins")
  [ -z "$cur" ] && return 0
  # v1.6.1：不在主站段的一律不信（表里混进别的服务 IP 时，探针可能碰巧放行）
  if ! gh_main_ip "$cur"; then
    log "github.com $cur 不在 GitHub 主站段，按不可信处理，改试兜底候选"
  elif ! bad_has "$cur"; then
    if probe_gh_stable "$cur"; then
      log "github.com $cur 两次校验通过"
      return 0
    fi
    log "github.com $cur 校验不稳"
  else
    log "github.com $cur 24 小时内失败过，直接跳过"
  fi
  log "改试兜底候选"
  for ip in $FB; do
    gh_main_ip "$ip" || continue
    if probe_gh_stable "$ip"; then
      set_gh_ip "$RAW.pins" "$ip"
      log "github.com 已改为兜底 $ip"
      return 0
    fi
  done
  log "兜底候选全不可用，github.com 保留 $cur"
  return 0
}

# 运行时校验（哨兵每轮调用）：hosts 里 github.com 的 IP 还通不通，不通就换
# v1.6.1：区分失败类型。000 + 2.5~4.2 秒是这段链路被限速的特征（实测：被判「不通」的
# 20.27.177.113 同时手动直测是 200 / 1.1MB/s），这时换 IP 只会把好节点换掉、还平白记一条坏名单；
# 现在只进冷却，等它自己好。只有「快速失败 / 非 2xx」才真的换候选。
do_check() {
  [ "${GH520:-1}" = "1" ] || return 0
  [ -f "$STATE520" ] || return 0
  cur=$(awk '$1 == "github.com" {print $2; exit}' "$STATE520")
  [ -z "$cur" ] && return 0
  o=$(probe_gh_info "$cur"); code=${o%% *}; rt=${o##* }
  case "$code" in 200|301|302) return 0 ;; esac
  if [ "$code" = "000" ] && awk -v t="$rt" 'BEGIN{exit !(t+0 >= 2.5 && t+0 <= 4.2)}'; then
    pr_set cooldown_until $(( $(date +%s) + 300 ))
    log "运行时校验：github.com $cur 000 且 ${rt}s（3 秒级限速特征），判为链路限速，暂不换 IP、不记坏名单"
    return 1
  fi
  log "运行时校验：github.com $cur 不通（http=$code ${rt}s），开始换候选"
  bad_put "$cur"
  for ip in $FB; do
    gh_main_ip "$ip" || continue
    if probe_gh_stable "$ip"; then
      set_gh_ip "$STATE520" "$ip"
      write_hosts
      log "github.com 已切到 $ip（hosts 已重写）"
      return 0
    fi
  done
  log "运行时校验：候选全不通（可能是链路整体限速），暂不改动"
  return 1
}

# v1.6.1：抽样实测。520 表是第三方给的，除 github.com 外其它条目从来没验证过。
# 每次 sync 后随机抽 N 条（默认 6）打一次真实请求：失败的条目从表里剔除并记 24h 坏名单，
# 避免「表里写了个死 IP」长期占着一条 hosts 记录。抽样而不是全测，是为了不把 39 条请求一次打出去。
probe_dom() { # domain ip -> 0 可用
  # v1.6.5：401/403 也算「服务器活着」——cloud.githubusercontent.com 回 403 AccessDenied、
  # central.github.com 回 401，都是 TLS 与 HTTP 正常、只是要鉴权，以前被判失败会误删正常条目
  su 2000 -c "curl -s -o /dev/null -m ${GH520_SAMPLE_T:-6} -w '%{http_code}' --resolve $1:443:$2 https://$1/" 2>/dev/null | grep -qE '^(200|301|302|401|403|404)$'
}

sample_check() { # 就地在 $RAW.pins 上剔除实测失败的条目
  n=${GH520_SAMPLE:-6}
  [ "$n" -gt 0 ] 2>/dev/null || return 0
  total=$(wc -l < "$RAW.pins" 2>/dev/null)
  [ "${total:-0}" -le 1 ] 2>/dev/null && return 0
  # 随机抽样：按随机数排序取前 N 条，跳过 github.com（它由 fix_gh 单独双次校验）
  awk 'BEGIN{srand()} $1 != "github.com" {printf "%09d %s %s\n", int(rand() * 1000000000), $1, $2}' "$RAW.pins" \
    | sort | head -n "$n" | awk '{print $2, $3}' > "$RAW.sample" 2>/dev/null
  [ -s "$RAW.sample" ] || { rm -f "$RAW.sample"; return 0; }
  okn=0; badn=0; kept=0
  while read -r d ip; do
    [ -z "$d" ] || [ -z "$ip" ] && continue
    if probe_dom "$d" "$ip"; then
      okn=$((okn + 1))
      continue
    fi
    badn=$((badn + 1))
    # 只有「24 小时内已经失败过一次」才从表里删：一次失败可能只是限速/抖动，
    # 不能因为一次抽样就把一条本来能用的记录永久丢掉
    if bad_has "$ip"; then
      if [ "${total:-0}" -le 12 ] 2>/dev/null; then
        kept=$((kept + 1))
      else
        awk -v d="$d" '$1 != d' "$RAW.pins" > "$RAW.pins.t" 2>/dev/null && mv "$RAW.pins.t" "$RAW.pins"
        total=$((total - 1))
        log "抽样失败且 24h 内已失败过，已剔除：$d $ip"
      fi
    else
      log "抽样失败（首次，先记坏观望，不删）：$d $ip"
    fi
    bad_put "$ip"
  done < "$RAW.sample"
  rm -f "$RAW.sample"
  if [ "${kept:-0}" -gt 0 ] 2>/dev/null; then
    log "抽样实测：$okn 通 / $badn 失败（表共 ${total} 条，样本 $((okn + badn))，因表已偏少保留 $kept 条）"
  else
    log "抽样实测：$okn 通 / $badn 失败（表共 ${total} 条，样本 $((okn + badn))）"
  fi
  return 0
}

do_sync() {
  if ! fetch; then
    log "拉取失败（网络或源不可用），保留旧表"
    rm -f "$RAW"
    return 1
  fi
  parse > "$RAW.pins"
  n=$(wc -l < "$RAW.pins")
  if [ "$n" -lt 3 ]; then
    log "解析结果只有 $n 条，判定异常，保留旧表"
    rm -f "$RAW" "$RAW.pins"
    return 1
  fi
  fix_gh
  sample_check
  n=$(wc -l < "$RAW.pins")
  mv "$RAW.pins" "$STATE520"
  date +%s > "$STAMP"
  rm -f "$RAW"
  write_hosts
  log "已更新 $n 条自动表记录（源 raw.hellogithub.com，hosts 已重写）"
}

do_maybe() {
  [ "${GH520:-1}" = "1" ] || return 0
  last=$(cat "$STAMP" 2>/dev/null)
  now=$(date +%s)
  if [ -n "$last" ] && [ "$((now - last))" -lt "$MAXAGE" ]; then return 0; fi
  do_sync
}

case "$1" in
  sync) do_sync ;;
  maybe) do_maybe ;;
  check) do_check ;;
  show)
    if [ -f "$STATE520" ]; then
      echo "最后更新：$(date -d "@$(cat "$STAMP" 2>/dev/null)" '+%F %T' 2>/dev/null || cat "$STAMP" 2>/dev/null)"
      echo "源：$URL"
      sed 's/^/  /' "$STATE520"
    else
      echo "还没有自动表数据，跑 sh gh520.sh sync"
    fi
    ;;
  *)
    echo "用法：sh gh520.sh sync | maybe | check | show"
    ;;
esac
