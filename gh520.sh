#!/system/bin/sh
# 自动更新 hosts 表同步（v1.4.1）
#
# 数据源 https://raw.hellogithub.com/hosts —— GitHub520 项目对外发布的自动更新表，
# 每十几分钟刷新一次（头部有 "Update time"），所以模块里不再内置任何固定快照。
# 拉到后转成「域名 IP」格式写进 /data/adb/ghsni/acc，再重写 hosts。
#
# 为什么以前不行：hosts 文件在 /data/adb 下，SELinux 标签是 adb_data_file，
# 普通进程读不到，写了等于没写。v1.4.0 起 write_hosts 会把标签改成 system_file，
# 这条通路才真正生效。
#
# github.com 因为有校验：加速表给的 IP 先做一次 TLS 建连，不通就按
# GHACC_GH_FALLBACK 里的候选顺序换一个能通的写进去，避免表更新倒退成不可达 IP。
#
# 用法：
#   sh gh520.sh sync     立即拉取并应用
#   sh gh520.sh maybe    距上次超过 GHACC_MAX_AGE 才拉（哨兵每轮调用）
#   sh gh520.sh check    只校验 hosts 里 github.com 的 IP 还通不通，不通就换候选（哨兵每轮调用）
#   sh gh520.sh show     显示当前加速表段内容
#
MODDIR=${0%/*}
[ "$MODDIR" = "$0" ] && MODDIR=/data/adb/modules/github-sni-bypass

# v3.4.4：锁路径被占成目录时自愈。实测锁文件路径上残留同名目录，会让 `echo $$ > $PG_LOCK`
# 失败、所有实例都以为拿到了锁，4 个 `check` 同时重建规则表（443 涨到 35 条、与 QUIC 对不上）。
[ -d /data/local/tmp/gh520.lock ] && rm -rf /data/local/tmp/gh520.lock 2>/dev/null

[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
[ -f "$MODDIR/lib/env.sh" ] && . "$MODDIR/lib/env.sh"
[ -f "$MODDIR/probe.sh" ] && . "$MODDIR/probe.sh"
[ -f "$MODDIR/hosts-conf.sh" ] && . "$MODDIR/hosts-conf.sh"

URL=${GHACC_URL:-https://raw.hellogithub.com/hosts}
# v2.0.3：数据源改成候选池。原来只认 GHACC_URL 单源，主力源 403/超时（实测偶发连续 000）
# 时哨兵只能一直吃旧表，表里的死 IP 无人纠正。现在按 GHACC_URLS 顺序试，第一个拿到有效表的就用。
URLS=${GHACC_URLS:-$URL}
SRCN=$ACC_SRC
STAMP=$ACC_STAMP
BAD=$ACC_BAD
MAXAGE=${GHACC_MAX_AGE:-7200}
FB=${GHACC_GH_FALLBACK:-"20.205.243.166 20.27.177.113 20.233.83.145 4.237.22.38 20.26.156.215 140.82.112.3 140.82.114.3"}
RAW=/data/local/tmp/.gh520.raw
RAWALL="$RAW.all"
LOG=${LOG:-/data/adb/ghsni/log}

log() { pb_log acc "$*"; }

# v1.6.10：gh520 也要互斥。热加载 / 开机时 service.sh 会拉起 dns-sync → gh520 maybe，
# 这时若手动跑 sync，两个实例共用 $RAW / $RAW.pins / $CF 这些固定临时路径，
# 会互相删、读到对方半截结果。实测：两个实例同时跑时同一域名被删两次，最后 .pins 被
# 另一个 mv 走，报 `mv: bad ... .t: No such file or directory` 和「已更新  条」。
PG_LOCK=/data/local/tmp/gh520.lock
PG_LOCKD="$PG_LOCK.d"
gh_lock() {
  if ! mkdir "$PG_LOCKD" 2>/dev/null; then
    lp=$(cat "$PG_LOCK" 2>/dev/null)
    if [ -n "$lp" ] && [ -r "/proc/$lp/cmdline" ] && \
       tr '\0' ' ' < "/proc/$lp/cmdline" 2>/dev/null | grep -q 'gh520'; then
      _c=$(tr '\0' ' ' < "/proc/$lp/cmdline" 2>/dev/null | cut -c1-90)
      # v2.2.0：同一持锁者同一分钟内只记一条。撞锁本身是正常互斥，日志只用来定位「是谁」，不用来计数
      _sig="$lp-$(date +%H%M)"
      if [ "$_sig" != "$(cat /data/local/tmp/gh520.locksig 2>/dev/null)" ]; then
        echo "$_sig" > /data/local/tmp/gh520.locksig
        pb_logf acc "另一个实例正在跑（pid=$lp，$_c），本次跳过"
      fi
      return 1
    fi
    rm -rf "$PG_LOCKD"; rm -rf "$PG_LOCK"
    mkdir "$PG_LOCKD" 2>/dev/null || return 1
  fi
  echo $$ > "$PG_LOCK"
  return 0
}
gh_unlock() { rm -rf "$PG_LOCK"; rmdir "$PG_LOCKD" 2>/dev/null; }

# 拉取：必须用 uid 2000（root 命中 uid0 RETURN 绕开重定向，直连会被 SNI 阻断）
# v3.0.6：fetch_one 改成「URL + 输出文件」两个参数，供并发拉取用。
# 原来写死 $RAW，多个源并发时会互相踩写。
fetch_one() { # url outfile -> 0 = 拿到可解析的表（内容已写入 $2）
  su 2000 -c "curl -s -m 25 -L '$1'" 2>/dev/null > "$2"
  [ -s "$2" ] || return 1
  # 至少 3 条「IP + github 域名」才认。旧写法只 grep -c 且忽略返回值，403 页/半截响应也能过
  n=$(awk 'NF >= 2 && $1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && tolower($0) ~ /github/ {c++} END {print c + 0}' "$2" 2>/dev/null)
  [ "${n:-0}" -ge 3 ] || return 1
  return 0
}

# v2.1.5：多源全拉合并。原来第一个成功就 return，其余源根本不拉，只有别源才有的域名就补不上。
# 现在每个源都拉、按行堆到一起，随后 parse 再按域名去重（先到先得，源顺序即优先级）。
# v3.0.6：改成并发拉取。原来逐源串行、每源 -m 25，主力源超时要空等满 25s 才轮到下一个，
# 冷启动/刷新时多源就白等几十秒。现在同时拉、一起等，总耗时 = 最慢的那个源（≤25s）。
# 合并顺序仍按 URLS 里的源顺序拼接，去重优先级不变。
fetch() {
  _fd=${GHSNI_TMP:-/data/local/tmp}/.ghsni-520f.$$
  rm -rf "$_fd"; mkdir -p "$_fd" 2>/dev/null
  _tried=0; _ok=0
  i=0
  for _u in $URLS; do
    i=$((i+1)); _tried=$((_tried + 1))
    ( fetch_one "$_u" "$_fd/$i.raw" && : > "$_fd/$i.ok" ) &
  done
  wait
  rm -f "$RAWALL"
  i=0
  for _u in $URLS; do
    i=$((i+1))
    if [ -f "$_fd/$i.ok" ]; then
      _ok=$((_ok + 1))
      cat "$_fd/$i.raw" >> "$RAWALL" 2>/dev/null
      log "拉取成功：$_u（$(wc -l < "$_fd/$i.raw") 行）"
    else
      log "拉取失败（空响应或解析不出条目）：$_u"
    fi
  done
  rm -rf "$_fd"
  if [ "$_ok" -eq 0 ]; then
    log "候选池 $_tried 个源全部失败，保留旧表"
    rm -f "$RAWALL"
    return 1
  fi
  mv "$RAWALL" "$RAW"
  printf '%s\n' "${_ok} 源合并" > "$SRCN" 2>/dev/null
  log "合并 ${_ok}/${_tried} 个源，去重前 $(wc -l < "$RAW") 行"
  return 0
}

# 当前生效的源（show / 日志用）
src_name() {
  if [ -s "$SRCN" ]; then cat "$SRCN"; else echo "$URL"; fi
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
# v1.6.9：底层统一走 probe.sh（pb_one），本文件不再自带 curl 与响应码判定。
probe_gh_info() { # ip -> 输出 "code time"（旧调用方要的两列，这里从 pb_one 换回来）
  set -- $(pb_one github.com "$1" 10)
  [ -z "$1" ] && set -- 000 0 0
  echo "$1 $3"
}

# v1.6.1：github.com 只该落在 GitHub 主站段。实测出现过表里给出 13.107.42.16
# （那是 api 的 IP），探针当时还放行了，结果 github.com 直接 000。
gh_main_ip() { # ip -> 0 = 主站段
  case "$1" in
    20.*|140.82.*|4.237.*|192.30.*|143.55.*) return 0 ;;
  esac
  return 1
}

# 两次探测、间隔 3 秒都通过才算稳定。加速表里确实出现过「能建连但几秒后就超时」的 IP
probe_gh_stable() {
  pb_stable github.com "$1" 2 3
}

# 把某个表文件里的 github.com 换成指定 IP
set_gh_ip() { # file ip -> 1 = 被拒（不在主站段）
  # v1.6.11：写前硬校验。日志曾出现「已切到 192.0.66.2」——那是 github.blog 的 IP，
  # gh_main_ip 本应判否，但它仍然进了表：说明过滤只加在调用处、没有守到写入点。
  # 现在把门禁钉在唯一写入口上，任何调用路径都绕不过去。
  if ! gh_main_ip "$2"; then
    log "拒绝把 github.com 钉到 $2（不在 GitHub 主站段）"
    return 1
  fi
  pb_atomic "$1" awk -v ip="$2" '$1 == "github.com" {print $1, ip; next} {print}' "$1"
}

# 记录/查询「这条 IP 最近失败过」：24 小时内的记录直接跳过，避免每次刷新又把死 IP 写回来
# v2.1.7：实现收进 probe.sh（pb_bad_put / pb_bad_has），这里只留薄包装
bad_put() { pb_bad_put "$BAD" "$1"; }
bad_has() { pb_bad_has "$BAD" "$1"; }

# v1.6.9：已知不可靠的 github.com IP 固定规避。20.27.177.113 实测间歇 RST
# （同一 IP 连测 10 次挂 2~4 次，失败形态 000@3.05s），但它在通的时候最快，
# 所以 加速表和兜底候选都会一再把它写回，页面就一直「时好时坏」。
# 不想要这个规避时把 config.conf 里 GHACC_GH_AVOID 清空即可。
gh_avoid() { # ip -> 0 = 命中规避名单
  pb_in_list "${GHACC_GH_AVOID:-}" "$1"
}

# v1.6.9：github.com 钉定 IP 的「窗口失败率」。旧逻辑按连续失败计数、成功就清零，
# 于是「通 3 次挂 2 次」这种间歇 RST 的 IP 永远凑不满连续失败，从不被换掉——页面时好时坏。
# 这里保留最近 WIN_N 次探测结果（1 通 / 0 失败），返回当前累计失败数。
WIN=${WIN:-$GH_WIN}
WIN_N=${ST_GH_WIN_N:-6}
gh_win() { # 1|0|reset -> 输出窗口内失败数
  pb_win "$WIN" "$WIN_N" "$1"
}

fix_gh() {
  cur=$(awk '$1 == "github.com" {print $2; exit}' "$RAW.pins")
  [ -z "$cur" ] && return 0
  # v1.6.1：不在主站段的一律不信（表里混进别的服务 IP 时，探针可能碰巧放行）
  if ! gh_main_ip "$cur"; then
    log "github.com $cur 不在 GitHub 主站段，按不可信处理，改试兜底候选"
  elif gh_avoid "$cur"; then
    log "github.com $cur 在规避名单（已知间歇 RST），改试兜底候选"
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
  # v2.2.8：候选改成三级兜底——常规 → 规避名单 → 24h 坏名单重测。
  # 实测坑：20.233.83.145 全死时，能用的 20.27.177.113 恰在 GHACC_GH_AVOID 里被硬跳过，
  # 其余候选又都挂在 24h 坏名单，于是「兜底候选全不可用，保留 cur」，主站一直 000，
  # 而同一时刻 20.27.177.113 连测 3/3 都是 200/0.4s。规避/坏名单只是「优先级降级」，
  # 不能变成「永久禁用」，否则网络条件一变，好 IP 就再也选不回来。
  tested=""
  for mode in normal avoid bad; do
    for ip in $FB; do
      gh_main_ip "$ip" || continue
      [ "$ip" = "$cur" ] && continue
      case " $tested " in *" $ip "*) continue ;; esac
      case "$mode" in
        normal) gh_avoid "$ip" && continue; bad_has "$ip" && continue ;;
        avoid)  gh_avoid "$ip" || continue; bad_has "$ip" && continue ;;
        bad)    ;;
      esac
      tested="$tested $ip"
      if probe_gh_stable "$ip"; then
        set_gh_ip "$RAW.pins" "$ip"
        log "github.com 已改为 $ip（$mode 级候选）"
        return 0
      fi
    done
  done
  log "全部候选都探测失败，github.com 保留 $cur"
  return 0
}

# v1.6.11：交叉判定——「这一个 IP 死了」和「整条链路在限速」在单点上的形态一模一样
# （都是 000@3s），但处置完全相反：单点死要立刻换 IP，整链限速换谁都一样、换了还会把好 IP
# 写进 24h 坏名单。所以失败时拿另一个 GitHub 域做对照：它通 = 单点故障（可以换），
# 它也不通 = 链路问题（只冷却，不换）。
# v3.5.10：对照域必须与被判定域不同。
# 实测缺陷：判 raw 不通时，对照回退到 raw 自己，取的是同一个死 IP，必然也 000，
# 于是判成「整链限速·本轮不换」，死 IP 被长期钉住（raw/objects 连续 000 十秒超时，
# 模型侧 000 而模块自己重选从未发生）。现在把待判域排除掉，并补 github.com 作末位对照
# （它有独立轮换，链路正常时几乎总可用）。
gh_cross_ok() { # [$1=被判定域，跳过它] -> 0 = 对照域可用（判为单点故障）
  [ "${ST_GH_CROSS:-1}" = "1" ] || return 1
  for _cd in ${ST_GH_CROSS_DOMAIN:-api.github.com} raw.githubusercontent.com github.com; do
    [ -n "$1" ] && [ "$_cd" = "$1" ] && continue
    _ci=$(awk -v d="$_cd" '$1 == d {print $2; exit}' "$STATE_ACC" 2>/dev/null)
    [ -z "$_ci" ] && _ci=$(awk -v d="$_cd" '$1 == d {print $2; exit}' "$STATE" 2>/dev/null)
    [ -z "$_ci" ] && continue
    set -- $(pb_one "$_cd" "$_ci" 8)
    [ -z "$1" ] && continue
    pb_code_ok "$_cd" "$1" && return 0
  done
  return 1
}

# 运行时校验（哨兵每轮调用）：hosts 里 github.com 的 IP 还通不通，不通就换
# v1.6.1：区分失败类型。000 + 2.5~4.2 秒是这段链路被限速的特征（实测：被判「不通」的
# 20.27.177.113 同时手动直测是 200 / 1.1MB/s），这时换 IP 只会把好节点换掉、还平白记一条坏名单；
# 现在只进冷却，等它自己好。只有「快速失败 / 非 2xx」才真的换候选。
# v1.6.11：加 HEAD 轻探（省流量）+ 交叉判定（区分单点死与整链限速，单点死立即换）。
do_check_locked() {
  [ "${GHACC:-1}" = "1" ] || return 0
  [ -f "$STATE_ACC" ] || return 0
  cur=$(awk '$1 == "github.com" {print $2; exit}' "$STATE_ACC")
  [ -z "$cur" ] && return 0
  # v1.6.9：规避名单里的 IP 不看这次通不通，直接换掉（它通的时候也只是一时）
  if gh_avoid "$cur"; then
    log "运行时校验：github.com $cur 在规避名单，直接换候选"
    code=000; rt=0; nfail=${ST_GH_WIN_FAIL:-3}
  else
    # v1.6.11：高频巡检先 HEAD（只回几百字节响应头），过了就不必拉 95KB 首页
    if [ "${ST_GH_HEAD:-1}" = "1" ]; then
      h=$(pb_head github.com "$cur"); hcode=${h%% *}
      case "$hcode" in
        200|301|302)
          pr_set gh_stall 0
          gh_win 1 >/dev/null
          return 0 ;;
      esac
      log "运行时校验：HEAD 未通过（${hcode}），改用 GET 确证"
    fi
    o=$(probe_gh_info "$cur"); code=${o%% *}; rt=${o##* }
    case "$code" in
      200|301|302)
        pr_set gh_stall 0
        gh_win 1 >/dev/null
        return 0 ;;
    esac
    # v1.6.9：先记一次失败，再按窗口失败率判定。000 + 2.5~4.2s 是 RST/限速共有的形态，
    # 单次无法区分，靠最近 WIN_N 次里失败几次来分辨「偶发限速」与「IP 不可靠」。
    nfail=$(gh_win 0)
  fi
  lim=${ST_GH_WIN_FAIL:-3}
  # v1.6.11：交叉判定结果决定这次失败是「单点死」还是「整链限速」
  cross=0
  gh_cross_ok && cross=1
  if [ "$code" = "000" ] && awk -v t="$rt" 'BEGIN{exit !(t+0 >= 2.5 && t+0 <= 4.2)}' && [ "$nfail" -lt "$lim" ] && [ "$cross" = "0" ]; then
    pr_set cooldown_until $(( $(date +%s) + 300 ))
    log "运行时校验：github.com $cur 000@${rt}s（最近 ${WIN_N} 次里第 ${nfail} 次失败，阈值 ${lim}；对照域也不通，判为整链限速），暂不换 IP"
    return 1
  fi
  if [ "$code" = "000" ] && awk -v t="$rt" 'BEGIN{exit !(t+0 >= 2.5 && t+0 <= 4.2)}' && [ "$cross" = "1" ]; then
    log "运行时校验：github.com $cur 000@${rt}s，但对照域正常 → 判为单点故障，立即换 IP"
  elif [ "$code" = "000" ] && awk -v t="$rt" 'BEGIN{exit !(t+0 >= 2.5 && t+0 <= 4.2)}'; then
    log "运行时校验：github.com $cur 最近 ${WIN_N} 次里失败 ${nfail} 次（≥${lim}），判为不可靠 IP，开始换候选"
  else
    pr_set gh_stall 0
    log "运行时校验：github.com $cur 不通（http=$code ${rt}s），开始换候选"
  fi
  bad_put "$cur"
  # v1.6.9：候选并发测速后按最快优先逐个二次确认，不再「取第一个能连上的」
  best=$(pb_batch github.com $FB 2>/dev/null | awk -F'|' '$2 == 1 {print $4 " " $1}' | sort -n | awk '{print $2}')
  # v2.2.8：与 fix_gh 同一条修正——规避名单与 24h 坏名单只做「优先级降级」，不能永久禁用。
  # 这里才是哨兵每 120 秒真正走的路径（fix_gh 只在启动/手动 check 时走）。实测坑：
  # 唯一活着的 20.27.177.113 恰在 GHACC_GH_AVOID 里、其余候选都在坏名单，逐个硬跳过之后
  # 只剩「候选全不通，暂不改动」，主站就一直挂在已被 RST 的 IP 上，表现成「间歇不通」。
  tested=""
  # v3.1.0：快速通道——直接取并发测速（pb_batch，走 uid2000 代理口径）里当下最快的一个，
  # 单次 HEAD 且在 2.5s 内通过就写入。
  # 旧实现每个候选都走 pb_stable（两次探测 + 间隔 3 秒，串行），实测封锁窗口里整轮要 50~60 秒，
  # 而主站候选 IP 现在每 1~2 分钟就被 RST，等这一轮跑完新 IP 也死了，表现为「一直在换、一直 000」。
  # 单次确认足够：60 秒后还会再检一次，误选也会被下一轮纠正。
  first=""
  for ip in $best; do gh_main_ip "$ip" || continue; first=$ip; break; done
  if [ -n "$first" ] && [ "$first" != "$cur" ]; then
    _h=$(pb_head github.com "$first" 2>/dev/null); _hc=${_h%% *}; _ht=${_h##* }
    case "$_hc" in
      200|301|302)
        if awk -v t="${_ht:-9}" 'BEGIN{exit !(t + 0 < 2.5)}'; then
          if set_gh_ip "$STATE_ACC" "$first"; then
            write_hosts
            pr_set gh_stall 0
            gh_win reset >/dev/null
            log "github.com 已切到 $(awk '$1 == "github.com" {print $2; exit}' "$STATE_ACC")（并发测速首选，HEAD ${_hc}@${_ht}s）"
            return 0
          fi
        fi ;;
    esac
  fi
  cands="$best $FB"
  _tried=0
  for mode in normal avoid bad; do
    for ip in $cands; do
      gh_main_ip "$ip" || continue
      [ "$ip" = "$cur" ] && continue
      case " $tested " in *" $ip "*) continue ;; esac
      case "$mode" in
        normal) gh_avoid "$ip" && continue; bad_has "$ip" && continue ;;
        avoid)  gh_avoid "$ip" || continue; bad_has "$ip" && continue ;;
        bad)    ;;
      esac
      tested="$tested $ip"
      _tried=$((_tried + 1))
      [ "$_tried" -gt 3 ] && break
      if probe_gh_stable "$ip"; then
        set_gh_ip "$STATE_ACC" "$ip" || continue
        write_hosts
        pr_set gh_stall 0
        gh_win reset >/dev/null
        # v1.6.11：日志回读表里真实值，不再用循环变量——并发时表可能已被另一实例改写，
        # 「日志说切到 A、表里是 B」就是这么来的。
        now_ip=$(awk '$1 == "github.com" {print $2; exit}' "$STATE_ACC" 2>/dev/null)
        log "github.com 已切到 ${now_ip:-$ip}（$mode 级候选，hosts 已重写）"
        return 0
      fi
    done
  done
  log "运行时校验：候选全不通（可能是链路整体限速），暂不改动"
  return 1
}

# v2.2.2：这里**不能**再加锁。锁已经由 case 分发层统一加过（510-511 行，含 trap）。
# 旧写法在函数内又 gh_lock 一次，第二次必然撞上自己刚建的锁 → return 0，
# 于是每个 check 进程都在第一行空转退出，github.com 复检从未真正执行过。
# 现场证据：每 120 秒一条撞锁日志，撞锁者 pid 与持锁者 pid 完全相同、启动时刻也相同。
do_check() {
  do_check_locked
  do_check_res
}

# v3.0.7：资源域（raw / avatars / objects）也做 120s 级快速自愈，不再只等 1 小时 tick 的
# 3 次窗口。实测运营商会对 185.199 内容段整段轮换封锁：raw 钉在 185.199 时会 000 一小时以上，
# 而同一时刻 151.101.48.133 是 301/0.6s。这里单域短探 + 对照域交叉判定：
# 该域不通、但链路正常（对照域通）= 单段故障 → 只重选这一个域，不动其它域、不触发全局换节点。
do_check_res() {
  [ "${ST_RES_FASTCHECK:-1}" = "1" ] || return 0
  [ -f "$STATE" ] || return 0
  _fixed=0
  while read -r _d _ip; do
    case "$_d" in \#*) continue ;; esac
    [ -z "$_d" ] && continue
    [ -z "$_ip" ] && continue
    case "$_d" in
      raw.githubusercontent.com|avatars.githubusercontent.com|objects.githubusercontent.com) ;;
      *) continue ;;
    esac
    pb_fatal "$_d" || continue
    # 资源域 IP 多半不在 GH_COVER，必须走 pb_batch（它会补 /32），pb_one 会退回直连被 SNI 阻断。
    _o=$(pb_batch "$_d" "$_ip" 2>/dev/null | awk -F'|' -v x="$_ip" '$1 == x')
    _a=$(printf '%s' "$_o" | cut -d'|' -f2)
    _c=$(printf '%s' "$_o" | cut -d'|' -f3)
    _ar=$(printf '%s' "$_o" | cut -d'|' -f6)
    [ "$_ar" = "0" ] && pb_drop_route "$_ip"
    [ "$_a" = "1" ] && continue
    [ "${_c:-000}" != "000" ] && continue
    # 000 再给一次机会：并发补路由的竞态和瞬时抖动都会造出 000@0.0x 秒的假失败。
    sleep 1
    _o=$(pb_batch "$_d" "$_ip" 2>/dev/null | awk -F'|' -v x="$_ip" '$1 == x')
    _a=$(printf '%s' "$_o" | cut -d'|' -f2)
    _ar=$(printf '%s' "$_o" | cut -d'|' -f6)
    [ "$_ar" = "0" ] && pb_drop_route "$_ip"
    [ "$_a" = "1" ] && continue
    if ! gh_cross_ok "$_d"; then
      log "资源域校验：$_d $_ip 不通，对照域也不通（整链限速），本轮不换"
      continue
    fi
    _fixed=$((_fixed + 1))
    _max=${ST_RES_FASTCHECK_MAX:-2}
    [ "$_max" -gt 0 ] && [ "$_fixed" -gt "$_max" ] && break
    log "资源域校验：$_d 钉定 $_ip 不通（对照域正常），单独重选该域"
    sh "$MODDIR/rotate.sh" reprobe "$_d" >>"$LOG" 2>&1
  done < "$STATE"
  return 0
}

# v1.6.1：抽样实测。加速表是第三方给的，除 github.com 外其它条目从来没验证过。
# 每次 sync 后随机抽 N 条（默认 6）打一次真实请求：失败的条目从表里剔除并记 24h 坏名单，
# 避免「表里写了个死 IP」长期占着一条 hosts 记录。抽样而不是全测，是为了不把 39 条请求一次打出去。
probe_dom() { # domain ip -> 0 可用
  # v1.6.5：401/403 也算「服务器活着」——cloud.githubusercontent.com 回 403 AccessDenied、
  # central.github.com 回 401，都是 TLS 与 HTTP 正常、只是要鉴权，以前被判失败会误删正常条目
  # v1.6.9：判定口径改由 probe.sh 的 pb_code_ok 统一给（它已含 401/403）。
  # 注意 set -- 会覆盖 $1/$2，域名必须先存进 _d。
  _d=$1; _ip=$2
  set -- $(pb_one "$_d" "$_ip" "${GHACC_SAMPLE_T:-6}")
  pb_code_ok "$_d" "$1"
}

sample_check() { # 就地在 $RAW.pins 上剔除实测失败的条目
  n=${GHACC_SAMPLE:-6}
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

# v1.6.10：全量可用性过滤（默认）。逐个域名并发实测（pb_batch），新逻辑：
#   1) 按域名分组，跳过 github.com（它由 fix_gh 单独双次校验）
#   2) 首测失败 → 用 pb_stable 复测 N 次（默认 2 次、间隔 2s），分开「限速抽风」与「IP 真死」
#   3) 复测仍失败 → 记 24h 坏名单；只有「24h 内已经失败过一次」（即第二次撞上）才真正从表里删
#   4) 表已偏少（≤12 条）时一律保留，不删
# 为什么从抽样升级成全量：抽样只抽 6 条，剩下的死 IP 会长期占着 hosts，而 hosts 是逐域名精确匹配的，
# 一条死记录就是一个打不开的域名。全量成本约 1 次 sync 多几十秒，2 小时一轮可以接受。
full_check() { # 就地在 $RAW.pins 上剔除确认失败的条目
  [ -f "$RAW.pins" ] || return 0
  total=$(wc -l < "$RAW.pins" 2>/dev/null)
  [ "${total:-0}" -le 1 ] 2>/dev/null && return 0
  CF=/data/local/tmp/.gh520.full
  rm -f "$CF" "$CF.doms"
  awk '$1 != "github.com" {print $1}' "$RAW.pins" | sort -u > "$CF.doms" 2>/dev/null
  [ -s "$CF.doms" ] || { rm -f "$CF" "$CF.doms"; return 0; }
  # v3.0.6：首测由「逐域串行」改成「多域并行」。原来一个域一个域地 pb_batch，
  # 27 个域光排队就要四十秒左右。现在同时探几个域，每个域内部仍是 pb_batch（域内并发 6 个 IP）。
  # 关键：pb_batch 的中间目录是 "${PB_TMP}.$$"，同一个父 shell 派生的子 shell 里 $$ 相同，
  # 多域并行会共用目录互相 rm -rf —— 所以每个域必须给独立的 PB_TMP 前缀（见下面的 p$_dn）。
  # 判定口径不变：每个域仍走 pb_batch 的补路由/撤路由与响应码规则，只是域与域之间重叠等待。
  FC="${GHSNI_TMP:-/data/local/tmp}/.gh520-fc.$$"
  rm -rf "$FC"; mkdir -p "$FC" 2>/dev/null
  _fconc=${GHACC_FCONC:-2}
  case "$_fconc" in ''|*[!0-9]*) _fconc=2 ;; esac
  [ "$_fconc" -ge 1 ] 2>/dev/null || _fconc=2
  _dn=0; _fn=0
  while read -r d; do
    [ -z "$d" ] && continue
    ips=$(awk -v d="$d" '$1 == d {print $2}' "$RAW.pins")
    [ -z "$ips" ] && continue
    _dn=$((_dn + 1))
    (
      PB_TMP="$FC/p$_dn" pb_batch "$d" $ips 2>/dev/null | while IFS='|' read -r ip alive code rt spd added; do
        [ -z "$ip" ] && continue
        [ "$added" = "1" ] && pb_drop_route "$ip"
        printf '%s|%s|%s|%s|%s\n' "$d" "$ip" "$alive" "$code" "$rt" >> "$FC/res"
      done
    ) &
    _fn=$((_fn + 1))
    [ "$_fn" -ge "$_fconc" ] && { wait; _fn=0; }
  done < "$CF.doms"
  wait
  [ -f "$FC/res" ] && cat "$FC/res" >> "$CF"
  rm -rf "$FC"
  [ -s "$CF" ] || { rm -f "$CF" "$CF.doms"; return 0; }
  n_retry=${GHACC_FCHECK_RETRY:-2}
  gap=${GHACC_FCHECK_GAP:-2}
  okn=0; failn=0
  : > "$CF.del"
  # v3.0.6：失败条目复测改并发。原来逐条串行，每条 pb_stable 要跑 n_retry 次、每次之间还睡 gap，
  # 限速期失败条目一多（实测 30 条量级）一轮就要上百秒。判定口径不变——每条仍走 pb_stable 的
  # 重试次数与间隔，只是不同条目之间并行。并发度 GHACC_FCHECK_CONC 默认 3，别开太大：
  # 复测本来就集中在疑似限速期，瞬时连接数拉高会放大误判（虽然整体失败率保护仍会挡住误删）。
  RF="$CF.retry"; rm -f "$RF"
  _conc=${GHACC_FCHECK_CONC:-3}
  _rn=0
  while IFS='|' read -r d ip alive code rt; do
    [ -z "$ip" ] && continue
    if [ "$alive" = "1" ]; then printf '1|%s|%s\n' "$d" "$ip" >> "$RF"; continue; fi
    (
      if pb_stable "$d" "$ip" "$n_retry" "$gap"; then printf '1|%s|%s\n' "$d" "$ip"
      else printf '0|%s|%s\n' "$d" "$ip"; fi
    ) >> "$RF" &
    _rn=$((_rn + 1))
    [ "$_rn" -ge "$_conc" ] && { wait; _rn=0; }
  done < "$CF"
  wait
  while IFS='|' read -r st d ip; do
    [ -z "$ip" ] && continue
    if [ "$st" = "1" ]; then okn=$((okn + 1)); continue; fi
    failn=$((failn + 1))
    if bad_has "$ip"; then
      # 24h 内已经失败过一次 → 这次仍失败，先列为「待删」，是否真删由下面的整体失败率决定
      printf '%s|%s\n' "$d" "$ip" >> "$CF.del"
    else
      log "全量过滤：$d $ip 首测+复测均失败（首次，记坏观望，不删）"
    fi
    bad_put "$ip"
  done < "$RF"
  rm -f "$RF"
  ndel=$(wc -l < "$CF.del" 2>/dev/null); ndel=${ndel:-0}
  # v1.6.10：整体失败率保护。限速期里「测不通」和「IP 真死」长得一样，如果这一轮失败过半，
  # 一律只记坏名单、不删表——否则一次 2 小时的限速就能把整张表删空，页面反而更差。
  if [ "$ndel" -gt 0 ]; then
    if [ "${total:-0}" -gt 0 ] && [ "$failn" -gt $((total / 2)) ]; then
      log "全量过滤：本轮失败 ${failn}/${total}（超过半数），疑似限速期，${ndel} 条只记坏名单、不删表"
    elif [ "${total:-0}" -le 12 ]; then
      log "全量过滤：表已偏少（${total} 条），${ndel} 条失败条目保留观望"
    else
      while IFS='|' read -r d ip; do
        [ -z "$d" ] && continue
        if awk -v d="$d" -v ip="$ip" '!($1 == d && $2 == ip)' "$RAW.pins" > "$RAW.pins.t" 2>/dev/null && mv -f "$RAW.pins.t" "$RAW.pins" 2>/dev/null; then
          total=$((total - 1))
          log "全量过滤：$d $ip 复测仍失败（24h 内已失败过），已从表里删除"
        else
          log "全量过滤：$d $ip 复测仍失败，但删表失败（临时文件异常），本次保留"
        fi
      done < "$CF.del"
    fi
  fi
  rm -f "$CF" "$CF.doms" "$CF.del"
  log "全量过滤：${okn} 通 / ${failn} 失败（表余 ${total} 条）"
  return 0
}

# v1.6.11：githubassets 选优。首屏 JS/CSS 全在这个域，加速表给的 IP 从不按速度挑，
# 实测同段内地址能差一倍（根路径 90KB：.110.215 0.95s vs .109.215 1.80s）。
# sync 落表后用真实首页量一次带宽再定，避免一直钉在一个慢地址上。
fix_assets() {
  d=github.githubassets.com
  [ -f "$STATE_ACC" ] || return 0
  cur=$(awk -v d="$d" '$1 == d {print $2; exit}' "$STATE_ACC")
  [ -z "$cur" ] && return 0
  cands="${ST_ASSET_CANDS:-185.199.108.215 185.199.109.215 185.199.110.215 185.199.111.215}"
  min=${ST_ASSET_MIN_KBPS:-30}
  best=$(pb_batch "$d" $cands 2>/dev/null | awk -F'|' -v m="$min" '$2 == 1 && $5 + 0 >= m + 0 {print $5 " " $1}' | sort -nr | awk 'NR==1 {print $2}')
  [ -z "$best" ] && { log "githubassets 选优：没有达到 ${min}KB/s 的候选，保留 $cur"; return 0; }
  [ "$best" = "$cur" ] && { log "githubassets 选优：$cur 仍是最优，不动"; return 0; }
  pb_atomic "$STATE_ACC" awk -v d="$d" -v ip="$best" '$1 == d { $2 = ip } { print }' "$STATE_ACC"
  log "githubassets 选优：$cur → $best"
  return 0
}

do_sync() {
  if ! fetch; then
    log "拉取失败（网络或源不可用），保留旧表"
    rm -f "$RAW"
    return 1
  fi
  parse > "$RAW.parsed"
  _raw_n=$(wc -l < "$RAW.parsed")
  # v2.1.5：三源合并后同一域名可能出现多个 IP，hosts 一个域名只能落一条，
  # 按先到先得保留第一个（源顺序即优先级），其余丢弃，避免同域多行互相覆盖。
  awk '!seen[$1]++' "$RAW.parsed" > "$RAW.pins"
  rm -f "$RAW.parsed"
  n=$(wc -l < "$RAW.pins")
  log "去重：原始 ${_raw_n} 条 → 按域名去重后 ${n} 条"
  if [ "$n" -lt 3 ]; then
    log "解析结果只有 $n 条，判定异常，保留旧表"
    rm -f "$RAW" "$RAW.pins"
    return 1
  fi
  fix_gh
  # v1.6.10：默认全量过滤；GHACC_FULL_CHECK=0 才退回旧的随机抽样
  if [ "${GHACC_FULL_CHECK:-1}" = "1" ]; then full_check; else sample_check; fi
  n=$(wc -l < "$RAW.pins")
  mv "$RAW.pins" "$STATE_ACC"
  # v1.6.11：落表后按真实带宽给首屏资产域选优，再把图片组统一到 avatars 的钉定上
  fix_assets
  hosts_align_groups
  date +%s > "$STAMP"
  rm -f "$RAW"
  write_hosts
  log "已更新 $n 条加速表记录（源 $(src_name)，hosts 已重写）"
}

do_maybe() {
  [ "${GHACC:-1}" = "1" ] || return 0
  last=$(cat "$STAMP" 2>/dev/null)
  now=$(date +%s)
  if [ -n "$last" ] && [ "$((now - last))" -lt "$MAXAGE" ]; then return 0; fi
  do_sync
}

case "$1" in
  sync|maybe|check)
    gh_lock || exit 0
    trap 'gh_unlock' EXIT INT TERM
    ;;
esac

case "$1" in
  sync) do_sync ;;
  maybe) do_maybe ;;
  check) do_check ;;
  show)
    if [ -f "$STATE_ACC" ]; then
      echo "最后更新：$(date -d "@$(cat "$STAMP" 2>/dev/null)" '+%F %T' 2>/dev/null || cat "$STAMP" 2>/dev/null)"
      echo "当前源：$(src_name)"
      echo "候选池：$URLS"
      sed 's/^/  /' "$STATE_ACC"
    else
      echo "还没有加速表数据，跑 sh gh520.sh sync"
    fi
    ;;
  *)
    echo "用法：sh gh520.sh sync | maybe | check | show"
    ;;
esac
