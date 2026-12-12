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
# 绝对化：用相对路径启动（cd 到模块目录后 sh ./service.sh）时 "${0%/*}" 是 "."，
# 会让「按模块路径找进程」这类判断全部失效——实测哨兵被数成 0 个、重复实例清不掉。
MODDIR=$(cd "${0%/*}" 2>/dev/null && pwd)
[ -f "$MODDIR/module.prop" ] || MODDIR=/data/adb/modules/github-sni-bypass

# v3.4.4：锁路径被占成目录时自愈。实测锁文件路径上残留同名目录，会让 `echo $$ > $PG_LOCK`
# 失败、所有实例都以为拿到了锁，4 个 `check` 同时重建规则表（443 涨到 35 条、与 QUIC 对不上）。
[ -d /data/local/tmp/gh520.lock ] && rm -rf /data/local/tmp/gh520.lock 2>/dev/null

[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
[ -f "$MODDIR/lib/env.sh" ] && . "$MODDIR/lib/env.sh"
[ -f "$MODDIR/probe.sh" ] && . "$MODDIR/probe.sh"
[ -f "$MODDIR/hosts-conf.sh" ] && . "$MODDIR/hosts-conf.sh"
[ -f "$MODDIR/resolve.sh" ] && . "$MODDIR/resolve.sh"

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

# v1.6.10：gh520 也要互斥。热加载 / 开机时 service.sh 会拉起 gh520 maybe，
# 这时若手动跑 sync，两个实例共用 $RAW / $RAW.cand / $CF 这些固定临时路径，
# 会互相删、读到对方半截结果。实测：两个实例同时跑时同一域名被删两次，最后候选表被
# 另一个 mv 走，报 `mv: bad ... .t: No such file or directory` 和「已更新  条」。
PG_LOCK=/data/local/tmp/gh520.lock
PG_LOCKD="$PG_LOCK.d"
gh_lock() { # [最多等几秒] 默认 0 = 拿不到就退出
  _wait=${1:-0}
  _w=0
  while :; do
    if mkdir "$PG_LOCKD" 2>/dev/null; then
      echo $$ > "$PG_LOCK"
      return 0
    fi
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
      [ "$_w" -ge "$_wait" ] && return 1
      sleep 2; _w=$((_w + 2))
      continue
    fi
    # v3.7.5：原来「锁目录存在但 pid 为空」一律 rm -rf，正好命中 mkdir 成功到
    # `echo $$ > lock` 之间的窗口——两个实例互相把对方的锁删掉，于是双双进入临界区：
    # 实测日志里同一条「运行时校验」在同一秒出现两遍，就是两个 check 并行跑。
    # 现在空 pid 先当「正在初始化」等一轮；只有锁目录陈旧（>60 秒）才认定残留并清掉。
    if [ -z "$lp" ]; then
      _mt=$(stat -c %Y "$PG_LOCKD" 2>/dev/null)
      case "${_mt:-}" in ''|*[!0-9]*) _mt=0 ;; esac
      if [ "$_mt" -gt 0 ] && [ $(( $(date +%s) - _mt )) -le 60 ]; then
        [ "$_w" -ge "$_wait" ] && return 1
        sleep 1; _w=$((_w + 1))
        continue
      fi
    fi
    rm -rf "$PG_LOCKD"; rm -rf "$PG_LOCK"
  done
}
gh_unlock() { rm -rf "$PG_LOCK"; rmdir "$PG_LOCKD" 2>/dev/null; }

# 拉取：必须用 uid 2000（root 命中 uid0 RETURN 绕开重定向，直连会被 SNI 阻断）
# v3.0.6：fetch_one 改成「URL + 输出文件」两个参数，供并发拉取用。
# 原来写死 $RAW，多个源并发时会互相踩写。
fetch_one() { # url outfile [errfile] [viafile] -> 0 = 拿到可解析的表（内容已写入 $2）
  # v3.7.1：不再写死 `su 2000 -c curl`。uid2000 的解析一旦失效（实测表外域名全部 000@1ms），
  # 这里会 100% 失败，而失败只记一句「空响应」、随后「保留旧表」，表就静默冻结。
  # 现在统一走 pb_fetch：uid2000 → root 解析 + --resolve 重试 → 非 GitHub 域才 root 直连兜底。
  # 取法与失败原因由调用方指定路径落盘（root 落盘，uid2000 在锁目录里没有写权限）。
  _f1_u=$1; _f1_o=$2; _f1_e=${3:-$2.err}; _f1_v=${4:-$2.via}
  # 记账文件写之前先确保目录在：实测并发实例清理临时目录后，这里的重定向会报
  # 「can't create .../2.err: No such file or directory」，把真实失败原因一起吞掉。
  _f1_put() { # 文件 内容
    [ -d "${1%/*}" ] || mkdir -p "${1%/*}" 2>/dev/null
    printf '%s' "$2" > "$1" 2>/dev/null
  }
  if ! pb_fetch "$_f1_u" "$_f1_o" 25; then
    _f1_put "$_f1_e" "${PB_FETCH_ERR:-未知原因}"
    return 1
  fi
  _f1_put "$_f1_v" "${PB_FETCH_VIA:-unknown}"
  if [ ! -s "$_f1_o" ]; then
    _f1_put "$_f1_e" '空响应（200 但内容为空）'
    return 1
  fi
  # 至少 3 条「IP + github 域名」才认。旧写法只 grep -c 且忽略返回值，403 页/半截响应也能过
  _f1_n=$(awk 'NF >= 2 && $1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && tolower($0) ~ /github/ {c++} END {print c + 0}' "$_f1_o" 2>/dev/null)
  if [ "${_f1_n:-0}" -lt 3 ]; then
    _f1_put "$_f1_e" "内容不含有效条目（${_f1_n:-0} 条）"
    return 1
  fi
  return 0
}

# v2.1.5：多源全拉合并。原来第一个成功就 return，其余源根本不拉，只有别源才有的域名就补不上。
# 现在每个源都拉、按行堆到一起，随后 parse 再按域名去重（先到先得，源顺序即优先级）。
# v3.0.6 曾改成并发拉取，v3.7.1 又改回串行：三个 `su 2000` 同时起会让部分实例瞬间失败
# （三个源同一秒全灭、连 err 文件都没生成），表现成「拉表时好时坏」。正常时每源 ≤1s，
# 串行的代价远小于随机失败的代价。注释与实现必须一致，避免下一个人按注释改回去。
# 合并顺序按 URLS 里的源顺序拼接，去重优先级不变（先到先得）。
fetch() {
  # v3.7.1 根因：临时目录原来叫 /data/local/tmp/.ghsni-520f.$$
  # 正好落在 clean.sh 的清扫名单（rm -rf /data/local/tmp/.ghsni-*）里 →
  # 正在拉取时被清掉，报「can't create .../2.raw: No such file or directory」，
  # 再被上层记成「网络或源不可用」，表现就是拉表随机失败、时好时坏。
  # 现在改名 .gh520f.$$ 避开清扫名单，并且必须 0777（uid2000 要往里 -o 落盘）。
  _fd=/data/local/tmp/.gh520f.$$
  rm -rf "$_fd"; mkdir -p "$_fd" 2>/dev/null || return 1
  chmod 777 "$_fd" 2>/dev/null
  # v3.7.1：目录已迁到状态目录，不再需要给 uid2000 开写权限（pb_fetch 只走 stdout）。
  _tried=0; _ok=0
  i=0
  for _u in $URLS; do
    i=$((i+1)); _tried=$((_tried + 1))
    # v3.7.1：改串行。原来三个源同时起三个 `su 2000`，实测并发 su 会让部分实例瞬间失败
    #（三个源在同一秒全灭、连 err 文件都没生成），表现成「拉表时好时坏」。
    # 正常时每个源 ≤1s，串行代价远小于随机失败的代价。
    fetch_one "$_u" "$_fd/$i.raw" "$_fd/$i.err" "$_fd/$i.via" && : > "$_fd/$i.ok"
  done
  rm -f "$RAWALL"
  i=0
  for _u in $URLS; do
    i=$((i+1))
    if [ -f "$_fd/$i.ok" ]; then
      _ok=$((_ok + 1))
      cat "$_fd/$i.raw" >> "$RAWALL" 2>/dev/null
      log "拉取成功：$_u（$(wc -l < "$_fd/$i.raw") 行，经 $(cat "$_fd/$i.via" 2>/dev/null)）"
    else
      log "拉取失败（$(cat "$_fd/$i.err" 2>/dev/null)）：$_u"
    fi
  done
  rm -rf "$_fd"
  if [ "$_ok" -eq 0 ]; then
    # v3.7.1：失败不再只留一句「保留旧表」。表龄要说出来——没有这一行，表冻结 1.5 小时
    # 在日志里看起来和正常刷新一模一样。
    _age=0
    case "$(cat "$STAMP" 2>/dev/null)" in
      ''|*[!0-9]*) _age=0 ;;
      *) _age=$(( $(date +%s) - $(cat "$STAMP" 2>/dev/null) )) ;;
    esac
    case "$_age" in ''|*[!0-9]*) _age=0 ;; esac
    [ "$_age" -lt 0 ] && _age=0
    if [ "$_age" -gt $((MAXAGE * 2)) ]; then
      log "候选池 $_tried 个源全部失败，保留旧表（表龄 $((_age / 60)) 分钟，已超两个刷新周期 = 加速表实质过期）"
    else
      log "候选池 $_tried 个源全部失败，保留旧表（表龄 $((_age / 60)) 分钟）"
    fi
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
  # v4.1.7：单次超时从 20 秒收到 6 秒。候选里混着已被 RST 的死 IP（如规避名单里的
  # 20.27.177.113），20 秒超时下串行一轮换 IP 要 60 秒以上，期间连接仍挂死在坏 IP 上，
  # 表现成「打开非常非常慢」；判据本来就是 2.5~4.2 秒形态，6 秒足够分出死活。
  PB_TO=${GH_SWAP_TO:-6} pb_stable github.com "$1" 2 3
}

# 把某个表文件里的 github.com 换成指定 IP
set_gh_ip() { # file ip -> 1 = 被拒（不在主站段）
  # v1.6.11：写前硬校验。日志曾出现「已切到 192.0.66.2」——那是 github.blog 的 IP，
  # gh_main_ip 本应判否，但它仍然进了表：说明过滤只加在调用处、没有守到写入点。
  # 现在把门禁守在唯一写入口上，任何调用路径都绕不过去。
  if ! gh_main_ip "$2"; then
    log "拒绝把 github.com 写到 $2（不在 GitHub 主站段）"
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

# v1.6.9：github.com 主站 IP 的「窗口失败率」。旧逻辑按连续失败计数、成功就清零，
# 于是「通 3 次挂 2 次」这种间歇 RST 的 IP 永远凑不满连续失败，从不被换掉——页面时好时坏。
# 这里保留最近 WIN_N 次探测结果（1 通 / 0 失败），返回当前累计失败数。
WIN=${WIN:-$GH_WIN}
WIN_N=${ST_GH_WIN_N:-6}
gh_win() { # 1|0|reset -> 输出窗口内失败数
  pb_win "$WIN" "$WIN_N" "$1"
}

fix_gh() { # [目标表文件] 默认 $RAW.cand；收尾复核那次传 $STATE_ACC
  # v3.7.1：原来是写死 $RAW.cand 的。落表后 $RAW.cand 已被 mv 走，再调一次就报
  # 「awk: can't open file」——而这次调用恰恰是补「校验路径 ≠ 用户路径」的关键。
  _fgt=${1:-$RAW.cand}
  cur=$(awk '$1 == "github.com" {print $2; exit}' "$_fgt")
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
        set_gh_ip "$_fgt" "$ip"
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
# 于是判成「整链限速·本轮不换」，死 IP 被长期卡住（raw/objects 连续 000 十秒超时，
# 模型侧 000 而模块自己换节点从未发生）。现在把待判域排除掉，并补 github.com 作末位对照
# （它有独立轮换，链路正常时几乎总可用）。
gh_cross_ok() { # [$1=被判定域，跳过它] -> 0 = 对照域可用（判为单点故障）
  [ "${ST_GH_CROSS:-1}" = "1" ] || return 1
  for _cd in ${ST_GH_CROSS_DOMAIN:-api.github.com} raw.githubusercontent.com github.com; do
    [ -n "$1" ] && [ "$_cd" = "$1" ] && continue
    _ci=$(awk -v d="$_cd" '$1 == d {print $2; exit}' "$STATE_ACC" 2>/dev/null)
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
  # v4.1.7：换过 IP 之后的冷却窗口。换 IP 本身会打断已建立的连接，
  # 窗口内即使探测失败也只记账、不换，避免「判死→换→再判死」的自激。
  _cool=$(pr_get gh_swap_cool 0 2>/dev/null)
  case "$_cool" in ''|*[!0-9]*) _cool=0 ;; esac
  [ "$_cool" -gt "$(date +%s)" ] 2>/dev/null && return 0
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
          pr_set gh_fail_n 0
          gh_win 1 >/dev/null
          return 0 ;;
      esac
      log "运行时校验：HEAD 未通过（${hcode}），改用 GET 确证"
    fi
    o=$(probe_gh_info "$cur"); code=${o%% *}; rt=${o##* }
    case "$code" in
      200|301|302)
        pr_set gh_stall 0
        pr_set gh_fail_n 0
        gh_win 1 >/dev/null
        return 0 ;;
    esac
    # v1.6.9：先记一次失败，再按窗口失败率判定。000 + 2.5~4.2s 是 RST/限速共有的形态，
    # 单次无法区分，靠最近 WIN_N 次里失败几次来分辨「偶发限速」与「IP 不可靠」。
    nfail=$(gh_win 0)
  fi
  lim=${ST_GH_WIN_FAIL:-3}
  # v4.1.7：判定重构。旧逻辑单次失败就换 IP（换 IP 打断已建连接，自激抖动）；
  # 中途改成「跨轮累计 2 次」，又变成 IP 真死了还要等两个 180 秒周期才换（白等 6 分钟）。
  # 现在同一轮里隔 ST_GH_RECHECK 秒复检一次：两次都死立刻换，一次通就清零。
  # 交叉判定只用来区分「单点死」与「整链限速」，不再直接决定换不换。
  _cf=$(pr_get gh_fail_n 0 2>/dev/null)
  case "$_cf" in ''|*[!0-9]*) _cf=0 ;; esac
  cross=0
  gh_cross_ok && cross=1
  _shape=0
  [ "$code" = "000" ] && awk -v t="$rt" 'BEGIN{exit !(t+0 >= 2.5 && t+0 <= 4.2)}' && _shape=1
  if [ "$_shape" = "1" ] && [ "$cross" = "0" ] && [ "$nfail" -lt "$lim" ]; then
    pr_set cooldown_until $(( $(date +%s) + 300 ))
    log "运行时校验：github.com $cur 000@${rt}s（最近 ${WIN_N} 次里第 ${nfail} 次失败，阈值 ${lim}；对照域也不通，判为整链限速），暂不换 IP"
    return 1
  fi
  if [ "$_shape" = "1" ] || [ "$code" = "000" ]; then
    sleep "${ST_GH_RECHECK:-4}"
    _o2=$(probe_gh_info "$cur"); _c2=${_o2%% *}; _t2=${_o2##* }
    case "$_c2" in
      200|301|302)
        pr_set gh_fail_n 0
        pr_set gh_stall 0
        gh_win 1 >/dev/null
        log "运行时校验：github.com $cur 首探 ${code}@${rt}s，${ST_GH_RECHECK:-4}s 后复检 ${_c2}@${_t2}s → 判为抖动，不换 IP"
        return 0 ;;
    esac
    _cf=$((_cf + 1)); [ "$_cf" -lt 2 ] && _cf=2
    pr_set gh_fail_n "$_cf"
    if [ "$cross" = "1" ]; then
      log "运行时校验：github.com $cur 两次都失败（${code}@${rt}s 后复检 ${_c2}@${_t2}s），对照域正常 → 判为单点故障，换 IP"
    else
      log "运行时校验：github.com $cur 两次都失败（${code}@${rt}s 后复检 ${_c2}@${_t2}s，窗口失败 ${nfail}/${lim}）→ 判为不可靠 IP，换 IP"
    fi
  else
    pr_set gh_stall 0
    log "运行时校验：github.com $cur 不通（http=$code ${rt}s），开始换候选"
  fi
  pr_set gh_swap_cool $(( $(date +%s) + ${ST_GH_SWAP_COOL:-300} ))
  pr_set gh_fail_n 0
  bad_put "$cur"
  # v1.6.9：候选并发测速后按最快优先逐个二次确认，不再「取第一个能连上的」
  best=$(PB_TO=${GH_SWAP_TO:-6} pb_batch github.com $FB 2>/dev/null | awk -F'|' '$2 == 1 {print $4 " " $1}' | sort -n | awk '{print $2}')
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
    _h=$(PB_TO=${GH_SWAP_TO:-6} pb_head github.com "$first" 2>/dev/null); _hc=${_h%% *}; _ht=${_h##* }
    case "$_hc" in
      200|301|302)
        if awk -v t="${_ht:-9}" 'BEGIN{exit !(t + 0 < 2.5)}'; then
          if set_gh_ip "$STATE_ACC" "$first"; then
            dyn_apply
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
        # 加速表变了就要重算解析纠正：主站换了 IP，hosts 里那条也得跟着换，
        # 否则表写成新 IP、用户还是解析到旧的死 IP。
        command -v rs_sync >/dev/null 2>&1 && rs_sync >/dev/null 2>&1
        pr_set gh_stall 0
        gh_win reset >/dev/null
        # v1.6.11：日志回读表里真实值，不再用循环变量——并发时表可能已被另一实例改写，
        # 「日志说切到 A、表里是 B」就是这么来的。
        now_ip=$(awk '$1 == "github.com" {print $2; exit}' "$STATE_ACC" 2>/dev/null)
        log "github.com 已切到 ${now_ip:-$ip}（$mode 级候选，解析已同步）"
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
  # v3.7.5：兜底回收探测留下的裸 /32（详见 probe.sh 的 pb_route_gc）
  command -v pb_route_gc >/dev/null 2>&1 && pb_route_gc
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

sample_check() { # 就地在 $RAW.cand 上剔除实测失败的条目
  n=${GHACC_SAMPLE:-6}
  [ "$n" -gt 0 ] 2>/dev/null || return 0
  total=$(wc -l < "$RAW.cand" 2>/dev/null)
  [ "${total:-0}" -le 1 ] 2>/dev/null && return 0
  # 随机抽样：按随机数排序取前 N 条，跳过 github.com（它由 fix_gh 单独双次校验）
  awk 'BEGIN{srand()} $1 != "github.com" {printf "%09d %s %s\n", int(rand() * 1000000000), $1, $2}' "$RAW.cand" \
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
        awk -v d="$d" '$1 != d' "$RAW.cand" > "$RAW.cand.t" 2>/dev/null && mv "$RAW.cand.t" "$RAW.cand"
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
full_check() { # 就地在 $RAW.cand 上剔除确认失败的条目
  [ -f "$RAW.cand" ] || return 0
  total=$(wc -l < "$RAW.cand" 2>/dev/null)
  [ "${total:-0}" -le 1 ] 2>/dev/null && return 0
  CF=/data/local/tmp/.gh520.full
  rm -f "$CF" "$CF.doms"
  awk '$1 != "github.com" {print $1}' "$RAW.cand" | sort -u > "$CF.doms" 2>/dev/null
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
    ips=$(awk -v d="$d" '$1 == d {print $2}' "$RAW.cand")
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
        if awk -v d="$d" -v ip="$ip" '!($1 == d && $2 == ip)' "$RAW.cand" > "$RAW.cand.t" 2>/dev/null && mv -f "$RAW.cand.t" "$RAW.cand" 2>/dev/null; then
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
# sync 落表后用真实首页量一次带宽再定，避免一直停在一个慢地址上。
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
  awk '!seen[$1]++' "$RAW.parsed" > "$RAW.cand"
  rm -f "$RAW.parsed"
  n=$(wc -l < "$RAW.cand")
  log "去重：原始 ${_raw_n} 条 → 按域名去重后 ${n} 条"
  if [ "$n" -lt 3 ]; then
    log "解析结果只有 $n 条，判定异常，保留旧表"
    rm -f "$RAW" "$RAW.cand"
    return 1
  fi
  fix_gh
  # v1.6.10：默认全量过滤；GHACC_FULL_CHECK=0 才退回旧的随机抽样
  if [ "${GHACC_FULL_CHECK:-1}" = "1" ]; then full_check; else sample_check; fi
  n=$(wc -l < "$RAW.cand")
  mv "$RAW.cand" "$STATE_ACC"
  # v1.6.11：落表后按真实带宽给首屏资产域选优
  fix_assets
  date +%s > "$STAMP"
  rm -f "$RAW"
  dyn_apply
  log "已更新 $n 条加速表记录（源 $(src_name)，规则已对齐）"
  # v3.7.1：规则接管之后再复核一次主站，修补「校验路径 ≠ 用户路径」这个窗口。
  # 实测：20.247.166.64 落表时 dyn /32 还没插上，探测走的是直连（200），
  # 规则一加就变成走分片（000），主站空窗到下一轮 check 才恢复。
  # 上面那次 fix_gh 跑在规则生效之前，替不了这一次。
  if command -v dyn_apply >/dev/null 2>&1; then dyn_apply >/dev/null 2>&1; fi
  fix_gh "$STATE_ACC"
  # 表落定后再算一次解析纠正：这一层按「域 → 实测可用 IP」重建映射，
  # 表变了就必须跟着重建，否则用户还在解析到上一轮的 IP。
  command -v rs_sync >/dev/null 2>&1 && rs_sync >/dev/null 2>&1
}

do_maybe() {
  [ "${GHACC:-1}" = "1" ] || return 0
  last=$(cat "$STAMP" 2>/dev/null)
  now=$(date +%s)
  if [ -n "$last" ] && [ "$((now - last))" -lt "$MAXAGE" ]; then return 0; fi
  do_sync
}

# v3.7.5：三个动作共用一个锁，但优先级不同。check 只是巡检（拿不到就走，下一轮再来），
# sync / maybe 是「表要过期了必须刷」——原来它俩也被 check 直接挤掉，
# 实测 13:15:32、13:16:13 两次 sync 都判「另一个实例正在跑，本次跳过」，表龄被动超期。
# 现在 check 等 0 秒、maybe 等 30 秒、sync 等 60 秒。
case "$1" in
  sync)  gh_lock 60 || exit 0; trap 'gh_unlock' EXIT INT TERM ;;
  maybe) gh_lock 30 || exit 0; trap 'gh_unlock' EXIT INT TERM ;;
  check) gh_lock 0  || exit 0; trap 'gh_unlock' EXIT INT TERM ;;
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
