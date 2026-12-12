#!/system/bin/sh
# 解析纠正层（v3.9.0）
#
# 为什么需要这一层：
#   本机系统 DNS 对 github.com 返回的是被污染地址（实测 20.247.166.64，不属于 GitHub
#   任何官方网段，TCP 443 连握手都过不去）。TLS 分片只对「连得到真 IP」的连接有效，
#   域名解析到假 IP 时，分片再对也没用——用户侧表现就是「怎么都打不开」。
#
# 与已被删除的旧「钉定」的区别（不是同一件事）：
#   旧版把探测结果固化成长期状态，钉到死 IP 就 100% 打不开；
#   本层不保存任何固定结论，每个 IP 每次都要当场过探测，不通就换候选，
#   全部候选都不通的域一个都不写（保持系统 DNS 原样，不会比不纠正更糟）。
#
# 只处理 config.conf 里的 GitHub 域名（core / asset / static 三组），不碰其它域名。
# 运行数据在 /data/adb/ghsni/，不进模块目录，卸载时由 uninstall.sh 一并清掉。

# 绝对化：用相对路径启动（cd 到模块目录后 sh ./service.sh）时 "${0%/*}" 是 "."，
# 会让「按模块路径找进程」这类判断全部失效——实测哨兵被数成 0 个、重复实例清不掉。
MODDIR=$(cd "${0%/*}" 2>/dev/null && pwd)
[ -f "$MODDIR/module.prop" ] || MODDIR=/data/adb/modules/github-sni-bypass
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
[ -f "$MODDIR/lib/state.sh" ] && . "$MODDIR/lib/state.sh"

GHSD=${STATE_DIR:-/data/adb/ghsni}
RS_WORK=${RS_WORK:-$GHSD/rs-hosts}      # 实际生效的 hosts 内容（bind 的源）
RS_BASE=${RS_BASE:-$GHSD/rs-base}       # 系统原始 hosts（去掉所有标记段）
RS_MAP=${RS_MAP:-$GHSD/rs-map}          # 本次生效的「域名 IP」映射
RS_STAMP=${RS_STAMP:-$GHSD/rs-stamp}    # 上次完成的时刻
RS_LOG=${RS_LOG:-$GHSD/log}
RS_TTL=${RS_TTL:-3600}                  # 超过这个秒数才重算（探测本身会触发按 IP 限速，别太勤）
                                        # 受管域已由 hosts 指 127.0.0.1、IP 由反代自解析兜底，
                                        # 这里产出的 IP 只作 hint 种子与非受管域回填，30 分钟过勤，放 1 小时
RS_TO=${RS_TO:-4}                       # 单次探测超时
RS_PER_DOM=${RS_PER_DOM:-8}             # 每个域最多试几个候选。6 不够：DNS 前几条就吃光额度，种子池一条都轮不到
RS_MULTI=${RS_MULTI:-2}                 # 每个域最多写几个 IP：第一条是刚探通的，第二条只作兜底
RS_PICK_N=${RS_PICK_N:-3}            # 每个域最多让几条探通者进入测速（禁连打）
RS_RATE=${RS_RATE:-1}                # 1 = 探通后量吞吐再排序（选路判据）
RS_RATE_TO=${RS_RATE_TO:-5}          # 吞吐采样时长，秒
RS_DOH=${RS_DOH:-"dns.alidns.com doh.pub doh.360.cn"}  # 候选来源：三家国内 DoH，逐个问、单源失败即跳过
RS_DOH_TO=${RS_DOH_TO:-2}               # 单源 DoH 查询超时，源挂了不能拖垮整轮
RS_OFF=${RS_OFF:-0}                     # 1 = 关闭本层（等价于「只做分片、不管解析」）

RS_MARK_B="# >>> ghsni resolve >>>"
RS_MARK_E="# <<< ghsni resolve <<<"
# 历史标记段（v3.7.x 的加速表写入），升级上来时如果还留着，一并抹掉
RS_OLD_B="# >>> ghsni acc >>>"
RS_OLD_E="# <<< ghsni acc <<<"

RS_DOM=${RS_DOM:-"$DOM_CORE $DOM_ASSET $DOM_STATIC $DOM_TRACK"}

# 内置边缘池：官方 api.github.com/meta 的 web 段（140.82.112.0/20、20.205.243.166/32），
# 每个 /20 的 .3/.4 都是真实前端。以前这里混了 20.233.83.145 / 20.26.156.215 / 4.237.22.38
# 这些微软海外段，实测全 000，等于把额度浪费在死地址上——已按官方段清掉。
# 仍然要当场探测，不通就不写：官方列表也会给出当下不可达的地址（20.205.243.166 就是）。
RS_EDGE_FASTLY=${RS_EDGE_FASTLY:-"185.199.109.133 185.199.111.133 185.199.108.133 185.199.110.133"}
RS_EDGE_MAIN=${RS_EDGE_MAIN:-"140.82.112.3 140.82.112.4 140.82.113.3 140.82.113.4 140.82.114.3 140.82.114.4 20.205.243.166"}

rs_log() { echo "$(date '+%F %T') [rs] $*" >> "$RS_LOG"; }

# 临时产物一律带进程号，两个实例撞上时互相截断不了对方的文件
rs_tmp() { echo "$1.$$"; }

# ---- 目标文件：原始 base ----
rs_strip() { # $1 = 文件，就地删掉所有标记段（含历史版本）
  _rs_f=$1
  awk -v b="$RS_MARK_B" -v e="$RS_MARK_E" -v b2="$RS_OLD_B" -v e2="$RS_OLD_E" '
    $0 == b || $0 == b2 { skip = 1; next }
    $0 == e || $0 == e2 { skip = 0; next }
    !skip
  ' "$_rs_f" > "$_rs_f.$$" 2>/dev/null && mv -f "$_rs_f.$$" "$_rs_f"
  rm -f "$_rs_f.$$" 2>/dev/null
}

rs_base() {
  if [ -f "$RS_BASE" ]; then
    return 0
  fi
  # 首次运行：当前 /system/etc/hosts 若是我们自己挂上去的（inode 与 RS_WORK 相同），
  # 内容其实是渲染产物，原始版本只能取「已存在的 base」；拿不到就以当前内容为准，
  # 反正标记段会被 rs_strip 去掉。
  cp -f /system/etc/hosts "$RS_BASE" 2>/dev/null || return 1
  rs_strip "$RS_BASE"
  return 0
}

# ---- 候选与探测 ----
# 探测必须走分片，否则测的是「直连能不能通」——本机直连 GitHub 443 实测一律 TCP 失败，
# 于是每个候选都会被判死，这一层等于永远不写。所以先补 /32 再探。
# 判据是两条：先当场探通（不通直接换下一个），再对探通者量一小段吞吐并按快慢排序。
# 只判「通」不判「快」的旧判据已被删除——它会让 50KB/s 的慢地址长期占据 hosts。

rs_try_once() { # ip domain -> 0 可通
  type pb_ensure_route >/dev/null 2>&1 && pb_ensure_route "$1" >/dev/null 2>&1
  # 必须以应用身份（uid 2000）探测：模块规则是 ! --uid-owner 0，
  # root 的 curl 直接绕过 ciadpi 走裸直连，测出来的是「不走模块能不能通」，
  # 与用户实际路径无关。实测死 IP 被 root 判活、写进 hosts，整域再也没有被纠正过。
  _rs_c=$(su 2000 -c "curl -s -o /dev/null -m $RS_TO -w '%{http_code}' --resolve $2:443:$1 https://$2/" 2>/dev/null)
  case "$_rs_c" in
    2*|3*|4*) return 0 ;;
    *) return 1 ;;
  esac
}



# 候选来源：主动问国内公共 DoH 拿真实 A 记录，只当候选，一条都不信，必须当场实测。
# 不能用本机 getent/curl 直接判：su 2000 在本机没有 DNS 权限（实测 Could not resolve host），
# 而 root 判又绕过模块（uid0 例外），两边结论都跟用户实际路径无关；
# 更要命的是本机 hosts 若已被写脏，直接解析等于拿自己的产物当证据（本轮整域 000 就是这么来的）。
rs_dns_real() { # domain -> 三家国内 DoH 合并后的真实 A 记录，一行一个
  # 单源只能看到该解析器视角下的一小撮记录；GitHub 权威解析按地域/线路下发不同 A 记录，
  # 多问一家就多一批候选，撞上「刚解封的那个 IP」的概率更高。单源超时 2 秒，失败直接跳过。
  for _rs_src in $RS_DOH; do
    case "$_rs_src" in
      doh.pub) _rs_url="https://doh.pub/dns-query?name=$1&type=A" ; _rs_hdr="accept: application/dns-json" ;;
      *)       _rs_url="https://$_rs_src/resolve?name=$1&type=A" ; _rs_hdr="accept: application/dns-json" ;;
    esac
    curl -s -m "$RS_DOH_TO" -H "$_rs_hdr" "$_rs_url" 2>/dev/null
    echo
  done | tr "," "\n" | sed -n 's/.*"data":"\([0-9][0-9.]*\)".*/\1/p'
}

# 候选顺序：加速表该域自己的 IP（上一轮实测留下）→ 公开 DNS 的真实 A 记录（只取前 3 条）
# → 同类域 IP → 官方段种子池。
# 为什么要这么排：DNS 一次能吐出五六条，且多半同段同命（一起死），
# 排在前面会把 RS_PER_DOM 的额度吃光，种子池里明明活着的那段一次都试不到。
rs_cands() { # domain
  _rs_cd=$1
  {
    [ -f "$STATE_ACC" ] && awk -v d="$_rs_cd" '$1 == d { print $2 }' "$STATE_ACC" 2>/dev/null
    rs_dns_real "$_rs_cd" | head -n 3
    case "$_rs_cd" in
      *githubusercontent.com|*githubassets.com|*ghcr.io)
        [ -f "$STATE_ACC" ] && awk '$1 ~ /githubusercontent|githubassets|ghcr\.io/ { print $2 }' "$STATE_ACC" 2>/dev/null
        printf '%s\n' ${RS_EDGE_FASTLY:-} ;;
      *)
        printf '%s\n' ${RS_EDGE_MAIN:-}
        printf '%s\n' ${GHACC_GH_FALLBACK:-} ;;
    esac
  } | awk -v avoid=" ${GHACC_GH_AVOID:-} " '
      /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {
        if (index(avoid, " " $0 " ") > 0) next
        if (seen[$0]++) next
        print
      }'
}

rs_rate() { # ip domain -> 采样窗口内下载的字节数（0 = 没下到）
  # 探通只说明「这次连得上」，不代表「能用」：同一时刻六个 github.com 地址实测
  # 10KB/s ~ 680KB/s，差 68 倍；50KB/s 那条下 540KB 首页要 16 秒，浏览器侧等于打不开。
  # 所以探通之后必须再量一小段真实吞吐，作为「谁进 hosts、谁排第一」的唯一依据。
  [ "${RS_RATE:-1}" = "1" ] || { echo 0; return 0; }
  type pb_ensure_route >/dev/null 2>&1 && pb_ensure_route "$1" >/dev/null 2>&1
  _rs_sp=$(su 2000 -c "curl -s -o /dev/null -m ${RS_RATE_TO:-5} -w '%{size_download}' --resolve $2:443:$1 https://$2/" 2>/dev/null)
  case "$_rs_sp" in
    ''|*[!0-9.]*) echo 0 ;;
    *.*) echo "${_rs_sp%%.*}" ;;
    *)   echo "$_rs_sp" ;;
  esac
}

rs_pick() { # domain [优先候选...] -> 表优先，表慢则让位直连；最多 RS_MULTI 条
  # 两段式：先把候选逐条探通（受 RS_PICK_N 与令牌桶约束，不铺开连打），
  # 再对探通者量吞吐。选路分两级：
  #   1) 表和直连都通时按表来（用户口径：能用表就用表）
  #   2) 但表必须达到 max(ST_MIN_KBPS, 本轮最快者的 1/4)，达不到就让直连上位
  # 第 2 条是为了不让慢表 IP 钉死 hosts——历史上 50KB/s 那条连占几天，首页要 16 秒。
  _rs_pd=$1
  shift
  _rs_lim=$(( RS_PER_DOM + $# ))
  _rs_n=0
  _rs_hit=0
  _rs_all=""
  _rs_tbl=$( [ -f "$STATE_ACC" ] && awk -v d="$_rs_pd" '$1 == d { print $2 }' "$STATE_ACC" 2>/dev/null )
  _rs_seq=$( { printf '%s\n' "$@"; rs_cands "$_rs_pd"; } | awk 'NF && !seen[$0]++' )
  for _rs_pip in $_rs_seq; do
    _rs_n=$((_rs_n + 1))
    [ "$_rs_n" -gt "$_rs_lim" ] && break
    [ "$_rs_hit" -ge "${RS_PICK_N:-3}" ] && break
    rs_try_once "$_rs_pip" "$_rs_pd" || continue
    _rs_bps=$(rs_rate "$_rs_pip" "$_rs_pd")
    case "$_rs_bps" in ''|*[!0-9]*) _rs_bps=0 ;; esac
    _rs_src=dns
    case " $(echo $_rs_tbl) " in *" $_rs_pip "*) _rs_src=tbl ;; esac
    _rs_all="$_rs_all$_rs_bps $_rs_pip $_rs_src
"
    _rs_hit=$((_rs_hit + 1))
  done
  [ "$_rs_hit" -eq 0 ] && return 1
  _rs_top=$(printf '%s' "$_rs_all" | sort -rn | head -n 1 | awk '{ print $1 }')
  _rs_thr=$(awk -v b="${_rs_top:-0}" -v m="${ST_MIN_KBPS:-10}" 'BEGIN { t = b / 4; if (t < m) t = m; printf "%d", t }')
  _rs_ptbl=$(printf '%s' "$_rs_all" | awk -v t="$_rs_thr" '$3 == "tbl" && $1 + 0 >= t' | sort -rn)
  _rs_pdns=$(printf '%s' "$_rs_all" | awk '$3 != "tbl"' | sort -rn)
  if [ -n "$_rs_ptbl" ]; then
    # 表达标：表打头，直连补位
    printf '%s\n%s\n' "$_rs_ptbl" "$_rs_pdns" | awk 'NF { print $2 }' | head -n "${RS_MULTI:-2}"
  elif [ -n "$_rs_pdns" ]; then
    # 表没达标或没通：这一轮只用直连
    printf '%s\n' "$_rs_pdns" | awk 'NF { print $2 }' | head -n "${RS_MULTI:-2}"
  else
    # 只有表通、且只有它一个：仍用它，总比该域完全没解析强
    printf '%s\n' "$_rs_all" | sort -rn | awk 'NF { print $2 }' | head -n "${RS_MULTI:-2}"
  fi
}

# ---- 渲染与挂载 ----
rs_mounted() {
  [ -f "$RS_WORK" ] || return 1
  _rs_a=$(stat -c '%d:%i' /system/etc/hosts 2>/dev/null)
  _rs_b=$(stat -c '%d:%i' "$RS_WORK" 2>/dev/null)
  [ -n "$_rs_a" ] && [ -n "$_rs_b" ] && [ "$_rs_a" = "$_rs_b" ]
}

# 反代在不在线。只有它真在监听，才敢把域指到本机；
# 指到一个没人听的端口比慢更糟，所以这里宁可不接管。
rs_ghrp_live() {
  [ "${GHRP_ENABLE:-0}" = "1" ] || return 1
  netstat -tln 2>/dev/null | grep -q "127.0.0.1:${GHRP_PORT:-443}"
}

# 受管域直接落地：只要反代在听，就整份 GHRP_DOMAINS 都指到 127.0.0.1。
# 为什么不再看 RS_MAP：解析层的结论只该影响「谁来解析」，不该决定「这一域还存不存在」。
# 旧实现只看 RS_MAP，某域本轮一次没探通就从 hosts 里整段消失（实测 raw 就这样掉了 30 分钟），
# 于是同一链接一次通一次不通。反代自己会对上游做完整握手验链，不需要解析层先喂 IP。
rs_ghrp_emit() {
  [ "${GHRP_ENABLE:-0}" = "1" ] || return 0
  [ -n "${GHRP_DOMAINS:-}" ] || return 0
  printf '%s\n' "$GHRP_DOMAINS" | tr ',' '\n' | while read -r _d; do
    [ -n "$_d" ] && echo "127.0.0.1 $_d"
  done
}

# 非受管域才按实测结果落地（受管域已由 rs_ghrp_emit 全额覆盖，这里跳过避免重复）
rs_map_emit() {
  while read -r _rs_ip _rs_dom; do
    [ -n "$_rs_dom" ] || continue
    case ",${GHRP_DOMAINS}," in
      *",$_rs_dom,"*) [ "${GHRP_ENABLE:-0}" = "1" ] && continue ;;
    esac
    echo "$_rs_ip $_rs_dom"
  done < "$RS_MAP"
}

rs_render() {
  _rs_out=$(rs_tmp "$RS_WORK")
  {
    cat "$RS_BASE" 2>/dev/null
    echo "$RS_MARK_B"
    if rs_ghrp_live; then
      # 受管域全额 + 非受管域按实测
      rs_ghrp_emit
      rs_map_emit | awk '!seen[$0]++'
    else
      cat "$RS_MAP" 2>/dev/null
    fi
    echo "$RS_MARK_E"
  } > "$_rs_out" || { rm -f "$_rs_out"; return 1; }
  mv -f "$_rs_out" "$RS_WORK"
  return 0
}

rs_bind() {
  rs_mounted && return 0
  umount /system/etc/hosts 2>/dev/null    # 目标上如果不是我们的旧挂载，先摘掉
  rs_mounted && return 0
  mount -o bind "$RS_WORK" /system/etc/hosts 2>/dev/null || return 1
  chmod 644 /system/etc/hosts 2>/dev/null
  return 0
}

rs_release() { # 解绑并还原系统原始 hosts
  if rs_mounted; then
    umount /system/etc/hosts 2>/dev/null && rs_log "已解绑 hosts 覆盖，解析交回系统 DNS"
  fi
  rm -f "$RS_WORK" "$RS_MAP" "$RS_STAMP" 2>/dev/null
  return 0
}

# 单实例：service 启动、哨兵到期、手动重算三条路都可能同时拉起 sync。
# 实测同时跑过 3 个，每个都在按 IP 探测，等于把本机对同一批地址的连打翻三倍，
# 既触发封锁又互相覆盖 rs-map。判定按 PID 选主（最小 PID 干活），
# 与 sentinel.sh 同一套：toybox 的 flock 只支持 fd 形式，脚本级单实例用不了。
rs_claim() {
  _rs_me=$$
  for _rs_p in $(pgrep -f 'resolve\.sh sync' 2>/dev/null); do
    [ "$_rs_p" = "$_rs_me" ] && continue
    [ "$_rs_p" -lt "$_rs_me" ] && return 1
  done
  return 0
}

# ---- 主流程 ----
# 幂等：每次重算一遍映射，只有内容变了才重渲染；挂载掉了会补上。
# 上一轮该域已生效的 IP，一行一个。只作为本轮优先候选，仍要重新过探通与测速。
rs_prev_ips() { # domain
  [ -f "$RS_MAP" ] || return 1
  awk -v d="$1" '$2 == d { print $1 }' "$RS_MAP" 2>/dev/null
}

# 「沿用上一轮」计数器。某域本轮一次没探通时，先用上一轮 IP 顶住，不让它立刻掉出 hosts；
# 但连续 RS_HOLD_MAX 轮都不通就丢弃，免得一条死 IP 长期霸占（旧行为是立刻丢，代价是整域掉线）。
rs_hold_get() { cat "${STATE_DIR:-/data/adb/ghsni}/hold/$1" 2>/dev/null || echo 0; }
rs_hold_set() {
  _hf="${STATE_DIR:-/data/adb/ghsni}/hold/$1"
  if [ "$2" -le 0 ] 2>/dev/null; then rm -f "$_hf" 2>/dev/null; return 0; fi
  mkdir -p "${_hf%/*}" 2>/dev/null
  echo "$2" > "$_hf" 2>/dev/null
}

rs_sync() {
  # 分层耗时观测：probe.sh 只定义函数，载入即可用 pb_now_ms / stg
  [ -f "$MODDIR/probe.sh" ] && . "$MODDIR/probe.sh"
  if [ "$RS_OFF" = "1" ]; then
    rs_release
    rs_log "解析纠正已关闭（RS_OFF=1），不接管解析"
    return 0
  fi
  # 已有更早启动的 sync 在跑，直接让路：重复跑只会重复探测、互相覆盖结果。
  rs_claim || { rs_log "解析纠正：已有更早的 sync 在跑（本次 $$ 退出）"; return 0; }
  rs_base || { rs_log "ERROR 取不到系统 hosts 基线，本轮跳过"; return 1; }

  _rs_new=$(rs_tmp "$RS_MAP")
  : > "$_rs_new"
  _rs_all=0
  _rs_ok=0
  _rs_t_sync=$(pb_now_ms 2>/dev/null || echo 0)
  for _rs_d in $RS_DOM; do
    _rs_all=$((_rs_all + 1))
    # 上一轮生效的 IP 不直接沿用，而是排在候选最前面重新过「探通 + 测吞吐」：
    # 只复验不改判据，正是慢 IP 长期霸占 hosts 的原因（实测 50KB/s 那条连了几天）。
    # 上一轮 IP 只是优先权，不是保留权；同域其它候选一起竞速，快的上位。
    _rs_prev=$(rs_prev_ips "$_rs_d")
    _rs_t_d=$(pb_now_ms 2>/dev/null || echo 0)
    _rs_ips=$(rs_pick "$_rs_d" $_rs_prev)
    if [ -z "$_rs_ips" ] && [ -n "$_rs_prev" ]; then
      _rs_h=$(( $(rs_hold_get "$_rs_d") + 1 ))
      if [ "$_rs_h" -le "${RS_HOLD_MAX:-3}" ]; then
        _rs_ips=$_rs_prev
        rs_hold_set "$_rs_d" "$_rs_h"
        type stg >/dev/null 2>&1 && stg resolve 0 "$_rs_d 本轮未通，沿用上一轮(${_rs_h}/${RS_HOLD_MAX:-3})"
      else
        rs_hold_set "$_rs_d" 0
        type stg >/dev/null 2>&1 && stg resolve 0 "$_rs_d 连续${RS_HOLD_MAX:-3}轮未通，丢弃旧 IP"
      fi
    else
      rs_hold_set "$_rs_d" 0
    fi
    # $_rs_ips 是多行（同域多条 A 记录），双引号内 $(echo ...) 会按空白重排成一行，避免把日志撑断
    type stg >/dev/null 2>&1 && stg resolve $(( $(pb_now_ms 2>/dev/null || echo 0) - _rs_t_d )) "$_rs_d ${_rs_ips:+命中}${_rs_ips:-未命中} $(echo $_rs_ips)"
    if [ -n "$_rs_ips" ]; then
      # 同域多行 = 多条 A 记录，客户端按序回退；第一条是本轮实测最快的。
      for _rs_i2 in $_rs_ips; do
        echo "$_rs_i2 $_rs_d" >> "$_rs_new"
      done
      _rs_ok=$((_rs_ok + 1))
    fi
  done
  mv -f "$_rs_new" "$RS_MAP"

  if [ "$_rs_ok" -eq 0 ]; then
    # 一个域都不需要接管：如果之前挂过，这次要把原始 hosts 还回去，
    # 否则旧的固定映射会一直生效，等于「纠正」变成了「永不撤销」。
    if rs_mounted; then
      rs_render && rs_bind && rs_log "解析纠正：$_rs_all 个域本轮一个都没探通，已恢复原始 hosts"
    else
      rs_log "解析纠正：$_rs_all 个域本轮一个都没探通，无需接管"
    fi
    date +%s > "$RS_STAMP" 2>/dev/null
    return 0
  fi

  rs_render || { rs_log "ERROR 渲染 hosts 失败"; return 1; }
  if rs_bind; then
    rs_log "解析纠正：$_rs_ok/$_rs_all 个域按实测吞吐选路完成"
    type stg >/dev/null 2>&1 && stg resolve $(( $(pb_now_ms 2>/dev/null || echo 0) - _rs_t_sync )) "整轮完成 $_rs_ok/$_rs_all"
  else
    rs_log "ERROR hosts 挂载失败，解析未接管"
    return 1
  fi
  date +%s > "$RS_STAMP" 2>/dev/null
  return 0
}
# 距上次完成超过 RS_TTL 就需要重算（哨兵每轮调这个做判断）
rs_due() {
  [ "$RS_OFF" = "1" ] && return 1
  [ -f "$RS_STAMP" ] || return 0
  _rs_t=$(cat "$RS_STAMP" 2>/dev/null)
  case "$_rs_t" in ''|*[!0-9]*) return 0 ;; esac
  [ $(( $(date +%s) - _rs_t )) -ge "$RS_TTL" ]
}

# 作为库被 service/sentinel source 时不执行下面的入口
[ "$0" = "${MODDIR}/resolve.sh" ] || [ "${0##*/}" = "resolve.sh" ] || return 0

case "$1" in
  sync)    rs_sync ;;
  due)     rs_due && echo due ;;
  release) rs_release ;;
  show)    cat "$RS_MAP" 2>/dev/null ;;
  *)
    echo "用法：sh resolve.sh sync | due | release | show"
    return 1 2>/dev/null || exit 1 ;;
esac