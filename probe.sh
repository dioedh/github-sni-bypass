#!/system/bin/sh
# probe.sh —— 统一探测层（v1.6.9 重构）
#
# 为什么要有这一层：重构前「测一个 IP 能不能拿到 GitHub 内容」这件事在四个地方各写了一份，
# 而且口径已经漂移：
#   rotate.sh   e2e / e2e_alive   20s 超时，raw/avatars/release 要 200，objects 认 301/302/404
#   pick.sh     probe              8s 超时，同上但没做 3 次 2 过
#   gh520.sh    probe_gh_info     10s 超时，只认 200/301/302
#   gh520.sh    probe_dom          6s 超时，认 200/301/302/401/403/404
#   sentinel.sh probe_url         20s / 10s，认 200/204/301/302
# 同一个 IP 在 pick 里「可用」、在 rotate 里「判死」、在哨兵里「正常」，就是这么来的。
#
# 本文件只定义函数，不执行任何动作、不写日志。用法：
#   [ -f "$MODDIR/probe.sh" ] && . "$MODDIR/probe.sh"
#
# 所有函数名带 pb_ 前缀，避免和调用方已有的 probe / probe_url / throttle_like 撞名。

PB_TO=${PB_TO:-20}                    # 默认单次超时（秒）
PB_MIN_KBPS=${ST_MIN_KBPS:-10}        # 低于这个速率判定「200 但慢死」
PB_CONC=${ST_PICK_CONC:-6}            # 并发度
PB_FASTLY=${ST_FASTLY_IPS:-151.101.16.133}

# 域名 -> 探测目标 URL。raw 用仓库 LICENSE（35KB，够算速率），
# release 用真实附件（会 302 到 release-assets，所以调用方要跟跳转）。
pb_url() { # 域名
  case "$1" in
    raw.githubusercontent.com) echo "${PB_URL_RAW:-${DISC_URL:-https://raw.githubusercontent.com/dioedh/github-sni-bypass/main/LICENSE}}" ;;
    avatars.githubusercontent.com) echo "https://avatars.githubusercontent.com/u/1?v=4" ;;
    release-assets.githubusercontent.com) echo "${REL_URL:-https://objects.githubusercontent.com/}" ;;
    objects.githubusercontent.com) echo "https://objects.githubusercontent.com/" ;;
    github.com) echo "https://github.com/" ;;
    api.github.com) echo "${API_URL:-https://api.github.com/rate_limit}" ;;
    *) echo "https://$1/" ;;
  esac
}

# 该域名「算活」的响应码。分三档：
#   严格（必须有真内容）：raw / avatars / release-assets -> 只认 200
#   宽松（对象存储没有稳定公开文件）：objects -> 200/301/302/404
#   尽力（第三方表里的域名五花八门，401/403 只代表要鉴权）：其它 -> 再加 401/403
pb_code_ok() { # 域名 响应码 -> 0 可接受
  case "$1" in
    raw.githubusercontent.com|avatars.githubusercontent.com|release-assets.githubusercontent.com)
      [ "$2" = "200" ] ;;
    objects.githubusercontent.com)
      case "$2" in 200|301|302|404) return 0 ;; *) return 1 ;; esac ;;
    pkg-containers.githubusercontent.com)
      # v2.2.4：根路径恒返 400（不是可浏览资源）。400 说明 TLS 握手与边缘都正常，可当活。
      case "$2" in 200|400|404) return 0 ;; *) return 1 ;; esac ;;
    resources.github.com)
      # v2.2.4：根路径 308 永久重定向到 github.com 主站，308 即 Fastly 边缘在服务。
      # 不能加 -L 跟到 github.com（主站无 IPv6，必死），故原地认 3xx。
      case "$2" in 200|301|302|308) return 0 ;; *) return 1 ;; esac ;;
    github.com)
      # 主站根路径只会回 200/301/302；4xx 意味着被拦或路径变了，不能当活
      case "$2" in 200|301|302) return 0 ;; *) return 1 ;; esac ;;
    api.github.com)
      # v1.7.2：/rate_limit 只认 200。实测 301 是重定向到 github.com 主站（不是 api 服务），
      # 404 是 185.199/Fastly 段返回的 HTML 错误页——两者都不能当活，否则会钉上一个假节点。
      [ "$2" = "200" ] ;;
    *)
      case "$2" in 200|204|301|302|401|403|404) return 0 ;; *) return 1 ;; esac ;;
  esac
}

# 速率是否低于 SB_MIN_KBPS（只对真的拿到字节的 2xx 有意义）
pb_slow() { # 字节 耗时 -> 0 = 太慢
  awk -v s="$1" -v t="$2" -v m="$PB_MIN_KBPS" 'BEGIN{
    if (m + 0 <= 0 || s + 0 <= 0) exit 1
    tt = (t + 0 <= 0) ? 1 : t + 0
    exit !(((s + 0) / 1024 / tt) < m + 0)
  }'
}

# 综合判定：码对 + 不慢
pb_alive() { # 域名 响应码 字节 耗时 -> 0 可用
  pb_code_ok "$1" "$2" || return 1
  # v1.7.2：api 的响应天然很小（/rate_limit 约 680 B），按 KB/s 判必然「太慢」，跳过速率判定
  case "$1" in api.github.com) return 0 ;; esac
  [ "$2" = "200" ] && pb_slow "$3" "$4" && return 1
  return 0
}

# 限速特征（实测封禁期耗时稳定卡在 2.5~7.4 秒）
pb_throttle_like() { # 耗时
  awk -v t="$1" 'BEGIN{exit !(t+0 >= 2.5 && t+0 <= 7.4)}'
}

# 失败类型：RST / THROTTLE / TIMEOUT / SLOW / OK
pb_classify() { # 响应码 耗时 速率KB/s
  case "$1" in
    000)
      if pb_throttle_like "$2"; then echo THROTTLE
      elif awk -v t="$2" 'BEGIN{exit !(t+0 >= 7.5)}'; then echo TIMEOUT
      elif awk -v t="$2" 'BEGIN{exit !(t+0 <= 1.2)}'; then echo RST
      else echo BLACK; fi
      ;;
    *)
      if awk -v r="$3" -v m="$PB_MIN_KBPS" 'BEGIN{exit !(m+0 > 0 && r+0 < m+0)}'; then echo SLOW; else echo OK; fi
      ;;
  esac
}

# Fastly 段的唯一判定来源。重构前三处各写一份：
#   rotate.sh 的 is_fastly()、pick.sh 里抄的正则、gh520.sh 的 FB 候选表
# 结论（v1.5.4 实测）：151.101.0.0/16 整段只适合 raw，钉到 avatars / objects 会掉。
pb_is_fastly() { # ip -> 0 = Fastly 段
  case "$1" in 151.101.*) return 0 ;; esac
  case " $PB_FASTLY " in *" $1 "*) return 0 ;; esac
  return 1
}

# 底层一次 curl。不指定 resolve 时按系统解析（会走 hosts）。
pb_curl() { # url [超时] -> "响应码 字节数 耗时"
  to=${2:-$PB_TO}
  o=$(su 2000 -c "curl -s -o /dev/null -m $to --max-filesize 400000 -w '%{http_code} %{size_download} %{time_total}' '$1'" 2>/dev/null)
  [ -z "$o" ] && o="000 0 0"
  echo "$o"
}

# 绑定指定 IP 探测（绕过 DNS）。release-assets 需要 -L 跟 302。
# v2.2.3：IPv6 地址必须套方括号并强制 -6。裸地址（带冒号）会先被 curl 当域名解析失败，
# 表现为一律 000，把可用的 IPv6 钉定误判成死节点。
pb_one() { # 域名 ip [超时] -> "响应码 字节数 耗时"
  d=$1; ip=$2; to=${3:-$PB_TO}
  u=$(pb_url "$d")
  L=""
  [ "$d" = "release-assets.githubusercontent.com" ] && L="-L"
  case "$ip" in
    *:*) R="[$ip]"; V6="-6" ;;
    *)   R="$ip";   V6="" ;;
  esac
  o=$(su 2000 -c "curl -s $L $V6 -o /dev/null -m $to --max-filesize 400000 --resolve $d:443:$R -w '%{http_code} %{size_download} %{time_total}' '$u'" 2>/dev/null)
  [ -z "$o" ] && o="000 0 0"
  echo "$o"
}

# v1.6.11：HEAD 轻探测（只取响应头，不传 body）。高频巡检用这个——
# 首页 GET 是 95KB（gzip），每分钟一次就是几 MB/小时的纯浪费；
# HEAD 只回几百字节的响应头，足以判定「这个 IP 还能不能握上手、状态码对不对」。
# 注意：HEAD 失败后调用方应当用 pb_one / pb_check 再确证一次，避免个别链路上 HEAD 被单独拦。
pb_head() { # 域名 ip [超时] -> "响应码 耗时"
  _d=$1; _ip=$2; to=${3:-$PB_TO}
  u=$(pb_url "$_d")
  case "$_ip" in
    *:*) _r="[$_ip]"; _v6="-6" ;;
    *)   _r="$_ip";   _v6="" ;;
  esac
  o=$(su 2000 -c "curl -s -I $_v6 -o /dev/null -m $to --resolve $_d:443:$_r -w '%{http_code} %{time_total}' '$u'" 2>/dev/null)
  [ -z "$o" ] && o="000 0"
  echo "$o"
}

# 一次探测 + 判定，输出 "可用(0/1) 响应码 耗时 字节"
pb_check() { # 域名 ip [超时]
  _d=$1; _ip=$2
  set -- $(pb_one "$_d" "$_ip" "${3:-$PB_TO}")
  if pb_alive "$_d" "$1" "$2" "$3"; then echo "1 $1 $2 $3"; else echo "0 $1 $2 $3"; fi
}

# 稳定判活：连续 n 次（默认 2）、间隔 gap 秒（默认 3）都可用。
# 对齐原 gh520 的 probe_gh_stable 与 rotate 的「3 次里过 2 次」。
# 注意：set -- 会覆盖函数的 $1/$2，所以域名与 IP 必须先存进 _d/_ip。
pb_stable() { # 域名 ip [次数] [间隔]
  _d=$1; _ip=$2; n=${3:-2}; gap=${4:-3}
  i=0
  while [ "$i" -lt "$n" ]; do
    set -- $(pb_one "$_d" "$_ip")
    pb_alive "$_d" "$1" "$2" "$3" || return 1
    i=$((i+1))
    [ "$i" -lt "$n" ] && sleep "$gap"
  done
  return 0
}

# 并发批量：输出每行 "ip|可用|响应码|耗时|速率|临时路由"
# 临时路由 = 1 表示该 IP 不在重定向网段、本次补了 /32，调用方用完要撤（删表时用 pb_drop_route）
pb_batch() { # 域名 ip...  （结果行写 stdout，中间文件放进程唯一目录）
  d=$1; shift
  # v1.6.9：临时目录必须按进程隔离。pick.sh（rotate 调用）和 gh520.sh（哨兵/校验调用）
  # 会并发跑 pb_batch，共用一个固定目录时互相 rm -rf、读串对方的中间结果，
  # 实测把 dyn 里的 Fastly IP（146.75.45.194）当成 github.com 候选写了进去。
  _pbdir="${PB_TMP:-/data/local/tmp/.ghsni-pb}.$$"
  rm -rf "$_pbdir"; mkdir -p "$_pbdir"
  n=0; i=0
  for ip in "$@"; do
    i=$((i+1))
    (
      a=0
      pb_ensure_route "$ip"; [ $? = 0 ] && a=1
      r=$(pb_one "$d" "$ip")
      echo "$r $ip $a" > "$_pbdir/$i"
    ) &
    n=$((n+1))
    [ "$n" -ge "$PB_CONC" ] && { wait; n=0; }
  done
  wait
  cat "$_pbdir"/[0-9]* 2>/dev/null | awk -v min="$PB_MIN_KBPS" -v dom="$d" '
  function code_ok(c) {
    if (dom ~ /^(raw|avatars|release-assets)\./) return (c == "200")
    if (dom == "objects.githubusercontent.com") return (c ~ /^(200|301|302|404)$/)
    return (c ~ /^(200|204|301|302|401|403|404)$/)
  }
  {
    # pb_one 的输出顺序是「响应码 字节 耗时」（curl 的 -w 顺序），
    # 重整时曾按旧的「码 耗时 字节」解析，结果 35149 字节被当成 35149 秒。
    code=$1; sz=$2+0; t=$3+0; ip=$4; a=$5+0
    spd = (t > 0) ? sz/1024/t : 0
    slow = (code == "200" && spd < min+0) ? 1 : 0
    alive = (code_ok(code) && !slow) ? 1 : 0
    printf "%s|%d|%s|%.3f|%.1f|%d\n", ip, alive, code, t, spd, a
  }' | sort -t'|' -k2,2nr -k4,4n
  rm -rf "$_pbdir"
}

pb_ensure_route() { # ip：0=本次补的 1=本来就有 2=补失败
  p=${CIPORT:-1081}
  iptables -t nat -C OUTPUT -p tcp -d "$1" --dport 443 -j REDIRECT --to-ports "$p" 2>/dev/null && return 1
  iptables -t nat -I OUTPUT 2 -p tcp -d "$1" --dport 443 -j REDIRECT --to-ports "$p" 2>/dev/null || return 2
  return 0
}

pb_drop_route() { # ip
  p=${CIPORT:-1081}
  while iptables -t nat -D OUTPUT -p tcp -d "$1" --dport 443 -j REDIRECT --to-ports "$p" 2>/dev/null; do :; done
}

# ---- 公共小件（v2.1.7）----
# 以下几件事以前在 rotate / gh520 / sentinel / hosts-conf 里各写一份，口径已经漂移过。
# 现在只在这里留一份：日志前缀、名单匹配、窗口失败率、坏名单、原子改写。

# 日志。TAG 取代各脚本自带的 [st] / [acc] / [dns]
pb_logf() { # tag msg...   只写日志文件
  _t=$1; shift
  echo "$(date '+%F %T') [$_t] $*" >> "${LOG:-/data/adb/ghsni.log}"
}
pb_log() { # tag msg...    写日志文件并回显
  _t=$1; shift
  _m="$(date '+%F %T') [$_t] $*"
  echo "$_m" >> "${LOG:-/data/adb/ghsni.log}"
  echo "$_m"
}

# 空格分隔名单匹配（PIN_AVOID / GHACC_GH_AVOID 都走这里）
pb_in_list() { # "名单串" 值 -> 0 = 命中
  case " ${1:-} " in *" $2 "*) return 0 ;; esac
  return 1
}

# 窗口失败率：保留最近 N 次结果（1 通 / 0 失败），返回窗口内失败个数。
# 旧逻辑按「连续失败」计数、成功即清零，通 3 挂 2 的间歇 RST IP 永远凑不满阈值，页面就一直时好时坏。
pb_win() { # 文件 N 值(1|0|reset) -> 输出窗口内失败数
  _f=$1; _n=$2; _v=$3
  if [ "$_v" = "reset" ]; then : > "$_f" 2>/dev/null; echo 0; return 0; fi
  _w=$(tr -d '\n' < "$_f" 2>/dev/null)
  _w="$_w$_v"
  _w=$(printf '%s' "$_w" | tail -c "$_n")
  printf '%s' "$_w" > "$_f" 2>/dev/null
  printf '%s' "$_w" | tr -cd '0' | wc -c | tr -d ' '
}
pb_win_dom() { # 文件 N 域名 值 -> 输出该域名窗口内失败数（一文件多域名）
  _f=$1; _n=$2; _d=$3; _v=$4
  _w=$(awk -v d="$_d" '$1 == d {print $2}' "$_f" 2>/dev/null)
  _w="${_w}${_v}"
  _w=$(printf '%s' "$_w" | tail -c "$_n")
  if [ -f "$_f" ]; then
    awk -v d="$_d" -v w="$_w" '$1 != d {print} END {print d, w}' "$_f" > "$_f.t" 2>/dev/null && mv "$_f.t" "$_f"
  else
    printf '%s %s\n' "$_d" "$_w" > "$_f" 2>/dev/null
  fi
  printf '%s' "$_w" | tr -cd '0' | wc -c | tr -d ' '
}

# 坏名单：key 带时间戳，TTL 内算命中；同一 key 只留最近一条，避免越滚越长
pb_bad_put() { # 文件 key [ttl秒=86400]
  _f=$1; _k=$2; _ttl=${3:-86400}; _now=$(date +%s)
  { [ -f "$_f" ] && awk -v t="$((_now - _ttl))" '$2 > t' "$_f"; echo "$_k $_now"; } > "$_f.t" 2>/dev/null
  awk '{last[$1] = $0} END {for (k in last) print last[k]}' "$_f.t" > "$_f.t2" 2>/dev/null && mv "$_f.t2" "$_f" 2>/dev/null
  rm -f "$_f.t"
}
pb_bad_has() { # 文件 key [ttl秒=86400] -> 0 = 命中
  [ -f "$1" ] || return 1
  awk -v ip="$2" -v t="$(( $(date +%s) - ${3:-86400} ))" '$1 == ip && $2 > t {found=1} END {exit !found}' "$1"
}

# 就地原子改写：命令的 stdout 先写 .t，成功才 mv 覆盖，失败自动清临时文件
pb_atomic() { # 目标文件 命令...   （命令里读原文件、写到 stdout 即可）
  _f=$1; shift
  "$@" > "$_f.t" 2>/dev/null && mv "$_f.t" "$_f" 2>/dev/null || { rm -f "$_f.t"; return 1; }
}
