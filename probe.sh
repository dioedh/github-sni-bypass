#!/system/bin/sh
# probe.sh —— 统一探测层（v1.6.9 重构）
#
# 为什么要有这一层：探测「一个 IP / 域名能不能拿到 GitHub 内容」这件事在多个脚本里各写了一份，
# 口径容易漂移。本文件只定义函数，不执行任何动作、不写日志。用法：
#   [ -f "$MODDIR/probe.sh" ] && . "$MODDIR/probe.sh"
#
# 所有函数名带 pb_ 前缀，避免和调用方已有的 probe / probe_url / throttle_like 撞名。

PB_TO=${PB_TO:-20}                    # 默认单次超时（秒）
PB_MIN_KBPS=${ST_MIN_KBPS:-10}        # 低于这个速率判定「200 但慢死」
PB_CONC=${PB_CONC:-6}                 # 并发度

# ---- 分层耗时观测（只写日志，不参与任何判断）----
# 为什么单独加这一层：日志里只有「通 / 不通」，看不出时间到底花在解析、分片还是复用上，
# 于是任何「调换顺序」都只能凭感觉，也没法在改完之后证明有没有变好。
# 这里把每段耗时落成一行，重排前后各跑一天，就有可比的数据。
# 关掉：config.conf 里 STAGE_LOG=0。日志 256KB 轮转，不和主日志抢容量守卫。
STAGE_LOG=${STAGE_LOG:-1}
STG_FILE=${GHSNI_STG_FILE:-/data/adb/github-sni-bypass/log/stage.log}

# 毫秒时间戳。toybox 的 date 不认 %N，只能拿 /proc/uptime（单位秒、带两位小数）换算。
pb_now_ms() { awk '{printf "%d", $1 * 1000}' /proc/uptime 2>/dev/null || echo 0; }

stg() { # 阶段名 毫秒 说明
  [ "$STAGE_LOG" = "1" ] || return 0
  mkdir -p "${STG_FILE%/*}" 2>/dev/null
  if [ -f "$STG_FILE" ] && [ "$(wc -c < "$STG_FILE" 2>/dev/null || echo 0)" -gt 262144 ]; then
    mv -f "$STG_FILE" "$STG_FILE.1" 2>/dev/null
  fi
  echo "$(date '+%F %T') $1 ${2}ms $3" >> "$STG_FILE" 2>/dev/null
  return 0
}

# 域名 -> 探测目标 URL。raw 用仓库 LICENSE（35KB，够算速率），
# release 用真实附件（会 302 到 release-assets，所以调用方要跟跳转）。
pb_url() { # 域名
  case "$1" in
    raw.githubusercontent.com) echo "${PB_URL_RAW:-https://raw.githubusercontent.com/dioedh/github-sni-bypass/main/LICENSE}" ;;
    avatars.githubusercontent.com) echo "https://avatars.githubusercontent.com/u/1?v=4" ;;
    release-assets.githubusercontent.com) echo "https://release-assets.githubusercontent.com/" ;;
    objects.githubusercontent.com) echo "https://objects.githubusercontent.com/" ;;
    github.com) echo "https://github.com/" ;;
    api.github.com) echo "${API_URL:-https://api.github.com/rate_limit}" ;;
    *) echo "https://$1/" ;;
  esac
}

# 该域名「算活」的响应码。分三档：
#   严格（必须有真内容）：raw / avatars -> 只认 200
#   对象存储（没有稳定公开文件，404 也说明边缘在服务）：objects / release-assets -> 200/206/301/302/404
#   尽力（第三方表里的域名五花八门，401/403 只代表要鉴权）：其它 -> 再加 401/403
# v3.6.0：release-assets 不再依赖「某个版本的附件 URL」——那种 URL 会随版本下架而 404，
# 从而把「URL 失效」误判成「IP 死亡」并白换节点。现在探测目标固定为服务根路径，404 即视为活。
pb_code_ok() { # 域名 响应码 -> 0 可接受
  case "$1" in
    raw.githubusercontent.com|avatars.githubusercontent.com)
      [ "$2" = "200" ] ;;
    release-assets.githubusercontent.com)
      case "$2" in 200|206|301|302|404) return 0 ;; *) return 1 ;; esac ;;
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
      # 404 是 185.199/Fastly 段返回的 HTML 错误页——两者都不能当活，否则会换上一个假节点。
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

# 底层一次 curl。不指定 resolve 时按系统解析（会走 hosts）。
pb_curl() { # url [超时] -> "响应码 字节数 耗时"
  to=${2:-$PB_TO}
  o=$(su 2000 -c "curl -s -o /dev/null -m $to --max-filesize 400000 -w '%{http_code} %{size_download} %{time_total}' '$1'" 2>/dev/null)
  [ -z "$o" ] && o="000 0 0"
  echo "$o"
}

# v3.7.1：统一「取内容」入口，根治「机制在跑、数据早停」。
# 根因：全模块的取内容都写死 `su 2000 -c curl`（为了不让 root 命中 uid0 放行后直连被 SNI 阻断）。
# 但 uid2000 的域名解析会失效——实测 2026-12-11 表外域名（含 520 三个源）全部 000@1ms，
# 于是拉表 100% 失败，失败又被「保留旧表」吞掉，表龄冻结 1.5 小时而日志里只有一句「空响应」。
# 这里不再依赖 uid2000 的解析能力，分三级取：
#   1) uid2000 直连（原路径，最贴近用户真实流量）
#   2) 解析类失败 → root 解析出 IP，再用 uid2000 + --resolve 重试（身份不变、路径不变，仍走模块规则）
#   3) 仍失败且不是 GitHub 屏蔽域 → root 直连兜底（root 命中 uid0 放行，取第三方表足够）
# 副作用需要注意：--resolve 只对 443 生效，非 443 的 URL 会落到第 3 级或直接失败。
# 输出：PB_FETCH_VIA（uid2000 / uid2000-resolve(<ip>) / root-direct）、PB_FETCH_ERR（失败原因）
pb_fetch() { # url outfile [超时] -> 0 成功（内容写入 $2）
  _pf_u=$1; _pf_o=$2; _pf_t=${3:-25}
  PB_FETCH_VIA=""; PB_FETCH_ERR=""
  _pf_host=$(printf '%s' "$_pf_u" | sed -e 's#^[A-Za-z]*://##' -e 's#/.*##' -e 's#:.*##')

  # v3.7.1 实现约束：uid2000 只能写「root 预建、其他用户可写」的目录。
  # /data/adb/ghsni 是 root 私有（untraversable），/data/local/tmp 是 0771（可穿不可写）。
  # 所以调用方必须在 /data/local/tmp 下预建 0777 目录并保证不被清扫，否则 curl -o 报
  # (23) write error，看起来像网络故障。
  _pf_go() { # $1=身份前缀(root|2000) $2=额外参数 -> 输出 "code|err"
    if [ "$1" = "2000" ]; then
      su 2000 -c "curl -s -S -L -m $_pf_t $2 -o '$_pf_o' -w '|%{http_code}' '$_pf_u' 2>&1"
    else
      curl -s -S -L -m "$_pf_t" $2 -o "$_pf_o" -w '|%{http_code}' "$_pf_u" 2>&1
    fi
  }
  _pf_split() { # 从混合输出里取 code 与 err
    _pf_code=$(printf '%s\n' "$1" | grep -o '|[0-9][0-9][0-9]$' | tail -n 1 | tr -d '|')
    _pf_err=$(printf '%s\n' "$1" | grep -v '^|[0-9][0-9][0-9]$' | tr '\n' ' ' | cut -c1-140)
  }

  # 1) uid2000 直连（原路径，最贴近用户真实流量）
  _pf_split "$(_pf_go 2000 '')"
  if [ "$_pf_code" = "200" ] && [ -s "$_pf_o" ]; then
    PB_FETCH_VIA=uid2000; return 0
  fi

  # 2) 只有解析类失败才换路。判据取 curl 原文（Could not resolve）；
  #    stderr 被吞掉时以「000 且无错误文本」兜底认作解析失败——UDP 53 被劫持正是这种静默形态。
  #    连接超时 / RST 不换路：换了也一样不通，只会把真实故障掩盖成「换条路就好了」。
  _pf_res=0
  case "$_pf_err" in *"Could not resolve"*) _pf_res=1 ;; esac
  if [ "$_pf_res" = "0" ]; then
    case "$_pf_code" in ''|'000') [ -z "$_pf_err" ] && _pf_res=1 ;; esac
  fi
  if [ "$_pf_res" = "1" ]; then
    # root 解析出 IP 后，仍以 uid2000 身份 + --resolve 连接：身份与流量路径都不变，仍走模块规则
    _pf_ip=$(curl -s -o /dev/null -m 5 -w '%{remote_ip}' "$_pf_u" 2>/dev/null)
    case "$_pf_ip" in ''|*[!0-9.]*) _pf_ip="" ;; esac
    if [ -n "$_pf_ip" ]; then
      _pf_split "$(_pf_go 2000 "--resolve $_pf_host:443:$_pf_ip")"
      if [ "$_pf_code" = "200" ] && [ -s "$_pf_o" ]; then
        PB_FETCH_VIA="uid2000-resolve($_pf_ip)"; return 0
      fi
    fi
  fi

  # 2.5) v3.7.3：GitHub 域的第三级 —— jsDelivr（按 IP 指定）为主，自建反代为备。
  #      实测（2026-12-11，手机端 uid2000 身份）：
  #        cdn.jsdelivr.net    @104.16.179.112   200 / 2357B / 1.23s
  #        cdn.jsdelivr.net    @104.16.180.112   200 / 2357B / 1.13s
  #        fastly.jsdelivr.net @151.101.65.229   200 / 2357B / 1.20s
  #        raw.githubusercontent.com 直连             10s 超时
  #        自建 CF 反代        uid2000 无法解析该域；root 解析成 mihomo fake-IP 后超时
  #      —— 所以 shell 侧只有 jsDelivr 这条能走；反代只对「走 mihomo 的应用流量」有效，
  #         默认关闭（GHPROXY_ON=0），需要时再开，开了也只对浏览器流量有意义。
  case "$_pf_host" in
    github.com|*.github.com|*githubusercontent.com|*githubassets.com|github.io|codeload.github.com)
      _pf_raw="$_pf_u"; _pf_perr=""
      case "$_pf_raw" in
        https://raw.githubusercontent.com/*)
          _pf_rest=${_pf_raw#https://raw.githubusercontent.com/}
          _pf_u1=${_pf_rest%%/*}; _pf_rest=${_pf_rest#*/}
          _pf_r1=${_pf_rest%%/*}; _pf_rest=${_pf_rest#*/}
          _pf_b1=${_pf_rest%%/*}; _pf_p1=${_pf_rest#*/}
          if [ -n "$_pf_u1" ] && [ -n "$_pf_r1" ] && [ -n "$_pf_b1" ] && [ "$_pf_p1" != "$_pf_rest" ]; then
            # jsDelivr 的 /gh/ 路径：repo 内文件，按 branch 取
            for _pf_jd in ${GHPROXY_JD:-}; do
              _pf_u="https://$_pf_jd/gh/$_pf_u1/$_pf_r1@$_pf_b1/$_pf_p1"
              # 先按系统解析试一次（hosts 里若已有该域直接可用）
              _pf_split "$(_pf_go 2000 '')"
              if [ "$_pf_code" = "200" ] && [ -s "$_pf_o" ]; then
                _pf_u="$_pf_raw"; PB_FETCH_VIA="jsdelivr($_pf_jd)"; return 0
              fi
              # 解析不到就逐个指定 IP 试（mihomo 的 fake-IP 环境下这是唯一可行方式）
              for _pf_ji in ${GHPROXY_JD_IPS:-}; do
                _pf_split "$(_pf_go 2000 "--resolve $_pf_jd:443:$_pf_ji")"
                if [ "$_pf_code" = "200" ] && [ -s "$_pf_o" ]; then
                  _pf_u="$_pf_raw"; PB_FETCH_VIA="jsdelivr($_pf_jd@$_pf_ji)"; return 0
                fi
              done
              _pf_perr="jsDelivr ${_pf_jd} 全部 IP 失败"
            done
            _pf_u="$_pf_raw"
          fi
          ;;
      esac
      # 反代备用（默认关）：对 shell 不可达，只有应用流量能走
      if [ -z "$PB_FETCH_VIA" ] && [ "${GHPROXY_ON:-0}" = "1" ] && [ -n "${GHPROXY_URL:-}" ]; then
        _pf_u="${GHPROXY_URL%/}/$_pf_raw"
        _pf_split "$(_pf_go 2000 '')"
        if [ "$_pf_code" = "200" ] && [ -s "$_pf_o" ]; then
          _pf_u="$_pf_raw"; PB_FETCH_VIA=proxy; return 0
        fi
        _pf_perr="${_pf_perr:-反代 ${_pf_code:-000}}"
        _pf_u="$_pf_raw"
      fi
      [ -n "$_pf_perr" ] && PB_FETCH_ERR="$_pf_perr"
      ;;
  esac

  # 3) root 直连兜底：只给非 GitHub 屏蔽域用。GitHub 域若回落 root，等于绕过分片直连，
  #    结果是「取到了但取的是被阻断的那条路」，比失败更难查，故明确不回落。
  case "$_pf_host" in
    github.com|*.github.com|*githubusercontent.com|*githubassets.com|github.io|ghcr.io)
      [ -z "$PB_FETCH_ERR" ] && PB_FETCH_ERR="${_pf_err:-HTTP ${_pf_code:-000}（GitHub 域不回落 root 直连）}"
      ;;
    *)
      _pf_split "$(_pf_go root '')"
      if [ "$_pf_code" = "200" ] && [ -s "$_pf_o" ]; then
        PB_FETCH_VIA=root-direct; return 0
      fi
      PB_FETCH_ERR="${_pf_err:-HTTP ${_pf_code:-000}}"
      ;;
  esac

  [ -z "$PB_FETCH_ERR" ] && PB_FETCH_ERR="HTTP ${_pf_code:-000}"
  [ "$_pf_res" = "1" ] && [ -z "$PB_FETCH_VIA" ] && PB_FETCH_ERR="解析失败（uid2000 无法解析，root 也取不到）"
  return 1
}

# 绑定指定 IP 探测（绕过 DNS）。release-assets 需要 -L 跟 302。
pb_one() { # 域名 ip [超时] -> "响应码 字节数 耗时"
  d=$1; ip=$2; to=${3:-$PB_TO}
  # v3.3.7：blocked 组直接短路，不再打满超时。
  # 这类域（网络侧按 SNI 精确拦截）换 IP、换分片都无解，实测每轮白等 8~10s，
  # 全链校验、520 同步、面板巡检都被它拖慢；结论与「超时」完全等价，故直接返回 000。
  if [ "$(pb_group "$d")" = "blocked" ]; then echo "000 0 0"; return 0; fi
  u=$(pb_url "$d")
  L=""
  [ "$d" = "release-assets.githubusercontent.com" ] && L="-L"
  o=$(su 2000 -c "curl -s $L -o /dev/null -m $to --max-filesize 400000 --resolve $d:443:$ip -w '%{http_code} %{size_download} %{time_total}' '$u'" 2>/dev/null)
  [ -z "$o" ] && o="000 0 0"
  echo "$o"
}

# v1.6.11：HEAD 轻探测（只取响应头，不传 body）。高频巡检用这个——
# 首页 GET 是 95KB（gzip），每分钟一次就是几 MB/小时的纯浪费；
# HEAD 只回几百字节的响应头，足以判定「这个 IP 还能不能握上手、状态码对不对」。
# 注意：HEAD 失败后调用方应当用 pb_one / pb_check 再确证一次，避免个别链路上 HEAD 被单独拦。
pb_head() { # 域名 ip [超时] -> "响应码 耗时"
  _d=$1; _ip=$2; to=${3:-$PB_TO}
  # v3.3.7：同 pb_one，blocked 组直接短路
  if [ "$(pb_group "$_d")" = "blocked" ]; then echo "000 0"; return 0; fi
  u=$(pb_url "$_d")
  o=$(su 2000 -c "curl -s -I -o /dev/null -m $to --resolve $_d:443:$_ip -w '%{http_code} %{time_total}' '$u'" 2>/dev/null)
  [ -z "$o" ] && o="000 0"
  echo "$o"
}

# v3.2.0 判活单入口：一次给出「用户实际走的那条路能不能用」，顺带告诉调用方直连单独能不能用。
# 为什么要它：全模块 25 处 curl，一部分用 su 2000（走代理=用户真实路径），一部分裸跑（root，
# 被 uid0 RETURN 放行=直连）。同一个 IP「直连 200 / 代理 000」是两个结论，而用户走的是代理。
# 实测 github.com 直连 200@0.2s、代理 000@6s，被直连结果盖住，判成"健康"。
# 输出一行：ok | direct_only | dead，并设置 PB_CODE / PB_T / PB_BYTES / PB_DCODE。
pb_judge() { # 域名 ip [超时]
  _jd=$1; _ji=$2; _jt=${3:-8}
  PB_PATH="proxy"
  set -- $(pb_one "$_jd" "$_ji" "$_jt")
  PB_CODE=${1:-000}; PB_BYTES=${2:-0}; PB_T=${3:-0}
  PB_DCODE=-
  # 主判据：代理路径（用户实际走这条）通过才算可用
  if pb_code_ok "$_jd" "$PB_CODE" && ! pb_slow "$PB_BYTES" "$PB_T"; then
    return 0   # 打印由下面统一 echo，避免调用方误读
  fi
  # 代理不通时补一次直连对照，区分「模块/链路代理有问题」与「IP 彻底死」
  PB_DCODE=$(curl -s -o /dev/null -m 5 --resolve "$_jd:443:$_ji" -w '%{http_code}' "$(pb_url "$_jd")" 2>/dev/null)
  [ -z "$PB_DCODE" ] && PB_DCODE=000
  return 0
}

# 同上但直接输出结论字符串，供日志/WebUI 用
pb_judge_state() { # 域名 ip [超时] -> ok|direct_only|dead
  pb_judge "$@"
  if pb_code_ok "$1" "$PB_CODE"; then echo ok
  elif [ "$PB_DCODE" != "000" ] && [ -n "$PB_DCODE" ] && [ "$PB_DCODE" != "-" ]; then echo direct_only
  else echo dead
  fi
}

# 一次探测 + 判定，输出 "可用(0/1) 响应码 耗时 字节"
pb_check() { # 域名 ip [超时]  _d=$1; _ip=$2
  set -- $(pb_one "$_d" "$_ip" "${3:-$PB_TO}")
  if pb_alive "$_d" "$1" "$2" "$3"; then echo "1 $1 $2 $3"; else echo "0 $1 $2 $3"; fi
}

# 稳定判活：连续 n 次（默认 2）、间隔 gap 秒（默认 3）都可用。
# 对齐原 gh520 的 probe_gh_stable「3 次里过 2 次」口径。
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
  # v1.6.9：临时目录必须按进程隔离。gh520.sh（哨兵/校验调用）会并发跑 pb_batch，
  # 共用一个固定目录时互相 rm -rf、读串对方的中间结果，
  # 实测把 dyn 里的 Fastly IP（146.75.45.194）当成 github.com 候选写了进去。
  _pbdir="${PB_TMP:-/data/adb/ghsni/pb}.$$"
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
  # v3.7.5：临时 /32 由 pb_batch 自己收尾。以前把撤路由的责任推给调用方，
  # 实测 gh520.sh check（每 120 秒一次）从头到尾没有 pb_drop_route，规则表里
  # 积了 5 条无注释 /32（20.26.156.215 / 4.237.22.38 / 140.82.112.3 /
  # 20.27.177.113 / 20.233.83.145），只增不减。
  # 判据：added=1 才是本次补的；该 IP 若已在加速表 acc 里，路由必须留，
  # 它归 dyn_apply 管，撤掉等于把对应域推回直连被 SNI 阻断。
  if [ "${PB_KEEP_ROUTE:-0}" != "1" ]; then
    cat "$_pbdir"/[0-9]* 2>/dev/null | awk '$5 == 1 {print $4}' | while read -r _rip; do
      [ -z "$_rip" ] && continue
      _keep=0
      [ -n "$STATE_ACC" ] && [ -f "$STATE_ACC" ] && \
        awk -v x="$_rip" '$2 == x {f = 1} END {exit !f}' "$STATE_ACC" 2>/dev/null && { _keep=1; }
      [ "$_keep" = "1" ] || pb_drop_route "$_rip"
    done
  fi
  rm -rf "$_pbdir"
}

# v3.4.8：443 重定向的**唯一**插入锚点。
# 约束（首条命中生效，顺序即语义）：uid0 放行 → 所有 ghsni-direct 直连放行 → 443 REDIRECT。
# 只按 uid0+1 插，会把先前的直连条一路往下顶，顶过 REDIRECT 后那条 RETURN 永远命中不到
# （C14 实测越位=1，直连兜底静默失效）；按「最后一条 443 之后」插，在 443 被整批删掉重建的
# 瞬间又会跑到直连条前面。所以锚点取 max(uid0 行, 最后一条 ghsni-direct 行) + 1，
# 行号一律用 -L --line-numbers（-S 输出含 -P 行，编号偏 1）。
redir_anchor() {
  _ra=$(iptables -t nat -L OUTPUT -n --line-numbers 2>/dev/null | awk '
    /owner UID match 0/ && /RETURN/ { if ($1+0 > u) u = $1+0 }
    /ghsni-direct/                  { if ($1+0 > d) d = $1+0 }
    END { m = (d > u ? d : u); if (m == 0) m = 2; print m + 1 }')
  case "$_ra" in ''|*[!0-9]*) _ra=2 ;; esac
  echo "$_ra"
}

# v3.5.7：nat 表改动的互斥锁（mkdir 原子性）。拿不到就等，最多 2 秒，超时放行不阻塞。
# 与 ipt_uid0_sync 共用同一把锁目录，避免「清光重插」和「补 /32」互相插队。
pb_ipt_lock() {
  _lk="${GHSNI_TMP:-/data/local/tmp}/ghsni-ipt.lock.d"
  _i=0
  while ! mkdir "$_lk" 2>/dev/null; do
    _i=$((_i + 1))
    [ "$_i" -ge 40 ] && return 1
    sleep 0.05 2>/dev/null || sleep 1
  done
  return 0
}
pb_ipt_unlock() { rmdir "${GHSNI_TMP:-/data/local/tmp}/ghsni-ipt.lock.d" 2>/dev/null; }

pb_ensure_route() { # ip：0=本次补的 1=本来就有 2=补失败
  p=${CIPORT:-1081}
  # v3.5.7：-C 判定与 -I 插入之间有窗口，两个并发调用会各插一条，
  # 实测就是 C08「443 规则短命重复」的来源。这里用 mkdir 锁把判定+插入做成一步，
  # 插完再按全规格去重兜底一次（锁在别家/xtables 争用时拿不到就直接放行，不阻塞主流程）。
  pb_ipt_lock
  if iptables -w 2 -t nat -C OUTPUT -p tcp -m owner ! --uid-owner 0 -d "$1" --dport 443 -j REDIRECT --to-ports "$p" 2>/dev/null; then
    pb_ipt_unlock
    return 1
  fi
  # v3.4.8：插入位置统一走 redir_anchor()——落在 uid0 与所有 ghsni-direct 之后。
  _p0=$(redir_anchor)
  if ! iptables -w 2 -t nat -I OUTPUT "$_p0" -p tcp -m owner ! --uid-owner 0 -d "$1" --dport 443 -j REDIRECT --to-ports "$p" 2>/dev/null; then
    pb_ipt_unlock
    return 2
  fi
  _d=$(iptables -w 2 -t nat -S OUTPUT 2>/dev/null | grep -cF -- "-d $1 --dport 443 -j REDIRECT --to-ports $p")
  while [ "${_d:-0}" -gt 1 ]; do
    iptables -w 2 -t nat -D OUTPUT -p tcp -m owner ! --uid-owner 0 -d "$1" --dport 443 -j REDIRECT --to-ports "$p" 2>/dev/null || break
    _d=$((_d - 1))
  done
  pb_ipt_unlock
  pb_quic_pair_add "$1"
  return 0
}

pb_drop_route() { # ip
  p=${CIPORT:-1081}
  while iptables -w 2 -t nat -D OUTPUT -p tcp -m owner ! --uid-owner 0 -d "$1" --dport 443 -j REDIRECT --to-ports "$p" 2>/dev/null; do :; done
  pb_quic_pair_del "$1"
}

# v3.7.5：回收「没有注释、也不在加速表里」的 /32。
# 这类规则只有 pb_ensure_route 会产生（dyn_apply 的带 --comment ghsni-dyn，直连放行带 ghsni-direct），
# 正常应当在探测结束后撤掉。旧版 gh520 check 从不撤，实测积了 5 条：
# 20.26.156.215 / 4.237.22.38 / 140.82.112.3 / 20.27.177.113 / 20.233.83.145。
# 判据保守：带任何注释的一律不动；IP 出现在 acc 里的一律不动。
# 某个 /32 是否仍在使用：加速表（每域主 IP）或本次解析的候选表（rs-map）里有它就保留。
# 旧版只看 acc，于是 resolve 为候选 IP 补的 /32 每一轮都被当垃圾撤掉，下一轮再补回来，
# 实测 3 小时 519 次「路由回收」——纯空转，还把规则表搅得忽有忽无。
pb_route_keep() {
  for _rk_f in "$STATE_ACC" ${STATE_DIR:-/data/adb/ghsni}/rs-map; do
    [ -f "$_rk_f" ] || continue
    awk -v x="$1" '{for (i = 1; i <= NF; i++) if ($i == x) {f = 1; exit}} END {exit !f}' "$_rk_f" 2>/dev/null && return 0
  done
  return 1
}

pb_route_gc() {
  p=${CIPORT:-1081}
  iptables -w 2 -t nat -S OUTPUT 2>/dev/null \
    | grep -F -- "--dport 443 -j REDIRECT --to-ports $p" \
    | grep -v -- '--comment' \
    | grep '/32' \
    | awk '{for (i = 1; i <= NF; i++) if ($i == "-d") {print $(i + 1); break}}' \
    | sed 's#/32$##' | sort -u | while read -r _gip; do
      [ -z "$_gip" ] && continue
      pb_route_keep "$_gip" && continue
      pb_drop_route "$_gip"
      pb_logf acc "路由回收：$_gip 不在加速表也不在解析表里，已撤掉其临时 /32"
    done
}

# v3.5.4：443 /32 与 QUIC(UDP/443) 拦截必须成对维护。
# 实测缺陷（C05 未覆盖 1 条）：为运行期新 IP 补 443 REDIRECT 后，
# filter 里却没有对应的 UDP 拒绝——因为 QUIC 那套只认 GH_COVER 云端网段 + /data/adb/ghsni/dyn
# 动态名单，而运行期新补的 /32 走的是 pb_ensure_route 这条无注释路径，两处都不认。
# 现在插入/撤销 443 时同步维护同 IP 的 QUIC 拒绝；落在 GH_COVER 网段内的不重复补（静态已按网段拒过）。
pb_quic_covered() { # ip → 1 表示落在 GH_COVER 网段内
  printf '%s\n' "${GH_COVER:-}" | tr '\n' ' ' | tr -s ' ' | awk -v ip="$1" '
    function i2n(s, a) { split(s, a, "."); return ((a[1]*256+a[2])*256+a[3])*256+a[4] }
    BEGIN {
      ipn = i2n(ip); r = 0
      while ((getline line) > 0) {
        n = split(line, c, " ")
        for (i = 1; i <= n; i++) {
          if (c[i] == "") continue
          split(c[i], p, "/"); b = (p[2] == "" ? 32 : p[2]); dv = 2 ^ (32 - b)
          if (int(ipn / dv) == int(i2n(p[1]) / dv)) { r = 1 }
        }
      }
      print r
    }'
}

pb_quic_pair_add() { # ip
  [ "${ST_QUIC_REJECT:-1}" = "1" ] || return 0
  case "$1" in ''|0) return 0 ;; esac
  [ "$(pb_quic_covered "$1" 2>/dev/null)" = "1" ] && return 0
  iptables -w 2 -C OUTPUT -p udp -d "$1/32" --dport 443 -m comment --comment ghsni-quic-dyn \
    -j REJECT --reject-with icmp-port-unreachable 2>/dev/null && return 0
  iptables -w 2 -I OUTPUT 1 -p udp -d "$1/32" --dport 443 -m comment --comment ghsni-quic-dyn \
    -j REJECT --reject-with icmp-port-unreachable 2>/dev/null
}

pb_quic_pair_del() { # ip
  while iptables -w 2 -D OUTPUT -p udp -d "$1/32" --dport 443 -m comment --comment ghsni-quic-dyn \
      -j REJECT --reject-with icmp-port-unreachable 2>/dev/null; do :; done
}

# 开机/自检对账：给所有「网段外但已有 443 重定向」的 /32 补齐 QUIC 拒绝，
# 并清掉目标已经从 nat 里消失的 QUIC 孤儿（避免 pb_drop_route 之外的路径留下半套）。输出新补条数。
# v3.5.8：云端网段的 QUIC 拦截必须能自愈。
# 实测缺陷：filter 表会被外部周期性清空——同一时刻带 -dyn 标记的那批 30 秒内自动补回，
# 而 GH_COVER 的 15 条静态一条不剩、且全模块没有任何地方再补（只有开机 service.sh 建一次）。
# 后果是 C05/C06/E03 三项同时失败：浏览器对 GitHub 打 QUIC 一路裸奔，
# 碰到按 SNI 的拦截就变成「等几百毫秒到几秒才回落 TCP」。
# 这里以 config 的 GH_COVER 为唯一来源，按 -C 判重后补缺；ST_QUIC_REJECT=0 时不介入。
pb_quic_cover_ensure() {
  [ "${ST_QUIC_REJECT:-1}" = "1" ] || { echo 0; return 0; }
  _qn_s=0
  for _c in ${GH_COVER:-}; do
    [ -n "$_c" ] || continue
    iptables -w 2 -C OUTPUT -p udp -d "$_c" --dport 443 -m comment --comment ghsni-quic \
      -j REJECT --reject-with icmp-port-unreachable 2>/dev/null && continue
    iptables -w 2 -I OUTPUT 1 -p udp -d "$_c" --dport 443 -m comment --comment ghsni-quic \
      -j REJECT --reject-with icmp-port-unreachable 2>/dev/null && _qn_s=$((_qn_s + 1))
  done
  echo "$_qn_s"
}

# v3.5.9：兜底也要对账。
# 实测缺陷：filter 与 nat 会被外部同一时刻整批清掉。nat 的 443 还没重建时，
# pb_quic_reconcile 从 nat 里取不到任何 /32，动态那批 QUIC 只能等下一轮（≈60s 空窗）。
# 动态名单的权威来源本来就是 /data/adb/ghsni/dyn，不该反过来依赖 nat。
pb_quic_dyn_ensure() {
  [ "${ST_QUIC_REJECT:-1}" = "1" ] || { echo 0; return 0; }
  _qn_dy=0
  for _di in $(cat "${DYN_STATE:-/data/adb/ghsni/dyn}" 2>/dev/null); do
    case "$_di" in ''|*[!0-9.]*) continue ;; esac
    iptables -w 2 -C OUTPUT -p udp -d "$_di/32" --dport 443 -m comment --comment ghsni-quic-dyn \
      -j REJECT --reject-with icmp-port-unreachable 2>/dev/null && continue
    [ "$(pb_quic_covered "$_di" 2>/dev/null)" = "1" ] && continue
    iptables -w 2 -I OUTPUT 1 -p udp -d "$_di/32" --dport 443 -m comment --comment ghsni-quic-dyn \
      -j REJECT --reject-with icmp-port-unreachable 2>/dev/null && _qn_dy=$((_qn_dy + 1))
  done
  echo "$_qn_dy"
}

pb_quic_reconcile() {
  [ "${ST_QUIC_REJECT:-1}" = "1" ] || { echo 0; return 0; }
  _qn_static=$(pb_quic_cover_ensure 2>/dev/null)
  _qn_dyn=$(pb_quic_dyn_ensure 2>/dev/null)
  case "$_qn_dyn" in ''|*[!0-9]*) _qn_dyn=0 ;; esac
  case "$_qn_static" in ''|*[!0-9]*) _qn_static=0 ;; esac
  _rq=0
  _rw=$(iptables -w 2 -t nat -S OUTPUT 2>/dev/null | grep -F -- '--dport 443' | grep -F -- 'REDIRECT' | grep -v -F -- 'ghsni-race' | sed -n 's/.*-d \([0-9][0-9.]*\)\/32 .*/\1/p' | sort -u)
  for _ri in $_rw; do
    iptables -w 2 -C OUTPUT -p udp -d "$_ri/32" --dport 443 -m comment --comment ghsni-quic-dyn \
      -j REJECT --reject-with icmp-port-unreachable 2>/dev/null && continue
    [ "$(pb_quic_covered "$_ri" 2>/dev/null)" = "1" ] && continue
    iptables -w 2 -I OUTPUT 1 -p udp -d "$_ri/32" --dport 443 -m comment --comment ghsni-quic-dyn \
      -j REJECT --reject-with icmp-port-unreachable 2>/dev/null && _rq=$((_rq + 1))
  done
  # 清理孤儿的前提是 nat 还活着：nat 被整批清空时按「孤儿」删会误杀刚补回的规则。
  _nat_n=$(iptables -w 2 -t nat -S OUTPUT 2>/dev/null | grep -c -- '--dport 443')
  if [ "${_nat_n:-0}" -gt 0 ]; then
    iptables -S OUTPUT 2>/dev/null | grep -- 'ghsni-quic-dyn' | while read -r _rl; do
      _rp=$(printf '%s\n' "$_rl" | sed -n 's/.*-d \([0-9][0-9.]*\)\/32 .*/\1/p')
      [ -n "$_rp" ] || continue
      iptables -w 2 -t nat -S OUTPUT 2>/dev/null | grep -q -- "-d $_rp/32 " && continue
      set -- $_rl; shift; iptables -w 2 -D "$@" 2>/dev/null
    done
  fi
  echo $((_rq + _qn_static + _qn_dyn))
}

# ---- 公共小件（v2.1.7）----
# 以下几件事以前在多个脚本里各写一份，口径已经漂移过。
# 现在只在这里留一份：日志前缀、名单匹配、窗口失败率、坏名单、原子改写。

# 日志。TAG 取代各脚本自带的 [st] / [acc] / [dns]
pb_logf() { # tag msg...   只写日志文件
  _t=$1; shift
  type pb_log_cap >/dev/null 2>&1 && pb_log_cap
  echo "$(date '+%F %T') [$_t] $*" >> "${LOG:-/data/adb/ghsni/log}"
}
pb_log() { # tag msg...    写日志文件并回显
  _t=$1; shift
  type pb_log_cap >/dev/null 2>&1 && pb_log_cap
  _m="$(date '+%F %T') [$_t] $*"
  echo "$_m" >> "${LOG:-/data/adb/ghsni/log}"
  echo "$_m"
}

# ---- 规则维护 ----
# 保证 nat OUTPUT 里 uid 0 例外「恰好一条、且在链首」。
# 这条规则让 root 自己的上游连接绕过 443 重定向（否则自环），但 53 要放行留 DNS 过滤。
# 以前 service.sh / sentinel.sh 各写一份：-D 的规格漏了「! --dport 53」永远删不掉，
# 判据又只看链首，被别的模块挤下去就再插一条，实测会堆成多条。
# 现在只留这一份实现：按 -S 全规格清光 → 插回链首；mkdir 锁防两个进程同时清插。
ipt_uid0_sync() {
  _lk="${GHSNI_TMP:-/data/local/tmp}/ghsni-ipt.lock.d"
  if ! mkdir "$_lk" 2>/dev/null; then
    sleep 0.2 2>/dev/null || sleep 1
    mkdir "$_lk" 2>/dev/null || return 0   # 对方正在改，交给它
  fi
  while :; do
    _l=$(iptables -w 2 -t nat -S OUTPUT 2>/dev/null | grep -- '--uid-owner 0' | grep 'RETURN' | head -n 1)
    [ -z "$_l" ] && break
    set -- $_l
    shift
    iptables -w 2 -t nat -D "$@" 2>/dev/null || break
  done
  # v3.3.6：必须 -w 且带重试。本机 gsnishaper / agh-coexist 也在改 nat 表，
  # 不带 -w 时一旦撞上 xtables 锁，iptables 直接退出、插入静默失败，
  # 而链上又确实存在一条旧的 uid0 RETURN（被压在 REDIRECT 之后），
  # 判据以为「有就不用管」，结果 root 出站被拽进代理成自环（实测 uid0 在 37 行、34 条 REDIRECT 全在它上面）。
  _ui=0
  while [ $_ui -lt 3 ]; do
    if iptables -w 2 -t nat -I OUTPUT 1 -p tcp ! --dport 53 -m owner --uid-owner 0 -j RETURN 2>/dev/null; then
      break
    fi
    sleep 0.3 2>/dev/null || sleep 1
    _ui=$((_ui + 1))
  done
  rmdir "$_lk" 2>/dev/null
  ipt_uid0_pos >/dev/null 2>&1
  return 0
}

# v3.2.9：uid 0 例外「位置」的唯一守卫。
# 缺陷：所有规则插入都是往链首方向插（-I OUTPUT 1 / -I OUTPUT 2），每插一条就把 uid0 RETURN
# 往下顶一格。并发重建时几十条 /32 轮番插入，实测把 RETURN 顶到第 46 行（在所有 REDIRECT 之后），
# root 自己的探测连接于是被本模块抓走 → 自环 → 代理全 000，而直连对照正常。
# 根因不是某一次插入的序号写错，而是「链序」这件事从来没人负责收口。这里补上：
# 规则重建完必须校验一次，RETURN 不在任何 REDIRECT 之前就地把链序拉正。
ipt_uid0_pos() { # 返回 uid0 RETURN 的行号，没有则空
  iptables -t nat -L OUTPUT -n --line-numbers 2>/dev/null | awk '/owner UID match 0/{print $1; exit}'
}

ipt_uid0_ensure() { # 0=链序正确 1=已纠正 2=无需处理（没有本模块规则）
  _r=$(iptables -t nat -L OUTPUT -n --line-numbers 2>/dev/null | awk '$2=="REDIRECT"{print $1; exit}')
  [ -z "$_r" ] && return 2
  _u=$(ipt_uid0_pos)
  if [ -n "$_u" ] && [ "$_u" -lt "$_r" ]; then return 0; fi
  ipt_uid0_sync
  return 1
}

# 外模块跳转降位：别的模块会往 nat OUTPUT 头部插一条「-j 自己的链」，把所有出站 TCP 先交给它。
# 实测 autoegress 的 AE_OUT 就插在 OUTPUT 第 1 行，末尾 -p tcp -j REDIRECT --to-ports 7892，
# 于是本模块几十条 443 REDIRECT 永远轮不到执行，用户侧表现是「模块在跑、规则条数也对，
# 但每个域都 1ms 内 000」——比规则全无更迷惑：验收只看条数，条数一直是满的。
# 处理只动链序：把不属于本模块的「-j <链>」整条跳到链尾。别的链内容一个字不改。
ipt_foreign_demote() {
  # 节流：外部模块每轮都会把我们挤下去，抢一次它能立刻再挤回来。实测 3 小时 144 次删插，
  # 纯 xtables 空转并把日志刷满，而功能上不抢也能通（反代出站在它链里有常备规则、
  # 主站走 hosts）。默认 300s 内只抢一次；要立刻抢可以 ST_DEMOTE_GAP=0。
  _fd_gap=${ST_DEMOTE_GAP:-300}
  _fd_ts=${STATE_DIR:-/data/adb/ghsni}/.demote.ts
  _fd_now=$(date +%s)
  _fd_prev=$(cat "$_fd_ts" 2>/dev/null)
  case "$_fd_prev" in ''|*[!0-9]*) _fd_prev=0 ;; esac
  if [ $((_fd_now - _fd_prev)) -lt "$_fd_gap" ] 2>/dev/null; then
    return 3
  fi
  _fd=0
  iptables -w 2 -t nat -S OUTPUT 2>/dev/null | grep -E '^-A OUTPUT -j [A-Za-z0-9_]+$' | while read -r _fl; do
    _fc=$(printf '%s\n' "$_fl" | awk '{print $4}')
    case "$_fc" in ghsni*|GHSNI*) continue ;; esac
    set -- $_fl
    shift
    iptables -w 2 -t nat -D "$@" 2>/dev/null || continue
    iptables -w 2 -t nat -A "$@" 2>/dev/null && _fd=$((_fd + 1))
  done
  echo "$_fd_now" > "$_fd_ts" 2>/dev/null
  return 0
}

# 链序总校验：uid0 例外在任何 REDIRECT 之前 + 没有任何外模块跳转压在本模块规则之上。
ipt_order_guard() {
  ipt_uid0_ensure >/dev/null 2>&1
  _first=$(iptables -t nat -L OUTPUT -n --line-numbers 2>/dev/null | awk '$2=="REDIRECT"{print $1; exit}')
  [ -z "$_first" ] && return 2
  _jump=$(iptables -t nat -L OUTPUT -n --line-numbers 2>/dev/null \
    | awk -v lim="$_first" '$1 < lim && $3 != "REDIRECT" && $3 != "RETURN" && $3 != "ACCEPT" && $3 != "" {print $1; exit}')
  [ -z "$_jump" ] && return 0
  ipt_foreign_demote
  [ $? = 3 ] && return 0
  return 1
}

# 空格分隔名单匹配（GHACC_GH_AVOID 都走这里）
pb_in_list() { # "名单串" 值 -> 0 = 命中
  case " ${1:-} " in *" $2 "*) return 0 ;; esac
  return 1
}

# ---- 域名分组（v3.0.2）----
# 从 v3.0.2 起「失败要不要当致命」由一个显式分组决定，不再由调用方各自判断：
#   core   api / 主站 / codeload / uploads —— 挂了等于模块没用，必须处理
#   asset  raw / objects / release-assets / media —— 挂了内容拿不到，计入窗口失败率
#   static avatars / user-images / camo / githubassets —— 只是图标样式，失败只记录
#   track  遥测域，不关注
#   blocked 网络侧定向拦截、客户端无解的域（v3.3.6 起，v4.3.5 收口为三个）
#         gist.github.com：同 IP 换 SNI=github.com 得 200、换 SNI=gist.github.com 得
#           000/0.12s RST；7 个候选 IP × 5 套分片全灭，root 直连同样 000。
#           2026-12-12 复测：解析 140.82.112.3 时首页 302/1.09s，/discover 与页面直连
#           000/≈3.1s，follow 跳转 5/5 断 —— 仍成立，按 SNI + 路径拦，不是 IP 问题。
#         ssh.github.com：2026-12-12 复测 7 个候选 IP × 443、3 个候选 IP × 22 端口，
#           全部不回 SSH banner（协议层拦截）；SSH 非 TLS，走不了 HTTPS 反代。
#         pipelines.actions.githubusercontent.com：归 DOM_SERVICES_SKIP，签名 URL，
#           接管即坏，理由见 config.conf 的 services 段。
#         这类域不进核心组、不算失败，只如实标注，内容走替代通路（api.github.com/gists、
#         gist.githubusercontent.com；SSH 克隆改用 https）。第 141 行起的「gist 网页打不开」
#         仍是这个结论。
# 分组表在 config.conf（DOM_CORE / DOM_ASSET / DOM_STATIC / DOM_TRACK / DOM_BLOCKED），这里只做查询。
# 没配 config 时用内置默认值，确保单独 source probe.sh 也能判。
pb_group() { # 域名 -> core|asset|static|track|blocked|other
  case " ${DOM_BLOCKED:-gist.github.com} " in
    *" $1 "*) echo blocked; return 0 ;; esac
  case " ${DOM_CORE:-api.github.com github.com codeload.github.com uploads.github.com api.githubcopilot.com} " in
    *" $1 "*) echo core; return 0 ;; esac
  case " ${DOM_ASSET:-raw.githubusercontent.com objects.githubusercontent.com release-assets.githubusercontent.com media.githubusercontent.com pkg-containers.githubusercontent.com github-registry-files.githubusercontent.com} " in
    *" $1 "*) echo asset; return 0 ;; esac
  case " ${DOM_STATIC:-avatars.githubusercontent.com user-images.githubusercontent.com camo.githubusercontent.com github.githubassets.com private-user-images.githubusercontent.com} " in
    *" $1 "*) echo static; return 0 ;; esac
  case " ${DOM_TRACK:-collector.github.com alive.github.com} " in
    *" $1 "*) echo track; return 0 ;; esac
  # v3.0.3：后缀族兜底。显式表没列到的 GitHub 子域按族归属，避免落到 other——
  # other 在 pb_fatal 里一律算致命，unknown 子域一抖就会触发换 IP。
  # 判断顺序在显式表之后，所以 raw/objects（asset）、avatars（static）仍按表走。
  # 未知的 *.github.com 子域归 asset 而不是 core：core 是「单次失败即换 IP」，
  # docs / help / 新开的 API 子域抖一次就换掉能用节点，代价不对等；
  # asset 进窗口失败率，异常持续才会处理。github.com 本身与 api/codeload 等在显式表里仍是 core。
  case "$1" in
    *.githubassets.com|*.github.io) echo static; return 0 ;;
    *.githubusercontent.com|github.com|*.github.com) echo asset; return 0 ;;
  esac
  echo other
}

# 该域的失败是否算「致命」（需要换 IP）。
# static / track 的失败不算：为一张头像换掉能用的节点，是拿好节点换坏结果。
# blocked 的失败也不算（v3.3.6）：SNI 定向拦截换 IP 也躲不开，算致命只会让加速表反复换节点。
pb_fatal() { # 域名 -> 0 = 失败要处理
  case "$(pb_group "$1")" in
    static|track|blocked) return 1 ;;
    *) return 0 ;;
  esac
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

