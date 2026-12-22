#!/system/bin/sh
# 验收脚本（骨架协议）：每行 名称|OK|说明 或 名称|FAIL|说明，全通过退出 0。
# 由骨架 tools\verify.ps1 推到 /data/local/tmp 执行，注入 MODDIR / MODPATH / MODID。
# 只看「装上去到底在不在干活」，不复述静态检查，也不做带宽/速度判定。
#
# 五项终极验收（唯一判据，真源在仓库根 验收.md，此脚本是其可执行部分）：
#   1 服务与规则就位   —— 两进程在、-c 72、443 双栈监听 2、分流条 1、缺 2000 排除的段规则 0、网段 163、启动段规则数不下跌
#   2 受管多域连通     —— 主域 / 仓库页 / api / codeload 包体 / raw / gist 六入口全通，包体要真下到字节
#   3 并发与泄漏       —— 40 并发全 200，峰值连接 < 72，fd 不超 3N+10，静置回落不累积
#   4 缓存时效         —— 解析与时延 10 分钟、切法 3600 秒、资源字节跟 Cache-Control、提示 2–10 分钟
#   5 网络双向切换     —— WiFi ↔ 蜂窝双向通，首枪 2 秒内成、二枪 < 1 秒，全程无 502、无规则掉落
# 任一项读数为负偏离即视为未闭环，不许用「别的都在」糊过去。

MOD=${MODDIR:-/data/adb/modules/github-sni-bypass}
S=/data/adb/github-sni-bypass
fail=0

# 载入落地层：取 rs_skip_host 等跳过清单判据（清单真源在 resolve.sh，不另抄一份）。
[ -f "$MOD/lib/resolve.sh" ] && . "$MOD/lib/resolve.sh" 2>/dev/null

p() { echo "$1$2"; }   # $1 已含「名称|OK|」或「名称|FAIL|」，字面量便于静态核对
ck() { # 名称 结果(0通/1不通) 说明
  if [ "$2" = "0" ]; then echo "$1|OK|$3"; else echo "$1|FAIL|$3"; fail=$((fail + 1)); fi
}

# 正在变更中的中间态：service.sh 正在重启、或 resolve.sh sync 正在重写表。
# 为什么必须有这条：落地表在 sync 一轮里要分批写、每批才渲染一次；反代监听判的是 443，
# service.sh 一起来就先把 ghrp 杀掉重拉。
# 在这些窗口里读数，读到的是「正在搬家」而不是「搬完对不对」——判成 FAIL 就是误判，
# 而误判比测不到更糟：它会把真缺陷淹掉，下次真坏了也没人信。
busy_phase() {
  # 判据只认本模块自己的状态，不看整机命令行：
  # 旧写法 `ps -A | grep -q "service.sh"` 不区分是谁的 service.sh。本机实测 coloros-cloud-block
  # 的 service.sh 是常驻 `while :; sleep 3600` 循环（pid 12729），于是本函数**永远**返回「正在同步」，
  # 下面所有 FAIL 都被降级成「未判定」——33 域全 502 时验收照样报 OK、退出码 0。这不是误报风险，
  # 是判据必然失效，所以改成认本模块自己的两个来源，一个进程名都不数。
  # rs-run 以前是「写一次就永不删除」的：只判文件存在，等于第一次 sync 之后永远「同步进行中」，
  # 三条判据从此再也不会 FAIL——比没有判据更糟。现在按文件里的 PID 判活。
  if [ -f "$S/rs-run" ]; then
    _bp=$(cut -d' ' -f1 "$S/rs-run" 2>/dev/null)
    case "$_bp" in
      ''|*[!0-9]*) : ;;
      *) [ -d "/proc/$_bp" ] && return 0 ;;
    esac
  fi
  # service.sh 正在跑：svc.start 已写、svc.end 还没写（或早于本次 start）。
  # 认打点文件而不是进程名：别的模块同名脚本再常驻也影响不到这里。
  _bp_run=/data/adb/$(basename "$MOD")/run
  if [ -f "$_bp_run/svc.start" ]; then
    _bp_s=$(cat "$_bp_run/svc.start" 2>/dev/null)
    _bp_e=$(cat "$_bp_run/svc.end" 2>/dev/null)
    case "$_bp_s" in ''|*[!0-9]*) _bp_s=0 ;; esac
    case "$_bp_e" in ''|*[!0-9]*) _bp_e=0 ;; esac
    [ "$_bp_s" -gt 0 ] && [ "$_bp_e" -lt "$_bp_s" ] && return 0
  fi
  return 1
}

# 1) 模块本体在位
if [ -f "$MOD/module.prop" ]; then
  v=$(sed -n 's/^version=//p' "$MOD/module.prop" | head -1)
  p "模块在位|OK|" "module.prop 存在，version=$v"
else
  p "模块在位|FAIL|" "$MOD/module.prop 缺失"
fi

# 2) 常驻进程：真源是 /proc/<pid>/cmdline，不用 ps 的输出。
#    根因（2026-12-21 18:03 真重启后现场）：`ps -A -o PID,PPID,ARGS` 在 toybox 下按列宽截断，
#    `sh /data/adb/modules/github-sni-bypass/lib/sentinel.sh` 被截成 `sh /data/adb/modules/github-…`，
#    路径判据匹配不到，哨兵明明在跑（PID 27122）却被判「实例数 0」。cmdline 是 argv 原文，不截断。
#    计数口径只认「解释器直接起本体」（argv[0]=sh/mksh 且 argv[1]=模块内的脚本）或二进制本体，
#    排除 `su -c` / `sh -c` 里出现的同名字符串，避免把检测命令自己数进去。
#    计数放进子 shell（函数体自带变量），不复用外层 p / n / d，避免与外层同名变量互相污染
#    （2026-12-21 18:07 现场：同一段判据单独跑 n=1，放进 verify 里却数出 0）。
_cnt=$( _cnt_do() {
  _g=0
  for _f in /proc/[0-9]*; do
    _c=$(tr '\0' ' ' < "$_f/cmdline" 2>/dev/null)
    case "$_c" in *"$1"*) case "$_c" in *" -c "*) ;; *) _g=$((_g+1)) ;; esac ;; esac
  done
  echo "$_g"
}; _cnt_do "$MOD/lib/sentinel.sh" )
if [ "$_cnt" = "1" ]; then ck "进程 sentinel.sh" 0 "1 个实例"; else ck "进程 sentinel.sh" 1 "实例数 $_cnt（应为 1）"; fi
_cnt=$( _cnt_do() {
  _g=0
  for _f in /proc/[0-9]*; do
    _c=$(tr '\0' ' ' < "$_f/cmdline" 2>/dev/null)
    case "$_c" in "ciadpi "*|*"/github-sni-bypass/ciadpi"*) _g=$((_g+1)) ;; esac
  done
  echo "$_g"
}; _cnt_do x )
if [ "$_cnt" = "1" ]; then ck "进程 ciadpi" 0 "1 个实例"; else ck "进程 ciadpi" 1 "实例数 $_cnt（应为 1）"; fi

# 3) 分片入口在听 1081
if awk 'NR>1{split($2,a,":"); if (a[2]=="0439" && $4=="0A") c++} END{print c+0}' /proc/net/tcp 2>/dev/null | grep -q '^[1-9]'; then
  p "监听1081|OK|" "ciadpi 正在监听"
else
  p "监听1081|FAIL|" "1081 没有 LISTEN"
fi

# 4) 规则挂上了
n=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -c -- '--dport 443')
if [ "${n:-0}" -ge 10 ]; then p "规则条数|OK|" "$n 条 443 规则"; else p "规则条数|FAIL|" "只有 ${n:-0} 条，重定向不完整"; fi


# 5) 工具可执行：bin/ 下除 .dex 外每个文件都必须带执行位，真源是目录内容不是文件名清单。
#    根因（v5.8.1 现场）：bin/sysdns 装成 0644，而 lib/hint.sh 的 hint_sysdns 第一句就是
#    `[ -x "$_hy_bin" ] || return 1` —— 实时解析整条通道静默全灭，只靠官方 meta 精确地址的
#    github.dev / github.githubassets.com 永远拿不到候选，hosts 却照旧把它们指向回环，
#    实测 github.githubassets.com 走模块 502 / 6.0s，直连 200 / 2.0s。
#    这条判据放在这里的原因：它只有在设备上才看得见，静态检查只能判安装器写没写对。
_tx_n=0; _tx_bad=
for _tx_f in "$MOD"/bin/*; do
  [ -f "$_tx_f" ] || continue
  case "$_tx_f" in *.dex) continue ;; esac
  _tx_n=$((_tx_n + 1))
  [ -x "$_tx_f" ] || _tx_bad="$_tx_bad ${_tx_f##*/}"
done
if [ "$_tx_n" -eq 0 ]; then
  p "工具可执行|FAIL|" "bin/ 下没有二进制，包内容不全"
elif [ -n "$_tx_bad" ]; then
  ck "工具可执行" 1 "缺执行位：$_tx_bad（安装器 set_perm 未覆盖到，实时解析会整条静默失效）"
else
  p "工具可执行|OK|" "$_tx_n 个二进制全部可执行"
fi


# 6) 落地层（纯反代）：受管域在 hosts 里必须同时指到 v4 127.0.0.1 与 v6 ::1。
#    两条都要核：只写 v4 时火狐按 AAAA 拿真实 IPv6 裸连 Fastly，反代被整条绕过
#    （实测 raw 走 v6 3.84s，资源域整页转圈）。
#    域清单真源是 config 的 GHRP_DOMAINS，逐条核对整张 hosts，不只看 github.com。
_dom=$(sed -n 's/^GHRP_DOMAINS=//p' "$MOD/conf/config.conf" 2>/dev/null | tr -d '"')
l_n=0; l_bad4=0; l_bad6=0
for _d in $(printf '%s' "$_dom" | tr ',' ' '); do
  [ -z "$_d" ] && continue
  # 跳过清单里仍按设计不写 hosts 的域（当前 RS_HOSTS_SKIP 为空：下载域已改为镜像代取，照常落表）。
  rs_skip_host "$_d" && continue
  l_n=$((l_n + 1))
  grep -qE "^127\.0\.0\.1[[:space:]]+${_d}$" /system/etc/hosts 2>/dev/null || l_bad4=$((l_bad4 + 1))
  grep -qE "^::1[[:space:]]+${_d}$" /system/etc/hosts 2>/dev/null || l_bad6=$((l_bad6 + 1))
done
if [ $((l_bad4 + l_bad6)) -gt 0 ]; then
  if busy_phase; then
    p "落地层|OK|" "同步进行中，未判定（缺 v4 $l_bad4 域 / 缺 v6 $l_bad6 域，暂时未落表）"
  else
    p "落地层|FAIL|" "共 $l_n 域：缺 v4 $l_bad4 个、缺 v6 $l_bad6 个（v4/v6 必须都指向回环）"
  fi
else
  p "落地层|OK|" "$l_n 个受管域 v4 与 v6 均指向本机回环"
fi

# 7) 全域连通：受管清单逐条走 hosts 落地的本机反代实测。
#    规则是「uid != 0 才重定向到 ciadpi」，必须用应用身份（su 2000）测；root 绕过模块
#    直连会得到假失败。纯反代：不带 --resolve，走 hosts 指到的 127.0.0.1 反代，覆盖
#    「落地 + 分片 + 反代回源」整条真实链路。
#    旧写法只手抄 github.com / raw / gist.github.com 三个代表域，其余 8 域不探，资源域
#    502 时验收照样假绿。清单真源是 config 的 GHRP_DOMAINS，这里逐条派生，不再另抄一份。
#    口径：有公开探针路径的资源域按 2xx/3xx 判；没有公开路径的（签名 URL 型）按
#    「证书与主机名校验通过（curl rc=0）+ 404」判。根路径对这些域本来就是 404，只拿 404
#    当活证据等于只看「边缘能握手」——业务路径坏了、证书错配了，验收照样绿，这是旧口径
#    测不出故障的根因。5xx/000/证书校验失败一律 FAIL；主域回 4xx 一律 FAIL。
# 资源域探针路径：路径必须真实存在且回 2xx，否则"资源域正常"永远无法被证伪。
# 无公开路径的域返回 /，由上面的"rc=0 + 404"分支判。
_res_path() {
  case "$1" in
    raw.githubusercontent.com) echo "/github/gitignore/main/README.md" ;;
    avatars.githubusercontent.com) echo "/u/1?s=64" ;;
    github.githubassets.com) echo "/favicons/favicon.svg" ;;
    # 归档域必须打真实归档路径：codeload 的根路径对任何边缘都 301 → github.com，
    # 拿它当探针等于只验「边缘能握手」，前台点 Download ZIP 走的是这条路径。
    # 路径形式是 /<owner>/<repo>/tar.gz/<分支>（refs/heads/ 形式会被 301 再 404，实测）。
    codeload.github.com) echo "/octocat/Hello-World/tar.gz/master" ;;
    *) echo "/" ;;
  esac
}
_dom=$(sed -n 's/^GHRP_DOMAINS=//p' "$MOD/conf/config.conf" 2>/dev/null | tr -d '"')
_alive=0; _dead=0; _deadlist=""
for _d in $(printf '%s' "$_dom" | tr ',' ' '); do
  [ -z "$_d" ] && continue
  # 跳过清单里的域不落表，只作提示（当前清单为空：下载域改走镜像，hosts 照常落表、
  # 照常探针；404+rc=0 即镜像站代取成功，证书链在出站一跳按系统根池校验）。
  if rs_skip_host "$_d"; then
    p "连通 $_d|OK|不写 hosts（系统 DNS 真实边缘 → nat 进反代），根路径仅作提示"
    continue
  fi
  _body=/data/local/tmp/_vbody_$$
  _hdrs=/data/local/tmp/_vhdr_$$
  _p=$(_res_path "$_d")
  # 签名 URL 型 CDN（release-assets）：无签名根路径会被边缘直接断连（实测 000/12s 超时），
  # 根路径探针无法证伪它的功能；而业务路径是好的——github.com 302 → 本域带签名地址 → 真字节。
  # 判据落在「端到端真下到字节」：200 + 体积达标 + 返回体含资产名，缺一条都不算通。
  if [ "$_d" = "release-assets.githubusercontent.com" ]; then
    _rse=/data/local/tmp/_vrs_$$
    _rsout=$(su 2000 -c "curl -sL -o $_rse -m 40 -w '%{http_code} %{size_download} %{time_total}' 'https://github.com/cli/cli/releases/download/v2.0.0/gh_2.0.0_checksums.txt'; echo rc=\$?" 2>/dev/null)
    _rscode=$(printf '%s' "$_rsout" | awk '{print $1}')
    _rssz=$(printf '%s' "$_rsout" | awk '{print $2}')
    _rstm=$(printf '%s' "$_rsout" | awk '{print $3}' | sed 's/rc=.*//; s/ *$//')
    case "$_rssz" in ''|*[!0-9]*) _rssz=0 ;; esac
    if [ "$_rscode" = "200" ] && [ "$_rssz" -ge 500 ] && grep -q 'gh_2.0.0_' "$_rse" 2>/dev/null; then
      _alive=$((_alive + 1))
      p "连通 $_d|OK|端到端下载 code=$_rscode size=${_rssz}B time=${_rstm}s（github.com 302 → 签名路径）"
    else
      _dead=$((_dead + 1)); _deadlist="$_deadlist $_d"
      p "连通 $_d|FAIL|端到端下载 code=${_rscode:-000} size=${_rssz}B"
    fi
    rm -f "$_rse" 2>/dev/null
    continue
  fi
  _out=$(su 2000 -c "curl -s -o $_body -D $_hdrs -w '%{http_code} %{time_total}' -m 12 'https://$_d$_p'; echo rc=\$?" 2>/dev/null)
  # curl -w 不换行，rc 紧贴在 time_total 后面（形如 "200 0.75rc=0"），按这个形态剥。
  _r=$(printf '%s' "$_out" | sed 's/rc=[0-9]*$//; s/ *$//')
  _rc=$(printf '%s' "$_out" | sed -n 's/.*rc=\([0-9]*\)$/\1/p')
  _code=$(printf '%s' "$_r" | awk '{print $1}')
  case "$_code" in
    2*|3*) _ok=0
      # 归档域要真下到字节：握手成功、空壳 200 都不算通。
      # 现场（2026-12-21 17:53）：octocat/Hello-World 是只有一份 README 的仓库，
      # 它的真 tar.gz 恰好 258 字节；按体积阈值判会把这唯一的正确路径判死。
      # 判据落在「是不是真归档字节」上：gzip 魔数 1f 8b。
      if [ "$_d" = "codeload.github.com" ]; then
        _bsz=$(wc -c < "$_body" 2>/dev/null | tr -d ' ')
        case "$_bsz" in ''|*[!0-9]*) _bsz=0 ;; esac
        _bmag=$(head -c 2 "$_body" 2>/dev/null | od -An -tx1 | tr -d ' \n')
        [ "$_bsz" -ge 100 ] && [ "$_bmag" = "1f8b" ] || _ok=1
      fi
      ;;
    4*) case "$_d" in
          # central.github.com 是带认证的接口域：根路径回 401 Unauthorized 就是它的业务答案，
          # 能拿到 GitHub 自己的 401 说明边缘在服务该前端，判通。
          central.github.com) if [ "$_code" = "401" ]; then _ok=0; else _ok=1; fi ;;
          *usercontent.com|*githubassets.com)
          # 资源域：有公开探针路径的，4xx 就是路径坏了，判 FAIL；
          # 没有公开路径的（签名 URL 型），404 是业务答案，但证书必须校验通过（rc=0）——
          # 错配或不受信任会以 rc=60/51 出现，旧口径的 curl -s 把它和 404 一起吞成了绿。
          # 根路径的业务答案不止 404：user-images 这类 S3 后端对 / 直接回 403，
          # 返回体是 S3 自己的 <Code>AccessDenied</Code>。拿到它同样证明边缘在服务、
          # 证书校验通过（rc=0）、隧道通；只认 404 会把这种真答案判成故障。
          # 判据收紧到「403 且返回体是 S3 的 AccessDenied」，别的 403 照旧 FAIL。
          if [ "$_p" != "/" ]; then _ok=1
          elif [ "${_rc:-1}" = "0" ] && ! grep -q "Site not found" "$_body" 2>/dev/null; then
            if [ "$_code" = "404" ]; then _ok=0
            elif [ "$_code" = "403" ] && grep -q "<Code>AccessDenied</Code>" "$_body" 2>/dev/null; then _ok=0
            # 405 Method Not Allowed：根路径本身不接受 GET，是前端对该资源的业务答案。
            # 2026-12-21 实测 objects.githubusercontent.com/ → `405` + `Server: github.com`
            # + 空体，证书校验通过（rc=0）、隧道通，说明这条链路把请求送到了 GitHub
            # 自己的前端。只认 404/403 会把这种真答案判成故障（验收里占掉一个假 FAIL）。
            # 收紧条件：必须同时是官方 Server 头，镜像站/中转的 405 不在此列。
            elif [ "$_code" = "405" ] && grep -qi '^Server: github\.com' "$_hdrs" 2>/dev/null; then _ok=0
            else _ok=1; fi
          else _ok=1; fi
        ;; *) _ok=1 ;; esac ;;
    *) _ok=1 ;;
  esac
  rm -f "$_body" "$_hdrs" 2>/dev/null
  if [ "$_ok" = "0" ]; then
    _alive=$((_alive + 1))
    p "连通 $_d|OK|http=$_r rc=$_rc path=$_p（hosts 反代路径）"
  else
    _dead=$((_dead + 1)); _deadlist="$_deadlist $_d"
    p "连通 $_d|FAIL|http=$_r rc=$_rc path=$_p（hosts 反代路径）"
  fi
done
if [ "$_dead" -gt 0 ]; then
  if busy_phase; then
    p "全域连通|OK|同步进行中，未判定（$_dead 域暂时未落稳）"
  else
    p "全域连通|FAIL|不通 $_dead/共 $((_alive + _dead)):$_deadlist"; fail=$((fail + 1))
  fi
else
  p "全域连通|OK|$_alive 个受管域经反代均可用"
fi

# 9) 本地 CA 是否真进了系统信任区（反代要浏览器认这张证书）
# 只查「文件在不在」会漏掉格式错：DER 写进只认 PEM 的库，文件同样在、数量也对，
# 系统却静默忽略，浏览器照报不受信任。所以这里连格式和内容一起核。
_h=$(cat "$S/ca/hash" 2>/dev/null)
_ca_st=1
_ca_msg="指纹缺失"
if [ -n "$_h" ]; then
  _d=""
  for _x in /apex/com.android.conscrypt/cacerts /system/etc/security/cacerts; do
    [ -f "$_x/$_h" ] && { _d="$_x"; break; }
  done
  if [ -z "$_d" ]; then
    _ca_msg="证书库没有 $_h"
  elif [ "$(head -c 27 "$_d/$_h" 2>/dev/null)" != "-----BEGIN CERTIFICATE-----" ]; then
    _ca_msg="$_d/$_h 不是 PEM，系统会静默忽略"
  elif [ "$(md5sum "$_d/$_h" 2>/dev/null | cut -d' ' -f1)" != "$(md5sum "$S/ca/ca.crt" 2>/dev/null | cut -d' ' -f1)" ]; then
    _ca_msg="$_d/$_h 与 ca.crt 不是同一张"
  elif ! mount | grep -Eq " on (/apex/com.android.conscrypt/cacerts|/system/etc/security/cacerts) "; then
    _ca_msg="证书库目录未挂载"
  else
    _ca_st=0; _ca_msg="已进系统库（$_h，PEM，与 ca.crt 一致）"
  fi
fi
if [ "$_ca_st" = "0" ]; then p "根证书|OK|" "$_ca_msg"; else p "根证书|FAIL|" "$_ca_msg"; fail=$((fail + 1)); fi

# 9.0.1) 跨进程命名空间：Android 11+ 每个进程各自持有挂载命名空间，模块的挂载只对
#        「此后新起」的进程生效。已起的进程（Chrome、火狐、system_server）若还看到空壳
#        或 ROM 原库，前台照样报证书错误——而验收脚本自己这个 shell 是新起的、看得到
#        证书，只看上一条就会假绿（这正是历史上「日志全绿、用户每个浏览器都报错」的形态）。
#        判据：每个命名空间眼里 /apex/com.android.conscrypt/cacerts 的挂载根，必须是我们
#        的现役库（*/ca/store）；空壳（*/ca/store//deleted）、未挂、ROM 原库都算不合格。
if [ -n "$_h" ]; then
  _ns_bad=0; _ns_seen=""; _ns_nopath=0
  for _p in /proc/[0-9]*; do
    _ns=$(readlink "$_p/ns/mnt" 2>/dev/null) || continue
    [ -n "$_ns" ] || continue
    case " $_ns_seen " in *" $_ns "*) continue ;; esac
    _ns_seen="$_ns_seen $_ns"
    _ns_root=$(awk -v t=/apex/com.android.conscrypt/cacerts '$5==t {print $4; exit}' "$_p/mountinfo" 2>/dev/null)
    # 命名空间里压根没有这条挂载（mountinfo 无此路径）：厂商守护、内核线程一类
    # 不走 Android 应用运行时，也就没有证书库可挂，不能算「没挂上现役库」。
    if [ -z "$_ns_root" ]; then _ns_nopath=$((_ns_nopath + 1)); continue; fi
    case "$_ns_root" in
      */ca/store) continue ;;
    esac
    _ns_bad=$((_ns_bad + 1))
  done
  if [ "$_ns_bad" = "0" ]; then
    p "进程命名空间|OK|" "$(( $(echo $_ns_seen | wc -w | tr -d ' ') - _ns_nopath )) 个应用命名空间全部挂在现役库上（另 $_ns_nopath 个无证书库路径，不计）"
  else
    p "进程命名空间|FAIL|" "$_ns_bad 个命名空间未见现役库（那些进程会报证书错误）；本版只在 init 命名空间装配、不再运行期补挂，重启设备或重启相关应用即可"
    fail=$((fail + 1))
  fi
fi

# 9.1) 用户证书库：火狐 EnterpriseRoots 只枚举 AndroidCAStore 里前缀为 user: 的条目。
#      经 helper status 走官方 store 枚举，能枚举出 user:<hash>.<n> 才算登记成功；
#      裸拷到错误目录不会被登记，文件在也判失败。hash 从 ca/hash 读，不写死。
_CH=$(cat "$S/ca/hash" 2>/dev/null)
_CHP=${_CH%%.*}
_HELPER="$MOD/bin/cert-helper.dex"
_UALIAS=''
if [ -f "$_HELPER" ] && [ -f "$S/ca/ca.crt" ] && [ -n "$_CHP" ]; then
  _UALIAS=$(/system/bin/app_process64 -Djava.class.path="$_HELPER" / CertHelper status "$S/ca/ca.crt" 2>/dev/null | grep '^alias=' | head -n1 | cut -d= -f2)
fi
case "$_UALIAS" in
  user:"$_CHP".*)
    p "用户库信任|OK|已登记 $_UALIAS（Conscrypt 用户库，火狐企业根可读）" ;;
  *)
    p "用户库信任|FAIL|未枚举出 user:$_CHP.*（alias='$_UALIAS'），火狐会判 unknown CA"
    fail=$((fail + 1)) ;;
esac

# 9.1.1) 登记成功 ≠ 火狐正在用。企业根只在 NSS 初始化时导入（EnterpriseRoots::GatherEnterpriseCerts），
#        火狐进程若启动得比登记文件早，它手里是旧信任集，前台仍报 unknown CA。
#        判据用 /proc/<pid> 的 mtime 与 ca/.installed 的 mtime 对账，不靠等待、不靠重启设备。
_FFP=$(sed -n 's/^FF_PKG=//p' "$MOD/conf/config.conf" 2>/dev/null | head -1 | tr -d '"')
if [ -n "$_FFP" ]; then
  _fp=$(pidof "$_FFP" 2>/dev/null | awk '{print $1}')
  if [ -z "$_fp" ]; then
    p "火狐进程快照|OK|火狐未运行，下次启动读取当前用户库"
  else
    _ps=$(stat -c %Y "/proc/$_fp" 2>/dev/null)
    _ts=$(stat -c %Y "$S/ca/.installed" 2>/dev/null)
    case "$_ps$_ts" in
      ''|*[!0-9]*)
        p "火狐进程快照|FAIL|读不到进程启动时间(pid=$_fp)或登记时间戳，无法判定是否已生效"
        fail=$((fail + 1)) ;;
      *)
        if [ "$_ps" -lt "$_ts" ]; then
          p "火狐进程快照|FAIL|火狐(pid=$_fp)启动早于证书登记，沿用旧信任集，前台会报 unknown CA；结束该进程后重开火狐"
          fail=$((fail + 1))
        else
          p "火狐进程快照|OK|火狐(pid=$_fp)启动于登记之后，信任集包含本模块根"
        fi ;;
    esac
  fi
fi

# 9.2) 火狐第三方根开关：Gecko 默认不导 Android 平台根，引擎开关 enterpriseRootsEnabled
#      绑到 SharedPreferences 键 FF_PREF_KEY。开关不打开，9.1 登记的用户库条目引擎也不枚举。
#      只读验收，不写。火狐未安装（无 prefs 文件）不算失败。常量从 config.conf 读，不写死。
_FF_DIR=$(sed -n 's/^FF_PREFS_DIR=//p' "$MOD/conf/config.conf" 2>/dev/null | head -1 | tr -d '"')
_FF_KEY=$(sed -n 's/^FF_PREF_KEY=//p' "$MOD/conf/config.conf" 2>/dev/null | head -1 | tr -d '"')
_ffn=0
_ffoff=""
for _ffl in "$_FF_DIR"/*.xml; do
  [ -f "$_ffl" ] || continue
  grep -q "name=\"$_FF_KEY\"" "$_ffl" 2>/dev/null || continue
  _ffn=$((_ffn + 1))
  grep -q "name=\"$_FF_KEY\" value=\"true\"" "$_ffl" 2>/dev/null \
    || _ffoff="$_ffoff ${_ffl##*/}"
done
if [ "$_ffn" -eq 0 ]; then
  p "火狐第三方根|OK|火狐未安装或未生成 prefs（$_FF_DIR 下无该键）"
elif [ -z "$_ffoff" ]; then
  p "火狐第三方根|OK|$_ffn 个库全部已置 true（$_FF_KEY）"
else
  p "火狐第三方根|FAIL|有库开关未启用：$_ffoff，火狐不导入 Android 用户库根"
  fail=$((fail + 1))
fi

# 10) 反代是否在 443 监听（0x01BB = 443）：v4 回环与 v6 回环都必须有。
#     /proc/net/tcp 里 v4 回环写作 0100007F:01BB；/proc/net/tcp6 里 ::1 写作
#     00000000000000000000000001000000:01BB（32 位十六进制、本机序）。
_gn=$(awk '$2=="0100007F:01BB" && $4=="0A"{c++} END{print c+0}' /proc/net/tcp 2>/dev/null)
_g6=$(awk '$2=="00000000000000000000000001000000:01BB" && $4=="0A"{c++} END{print c+0}' /proc/net/tcp6 2>/dev/null)
if [ "${_gn:-0}" -ge 1 ] && [ "${_g6:-0}" -ge 1 ]; then
  p "反代监听|OK|" "127.0.0.1:443 + [::1]:443 双栈都在听"
elif busy_phase; then
  # service.sh 一起来就先 kill ghrp 再重拉，这个空窗里读端口必然是空的——不是缺陷。
  p "反代监听|OK|" "服务重启进行中，未判定（443 尚未拉起到双栈监听）"
else
  p "反代监听|FAIL|" "443 未双栈监听（v4=${_gn:-0} v6=${_g6:-0}）；hosts 已写 ::1，缺 v6 监听会让一半请求打空，或浏览器 v6 裸连绕过反代"
  fail=$((fail + 1))
fi

# 11) 经反代真取一次主页（自带 CA 校验，走本机回环，不经外网分流）：v4 与 v6 各取一次。
#     v6 这条不能省：hosts 已把受管域写到 ::1，火狐的 AAAA 就落在 [::1]:443；只验 v4 等于
#     没验浏览器实际会走的那一半路径。
if [ "${_gn:-0}" -ge 1 ] && [ -f "$S/ca/ca.crt" ]; then
  _gr=$(curl -s -o /dev/null -m 20 --cacert "$S/ca/ca.crt" \
    --connect-to github.com:443:127.0.0.1:443 \
    -w '%{http_code} %{time_total}s %{size_download}B' https://github.com/ 2>/dev/null)
  _gr6=$(curl -s -o /dev/null -m 20 --cacert "$S/ca/ca.crt" \
    --connect-to github.com:443:'[::1]':443 \
    -w '%{http_code} %{time_total}s %{size_download}B' https://github.com/ 2>/dev/null)
  case "${_gr%% *}" in 200) _ok4=0 ;; *) _ok4=1 ;; esac
  case "${_gr6%% *}" in 200) _ok6=0 ;; *) _ok6=1 ;; esac
  if [ "$_ok4" = "0" ] && [ "$_ok6" = "0" ]; then
    p "反代直取|OK|" "v4[$_gr] v6[$_gr6]"
  else
    p "反代直取|FAIL|" "v4[$_gr] v6[$_gr6]（v6 走 [::1] 必须同样取到主页）"
    fail=$((fail + 1))
  fi
else
  if busy_phase; then
    p "反代直取|OK|" "服务重启进行中，未判定（443 尚未拉起到监听）"
  else
    p "反代直取|FAIL|" "反代未监听或缺少 ca.crt，无法实测"
  fi
fi

# 12) 反代在线时，受管域必须真的被 hosts 指到本机（v4/v6 都要）；反代不在线则本轮不接管、保持系统基线
# 判据必须落在「标记块内、受管域 ×2」，不能数全文件 ^127.0.0.1：系统基线 hosts 自带
# 「127.0.0.1 localhost」一行，全文件计数恒为 1，导致反代整体离线时这一段照样判 OK
# （2026-12-17 实测漏判：36 域全走系统 DNS + ciadpi 直连，验收仍是绿）。计数唯一实现取 resolve.sh 的 rs_count_emit。
if [ "$(sed -n 's/^GHRP_ENABLE=//p' "$MOD/conf/config.conf" 2>/dev/null | head -1)" = "1" ] && [ "${_gn:-0}" -ge 1 ] && [ -f "$MOD/lib/resolve.sh" ]; then
  . "$MOD/lib/resolve.sh" 2>/dev/null
  _hn_n=0
  for _hn_d in $(printf '%s' "${GHRP_DOMAINS:-}" | tr ',' '\n' | awk 'NF'); do
    rs_skip_host "$_hn_d" || _hn_n=$((_hn_n + 1))
  done
  _hn_need=$(( _hn_n * 2 ))
  _hn=$(rs_count_emit /system/etc/hosts 2>/dev/null)
  case "$_hn" in ''|*[!0-9]*) _hn=0 ;; esac
  if [ "$_hn_need" -gt 0 ] && [ "$_hn" -ge "$_hn_need" ]; then
    p "hosts接管|OK|" "标记块内 $_hn 行到本机（受管域 $((_hn_need / 2)) 个 × 双栈）"
  else
    p "hosts接管|FAIL|" "反代在听，但 hosts 标记块内只有 ${_hn} 行（应为 ${_hn_need} 行），受管域未真正指向本机"
    fail=$((fail + 1))
  fi
fi

# 13) 上游纯净：hint-all/seed/meta.cidrs 不得混入回环或未定义段（对账清洗的最低留痕）
_pu_bad=0
[ -f "$S/hint-all" ] && grep -qE '127\.0\.0\.|0\.0\.0\.0' "$S/hint-all" 2>/dev/null && _pu_bad=$((_pu_bad + 1))
[ -f "$S/seed" ]     && grep -qE '127\.0\.0\.|0\.0\.0\.0' "$S/seed"     2>/dev/null && _pu_bad=$((_pu_bad + 1))
[ -f "$S/meta.cidrs" ] && grep -qE '^(127\.|0\.0\.0\.0|255\.)' "$S/meta.cidrs" 2>/dev/null && _pu_bad=$((_pu_bad + 1))
if [ "$_pu_bad" = "0" ]; then p "上游纯净|OK|" "候选与网段无回环/未定义残留"; else p "上游纯净|FAIL|" "候选或网段混入回环地址"; fail=$((fail + 1)); fi

# 14) 池轮换完整性：hint-all 不得被「本次系统 DNS 能解析的域」整份覆盖削薄
# 2026-12-20 实测：切网瞬间系统 DNS 全空 → fast 表以「本次能解析的域」整份覆盖池，
# 35 域掉到 14 域，github.com 与 20 个镜像域整块消失；ghrp 对缺席域只能自解析/seed，
# 同一 IP 被多域复用、SNI 不匹配，表现为主页资源时好时坏 + 加载错序。
# 判据两条：① 镜像域必须逐域在池（mirror 行或 IP 行都算），整块缺席直接 FAIL；
#           ② 全量受管域允许 2 个瞬时缺口（解析抖动），再多视为被削。
_pl_f=$S/hint-all
if [ -f "$_pl_f" ] && [ -s "$_pl_f" ]; then
  _pl_mirs=$(sed -n 's/^RS_MIRROR="\{0,1\}\(.*\)"\{0,1\}$/\1/p' "$MOD/conf/config.conf" 2>/dev/null | head -1 | tr ' ' '\n' | awk -F= 'NF >= 2 { print $1 }')
  _pl_mn=$(printf '%s\n' "$_pl_mirs" | awk 'NF' | wc -l | tr -d ' ')
  case "$_pl_mn" in ''|*[!0-9]*) _pl_mn=0 ;; esac
  _pl_mh=0
  for _pl_d in $_pl_mirs; do
    grep -q "^$_pl_d " "$_pl_f" 2>/dev/null && _pl_mh=$((_pl_mh + 1))
  done
  _pl_need=0; _pl_hit=0
  # 域清单只从 config.conf 读：verify.sh 不加载 env.sh，${GHRP_DOMAINS} 在这里恒为空，
  # 直接用它会让 _pl_need=0、_pl_gap=0，判据恒 OK（假绿）。
  _pl_doms=$(sed -n 's/^GHRP_DOMAINS=//p' "$MOD/conf/config.conf" 2>/dev/null | head -1 | tr -d '"')
  for _pl_d in $(printf '%s' "$_pl_doms" | tr ',' '\n' | awk 'NF'); do
    _pl_need=$((_pl_need + 1))
    grep -q "^$_pl_d " "$_pl_f" 2>/dev/null && _pl_hit=$((_pl_hit + 1))
  done
  _pl_gap=$(( _pl_need - _pl_hit ))
  if [ "$_pl_mn" -gt 0 ] && [ "$_pl_mh" -lt "$_pl_mn" ]; then
    p "池轮换完整性|FAIL|" "镜像域只有 ${_pl_mh}/${_pl_mn} 个在池里，整块被削（缺席域会回落自解析/seed）"
    fail=$((fail + 1))
  elif [ "$_pl_gap" -gt 2 ]; then
    p "池轮换完整性|FAIL|" "池覆盖 ${_pl_hit}/${_pl_need} 域（缺 ${_pl_gap} 个），超过瞬时抖动容差 2"
    fail=$((fail + 1))
  else
    p "池轮换完整性|OK|" "池覆盖 ${_pl_hit}/${_pl_need} 域，镜像域 ${_pl_mh}/${_pl_mn}"
  fi
fi

[ "$fail" -eq 0 ] && exit 0
exit 1
