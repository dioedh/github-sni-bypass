#!/system/bin/sh
# lib/ghrp.sh —— 本机回环反代（ghrp）的唯一启停实现。
#
# 为什么单独成库：service.sh 开机拉起要用，哨兵上游巡检判定快照陈旧后热重启也要用。
# 启停参数（-addr / -ca / -uid / -allow / -pass / -hint / -seed）只在这里拼一份，
# 两处各抄一份迟早漂移。
#
# 边界：本函数只动 ghrp 进程，不碰 ciadpi、不碰 iptables 规则。上游候选来自
# hint_get / seed_get（lib/hint.sh），allow 后缀从 GHRP_DOMAINS 清单派生。
# 依赖 env.sh 已载入的 config / state / hint / probe（pb_logf）。

# ghrp_allow_suffix：受管域清单是唯一真源，后缀白名单从清单末两段派生，
# 不再另抄一份 allow 表（清单加新域时后缀自动跟上，不会两边漂移）。
ghrp_allow_suffix() {
  if [ -n "${GHRP_DOMAINS:-}" ]; then
    _as=$(printf '%s\n' "$GHRP_DOMAINS" | tr ',' '\n' \
      | awk -F. 'NF>=2 { print $(NF-1) "." $NF }' | sort -u | grep -v '^$' \
      | tr '\n' ',' | sed 's/,$//')
    [ -n "$_as" ] && { printf '%s' "$_as"; return 0; }
  fi
  printf 'github.com,githubusercontent.com,githubassets.com'
}

# v4 回环 443 是否在听（01BB=443，state 0A=LISTEN）。判据直接读 /proc/net/tcp，
# 不走 netstat 输出列解析：toybox netstat 高连接表下回环行可能错列漏读。
# v6 绑失败 Go 侧直接 fatal，进程活着即双栈已绑，这里只复核 v4 回环即可。
_ghrp_v4_live() {
  awk '$2=="0100007F:01BB" && $4=="0A"{c++} END{exit !(c>=1)}' /proc/net/tcp 2>/dev/null
}

# ghrp_start：杀掉旧 ghrp → 取本轮 hint/seed → 起新 ghrp → 等 443 回环监听。
# 返回 0=已监听；1=二进制缺失或未拉起（保持系统基线，不回真实 IP 直连）。
ghrp_start() {
  [ "${GHRP_ENABLE:-0}" = "1" ] || { pb_logf ghrp "反代未开启（GHRP_ENABLE=0）"; return 0; }
  [ -x "$MODDIR/bin/ghrp" ] || { pb_logf ghrp "ERROR 反代二进制缺失，跳过"; return 1; }
  _gp=${GHRP_PORT:-443}
  # 日志落点由 lib/state.sh 的 GHLOG_PATH 给（/data/local/tmp，uid2000 可写）。
  # 旧实现放在 $STATE_DIR 下：/data/adb 是 0700 root，降权后的 ghrp 打不开，
  # 首次轮转把 fd 关掉后就再也重开不了，日志永久静默。
  : >> "$GHLOG_PATH" 2>/dev/null; chown 2000:2000 "$GHLOG_PATH" 2>/dev/null; chmod 0600 "$GHLOG_PATH" 2>/dev/null
  for p in $(pidof ghrp); do kill -9 "$p" 2>/dev/null; done
  _i=0
  while [ $_i -lt 15 ] && [ -n "$(pidof ghrp)" ]; do sleep 0.2; _i=$((_i+1)); done
  # 启动路径不许重建快照（v5.3.1 根因修）：hint_build 是 18 域 × 每域最多 HINT_POOL_MAX
  # 条候选的真连探活，每条至少「1 次 TCP 预筛 + 2 次 TLS」，两次 TLS 之间还强制 sleep 2s
  # 限流，并发只有 HINT_PARA=5 路 → 实测这一段 270–284 秒（stage.log「反代启动 283810ms」）。
  # 而 hint-all 的缓存周期是 HINT_CACHE_TTL=300 秒（5 分钟），启动时若已过期就要走全量重建。
  # 后果是 ghrp 还没监听、18 个受管域全部打不开，用户看到的就是"装个模块要等四五分钟"。
  # 改为：启动只读上一轮快照（纯文件读，毫秒级）立刻拉起 ghrp；重建丢后台，结果写回
  # hint-all 后 cp 到 -hintfile，由二进制 watchHint（20s 周期内容比对）原地换池。
  _gp_hint=$(cat "${STATE_DIR:-/data/adb/github-sni-bypass}/hint-all" 2>/dev/null)
  # 冷启无快照时用系统 DNS 直出表顶上（v5.7.1）：hint_fast 只发 DNS 查询、不做 TLS 实测，
  # 36 域约 10 秒出全表；否则这里读到空串，ghrp 以空池启动，受管域全部 502 秒拒。
  if [ -z "$_gp_hint" ]; then
    _gp_hint=$(hint_fast 2>/dev/null)
    [ -n "$_gp_hint" ] && store_put "${STATE_DIR:-/data/adb/github-sni-bypass}/hint-all" "$_gp_hint" 2>/dev/null
  else
    # 旧快照里的镜像域可能只有「域 mirror:站;」一行，没有任何直连候选：镜像站一抖
    # 回落直连就是空池，dialUpstream 报「暂无可用边缘」直接 502，而扫描线又排除了
    # 镜像域（现场 23:13:43 / 23:15:09 / 23:22:08 三次 githubassets 502）。
    # hint_get 有 TTL、未过期不会重建快照，所以这一步必须放在启动路径就地补。
    _gp_patched=$(hint_mirror_direct_patch "$_gp_hint" 2>/dev/null)
    if [ -n "$_gp_patched" ] && [ "$_gp_patched" != "$_gp_hint" ]; then
      _gp_hint=$_gp_patched
      store_put "${STATE_DIR:-/data/adb/github-sni-bypass}/hint-all" "$_gp_hint" 2>/dev/null
      pb_logf ghrp "启动池补镜像域直连兜底（旧快照缺 IP 行）"
    fi
  fi
  _gp_seed=$(cat "${STATE_DIR:-/data/adb/github-sni-bypass}/seed" 2>/dev/null)
  # 热重载文件的落点必须在降权进程读得到的 SELinux 标签下：
  # /data/adb/github-sni-bypass 下全是 u:object_r:adb_data_file:s0，uid2000 实测 open 直接 EACCES；
  # /data/local/tmp 是 shell_data_file:s0，uid2000 可读。所以快照热文件放这里。
  _gp_live=/data/local/tmp/ghsni/hint
  # 坏边缘表的落盘位置。刻意不用 ghsni- 前缀：state.sh 的旧布局迁移会把
  # /data/local/tmp/ghsni-* 整个搬走或删掉，带这个前缀的表活不过一次启动。
  # ghsni.edgefail 不匹配那条通配，能跨启停活下来（这是它存在的全部意义）。
  _gp_edge=/data/local/tmp/ghsni/edgefail
  # 扫描结果的落盘位置，与 edgefail 同目录同命名口径（同样避开 ghsni- 通配，
  # 否则 state.sh 的旧布局迁移会把这个文件删掉，重启就又变回全量扫描）。
  # 它存的是上一轮「实测通」的 (域,IP)。重启时读回来，scanAll 就不再重扫，
  # 用户开机后那几十秒不必再等一轮全量扫描。
  _gp_scan=/data/local/tmp/ghsni/scan
  # 先清旧副本再写：上一轮被杀时留下的快照不该继续被任何人读到（shell_data_file 对其他应用可读）。
  rm -f "$_gp_live" 2>/dev/null
  cp -f /data/adb/github-sni-bypass/hint-all "$_gp_live" 2>/dev/null
  chmod 0644 "$_gp_live" 2>/dev/null
  # 日志时间：Android 没有 /etc/localtime，/system/usr/share/zoneinfo 只有打包的 tzdata 单文件，
  # GOOS=linux 交叉编译的 Go 读不到 IANA 条目，time.Local 一律回落 UTC，日志比 busybox date
  # 早 8 小时。实测 2026-12-19：TZ=Asia/Shanghai、TZ=UTC-8、ZONEINFO=zoneinfo.zip、TZ 指 tzdata
  # 文件四种写法在设备上全部仍然 UTC，只有给进程一个显式偏移有效。这里用 date +%z 取系统当前
  # 偏移（+0800）算成秒传给 -utcoffset，由进程自己换成 time.Local。取的是启动那一刻的偏移，
  # 用夏令时的地区换季后要重启模块才会跟上。
  _gp_z=$(date +%z)
  _gp_hh=$(printf '%s' "$_gp_z" | cut -c2-3)
  _gp_mm=$(printf '%s' "$_gp_z" | cut -c4-5)
  _gp_off=$(( 10#$_gp_hh * 3600 + 10#$_gp_mm * 60 ))
  [ "$(printf '%s' "$_gp_z" | cut -c1)" = '-' ] && _gp_off=$(( 0 - _gp_off ))
  # -mirror：下载域改用镜像站前缀（镜像站/https://域/path）。config 空格分隔，ghrp 收逗号分隔。
  _gp_mirror=$(printf '%s' "${RS_MIRROR:-}" | tr ' ' ',')
  # -cache：资源存储目录（存储，不是缓存）。真身必须在 /data/adb/<id>/http：
  # 这一层是「跨重启、跨客户端共用」的资产，落在 /data/local/tmp 会被系统清掉，
  # 等于每次清完缓存、每次换客户端都要把同一批 JS/CSS 重下一遍，页面该白还是白。
  #
  # 为什么还要 bind 一下：/data/adb 是 0700 root，ghrp 在 loadCA 之后 Setuid 到 2000，
  # 连进这个目录都不许（实测 stat 直接 EACCES，进程当场 fatal）。所以真身留在存储，
  # 另在 /data/local/ghsni-store 挂一个入口给它写——写进去的字节落在 /data/adb 上，
  # 重启、清缓存都不丢。忘了 bind 就起不来，check.ps1 第 33 项守着这条。
  _gp_store_real=/data/adb/github-sni-bypass/http
  _gp_store=/data/local/ghsni-store
  mkdir -p "$_gp_store_real" "$_gp_store" 2>/dev/null
  if ! mount | grep -q " on $_gp_store "; then
    mount --bind "$_gp_store_real" "$_gp_store" 2>/dev/null
  fi
  chown 2000:2000 "$_gp_store" 2>/dev/null
  chmod 0700 "$_gp_store" 2>/dev/null
  nohup "$MODDIR/bin/ghrp" -addr "127.0.0.1:$_gp" -ca /data/adb/github-sni-bypass/ca \
    -utcoffset "$_gp_off" \
    -mirror "$_gp_mirror" \
    -log "$GHLOG_PATH" -uid 2000 \
    -allow "$(ghrp_allow_suffix)" \
    -domains "${GHRP_DOMAINS}" \
    -archive "${DOM_ARCHIVE}" \
    -pass="${GHRP_PASSTHROUGH:-1}" \
    -hint "$_gp_hint" \
    -hintfile "$_gp_live" \
    -edgefail "$_gp_edge" \
    -scanstate "$_gp_scan" \
    -cache "$_gp_store" \
    -seed "$_gp_seed" \
    </dev/null >/dev/null 2>&1 &
  _i=0
  while [ $_i -lt 30 ]; do
    _ghrp_v4_live && [ -n "$(pidof ghrp)" ] && break
    sleep 0.1; _i=$((_i+1))
  done
  _gp_pid=$(pidof ghrp)
  if _ghrp_v4_live && [ -n "$_gp_pid" ]; then
    pb_logf ghrp "ghrp started pid=$_gp_pid port=$_gp"
    # 快照后台重建：启动已经完成，这里不占启动窗口。重建结果写回 hint-all 后覆盖
    # -hintfile 快照，ghrp 的 watchHint 在 20s 内原地换池，不 kill 进程、不断在途连接。
    # 失败只留日志：旧快照仍是本轮实测过的值，不会把上游池放空。
    (
      _rb_hint=$(hint_get 2>/dev/null)
      seed_get >/dev/null 2>&1
      if [ -n "$_rb_hint" ]; then
        cp -f "${STATE_DIR:-/data/adb/github-sni-bypass}/hint-all" "$_gp_live" 2>/dev/null
        chmod 0644 "$_gp_live" 2>/dev/null
        pb_logf ghrp "快照后台重建完成，已热喂 $_gp_live（ghrp 20s 内换池）"
      else
        pb_logf ghrp "WARN 快照后台重建为空，沿用启动快照"
      fi
    ) >/dev/null 2>&1 &
    # 冷启首撞惩罚是真缺陷：ghrp 只在被撞到时才知道某个边缘是坏的，所以每个域的
    # 第一个真实请求要替用户先踩一次坑（实测 raw.githubusercontent.com 首撞 502/5.0s，
    # 同域第二发就 0.19s）。这里在启动后立刻把清单里每个域各打一发，让坏边缘在用户
    # 请求之前就被标记掉；只写日志，不影响启动结果。
    if command -v curl >/dev/null 2>&1 && [ -f /data/adb/github-sni-bypass/ca/ca.crt ]; then
      (
        _w_fail=0
        _w_n=0
        # GHRP_DOMAINS 是逗号分隔（config.conf 的写法），必须切分后再遍历。
        # 旧写法 `for _d in $GHRP_DOMAINS` 把整串当一个 token，只撞 1 次、必失败，
        # 日志常年是「预热完成：1 域各撞一次，失败 1」——冷启首撞惩罚防护等于空转。
        # 并发（v5.9.5 返工）：原来是逐个串行 curl、每个 --max-time 8，35 域实测
        # 82 秒（23:12:21 起、23:13:43 才报完成）。这段时间它和用户开机后打开 GitHub
        # 的请求抢同一条链路，就是「开了机要挂好久才上得去」的直接来源。
        # 现在每 6 路一批、批内 wait 收齐，最坏 6 批 × 8s = 48s，常态十几秒。
        _w_flag=/data/local/tmp/ghsni-warm.fail
        : > "$_w_flag" 2>/dev/null
        _w_i=0
        for _d in $(printf '%s' "${GHRP_DOMAINS:-}" | tr ',' ' '); do
          _w_n=$((_w_n+1))
          (
            curl -s -o /dev/null --max-time 8 --cacert /data/adb/github-sni-bypass/ca/ca.crt --resolve "$_d:443:127.0.0.1" "https://$_d/" 2>/dev/null || echo "$_d" >> "$_w_flag"
          ) &
          _w_i=$((_w_i+1))
          if [ "$_w_i" -ge 6 ]; then
            wait
            _w_i=0
          fi
        done
        wait
        _w_fail=$(grep -c . "$_w_flag" 2>/dev/null || echo 0)
        rm -f "$_w_flag" 2>/dev/null
        pb_logf ghrp "预热完成：$_w_n 域各撞一次，失败 ${_w_fail:-0}"
      ) >/dev/null 2>&1 &
    fi
    return 0
  fi
  pb_logf ghrp "ERROR ghrp 未监听 $_gp 或进程未留住（pid=$_gp_pid），受管域本轮不接管（保持系统基线，不回真实 IP）"
  return 1
}
