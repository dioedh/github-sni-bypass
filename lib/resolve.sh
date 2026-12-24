#!/system/bin/sh
# 解析落地层（纯反代）
#
# 唯一职责：把受管域在 hosts 上同时指到本机回环反代的 v4（127.0.0.1:443）与 v6（::1:443），
# 由本地 CA 终结 TLS。两个地址都必须写：只写 v4 时火狐按 AAAA 走真实 IPv6 裸连 Fastly，
# 整条反代被绕过。上游活边缘由 ghrp 的 -hint/-seed（lib/hint.sh）当刻选路喂入。本层不探活选路、
# 不把真实 v4/v6 地址写进 hosts，也不做「直连优先 / 反代兜底」的回退分层。
#
# 运行数据在 /data/adb/github-sni-bypass/，不进模块目录，卸载时由 uninstall.sh 一并清掉。

MODDIR=$(cd "${0%/*}" 2>/dev/null && pwd)
[ -f "$MODDIR/module.prop" ] || MODDIR=/data/adb/modules/github-sni-bypass
[ -f "$MODDIR/conf/config.conf" ] && . "$MODDIR/conf/config.conf"
[ -f "$MODDIR/lib/state.sh" ] && . "$MODDIR/lib/state.sh"
# gh_ip_ok 唯一实现在 lib/hint.sh；本层保留载入是为与上游选路共用同一前缀族判据。
[ -f "$MODDIR/lib/hint.sh" ] && . "$MODDIR/lib/hint.sh"

GHSD=${STATE_DIR:-/data/adb/github-sni-bypass}
RS_WORK=${RS_WORK:-$GHSD/rs-hosts}      # 实际生效的 hosts 内容（bind 源）
RS_BASE=${RS_BASE:-$GHSD/rs-base}       # 系统原始 hosts（去掉标记段）
RS_RUN=${RS_RUN:-$GHSD/rs-run}         # 落地进程 PID + 起始秒，单实例判重
RS_LOG=${RS_LOG:-$GHSD/log}
RS_OFF=${RS_OFF:-0}                     # 1 = 关闭本层（不接管解析）
RS_CLAIM_MAX=${RS_CLAIM_MAX:-600}

RS_MARK_B="# >>> ghsni resolve >>>"
RS_MARK_E="# <<< ghsni resolve <<<"
RS_OLD_B="# >>> ghsni acc >>>"
RS_OLD_E="# <<< ghsni acc <<<"

# 资产回源域（release-assets / objects）：真实边缘（Fastly 家族）在本网络不可用，
# 唯一可用上游是镜像站（config 的 RS_MIRROR）。两域与其余受管域同口径：照常写 hosts
# 指回环，流量进 ghrp，由 ghrp 回 302 把客户端跳到镜像站下载链接。
# 跳过清单保留机制（个别域确需直连时填进去），当前为空；用 ${VAR-default} 而不是
# ${VAR:-default}：显式置空必须等于「不跳过」，冒号写法会把空串当未设、回落旧清单。
RS_HOSTS_SKIP=${RS_HOSTS_SKIP-release-assets.githubusercontent.com objects.githubusercontent.com}

# rs_skip_host：$1 命中跳过清单返回 0。
rs_skip_host() {
  for _rs_sk in $RS_HOSTS_SKIP; do
    [ "$_rs_sk" = "$1" ] && return 0
  done
  return 1
}

rs_log() { echo "$(date '+%F %T') [rs] $*" >> "$RS_LOG"; }
rs_tmp() { echo "$1.$$"; }

# 就地删掉所有标记段（含历史版本残留）
rs_strip() {
  _rs_f=$1
  awk -v b="$RS_MARK_B" -v e="$RS_MARK_E" -v b2="$RS_OLD_B" -v e2="$RS_OLD_E" '
    $0 == b || $0 == b2 { skip = 1; next }
    $0 == e || $0 == e2 { skip = 0; next }
    !skip
  ' "$_rs_f" > "$_rs_f.$$" 2>/dev/null && mv -f "$_rs_f.$$" "$_rs_f"
  rm -f "$_rs_f.$$" 2>/dev/null
}

rs_base() {
  [ -f "$RS_BASE" ] && return 0
  # 首次运行：当前 /system/etc/hosts 若是我们自己挂上去的，内容是渲染产物，
  # 原始版本只能取已存在的 base；拿不到就以当前内容为准，标记段会被 rs_strip 去掉。
  cp -f /system/etc/hosts "$RS_BASE" 2>/dev/null || return 1
  rs_strip "$RS_BASE"
  return 0
}

rs_mounted() {
  [ -f "$RS_WORK" ] || return 1
  _rs_a=$(stat -c '%d:%i' /system/etc/hosts 2>/dev/null)
  _rs_b=$(stat -c '%d:%i' "$RS_WORK" 2>/dev/null)
  [ -n "$_rs_a" ] && [ -n "$_rs_b" ] && [ "$_rs_a" = "$_rs_b" ]
}

# 单实例：service 启动、手动重绑可能同时拉起落地。按 PID 选主，带存活时长维度，
# 超过上限判卡死收尸接管。
rs_claim() {
  _rs_me=$$
  _rs_now=$(date +%s)
  if [ -f "$RS_RUN" ]; then
    _rc_p=$(cut -d' ' -f1 "$RS_RUN" 2>/dev/null)
    _rc_t=$(cut -d' ' -f2 "$RS_RUN" 2>/dev/null)
    case "$_rc_p" in ''|*[!0-9]*) _rc_p=0 ;; esac
    case "$_rc_t" in ''|*[!0-9]*) _rc_t=0 ;; esac
    if [ "$_rc_p" != "0" ] && [ "$_rc_p" != "$_rs_me" ] && [ -d "/proc/$_rc_p" ]; then
      if [ $(( _rs_now - _rc_t )) -lt "$RS_CLAIM_MAX" ]; then
        return 1
      fi
      rs_log "清理卡死的落地进程 ${_rc_p}（已跑 $(( _rs_now - _rc_t ))s），接管本轮"
      kill -9 "$_rc_p" 2>/dev/null
    fi
  fi
  for _rs_p in $(pgrep -f 'resolve\.sh sync' 2>/dev/null); do
    [ "$_rs_p" = "$_rs_me" ] && continue
    [ "$_rs_p" -lt "$_rs_me" ] && return 1
  done
  printf '%s %s\n' "$_rs_me" "$_rs_now" > "$RS_RUN" 2>/dev/null
  return 0
}

rs_bind() {
  # 已挂载也要校正标签：历史版本挂上来的是 adb_data_file，netd 读不到整份 hosts，
  # 只在该域回落真实 DNS。不在这里自愈，错误标签会一直留到下次重挂。
  if rs_mounted; then
    chcon u:object_r:system_file:s0 /system/etc/hosts 2>/dev/null
    return 0
  fi
  umount /system/etc/hosts 2>/dev/null
  rs_mounted && return 0
  mount -o bind "$RS_WORK" /system/etc/hosts 2>/dev/null || return 1
  chmod 755 /system/etc/hosts 2>/dev/null
  # bind 会沿用源文件的 SELinux 标签：RS_WORK 位于 /data/adb 下，标签是 adb_data_file，
  # 直接沿用后 netd 无权读取整份 hosts（读取静默失败，所有受管域回落真实 DNS，拿到真实
  # IP 裸连被阻断，现场就表现为 GitHub 全站打不开）。挂完必须把标签标回 system_file。
  chcon u:object_r:system_file:s0 /system/etc/hosts 2>/dev/null
  return 0
}

rs_release() { # 解绑并还原系统原始 hosts
  if rs_mounted; then
    umount /system/etc/hosts 2>/dev/null && rs_log "已解绑 hosts 覆盖，解析交回系统 DNS"
  fi
  rm -f "$RS_WORK" "$RS_RUN" 2>/dev/null
  return 0
}

# 反代在不在线：IPv4 与 IPv6 回环必须都在听。
# IPv6 这条不能省：hosts 同时把受管域写到 ::1，火狐的 AAAA 只认真实 IPv6 时会裸连
# Fastly 绕过反代（实测 raw 走 v6 3.84s 且无坏边缘保护），所以双栈缺一条就判未就绪。
# 判据直接读内核套接字表（/proc/net/tcp 与 tcp6，state 0A=LISTEN），不走 netstat 输出列解析：
# toybox netstat 对 IPv4-mapped / IPv6 地址按列宽截断，高连接表下回环监听行可能错列，
# 就绪判据偶发漏读 → 落地误判超时、bind 不执行（2026-12-17 现场三轮 hosts 空窗）。
# v4 回环 443 写作 0100007F:01BB；v6 ::1 写作 00000000000000000000000001000000:01BB。
rs_ghrp_live() {
  [ "${GHRP_ENABLE:-0}" = "1" ] || return 1
  awk '$2=="0100007F:01BB" && $4=="0A"{c++} END{exit !(c>=1)}' /proc/net/tcp 2>/dev/null || return 1
  awk '$2=="00000000000000000000000001000000:01BB" && $4=="0A"{c++} END{exit !(c>=1)}' /proc/net/tcp6 2>/dev/null
}

# 受管域落地（纯反代）：v4/v6 回环都指本机 443；上游活边缘由 ghrp -hint/-seed 喂入。
# hosts 不写真实 v4/v6 直连地址，不做直连优先 / 反代兜底回退。
rs_ghrp_emit() {
  [ "${GHRP_ENABLE:-0}" = "1" ] || return 0
  [ -n "${GHRP_DOMAINS:-}" ] || return 0
  printf '%s\n' "$GHRP_DOMAINS" | tr ',' '\n' | while read -r _d; do
    [ -z "$_d" ] && continue
    rs_skip_host "$_d" && continue
    echo "127.0.0.1 $_d"
    echo "::1 $_d"
  done
}

# ghrp 起来是要时间的：service 先起 ghrp 再落地，但 ghrp 建 CA、绑双栈、载入 hint 都需要时间。
# v5.3.2 现场事故（23:49 起）：render 在 ghrp 还没监听时跑完，按「未就绪就保持基线」写了个
# **空标记块**并 bind 上去，结果受管域一条都没指向 127.0.0.1 —— 火狐的 GitHub 流量全绕过反代
# 走直连，用户侧表现就是「主站也慢、资源域转圈十几秒」。空表绝不能落地，必须等就绪。
rs_wait_live() {
  _wl_i=0
  while [ "$_wl_i" -lt "${RS_LIVE_WAIT:-20}" ]; do
    rs_ghrp_live && { [ "$_wl_i" -gt 0 ] && rs_log "ghrp 就绪等待 ${_wl_i}s 后到位"; return 0; }
    sleep 1
    _wl_i=$((_wl_i + 1))
  done
  return 1
}

# 统计一份 hosts 内容里落在标记块内的反代行数（127.0.0.1 / ::1 开头）。
rs_count_emit() {
  awk -v b="$RS_MARK_B" -v e="$RS_MARK_E" '
    $0 == b { f = 1; next }
    $0 == e { f = 0; next }
    f && /^(127\.0\.0\.1|::1)[[:space:]]/ { n++ }
    END { print n + 0 }' "$1" 2>/dev/null
}

rs_render() {
  if ! rs_ghrp_live && ! rs_wait_live; then
    rs_log "ghrp 未在 ${RS_LIVE_WAIT:-20}s 内双栈监听 ${GHRP_PORT:-443}，本轮不渲染、不接管（保持系统基线，绝不空表落地）"
    return 1
  fi
  _rs_out=$(rs_tmp "$RS_WORK")
  {
    cat "$RS_BASE" 2>/dev/null
    echo "$RS_MARK_B"
    rs_ghrp_emit
    echo "$RS_MARK_E"
  } > "$_rs_out" || { rm -f "$_rs_out"; return 1; }
  # 空表守卫：落地域有 N 个（跳过清单内的资产回源域），标记块内就必须有 2N 行（v4 + v6 各一条）。
  # 少一行都算渲染失败，直接不落地——宁可继续用系统基线，也不接受「挂了个空表」。
  _rs_n=0
  for _rs_d in $(printf '%s' "${GHRP_DOMAINS:-}" | tr ',' '\n' | awk 'NF'); do
    rs_skip_host "$_rs_d" || _rs_n=$((_rs_n + 1))
  done
  _rs_need=$((_rs_n * 2))
  _rs_got=$(rs_count_emit "$_rs_out")
  if [ "$_rs_need" -eq 0 ] || [ "$_rs_got" -lt "$_rs_need" ]; then
    rm -f "$_rs_out"
    rs_log "ERROR 渲染出的反代表只有 $_rs_got 行（应为 $_rs_need 行），本轮不落地（防空表接管）"
    return 1
  fi
  mv -f "$_rs_out" "$RS_WORK"
  rs_log "反代表渲染完成：$_rs_need 行（受管域 $((_rs_need / 2)) 个 × 双栈）"
  return 0
}

# 静态落地：取基线 → 渲染反代表 → bind。不探活、不等 WiFi、不做缓存验活。
rs_sync() {
  if [ "$RS_OFF" = "1" ]; then
    rs_release
    rs_log "解析落地已关闭（RS_OFF=1），不接管解析"
    return 0
  fi
  rs_claim || { rs_log "已有更早的落地在跑（本次 $$ 退出）"; return 0; }
  trap 'rm -f "$RS_RUN" 2>/dev/null' EXIT
  rs_base || { rs_log "ERROR 取不到系统 hosts 基线，本轮跳过"; return 1; }
  rs_render || { rs_log "ERROR 渲染 hosts 失败"; return 1; }
  rs_bind || { rs_log "ERROR hosts 挂载失败，解析未接管"; return 1; }
  # bind 之后再回读一次真实挂载点：bind 成功不等于内容是我们要的（挂错文件 / 路径被别的模块占住），
  # 空表在这里必须被抓出来，否则又会变成「装了个模块但受管域一个都没接管」。
  _rs_live_n=$(rs_count_emit /system/etc/hosts)
  if [ "$_rs_live_n" -lt "$_rs_need" ]; then
    rs_log "ERROR 挂载点回读只有 $_rs_live_n 行（应为 $_rs_need 行），解析实际未接管"
    return 1
  fi
  rs_log "纯反代表已落地：$_rs_live_n 行，受管域指 127.0.0.1 与 ::1 双栈，上游由 ghrp -hint/-seed 选路"
  return 0
}

# 作为库被 service/sentinel source 时不执行下面的入口
[ "$0" = "${MODDIR}/lib/resolve.sh" ] || [ "${0##*/}" = "resolve.sh" ] || return 0

case "$1" in
  sync)    rs_sync ;;
  release) rs_release ;;
  show)    cat "$RS_WORK" 2>/dev/null ;;
  *)
    echo "用法：sh resolve.sh sync | release | show"
    return 1 2>/dev/null || exit 1 ;;
esac
