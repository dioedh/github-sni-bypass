#!/system/bin/sh
# lib/hint.sh —— 给降权运行的 ghrp 预热「域名 IP」表
#
# 为什么必须有这一层：
#   ghrp 建好监听后降到 uid 2000。这个身份在本机既读不到 /data/adb/ghsni
#   （目录不可列、SELinux 再拦一道），也问不到公共 DNS（UDP 53 建不了 socket，
#   实测三个域名服务器全在 1 毫秒内失败）。结果是它只能拿 acc / rs-map 里
#   恰好覆盖到的那几个域，其余受管域一律「解析不到上游 IP」→ 502。
#   GitHub 的图片域、Pages、ghcr、github.dev 全在这个缺口里，用户看到的就是
#   「主站能开、图片和发布页一直转圈」。
#
# 做法：root 身份跑本函数，用国内 DoH 把受管域全部解析一遍，串成
#   "域名 IP;域名 IP;…"
# 交给 service.sh 作为 ghrp 的 -hint 参数，进程启动即在内存里，不依赖文件权限。
#
# 缓存：结果落 $STATE_DIR/hint-all，30 分钟内直接用，避免每次热重启都串行问
# 17 个域。过期才重解析——解析是串行的，限速由 curl 的 -m 超时兜住。

HINT_CACHE_TTL=${HINT_CACHE_TTL:-1800}

# hint_doh <域名> → 至多两个 A 记录，空格分隔
hint_doh() {
  for _hd_src in ${GHRP_DOH:-doh.pub dns.alidns.com}; do
    case "$_hd_src" in
      doh.pub) _hd_url="https://doh.pub/dns-query?name=$1&type=A" ;;
      *)       _hd_url="https://$_hd_src/resolve?name=$1&type=A" ;;
    esac
    _hd_ips=$(curl -s -m "${GHRP_DOH_TO:-3}" -H "accept: application/dns-json" "$_hd_url" 2>/dev/null \
      | tr ',' '\n' | sed -n 's/.*"data":"\([0-9][0-9.]*\)".*/\1/p' | head -n 2 | tr '\n' ' ')
    [ -n "$_hd_ips" ] && { printf '%s' "$_hd_ips"; return 0; }
  done
  return 1
}

# hint_build → "域名 IP;" 串，覆盖 GHRP_DOMAINS 全部域
hint_build() {
  _hb_out=
  for _hb_d in $(echo "${GHRP_DOMAINS:-}" | tr ',' ' '); do
    _hb_ips=$(hint_doh "$_hb_d") || continue
    for _hb_ip in $_hb_ips; do
      _hb_out="$_hb_out$_hb_d $_hb_ip;"
    done
  done
  printf '%s' "$_hb_out"
}

# hint_get → 优先读缓存，过期或缺失才重建并落盘
hint_get() {
  _hg_f=$STATE_DIR/hint-all
  if [ -s "$_hg_f" ]; then
    _hg_age=$(( $(date +%s) - $(date -r "$_hg_f" +%s 2>/dev/null || echo 0) ))
    [ "$_hg_age" -ge 0 ] && [ "$_hg_age" -lt "$HINT_CACHE_TTL" ] && { cat "$_hg_f"; return 0; }
  fi
  _hg_new=$(hint_build)
  if [ -n "$_hg_new" ]; then
    _hg_t=$_hg_f.$$
    printf '%s' "$_hg_new" > "$_hg_t" 2>/dev/null && mv -f "$_hg_t" "$_hg_f" 2>/dev/null
    chmod 644 "$_hg_f" 2>/dev/null
    printf '%s' "$_hg_new"
  elif [ -s "$_hg_f" ]; then
    cat "$_hg_f"
  fi
}
# hint_ips_for <域名> → 缓存里该域的候选 IP，一行一个
hint_ips_for() {
  [ -s "$STATE_DIR/hint-all" ] || return 0
  tr ';' '\n' < "$STATE_DIR/hint-all" | awk -v d="$1" '$1 == d { print $2 }'
}