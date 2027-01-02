#!/system/bin/sh
# ---------------------------------------------------------------------------
# early：把「DNS（dnscrypt-proxy）＋反代引擎（ghfast）」提前到 post-fs-data 拉起。
#
# 为什么提前：Magisk 的 service.sh 实测到开机 8s 才被拉起（2027-01-02 实测
# `dnscrypt start_uptime=8.55`），而 post-fs-data 3s 就跑完了。两件都不依赖
# zygote，提前把进程架起来，网络一通就能用，不用等 service 那一段。
#
# 为什么不再等「dnscrypt-proxy is ready」：等它要等网络可用（实测开机 20s
# 才 connectivity detected、29s 才 ready），把引擎硬压到 28.3s 才起。引擎
# 自身按需向 5353 查、拿不到再问「跟随 53」，段表用上次刷新的 meta.json，
# 所以这里只负责把进程拉起来，不等任何就绪条件（§9 不许拿空等当判据）。
#
# 幂等：同一轮开机里 post-fs-data 先起、service.sh 只是补位——已在跑就只补写
# run/svc.pid，不重复拉；早起的进程秒退时由 service.sh 那一次补上。
# 本文件只提供函数，被 source 后由调用方决定调哪个，自己执行起来什么也不做。
# ---------------------------------------------------------------------------

# DNS：dnscrypt-proxy 只监听 127.0.0.1:5353，绝不占 53。
# 配置随包更新（每次覆盖），服务器列表只在缺失时拷入（不覆盖已刷新的缓存）。
_early_dns() {
  [ -n "$_ID" ] || return 0
  [ -x "$MODDIR/bin/dnscrypt-proxy" ] || return 0
  _e_st=${STATE_DIR:-${STATE:-/data/adb/$_ID}}
  _e_dnsd="$_e_st/dnscrypt"
  mkdir -p "$_e_dnsd" 2>/dev/null
  [ -f "$MODDIR/conf/dnscrypt-proxy.toml" ] && cp -f "$MODDIR/conf/dnscrypt-proxy.toml" "$_e_dnsd/dnscrypt-proxy.toml"
  touch "$_e_st/dnscrypt.log" 2>/dev/null
  [ -f "$_e_dnsd/dnscrypt-proxy.toml" ] || return 0
  # 单实例：上一轮的还在听 5353 就不重复起。查 UDP——引擎的解析查询走 UDP。
  netstat -lnu 2>/dev/null | grep -q '127.0.0.1:5353' && return 0
  setsid "$MODDIR/bin/dnscrypt-proxy" -config "$_e_dnsd/dnscrypt-proxy.toml" \
    >>"$_e_st/dnscrypt.log" 2>&1 &
}

# 引擎：Magisk 在后台执行脚本，脚本返回不代表进程结束；setsid 让它脱离本次
# 会话，否则调用方一退出引擎跟着被 SIGHUP 收走。
# 单实例由引擎自己用 flock 抢（抢不到直接退），这里只按进程判「要不要拉」，
# 拉完把 pid 写进 run/svc.pid——verify 的「执行」判据认的就是这份打点。
_early_engine() {
  [ -n "$_ID" ] || return 0
  [ -x "$MODDIR/bin/ghfast" ] || return 0
  _e_st=${STATE_DIR:-${STATE:-/data/adb/$_ID}}
  mkdir -p "$_e_st/run" 2>/dev/null
  _e_p=$(pgrep -f "ghfast -state $_e_st" 2>/dev/null | head -n 1)
  if [ -z "$_e_p" ]; then
    # 日志由引擎自己写 $_e_st/ghfast.log，这里把启动期的 stderr 也接过去。
    setsid "$MODDIR/bin/ghfast" -state "$_e_st" -conf "$MODDIR" \
      >>"$_e_st/ghfast.log" 2>&1 &
    _e_p=$!
  fi
  [ -n "$_e_p" ] && echo "$_e_p " > "$_e_st/run/svc.pid" 2>/dev/null
  return 0
}
