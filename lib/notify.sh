#!/system/bin/sh
# lib/notify.sh —— 收起"系统自己挂出来、只能手动划掉"的通知（唯一实现）
#
# 现有两条，机制相同：模块无法阻止系统 post，但 root 可以用
# `cmd notification snooze --for <ms> <key>` 把它从通知栏收起，效果等同手动划掉。
#   ① 证书监控：pkg=android（com.android.certinstaller），标题「已安装证书授权服务」，
#      正文「受到不明第三方的监控」。AOSP CertificateMonitor 只在 开机/解锁/信任库变动
#      时重发，没有定时器；本机没有"确认证书"入口，accepted 集合恒空，所以每次都会重挂。
#   ② 开发者选项：pkg=com.android.systemui，标题「“开发者选项”已开启」，通道 DEVELOPER。
# 两条都实测可 snooze（ongoing 通知会被系统拒绝，这两条不是 ongoing）。
#
# 为什么不用 `cmd notification list` 找 key：2026-12-20 设备实测，它只列"可展示"的子集，
# 证书通知和 shell post 的测试通知都不在其中（list 只有 3 条，dumpsys 里明明有）。
# 唯一能看到全部记录的是 `dumpsys notification --noredact`：每条记录形如
#   NotificationRecord(0x…: pkg=android user=… id=… key=0|android|2000|null|1000: Notification(...))
# 后面跟 android.title= / android.text=。所以按记录块解析：记住当前 key，
# 遇到标题/正文命中关键词就收那条 key。不写死 id/通道，系统改版也不会漏。
SYS_NTFY_PAT=${SYS_NTFY_PAT:-'受到不明第三方的监控|已安装证书授权服务|开发者选项”已开启'}
SYS_NTFY_FOR=${SYS_NTFY_FOR:-2592000000}   # 30 天，到期由下一轮巡检再收一次

# 打印命中关键词的所有 notification key（去重，已剥掉行尾冒号）
sys_notify_keys() {
  dumpsys notification --noredact 2>/dev/null | awk -v pat="$SYS_NTFY_PAT" '
    /key=/ {
      if (match($0, /key=[^ ]+/)) {
        k = substr($0, RSTART + 4, RLENGTH - 4)
        sub(/:.*$/, "", k)
        cur = k
      }
    }
    /android\.(title|text)=/ {
      if ($0 ~ pat && cur != "") print cur
    }
  ' | sort -u
}

sys_notify_hide() {
  type log >/dev/null 2>&1 || return 0
  _snh_n=0
  for _snh_k in $(sys_notify_keys); do
    [ -n "$_snh_k" ] || continue
    if cmd notification snooze --for "$SYS_NTFY_FOR" "$_snh_k" >/dev/null 2>&1; then
      _snh_n=$((_snh_n + 1))
    else
      log "WARN 系统通知收起失败（$_snh_k）"
    fi
  done
  [ "$_snh_n" -gt 0 ] && log "已收起系统通知 ${_snh_n} 条"
  return 0
}
