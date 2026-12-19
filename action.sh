#!/system/bin/sh
# 模块「操作」按钮 = 唯一入口：拉起本机 httpd，然后直接用浏览器打开页面
# 绝对化：用相对路径启动（cd 到模块目录后 sh ./service.sh）时 "${0%/*}" 是 "."，
# 会让「按模块路径找进程」这类判断全部失效——实测哨兵被数成 0 个、重复实例清不掉。
[ -n "$MODDIR" ] || MODDIR=$(cd "${0%/*}" 2>/dev/null && pwd)
[ -f "$MODDIR/module.prop" ] || MODDIR=/data/adb/modules/github-sni-bypass
REPO_URL="https://github.com/dioedh/github-sni-bypass"
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
[ -f "$MODDIR/lib/env.sh" ] && . "$MODDIR/lib/env.sh"
# lib/proc.sh：判活/取命令行的唯一实现（proc_alive / proc_args）。
[ -f "$MODDIR/lib/proc.sh" ] && . "$MODDIR/lib/proc.sh"
# 点「操作」= 入口：起本机 httpd 托管 page/，再用浏览器打开。没有别的 UI 入口。
# 只监听 127.0.0.1，CGI 只认白名单 op；页面关掉后心跳断，10 分钟内自毁，不留常驻进程。
# httpd 与 TTL 监视器必须**脱离启动它的 shell**，否则管理器点完「操作」、
# 或 adb 那条 shell 退出时，子进程随进程组一起被回收，浏览器打开就是“无法连接 127.0.0.1:8765”。
# 实测：裸 `&` 起的 httpd 在 shell 退出后 ps 里消失；nohup + setsid 起的 PPID=1，存活且首页 200。
page_detach() {
  if [ -x "$BB" ] && "$BB" --list 2>/dev/null | grep -qx setsid; then
    nohup "$BB" setsid "$@" </dev/null >/dev/null 2>&1 &
  else
    nohup "$@" </dev/null >/dev/null 2>&1 &
  fi
}
page_open() {
  PORT=${ST_PAGE_PORT:-8765}
  P="$MODDIR/page"
  URL="http://127.0.0.1:$PORT/"
  if [ ! -f "$P/index.html" ]; then echo "页面缺失：$P/index.html"; return 1; fi
  # CGI 必须有执行位：busybox httpd 只把可执行文件当 CGI 跑，权限一丢就是 404，
  # 表现成「页面能开、但数据全刷不出来」。安装器默认 0644，这里每次开页面自愈。
  chmod 755 "$P"/cgi-bin/*.cgi 2>/dev/null
  BB=/data/adb/magisk/busybox; [ -x "$BB" ] || BB=busybox
  echo "启动页面服务…"
  pkill -f "httpd -p 127.0.0.1:$PORT" 2>/dev/null
  pkill -f ghsni-page-ttl 2>/dev/null
  page_detach "$BB" httpd -p "127.0.0.1:$PORT" -h "$P"
  date +%s > /data/adb/github-sni-bypass/page-hb 2>/dev/null
  # 端口就绪直接探，最多 1.2 秒；旧版解析 ps -A 找 PPID 再循环 20 轮，点一下能等好几秒。
  _i=0
  while [ "$_i" -lt 12 ]; do
    curl -s -o /dev/null -m 0.3 "$URL" 2>/dev/null && break
    _i=$((_i+1))
  done
  if [ "$_i" -ge 12 ]; then
    echo "页面服务起不来（端口 $PORT 被占用？）可用 ST_PAGE_PORT=8766 换端口"
    return 1
  fi
  # 心跳看门狗：页面关掉后 10 分钟自毁，不留常驻进程
  page_detach "$BB" sh -c 'HB=/data/adb/github-sni-bypass/page-hb
n=0
while [ "$n" -lt 5400 ]; do
  sleep 60
  n=$((n+60))
  hb=$(cat "$HB" 2>/dev/null || echo 0)
  age=$(( $(date +%s) - hb ))
  [ "$age" -gt 600 ] && break
done
pkill -f "httpd -p 127.0.0.1:${PORT:-8765}" 2>/dev/null' ghsni-page-ttl
  # 自检/自动化：GHSNI_NO_BROWSER=1 只起服务不开浏览器
  if [ "${GHSNI_NO_BROWSER:-0}" = "1" ]; then
    echo "页面已就绪（未开浏览器）：$URL"
    return 0
  fi
  # 关键：开浏览器交给完全脱离本终端的进程，脚本立刻返回。
  # 原来在本进程里 am start，浏览器被管理器的终端压在后面，要等终端退出才露头。
  page_detach "$BB" sh -c "sleep 0.2; am start -a android.intent.action.VIEW -d '$URL' >/dev/null 2>&1"
  echo "已打开页面：$URL"
  return 0
}

case "$1" in
  fb|fallback|mode)
    # v2.3.0：兜底层入口。fb status | fb on | fb off | fb purge
    if [ -f "$MODDIR/fallback.sh" ]; then
      sh "$MODDIR/fallback.sh" "${2:-status}"
    else
      echo "fallback.sh 不存在"
    fi
    ;;
  update|check-update)
    # v1.6.5：不再走 Magisk 的在线检查更新（module.prop 里已去掉 updateJson），
    # 这里只给项目主页，谁要更新自己去取。
    echo "本模块不做在线检查更新。新版本请到项目主页自己取："
    echo "  $REPO_URL"
    echo "  $REPO_URL/releases"
    exit 0 ;;
  clean|cache)
    rm -f /data/adb/github-sni-bypass/probe
    echo "已清空：探测缓存（代理与 iptables 规则不受影响）"
    exit 0 ;;
esac
# 点「操作」直接打开页面；要看纯文本状态用 sh action.sh status（脚本内部诊断用，不是 UI 入口）
case "${1:-}" in
  status|text) ;;
  *) page_open; exit 0 ;;
esac

CIPORT=${CIPORT:-1081}

echo "=== 模块版本 ==="
grep -E '^(version|versionCode)=' "$MODDIR/module.prop"

echo "=== 代理进程 ==="
if pidof ciadpi >/dev/null 2>&1; then
  ps -A -o PID,ARGS | awk '$2=="ciadpi"'
else
  echo "未运行"
fi

echo "=== 反代 ghrp（127.0.0.1:443 + [::1]:443 双栈） ==="
_ghpid=$(pidof ghrp 2>/dev/null)
if [ -n "$_ghpid" ]; then
  _ghl=$(awk '$2=="0100007F:01BB" && $4=="0A"{c++} END{print c+0}' /proc/net/tcp 2>/dev/null)
  echo "  pid=$_ghpid 监听443=${_ghl:-0}"
else
  echo "  未运行"
fi

echo "=== MSS clamp（v1.6.5） ==="
if [ "${ST_MSS:-1}" = "1" ]; then
  mc=$(iptables -t mangle -S OUTPUT 2>/dev/null | grep -c -- 'ghsni-mss')
  if [ "${mc:-0}" -gt 0 ]; then
    echo "  已挂 $mc 个网段，mss=$(cat /data/adb/github-sni-bypass/mss-val 2>/dev/null || echo "${ST_MSS_VAL:-1024}")"
  else
    echo "  开关开但一条都没挂上（内核/iptables 不支持 TCPMSS，或还没跑过 service.sh）"
  fi
else
  echo "  已关闭（ST_MSS=0）"
fi

echo "=== 重定向规则（GitHub 网段 + 动态 /32） ==="
cnt=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -c -- "--dport 443")
dyn=$(cat /data/adb/github-sni-bypass/dyn 2>/dev/null | grep -c '[0-9]')
if [ "$cnt" -gt 0 ] 2>/dev/null; then
  echo "共 $cnt 条（云端网段 $(echo "$GH_COVER" | grep -c .) 个，动态 /32 ${dyn:-0} 个，DYN_RULES=${DYN_RULES:-1}）"
echo "网段来源：$(meta_status)"
  iptables -t nat -S OUTPUT | grep -- "--dport 443" | head -n 5
  [ "$cnt" -gt 5 ] && echo "  ..."
else
  echo "缺失"
fi

echo "=== 哨兵 ==="
if [ -f /data/adb/github-sni-bypass/st.pid ]; then
  p=$(cat /data/adb/github-sni-bypass/st.pid 2>/dev/null)
  # 判活走 proc_alive（stat 短读），取命令行走 proc_args（有界读）——都不再把
  # /proc/<pid>/cmdline 直接喂给 tr：进程中途退出时 tr 会无限重试 read()（v5.5.8 修）。
  if [ -n "$p" ] && proc_alive "$p" \
     && proc_args "$p" 2>/dev/null | grep -q 'sentinel.sh'; then
    echo "运行中 pid=$p interval=${ST_INTERVAL:-3600}s 阈值=${ST_FAILS:-3} 次"
  else
    echo "未运行（pid 文件残留或已被其它进程复用，重启模块会重新拉起）"
  fi
else
  echo "未运行"
fi

echo "=== 落地反代 ==="
if grep -q '>>> ghsni resolve >>>' /system/etc/hosts 2>/dev/null; then
  echo "hosts：受管域指向本机回环 127.0.0.1 与 ::1（v4 $(grep -c '^127\.0\.0\.1 ' /data/adb/github-sni-bypass/rs-hosts 2>/dev/null) 条 / v6 $(grep -c '^::1 ' /data/adb/github-sni-bypass/rs-hosts 2>/dev/null) 条）"
  sed 's/^/  /' /data/adb/github-sni-bypass/rs-hosts 2>/dev/null | head -n 8
else
  echo "hosts：未接管（保持系统基线，本轮不回写真实 IP 直连）"
fi
echo
echo "=== 状态表条目 ==="
show_tbl() {
  if [ -e "$2" ]; then
    echo "  $1：$(grep -c . "$2" 2>/dev/null) 条"
  else
    echo "  $1：无"
  fi
}
show_tbl "落地hosts"  /data/adb/github-sni-bypass/rs-hosts
show_tbl "动态规则"    /data/adb/github-sni-bypass/dyn
show_tbl "探测缓存"    /data/adb/github-sni-bypass/probe
show_tbl "MSS值"       /data/adb/github-sni-bypass/mss-val
show_tbl "hint候选"    /data/adb/github-sni-bypass/hint-all
show_tbl "v4网段"      /data/adb/github-sni-bypass/meta.cidrs
show_tbl "v6网段"      /data/adb/github-sni-bypass/meta6.cidrs

echo "=== CA 信任 ==="
_ch=$(cat /data/adb/github-sni-bypass/ca/hash 2>/dev/null)
_ca=0
if [ -n "$_ch" ]; then
  for _cx in /apex/com.android.conscrypt/cacerts /system/etc/security/cacerts; do
    if [ -f "$_cx/$_ch" ]; then
      [ "$(head -c 27 "$_cx/$_ch" 2>/dev/null)" = "-----BEGIN CERTIFICATE-----" ] && _ca=1
      break
    fi
  done
fi
[ "$_ca" = "1" ] && echo "  系统库：已入库 $_ch" || echo "  系统库：缺失或格式不符"
_cu=$(/system/bin/app_process64 -Djava.class.path="$MODDIR/bin/cert-helper.dex" / CertHelper status /data/adb/github-sni-bypass/ca/ca.crt 2>/dev/null | sed -n 's/^alias=//p' | head -n1)
[ -n "$_cu" ] && echo "  用户库：已登记 $_cu" || echo "  用户库：未登记"
_ffd=$(sed -n 's/^FF_PREFS_DIR=//p' "$MODDIR/config.conf" 2>/dev/null | head -n1 | tr -d '"')
_ffk=$(sed -n 's/^FF_PREF_KEY=//p' "$MODDIR/config.conf" 2>/dev/null | head -n1 | tr -d '"')
_ffn=0
_ffoff=""
for _ffl in "$_ffd"/*.xml; do
  [ -f "$_ffl" ] || continue
  grep -q "name=\"$_ffk\"" "$_ffl" 2>/dev/null || continue
  _ffn=$((_ffn + 1))
  grep -q "name=\"$_ffk\" value=\"true\"" "$_ffl" 2>/dev/null || _ffoff="$_ffoff ${_ffl##*/}"
done
if [ "$_ffn" -eq 0 ]; then echo "  火狐第三方根：未安装"
elif [ -z "$_ffoff" ]; then echo "  火狐第三方根：已开启（$_ffn 个库）"
else echo "  火狐第三方根：未开启（$_ffoff）"; fi

echo "=== 最近日志 ==="
tail -8 /data/adb/github-sni-bypass/log 2>/dev/null

echo "=== 哨兵记录 ==="
grep '\[st\]' /data/adb/github-sni-bypass/log 2>/dev/null | tail -4

echo
echo "=== 项目主页 ==="
echo "  $REPO_URL"