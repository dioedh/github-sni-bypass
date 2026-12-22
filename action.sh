#!/system/bin/sh
# 模块「操作」按钮 = 唯一入口：把当前状态打印出来，不开页面、不起服务
# 绝对化：用相对路径启动（cd 到模块目录后 sh ./service.sh）时 "${0%/*}" 是 "."，
# 会让「按模块路径找进程」这类判断全部失效——实测哨兵被数成 0 个、重复实例清不掉。
[ -n "$MODDIR" ] || MODDIR=$(cd "${0%/*}" 2>/dev/null && pwd)
[ -f "$MODDIR/module.prop" ] || MODDIR=/data/adb/modules/github-sni-bypass
REPO_URL="https://github.com/dioedh/github-sni-bypass"
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
[ -f "$MODDIR/lib/env.sh" ] && . "$MODDIR/lib/env.sh"
# lib/proc.sh：判活/取命令行的唯一实现（proc_alive / proc_args）。
[ -f "$MODDIR/lib/proc.sh" ] && . "$MODDIR/lib/proc.sh"

# 「操作」按钮 = 纯函数入口：只把当前状态回显到管理器终端。
# 不起 httpd、不开浏览器、不留任何常驻进程（规范 13.0）。
# 要改分流模式：sh action.sh fb on|off|purge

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
    rm -f /data/local/tmp/ghsni/probe
    echo "已清空：探测缓存（代理与 iptables 规则不受影响）"
    exit 0 ;;
esac

# 无参数或任意参数都走状态回显：这是「操作」按钮唯一的输出形态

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
show_tbl "探测缓存"    /data/local/tmp/ghsni/probe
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
# 火狐信任层（v5.9.1 恢复）：系统库 + 用户库两轨，火狐只认用户库里 user: 前缀的条目。
_ffp=$(sed -n 's/^FF_PKG=//p' "$MODDIR/config.conf" 2>/dev/null | head -n1 | tr -d '"')
_ffd="/data/data/${_ffp:-org.mozilla.firefox}"
if [ -d "$_ffd" ]; then
  _fen=$(grep -l 'name="pref_key_allow_third_party_cert_roots" value="true"' "$_ffd/shared_prefs"/*.xml 2>/dev/null | wc -l | tr -d ' ')
  _fge=$(grep -l 'security.enterprise_roots.enabled", true' "$_ffd"/files/mozilla/*/user.js 2>/dev/null | wc -l | tr -d ' ')
  echo "  火狐开关：Fenix=${_fen:-0} Gecko=${_fge:-0}（都应为 ≥1）"
else
  echo "  火狐开关：火狐未安装"
fi

echo "=== 最近日志 ==="
tail -8 /data/adb/github-sni-bypass/log 2>/dev/null

echo "=== 哨兵记录 ==="
grep '\[st\]' /data/adb/github-sni-bypass/log 2>/dev/null | tail -4

echo
echo "=== 项目主页 ==="
echo "  $REPO_URL"
