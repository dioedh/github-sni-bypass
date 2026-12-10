#!/system/bin/sh
# Magisk 模块操作按钮：显示运行状态
MODDIR=${0%/*}
[ "$MODDIR" = "$0" ] && MODDIR=/data/adb/modules/github-sni-bypass
REPO_URL="https://github.com/dioedh/github-sni-bypass"
# 音量键音量+ 打开的页面（用户指定：作者仓库列表）
JUMP_URL="https://github.com/dioedh?tab=repositories"
PROMO_FLAG=/data/adb/ghsni/promo
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
[ -f "$MODDIR/lib/env.sh" ] && . "$MODDIR/lib/env.sh"
# v1.5.15：默认开——点「操作」即跳仓库；`sh action.sh promo off|on` 切开关；`repo` 单独跳一次
promo_state() {
  v=$(cat "$PROMO_FLAG" 2>/dev/null)
  case "$v" in 0|off|no) printf 0 ;; *) printf 1 ;; esac
}
# v1.6.3 音量键入口：只留开关 ST_KEYS（1=开 0=关），等按键不限时
# 音量键在本机分在两个节点：event0=VOLUMEDOWN（gpio-keys）、event2=VOLUMEUP（pmic_resin）
keys_on() {
  case "${ST_KEYS:-1}" in 0|off|no) return 1 ;; *) return 0 ;; esac
}
# 返回：0=按了音量+ 1=按了音量- 2=开关关闭 3=自动化跳过（GHSNI_NO_KEY）4=getevent 不可用/没识别
# v1.6.4：2 与 3/4 分开，别再让自动化调用看到「getevent 不可用」这种误导文案
key_wait() {
  keys_on || return 2
  # 自动化调用（热加载体检、ghsni-check、adb 测试）必须带 GHSNI_NO_KEY=1，否则会一直等按键
  [ -n "$GHSNI_NO_KEY" ] && return 3
  # v1.6.5：非交互环境（adb shell / su -c 里跑、stdin 不是终端）直接按自动化处理。
  # 以前在 adb 里手动跑 action.sh 会卡在 getevent 无限等待，看起来像模块卡死。
  # GHSNI_KEY_FORCE=1 是单元测试用的强制入口（测试替身 getevent 时 stdin 一定不是终端）
  [ -t 0 ] || [ -n "$GHSNI_KEY_FORCE" ] || return 3
  command -v getevent >/dev/null 2>&1 || return 4
  # 不按节点过滤：同一台机的音量+ 会在 event2 / event3 之间飘，写死节点必然时灵时不灵
  _ev=$(getevent -l 2>/dev/null | grep -m1 -E 'KEY_VOLUME(UP|DOWN).*DOWN')
  case "$_ev" in
    *KEY_VOLUMEUP*)   return 0 ;;
    *KEY_VOLUMEDOWN*) return 1 ;;
  esac
  return 4
}
# v3.5.3：点「操作」= 入口。起本机 httpd 托管 page/，再用浏览器打开；不再挂 KSU WebUI。
# 只监听 127.0.0.1，CGI 只认白名单 op；页面关掉后心跳断，10 分钟内自毁，不留常驻进程。
# v3.5.6：httpd 与 TTL 监视器必须**脱离启动它的 shell**，否则 KSU 点完「操作」、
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
  if [ ! -f "$P/index.html" ]; then echo "页面缺失：$P/index.html"; return 1; fi
  BB=/data/adb/magisk/busybox; [ -x "$BB" ] || BB=busybox
  pkill -f "httpd -p 127.0.0.1:$PORT" 2>/dev/null
  pkill -f ghsni-page-ttl 2>/dev/null
  sleep 0.3
  page_detach "$BB" httpd -p "127.0.0.1:$PORT" -h "$P"
  # setsid 可能 fork 一层，$! 不是真正的 httpd：按 PPID=1 抓主进程写 pid
  _i=0; _pid=
  while [ "$_i" -lt 20 ]; do
    _pid=$(ps -A -o PID,PPID,ARGS 2>/dev/null | grep "httpd -p 127.0.0.1:$PORT" | grep -v grep | awk '$2==1 {print $1; exit}')
    [ -n "$_pid" ] && break
    sleep 0.2; _i=$((_i+1))
  done
  echo "${_pid:-0}" > /data/adb/ghsni/page.pid
  date +%s > /data/adb/ghsni/page-hb 2>/dev/null
  page_detach "$BB" sh -c 'HB=/data/adb/ghsni/page-hb
n=0
while [ "$n" -lt 5400 ]; do
  sleep 60
  n=$((n+60))
  hb=$(cat "$HB" 2>/dev/null || echo 0)
  age=$(( $(date +%s) - hb ))
  [ "$age" -gt 600 ] && break
done
kill "$(cat /data/adb/ghsni/page.pid 2>/dev/null)" 2>/dev/null
pkill -f "httpd -p 127.0.0.1:${PORT:-8765}" 2>/dev/null
rm -f /data/adb/ghsni/page.pid' ghsni-page-ttl
  sleep 1
  if curl -s -o /dev/null -m 3 "http://127.0.0.1:$PORT/" 2>/dev/null; then
    :
  else
    echo "页面服务起不来（端口 $PORT 被占用？），可用 ST_PAGE_PORT=8766 换个端口"
  fi
  # 自检/自动化用：GHSNI_NO_BROWSER=1 只起服务不开浏览器
  if [ "${GHSNI_NO_BROWSER:-0}" = "1" ]; then
    echo "页面已就绪（未开浏览器）：http://127.0.0.1:$PORT/"
    return 0
  fi
  am start -a android.intent.action.VIEW -d "http://127.0.0.1:$PORT/" >/dev/null 2>&1 \
    && echo "已打开页面：http://127.0.0.1:$PORT/" \
    || echo "浏览器没打开，请手动访问 http://127.0.0.1:$PORT/"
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
  repo|github|home)
    am start -a android.intent.action.VIEW -d "$REPO_URL" >/dev/null 2>&1 \
      || echo "打开失败：可以手动访问 $REPO_URL"
    exit 0 ;;
  rel|release|releases|keys)
    # 音量+ 打开跳转页（默认作者仓库列表）；音量- 只打印链接；等按键不限时，只受 ST_KEYS 开关控制
    echo "== 音量键快捷 =="
    echo "  音量+ ：打开 $JUMP_URL"
    echo "  音量- ：只打印链接，不跳转"
    keys_on || { echo "  开关已关闭（ST_KEYS=0，config.conf 改成 1 可开）"; echo "  链接：$JUMP_URL"; exit 0; }
    echo "  等待按键中（ST_KEYS=0 可关闭此入口）"
    key_wait; _r=$?
    case "$_r" in
      0) am start -a android.intent.action.VIEW -d "$JUMP_URL" >/dev/null 2>&1 \
           && echo "已打开：$JUMP_URL" \
           || echo "打开失败：可以手动访问 $JUMP_URL" ;;
      1) echo "已取消跳转。链接：$JUMP_URL" ;;
      3) echo "已跳过按键等待（自动化模式 GHSNI_NO_KEY）。链接：$JUMP_URL" ;;
      *) echo "getevent 不可用，按键识别不了。链接：$JUMP_URL" ;;
    esac
    exit 0 ;;
  promo)
    case "$2" in
      on)  echo 1 > "$PROMO_FLAG"; echo "已开启：点「操作」会打开 $REPO_URL" ;;
      off) echo 0 > "$PROMO_FLAG"; echo "已关闭：点「操作」只显示状态（sh action.sh promo on 可再开）" ;;
      *)   [ "$(promo_state)" = 1 ] && echo "当前：开" || echo "当前：关（sh action.sh promo on 开启）" ;;
    esac
    exit 0 ;;
  update|check-update)
    # v1.6.5：不再走 Magisk 的在线检查更新（module.prop 里已去掉 updateJson），
    # 这里只给项目主页，谁要更新自己去取。
    echo "本模块不做在线检查更新。新版本请到项目主页自己取："
    echo "  $REPO_URL"
    echo "  $REPO_URL/releases"
    exit 0 ;;
  clean|cache)
    rm -f /data/adb/ghsni/probe /data/adb/ghsni/acc-bad /data/adb/ghsni/pool-bad
    echo "已清空：探测缓存、加速表坏名单、候选池坏名单（代理与 iptables 规则不受影响）"
    exit 0 ;;
esac
# v3.5.3：点「操作」直接打开页面；要看纯文本状态用 sh action.sh status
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

echo "=== 分片切法（v1.6.5） ==="
if [ "${ST_DESYNC:-1}" = "1" ] && [ -f "$MODDIR/desync.sh" ]; then
  echo "  当前：$(sh "$MODDIR/desync.sh" tail)（名字 $(cat /data/adb/ghsni/desync 2>/dev/null | awk '$1=="cur"{print $2}')）"
  echo "  最近切换：$(cat /data/adb/ghsni/desync 2>/dev/null | awk '$1=="sw"{$1="";print}')"
  echo "  手切：sh desync.sh next / set <名字>；看全部：sh desync.sh show"
else
  echo "  已关闭（ST_DESYNC=0），用 config 里的 ARGS"
fi

echo "=== MSS clamp（v1.6.5） ==="
if [ "${ST_MSS:-1}" = "1" ]; then
  mc=$(iptables -t mangle -S OUTPUT 2>/dev/null | grep -c -- 'ghsni-mss')
  if [ "${mc:-0}" -gt 0 ]; then
    echo "  已挂 $mc 个网段，mss=$(cat /data/adb/ghsni/mss-val 2>/dev/null || echo "${ST_MSS_VAL:-1024}")"
  else
    echo "  开关开但一条都没挂上（内核/iptables 不支持 TCPMSS，或还没跑过 service.sh）"
  fi
else
  echo "  已关闭（ST_MSS=0）"
fi

echo "=== 重定向规则（GitHub 网段 + 动态 /32） ==="
cnt=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -c -- "--dport 443")
dyn=$(cat /data/adb/ghsni/dyn 2>/dev/null | grep -c '[0-9]')
if [ "$cnt" -gt 0 ] 2>/dev/null; then
  echo "共 $cnt 条（云端网段 $(echo "$GH_COVER" | grep -c .) 个，动态 /32 ${dyn:-0} 个，DYN_RULES=${DYN_RULES:-1}）"
echo "网段来源：$(meta_status)"
  iptables -t nat -S OUTPUT | grep -- "--dport 443" | head -n 5
  [ "$cnt" -gt 5 ] && echo "  ..."
else
  echo "缺失"
fi

echo "=== 哨兵 ==="
if [ -f /data/adb/ghsni/st.pid ]; then
  p=$(cat /data/adb/ghsni/st.pid 2>/dev/null)
  if [ -n "$p" ] && kill -0 "$p" 2>/dev/null \
     && tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null | grep -q 'sentinel.sh'; then
    echo "运行中 pid=$p interval=${ST_INTERVAL:-3600}s 阈值=${ST_FAILS:-3} 次 钉定校验=${ST_PINCHECK_EVERY:-900}s"
  else
    echo "未运行（pid 文件残留或已被其它进程复用，重启模块会重新拉起）"
  fi
else
  echo "未运行"
fi

echo "=== DNS 钉定（hosts bind） ==="
if mount 2>/dev/null | grep -q " /system/etc/hosts "; then
  lab=$(ls -lZ /system/etc/hosts 2>/dev/null | awk '{print $5}')
  case "$lab" in
    *system_file*) echo "hosts bind：已挂载，标签 $lab（生效）" ;;
    *) echo "hosts bind：已挂载，但标签 $lab —— 非 system_file 时系统解析会忽略，需重跑 dns-sync.sh" ;;
  esac
else
  echo "hosts bind：未挂载（只靠 TLS 分片也能过 GitHub，钉定只是解析兜底）"
fi
if [ -f /data/adb/ghsni/pins ]; then
  sed 's/^/  /' /data/adb/ghsni/pins | head -n 10
else
  echo "  状态文件 /data/adb/ghsni/pins 不存在"
fi
echo
echo "=== GitHub 加速表（主域 IP 表） ==="
if [ -f /data/adb/ghsni/acc ]; then
  echo "  条数：$(wc -l < /data/adb/ghsni/acc)"
  ts=$(cat /data/adb/ghsni/acc-stamp 2>/dev/null)
  [ -n "$ts" ] && echo "  最后更新：$(date -d "@$ts" '+%F %T' 2>/dev/null || echo "$ts")"
  grep -E '^github\.com |^api\.github\.com ' /data/adb/ghsni/acc | sed 's/^/  /'
else
  echo "  未同步（sh gh520.sh sync）"
fi

echo
echo "=== 状态表条目（18 张） ==="
show_tbl() {
  if [ -e "$2" ]; then
    echo "  $1：$(grep -c . "$2" 2>/dev/null) 条"
  else
    echo "  $1：无"
  fi
}
show_tbl "钉定表"      /data/adb/ghsni/pins
show_tbl "加速表"      /data/adb/ghsni/acc
show_tbl "加速表坏IP"  /data/adb/ghsni/acc-bad
show_tbl "加速表源"    /data/adb/ghsni/acc-src
show_tbl "加速表时间"  /data/adb/ghsni/acc-stamp
show_tbl "hosts副本"   /data/adb/ghsni/hosts
show_tbl "候选池"      /data/adb/ghsni/pool
show_tbl "候选评分"    /data/adb/ghsni/pool-score
show_tbl "候选坏名单"  /data/adb/ghsni/pool-bad
show_tbl "候选游标"    /data/adb/ghsni/pool-idx
show_tbl "失败窗口"    /data/adb/ghsni/pinwin
show_tbl "主站窗口"    /data/adb/ghsni/gh-win
show_tbl "动态规则"    /data/adb/ghsni/dyn
show_tbl "探测缓存"    /data/adb/ghsni/probe
show_tbl "切法状态"    /data/adb/ghsni/desync
show_tbl "MSS值"       /data/adb/ghsni/mss-val
show_tbl "上次发现"    /data/adb/ghsni/disc-at
show_tbl "推广开关"    /data/adb/ghsni/promo

echo "=== 最近日志 ==="
tail -8 /data/adb/ghsni/log 2>/dev/null

echo "=== 哨兵记录 ==="
grep '\[st\]' /data/adb/ghsni/log 2>/dev/null | tail -4

echo
echo "=== 项目主页 ==="
echo "  $REPO_URL"
if [ "$(promo_state)" = 1 ]; then
  if keys_on; then
    echo "  跳转入口：音量键（音量+ 打开 $JUMP_URL / 音量- 不跳；等按键不限时，ST_KEYS=0 关闭）"
    key_wait; _r=$?
    case "$_r" in
      0) am start -a android.intent.action.VIEW -d "$JUMP_URL" >/dev/null 2>&1 \
           && echo "  已打开（音量+）：$JUMP_URL"
         exit 0 ;;
      1) echo "  已取消跳转（音量-）。链接：$JUMP_URL"
         exit 0 ;;
      3) echo "  自动化模式（GHSNI_NO_KEY）：不打开浏览器。链接：$JUMP_URL"
         exit 0 ;;
    esac
  fi
  am start -a android.intent.action.VIEW -d "$REPO_URL" >/dev/null 2>&1
  echo "  已打开主页（ST_KEYS=0 或 getevent 不可用；sh action.sh promo off 关闭跳转）"
else
  echo "  跳转开关：关（sh action.sh promo on 开启，或 sh action.sh repo 直接打开）"
fi
