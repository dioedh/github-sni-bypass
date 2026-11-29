#!/system/bin/sh
# Magisk 模块操作按钮：显示运行状态
MODDIR=${0%/*}
[ "$MODDIR" = "$0" ] && MODDIR=/data/adb/modules/github-sni-bypass
REPO_URL="https://github.com/dioedh/github-sni-bypass"
PROMO_FLAG=/data/adb/ghsni-promo
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
# v1.5.15：默认开——点「操作」即跳仓库；`sh action.sh promo off|on` 切开关；`repo` 单独跳一次
promo_state() {
  v=$(cat "$PROMO_FLAG" 2>/dev/null)
  case "$v" in 0|off|no) printf 0 ;; *) printf 1 ;; esac
}
# v1.6.2 音量键窗口：0=按了音量+ 1=按了音量- 2=超时/不可用
# 音量键在本机分在两个节点：event0=VOLUMEDOWN（gpio-keys）、event2=VOLUMEUP（pmic_resin）
key_wait() {
  _secs=${ST_KEY_WAIT:-5}
  case "$_secs" in ''|*[!0-9]*) _secs=5 ;; esac
  [ "$_secs" -le 0 ] && return 2
  command -v getevent >/dev/null 2>&1 || return 2
  _ev=$(timeout "$_secs" getevent -l 2>/dev/null | grep -m1 -E '/dev/input/event(0|2):.*KEY_VOLUME(UP|DOWN).*DOWN')
  case "$_ev" in
    *KEY_VOLUMEUP*)   return 0 ;;
    *KEY_VOLUMEDOWN*) return 1 ;;
  esac
  return 2
}
case "$1" in
  repo|github|home)
    am start -a android.intent.action.VIEW -d "$REPO_URL" >/dev/null 2>&1 \
      || echo "打开失败：可以手动访问 $REPO_URL"
    exit 0 ;;
  rel|release|releases|keys)
    # 音量+ 打开 Releases 页（跳转发布）；音量- 只打印链接；超时不跳
    _s=${ST_KEY_WAIT:-5}
    echo "== 音量键快捷 =="
    echo "  音量+ ：打开 Releases 页"
    echo "  音量- ：只打印链接，不跳转"
    echo "  ${_s} 秒内未按键则自动结束"
    key_wait; _r=$?
    case "$_r" in
      0) am start -a android.intent.action.VIEW -d "$REPO_URL/releases" >/dev/null 2>&1 \
           && echo "已打开 Releases：$REPO_URL/releases" \
           || echo "打开失败：可以手动访问 $REPO_URL/releases" ;;
      1) echo "已取消跳转。Releases：$REPO_URL/releases" ;;
      *) echo "未检测到音量键（超时或 getevent 不可用）。Releases：$REPO_URL/releases" ;;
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
    UJ=$(sed -n 's/^updateJson=//p' "$MODDIR/module.prop" 2>/dev/null | head -n1)
    [ -z "$UJ" ] && { echo "module.prop 里没有 updateJson，无法检查更新"; exit 1; }
    J=$(su 2000 -c "curl -sS -m 20 -L '$UJ'" 2>/dev/null)
    if [ -z "$J" ]; then echo "拉取 update.json 失败（网络或源不可用），稍后再试"; exit 1; fi
    newv=$(printf '%s' "$J" | sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)
    newc=$(printf '%s' "$J" | sed -n 's/.*"versionCode"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' | head -n1)
    cur=$(sed -n 's/^version=//p' "$MODDIR/module.prop" 2>/dev/null | head -n1)
    curc=$(sed -n 's/^versionCode=//p' "$MODDIR/module.prop" 2>/dev/null | head -n1)
    echo "当前版本：$cur（versionCode $curc）"
    echo "线上版本：${newv:-未知}（versionCode ${newc:-未知}）"
    if [ -n "$newc" ] && [ "$newc" -gt "${curc:-0}" ] 2>/dev/null; then
      echo "有新版本 $newv：可在 Magisk 模块页更新，或到 $REPO_URL/releases 下载"
    else
      echo "已是最新，无需更新"
    fi
    exit 0 ;;
  clean|cache)
    rm -f /data/adb/ghsni-probe /data/adb/ghsni-520-bad /data/adb/ghsni-pool-bad
    echo "已清空：探测缓存、520 坏名单、候选池坏名单（代理与 iptables 规则不受影响）"
    exit 0 ;;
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

echo "=== 重定向规则（GitHub 网段 + 动态 /32） ==="
cnt=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -c -- "--dport 443")
dyn=$(cat /data/adb/ghsni-dyn 2>/dev/null | grep -c '[0-9]')
if [ "$cnt" -gt 0 ] 2>/dev/null; then
  echo "共 $cnt 条（静态网段 $(echo "$GH_CIDRS" | wc -l) 个，动态 /32 ${dyn:-0} 个，DYN_RULES=${DYN_RULES:-1}）"
  iptables -t nat -S OUTPUT | grep -- "--dport 443" | head -n 5
  [ "$cnt" -gt 5 ] && echo "  ..."
else
  echo "缺失"
fi

echo "=== 哨兵 ==="
if [ -f /data/local/tmp/ghsni-st.pid ]; then
  p=$(cat /data/local/tmp/ghsni-st.pid 2>/dev/null)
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
if [ -f /data/adb/ghsni-pins ]; then
  sed 's/^/  /' /data/adb/ghsni-pins | head -n 10
else
  echo "  状态文件 /data/adb/ghsni-pins 不存在"
fi
echo
echo "=== GitHub520（主域 IP 表） ==="
if [ -f /data/adb/ghsni-pins-520 ]; then
  echo "  条数：$(wc -l < /data/adb/ghsni-pins-520)"
  ts=$(cat /data/adb/ghsni-520-stamp 2>/dev/null)
  [ -n "$ts" ] && echo "  最后更新：$(date -d "@$ts" '+%F %T' 2>/dev/null || echo "$ts")"
  grep -E '^github\.com |^api\.github\.com ' /data/adb/ghsni-pins-520 | sed 's/^/  /'
else
  echo "  未同步（sh gh520.sh sync）"
fi

echo "=== 最近日志 ==="
tail -8 /data/adb/ghsni.log 2>/dev/null

echo "=== 哨兵记录 ==="
grep '\[st\]' /data/adb/ghsni.log 2>/dev/null | tail -4

echo
echo "=== 项目主页 ==="
echo "  $REPO_URL"
if [ "$(promo_state)" = 1 ]; then
  _s=${ST_KEY_WAIT:-5}
  echo "  跳转开关：开（音量+ 打开 Releases / 音量- 不跳；${_s} 秒内不按则打开主页）"
  key_wait; _r=$?
  case "$_r" in
    0) am start -a android.intent.action.VIEW -d "$REPO_URL/releases" >/dev/null 2>&1 \
         && echo "  已打开 Releases（音量+）"
       exit 0 ;;
    1) echo "  已取消跳转（音量-）。Releases：$REPO_URL/releases"
       exit 0 ;;
  esac
  am start -a android.intent.action.VIEW -d "$REPO_URL" >/dev/null 2>&1
  echo "  未按键，已打开主页（sh action.sh keys 只走按键；promo off 关闭跳转）"
else
  echo "  跳转开关：关（sh action.sh promo on 开启，或 sh action.sh repo 直接打开）"
fi
