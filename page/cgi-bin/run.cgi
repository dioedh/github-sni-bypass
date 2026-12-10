#!/system/bin/sh
# v3.5.3 页面执行通道（浏览器版 httpd 的 CGI）
# 只认白名单 op；不接收任何自由拼接的命令，避免本机任意应用借 127.0.0.1 拿到 root 执行面。
MOD=/data/adb/modules/github-sni-bypass
export PATH=/system/bin:/system/xbin:/system/sbin:/sbin:/data/adb/magisk:/data/adb/magisk/busybox:$PATH
HB=/data/adb/ghsni/page-hb
date +%s > "$HB" 2>/dev/null
printf 'Content-Type: text/plain; charset=utf-8\r\n\r\n'

QS=${QUERY_STRING:-}
op=$(printf '%s' "$QS" | sed -n 's/^op=\([^&]*\).*/\1/p')
[ -z "$op" ] && op=$(printf '%s' "$QS" | sed -n 's/.*&op=\([^&]*\).*/\1/p')
arg=$(printf '%s' "$QS" | sed -n 's/.*arg=\([^&]*\).*/\1/p')

case "$op" in
  ping) echo ok ;;
  state)
    . "$MOD/config.conf" 2>/dev/null
    gc=$(echo "$DOM_CORE" | wc -w); ga=$(echo "$DOM_ASSET" | wc -w); gs=$(echo "$DOM_STATIC" | wc -w)
    gt=$(echo "$DOM_TRACK" | wc -w); gb=$(echo "$DOM_BLOCKED" | wc -w)
    v=$(sed -n 's/^version=//p' "$MOD/module.prop" 2>/dev/null | head -n1)
    c=$(sed -n 's/^versionCode=//p' "$MOD/module.prop" 2>/dev/null | head -n1)
    p=$(pidof ciadpi 2>/dev/null)
    s=$(cat /data/adb/ghsni/st.pid 2>/dev/null)
    r=$(iptables -t nat -S OUTPUT 2>/dev/null | grep 443 | grep -c dport)
    h=$(grep -c . /system/etc/hosts 2>/dev/null)
    po=$(cat /data/adb/ghsni/pool-idx 2>/dev/null)
    pn=$(grep -c . /data/adb/ghsni/pool 2>/dev/null)
    up=$(cat /data/adb/ghsni/acc-src 2>/dev/null)
    case "$up" in *源合并*) us=merged ;; *gitlab*) us=gitlab ;; *hellogithub*) us=hellogithub ;; "") us=none ;; *) us=other ;; esac
    a=$(cat /data/adb/ghsni/acc-stamp 2>/dev/null)
    ua=-
    if [ -n "$a" ]; then ua=$(( ( $(date +%s) - a ) / 60 )); fi
    fb=$(cat /data/adb/ghsni/fb 2>/dev/null); [ -z "$fb" ] && fb=proxy
    # v3.6.0：网段来源与新鲜度（自更新失败是静默的，必须能一眼看到）
    . "$MOD/lib/meta.sh" 2>/dev/null
    gcov=$(meta_segments 2>/dev/null); mn=$(printf '%s\n' "$gcov" | grep -c .)
    _ag=$(meta_age 2>/dev/null); _ag=${_ag:-999999999}
    if [ "$mn" -gt 0 ] 2>/dev/null; then
      if [ "$_ag" -ge "${META_AGE:-21600}" ]; then ms=stale
      else
        ms=$(cat /data/adb/ghsni/meta.src 2>/dev/null)
        case "$ms" in meta|ripe|derive) ;; *) ms=meta ;; esac
      fi
    else ms=none; fi
    ma=$(( ${_ag:-0} / 3600 ))
    echo "VER=$v;CODE=$c;PID=$p;ST=$s;RULES=$r;HOSTS=$h;POOL=$po;POOLN=$pn;UPSRC=$us;UPAGE=$ua;FB=$fb;GC=$gc;GA=$ga;GS=$gs;GT=$gt;GB=$gb;MSEG=$mn;MSRC=$ms;MAGE=$ma"
    ;;
  tables)
    D=/data/adb/ghsni; o=""
    add(){ if [ -e "$2" ]; then c=$(grep -c . "$2" 2>/dev/null); else c=-; fi; o="$o$1=$c;"; }
    add 钉定表 $D/pins; add 加速表 $D/acc; add 加速表坏IP $D/acc-bad
    add 加速表源 $D/acc-src; add 加速表时间 $D/acc-stamp; add hosts副本 $D/hosts
    add 候选池 $D/pool; add 候选评分 $D/pool-score; add 候选坏名单 $D/pool-bad
    add 候选游标 $D/pool-idx; add 失败窗口 $D/pinwin; add 主站窗口 $D/gh-win
    add 动态规则 $D/dyn; add 探测缓存 $D/probe; add 切法状态 $D/desync
    add MSS值 $D/mss-val; add 上次发现 $D/disc-at; add 推广开关 $D/promo
    echo "$o"
    ;;
  probe)
    D=/data/local/tmp
    rm -f $D/ghp_*
    i=0
    for h in github.com raw.githubusercontent.com api.github.com avatars.githubusercontent.com; do
      i=$((i+1))
      ( su 2000 -c "curl -s -o /dev/null -w \"P=$h|%{http_code} %{time_total}\n\" --max-time 6 https://$h/" > $D/ghp_$i 2>/dev/null ) &
    done
    wait
    R=$(cat $D/ghp_1 $D/ghp_2 $D/ghp_3 $D/ghp_4 2>/dev/null | tr '\n' ';')
    rm -f $D/ghp_*
    echo "$R"
    ;;
  fb)
    case "$arg" in
      on|off|purge|status) sh "$MOD/fallback.sh" "$arg" 2>&1 ;;
      *) echo "E:拒绝：非法参数 $arg" ;;
    esac
    ;;
  *) echo "E:拒绝：非法操作 ${op:-空}" ;;
esac