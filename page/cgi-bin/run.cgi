#!/system/bin/sh
# 页面执行通道（浏览器版 httpd 的 CGI）
# 只认白名单 op；不接收任何自由拼接的命令，避免本机任意应用借 127.0.0.1 拿到 root 执行面。
MOD=/data/adb/modules/github-sni-bypass
D=/data/adb/ghsni
export PATH=/system/bin:/system/xbin:/system/sbin:/sbin:/data/adb/magisk:/data/adb/magisk/busybox:$PATH
date +%s > "$D/page-hb" 2>/dev/null
printf 'Content-Type: text/plain; charset=utf-8\r\n\r\n'

QS=${QUERY_STRING:-}
op=$(printf '%s' "$QS" | sed -n 's/^op=\([^&]*\).*/\1/p')
[ -z "$op" ] && op=$(printf '%s' "$QS" | sed -n 's/.*&op=\([^&]*\).*/\1/p')
arg=$(printf '%s' "$QS" | sed -n 's/.*arg=\([^&]*\).*/\1/p')

case "$op" in
  ping) echo ok ;;
  state)
    # 页面每一项都必须有真实来源：这里只汇总文件与内核状态，不造数
    . "$MOD/config.conf" 2>/dev/null
    CIP=${CIPORT:-1081}
    gc=$(echo "$DOM_CORE" | wc -w); ga=$(echo "$DOM_ASSET" | wc -w); gs=$(echo "$DOM_STATIC" | wc -w)
    gt=$(echo "$DOM_TRACK" | wc -w); gb=$(echo "$DOM_BLOCKED" | wc -w)
    v=$(sed -n 's/^version=//p' "$MOD/module.prop" 2>/dev/null | head -n1)
    c=$(sed -n 's/^versionCode=//p' "$MOD/module.prop" 2>/dev/null | head -n1)
    p=$(pidof ciadpi 2>/dev/null)
    s=$(cat "$D/st.pid" 2>/dev/null)
    # 443 重定向规模：按真实目标端口数，不按行里是否出现 443
    r=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -c "to-ports $CIP")
    # QUIC 是否真被拒（UDP/443 REJECT）
    q=$(iptables -S OUTPUT 2>/dev/null | grep -c 'udp.*dport 443.*REJECT')
    # 监听是否真的在：直接查 /proc/net/tcp 的 LISTEN 行，不依赖外部命令
    hex=$(printf '%04X' "$CIP")
    listen=$(awk -v h=":$hex" '$2 ~ h"$" && $4=="0A"{n++} END{print n+0}' /proc/net/tcp 2>/dev/null)
    [ -z "$listen" ] && listen=0
    h=$(grep -c . /system/etc/hosts 2>/dev/null)
    # 加速表来源与年龄
    up=$(cat "$D/acc-src" 2>/dev/null)
    case "$up" in *源合并*) us=merged ;; *gitlab*) us=gitlab ;; *hellogithub*) us=hellogithub ;; "") us=none ;; *) us=other ;; esac
    a=$(cat "$D/acc-stamp" 2>/dev/null)
    ua=-
    [ -n "$a" ] && ua=$(( ( $(date +%s) - a ) / 60 ))
    # 分流模式
    fb=$(cat "$D/fb" 2>/dev/null); [ -z "$fb" ] && fb=proxy
    # 云端网段来源与新鲜度
    . "$MOD/lib/meta.sh" 2>/dev/null
    gcov=$(meta_segments 2>/dev/null); mn=$(printf '%s\n' "$gcov" | grep -c .)
    _ag=$(meta_age 2>/dev/null); _ag=${_ag:-999999999}
    if [ "$mn" -gt 0 ] 2>/dev/null; then
      if [ "$_ag" -ge "${META_AGE:-21600}" ]; then ms=stale
      else
        ms=$(cat "$D/meta.src" 2>/dev/null)
        case "$ms" in meta|ripe|derive) ;; *) ms=meta ;; esac
      fi
    else ms=none; fi
    ma=$(( ${_ag:-0} / 3600 ))
    # 解析纠正：多源 DoH 合并的候选表条数、覆盖域数、新鲜度
    rmn=$(grep -c . "$D/rs-map" 2>/dev/null); rmn=${rmn:-0}
    rcv=$(awk '{print $2}' "$D/rs-map" 2>/dev/null | sort -u | grep -c .)
    rst=$(cat "$D/rs-stamp" 2>/dev/null); rsa=-
    [ -n "$rst" ] && rsa=$(( ( $(date +%s) - rst ) / 60 ))
    # 动态 /32 条数
    dyn=$(grep -c . "$D/dyn" 2>/dev/null); dyn=${dyn:-0}
    # 当前切法：名字取自 desync 状态，参数取自 config 的切法表
    dname=$(sed -n 's/^cur //p' "$D/desync" 2>/dev/null)
    dparam=""
    [ -n "$dname" ] && dparam=$(printf '%s\n' "$ST_DESYNC_LIST" | sed -n "s/^$dname|//p" | head -n1)
    afrag=$(printf '%s' "$ARGS" | sed -n 's/.*\(-r [^ ]*\).*/\1/p')
    [ -z "$afrag" ] && afrag=$(printf '%s' "$ARGS" | sed -n 's/.*\(-s [^ ]*\).*/\1/p')
    # MSS clamp
    mss=$(cat "$D/mss-val" 2>/dev/null); msson=${ST_MSS:-1}
    echo "VER=$v;CODE=$c;PID=$p;ST=$s;LISTEN=$listen;RULES=$r;QUIC=$q;HOSTS=$h;UPSRC=$us;UPAGE=$ua;FB=$fb;GC=$gc;GA=$ga;GS=$gs;GT=$gt;GB=$gb;MSEG=$mn;MSRC=$ms;MAGE=$ma;RSMAP=$rmn;RSCOV=$rcv;RSAGE=$rsa;DYN=$dyn;DESYNC=$dname;DESPARAM=$dparam;ARGSFRAG=$afrag;MSS=$mss;MSSON=$msson"
    ;;
  tables)
    o=""
    add(){ if [ -e "$2" ]; then c=$(grep -c . "$2" 2>/dev/null); else c=-; fi; o="$o$1=$c;"; }
    add 加速表 $D/acc; add 加速表坏IP $D/acc-bad
    add 加速表源 $D/acc-src; add 加速表时间 $D/acc-stamp; add 解析映射 $D/rs-map
    add 解析hosts $D/rs-hosts; add 主站窗口 $D/gh-win
    add 动态规则 $D/dyn; add 探测缓存 $D/probe; add 切法状态 $D/desync
    add MSS值 $D/mss-val
    echo "$o"
    ;;
  probe)
    # 四域实测：uid 2000 走模块自己的解析与代理，才是用户真实路径
    T=/data/local/tmp
    rm -f $T/ghp_*
    i=0
    for h in github.com raw.githubusercontent.com api.github.com avatars.githubusercontent.com; do
      i=$((i+1))
      ( su 2000 -c "curl -s -o /dev/null -w \"P=$h|%{http_code} %{time_total}\n\" --max-time 6 https://$h/" > $T/ghp_$i 2>/dev/null ) &
    done
    wait
    R=$(cat $T/ghp_1 $T/ghp_2 $T/ghp_3 $T/ghp_4 2>/dev/null | tr '\n' ';')
    rm -f $T/ghp_*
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