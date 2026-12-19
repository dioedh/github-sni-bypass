#!/system/bin/sh
# 页面执行通道（浏览器版 httpd 的 CGI）
# 只认白名单 op；不接收任何自由拼接的命令，避免本机任意应用借 127.0.0.1 拿到 root 执行面。
MOD=/data/adb/modules/github-sni-bypass
D=/data/adb/github-sni-bypass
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
    # 落地反代：rs-hosts 里指到 127.0.0.1 的条数、覆盖域数（纯反代，无直连候选表）
    rmn=$(grep -c '^127\.0\.0\.1 ' "$D/rs-hosts" 2>/dev/null); rmn=${rmn:-0}
    rcv=$(awk '$1=="127.0.0.1"{print $2}' "$D/rs-hosts" 2>/dev/null | sort -u | grep -c .)
    rst=-; rsa=-
    # 动态 /32 条数
    dyn=$(grep -c . "$D/dyn" 2>/dev/null); dyn=${dyn:-0}
    afrag=$(printf '%s' "$ARGS" | sed -n 's/.*\(-r [^ ]*\).*/\1/p')
    [ -z "$afrag" ] && afrag=$(printf '%s' "$ARGS" | sed -n 's/.*\(-s [^ ]*\).*/\1/p')
    # MSS clamp
    mss=$(cat "$D/mss-val" 2>/dev/null); msson=${ST_MSS:-1}
    # 反代 ghrp：进程与 127.0.0.1:443 LISTEN（0x01BB=443）
    ghpid=$(pidof ghrp 2>/dev/null)
    ghlisten=$(awk '$2=="0100007F:01BB" && $4=="0A"{c++} END{print c+0}' /proc/net/tcp 2>/dev/null)
    [ -z "$ghlisten" ] && ghlisten=0
    # IPv6 权威段条数
    mseg6=$(grep -c . "$D/meta6.cidrs" 2>/dev/null); mseg6=${mseg6:-0}
    # hint 选路：缓存条目数、独立 IP 数、跨目标并发上限
    hintn=0; hintip=0
    if [ -s "$D/hint-all" ]; then
      hintn=$(tr ';' '\n' < "$D/hint-all" | grep -c .)
      hintip=$(tr ';' '\n' < "$D/hint-all" | awk '{print $2}' | sort -u | grep -c .)
    fi
    hintpara=${HINT_PARA:-5}
    # 系统库根证书：条目在、PEM、与 ca.crt 同一张，三者齐才算信任
    _ch=$(cat "$D/ca/hash" 2>/dev/null)
    casys=0
    if [ -n "$_ch" ]; then
      for _cx in /apex/com.android.conscrypt/cacerts /system/etc/security/cacerts; do
        if [ -f "$_cx/$_ch" ]; then
          [ "$(head -c 27 "$_cx/$_ch" 2>/dev/null)" = "-----BEGIN CERTIFICATE-----" ] && \
          [ "$(md5sum "$_cx/$_ch" 2>/dev/null | cut -d' ' -f1)" = "$(md5sum "$D/ca/ca.crt" 2>/dev/null | cut -d' ' -f1)" ] && casys=1
          break
        fi
      done
    fi
    # 用户库登记：helper status 枚举出 user: alias 才算（火狐企业根可读）
    causer=
    if [ -f "$MOD/bin/cert-helper.dex" ] && [ -f "$D/ca/ca.crt" ] && [ -n "$_ch" ]; then
      causer=$(/system/bin/app_process64 -Djava.class.path="$MOD/bin/cert-helper.dex" / CertHelper status "$D/ca/ca.crt" 2>/dev/null | sed -n 's/^alias=//p' | head -n1)
    fi
    # 火狐第三方根开关：true / false / absent（未安装）
    caff=absent
    if [ -f "$FF_PREFS" ]; then
      if grep -q "name=\"$FF_PREF_KEY\" value=\"true\"" "$FF_PREFS" 2>/dev/null; then caff=true; else caff=false; fi
    fi
    echo "VER=$v;CODE=$c;PID=$p;ST=$s;LISTEN=$listen;RULES=$r;QUIC=$q;HOSTS=$h;FB=$fb;GC=$gc;GA=$ga;GS=$gs;MSEG=$mn;MSRC=$ms;MAGE=$ma;RSMAP=$rmn;RSCOV=$rcv;RSAGE=$rsa;DYN=$dyn;ARGSFRAG=$afrag;MSS=$mss;MSSON=$msson;GHRPPID=$ghpid;GHLISTEN=$ghlisten;MSEG6=$mseg6;HINTN=$hintn;HINTIP=$hintip;HINTPARA=$hintpara;CASYS=$casys;CAUSER=$causer;CAFF=$caff"
    ;;
  tables)
    o=""
    add(){ if [ -e "$2" ]; then c=$(grep -c . "$2" 2>/dev/null); else c=-; fi; o="$o$1=$c;"; }
    add 落地hosts $D/rs-hosts
    add 动态规则 $D/dyn; add 探测缓存 $D/probe
    add MSS值 $D/mss-val
    add hint候选 $D/hint-all
    add v4网段 $D/meta.cidrs
    add v6网段 $D/meta6.cidrs
    echo "$o"
    ;;
  probe)
    # 受管域实测：uid 2000 走模块自己的解析与代理，才是用户真实路径；
    # 域清单只从 config.conf 的 GHRP_DOMAINS 取，并发按令牌桶封顶 5，避免连打被封。
    . "$MOD/config.conf" 2>/dev/null
    T=/data/local/tmp
    rm -f $T/ghp_*
    i=0; slot=0
    for h in $(echo "$GHRP_DOMAINS" | tr ',' ' '); do
      [ -z "$h" ] && continue
      i=$((i+1)); slot=$((slot+1))
      ( su 2000 -c "curl -s -o /dev/null -w \"P=$h|%{http_code} %{time_total}\n\" --max-time 8 https://$h/" > $T/ghp_$i 2>/dev/null ) &
      [ "$slot" -ge 5 ] && { wait; slot=0; }
    done
    wait
    R=$(cat $T/ghp_* 2>/dev/null | tr '\n' ';')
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