#!/system/bin/sh
# 卸载时撤干净：停进程、停哨兵、删 iptables 规则、删除本模块写入的 DNS 重写
MODDIR=${0%/*}
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
CIPORT=${CIPORT:-1081}

# 先停哨兵，否则它会把服务重新拉起来
if [ -f /data/local/tmp/ghsni-st.pid ]; then
  kill -9 "$(cat /data/local/tmp/ghsni-st.pid)" 2>/dev/null
  rm -f /data/local/tmp/ghsni-st.pid
fi
for p in $(ps -A -o PID,ARGS 2>/dev/null | awk '/sentinel.sh/ && !/awk/ {print $1}'); do
  kill -9 "$p" 2>/dev/null
done

if [ -f /data/local/tmp/ciadpi.pid ]; then
  kill -9 "$(cat /data/local/tmp/ciadpi.pid)" 2>/dev/null
  rm -f /data/local/tmp/ciadpi.pid
fi
for p in $(pidof ciadpi); do kill -9 "$p" 2>/dev/null; done

while iptables -t nat -D OUTPUT -p tcp --dport 443 -j REDIRECT --to-ports "$CIPORT" 2>/dev/null; do :; done

YAML=/data/adb/agh/bin/AdGuardHome.yaml
PORT=$(sed -n '/^http:/,/^[a-z]/p' "$YAML" 2>/dev/null | grep -m1 'address:' | sed -E 's#.*:([0-9]+).*#\1#')
if [ -n "$PORT" ]; then
  echo "$PIN_LIST" | while IFS= read -r line; do
    [ -z "$line" ] && continue
    d=${line%%=*}
    for old in 185.199.108.133 185.199.109.133 185.199.110.133 185.199.111.133 "${line#*=}"; do
      curl -s -o /dev/null -m 5 -u "${AGH_USER:-root}:${AGH_PASS:-root}" -H 'Content-Type: application/json' \
        -X POST -d "{\"domain\":\"$d\",\"answer\":\"$old\"}" "http://127.0.0.1:$PORT/control/rewrite/delete"
    done
  done
  curl -s -o /dev/null -m 5 -u "${AGH_USER:-root}:${AGH_PASS:-root}" -X POST "http://127.0.0.1:$PORT/control/cache_clear"
fi

rm -f /data/adb/ghsni.log
