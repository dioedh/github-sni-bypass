#!/system/bin/sh
# Magisk 模块操作按钮：显示运行状态
MODDIR=${0%/*}
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
CIPORT=${CIPORT:-1081}

echo "=== 模块版本 ==="
grep -E '^(version|versionCode)=' "$MODDIR/module.prop"

echo "=== 代理进程 ==="
if pidof ciadpi >/dev/null 2>&1; then
  ps -A -o PID,ARGS | awk '$2=="ciadpi"'
else
  echo "未运行"
fi

echo "=== 重定向规则 ==="
iptables -t nat -S OUTPUT | grep -- "--dport 443" || echo "缺失"

echo "=== 哨兵 ==="
if [ -f /data/local/tmp/ghsni-st.pid ]; then
  p=$(cat /data/local/tmp/ghsni-st.pid 2>/dev/null)
  if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then
    echo "运行中 pid=$p interval=${ST_INTERVAL:-3600}s 阈值=${ST_FAILS:-3} 次"
  else
    echo "未运行（pid 文件残留，重启模块会重新拉起）"
  fi
else
  echo "未运行"
fi

echo "=== DNS 钉定 ==="
YAML=/data/adb/agh/bin/AdGuardHome.yaml
PORT=$(sed -n '/^http:/,/^[a-z]/p' "$YAML" 2>/dev/null | grep -m1 'address:' | sed -E 's#.*:([0-9]+).*#\1#')
if [ -n "$PORT" ]; then
  doms=$(echo "$PIN_LIST" | awk -F= 'NF{printf "%s%s", sep, $1; sep="|"}')
  curl -s -m 4 -u "${AGH_USER:-root}:${AGH_PASS:-root}" "http://127.0.0.1:$PORT/control/rewrite/list" \
    | tr '}' '\n' | grep -E "$doms" | sed 's/^.*"domain":"/  /;s/","answer":"/  ->  /;s/".*/  /' | head -10
else
  echo "AGH 未运行或无配置"
fi

echo "=== 最近日志 ==="
tail -8 /data/adb/ghsni.log 2>/dev/null

echo "=== 哨兵记录 ==="
grep '\[st\]' /data/adb/ghsni.log 2>/dev/null | tail -4
