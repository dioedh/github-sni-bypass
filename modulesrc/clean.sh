#!/system/bin/sh
# 独立清理脚本（模块目录被手动删除后的兜底）
#
# uninstall.sh 只在 Magisk 卸载模块时被调用；如果你直接 rm -rf 掉了
# /data/adb/modules/github-sni-bypass，卸载逻辑根本不会执行，iptables 规则
# 和进程会留在系统里。这个脚本不依赖模块目录，单独拷出来就能跑。
#
# 用法：
#   adb push clean.sh /data/local/tmp/
#   adb shell su -c "sh /data/local/tmp/clean.sh"
#   然后 adb reboot

LOG=/data/adb/ghsni.log
PIDF=/data/local/tmp/ghsni-st.pid

log() { echo "[clean] $*"; echo "$(date '+%Y-%m-%d %H:%M:%S') [clean] $*" >>"$LOG" 2>/dev/null; }

# 1. 停哨兵（先停，否则它会立刻把 ciadpi 和规则拉回来）
if [ -f "$PIDF" ]; then
  sp=$(cat "$PIDF" 2>/dev/null)
  if [ -n "$sp" ] && kill -0 "$sp" 2>/dev/null; then
    kill "$sp" 2>/dev/null
    log "哨兵已停止 pid=$sp"
  fi
  rm -f "$PIDF"
fi
# 兜底：按命令行特征找残留哨兵
for p in $(pgrep -f "ghsni-st.pid" 2>/dev/null); do
  kill "$p" 2>/dev/null
  log "哨兵残留已清理 pid=$p"
done

# 2. 停 ciadpi
if pidof ciadpi >/dev/null 2>&1; then
  for p in $(pidof ciadpi); do
    kill "$p" 2>/dev/null
    log "ciadpi 已停止 pid=$p"
  done
fi
rm -f /data/local/tmp/ciadpi.pid
rm -f /data/local/tmp/ghsni-svc.lock
rm -rf /data/local/tmp/ghsni-svc.lock.d

# 3. 删 443 重定向规则（v1.3.5 起是「按网段」多条，老的是一条全量，统一按特征清）
del=0
while :; do
  r=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -- "--dport 443" | head -n 1)
  [ -z "$r" ] && break
  set -- $r
  shift
  iptables -t nat -D "$@" 2>/dev/null || break
  del=$((del+1))
done
log "iptables 443 规则已删 $del 条"

# 4. uid 0 例外规则（如果当初写了）
while iptables -t nat -C OUTPUT -p tcp -m owner --uid-owner 0 -j RETURN 2>/dev/null; do
  iptables -t nat -D OUTPUT -p tcp -m owner --uid-owner 0 -j RETURN 2>/dev/null
done

# 5. hosts 兜底（v1.3.4）：解除 bind，删掉生成的文件
if mount 2>/dev/null | grep -q " /system/etc/hosts "; then
  umount /system/etc/hosts 2>/dev/null
  log "hosts bind 已解除"
fi
rm -f /data/adb/ghsni-hosts /data/adb/ghsni-hosts-base /data/adb/ghsni-pins /data/adb/ghsni-probe /data/adb/ghsni-pins-520 /data/adb/ghsni-520-stamp /data/adb/ghsni-520-bad /data/adb/ghsni-dyn /data/adb/ghsni-dyn.new

echo
log "清理完成，建议 adb reboot。"
